// SPDX-License-Identifier: MIT
// lapi_client.h - what both bouncers need to poll Local API: the TLS
// options (ADR-0012), one reused HTTP connection, the --poll-interval value
// and the wait between polls.
#pragma once

#include <curl/curl.h>

#include <iostream>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

#include "addr_prefix.h"
#include "scope.h"

struct LapiTlsConfig {
    std::string ca_cert;                // --lapi-ca-cert / LAPI_CA_CERT
    std::string client_cert;            // --lapi-client-cert / LAPI_CLIENT_CERT (mTLS)
    std::string client_key;             // --lapi-client-key / LAPI_CLIENT_KEY (mTLS)
    bool insecure_skip_verify = false;  // --lapi-insecure-skip-verify / LAPI_TLS_INSECURE_SKIP_VERIFY=1
};

// --poll-interval: whole seconds from 1 to 3600, nothing else.
inline std::optional<int> parse_poll_interval(const std::string& s) {
    if (s.empty() || s.size() > 4) return std::nullopt;
    int v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return std::nullopt;
        v = v * 10 + (c - '0');
    }
    if (v < 1 || v > 3600) return std::nullopt;
    return v;
}

// The interval give or take 10%, so bouncers started together drift apart
// instead of all polling at the same moment.
inline std::chrono::milliseconds jittered_interval(int interval_s, std::mt19937& rng) {
    const long base = interval_s * 1000L;
    std::uniform_int_distribution<long> d(-base / 10, base / 10);
    return std::chrono::milliseconds(base + d(rng));
}

// Sleeps for `wait`, in 100 ms steps, returning early once keep_running()
// turns false.
template <class KeepRunning>
void sleep_until_next_poll(std::chrono::milliseconds wait, KeepRunning keep_running) {
    const auto end = std::chrono::steady_clock::now() + wait;
    while (keep_running()) {
        const auto left = end - std::chrono::steady_clock::now();
        if (left <= std::chrono::milliseconds::zero()) return;
        std::this_thread::sleep_for(std::min<std::chrono::steady_clock::duration>(left, std::chrono::milliseconds(100)));
    }
}

// GET {url}/decisions with one curl handle kept for the bouncer's life, so
// the connection (and TLS session) is reused between polls.
class LapiClient {
public:
    LapiClient(const std::string& lapi_url, const std::string& token, const LapiTlsConfig& tls)
        : url_(lapi_url + "/decisions?scoped=1"), lists_url_(lapi_url + "/lists"), auth_("Authorization: Bearer " + token),
          tls_(tls) {
        static const bool curl_ready = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
        if (!curl_ready) return;
        curl_ = make_handle(url_, headers_, &body_, 5L);
    }
    ~LapiClient() {
        if (headers_) curl_slist_free_all(headers_);
        if (curl_) curl_easy_cleanup(curl_);
        if (lists_curl_) curl_easy_cleanup(lists_curl_);
    }
    LapiClient(const LapiClient&) = delete;
    LapiClient& operator=(const LapiClient&) = delete;

    // True with the response body on HTTP 200; otherwise false with the
    // reason in `error`.
    bool get_decisions(std::string& body, std::string& error) {
        if (!curl_) {
            error = "could not set up the HTTP client";
            return false;
        }
        body_.clear();
        const CURLcode res = curl_easy_perform(curl_);
        if (res != CURLE_OK) {
            error = std::string("Local API unreachable: ") + curl_easy_strerror(res);
            return false;
        }
        long code = 0;
        curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &code);
        if (code != 200) {
            error = "Local API returned HTTP " + std::to_string(code);
            return false;
        }
        body.swap(body_);
        return true;
    }

    // GET {url}/lists (the engine's blocklists), sending the version we
    // have so an unchanged answer is a bodiless 304.
    enum class Lists { Changed, Unchanged, NotServed, Failed };
    Lists get_lists(std::string& body, std::string& etag, std::string& error) {
        if (!lists_curl_ && curl_) lists_curl_ = make_handle(lists_url_, headers_, &lists_body_, 30L);
        if (!lists_curl_) {
            error = "could not set up the HTTP client";
            return Lists::Failed;
        }
        lists_body_.clear();
        resp_etag_.clear();
        curl_slist* h = curl_slist_append(nullptr, auth_.c_str());
        if (!etag.empty()) h = curl_slist_append(h, ("If-None-Match: " + etag).c_str());
        curl_easy_setopt(lists_curl_, CURLOPT_HTTPHEADER, h);
        curl_easy_setopt(lists_curl_, CURLOPT_HEADERFUNCTION, &LapiClient::on_header);
        curl_easy_setopt(lists_curl_, CURLOPT_HEADERDATA, &resp_etag_);
        const CURLcode res = curl_easy_perform(lists_curl_);
        curl_easy_setopt(lists_curl_, CURLOPT_HTTPHEADER, headers_);
        curl_slist_free_all(h);
        if (res != CURLE_OK) {
            error = std::string("Local API unreachable: ") + curl_easy_strerror(res);
            return Lists::Failed;
        }
        long code = 0;
        curl_easy_getinfo(lists_curl_, CURLINFO_RESPONSE_CODE, &code);
        if (code == 304) return Lists::Unchanged;
        if (code == 404) return Lists::NotServed;  // a Local API from before lists
        if (code != 200) {
            error = "Local API returned HTTP " + std::to_string(code) + " for /lists";
            return Lists::Failed;
        }
        body.swap(lists_body_);
        etag = resp_etag_;
        return Lists::Changed;
    }

    // New connections the last request opened: 0 when it reused one.
    long new_connections_last_request() const {
        long n = 0;
        if (curl_) curl_easy_getinfo(curl_, CURLINFO_NUM_CONNECTS, &n);
        return n;
    }

private:
    CURL* make_handle(const std::string& url, curl_slist*& headers, std::string* sink, long timeout_s) {
        CURL* c = curl_easy_init();
        if (!c) return nullptr;
        if (!headers) headers = curl_slist_append(nullptr, auth_.c_str());
        curl_easy_setopt(c, CURLOPT_URL, url.c_str());
        curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, &LapiClient::on_data);
        curl_easy_setopt(c, CURLOPT_WRITEDATA, sink);
        curl_easy_setopt(c, CURLOPT_TIMEOUT, timeout_s);
        curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(c, CURLOPT_TCP_KEEPALIVE, 1L);
        if (!tls_.ca_cert.empty()) curl_easy_setopt(c, CURLOPT_CAINFO, tls_.ca_cert.c_str());
        if (!tls_.client_cert.empty()) curl_easy_setopt(c, CURLOPT_SSLCERT, tls_.client_cert.c_str());
        if (!tls_.client_key.empty()) curl_easy_setopt(c, CURLOPT_SSLKEY, tls_.client_key.c_str());
        if (tls_.insecure_skip_verify) {
            curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0L);
        }
        return c;
    }
    static size_t on_data(char* ptr, size_t size, size_t nmemb, void* userdata) {
        static_cast<std::string*>(userdata)->append(ptr, size * nmemb);
        return size * nmemb;
    }
    // Keeps the ETag response header.
    static size_t on_header(char* ptr, size_t size, size_t nmemb, void* userdata) {
        const std::string line(ptr, size * nmemb);
        if (line.size() > 5 && (line.rfind("ETag:", 0) == 0 || line.rfind("etag:", 0) == 0)) {
            std::string v = line.substr(5);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
            while (!v.empty() && (v.back() == '\r' || v.back() == '\n' || v.back() == ' ')) v.pop_back();
            *static_cast<std::string*>(userdata) = v;
        }
        return size * nmemb;
    }

    std::string url_, lists_url_;
    std::string auth_;
    LapiTlsConfig tls_;
    std::string body_, lists_body_, resp_etag_;
    CURL* curl_ = nullptr;
    CURL* lists_curl_ = nullptr;
    curl_slist* headers_ = nullptr;
};

// The narrowest decisions a bouncer accepts (addr_prefix.h kMinPrefix4/6
// by default; --min-prefix4/--min-prefix6). Wider ones are refused, so a
// bad or forged decision such as 0.0.0.0/1 can't cut the host off.
struct PrefixLimits {
    unsigned v4 = addrpfx::kMinPrefix4;
    unsigned v6 = addrpfx::kMinPrefix6;
};

// GET /decisions' JSON -> what to block now: canonical address or range
// (addr_prefix.h) -> expiry (Unix seconds, 0 = permanent), IPv4 and IPv6
// alike. Entries that aren't an address or range are skipped; wider than
// `limits` go to `refused` instead. The same address twice: the later
// expiry, or permanent, wins. False with `error` set if the body isn't the
// expected JSON.
inline bool parse_decisions(const std::string& body, std::unordered_map<std::string, long long>& out,
                            std::string& error, PrefixLimits limits = {},
                            std::vector<std::string>* refused = nullptr) {
    try {
        auto arr = nlohmann::json::parse(body);
        if (!arr.is_array()) {
            error = "decisions JSON is not a list";
            return false;
        }
        std::unordered_map<std::string, long long> parsed;
        for (const auto& d : arr) {
            if (!d.is_object()) continue;
            // Port blocks and slow-downs are not full blocks (parse_scoped).
            if (d.contains("action") && d["action"].is_string() && d["action"] != "block") continue;
            auto canon = addrpfx::canonical(d.value("ip", ""));
            if (!canon) continue;
            if (addrpfx::broader_than(*addrpfx::parse(*canon), limits.v4, limits.v6)) {
                if (refused) refused->push_back(*canon);
                continue;
            }
            long long exp = d.value("expires_at_unix", 0LL);
            auto it = parsed.find(*canon);
            if (it == parsed.end()) parsed[*canon] = exp;
            else if (it->second != 0 && (exp == 0 || exp > it->second)) it->second = exp;
        }
        out = std::move(parsed);
        return true;
    } catch (const std::exception& e) {
        error = std::string("failed to parse decisions JSON: ") + e.what();
        return false;
    }
}

// A port block or slow-down to enforce (local-api's /decisions?scoped=1).
struct ScopedWant {
    std::vector<scope::Port> ports;   // none with a slow-down: every port
    std::uint32_t rate = 0;           // 0: a port block
    long long expires = 0;            // Unix seconds, 0 = permanent
    bool operator==(const ScopedWant& o) const {
        return ports == o.ports && rate == o.rate && expires == o.expires;
    }
};

// The port blocks and slow-downs in a /decisions answer, by canonical
// address. One per address: of two, a port block wins over a slow-down,
// then the later expiry. Bad entries are skipped (too many ports, a port
// block without ports, a slow-down without a rate, too wide).
inline std::unordered_map<std::string, ScopedWant> parse_scoped(const std::string& body, PrefixLimits limits = {}) {
    std::unordered_map<std::string, ScopedWant> out;
    nlohmann::json arr;
    try {
        arr = nlohmann::json::parse(body);
    } catch (const std::exception&) {
        return out;
    }
    if (!arr.is_array()) return out;
    for (const auto& d : arr) {
        if (!d.is_object() || !d.contains("action") || !d["action"].is_string()) continue;
        const std::string action = d["action"];
        if (action != scope::kBlockPorts && action != scope::kThrottle) continue;
        auto key = addrpfx::parse(d.value("ip", ""));
        if (!key || addrpfx::broader_than(*key, limits.v4, limits.v6)) continue;
        ScopedWant w;
        std::string text;
        if (d.contains("ports") && d["ports"].is_array()) {
            for (const auto& p : d["ports"]) {
                if (p.is_string()) text += (text.empty() ? "" : ",") + p.get<std::string>();
            }
        }
        auto ports = scope::parse_ports(text);
        if (!ports || ports->size() > scope::kMaxPorts) continue;
        w.ports = *ports;
        if (action == scope::kThrottle) {
            const long long r = d.value("rate", 0LL);
            if (r < 1 || r > 1000000000LL) continue;
            w.rate = static_cast<std::uint32_t>(r);
        } else if (w.ports.empty()) {
            continue;
        }
        w.expires = d.value("expires_at_unix", 0LL);
        const std::string k = addrpfx::format(*key);
        auto it = out.find(k);
        if (it == out.end()) {
            out[k] = w;
        } else if ((it->second.rate != 0 && w.rate == 0) ||
                   ((it->second.rate == 0) == (w.rate == 0) && it->second.expires != 0 &&
                    (w.expires == 0 || w.expires > it->second.expires))) {
            it->second = w;
        }
    }
    return out;
}

// Fetches and parses GET /decisions. False on any network, auth or parse
// failure: the caller then keeps what it enforces (fail static).
inline bool fetch_decisions(LapiClient& lapi, std::unordered_map<std::string, long long>& out, std::string& error,
                            PrefixLimits limits = {}, std::vector<std::string>* refused = nullptr,
                            std::unordered_map<std::string, ScopedWant>* scoped = nullptr) {
    std::string body;
    if (!lapi.get_decisions(body, error) || !parse_decisions(body, out, error, limits, refused)) return false;
    if (scoped) *scoped = parse_scoped(body, limits);
    return true;
}

// GET /lists' JSON -> the ranges to block for good (canonical text),
// skipping what isn't an address or is wider than `limits` (`refused`).
inline bool parse_lists(const std::string& body, std::unordered_set<std::string>& out, std::string& error,
                        PrefixLimits limits = {}, std::vector<std::string>* refused = nullptr) {
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(body);
    } catch (const std::exception& e) {
        error = std::string("bad /lists answer: ") + e.what();
        return false;
    }
    if (!j.is_object() || !j.contains("lists") || !j["lists"].is_object()) {
        error = "bad /lists answer: no lists";
        return false;
    }
    out.clear();
    for (const auto& [name, ranges] : j["lists"].items()) {
        if (!ranges.is_array()) continue;
        for (const auto& r : ranges) {
            if (!r.is_string()) continue;
            const auto k = addrpfx::parse(r.get<std::string>());
            if (!k) continue;
            if (addrpfx::broader_than(*k, limits.v4, limits.v6)) {
                if (refused) refused->push_back(addrpfx::format(*k) + " (list " + name + ")");
                continue;
            }
            out.insert(addrpfx::format(*k));
        }
    }
    return true;
}

// The engine's blocklists as a bouncer keeps them: asked for every
// `interval` (an unchanged answer costs a bodiless 304), merged into
// each poll's decisions as permanent blocks. If Local API can't be reached
// the last lists stay; a Local API that doesn't serve lists means none.
class ListsPoller {
public:
    ListsPoller(const char* who, std::chrono::seconds interval) : who_(who), interval_(interval) {}

    // Asks again if it's time; true if the set changed.
    bool poll(LapiClient& lapi, PrefixLimits limits, std::chrono::steady_clock::time_point now) {
        if (now < next_) return false;
        next_ = now + interval_;
        std::string body, error;
        const auto r = lapi.get_lists(body, etag_, error);
        if (r == LapiClient::Lists::Unchanged) return false;
        if (r == LapiClient::Lists::Failed) {
            std::cerr << "[" << who_ << "] lists: " << error << " (keeping the last ones)\n";
            return false;
        }
        std::unordered_set<std::string> fresh;
        std::vector<std::string> refused;
        if (r == LapiClient::Lists::Changed && !parse_lists(body, fresh, error, limits, &refused)) {
            std::cerr << "[" << who_ << "] " << error << "\n";
            etag_.clear();
            return false;
        }
        if (!refused.empty()) {
            std::cerr << "[" << who_ << "] lists: refusing " << refused.size() << " range(s) wider than /" << limits.v4
                      << " or /" << limits.v6 << ", e.g. " << refused.front() << "\n";
        }
        if (fresh == ranges_) return false;
        std::size_t added = 0, removed = 0;
        for (const auto& k : fresh) added += ranges_.count(k) ? 0 : 1;
        for (const auto& k : ranges_) removed += fresh.count(k) ? 0 : 1;
        ranges_ = std::move(fresh);
        std::cout << "[" << who_ << "] lists: " << ranges_.size() << " range(s) blocked (" << added << " new, "
                  << removed << " gone)\n";
        return true;
    }

    const std::unordered_set<std::string>& ranges() const { return ranges_; }
    bool has(const std::string& k) const { return ranges_.count(k) > 0; }
    // Merges the lists into `desired` as permanent blocks.
    void merge_into(std::unordered_map<std::string, long long>& desired) const {
        for (const auto& k : ranges_) desired[k] = 0;
    }

private:
    const char* who_;
    std::chrono::seconds interval_;
    std::chrono::steady_clock::time_point next_{};
    std::string etag_;
    std::unordered_set<std::string> ranges_;
};

// --lists-interval: whole seconds from 5 to 3600.
inline std::optional<int> parse_lists_interval(const std::string& s) {
    const auto v = parse_poll_interval(s);
    if (!v || *v < 5) return std::nullopt;
    return v;
}

// --min-prefix4 / --min-prefix6: a whole number up to 32 / 128.
inline std::optional<unsigned> parse_prefix_limit(const std::string& s, unsigned max) {
    if (s.empty() || s.size() > 3 || s.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
    const unsigned v = static_cast<unsigned>(std::stoul(s));
    if (v > max) return std::nullopt;
    return v;
}
