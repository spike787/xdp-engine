// SPDX-License-Identifier: MIT
// lapi_client.h - what both bouncers need to poll Local API: the TLS
// options (ADR-0012), one reused HTTP connection, the --poll-interval value
// and the wait between polls.
#pragma once

#include <curl/curl.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "addr_prefix.h"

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
        : url_(lapi_url + "/decisions"), auth_("Authorization: Bearer " + token) {
        static const bool curl_ready = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
        if (!curl_ready) return;
        curl_ = curl_easy_init();
        if (!curl_) return;
        headers_ = curl_slist_append(nullptr, auth_.c_str());
        curl_easy_setopt(curl_, CURLOPT_URL, url_.c_str());
        curl_easy_setopt(curl_, CURLOPT_HTTPHEADER, headers_);
        curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, &LapiClient::on_data);
        curl_easy_setopt(curl_, CURLOPT_WRITEDATA, &body_);
        curl_easy_setopt(curl_, CURLOPT_TIMEOUT, 5L);
        curl_easy_setopt(curl_, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl_, CURLOPT_TCP_KEEPALIVE, 1L);
        if (!tls.ca_cert.empty()) curl_easy_setopt(curl_, CURLOPT_CAINFO, tls.ca_cert.c_str());
        if (!tls.client_cert.empty()) curl_easy_setopt(curl_, CURLOPT_SSLCERT, tls.client_cert.c_str());
        if (!tls.client_key.empty()) curl_easy_setopt(curl_, CURLOPT_SSLKEY, tls.client_key.c_str());
        if (tls.insecure_skip_verify) {
            curl_easy_setopt(curl_, CURLOPT_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(curl_, CURLOPT_SSL_VERIFYHOST, 0L);
        }
    }
    ~LapiClient() {
        if (headers_) curl_slist_free_all(headers_);
        if (curl_) curl_easy_cleanup(curl_);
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

    // New connections the last request opened: 0 when it reused one.
    long new_connections_last_request() const {
        long n = 0;
        if (curl_) curl_easy_getinfo(curl_, CURLINFO_NUM_CONNECTS, &n);
        return n;
    }

private:
    static size_t on_data(char* ptr, size_t size, size_t nmemb, void* userdata) {
        static_cast<std::string*>(userdata)->append(ptr, size * nmemb);
        return size * nmemb;
    }

    std::string url_;
    std::string auth_;
    std::string body_;
    CURL* curl_ = nullptr;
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

// Fetches and parses GET /decisions. False on any network, auth or parse
// failure: the caller then keeps what it enforces (fail static).
inline bool fetch_decisions(LapiClient& lapi, std::unordered_map<std::string, long long>& out, std::string& error,
                            PrefixLimits limits = {}, std::vector<std::string>* refused = nullptr) {
    std::string body;
    return lapi.get_decisions(body, error) && parse_decisions(body, out, error, limits, refused);
}

// --min-prefix4 / --min-prefix6: a whole number up to 32 / 128.
inline std::optional<unsigned> parse_prefix_limit(const std::string& s, unsigned max) {
    if (s.empty() || s.size() > 3 || s.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
    const unsigned v = static_cast<unsigned>(std::stoul(s));
    if (v > max) return std::nullopt;
    return v;
}
