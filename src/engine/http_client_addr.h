// SPDX-License-Identifier: MIT
// http_client_addr.h - web logs written behind a reverse proxy, CDN or load
// balancer, and nginx's JSON log format.
//
// Behind a proxy, nginx's $remote_addr is the proxy, so one bad request
// would get the proxy blocked, and with it every user. With the proxy's
// range given as a trusted proxy (engine --trusted-proxy), a request from
// it is credited to the client named in X-Forwarded-For instead, and the
// proxy is never blocked. X-Forwarded-For is only believed when the
// connection came from a trusted proxy: anyone can send that header.
#pragma once

#include <cctype>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "addr_prefix.h"
#include "event_time.h"
#include "log_parser.h"

class TrustedProxies {
public:
    // An address or range; false if it isn't one.
    bool add(const std::string& text) {
        auto k = addrpfx::parse(text);
        if (!k) return false;
        ranges_.push_back(*k);
        return true;
    }
    bool empty() const { return ranges_.empty(); }
    bool contains(const std::string& addr) const {
        auto k = addrpfx::parse(addr);
        if (!k) return false;
        for (const auto& r : ranges_) {
            if (addrpfx::contains(r, *k)) return true;
        }
        return false;
    }

private:
    std::vector<lpm_key> ranges_;
};

namespace http_client_detail {

inline std::string trim(const std::string& s) {
    const auto b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    return s.substr(b, s.find_last_not_of(" \t") - b + 1);
}

// "1.2.3.4", "1.2.3.4:5678", "[2001:db8::1]:443" or "2001:db8::1" as a
// canonical address, or nullopt.
inline std::optional<std::string> hop_address(std::string hop) {
    hop = trim(hop);
    if (!hop.empty() && hop.front() == '[') {
        const auto close = hop.find(']');
        if (close == std::string::npos) return std::nullopt;
        hop = hop.substr(1, close - 1);
    } else if (hop.find(':') != std::string::npos && hop.find(':') == hop.rfind(':') &&
               hop.find('.') != std::string::npos) {
        hop = hop.substr(0, hop.find(':'));  // IPv4 with a port
    }
    return addrpfx::canonical_addr(hop);
}

}  // namespace http_client_detail

// The address a logged request should be credited to. `remote` is the
// connecting address ($remote_addr), `xff` the X-Forwarded-For header as
// logged ("" or "-" when absent).
//   - remote not a trusted proxy: remote (the header is ignored);
//   - otherwise X-Forwarded-For read from the right, skipping trusted
//     proxies: the first other address is the client; if every hop is a
//     trusted proxy, the leftmost one;
//   - nullopt when a trusted proxy sent it but the line doesn't say for
//     whom (no header, or a hop that isn't an address).
inline std::optional<std::string> client_address(const std::string& remote, const std::string& xff,
                                                 const TrustedProxies& trusted) {
    if (trusted.empty() || !trusted.contains(remote)) return remote;
    const std::string header = http_client_detail::trim(xff);
    if (header.empty() || header == "-") return std::nullopt;
    std::vector<std::string> hops;
    std::size_t start = 0;
    for (;;) {
        const auto comma = header.find(',', start);
        hops.push_back(header.substr(start, comma == std::string::npos ? std::string::npos : comma - start));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    std::optional<std::string> leftmost;
    for (auto it = hops.rbegin(); it != hops.rend(); ++it) {
        auto addr = http_client_detail::hop_address(*it);
        if (!addr) return std::nullopt;
        if (!trusted.contains(*addr)) return addr;
        leftmost = addr;
    }
    return leftmost;
}

// One line of an nginx access log written with `escape=json`, e.g.
//
//   log_format json escape=json '{"time":"$time_iso8601","remote_addr":"$remote_addr",'
//       '"request":"$request","status":"$status","http_referer":"$http_referer",'
//       '"http_user_agent":"$http_user_agent","http_x_forwarded_for":"$http_x_forwarded_for"}';
//
// into the same fields the text parser gives (ip, ts, method, target,
// status, referer, user_agent, xff). Accepts the usual key spellings;
// `request_method` + `request_uri` may stand in for `request`. False if the
// line isn't a flat JSON object with an address and a request.
inline bool parse_json_access_line(const std::string& line, ParsedLine& out) {
    // A few levels at most (older Traefik nests ServiceURL), so a hostile
    // line can't make the parser recurse deeply; only top-level keys are read.
    int depth = 0;
    bool in_string = false, escaped = false;
    for (char c : line) {
        if (in_string) {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_string = false;
        } else if (c == '"') {
            in_string = true;
        } else if (c == '{' || c == '[') {
            if (++depth > 4) return false;
        } else if (c == '}' || c == ']') {
            --depth;
        }
    }
    const auto j = nlohmann::json::parse(line, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return false;

    auto text = [&j](std::initializer_list<const char*> keys) -> std::string {
        for (const char* k : keys) {
            auto it = j.find(k);
            if (it == j.end()) continue;
            if (it->is_string()) return it->get<std::string>();
            if (it->is_number_integer()) return std::to_string(it->get<long long>());
        }
        return "";
    };

    ParsedLine p;
    p.pattern_name = "json";
    // nginx's names, then Traefik's JSON access log (ClientHost, ...; its
    // headers only when kept, as request_User-Agent).
    p.fields["ip"] = text({"remote_addr", "client_ip", "client", "ip", "ClientHost"});
    p.fields["xff"] = text({"http_x_forwarded_for", "x_forwarded_for", "xff", "request_X-Forwarded-For"});
    p.fields["status"] = text({"status", "status_code", "DownstreamStatus"});
    p.fields["user_agent"] = text({"http_user_agent", "user_agent", "request_User-Agent"});
    p.fields["referer"] = text({"http_referer", "referer", "request_Referer"});
    std::string method = text({"request_method", "method", "RequestMethod"});
    std::string target = text({"request_uri", "uri", "RequestPath"});
    if (const std::string request = text({"request"}); !request.empty() && target.empty()) {
        // "GET /path?q=1 HTTP/1.1" (or HTTP/0.9's "/path")
        const auto sp1 = request.find(' ');
        if (sp1 == std::string::npos) {
            target = request;
        } else {
            if (method.empty()) method = request.substr(0, sp1);
            const auto sp2 = request.find(' ', sp1 + 1);
            target = request.substr(sp1 + 1, sp2 == std::string::npos ? std::string::npos : sp2 - sp1 - 1);
        }
    }
    p.fields["method"] = method;
    p.fields["target"] = target;
    const std::string ts = text({"time_iso8601", "time", "timestamp", "time_local", "@timestamp", "StartUTC"});
    p.fields["ts"] = ts;
    if (!ts.empty()) p.event_time_ms = evtime::parse(ts);
    if (p.fields["ip"].empty() || target.empty()) return false;
    out = std::move(p);
    return true;
}
