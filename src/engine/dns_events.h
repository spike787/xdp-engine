// SPDX-License-Identifier: MIT
#ifndef DNS_EVENTS_H
#define DNS_EVENTS_H

// DNS query log line -> dns_query event, for the live --dns-log input and
// replay-cli alike.
//
// Tunnelling tools carry data inside the names they look up, as long
// encoded labels ("mzxw6ytboi4dc...".tunnel.example), each name different,
// all under one domain the attacker controls. A normal client asks for a
// handful of such names, and even CDN names with long hash labels stay well
// below what a tunnel needs. So each query's longest label is measured and
// its registered domain worked out, and the DNS_TUNNEL rules count
// different long-label names per source and domain: many in a minute, or
// a slower stream over half an hour.

#include <algorithm>
#include <cctype>
#include <string>

#include "event.h"
#include "event_time.h"
#include "http_events.h"
#include "log_parser.h"

inline std::string dns_type_name(const std::string& t) {
    static const std::pair<const char*, const char*> numeric[] = {
        {"1", "A"}, {"2", "NS"}, {"5", "CNAME"}, {"6", "SOA"}, {"10", "NULL"}, {"12", "PTR"}, {"15", "MX"},
        {"16", "TXT"}, {"28", "AAAA"}, {"33", "SRV"}, {"65", "HTTPS"}, {"255", "ANY"}};
    for (const auto& [n, name] : numeric) {
        if (t == n) return name;
    }
    std::string up = t;
    for (auto& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return up;
}

inline std::size_t longest_label(const std::string& name) {
    std::size_t best = 0, cur = 0;
    for (char c : name) {
        if (c == '.') {
            best = std::max(best, cur);
            cur = 0;
        } else {
            cur++;
        }
    }
    return std::max(best, cur);
}

constexpr std::size_t kLongDnsLabel = 20;

// The registered domain of a name: its last two labels, or three under a
// two-part public suffix ("example.co.uk"). An approximation of the public
// suffix list, enough to put a tunnel's names under one key.
inline std::string registered_domain(const std::string& name) {
    static const char* const kTwoPart[] = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "com.au", "net.au", "org.au",
        "edu.au", "gov.au", "co.nz", "org.nz", "net.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "co.in", "net.in",
        "org.in", "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "com.mx", "co.za", "com.tr", "com.tw",
        "com.hk", "com.sg", "co.kr", "or.kr", "com.ar", "co.il", "com.my", "com.ph", "com.vn", "co.id", "com.pk",
        "com.ua", "com.pl", "com.ru", "com.es", "co.th", "com.sa", "com.eg", "com.ng", "co.ke",
    };
    std::size_t last = name.rfind('.');
    if (last == std::string::npos || last == 0) return name;
    std::size_t second = name.rfind('.', last - 1);
    if (second == std::string::npos) return name;
    const std::string two = name.substr(second + 1);
    for (const char* s : kTwoPart) {
        if (two == s) {
            if (second == 0) return name;
            std::size_t third = name.rfind('.', second - 1);
            return third == std::string::npos ? name : name.substr(third + 1);
        }
    }
    return two;
}

inline Event dns_event_from_line(const ParsedLine& p, const std::string& source, int64_t fallback_ms) {
    Event e;
    e.event_time_ms = p.event_time_ms > 0 ? p.event_time_ms : fallback_ms;
    e.ts_iso = evtime::to_iso(e.event_time_ms);
    e.source = source;
    e.type = "dns_query";
    e.src_ip = addrpfx::canonical_addr(field_or(p, "ip")).value_or(field_or(p, "ip"));
    std::string name = field_or(p, "qname");
    for (auto& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    while (!name.empty() && name.back() == '.') name.pop_back();
    e.target = name.size() > 255 ? name.substr(0, 255) : name;
    e.domain = registered_domain(e.target);
    std::size_t longest = longest_label(name);
    e.detail = dns_type_name(field_or(p, "qtype"));
    if (longest >= kLongDnsLabel) e.detail += ", long label " + std::to_string(longest);
    e.severity = p.severity;
    e.persist = false;  // one per query: feeds rules, not stored
    return e;
}

#endif  // DNS_EVENTS_H
