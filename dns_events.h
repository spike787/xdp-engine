// SPDX-License-Identifier: MIT
#ifndef DNS_EVENTS_H
#define DNS_EVENTS_H

// DNS query log line -> dns_query event, for the live --dns-log input and
// replay-cli alike.
//
// Tunnelling tools carry data inside the names they look up, as long
// encoded labels ("mzxw6ytboi4dc...".tunnel.example), each name different.
// A normal client asks for a handful of names a minute, and even CDN names
// with long hash labels stay well below what a tunnel needs. So each
// query's longest label is measured, and DNS_TUNNEL counts different
// long-label names per source per minute.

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
    std::size_t longest = longest_label(name);
    e.detail = dns_type_name(field_or(p, "qtype"));
    if (longest >= kLongDnsLabel) e.detail += ", long label " + std::to_string(longest);
    e.severity = p.severity;
    e.persist = false;  // one per query: feeds rules, not stored
    return e;
}

#endif  // DNS_EVENTS_H
