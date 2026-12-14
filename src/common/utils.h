// SPDX-License-Identifier: MIT
#ifndef UTILS_H
#define UTILS_H

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>
#include <arpa/inet.h>

// True for an address that only accepts connections from this host:
// anything in 127.0.0.0/8, ::1, or the name "localhost". Used to decide
// whether a listener (local-api) is exposed beyond the machine, and so
// whether running it without authentication is acceptable.
inline bool is_loopback_bind_address(const std::string& addr) {
    if (addr == "localhost") return true;
    in_addr v4{};
    if (inet_pton(AF_INET, addr.c_str(), &v4) == 1) return (ntohl(v4.s_addr) >> 24) == 127;
    in6_addr v6{};
    if (inet_pton(AF_INET6, addr.c_str(), &v6) == 1) return IN6_IS_ADDR_LOOPBACK(&v6);
    return false;
}

// A Host header (name or address, maybe with a port; IPv6 in brackets)
// names a host in `allowed` (case ignored), or any 127.0.0.0/8 address.
// No Host header (an HTTP/1.0 client) is allowed: a browser always sends one.
inline bool host_header_allowed(const std::string& header, const std::vector<std::string>& allowed) {
    if (header.empty()) return true;
    std::string h = header;
    if (h.front() == '[') {
        auto close = h.find(']');
        if (close == std::string::npos) return false;
        h = h.substr(1, close - 1);
    } else if (auto colon = h.find(':'); colon != std::string::npos) {
        h = h.substr(0, colon);
    }
    std::transform(h.begin(), h.end(), h.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    while (!h.empty() && h.back() == '.') h.pop_back();
    if (h != "localhost" && is_loopback_bind_address(h)) return true;
    for (auto a : allowed) {
        std::transform(a.begin(), a.end(), a.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (h == a) return true;
    }
    return false;
}

#endif
