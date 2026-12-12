// SPDX-License-Identifier: MIT
#ifndef UTILS_H
#define UTILS_H

#include <string>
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

#endif
