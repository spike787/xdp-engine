// SPDX-License-Identifier: MIT
#ifndef UTILS_H
#define UTILS_H

#include <string>
#include <optional>
#include <cstdint>
#include <cstring>
#include <arpa/inet.h>

inline std::optional<std::uint32_t> parse_ipv4(const std::string& text) {
    in_addr addr{};
    if (inet_pton(AF_INET, text.c_str(), &addr) != 1) return std::nullopt;
    return addr.s_addr;
}

// Dual-stack address parser + canonicalizer (docs/adr/0013-ipv6-proxy-blocking.md).
// Unlike parse_ipv4() above (which stays IPv4-only, for the kernel-map-
// keyed bouncers where that's a hard constraint - see ADR-0008's Known
// gap), this accepts either family as text and returns a canonical string
// form, so two different textual spellings of the same address (e.g. a
// decision written as "2001:DB8::1" and a socket peer reported as
// "2001:db8:0:0:0:0:0:1") compare equal as plain strings.
//
// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, RFC 4291 §2.5.5.2) is
// deliberately collapsed to its plain IPv4 form rather than kept as-is:
// a dual-stack listening socket accepting a real IPv4 connection reports
// the peer this way on many stacks, and without this collapse a decision
// recorded as plain "1.2.3.4" would never match that peer's address as
// seen by bouncer-proxy, silently failing to enforce an IPv4 block the
// moment the listener also speaks IPv6.
inline std::optional<std::string> canonicalize_ip(const std::string& text) {
    in_addr v4{};
    if (inet_pton(AF_INET, text.c_str(), &v4) == 1) {
        char buf[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, &v4, buf, sizeof buf)) return std::nullopt;
        return std::string(buf);
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
        if (IN6_IS_ADDR_V4MAPPED(&v6)) {
            in_addr embedded{};
            std::memcpy(&embedded, &v6.s6_addr[12], sizeof embedded);
            char buf[INET_ADDRSTRLEN]{};
            if (!inet_ntop(AF_INET, &embedded, buf, sizeof buf)) return std::nullopt;
            return std::string(buf);
        }
        char buf[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET6, &v6, buf, sizeof buf)) return std::nullopt;
        return std::string(buf);
    }
    return std::nullopt;
}

// True iff canonicalize_ip() would return an IPv6 form (i.e. the address
// is IPv6 and not an IPv4-mapped IPv6 address, which canonicalize_ip()
// already collapses to plain IPv4). A canonical IPv4 address never
// contains ':'; every canonical IPv6 form this project ever produces
// does, so this is exact for canonicalize_ip()'s own output - not a
// general-purpose IPv6-literal sniffer for arbitrary text.
inline bool is_canonical_ipv6(const std::string& canonical) {
    return canonical.find(':') != std::string::npos;
}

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
