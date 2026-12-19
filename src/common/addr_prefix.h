// SPDX-License-Identifier: MIT
#ifndef ADDR_PREFIX_H
#define ADDR_PREFIX_H

// Addresses and ranges as the XDP program's maps hold them (common.h):
// 16 bytes, IPv4 as ::ffff:a.b.c.d, ranges as LPM-trie prefixes. Used by
// bouncer-xdp, the engine and the tests to go between text
// ("203.0.113.9", "203.0.113.0/24", "2001:db8::1", "2001:db8::/64") and
// kernel keys, and back to one canonical text form.

#include <arpa/inet.h>
#include <linux/types.h>

#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

#include "common.h"

namespace addrpfx {

inline addr16 from_ipv4(std::uint32_t be_addr) {
    addr16 a{};
    a.w[2] = htonl(0x0000ffffu);
    a.w[3] = be_addr;
    return a;
}

inline bool is_v4_mapped(const addr16& a) {
    return a.w[0] == 0 && a.w[1] == 0 && a.w[2] == htonl(0x0000ffffu);
}

// Zero every bit after the first `bits`.
inline void mask(addr16& a, unsigned bits) {
    auto* b = reinterpret_cast<unsigned char*>(a.w);
    for (unsigned i = 0; i < 16; i++) {
        unsigned keep = bits >= (i + 1) * 8 ? 8 : (bits > i * 8 ? bits - i * 8 : 0);
        b[i] &= static_cast<unsigned char>(keep == 0 ? 0 : (0xFF << (8 - keep)));
    }
}

// "a.b.c.d", "a.b.c.d/n" (0-32), an IPv6 address, or "v6/n" (0-128).
// The address part is masked to the prefix, so "10.1.2.3/24" means
// 10.1.2.0/24.

inline std::optional<lpm_key> parse(const std::string& text) {
    std::string addr = text;
    int plen = -1;
    auto slash = text.find('/');
    if (slash != std::string::npos) {
        addr = text.substr(0, slash);
        std::string n = text.substr(slash + 1);
        if (n.empty() || n.size() > 3 || n.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
        plen = std::stoi(n);
    }
    lpm_key k{};
    in_addr v4{};
    in6_addr v6{};
    addr16 a{};
    if (inet_pton(AF_INET, addr.c_str(), &v4) == 1) {
        if (plen > 32) return std::nullopt;
        a = from_ipv4(v4.s_addr);
        k.prefixlen = 96 + static_cast<unsigned>(plen < 0 ? 32 : plen);
    } else if (inet_pton(AF_INET6, addr.c_str(), &v6) == 1) {
        if (plen > 128) return std::nullopt;
        std::memcpy(a.w, v6.s6_addr, 16);
        k.prefixlen = static_cast<unsigned>(plen < 0 ? 128 : plen);
    } else {
        return std::nullopt;
    }
    mask(a, k.prefixlen);
    std::memcpy(k.addr, a.w, 16);
    return k;
}

// Prefix length within its own family: 0-32 for IPv4, 0-128 for IPv6.
inline unsigned family_prefixlen(const lpm_key& k) {
    addr16 a{};
    std::memcpy(a.w, k.addr, 16);
    return (k.prefixlen >= 96 && is_v4_mapped(a)) ? k.prefixlen - 96 : k.prefixlen;
}
inline bool is_v4(const lpm_key& k) {
    addr16 a{};
    std::memcpy(a.w, k.addr, 16);
    return k.prefixlen >= 96 && is_v4_mapped(a);
}

// Shorter prefixes than these (wider than a /16 of IPv4, a /32 of IPv6)
// cover so many people that blocking or allowing one is almost always a
// mistake or an attack: the bouncers refuse such blocks by default, and
// the engine's console asks for "force".
inline constexpr unsigned kMinPrefix4 = 16;
inline constexpr unsigned kDefaultIpv6SourcePrefix = 64;
inline constexpr unsigned kMinPrefix6 = 32;
inline bool broader_than(const lpm_key& k, unsigned min4 = kMinPrefix4, unsigned min6 = kMinPrefix6) {
    return family_prefixlen(k) < (is_v4(k) ? min4 : min6);
}

// Canonical text: "203.0.113.9", "203.0.113.0/24", "2001:db8::1",
// "2001:db8::/64". IPv4-mapped forms print as plain IPv4.
inline std::string format(const lpm_key& k) {
    addr16 a{};
    std::memcpy(a.w, k.addr, 16);
    char buf[INET6_ADDRSTRLEN]{};
    if (is_v4_mapped(a) && k.prefixlen >= 96) {
        in_addr v4{};
        v4.s_addr = a.w[3];
        inet_ntop(AF_INET, &v4, buf, sizeof buf);
        return k.prefixlen == 128 ? std::string(buf) : std::string(buf) + "/" + std::to_string(k.prefixlen - 96);
    }
    inet_ntop(AF_INET6, a.w, buf, sizeof buf);
    return k.prefixlen == 128 ? std::string(buf) : std::string(buf) + "/" + std::to_string(k.prefixlen);
}

// An address from the kernel (drop_event, surge counters) as text. With
// `prefix64`, it is an IPv6 /64.
inline std::string format_addr(const addr16& a, bool prefix64 = false) {
    lpm_key k{};
    k.prefixlen = prefix64 && !is_v4_mapped(a) ? 64 : 128;
    std::memcpy(k.addr, a.w, 16);
    return format(k);
}

// A single address (no range) in canonical text, or nullopt: what an
// event's source must be. "::ffff:1.2.3.4" and "1.2.3.4" both give
// "1.2.3.4", so the same client is one key whichever way it was logged.
inline std::optional<std::string> canonical_addr(const std::string& text) {
    if (text.find('/') != std::string::npos) return std::nullopt;
    auto k = parse(text);
    if (!k) return std::nullopt;
    return format(*k);
}

// Does range `outer` contain address or range `inner`?
inline bool contains(const lpm_key& outer, const lpm_key& inner) {
    if (inner.prefixlen < outer.prefixlen) return false;
    addr16 a{}, b{};
    std::memcpy(a.w, outer.addr, 16);
    std::memcpy(b.w, inner.addr, 16);
    mask(b, outer.prefixlen);
    return std::memcmp(a.w, b.w, 16) == 0;
}

// Canonical text for anything parse() accepts, or nullopt.
inline std::optional<std::string> canonical(const std::string& text) {
    auto k = parse(text);
    if (!k) return std::nullopt;
    return format(*k);
}

// Who a source is, for counting and blocking: an IPv4 address as itself,
// an IPv6 address as the /`v6_prefix` it lies in (a host can pick any
// address in its /64), a range as itself. Text that isn't an address is
// returned unchanged.
inline std::string source_identity(const std::string& text, unsigned v6_prefix = kDefaultIpv6SourcePrefix) {
    auto k = parse(text);
    if (!k) return text;
    if (!is_v4(*k) && k->prefixlen > v6_prefix) {
        addr16 a{};
        std::memcpy(a.w, k->addr, 16);
        mask(a, v6_prefix);
        std::memcpy(k->addr, a.w, 16);
        k->prefixlen = v6_prefix;
    }
    return format(*k);
}

// The /24 (IPv4) or /48 (IPv6, one site's allocation) an address or range
// falls in, as canonical text; a wider range is its own. Empty if `text`
// isn't an address.
inline std::string neighbourhood(const lpm_key& k) {
    addr16 a{};
    std::memcpy(a.w, k.addr, 16);
    const unsigned bits = is_v4_mapped(a) && k.prefixlen >= 96 ? 96 + 24 : 48;
    lpm_key n = k;
    if (n.prefixlen > bits) n.prefixlen = bits;
    mask(a, n.prefixlen);
    std::memcpy(n.addr, a.w, 16);
    return format(n);
}
inline std::string neighbourhood(const std::string& text) {
    auto k = parse(text);
    return k ? neighbourhood(*k) : std::string{};
}

}  // namespace addrpfx

#endif  // ADDR_PREFIX_H
