// SPDX-License-Identifier: MIT
// scope.h - ports as text ("tcp/22", "udp/53", "tcp/8000-8100"), for port
// blocks and slow-downs (scoped decisions) and the port filter.
#pragma once

#include <netinet/in.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace scope {

struct Port {
    std::uint8_t proto = IPPROTO_TCP;  // IPPROTO_TCP or IPPROTO_UDP
    std::uint16_t port = 0;
    bool operator==(const Port& o) const { return proto == o.proto && port == o.port; }
    bool operator<(const Port& o) const { return proto != o.proto ? proto < o.proto : port < o.port; }
};

// A port range, both ends included.
struct PortRange {
    std::uint8_t proto = IPPROTO_TCP;
    std::uint16_t first = 0, last = 0;
};

inline const char* proto_name(std::uint8_t p) { return p == IPPROTO_UDP ? "udp" : "tcp"; }

// "tcp/22", "udp/53", "tcp/8000-8100" (ranges only if allow_range). A bare
// number is TCP. Ports 1 to 65535.
inline std::optional<PortRange> parse_one(std::string s, bool allow_range, std::string* why = nullptr) {
    auto fail = [&](const std::string& w) -> std::optional<PortRange> {
        if (why) *why = w;
        return std::nullopt;
    };
    s.erase(0, s.find_first_not_of(" \t"));
    s.erase(s.find_last_not_of(" \t") + 1);
    PortRange r;
    const auto slash = s.find('/');
    if (slash != std::string::npos) {
        std::string p = s.substr(0, slash);
        std::transform(p.begin(), p.end(), p.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (p == "tcp") r.proto = IPPROTO_TCP;
        else if (p == "udp") r.proto = IPPROTO_UDP;
        else return fail("\"" + s + "\": the protocol is tcp or udp");
        s = s.substr(slash + 1);
    }
    auto number = [](const std::string& t) -> long {
        if (t.empty() || t.size() > 5 || t.find_first_not_of("0123456789") != std::string::npos) return -1;
        return std::stol(t);
    };
    const auto dash = s.find('-');
    long a = number(dash == std::string::npos ? s : s.substr(0, dash));
    long b = dash == std::string::npos ? a : number(s.substr(dash + 1));
    if (dash != std::string::npos && !allow_range) return fail("\"" + s + "\": one port, not a range");
    if (a < 1 || a > 65535 || b < 1 || b > 65535 || b < a) return fail("\"" + s + "\": not a port (1 to 65535)");
    r.first = static_cast<std::uint16_t>(a);
    r.last = static_cast<std::uint16_t>(b);
    return r;
}

// "tcp/22,tcp/2222" -> ports, sorted, no repeats. Empty text: no ports.
inline std::optional<std::vector<Port>> parse_ports(const std::string& text, std::string* why = nullptr) {
    std::vector<Port> out;
    std::size_t a = 0;
    while (a < text.size()) {
        std::size_t b = text.find(',', a);
        if (b == std::string::npos) b = text.size();
        const std::string one = text.substr(a, b - a);
        a = b + 1;
        if (one.find_first_not_of(" \t") == std::string::npos) continue;
        auto r = parse_one(one, false, why);
        if (!r) return std::nullopt;
        out.push_back({r->proto, r->first});
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

inline std::string format_ports(const std::vector<Port>& ports) {
    std::string out;
    for (const auto& p : ports) {
        if (!out.empty()) out += ",";
        out += std::string(proto_name(p.proto)) + "/" + std::to_string(p.port);
    }
    return out;
}

// The two kinds of scoped decision.
constexpr const char* kBlockPorts = "block_ports";  // drop packets to these ports
constexpr const char* kThrottle = "throttle";       // at most `rate` packets a second (to these ports, or all)
constexpr const char* kUnscope = "unscope";         // ends either
constexpr std::size_t kMaxPorts = 8;                // SCOPE_MAX_PORTS (common.h)

}  // namespace scope
