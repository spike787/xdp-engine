// SPDX-License-Identifier: MIT
// port_filter.h - the port filter's settings (/etc/xdp-engine/filter.yaml)
// and what bouncer-xdp writes into the kernel for them (common.h:
// port_filter, port_sources, limits[LIMIT_FILTER]).
//
//   mode: test            # off, test (count what would be dropped) or on
//   open: [tcp/22, tcp/80, tcp/443, udp/51820, tcp/8000-8100]
//   only_from:
//     tcp/5432: [10.0.0.0/8, 2001:db8::/32]
//
// With the filter on, a new connection (TCP SYN, or UDP to a port below
// the UDP line) to a port that is neither open nor only_from (from one of
// its sources) is dropped. Replies to this host's own connections,
// ICMP and other protocols, and allowlisted sources always pass. The DHCP
// client ports (udp/68, udp/546) are always open.
#pragma once

#include <bpf/bpf.h>
#include <sys/stat.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

#include <yaml-cpp/yaml.h>

#include "addr_prefix.h"
#include "common.h"
#include "scope.h"

namespace portfilter {

struct Config {
    std::uint32_t mode = FILTER_OFF;
    std::vector<scope::PortRange> open;
    // port -> sources (one port per entry; ranges are spread out)
    std::map<scope::Port, std::vector<lpm_key>> only_from;
};

inline const char* mode_name(std::uint32_t m) { return m == FILTER_ON ? "on" : m == FILTER_TEST ? "test" : "off"; }

// The settings in `text`; nullopt with `error` saying what is wrong.
inline std::optional<Config> parse(const std::string& text, std::string& error) {
    Config c;
    YAML::Node root;
    try {
        root = YAML::Load(text);
    } catch (const YAML::Exception& e) {
        error = e.what();
        return std::nullopt;
    }
    if (root.IsNull()) return c;
    if (!root.IsMap()) {
        error = "expected mode:, open: and only_from:";
        return std::nullopt;
    }
    try {
        for (const auto& kv : root) {
            const std::string k = kv.first.as<std::string>();
            if (k != "mode" && k != "open" && k != "only_from") {
                error = "unknown key " + k + " (mode, open, only_from)";
                return std::nullopt;
            }
        }
        if (root["mode"]) {
            const std::string m = root["mode"].as<std::string>();
            if (m == "off" || m == "false") c.mode = FILTER_OFF;
            else if (m == "on" || m == "true") c.mode = FILTER_ON;
            else if (m == "test") c.mode = FILTER_TEST;
            else {
                error = "mode is off, test or on, not " + m;
                return std::nullopt;
            }
        }
        if (root["open"]) {
            if (!root["open"].IsSequence()) {
                error = "open: a list of ports (tcp/22, udp/53, tcp/8000-8100)";
                return std::nullopt;
            }
            for (const auto& n : root["open"]) {
                std::string why;
                auto r = scope::parse_one(n.as<std::string>(), true, &why);
                if (!r) {
                    error = "open: " + why;
                    return std::nullopt;
                }
                c.open.push_back(*r);
            }
        }
        if (root["only_from"]) {
            if (!root["only_from"].IsMap()) {
                error = "only_from: port: [sources], e.g. tcp/5432: [10.0.0.0/8]";
                return std::nullopt;
            }
            for (const auto& kv : root["only_from"]) {
                const std::string ptext = kv.first.as<std::string>();
                std::string why;
                auto r = scope::parse_one(ptext, true, &why);
                if (!r) {
                    error = "only_from: " + why;
                    return std::nullopt;
                }
                if (static_cast<int>(r->last) - r->first > 1023) {
                    error = "only_from: " + ptext + ": at most 1024 ports in a range";
                    return std::nullopt;
                }
                std::vector<lpm_key> sources;
                const auto list = kv.second.IsSequence() ? kv.second.as<std::vector<std::string>>()
                                                         : std::vector<std::string>{kv.second.as<std::string>()};
                for (const auto& s : list) {
                    auto key = addrpfx::parse(s);
                    if (!key) {
                        error = "only_from " + ptext + ": not an address or range: " + s;
                        return std::nullopt;
                    }
                    sources.push_back(*key);
                }
                if (sources.empty()) {
                    error = "only_from " + ptext + ": no sources (to close the port, leave it out)";
                    return std::nullopt;
                }
                for (unsigned p = r->first; p <= r->last; p++) {
                    auto& v = c.only_from[{r->proto, static_cast<std::uint16_t>(p)}];
                    v.insert(v.end(), sources.begin(), sources.end());
                }
            }
        }
    } catch (const YAML::Exception& e) {
        error = e.what();
        return std::nullopt;
    }
    for (const auto& [p, src] : c.only_from) {
        for (const auto& r : c.open) {
            if (r.proto == p.proto && p.port >= r.first && p.port <= r.last) {
                error = std::string(scope::proto_name(p.proto)) + "/" + std::to_string(p.port) +
                        " is both open and only_from: pick one";
                return std::nullopt;
            }
        }
    }
    if (c.only_from.size() > 4096) {
        error = "only_from: at most 4096 ports";
        return std::nullopt;
    }
    return c;
}

// Whether the filter lets anyone open a connection to `p` (open), some
// sources (only_from), or no one.
enum class Reach { Open, Some, Closed };
inline Reach reach(const Config& c, const scope::Port& p) {
    if ((p.proto == IPPROTO_UDP && (p.port == 68 || p.port == 546)) && !c.only_from.count(p)) return Reach::Open;
    for (const auto& r : c.open) {
        if (r.proto == p.proto && p.port >= r.first && p.port <= r.last) return Reach::Open;
    }
    return c.only_from.count(p) ? Reach::Some : Reach::Closed;
}

// The port_filter map's words: two bits per port, PORT_FILTER_ENTRIES.
inline std::vector<std::uint64_t> words(const Config& c) {
    std::vector<std::uint64_t> w(PORT_FILTER_ENTRIES, 0);
    auto set = [&w](std::uint8_t proto, unsigned port, std::uint64_t state) {
        const unsigned bit = (proto == IPPROTO_UDP ? 65536u : 0u) + port;
        w[bit >> 5] &= ~(3ULL << ((bit & 31) * 2));
        w[bit >> 5] |= state << ((bit & 31) * 2);
    };
    for (const auto& r : c.open) {
        for (unsigned p = r.first; p <= r.last; p++) set(r.proto, p, PORT_OPEN);
    }
    set(IPPROTO_UDP, 68, PORT_OPEN);
    set(IPPROTO_UDP, 546, PORT_OPEN);
    for (const auto& [p, src] : c.only_from) set(p.proto, p.port, PORT_SOURCES);
    return w;
}

inline std::vector<port_src_key> source_keys(const Config& c) {
    std::vector<port_src_key> out;
    for (const auto& [p, srcs] : c.only_from) {
        for (const auto& s : srcs) {
            port_src_key k{};
            k.prefixlen = 32 + s.prefixlen;
            k.proto = p.proto;
            k.port = htons(p.port);
            std::memcpy(k.addr, s.addr, sizeof k.addr);
            out.push_back(k);
        }
    }
    return out;
}

// --- what listens here ---------------------------------------------------

// A socket waiting for connections from outside: TCP in LISTEN, or a bound
// UDP socket, on an address other than loopback.
struct Listener {
    scope::Port port;
    bool operator<(const Listener& o) const { return port < o.port; }
};

// From /proc/net/{tcp,tcp6,udp,udp6} under `proc_root`. UDP ports at or
// above `udp_line` are left out: replies come there, and the filter never
// looks at them.
inline std::vector<Listener> listeners(const std::string& proc_root = "/proc", unsigned udp_line = 32768) {
    std::set<Listener> out;
    for (const auto& [file, proto, v6] : {std::tuple{"tcp", IPPROTO_TCP, false}, std::tuple{"tcp6", IPPROTO_TCP, true},
                                          std::tuple{"udp", IPPROTO_UDP, false}, std::tuple{"udp6", IPPROTO_UDP, true}}) {
        std::ifstream in(proc_root + "/net/" + file);
        std::string line;
        std::getline(in, line);  // header
        while (std::getline(in, line)) {
            std::istringstream ss(line);
            std::string sl, local, remote, state;
            ss >> sl >> local >> remote >> state;
            const auto colon = local.find(':');
            if (colon == std::string::npos) continue;
            const std::string addr = local.substr(0, colon);
            const unsigned port = static_cast<unsigned>(std::strtoul(local.substr(colon + 1).c_str(), nullptr, 16));
            if (proto == IPPROTO_TCP && state != "0A") continue;  // LISTEN
            if (proto == IPPROTO_UDP && (state != "07" || port >= udp_line)) continue;
            if (port == 0) continue;
            // Loopback: 127.x (little-endian hex ends in 7F), ::1
            if (!v6 && addr.size() == 8 && addr.substr(6) == "7F") continue;
            if (v6 && addr == "00000000000000000000000001000000") continue;
            if (v6 && addr.size() == 32 && addr.substr(0, 24) == "0000000000000000FFFF0000" &&
                addr.substr(30) == "7F") {
                continue;
            }
            out.insert({{static_cast<std::uint8_t>(proto), static_cast<std::uint16_t>(port)}});
        }
    }
    return {out.begin(), out.end()};
}

// Ports something listens on that the filter would close to everyone.
inline std::vector<scope::Port> closed_listeners(const Config& c, const std::vector<Listener>& l) {
    std::vector<scope::Port> out;
    for (const auto& x : l) {
        if (reach(c, x.port) == Reach::Closed) out.push_back(x.port);
    }
    return out;
}

// A starting filter.yaml in test mode: everything that listens here open.
inline std::string suggest(const std::vector<Listener>& l) {
    std::string out =
        "# The port filter (bouncer-xdp): which ports new connections may reach.\n"
        "# mode: off, test (count what would be dropped, drop nothing) or on.\n"
        "# Replies to this host's own connections, ICMP, allowlisted addresses and\n"
        "# the DHCP client ports always pass. Check with: xdp-engine filter\n"
        "mode: test\n"
        "# Ports anyone may connect to (tcp/22, udp/51820, tcp/8000-8100).\n"
        "# Written from what listens on this host now:\n"
        "open:\n";
    if (l.empty()) out += "  []\n";
    for (const auto& x : l) out += "  - " + std::string(scope::proto_name(x.port.proto)) + "/" + std::to_string(x.port.port) + "\n";
    out += "# Ports only some addresses may connect to (move a port here from open:):\n"
           "# only_from:\n"
           "#   tcp/22: [192.168.1.0/24, 2001:db8::/32]\n";
    return out;
}

// --- the kernel ------------------------------------------------------------

struct Maps {
    int filter = -1, sources = -1, limits = -1;
};

// Writes `c` into the kernel. The mode is turned off first when going off
// and set last otherwise, and new sources go in before old ones leave, so
// nothing that stays allowed is dropped while it changes.
inline std::string apply(const Maps& m, const Config& c) {
    if (m.filter < 0 || m.sources < 0 || m.limits < 0) return "the filter's maps are missing";
    __u32 idx = LIMIT_FILTER;
    if (c.mode == FILTER_OFF) {
        __u32 off = FILTER_OFF;
        bpf_map_update_elem(m.limits, &idx, &off, BPF_ANY);
    }
    const auto w = words(c);
    for (__u32 i = 0; i < PORT_FILTER_ENTRIES; i++) {
        std::uint64_t old = 0;
        bpf_map_lookup_elem(m.filter, &i, &old);
        if (old != w[i] && bpf_map_update_elem(m.filter, &i, &w[i], BPF_ANY) != 0) {
            return std::string("port_filter: ") + std::strerror(errno);
        }
    }
    const auto keys = source_keys(c);
    std::uint8_t one = 1;
    for (const auto& k : keys) {
        if (bpf_map_update_elem(m.sources, &k, &one, BPF_ANY) != 0) {
            return std::string("port_sources: ") + std::strerror(errno);
        }
    }
    auto same_key = [](const port_src_key& a, const port_src_key& b) { return std::memcmp(&a, &b, sizeof a) == 0; };
    std::vector<port_src_key> stale;
    port_src_key key{}, next{};
    bool have = false;
    while (bpf_map_get_next_key(m.sources, have ? &key : nullptr, &next) == 0) {
        if (std::none_of(keys.begin(), keys.end(), [&](const port_src_key& k) { return same_key(k, next); })) {
            stale.push_back(next);
        }
        key = next;
        have = true;
    }
    for (const auto& k : stale) bpf_map_delete_elem(m.sources, &k);
    if (c.mode != FILTER_OFF) {
        __u32 mode = c.mode;
        bpf_map_update_elem(m.limits, &idx, &mode, BPF_ANY);
    }
    return "";
}

// A file's identity and age, to notice when it changes.
inline std::string stamp(const std::string& path) {
    struct stat st{};
    if (stat(path.c_str(), &st) != 0) return "missing";
    return std::to_string(st.st_ino) + ":" + std::to_string(st.st_size) + ":" + std::to_string(st.st_mtim.tv_sec) +
           "." + std::to_string(st.st_mtim.tv_nsec);
}

inline std::optional<Config> load(const std::string& path, std::string& error) {
    std::ifstream in(path);
    if (!in) return Config{};  // no file: off
    std::stringstream ss;
    ss << in.rdbuf();
    auto c = parse(ss.str(), error);
    if (!c) error = path + ": " + error;
    return c;
}

}  // namespace portfilter
