// SPDX-License-Identifier: MIT
// lists.h - blocklists from outside (Spamhaus DROP, FireHOL level 1, or
// your own) and the provider database (which network, an "AS", each
// address belongs to): what they are, which are on, reading them and
// making them safe to block.
//
// Which are on is /etc/xdp-engine/lists.yaml (written by
// `sudo xdp-engine list on NAME`; not shipped):
//
//   lists:
//     - spamhaus-drop
//     - firehol-level1
//     - mine: https://example.com/bad.txt   # your own, by URL or file
//     - office: /etc/xdp-engine/bad.txt
//   providers: iptoasn                      # or off
//
// The files are downloaded once a day into the state folder
// (list_manager.h); everything is then local: no lookups go out.
//
// Before a list is blocked, entries that could be your own network or
// aren't on the internet (private, loopback, link-local, carrier NAT,
// multicast, ...), entries overlapping the allowlist or the never-block
// list, and absurdly wide ones are taken out; entries wider than the
// bouncers accept (/16, /32) are split into pieces they do.
#pragma once

#include <arpa/inet.h>
#include <sys/stat.h>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>
#include <yaml-cpp/yaml.h>

#include "addr_prefix.h"
#include "paths.h"

namespace lists {

struct Source {
    std::string name;
    std::string description;
    std::string url;     // https://... (http:// only to this host), or an absolute file path
    std::string credit;  // who makes it, shown with it
    int every_hours = 24;
    bool builtin = false;
    bool is_file() const { return !url.empty() && url.front() == '/'; }
};

// The lists the engine knows by name.
inline const std::vector<Source>& catalog() {
    static const std::vector<Source> c{
        {"spamhaus-drop", "Spamhaus DROP: networks hijacked or run by spam and cybercrime operations (IPv4)",
         "https://www.spamhaus.org/drop/drop_v4.json", "The Spamhaus Project, spamhaus.org", 24, true},
        {"spamhaus-drop-v6", "Spamhaus DROPv6: the same for IPv6", "https://www.spamhaus.org/drop/drop_v6.json",
         "The Spamhaus Project, spamhaus.org", 24, true},
        {"firehol-level1",
         "FireHOL level 1: Spamhaus DROP, DShield's top attacking networks, Feodo botnet servers (and bogons, "
         "which are taken out)",
         "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
         "FireHOL, iplists.firehol.org, and its sources", 24, true},
    };
    return c;
}

// The provider databases the engine knows.
inline const std::vector<Source>& provider_catalog() {
    static const std::vector<Source> c{
        {"iptoasn", "IPtoASN: which network (AS) announces each IPv4 and IPv6 address, from BGP tables",
         "https://iptoasn.com/data/ip2asn-combined.tsv.gz", "IPtoASN, iptoasn.com (public domain, PDDL)", 24, true},
    };
    return c;
}

inline std::optional<Source> find(const std::vector<Source>& in, const std::string& name) {
    for (const auto& s : in) {
        if (s.name == name) return s;
    }
    return std::nullopt;
}

inline bool valid_name(const std::string& n) {
    return !n.empty() && n.size() <= 40 &&
           n.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_") == std::string::npos;
}

// https://..., or http:// to this host only (tests, a local mirror).
inline bool valid_url(const std::string& u) {
    if (u.rfind("https://", 0) == 0) return u.size() > 8;
    for (const char* local : {"http://127.0.0.1", "http://localhost", "http://[::1]"}) {
        const std::string l = local;
        if (u.rfind(l, 0) == 0 && (u.size() == l.size() || u[l.size()] == ':' || u[l.size()] == '/')) return true;
    }
    return false;
}

struct Config {
    std::vector<Source> lists;
    std::optional<Source> provider;
};

// lists.yaml; an empty Config when it doesn't exist. Throws on mistakes.
inline Config load_config(const std::string& path = paths::config("lists.yaml")) {
    Config c;
    struct stat st{};
    if (stat(path.c_str(), &st) != 0) return c;
    YAML::Node y;
    try {
        y = YAML::LoadFile(path);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    if (!y || y.IsNull()) return c;
    if (!y.IsMap()) throw std::runtime_error(path + ": expected lists: and providers:");
    for (const auto& kv : y) {
        const std::string k = kv.first.as<std::string>();
        if (k != "lists" && k != "providers") throw std::runtime_error(path + ": unknown key " + k);
    }
    std::set<std::string> seen;
    if (y["lists"] && !y["lists"].IsNull()) {
        if (!y["lists"].IsSequence()) throw std::runtime_error(path + ": lists must be a list");
        for (const auto& item : y["lists"]) {
            Source s;
            if (item.IsScalar()) {
                const std::string name = item.as<std::string>();
                auto known = find(catalog(), name);
                if (!known) throw std::runtime_error(path + ": no list named " + name + " (xdp-engine list)");
                s = *known;
            } else if (item.IsMap() && item.size() == 1) {
                s.name = item.begin()->first.as<std::string>();
                s.url = item.begin()->second.as<std::string>();
                if (auto known = find(catalog(), s.name)) {
                    s.description = known->description;
                    s.credit = known->credit;
                } else {
                    s.description = "your list";
                }
                if (!s.is_file() && !valid_url(s.url)) {
                    throw std::runtime_error(path + ": " + s.name + ": " + s.url +
                                             " must be https://... or a full file path");
                }
            } else {
                throw std::runtime_error(path + ": each list is NAME or NAME: URL-OR-FILE");
            }
            if (!valid_name(s.name)) {
                throw std::runtime_error(path + ": list names are lower-case letters, digits, - and _: " + s.name);
            }
            if (!seen.insert(s.name).second) throw std::runtime_error(path + ": " + s.name + " is listed twice");
            c.lists.push_back(s);
        }
    }
    if (y["providers"] && !y["providers"].IsNull()) {
        const std::string p = y["providers"].as<std::string>();
        if (p != "off") {
            auto known = find(provider_catalog(), p);
            if (known) {
                c.provider = *known;
            } else if (p.front() == '/') {
                c.provider = Source{"providers", "your provider database", p, "", 24, false};
            } else {
                throw std::runtime_error(path + ": providers is iptoasn, a full file path, or off");
            }
        }
    }
    return c;
}

// --- reading -------------------------------------------------------------

struct Parsed {
    std::vector<lpm_key> entries;
    std::size_t bad = 0;  // lines that weren't an address or range
};

// One address or range per line, whatever the feed's format: plain lists
// and FireHOL netsets ("1.2.3.0/24", "#" comments), Spamhaus' older text
// ("1.2.3.0/24 ; SBL123") and its JSON lines ({"cidr":"1.2.3.0/24",...},
// with a metadata line that has no cidr).
inline Parsed parse_feed(const std::string& text) {
    Parsed out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string::npos) continue;
        line = line.substr(first);
        if (line[0] == '#' || line[0] == ';') continue;
        std::string token;
        if (line[0] == '{') {
            try {
                const auto j = nlohmann::json::parse(line);
                if (!j.contains("cidr")) continue;  // the metadata line
                token = j["cidr"].get<std::string>();
            } catch (const std::exception&) {
                out.bad++;
                continue;
            }
        } else {
            token = line.substr(0, line.find_first_of(" \t;#,"));
        }
        if (auto k = addrpfx::parse(token)) {
            out.entries.push_back(*k);
        } else {
            out.bad++;
        }
    }
    return out;
}

// --- making a list safe to block --------------------------------------------

// Ranges that could be this host's own network, or aren't on the internet.
inline const std::vector<lpm_key>& reserved() {
    static const std::vector<lpm_key> r = [] {
        std::vector<lpm_key> v;
        for (const char* t : {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                              "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4",
                              "240.0.0.0/4", "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "fc00::/7",
                              "fe80::/10", "ff00::/8"}) {
            v.push_back(*addrpfx::parse(t));
        }
        return v;
    }();
    return r;
}

inline bool overlaps(const lpm_key& a, const lpm_key& b) {
    return addrpfx::is_v4(a) == addrpfx::is_v4(b) && (addrpfx::contains(a, b) || addrpfx::contains(b, a));
}

// The widest a list entry may be (a /8 of IPv4, a /24 of IPv6: anything
// wider is a mistake in the list), and the widest piece the bouncers take.
inline constexpr unsigned kWidest4 = 8, kWidest6 = 24;

struct Cleaned {
    std::vector<std::string> kept;  // canonical, sorted, no duplicates
    std::size_t reserved = 0, protected_ = 0, too_wide = 0, split = 0;
    std::vector<std::string> protected_examples;  // a few, for the log
};

// `is_protected` says whether an entry overlaps the allowlist or the
// never-block list (and returns what it overlaps, for the log).
inline Cleaned clean(const std::vector<lpm_key>& in,
                     const std::function<std::optional<std::string>(const std::string&)>& is_protected,
                     unsigned min4 = addrpfx::kMinPrefix4, unsigned min6 = addrpfx::kMinPrefix6) {
    Cleaned out;
    std::set<std::string> kept;
    for (const auto& k : in) {
        const bool v4 = addrpfx::is_v4(k);
        const unsigned len = addrpfx::family_prefixlen(k);
        if (std::any_of(reserved().begin(), reserved().end(), [&](const lpm_key& r) { return overlaps(k, r); })) {
            out.reserved++;
            continue;
        }
        if (len < (v4 ? kWidest4 : kWidest6)) {
            out.too_wide++;
            continue;
        }
        const std::string text = addrpfx::format(k);
        if (is_protected) {
            if (auto what = is_protected(text)) {
                out.protected_++;
                if (out.protected_examples.size() < 5) out.protected_examples.push_back(text + " (" + *what + ")");
                continue;
            }
        }
        const unsigned want = v4 ? min4 : min6;
        if (len >= want) {
            kept.insert(text);
            continue;
        }
        // Split into /want pieces: at most 2^(want - widest) of them.
        out.split++;
        const unsigned extra = want - len;
        const std::uint64_t pieces = std::uint64_t(1) << extra;
        for (std::uint64_t i = 0; i < pieces; i++) {
            lpm_key p = k;
            p.prefixlen = k.prefixlen + extra;
            // Set the `extra` bits after the original prefix to i.
            for (unsigned b = 0; b < extra; b++) {
                const unsigned bit = k.prefixlen + b;  // 0 = most significant bit of the 128
                const unsigned word = bit / 32, off = 31 - bit % 32;
                std::uint32_t w = ntohl(p.addr[word]);
                if ((i >> (extra - 1 - b)) & 1) w |= (1u << off);
                else w &= ~(1u << off);
                p.addr[word] = htonl(w);
            }
            kept.insert(addrpfx::format(p));
        }
    }
    out.kept.assign(kept.begin(), kept.end());
    return out;
}

// --- looking an address up ------------------------------------------------------

// Every entry of every list on, to say which list an address is on.
class Index {
public:
    void add(const std::string& list, const std::vector<std::string>& entries) {
        for (const auto& e : entries) {
            if (auto k = addrpfx::parse(e)) items_.push_back({*k, list});
        }
    }
    // "spamhaus-drop (192.0.2.0/24)", or "".
    std::string find(const std::string& addr) const {
        auto k = addrpfx::parse(addr);
        if (!k) return "";
        for (const auto& [range, list] : items_) {
            if (addrpfx::contains(range, *k)) return list + " (" + addrpfx::format(range) + ")";
        }
        return "";
    }
    std::size_t size() const { return items_.size(); }

private:
    std::vector<std::pair<lpm_key, std::string>> items_;
};

}  // namespace lists
