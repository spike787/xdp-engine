// SPDX-License-Identifier: MIT
// nft_bouncer_core.h - pure, nft/root-independent logic for bouncer-nft
// (ADR-0004). Everything here is string/JSON in, string/set out; the
// actual `nft` subprocess invocation lives in bouncer_nft.cpp, which is
// the only part of this bouncer that needs root and a real
// nftables-capable kernel. Mirrors bouncer_diff.h's role for bouncer-xdp:
// factored out so it's unit-testable without either.
#ifndef NFT_BOUNCER_CORE_H
#define NFT_BOUNCER_CORE_H

#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

#include "addr_prefix.h"
#include "bouncer_diff.h"

// Fixed table/set/chain names bouncer-nft owns - not user-configurable,
// same as bouncer-xdp hardcoding XDP_ENGINE_PIN_DIR rather than taking a
// --pin-dir flag. One bouncer-nft instance per host is the supported
// shape (see ADR-0004's "Consequences" on running both bouncers at once).
constexpr const char* NFT_TABLE = "xdp_engine";
constexpr const char* NFT_SET = "blocked_ips";     // IPv4 addresses and ranges
constexpr const char* NFT_SET6 = "blocked_ips6";   // IPv6 addresses and ranges
constexpr const char* NFT_CHAIN = "input";
// Tags the enforcement rules this bouncer owns, so setup can tell "no
// rule yet" apart from "rule already added by an earlier run" without
// `nft add rule` doing that check for us (unlike add table/set/chain,
// which are themselves idempotent - confirmed against nftables 1.0.9).
constexpr const char* NFT_RULE_COMMENT = "xdp-engine-bouncer-nft";
constexpr const char* NFT_RULE_COMMENT6 = "xdp-engine-bouncer-nft-v6";

// Decisions are keyed by addrpfx::canonical() text: "203.0.113.9",
// "198.51.100.0/24", "2001:db8::/48". IPv4 (including ::ffff:a.b.c.d)
// goes to NFT_SET, everything else to NFT_SET6.
inline bool nft_is_v4(const std::string& canonical) {
    return canonical.find(':') == std::string::npos;
}

// One element of `nft -j list set` output as canonical text, or "" if
// it isn't one we understand. nft prints a single address as a string,
// a CIDR in an interval set as {"prefix": {"addr": .., "len": ..}}, and
// an element with extra state (timeout, counter) wrapped in
// {"elem": {"val": ..}}. A {"range": [a, b]} that isn't a prefix can't
// come from this bouncer and is skipped.
inline std::string nft_elem_to_text(const nlohmann::json& e) {
    if (e.is_string()) return addrpfx::canonical(e.get<std::string>()).value_or("");
    if (!e.is_object()) return "";
    if (e.contains("elem") && e["elem"].is_object() && e["elem"].contains("val")) {
        return nft_elem_to_text(e["elem"]["val"]);
    }
    if (e.contains("prefix") && e["prefix"].is_object()) {
        const auto& p = e["prefix"];
        if (p.contains("addr") && p["addr"].is_string() && p.contains("len") && p["len"].is_number_integer()) {
            return addrpfx::canonical(p["addr"].get<std::string>() + "/" + std::to_string(p["len"].get<int>()))
                .value_or("");
        }
    }
    return "";
}

// An interval set refuses overlapping elements, and one refused element
// aborts the whole transaction. So when the decisions hold both a range
// and an address (or narrower range) inside it, only the widest one is
// put in the set: it already drops everything the others would.
inline std::unordered_set<std::string> drop_covered(const std::unordered_set<std::string>& in) {
    std::vector<std::pair<lpm_key, std::string>> keys;
    for (const auto& t : in) {
        if (auto k = addrpfx::parse(t)) keys.emplace_back(*k, t);
    }
    std::unordered_set<std::string> out;
    for (std::size_t i = 0; i < keys.size(); ++i) {
        bool covered = false;
        for (std::size_t j = 0; j < keys.size() && !covered; ++j) {
            if (i == j) continue;
            const auto& outer = keys[j].first;
            const auto& inner = keys[i].first;
            // Strictly wider, or the same prefix written twice (keep one).
            if (addrpfx::contains(outer, inner) &&
                (outer.prefixlen < inner.prefixlen || keys[j].second < keys[i].second)) {
                covered = true;
            }
        }
        if (!covered) out.insert(keys[i].second);
    }
    return out;
}

// What `nft -j list table inet <table>` shows of the pieces this bouncer
// owns. Read on every poll: the kernel, not memory, is the record of what
// is enforced, so a table flushed by someone else (`nft flush ruleset`, a
// firewall reload) is noticed and rebuilt instead of failing forever.
struct NftTableState {
    bool set4 = false, set6 = false;            // sets exist
    bool interval4 = false, interval6 = false;  // ...with range support
    bool chain = false;
    bool rule4 = false, rule6 = false;          // our drop rules, by comment
    std::unordered_set<std::string> elements;   // both sets, canonical text
    bool complete() const { return set4 && set6 && interval4 && interval6 && chain && rule4 && rule6; }
};

inline bool nft_set_flag(const nlohmann::json& set_obj, const char* flag) {
    const auto f = set_obj.value("flags", nlohmann::json::array());
    if (f.is_string()) return f.get<std::string>() == flag;
    if (!f.is_array()) return false;
    for (const auto& x : f) {
        if (x.is_string() && x.get<std::string>() == flag) return true;
    }
    return false;
}

// False if the JSON isn't a listing at all (for instance nft's error when
// the table doesn't exist); `out` is then left empty.
inline bool parse_table_state(const std::string& nft_json, const std::string& set4, const std::string& set6,
                              const std::string& chain, NftTableState& out) {
    out = NftTableState{};
    nlohmann::json root;
    try {
        root = nlohmann::json::parse(nft_json);
    } catch (const std::exception&) {
        return false;
    }
    if (!root.is_object() || !root.contains("nftables") || !root["nftables"].is_array()) return false;
    for (const auto& item : root["nftables"]) {
        if (!item.is_object()) continue;
        if (item.contains("set") && item["set"].is_object()) {
            const auto& so = item["set"];
            const std::string name = so.value("name", "");
            if (name != set4 && name != set6) continue;
            (name == set4 ? out.set4 : out.set6) = true;
            (name == set4 ? out.interval4 : out.interval6) = nft_set_flag(so, "interval");
            if (so.contains("elem") && so["elem"].is_array()) {
                for (const auto& e : so["elem"]) {
                    std::string t = nft_elem_to_text(e);
                    if (!t.empty()) out.elements.insert(std::move(t));
                }
            }
        } else if (item.contains("chain") && item["chain"].is_object()) {
            if (item["chain"].value("name", "") == chain) out.chain = true;
        } else if (item.contains("rule") && item["rule"].is_object()) {
            const auto& r = item["rule"];
            if (r.value("chain", "") != chain || !r.contains("comment") || !r["comment"].is_string()) continue;
            const std::string c = r["comment"].get<std::string>();
            if (c == NFT_RULE_COMMENT) out.rule4 = true;
            if (c == NFT_RULE_COMMENT6) out.rule6 = true;
        }
    }
    return true;
}

// Builds a single nft(8) script (fed to `nft -f -`) that applies `diff`
// as one atomic transaction against the two sets: nftables aborts the
// *entire* script if any one line fails rather than partially applying
// it (confirmed against nftables 1.0.9), so a script mixing adds and
// removes either all lands or none does.
//
// Removals come first, so a range replacing an address inside it (or
// the other way round) never overlaps within the transaction. They use
// `destroy element`, nft's idempotent-delete verb (a no-op if the element
// is already gone), rather than `delete element` (which errors on a
// missing element), so one stale removal can't abort a batch of adds.
//
// Returns an empty string if there's nothing to do, so the caller can
// skip the subprocess entirely on a no-op poll.
inline std::string build_diff_script(const std::string& table, const std::string& set4,
                                      const std::string& set6, const DecisionDiff<std::string>& diff) {
    if (diff.to_add.empty() && diff.to_remove.empty()) return "";

    std::ostringstream script;
    for (const auto& t : diff.to_remove) {
        script << "destroy element inet " << table << " " << (nft_is_v4(t) ? set4 : set6) << " { " << t << " }\n";
    }
    for (const auto& t : diff.to_add) {
        script << "add element inet " << table << " " << (nft_is_v4(t) ? set4 : set6) << " { " << t << " }\n";
    }
    return script.str();
}

// Builds the one-time (but safe-to-repeat) nft(8) script that creates
// the table, both sets and the chain, all via the idempotent `add` verb.
// Does NOT add the enforcement rules: `add rule` isn't idempotent, so
// bouncer_nft.cpp first lists the table (parse_table_state) and adds only
// the rules that are missing, with build_rule_script().
inline std::string build_setup_script(const std::string& table, const std::string& set4,
                                       const std::string& set6, const std::string& chain) {
    std::ostringstream script;
    script << "add table inet " << table << "\n";
    script << "add set inet " << table << " " << set4 << " { type ipv4_addr; flags interval; }\n";
    script << "add set inet " << table << " " << set6 << " { type ipv6_addr; flags interval; }\n";
    script << "add chain inet " << table << " " << chain
           << " { type filter hook input priority 0; policy accept; }\n";
    return script.str();
}

// Builds the script that adds one drop rule: `family` is "ip" for the
// IPv4 set, "ip6" for the IPv6 one. `iface`, if non-empty, scopes the
// rule to that interface with `iifname "<iface>"` ahead of the address
// match; left empty, the rule applies regardless of interface (see
// ADR-0004 for why that's the default here, unlike bouncer-xdp which
// has no "all interfaces" mode).
inline std::string build_rule_script(const std::string& table, const std::string& family,
                                      const std::string& set_name, const std::string& chain,
                                      const std::string& iface, const std::string& comment) {
    std::ostringstream script;
    script << "add rule inet " << table << " " << chain << " ";
    if (!iface.empty()) {
        script << "iifname \"" << iface << "\" ";
    }
    script << family << " saddr @" << set_name << " drop comment \"" << comment << "\"\n";
    return script.str();
}

#endif // NFT_BOUNCER_CORE_H
