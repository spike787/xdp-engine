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

// Parses the JSON printed by `nft -j list set inet <table> <set>` into
// the canonical texts it currently holds.
//
// Returns false (leaving `out` untouched) if the JSON doesn't look like
// a set listing at all - e.g. `nft` printing an error because the table/
// set doesn't exist yet. The caller should treat that as "unknown kernel
// state", not as "the set is confirmed empty"; see bouncer_nft.cpp's
// resume logic for why that distinction matters.
inline bool parse_set_elements(const std::string& nft_json, std::unordered_set<std::string>& out) {
    nlohmann::json root;
    try {
        root = nlohmann::json::parse(nft_json);
    } catch (const std::exception&) {
        return false;
    }
    if (!root.is_object() || !root.contains("nftables") || !root["nftables"].is_array()) return false;

    for (const auto& item : root["nftables"]) {
        if (!item.is_object() || !item.contains("set")) continue;
        const auto& set_obj = item["set"];

        std::unordered_set<std::string> result;
        // A set with zero elements has no "elem" key at all in nft's
        // JSON output - that's a valid empty result, not a parse failure.
        if (set_obj.contains("elem") && set_obj["elem"].is_array()) {
            for (const auto& e : set_obj["elem"]) {
                std::string t = nft_elem_to_text(e);
                if (!t.empty()) result.insert(std::move(t));
            }
        }
        out = std::move(result);
        return true;
    }
    return false; // no "set" object anywhere in the listing
}

// True when the listing shows the set exists with the "interval" flag,
// which ranges need. A set created by an older bouncer-nft has no flags.
inline bool set_has_interval_flag(const std::string& nft_json) {
    nlohmann::json root;
    try {
        root = nlohmann::json::parse(nft_json);
    } catch (const std::exception&) {
        return false;
    }
    if (!root.is_object() || !root.contains("nftables") || !root["nftables"].is_array()) return false;
    for (const auto& item : root["nftables"]) {
        if (!item.is_object() || !item.contains("set")) continue;
        const auto& f = item["set"].value("flags", nlohmann::json::array());
        if (f.is_array()) {
            for (const auto& x : f) {
                if (x.is_string() && x.get<std::string>() == "interval") return true;
            }
        } else if (f.is_string() && f.get<std::string>() == "interval") {
            return true;
        }
        return false;
    }
    return false;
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

// Parses the JSON printed by `nft -j list chain inet <table> <chain>`
// and reports whether any rule in it already carries `comment`. See
// NFT_RULE_COMMENT's doc comment for why this check exists at all.
inline bool chain_has_rule_comment(const std::string& nft_json, const std::string& comment) {
    nlohmann::json root;
    try {
        root = nlohmann::json::parse(nft_json);
    } catch (const std::exception&) {
        return false;
    }
    if (!root.is_object() || !root.contains("nftables") || !root["nftables"].is_array()) return false;

    for (const auto& item : root["nftables"]) {
        if (!item.is_object() || !item.contains("rule")) continue;
        const auto& rule_obj = item["rule"];
        if (rule_obj.contains("comment") && rule_obj["comment"].is_string() &&
            rule_obj["comment"].get<std::string>() == comment) {
            return true;
        }
    }
    return false;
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
// Does NOT add the enforcement rules - that needs the has-existing-rule
// check first (chain_has_rule_comment), which needs a live
// `nft -j list chain` call bouncer_nft.cpp makes between running this
// and build_rule_script().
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
