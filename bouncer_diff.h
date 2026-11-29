// SPDX-License-Identifier: MIT
// bouncer_diff.h - pure decision-reconciliation logic, shared by every
// bouncer's poll loop.
//
// Factored out of bouncer-xdp.cpp so it can be unit tested without a real
// BPF map or a running Local API: given what's currently enforced and
// what the Local API says should be enforced right now, this computes
// the minimal set of adds/removes to reconcile the two. See
// docs/adr/0002-bouncer-xdp-separation.md.
//
// Templated on the key type (docs/adr/0013-ipv6-proxy-blocking.md):
// bouncer-xdp/bouncer-nft still instantiate this at std::uint32_t (their
// enforcement surfaces - a BPF map, an nftables ipv4_addr set - are
// inherently IPv4-only, see ADR-0008's Known gap), unchanged from before
// this became a template. bouncer-proxy, which has no kernel object to
// match a key type and enforces purely against an in-memory set,
// instantiates it at std::string (a canonicalized address, either family
// - see utils.h's canonicalize_ip()) instead. The logic itself has no
// IP-specific assumption anywhere in it - it was already a pure set diff
// over any hashable key - so this is a type-level change only, not a
// behavior change for either existing caller.
#ifndef BOUNCER_DIFF_H
#define BOUNCER_DIFF_H

#include <cstdint>
#include <unordered_set>
#include <vector>

template <typename Key>
struct DecisionDiff {
    std::vector<Key> to_add;
    std::vector<Key> to_remove;
};

template <typename Key>
inline DecisionDiff<Key> diff_decisions(const std::unordered_set<Key>& currently_enforced,
                                         const std::unordered_set<Key>& desired) {
    DecisionDiff<Key> d;
    d.to_add.reserve(desired.size());
    for (const Key& k : desired) {
        if (!currently_enforced.count(k)) d.to_add.push_back(k);
    }
    d.to_remove.reserve(currently_enforced.size());
    for (const Key& k : currently_enforced) {
        if (!desired.count(k)) d.to_remove.push_back(k);
    }
    return d;
}

#endif
