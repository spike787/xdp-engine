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
// Templated on the key type. Callers use std::string: an address or range
// of either family in addrpfx::canonical() form (addr_prefix.h), so two
// spellings of the same address compare equal. The logic itself is a
// plain set diff over any hashable key.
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
