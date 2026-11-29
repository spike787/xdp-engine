// SPDX-License-Identifier: MIT
// Unit tests for bouncer-xdp's decision-reconciliation logic. These touch
// no BPF syscalls and no network - bouncer_diff.h is pure by design so this
// can run in regular CI alongside the rest of the suite.
#include <gtest/gtest.h>

#include <string>

#include "../bouncer_diff.h"

namespace {
std::unordered_set<std::uint32_t> to_set(std::vector<std::uint32_t> v) {
    return std::unordered_set<std::uint32_t>(v.begin(), v.end());
}
} // namespace

TEST(BouncerDiffTest, NothingEnforcedYetAddsEverythingDesired) {
    auto diff = diff_decisions(/*currently_enforced=*/{}, to_set({1, 2, 3}));
    std::unordered_set<std::uint32_t> added(diff.to_add.begin(), diff.to_add.end());
    EXPECT_EQ(added, to_set({1, 2, 3}));
    EXPECT_TRUE(diff.to_remove.empty());
}

TEST(BouncerDiffTest, NothingDesiredRemovesEverythingEnforced) {
    auto diff = diff_decisions(to_set({1, 2, 3}), /*desired=*/{});
    std::unordered_set<std::uint32_t> removed(diff.to_remove.begin(), diff.to_remove.end());
    EXPECT_EQ(removed, to_set({1, 2, 3}));
    EXPECT_TRUE(diff.to_add.empty());
}

TEST(BouncerDiffTest, AlreadyEnforcedAndStillDesiredIsNoOp) {
    auto diff = diff_decisions(to_set({1, 2}), to_set({1, 2}));
    EXPECT_TRUE(diff.to_add.empty());
    EXPECT_TRUE(diff.to_remove.empty());
}

TEST(BouncerDiffTest, MixedAddAndRemove) {
    // 1 stays blocked, 2 expired/unblocked, 3 is newly decided.
    auto diff = diff_decisions(to_set({1, 2}), to_set({1, 3}));
    std::unordered_set<std::uint32_t> added(diff.to_add.begin(), diff.to_add.end());
    std::unordered_set<std::uint32_t> removed(diff.to_remove.begin(), diff.to_remove.end());
    EXPECT_EQ(added, to_set({3}));
    EXPECT_EQ(removed, to_set({2}));
}

// bouncer-proxy instantiates diff_decisions<std::string> instead of
// <std::uint32_t> (docs/adr/0013-ipv6-proxy-blocking.md) - confirming the
// template actually works at a different key type, not just that it still
// compiles for uint32_t, same spirit as every other "don't just assert,
// verify" test in this project.
TEST(BouncerDiffTest, WorksOverStringKeysForBouncerProxy) {
    std::unordered_set<std::string> enforced{"203.0.113.9", "2001:db8::1"};
    std::unordered_set<std::string> desired{"2001:db8::1", "2001:db8::2"};
    auto diff = diff_decisions(enforced, desired);
    std::unordered_set<std::string> added(diff.to_add.begin(), diff.to_add.end());
    std::unordered_set<std::string> removed(diff.to_remove.begin(), diff.to_remove.end());
    EXPECT_EQ(added, (std::unordered_set<std::string>{"2001:db8::2"}));
    EXPECT_EQ(removed, (std::unordered_set<std::string>{"203.0.113.9"}));
}
