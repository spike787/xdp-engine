// SPDX-License-Identifier: MIT
// Unit tests for bouncer-nft's pure logic (ADR-0004): JSON parsing of
// `nft -j list ...` output and nft(8) script construction. None of this
// touches a real `nft` process, root, or the kernel's nftables state -
// it exercises nft_bouncer_core.h against canned JSON strings, the same
// way tests/test_bouncer_diff.cpp exercises bouncer-xdp's diff logic
// without a real BPF map.
#include <gtest/gtest.h>

#include "../nft_bouncer_core.h"

using Set = std::unordered_set<std::string>;

// --- parse_set_elements ---------------------------------------------------

TEST(NftBouncerCoreTest, ParsesPlainStringElements) {
    std::string json = R"({"nftables": [
        {"metainfo": {"version": "1.0.9"}},
        {"set": {"family": "inet", "name": "blocked_ips", "table": "xdp_engine",
                  "type": "ipv4_addr", "handle": 1,
                  "elem": ["203.0.113.9", "198.51.100.1"]}}
    ]})";
    Set out;
    ASSERT_TRUE(parse_set_elements(json, out));
    EXPECT_EQ(out, (Set{"203.0.113.9", "198.51.100.1"}));
}

TEST(NftBouncerCoreTest, EmptySetHasNoElemKeyAtAllAndParsesAsEmpty) {
    // This is what nft actually prints for a set with zero elements - no
    // "elem" key, not an empty array.
    std::string json = R"({"nftables": [
        {"set": {"family": "inet", "name": "blocked_ips", "table": "xdp_engine",
                  "type": "ipv4_addr", "handle": 1}}
    ]})";
    Set out = {"1.2.3.4"}; // pre-seeded, must be cleared
    ASSERT_TRUE(parse_set_elements(json, out));
    EXPECT_TRUE(out.empty());
}

TEST(NftBouncerCoreTest, ParsesObjectFormElementsWithExtraState) {
    // The shape nft would use if an element carried a timeout/counter -
    // bouncer-nft doesn't add elements this way itself, but should still
    // read them correctly if something else populated the set.
    std::string json = R"({"nftables": [
        {"set": {"family": "inet", "name": "blocked_ips", "table": "xdp_engine",
                  "type": "ipv4_addr", "handle": 1,
                  "elem": [{"elem": {"val": "203.0.113.9", "timeout": 600}}]}}
    ]})";
    Set out;
    ASSERT_TRUE(parse_set_elements(json, out));
    EXPECT_EQ(out, (Set{"203.0.113.9"}));
}

TEST(NftBouncerCoreTest, MalformedJsonReturnsFalse) {
    Set out;
    EXPECT_FALSE(parse_set_elements("not json at all", out));
}

TEST(NftBouncerCoreTest, NftErrorOutputHasNoSetKeyAndReturnsFalse) {
    // What `nft -j list set ...` prints when the table/set doesn't exist
    // yet - valid JSON, but with no "set" object in it at all. Must be
    // told apart from a genuinely empty set (see the comment on
    // parse_set_elements in nft_bouncer_core.h for why that distinction
    // matters to the caller).
    std::string json = R"({"nftables": [{"metainfo": {"version": "1.0.9"}}]})";
    Set out;
    EXPECT_FALSE(parse_set_elements(json, out));
}

// --- chain_has_rule_comment -----------------------------------------------

TEST(NftBouncerCoreTest, FindsExistingRuleByComment) {
    std::string json = R"({"nftables": [
        {"chain": {"family": "inet", "table": "xdp_engine", "name": "input", "handle": 2}},
        {"rule": {"family": "inet", "table": "xdp_engine", "chain": "input", "handle": 3,
                   "comment": "xdp-engine-bouncer-nft",
                   "expr": [{"match": {}}, {"drop": null}]}}
    ]})";
    EXPECT_TRUE(chain_has_rule_comment(json, "xdp-engine-bouncer-nft"));
}

TEST(NftBouncerCoreTest, FreshChainWithNoRulesReturnsFalse) {
    std::string json = R"({"nftables": [
        {"chain": {"family": "inet", "table": "xdp_engine", "name": "input", "handle": 2}}
    ]})";
    EXPECT_FALSE(chain_has_rule_comment(json, "xdp-engine-bouncer-nft"));
}

TEST(NftBouncerCoreTest, DifferentCommentDoesNotMatch) {
    std::string json = R"({"nftables": [
        {"rule": {"family": "inet", "table": "xdp_engine", "chain": "input", "handle": 3,
                   "comment": "some-other-rule"}}
    ]})";
    EXPECT_FALSE(chain_has_rule_comment(json, "xdp-engine-bouncer-nft"));
}

TEST(NftBouncerCoreTest, ParsesPrefixElementsOfAnIntervalSet) {
    // `nft -j list set` on an interval set: a CIDR is a "prefix" object,
    // a single address stays a string. IPv6 is printed compressed but is
    // canonicalised anyway.
    std::string json = R"({"nftables": [
        {"set": {"family": "inet", "name": "blocked_ips6", "table": "xdp_engine",
                  "type": "ipv6_addr", "flags": ["interval"], "handle": 2,
                  "elem": [{"prefix": {"addr": "2001:db8:bad::", "len": 48}},
                           "2001:DB8::7",
                           {"elem": {"val": {"prefix": {"addr": "198.51.100.0", "len": 24}}, "counter": {}}},
                           {"range": ["10.0.0.1", "10.0.0.9"]}]}}
    ]})";
    Set out;
    ASSERT_TRUE(parse_set_elements(json, out));
    EXPECT_EQ(out, (Set{"2001:db8:bad::/48", "2001:db8::7", "198.51.100.0/24"}));
    EXPECT_TRUE(set_has_interval_flag(json));
}

TEST(NftBouncerCoreTest, SetFromAnOlderVersionHasNoIntervalFlag) {
    std::string json = R"({"nftables": [
        {"set": {"family": "inet", "name": "blocked_ips", "table": "xdp_engine",
                  "type": "ipv4_addr", "handle": 1}}
    ]})";
    EXPECT_FALSE(set_has_interval_flag(json));
    EXPECT_FALSE(set_has_interval_flag("garbage"));
}

TEST(NftBouncerCoreTest, AddressesInsideABlockedRangeAreLeftOut) {
    Set in{"198.51.100.0/24", "198.51.100.7", "198.51.100.0/25", "203.0.113.1",
           "2001:db8::/32", "2001:db8:1::5", "2001:db9::1"};
    EXPECT_EQ(drop_covered(in), (Set{"198.51.100.0/24", "203.0.113.1", "2001:db8::/32", "2001:db9::1"}));
}

// --- build_diff_script -----------------------------------------------------

TEST(NftBouncerCoreTest, EmptyDiffProducesEmptyScript) {
    EXPECT_EQ(build_diff_script("xdp_engine", "blocked_ips", "blocked_ips6", DecisionDiff<std::string>{}), "");
}

TEST(NftBouncerCoreTest, EachFamilyGoesToItsOwnSetAndRemovalsComeFirst) {
    DecisionDiff<std::string> diff;
    diff.to_add = {"198.51.100.0/24", "2001:db8:bad::/48"};
    diff.to_remove = {"198.51.100.1", "2001:db8::9"};

    std::string script = build_diff_script("xdp_engine", "blocked_ips", "blocked_ips6", diff);

    auto add4 = script.find("add element inet xdp_engine blocked_ips { 198.51.100.0/24 }");
    auto add6 = script.find("add element inet xdp_engine blocked_ips6 { 2001:db8:bad::/48 }");
    auto rm4 = script.find("destroy element inet xdp_engine blocked_ips { 198.51.100.1 }");
    auto rm6 = script.find("destroy element inet xdp_engine blocked_ips6 { 2001:db8::9 }");
    ASSERT_NE(add4, std::string::npos);
    ASSERT_NE(add6, std::string::npos);
    ASSERT_NE(rm4, std::string::npos);
    ASSERT_NE(rm6, std::string::npos);
    EXPECT_LT(std::max(rm4, rm6), std::min(add4, add6));
    // destroy, not delete - a stale removal must not abort the whole
    // transaction (see nft_bouncer_core.h's comment on build_diff_script).
    EXPECT_EQ(script.find("delete element"), std::string::npos);
}

// --- build_setup_script / build_rule_script --------------------------------

TEST(NftBouncerCoreTest, SetupScriptOnlyUsesIdempotentAddVerb) {
    std::string script = build_setup_script("xdp_engine", "blocked_ips", "blocked_ips6", "input");
    EXPECT_NE(script.find("add table inet xdp_engine"), std::string::npos);
    EXPECT_NE(script.find("add set inet xdp_engine blocked_ips { type ipv4_addr; flags interval; }"),
              std::string::npos);
    EXPECT_NE(script.find("add set inet xdp_engine blocked_ips6 { type ipv6_addr; flags interval; }"),
              std::string::npos);
    EXPECT_NE(script.find("add chain inet xdp_engine input"), std::string::npos);
    EXPECT_NE(script.find("hook input"), std::string::npos);
}

TEST(NftBouncerCoreTest, RuleScriptWithIfaceAddsIifnameMatch) {
    std::string script = build_rule_script("xdp_engine", "ip", "blocked_ips", "input", "eth0",
                                            "xdp-engine-bouncer-nft");
    EXPECT_NE(script.find("iifname \"eth0\""), std::string::npos);
    EXPECT_NE(script.find("ip saddr @blocked_ips drop"), std::string::npos);
    EXPECT_NE(script.find("comment \"xdp-engine-bouncer-nft\""), std::string::npos);
}

TEST(NftBouncerCoreTest, RuleScriptWithoutIfaceOmitsIifnameMatch) {
    std::string script = build_rule_script("xdp_engine", "ip6", "blocked_ips6", "input", "",
                                            "xdp-engine-bouncer-nft-v6");
    EXPECT_EQ(script.find("iifname"), std::string::npos);
    EXPECT_NE(script.find("ip6 saddr @blocked_ips6 drop"), std::string::npos);
}
