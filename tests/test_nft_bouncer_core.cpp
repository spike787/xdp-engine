// SPDX-License-Identifier: MIT
// Unit tests for bouncer-nft's pure logic (ADR-0004): JSON parsing of
// `nft -j list ...` output and nft(8) script construction. None of this
// touches a real `nft` process, root, or the kernel's nftables state -
// it exercises nft_bouncer_core.h against canned JSON strings, the same
// way tests/test_bouncer_diff.cpp exercises bouncer-xdp's diff logic
// without a real BPF map.
#include <gtest/gtest.h>

#include "nft_bouncer_core.h"

using Set = std::unordered_set<std::string>;

// --- parse_table_state ----------------------------------------------------

namespace {
// Real `nft -j list table inet xdp_engine` output (nftables 1.0.9) for a
// complete setup holding two IPv4 entries and one IPv6 range.
const char* kFullTable = R"({"nftables":[
 {"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},
 {"table":{"family":"inet","name":"xdp_engine","handle":1}},
 {"set":{"family":"inet","name":"blocked_ips","table":"xdp_engine","type":"ipv4_addr","handle":1,
   "flags":["interval","timeout"],"elem":[{"prefix":{"addr":"198.51.100.0","len":24}},"203.0.113.9",
   {"elem":{"val":"203.0.113.10","timeout":600,"expires":590}}]}},
 {"set":{"family":"inet","name":"blocked_ips6","table":"xdp_engine","type":"ipv6_addr","handle":2,
   "flags":["interval","timeout"],"elem":[{"prefix":{"addr":"2001:db8:bad::","len":48}}]}},
 {"chain":{"family":"inet","table":"xdp_engine","name":"input","handle":3,"type":"filter",
   "hook":"input","prio":0,"policy":"accept"}},
 {"rule":{"family":"inet","table":"xdp_engine","chain":"input","handle":4,"comment":"xdp-engine-bouncer-nft",
   "expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@blocked_ips"}},
           {"drop":null}]}},
 {"rule":{"family":"inet","table":"xdp_engine","chain":"input","handle":5,"comment":"xdp-engine-bouncer-nft-v6",
   "expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@blocked_ips6"}},
           {"drop":null}]}}]})";

NftTableState parse(const std::string& json) {
    NftTableState st;
    EXPECT_TRUE(parse_table_state(json, "blocked_ips", "blocked_ips6", "input", st));
    return st;
}
}  // namespace

TEST(NftBouncerCoreTest, ReadsACompleteTable) {
    auto st = parse(kFullTable);
    EXPECT_TRUE(st.complete());
    EXPECT_EQ(st.elements, (Set{"198.51.100.0/24", "203.0.113.9", "203.0.113.10", "2001:db8:bad::/48"}));
    EXPECT_EQ(st.expires_in.at("203.0.113.10"), 590);
    EXPECT_EQ(st.expires_in.at("203.0.113.9"), 0);
}

// Sets made before timeouts: the table counts as incomplete, so setup
// rebuilds it.
TEST(NftBouncerCoreTest, SetsWithoutTimeoutFlagAreIncomplete) {
    std::string json = kFullTable;
    for (auto p = json.find(R"(["interval","timeout"])"); p != std::string::npos;
         p = json.find(R"(["interval","timeout"])")) {
        json.replace(p, 22, R"(["interval"])");
    }
    auto st = parse(json);
    EXPECT_FALSE(st.timeout4);
    EXPECT_FALSE(st.complete());
}

// Blocks are added with the time they have left, so the kernel ends them
// on time even when Local API is down; a changed expiry is re-applied.
TEST(NftBouncerCoreTest, ElementsCarryTheirTimeout) {
    DecisionDiff<std::string> diff;
    diff.to_add = {"198.51.100.7", "2001:db8::/48"};
    std::string script = build_diff_script("xdp_engine", "blocked_ips", "blocked_ips6", diff,
                                           {{"198.51.100.7", 600}, {"2001:db8::/48", 0}});
    EXPECT_NE(script.find("add element inet xdp_engine blocked_ips { 198.51.100.7 timeout 600s }"), std::string::npos);
    EXPECT_NE(script.find("add element inet xdp_engine blocked_ips6 { 2001:db8::/48 }"), std::string::npos);

    auto st = parse(kFullTable);
    auto stale = stale_timeouts(st, {{"203.0.113.10", 592},     // same, within a poll
                                     {"203.0.113.9", 0},         // permanent, still permanent
                                     {"198.51.100.0/24", 3600}});  // was permanent, now has an end
    EXPECT_EQ(stale, std::vector<std::string>{"198.51.100.0/24"});
    stale = stale_timeouts(st, {{"203.0.113.10", 3600}});         // extended
    EXPECT_EQ(stale, std::vector<std::string>{"203.0.113.10"});
}

TEST(NftBouncerCoreTest, MissingRuleMakesTheTableIncomplete) {
    // Someone deleted our IPv6 rule (or flushed the chain): setup must run.
    std::string json = kFullTable;
    auto cut = json.find(R"(,
 {"rule":{"family":"inet","table":"xdp_engine","chain":"input","handle":5)");
    ASSERT_NE(cut, std::string::npos);
    json = json.substr(0, cut) + "]}";
    auto st = parse(json);
    EXPECT_TRUE(st.rule4);
    EXPECT_FALSE(st.rule6);
    EXPECT_FALSE(st.complete());
}

TEST(NftBouncerCoreTest, EmptySetsHaveNoElemKeyAndReadAsEmpty) {
    auto st = parse(R"({"nftables":[
        {"set":{"name":"blocked_ips","flags":["interval","timeout"]}},
        {"set":{"name":"blocked_ips6","flags":["interval","timeout"]}}]})");
    EXPECT_TRUE(st.set4 && st.set6 && st.interval4 && st.interval6);
    EXPECT_TRUE(st.elements.empty());
    EXPECT_FALSE(st.complete());  // no chain, no rules
}

TEST(NftBouncerCoreTest, SetFromAnOlderVersionHasNoIntervalFlag) {
    auto st = parse(R"({"nftables":[{"set":{"name":"blocked_ips","type":"ipv4_addr","elem":["192.0.2.1"]}}]})");
    EXPECT_TRUE(st.set4);
    EXPECT_FALSE(st.interval4);
    EXPECT_EQ(st.elements, (Set{"192.0.2.1"}));
}

TEST(NftBouncerCoreTest, ElementForms) {
    // An element with extra state is wrapped in {"elem": {"val": ..}}; a
    // non-prefix range can't come from this bouncer and is skipped.
    auto st = parse(R"({"nftables":[{"set":{"name":"blocked_ips6","flags":"interval","elem":[
        "2001:DB8::7",
        {"elem":{"val":{"prefix":{"addr":"198.51.100.0","len":24}},"counter":{}}},
        {"range":["10.0.0.1","10.0.0.9"]}]}}]})");
    EXPECT_TRUE(st.interval6);
    EXPECT_EQ(st.elements, (Set{"2001:db8::7", "198.51.100.0/24"}));
}

TEST(NftBouncerCoreTest, OtherSetsAndChainsAreIgnored) {
    auto st = parse(R"({"nftables":[
        {"set":{"name":"someone_elses","flags":["interval"],"elem":["192.0.2.9"]}},
        {"rule":{"chain":"forward","comment":"xdp-engine-bouncer-nft"}}]})");
    EXPECT_FALSE(st.set4 || st.rule4);
    EXPECT_TRUE(st.elements.empty());
}

TEST(NftBouncerCoreTest, NotAListingReturnsFalse) {
    // nft's error text when the table doesn't exist, and plain garbage:
    // "unknown", never "confirmed empty".
    NftTableState st;
    EXPECT_FALSE(parse_table_state("Error: No such file or directory", "blocked_ips", "blocked_ips6", "input", st));
    EXPECT_FALSE(parse_table_state(R"({"something":"else"})", "blocked_ips", "blocked_ips6", "input", st));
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
    EXPECT_NE(script.find("add set inet xdp_engine blocked_ips { type ipv4_addr; flags interval,timeout; }"),
              std::string::npos);
    EXPECT_NE(script.find("add set inet xdp_engine blocked_ips6 { type ipv6_addr; flags interval,timeout; }"),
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
