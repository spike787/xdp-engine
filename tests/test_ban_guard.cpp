// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <unistd.h>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#include "test_support.h"

#include "ban_guard.h"
#include "log_parser.h"
#include "playbook_runner.h"
#include "rule_engine.h"
#include "utils.h"

using namespace std::chrono_literals;


// ---- BanGuard ----

TEST(BanGuardTest, NeverBlockAddressIsRefusedEvenForHandshakeBackedAlerts) {
    BanGuard g;
    g.add_never_block("192.0.2.53");
    auto d = g.evaluate("192.0.2.53", /*spoofable=*/false, 600);
    EXPECT_EQ(d.verdict, BanVerdict::NeverBlock);
    d = g.evaluate("192.0.2.53", /*spoofable=*/true, 300);
    EXPECT_EQ(d.verdict, BanVerdict::NeverBlock);
}

TEST(BanGuardTest, SingleSpoofableSignalOnlyAddsToScore) {
    BanGuard g;
    auto t0 = BanGuard::Clock::now();
    auto d = g.evaluate("203.0.113.7", true, 300, t0);
    EXPECT_EQ(d.verdict, BanVerdict::ScoreOnly);
    EXPECT_EQ(d.score, 1);
    d = g.evaluate("203.0.113.7", true, 300, t0 + 60s);
    EXPECT_EQ(d.verdict, BanVerdict::ScoreOnly);
    EXPECT_EQ(d.score, 2);
}

TEST(BanGuardTest, RepeatedSpoofableSignalsGiveOnlyAShortBlock) {
    BanGuard g;
    auto t0 = BanGuard::Clock::now();
    g.evaluate("203.0.113.7", true, 300, t0);
    g.evaluate("203.0.113.7", true, 300, t0 + 60s);
    auto d = g.evaluate("203.0.113.7", true, 300, t0 + 120s);
    EXPECT_EQ(d.verdict, BanVerdict::Block);
    EXPECT_EQ(d.score, 3);
    EXPECT_EQ(d.block_seconds, g.config().spoofable_max_block_seconds);
}

TEST(BanGuardTest, SpoofableScoreDecaysOutsideTheWindow) {
    BanGuard g;
    auto t0 = BanGuard::Clock::now();
    g.evaluate("203.0.113.7", true, 300, t0);
    g.evaluate("203.0.113.7", true, 300, t0 + 1s);
    auto d = g.evaluate("203.0.113.7", true, 300, t0 + g.config().score_window + 5s);
    EXPECT_EQ(d.verdict, BanVerdict::ScoreOnly);
    EXPECT_EQ(d.score, 1);
}

TEST(BanGuardTest, HandshakeBackedAlertBlocksImmediatelyForRequestedDuration) {
    BanGuard g;
    auto d = g.evaluate("203.0.113.9", false, 3600);
    EXPECT_EQ(d.verdict, BanVerdict::Block);
    EXPECT_EQ(d.block_seconds, 3600);
    EXPECT_EQ(d.score, 0);
}

TEST(BanGuardTest, SpoofableBlocksHaveTheirOwnRateBudget) {
    BanGuardConfig cfg;
    cfg.spoofable_score_threshold = 1;
    cfg.spoofable_rate_cap = 3;
    BanGuard g(cfg);
    auto t0 = BanGuard::Clock::now();
    // Spread over /24s so the subnet cap doesn't interfere.
    for (int i = 0; i < 3; ++i) {
        std::string src = "198.51." + std::to_string(i) + ".1";
        auto d = g.evaluate(src, true, 300, t0);
        ASSERT_EQ(d.verdict, BanVerdict::Block) << src;
        g.record_block(src, true, t0);
    }
    EXPECT_EQ(g.evaluate("198.51.99.1", true, 300, t0).verdict, BanVerdict::SpoofRateCap);
    // Handshake-backed blocks are untouched by the spoofable budget.
    EXPECT_EQ(g.evaluate("198.51.98.1", false, 600, t0).verdict, BanVerdict::Block);
    // And the budget refills after a minute.
    EXPECT_EQ(g.evaluate("198.51.97.1", true, 300, t0 + 61s).verdict, BanVerdict::Block);
}

TEST(BanGuardTest, NeverBlockCoversRangesAndIpv6) {
    BanGuard g;
    g.add_never_block("2001:db8:53::/48");
    g.add_never_block("192.0.2.53");
    EXPECT_EQ(g.evaluate("2001:db8:53:1::9", false, 600).verdict, BanVerdict::NeverBlock);
    EXPECT_EQ(g.evaluate("2001:db8:53:7::/64", true, 60).verdict, BanVerdict::NeverBlock);
    // A range that would cover a never-block address is refused too.
    EXPECT_EQ(g.evaluate("192.0.2.0/24", false, 600).verdict, BanVerdict::NeverBlock);
    EXPECT_EQ(g.evaluate("::ffff:192.0.2.53", false, 600).verdict, BanVerdict::NeverBlock);
    EXPECT_EQ(g.evaluate("2001:db8:54::1", false, 600).verdict, BanVerdict::Block);
    EXPECT_EQ(g.evaluate("not-an-ip", false, 600).verdict, BanVerdict::InvalidIp);
}

TEST(BanGuardTest, Ipv6SubnetCapIsPerSlash48) {
    BanGuardConfig c;
    c.per_subnet_cap = 2;
    BanGuard g(c);
    auto t0 = BanGuard::Clock::now();
    for (const char* a : {"2001:db8:1:1::1", "2001:db8:1:2::/64"}) {
        ASSERT_EQ(g.evaluate(a, false, 600, t0).verdict, BanVerdict::Block) << a;
        g.record_block(a, false, t0);
    }
    // Past the cap, a confirmed IPv6 attack blocks the whole /48 (one site
    // rotating /64s); a forgeable one doesn't.
    auto d = g.evaluate("2001:db8:1:ffff::/64", false, 600, t0);
    EXPECT_EQ(d.verdict, BanVerdict::BlockNeighbourhood);
    EXPECT_EQ(d.target, "2001:db8:1::/48");
    EXPECT_EQ(g.evaluate("2001:db8:1:ffff::/64", true, 600, t0).verdict, BanVerdict::ScoreOnly);
    EXPECT_EQ(g.evaluate("2001:db8:2::9", false, 600, t0).verdict, BanVerdict::Block);
    EXPECT_EQ(BanGuard::neighbourhood("2001:db8:1:2::/64"), "2001:db8:1::/48");
    EXPECT_EQ(BanGuard::neighbourhood("10.20.30.40"), "10.20.30.0/24");
    EXPECT_EQ(BanGuard::neighbourhood("10.20.0.0/16"), "10.20.0.0/16");
}

// A /48 holding a never-block address is never blocked whole.
TEST(BanGuardTest, NeighbourhoodBlockRespectsNeverBlock) {
    BanGuardConfig c;
    c.per_subnet_cap = 1;
    BanGuard g(c);
    g.add_never_block("2001:db8:7:9::53");
    auto t0 = BanGuard::Clock::now();
    ASSERT_EQ(g.evaluate("2001:db8:7:1::/64", false, 600, t0).verdict, BanVerdict::Block);
    g.record_block("2001:db8:7:1::/64", false, t0);
    EXPECT_EQ(g.evaluate("2001:db8:7:2::/64", false, 600, t0).verdict, BanVerdict::SubnetCap);
}

TEST(BanGuardTest, PerSubnetCapLimitsBlocksInOneSlash24) {
    BanGuardConfig cfg;
    cfg.per_subnet_cap = 2;
    BanGuard g(cfg);
    auto t0 = BanGuard::Clock::now();
    g.record_block("10.20.30.1", false, t0);
    g.record_block("10.20.30.2", false, t0);
    EXPECT_EQ(g.evaluate("10.20.30.3", false, 600, t0).verdict, BanVerdict::SubnetCap);
    EXPECT_EQ(g.evaluate("10.20.31.3", false, 600, t0).verdict, BanVerdict::Block);
    EXPECT_EQ(g.evaluate("10.20.30.3", false, 600, t0 + cfg.subnet_window + 1s).verdict,
              BanVerdict::Block);
}

TEST(BanGuardTest, ScoreTableStaysBoundedUnderRandomSourceFlood) {
    BanGuardConfig cfg;
    cfg.max_tracked_sources = 100;
    BanGuard g(cfg);
    auto t0 = BanGuard::Clock::now();
    for (int i = 0; i < 5000; ++i) {
        std::string src = "100." + std::to_string((i >> 16) & 255) + "." +
                          std::to_string((i >> 8) & 255) + "." + std::to_string(i & 255);
        g.evaluate(src, true, 300, t0);
    }
    EXPECT_LE(g.tracked_sources(), cfg.max_tracked_sources);
}

TEST(BanGuardTest, InvalidIpIsRejected) {
    BanGuard g;
    EXPECT_EQ(g.evaluate("not-an-ip", false, 600).verdict, BanVerdict::InvalidIp);
    EXPECT_EQ(g.evaluate("10.0.0.300", false, 600).verdict, BanVerdict::InvalidIp);
    EXPECT_EQ(g.evaluate("2001:db8::1", false, 600).verdict, BanVerdict::Block);
}

// ---- Never-block discovery helpers ----

TEST(NeverBlockDiscoveryTest, ParsesNameserversOfBothFamiliesFromResolvConf) {
    std::istringstream in(
        "# generated\n"
        "nameserver 192.0.2.53\n"
        "nameserver   198.51.100.53   # secondary\n"
        "nameserver 2001:DB8:0::53\n"
        "nameserver fe80::1%eth0\n"
        "search example.org\n"
        "nameserver garbage\n");
    auto ns = parse_resolv_conf_nameservers(in);
    ASSERT_EQ(ns.size(), 3u);
    EXPECT_EQ(ns[0], "192.0.2.53");
    EXPECT_EQ(ns[1], "198.51.100.53");
    EXPECT_EQ(ns[2], "2001:db8::53");
}

TEST(NeverBlockDiscoveryTest, ParsesClientFromSshConnectionEnv) {
    auto v = parse_ssh_connection_env("203.0.113.44 51514 192.0.2.10 22");
    ASSERT_TRUE(v.has_value());
    EXPECT_EQ(*v, "203.0.113.44");
    EXPECT_FALSE(parse_ssh_connection_env(nullptr).has_value());
    EXPECT_FALSE(parse_ssh_connection_env("").has_value());
    auto v6 = parse_ssh_connection_env("2001:db8::44 51514 2001:db8::10 22");
    ASSERT_TRUE(v6.has_value());
    EXPECT_EQ(*v6, "2001:db8::44");
}

// ---- Rule spoofability ----

TEST(RuleSpoofabilityTest, ShippedRulesMarkOnlyPacketOnlySignalsSpoofable) {
    RuleEngine engine("config/rules.yaml");
    std::unordered_map<std::string, bool> spoofable;
    for (const auto& r : engine.get_rules()) spoofable[r.name] = r.spoofable;
    EXPECT_TRUE(spoofable.at("PORT_SCAN"));
    EXPECT_TRUE(spoofable.at("ICMP_SWEEP"));
    EXPECT_FALSE(spoofable.at("SSH_BRUTE_FORCE"));
    EXPECT_FALSE(spoofable.at("HTTP_SQLI"));
    // The scan step can be forged, so the sequence can be completed by
    // anyone's one password typo after a forged scan.
    EXPECT_TRUE(spoofable.at("SCAN_THEN_BRUTE"));
}

// Framing: a forged scan "from" an
// address, then one failed login from it, must not block it.
TEST(RuleSpoofabilityTest, ForgedScanPlusOneTypoDoesNotBlock) {
    RuleEngine engine("config/rules.yaml");
    Event scan{"2026-12-02T00:00:00Z", "xdp", "port_scan", "10.66.0.20", "", 4};
    Event typo{"2026-12-02T00:00:05Z", "ssh_log", "ssh_failed", "10.66.0.20", "admin", 3};
    engine.process(scan);
    bool sequence_fired = false;
    for (const auto& a : engine.process(typo)) {
        if (a.rule != "SCAN_THEN_BRUTE") continue;
        sequence_fired = true;
        EXPECT_TRUE(a.spoofable);
        EXPECT_EQ(a.action, "alert");
    }
    EXPECT_TRUE(sequence_fired);
}

TEST(RuleSpoofabilityTest, AlertCarriesTheRuleFlag) {
    RuleEngine engine("config/rules.yaml");
    Event e{"2026-12-02T00:00:00Z", "xdp", "port_scan", "203.0.113.70", "", 4};
    auto alerts = engine.process(e);
    ASSERT_FALSE(alerts.empty());
    for (const auto& a : alerts) {
        if (a.rule == "PORT_SCAN") {
            EXPECT_TRUE(a.spoofable);
        }
    }
}

// ---- PlaybookRunner integration ----

namespace {
struct RunnerHarness {
    std::vector<std::pair<std::string, int>> blocks;
    std::vector<ActionRecord> actions;
    // Its own playbooks: PORT_SCAN is alert-only in the shipped config, but
    // a block step for it is what exercises BanGuard's spoofable scoring.
    static std::string playbook_path() {
        static std::string p = [] {
            std::string path = tmp_path("banguard_playbooks_") + std::to_string(getpid()) + ".yaml";
            std::ofstream(path) << "PORT_SCAN:\n  - step: block\n  - step: record\n"
                                   "SSH_BRUTE_FORCE:\n  - step: block\n  - step: record\n";
            return path;
        }();
        return p;
    }
    PlaybookRunner runner{
        playbook_path(), "/nonexistent/known_ips.txt", "/nonexistent/blocklist.txt",
        [this](const std::string& ip, const std::string&, int secs) {
            blocks.emplace_back(ip, secs);
            return 0;
        },
        [this](const ActionRecord& a) { actions.push_back(a); },
        [](const Alert&) {},
        [](const std::string&) { return 0; },
        [](const std::string&) {}};

    static Alert alert(const std::string& rule, const std::string& ip, bool spoofable, int secs) {
        Alert a;
        a.rule = rule;
        a.src_ip = ip;
        a.severity = "medium";
        a.action = "block";
        a.block_seconds = secs;
        a.spoofable = spoofable;
        return a;
    }
};
}  // namespace

TEST(PlaybookBanGuardTest, SpoofedScansNeitherBlockNorStarveRealBlocks) {
    RunnerHarness h;
    // 40 one-shot spoofed scans from different sources: before BanGuard,
    // each was a 300s block and the first 20 filled the global cap.
    for (int i = 0; i < 40; ++i) {
        auto a = RunnerHarness::alert("PORT_SCAN", "198.18." + std::to_string(i) + ".1", true, 300);
        h.runner.execute(a);
    }
    EXPECT_TRUE(h.blocks.empty());
    for (const auto& act : h.actions) EXPECT_NE(act.action, "block");

    auto real = RunnerHarness::alert("SSH_BRUTE_FORCE", "203.0.113.99", false, 600);
    h.runner.execute(real);
    ASSERT_EQ(h.blocks.size(), 1u);
    EXPECT_EQ(h.blocks[0].first, "203.0.113.99");
    EXPECT_EQ(h.blocks[0].second, 600);
}

TEST(PlaybookBanGuardTest, NeverBlockAddressIsNotBlocked) {
    RunnerHarness h;
    h.runner.ban_guard().add_never_block(std::string("192.0.2.53"));
    auto a = RunnerHarness::alert("SSH_BRUTE_FORCE", "192.0.2.53", false, 600);
    h.runner.execute(a);
    EXPECT_TRUE(h.blocks.empty());
    ASSERT_FALSE(h.actions.empty());
    EXPECT_EQ(h.actions.back().action, "skipped: never-block");
}

// ---- SSH log injection ----

TEST(SshParserInjectionTest, InjectedFromClauseInUsernameDoesNotRedirectBan) {
    LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    std::unordered_map<std::string, std::string> f;
    const std::string line =
        "Dec  2 05:00:00 host sshd[4242]: Failed password for invalid user "
        "x from 192.0.2.53 port 1 ssh2 from 203.0.113.66 port 51234 ssh2";
    ASSERT_TRUE(parser.parse(line, f));
    EXPECT_EQ(f["ip"], "203.0.113.66");
    EXPECT_EQ(f["user"], "x from 192.0.2.53 port 1 ssh2");
}

TEST(SshParserInjectionTest, TrailingTextAfterInjectedClauseDoesNotMatch) {
    // A line that only ends in junk after "ssh2" isn't a genuine sshd
    // "Failed password" line, so it must not produce an event at all.
    LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    std::unordered_map<std::string, std::string> f;
    EXPECT_FALSE(parser.parse(
        "app[1]: note: Failed password for root from 192.0.2.53 port 22 ssh2 (quoted by user)", f));
}

TEST(SshParserInjectionTest, OrdinaryLinesStillParse) {
    LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    std::unordered_map<std::string, std::string> f;
    ASSERT_TRUE(parser.parse(
        "Nov 28 05:24:49 host sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2",
        f));
    EXPECT_EQ(f["user"], "admin");
    EXPECT_EQ(f["ip"], "203.0.113.9");

    f.clear();
    ASSERT_TRUE(parser.parse(
        "Nov 28 05:24:49 host sshd[1234]: Failed password for root from 203.0.113.10 port 22 ssh2\r", f));
    EXPECT_EQ(f["user"], "root");
    EXPECT_EQ(f["ip"], "203.0.113.10");
}

TEST(SshParserInjectionTest, LongUsernameDoesNotCrashTheParser) {
    LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    std::unordered_map<std::string, std::string> f;
    std::string user(2000, 'a');
    ASSERT_TRUE(parser.parse("Nov 28 05:24:49 host sshd[1]: Failed password for invalid user " + user +
                                 " from 203.0.113.11 port 22 ssh2",
                             f));
    EXPECT_EQ(f["ip"], "203.0.113.11");
}

TEST(SshParserInjectionTest, OversizedLineIsSkippedInsteadOfCrashing) {
    // Without the length guard std::regex overflows the stack on this.
    LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    std::unordered_map<std::string, std::string> f;
    std::string user(200000, 'a');
    EXPECT_FALSE(parser.parse("sshd[1]: Failed password for invalid user " + user +
                                  " from 203.0.113.12 port 22 ssh2",
                              f));
}

// ---- Listener bind policy ----

TEST(BindPolicyTest, RecognizesLoopbackAddresses) {
    EXPECT_TRUE(is_loopback_bind_address("127.0.0.1"));
    EXPECT_TRUE(is_loopback_bind_address("127.1.2.3"));
    EXPECT_TRUE(is_loopback_bind_address("::1"));
    EXPECT_TRUE(is_loopback_bind_address("localhost"));
    EXPECT_FALSE(is_loopback_bind_address("0.0.0.0"));
    EXPECT_FALSE(is_loopback_bind_address("::"));
    EXPECT_FALSE(is_loopback_bind_address("10.99.0.1"));
    EXPECT_FALSE(is_loopback_bind_address(""));
}

// ---- Known-IP labels (enrich step) ----

TEST(PlaybookEnrichTest, KnownIpsAcceptIpv6AndRanges) {
    const std::string dir = tmp_path("enrich_") + std::to_string(getpid());
    const std::string book = dir + "_book.yaml", known = dir + "_known.txt", bl = dir + "_bl.txt";
    std::ofstream(book) << "SSH_BRUTE_FORCE:\n  - step: enrich\n  - step: notify\n";
    std::ofstream(known) << "192.0.2.10 office\n2001:DB8:AA::10 office6\n198.51.100.0/24 partner\n";
    std::ofstream(bl) << "# feed\n2001:db8:bad::/48\n203.0.113.66\n";
    std::vector<std::string> labels;
    PlaybookRunner runner{
        book, known, bl,
        [](const std::string&, const std::string&, int) { return 0; },
        [](const ActionRecord&) {},
        [&](const Alert& a) { labels.push_back(a.label); },
        [](const std::string&) { return 0; },
        [](const std::string&) {}};
    for (const char* ip : {"192.0.2.10", "2001:db8:aa::10", "198.51.100.77", "2001:db8:bad:1::5",
                           "203.0.113.66", "203.0.113.67", "2001:db8:bad::/64"}) {
        Alert a;
        a.rule = "SSH_BRUTE_FORCE";
        a.src_ip = ip;
        a.action = "alert";
        runner.execute(a);
    }
    std::vector<std::string> want{"office", "office6", "partner", "in_public_blocklist",
                                  "in_public_blocklist", "unknown", "in_public_blocklist"};
    EXPECT_EQ(labels, want);
    for (const auto& f : {book, known, bl}) std::remove(f.c_str());
}

// ---- IPv6 identity ----

// An attacker who changes the low 64 bits on every attempt is still one
// source: rules key IPv6 by /64.
TEST(Ipv6IdentityTest, RotatingAddressesInOneSlash64AreOneSource) {
    RuleEngine engine("config/rules.yaml");
    std::vector<Alert> alerts;
    for (int i = 1; i <= 40; i++) {
        char ip[64];
        std::snprintf(ip, sizeof ip, "2001:db8:1:2::%x", i);
        Event e{"2026-12-02T00:00:00Z", "ssh_log", "ssh_failed", ip, "root", 3};
        e.event_time_ms = 1796000000000 + i * 1000;
        for (auto& a : engine.process(e)) alerts.push_back(a);
    }
    bool brute = false;
    for (const auto& a : alerts) {
        if (a.rule != "SSH_BRUTE_FORCE") continue;
        brute = true;
        EXPECT_EQ(a.src_ip, "2001:db8:1:2::/64");
    }
    EXPECT_TRUE(brute);
    // IPv4 is unchanged, and --ipv6-prefix 128 restores per-address keys.
    EXPECT_EQ(addrpfx::source_identity("198.51.100.7"), "198.51.100.7");
    EXPECT_EQ(addrpfx::source_identity("2001:db8:1:2::9", 128), "2001:db8:1:2::9");
    EXPECT_EQ(addrpfx::source_identity("2001:db8::/48"), "2001:db8::/48");
}

TEST(Ipv6IdentityTest, PlaybookBlocksTheSiteAfterTheCap) {
    RunnerHarness h;
    for (int i = 1; i <= 9; i++) {
        char ip[64];
        std::snprintf(ip, sizeof ip, "2001:db8:9:%x::/64", i);
        auto a = RunnerHarness::alert("SSH_BRUTE_FORCE", ip, false, 600);
        h.runner.execute(a);
    }
    ASSERT_EQ(h.blocks.size(), 9u);
    EXPECT_EQ(h.blocks.back().first, "2001:db8:9::/48");
}

// ---- SSH accounts ----

namespace {
std::vector<std::string> fired(RuleEngine& engine, const std::vector<Event>& events) {
    std::vector<std::string> out;
    for (const auto& e : events) {
        for (const auto& a : engine.process(e)) out.push_back(a.rule);
    }
    return out;
}
Event ssh(const char* type, const char* user, int64_t t) {
    Event e{"", "ssh_log", type, "203.0.113.31", user, 3};
    e.event_time_ms = t;
    return e;
}
}  // namespace

// Interleaving logins to a known low-privilege account with guesses at
// root resets the per-source count, but not root's own.
TEST(SshAccountRulesTest, ValidLoginElsewhereDoesNotResetGuessesAtRoot) {
    RuleEngine engine("config/rules.yaml");
    std::vector<Event> evs;
    int64_t t = 1796000000000;
    for (int round = 0; round < 5; round++) {
        for (int i = 0; i < 7; i++) evs.push_back(ssh("ssh_failed", "root", t += 1000));
        evs.push_back(ssh("ssh_success", "intern", t += 1000));
    }
    auto rules = fired(engine, evs);
    EXPECT_EQ(std::count(rules.begin(), rules.end(), "SSH_BRUTE_FORCE"), 0);
    EXPECT_GE(std::count(rules.begin(), rules.end(), "SSH_BRUTE_FORCE_ACCOUNT"), 1);
}

// The person who finally types the right password: their own success
// clears their own count.
TEST(SshAccountRulesTest, OwnSuccessResetsTheAccountCount) {
    RuleEngine engine("config/rules.yaml");
    std::vector<Event> evs;
    int64_t t = 1796000000000;
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 4; i++) evs.push_back(ssh("ssh_failed", "alice", t += 1000));
        evs.push_back(ssh("ssh_success", "alice", t += 1000));
    }
    auto rules = fired(engine, evs);
    EXPECT_EQ(std::count(rules.begin(), rules.end(), "SSH_BRUTE_FORCE_ACCOUNT"), 0);
    EXPECT_EQ(std::count(rules.begin(), rules.end(), "SSH_BRUTE_FORCE"), 0);
}

TEST(SshAccountRulesTest, LoginAfterFiveFailuresAlerts) {
    RuleEngine engine("config/rules.yaml");
    std::vector<Event> evs;
    int64_t t = 1796000000000;
    for (int i = 0; i < 6; i++) evs.push_back(ssh("ssh_failed", "root", t += 1000));
    evs.push_back(ssh("ssh_success", "root", t += 1000));
    auto rules = fired(engine, evs);
    EXPECT_EQ(std::count(rules.begin(), rules.end(), "SSH_LOGIN_AFTER_FAILURES"), 1);
    // two typos then in: nothing
    RuleEngine engine2("config/rules.yaml");
    auto rules2 = fired(engine2, {ssh("ssh_failed", "bob", t += 1000), ssh("ssh_failed", "bob", t += 1000),
                                  ssh("ssh_success", "bob", t += 1000)});
    EXPECT_TRUE(rules2.empty());
}

// simulate: true records what the rule would have blocked, and blocks nothing.
TEST(PlaybookBanGuardTest, SimulatedRuleOnlyRecords) {
    RunnerHarness h;
    auto a = RunnerHarness::alert("SSH_BRUTE_FORCE", "203.0.113.77", false, 600);
    a.simulate = true;
    h.runner.execute(a);
    EXPECT_TRUE(h.blocks.empty());
    ASSERT_FALSE(h.actions.empty());
    EXPECT_EQ(h.actions.back().action, "simulated");
}

// Local API on loopback refuses requests addressed to another name (DNS
// rebinding from a browser on this machine).
TEST(LocalApiHost, OnlyLocalNames) {
    const std::vector<std::string> allowed = {"localhost", "127.0.0.1", "::1", "tunnel.example"};
    for (const char* ok : {"", "localhost", "LOCALHOST:8088", "127.0.0.1:8088", "127.0.0.5", "[::1]:8088", "localhost.",
                           "tunnel.example:9000"}) {
        EXPECT_TRUE(host_header_allowed(ok, allowed)) << ok;
    }
    for (const char* bad : {"attacker.example", "attacker.example:8088", "127.0.0.1.attacker.example", "[2001:db8::1]",
                            "localhost.attacker.example", "[::1"}) {
        EXPECT_FALSE(host_header_allowed(bad, allowed)) << bad;
    }
}
