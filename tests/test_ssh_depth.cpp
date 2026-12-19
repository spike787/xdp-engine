// SPDX-License-Identifier: MIT
// Deeper SSH detection and the risk score across services: the parser's
// probe patterns and its defences against a client choosing the blamed
// address, rules grouped by subnet that block each address (alert_each),
// rule counts carried over a restart, and RiskBook.
#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <set>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "event_sink.h"
#include "event_time.h"
#include "log_parser.h"
#include "risk.h"
#include "rule_engine.h"
#include "storage.h"
#include "test_support.h"

namespace {

const LogParser& ssh_parser() {
    static LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    return parser;
}

ParsedLine parse(const std::string& line) {
    ParsedLine p;
    if (!ssh_parser().parse_line(line, p)) p.emit_type = "(none)";
    return p;
}

std::string field(const ParsedLine& p, const char* name) {
    auto it = p.fields.find(name);
    return it == p.fields.end() ? "" : it->second;
}

std::string write_rules(const std::string& body) {
    static int n = 0;
    std::string path = tmp_path("ssh_depth_rules_") + std::to_string(getpid()) + "_" + std::to_string(n++) + ".yaml";
    std::ofstream(path) << body;
    return path;
}

Event failed(const std::string& ip, int64_t t_ms, const std::string& user = "root") {
    Event e;
    e.type = "ssh_failed";
    e.source = "ssh_log";
    e.src_ip = ip;
    e.user = user;
    e.event_time_ms = t_ms;
    return e;
}

constexpr int64_t kT0 = 1797501600000;  // 2026-12-17T10:00:00Z

}  // namespace

// sshd writes "Failed METHOD for USER from IP port N ssh2[: INFO]"; a client
// controls USER and, for key certificates and hostbased logins, part of
// INFO. Neither may choose the address the failure is blamed on.
TEST(SshSpoofing, KeyCertificateIdCantChooseTheAddress) {
    // The certificate's ID is the client's text: "x from 192.0.2.99 port 1 ssh2: y".
    const auto p = parse(
        "Dec 17 10:00:00 h sshd[1]: Failed publickey for invalid user bob from 203.0.113.5 port 40000 ssh2: "
        "ED25519-CERT SHA256:abc ID x from 192.0.2.99 port 1 ssh2: y (serial 0) CA ED25519 SHA256:def");
    EXPECT_EQ(p.emit_type, "ssh_failed");
    EXPECT_EQ(field(p, "ip"), "203.0.113.5");
}

TEST(SshSpoofing, HostbasedClientHostCantChooseTheAddress) {
    const auto p = parse(
        "Dec 17 10:00:00 h sshd[1]: Failed hostbased for root from 203.0.113.6 port 40000 ssh2: "
        "client user \"root\", client host \"a from 192.0.2.99 port 1 ssh2: \"");
    EXPECT_EQ(field(p, "ip"), "203.0.113.6");
}

TEST(SshSpoofing, UserNameStillCantChooseTheAddress) {
    for (const char* method : {"password", "none", "keyboard-interactive/pam"}) {
        const auto p = parse(std::string("Dec 17 10:00:00 h sshd[1]: Failed ") + method +
                             " for invalid user x from 192.0.2.99 port 1 ssh2 from 203.0.113.7 port 40000 ssh2");
        EXPECT_EQ(field(p, "ip"), "203.0.113.7") << method;
    }
    // With a method that has INFO, a user name with spaces isn't trusted at
    // all: its connection is still counted when it leaves.
    const auto p = parse(
        "Dec 17 10:00:00 h sshd[1]: Failed publickey for invalid user x from 192.0.2.99 port 1 ssh2 "
        "from 203.0.113.8 port 40000 ssh2: ED25519 SHA256:abc");
    EXPECT_NE(field(p, "ip"), "192.0.2.99");
    const auto closed =
        parse("Dec 17 10:00:00 h sshd[1]: Connection closed by invalid user x 192.0.2.99 port 1 203.0.113.8 port 40000 "
              "[preauth]");
    EXPECT_EQ(field(closed, "ip"), "203.0.113.8");
}

TEST(SshSpoofing, AcceptedLoginsNameARealAccount) {
    const auto p = parse(
        "Dec 17 10:00:00 h sshd[1]: Accepted publickey for deploy from 203.0.113.9 port 40000 ssh2: "
        "ED25519-CERT SHA256:abc ID ci from 192.0.2.99 port 1 ssh2: x (serial 1) CA ED25519 SHA256:def");
    EXPECT_EQ(p.emit_type, "ssh_success");
    EXPECT_EQ(field(p, "ip"), "203.0.113.9");
    EXPECT_EQ(field(p, "user"), "deploy");
}

TEST(SshProbes, EachKindScoresAndPlainClosesDont) {
    struct Want {
        const char* line;
        int score;
        const char* ip;
    };
    const Want probes[] = {
        {"Dec 17 10:00:00 h sshd-session[1]: banner exchange: Connection from 198.51.100.7 port 1: invalid format", 5,
         "198.51.100.7"},
        {"Dec 17 10:00:00 h sshd[1]: Bad protocol version identification 'GET / HTTP/1.1 from 192.0.2.99' from "
         "198.51.100.8 port 1",
         5, "198.51.100.8"},
        {"Dec 17 10:00:00 h sshd-session[1]: banner exchange: Connection from 198.51.100.9 port 1: could not read "
         "protocol version",
         5, "198.51.100.9"},
        {"Dec 17 10:00:00 h sshd-session[1]: fatal: Unable to negotiate with 198.51.100.10 port 1: no matching cipher "
         "found. Their offer: aes128-cbc [preauth]",
         3, "198.51.100.10"},
        {"Dec 17 10:00:00 h sshd[1]: Timeout before authentication for connection from 198.51.100.11 to 192.0.2.1, "
         "pid = 4",
         3, "198.51.100.11"},
        {"Dec 17 10:00:00 h sshd[1]: fatal: Timeout before authentication for 198.51.100.12 port 1", 3, "198.51.100.12"},
        {"Dec 17 10:00:00 h sshd[1]: ssh_dispatch_run_fatal: Connection from 198.51.100.13 port 1: message "
         "authentication code incorrect [preauth]",
         3, "198.51.100.13"},
        {"Dec 17 10:00:00 h sshd[1]: drop connection #0 from [198.51.100.14]:1 on [192.0.2.1]:22 penalty: caused crash",
         10, "198.51.100.14"},
    };
    for (const auto& w : probes) {
        const auto p = parse(w.line);
        EXPECT_EQ(p.emit_type, "ssh_probe") << w.line;
        EXPECT_EQ(p.score, w.score) << w.line;
        EXPECT_EQ(field(p, "ip"), w.ip) << w.line;
        EXPECT_FALSE(field(p, "detail").empty()) << w.line;
    }
    // What banner grabs, port checks and load balancer health checks leave,
    // and sshd's penalties for things other rules already count.
    for (const char* quiet : {
             "Dec 17 10:00:00 h sshd-session[1]: Connection closed by 198.51.100.20 port 1",
             "Dec 17 10:00:00 h sshd[1]: error: kex_exchange_identification: Connection closed by remote host",
             "Dec 17 10:00:00 h sshd[1]: Did not receive identification string from 198.51.100.21 port 1",
             "Dec 17 10:00:00 h sshd[1]: drop connection #0 from [198.51.100.22]:1 on [192.0.2.1]:22 penalty: "
             "connections without attempting authentication",
             "Dec 17 10:00:00 h sshd[1]: drop connection #0 from [198.51.100.23]:1 on [192.0.2.1]:22 past MaxStartups",
         }) {
        EXPECT_NE(parse(quiet).emit_type, "ssh_probe") << quiet;
    }
}

TEST(SshProbes, AbandonedLoginsNameTheAccount) {
    const auto p = parse("Dec 17 10:00:00 h sshd[1]: Connection closed by authenticating user root 203.0.113.9 port 1 "
                         "[preauth]");
    EXPECT_EQ(p.emit_type, "ssh_preauth_close");
    EXPECT_EQ(field(p, "detail"), "left without logging in");
    EXPECT_EQ(field(p, "user"), "root");
    const auto grab = parse("Dec 17 10:00:00 h sshd[1]: Connection closed by 203.0.113.9 port 1 [preauth]");
    EXPECT_EQ(grab.emit_type, "ssh_preauth_close");
    EXPECT_EQ(field(grab, "detail"), "");
}

TEST(SubnetRules, EachAddressIsBlockedNeverTheRange) {
    RuleEngine engine{write_rules(R"(
- name: SUBNET
  type: threshold
  match_type: ssh_failed
  group_by: src_net
  distinct: src_ip
  alert_each: true
  threshold: 3
  window_seconds: 3600
  reset_on: [ssh_success]
  severity: high
  action: block
  block_seconds: 3600
)")};
    EXPECT_TRUE(engine.process(failed("198.51.100.1", kT0)).empty());
    EXPECT_TRUE(engine.process(failed("198.51.100.1", kT0 + 1)).empty());  // the same one again
    EXPECT_TRUE(engine.process(failed("198.51.100.2", kT0 + 2)).empty());
    EXPECT_TRUE(engine.process(failed("198.51.99.3", kT0 + 3)).empty());    // another /24
    auto first = engine.process(failed("198.51.100.3", kT0 + 4));
    ASSERT_EQ(first.size(), 3u);
    std::set<std::string> who;
    for (const auto& a : first) who.insert(a.src_ip);
    EXPECT_EQ(who, (std::set<std::string>{"198.51.100.1", "198.51.100.2", "198.51.100.3"}));
    // Flagged for the window: a new address fires at once, a known one doesn't.
    auto next = engine.process(failed("198.51.100.4", kT0 + 5));
    ASSERT_EQ(next.size(), 1u);
    EXPECT_EQ(next[0].src_ip, "198.51.100.4");
    EXPECT_TRUE(engine.process(failed("198.51.100.4", kT0 + 6)).empty());
    EXPECT_TRUE(engine.process(failed("198.51.100.1", kT0 + 7)).empty());
    // After the window it takes three again.
    EXPECT_TRUE(engine.process(failed("198.51.100.5", kT0 + 3601 * 1000)).empty());
    // A login from the /24 clears it.
    RuleEngine engine2{write_rules(R"(
- name: SUBNET
  type: threshold
  match_type: ssh_failed
  group_by: src_net
  distinct: src_ip
  alert_each: true
  threshold: 3
  window_seconds: 3600
  reset_on: [ssh_success]
  severity: high
  action: block
  block_seconds: 3600
)")};
    engine2.process(failed("192.0.2.1", kT0));
    engine2.process(failed("192.0.2.2", kT0 + 1));
    Event ok = failed("192.0.2.3", kT0 + 2);
    ok.type = "ssh_success";
    engine2.process(ok);
    EXPECT_TRUE(engine2.process(failed("192.0.2.4", kT0 + 3)).empty());
}

TEST(SubnetRules, ConfigChecks) {
    EXPECT_THROW(RuleEngine{write_rules(R"(
- name: BAD
  type: threshold
  match_type: ssh_failed
  group_by: src_net
  alert_each: true
  threshold: 3
  window_seconds: 60
  severity: high
)")},
                 std::runtime_error);  // alert_each without distinct: src_ip
    // Grouped by subnet without alert_each: the alert names no address.
    RuleEngine plain{write_rules(R"(
- name: NET
  type: threshold
  match_type: ssh_failed
  group_by: src_net
  distinct: src_ip
  threshold: 2
  window_seconds: 60
  severity: high
)")};
    plain.process(failed("198.51.100.1", kT0));
    auto a = plain.process(failed("198.51.100.2", kT0 + 1));
    ASSERT_EQ(a.size(), 1u);
    EXPECT_EQ(a[0].src_ip, "");
}

TEST(WarmUp, LongRulesCarryTheirCountsOverARestart) {
    const std::string db = tmp_path("warm_") + std::to_string(getpid()) + ".db";
    std::filesystem::remove(db);
    const std::string rules = write_rules(R"(
- name: SLOW
  type: threshold
  match_type: ssh_failed
  threshold: 5
  window_seconds: 86400
  reset_on: [ssh_success]
  severity: high
  action: block
  block_seconds: 600
- name: FAST
  type: threshold
  match_type: ssh_failed
  threshold: 5
  window_seconds: 60
  severity: high
  action: block
  block_seconds: 600
- name: PROBE
  type: threshold
  match_type: ssh_probe
  sum: score
  threshold: 10
  window_seconds: 3600
  severity: high
  action: block
  block_seconds: 600
)");
    const int64_t now = evtime::now_ms();
    {
        Storage storage(db);
        for (int i = 0; i < 4; i++) storage.insert_event(failed("203.0.113.9", now - (4 - i) * 1000));
        Event probe;
        probe.type = "ssh_probe";
        probe.source = "ssh_log";
        probe.src_ip = "203.0.113.10";
        probe.score = 5;
        probe.event_time_ms = now - 500;
        probe.ts_iso = evtime::to_iso(probe.event_time_ms);
        storage.insert_event(probe);
        storage.flush();
    }
    Storage storage(db);
    RuleEngine engine{rules};
    EXPECT_EQ(engine.warm_window_ms(), 86400000);
    const auto types = engine.warm_types();
    EXPECT_EQ(types, (std::vector<std::string>{"ssh_failed", "ssh_probe", "ssh_success"}));
    const auto stored = storage.recent_events(now - engine.warm_window_ms(), types, 1000);
    ASSERT_EQ(stored.size(), 5u);
    EXPECT_EQ(stored.back().score, 5);
    EXPECT_EQ(engine.warm_up(stored), 5u);
    // The fifth failure after the restart: the day-long rule fires, the
    // minute-long one didn't keep its count (it isn't warmed).
    auto a = engine.process(failed("203.0.113.9", now));
    ASSERT_EQ(a.size(), 1u);
    EXPECT_EQ(a[0].rule, "SLOW");
    // The probe's 5 points were kept: 5 more reach 10.
    Event probe;
    probe.type = "ssh_probe";
    probe.src_ip = "203.0.113.10";
    probe.score = 5;
    probe.event_time_ms = now;
    auto b = engine.process(probe);
    ASSERT_EQ(b.size(), 1u);
    EXPECT_EQ(b[0].rule, "PROBE");
    std::filesystem::remove(db);
}

TEST(Risk, AlertsAddUpAndDecay) {
    RiskBook book;
    Alert a;
    a.src_ip = "203.0.113.9";
    a.rule = "SSH_BRUTE_FORCE";
    a.severity = "high";
    a.service = "ssh";
    EXPECT_FALSE(book.add(a, kT0));
    auto r = book.get("203.0.113.9");
    ASSERT_TRUE(r);
    EXPECT_DOUBLE_EQ(r->score, 25);
    EXPECT_NEAR(RiskBook::decayed(*r, kT0 + RiskBook::kHalfLife), 12.5, 1e-9);
    a.severity = "medium";
    EXPECT_FALSE(book.add(a, kT0 + RiskBook::kHalfLife));  // still SSH only
    EXPECT_NEAR(book.get("203.0.113.9")->score, 22.5, 1e-9);
    EXPECT_EQ(book.get("203.0.113.9")->alerts, 2);
}

TEST(Risk, TwoServicesMakeACrossServiceEventOnceADay) {
    std::vector<RiskRow> saved;
    RiskBook book{[&](const RiskRow& r) { saved.push_back(r); }};
    Alert ssh;
    ssh.src_ip = "203.0.113.9";
    ssh.rule = "SSH_BRUTE_FORCE";
    ssh.severity = "high";
    ssh.service = "ssh";
    Alert web = ssh;
    web.rule = "HTTP_SQLI";
    web.service = "web";
    EXPECT_FALSE(book.add(ssh, kT0));
    auto cross = book.add(web, kT0 + 3 * RiskBook::kDay);
    ASSERT_TRUE(cross);
    EXPECT_EQ(cross->type, "risk_cross_service");
    EXPECT_EQ(cross->src_ip, "203.0.113.9");
    EXPECT_NE(cross->detail.find("ssh, web"), std::string::npos);
    EXPECT_FALSE(book.add(web, kT0 + 3 * RiskBook::kDay + 1000));  // once a day
    EXPECT_TRUE(book.add(ssh, kT0 + 4 * RiskBook::kDay + 1000));    // the next day, still both
    EXPECT_EQ(saved.size(), 4u);
    // Services more than two weeks apart don't make one attacker.
    RiskBook other;
    EXPECT_FALSE(other.add(ssh, kT0));
    EXPECT_FALSE(other.add(web, kT0 + 15 * RiskBook::kDay));
}

TEST(Risk, ForgeableAndSourcelessAlertsAddNothing) {
    RiskBook book;
    Alert scan;
    scan.src_ip = "203.0.113.9";
    scan.rule = "PORT_SCAN";
    scan.severity = "high";
    scan.service = "network";
    scan.spoofable = true;
    EXPECT_FALSE(book.add(scan, kT0));
    Alert global;
    global.rule = "SSH_CREDENTIAL_STUFFING";
    global.severity = "high";
    global.service = "ssh";
    EXPECT_FALSE(book.add(global, kT0));
    Alert itself;
    itself.src_ip = "203.0.113.9";
    itself.rule = "RISK_CROSS_SERVICE";
    itself.severity = "high";
    itself.service = "";
    EXPECT_FALSE(book.add(itself, kT0));
    EXPECT_EQ(book.size(), 0u);
}

TEST(Risk, RulesKnowTheirService) {
    RuleEngine engine{"config/rules.yaml"};
    std::unordered_map<std::string, std::string> svc;
    for (const auto& r : engine.get_rules()) svc[r.name] = r.service;
    EXPECT_EQ(svc["SSH_BRUTE_FORCE"], "ssh");
    EXPECT_EQ(svc["HTTP_SQLI"], "web");
    EXPECT_EQ(svc["DNS_TUNNEL"], "dns");
    EXPECT_EQ(svc["PORT_SCAN"], "network");
    EXPECT_EQ(svc["RISK_CROSS_SERVICE"], "");
}

TEST(Risk, StoredAndReadBack) {
    const std::string db = tmp_path("risk_") + std::to_string(getpid()) + ".db";
    std::filesystem::remove(db);
    {
        Storage storage(db);
        RiskBook book{[&](const RiskRow& r) { storage.save_risk(r); }};
        Alert a;
        a.src_ip = "2001:db8::/64";
        a.rule = "HTTP_XSS";
        a.severity = "critical";
        a.service = "web";
        book.add(a, kT0);
    }
    Storage storage(db);
    const auto rows = storage.load_risk(kT0 - 1000, 10);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].ip, "2001:db8::/64");
    EXPECT_DOUBLE_EQ(rows[0].score, 50);
    EXPECT_EQ(rows[0].web_ms, kT0);
    EXPECT_EQ(rows[0].last_rule, "HTTP_XSS");
    RiskBook book;
    book.load(rows);
    EXPECT_TRUE(book.get("2001:db8::/64"));
    std::filesystem::remove(db);
}
