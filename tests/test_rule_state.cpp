// SPDX-License-Identifier: MIT
// Event time, bounded rule state, and SSH parser coverage.
#include <gtest/gtest.h>
#include <cstdio>
#include <atomic>
#include <fstream>
#include <thread>
#include <string>
#include <unistd.h>
#include "event_time.h"
#include "log_parser.h"
#include "replay_core.h"
#include "rule_engine.h"
#include "test_support.h"

namespace {

std::string write_rules(const std::string& body) {
    static int n = 0;
    std::string path = tmp_path("test_rule_state_rules_") + std::to_string(getpid()) + "_" + std::to_string(n++) + ".yaml";
    std::ofstream(path) << body;
    return path;
}

const char* kBrute = R"(
- name: BRUTE
  type: threshold
  match_type: ssh_failed
  threshold: 5
  window_seconds: 60
  severity: high
  mitre: T1110
  action: block
  block_seconds: 600
)";

const char* kSeq = R"(
- name: SEQ
  type: sequence
  steps: [port_scan, ssh_failed]
  within_seconds: 120
  severity: critical
  mitre: T1046
  action: block
  block_seconds: 600
)";

Event ev(const std::string& type, const std::string& ip, int64_t t_ms) {
    Event e;
    e.type = type;
    e.src_ip = ip;
    e.event_time_ms = t_ms;
    e.severity = 3;
    return e;
}

const int64_t T0 = 1796838858000;  // 2026-12-09T17:54:18Z

}  // namespace

// ---------------- event_time.h ----------------
TEST(EventTime, Iso8601WithZoneAndFraction) {
    EXPECT_EQ(evtime::parse_iso8601("2026-12-09T17:54:18Z"), T0);
    EXPECT_EQ(evtime::parse_iso8601("2026-12-09T23:24:18.250+05:30"), T0 + 250);
    EXPECT_EQ(evtime::parse_iso8601("2026-12-09T17:54:18.123456+0000"), T0 + 123);
    EXPECT_EQ(evtime::parse_iso8601("not a time"), 0);
}

TEST(EventTime, NginxTimeLocal) {
    EXPECT_EQ(evtime::parse_nginx("09/Dec/2026:23:24:18 +0530"), T0);
    EXPECT_EQ(evtime::parse_nginx("09/Dec/2026:17:54:18 +0000"), T0);
    EXPECT_EQ(evtime::parse_nginx("09/Foo/2026:17:54:18 +0000"), 0);
}

TEST(EventTime, SyslogUsesLocalTimeAndInfersYear) {
    setenv("TZ", "UTC", 1);
    tzset();
    EXPECT_EQ(evtime::parse_syslog("Dec  9 17:54:18", T0), T0);
    // A late-December line read in early January belongs to last year.
    int64_t jan2 = evtime::parse_iso8601("2027-01-02T00:00:00Z");
    EXPECT_EQ(evtime::parse_syslog("Dec 31 23:00:00", jan2), evtime::parse_iso8601("2026-12-31T23:00:00Z"));
    EXPECT_EQ(evtime::parse("Dec  9 17:54:18", "auto", T0), T0);
    EXPECT_EQ(evtime::parse("2026-12-09T17:54:18Z"), T0);
}

// ---------------- SSH parser coverage ----------------
struct SshCase { const char* line; const char* type; const char* ip; const char* user; };

TEST(SshParserCoverage, RecognisesEveryRelevantSshdLine) {
    LogParser p("config/parsers/s01-parse/ssh-auth.yaml");
    const SshCase cases[] = {
        {"Dec  9 17:54:18 host sshd[11]: Failed password for root from 203.0.113.9 port 4000 ssh2", "ssh_failed", "203.0.113.9", "root"},
        {"Dec  9 17:54:18 host sshd[11]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2", "ssh_failed", "203.0.113.9", "admin"},
        {"Dec  9 17:54:18 host sshd[11]: Failed publickey for git from 203.0.113.9 port 4000 ssh2: RSA SHA256:abcdef", "ssh_failed", "203.0.113.9", "git"},
        {"Dec  9 17:54:18 host sshd[11]: Failed password for root from 2001:db8::7 port 4000 ssh2", "ssh_failed", "2001:db8::7", "root"},
        {"Dec  9 17:54:18 host sshd[11]: Invalid user oracle from 203.0.113.9 port 4000", "ssh_invalid_user", "203.0.113.9", "oracle"},
        {"Dec  9 17:54:18 host sshd[11]: error: maximum authentication attempts exceeded for root from 203.0.113.9 port 4000 ssh2 [preauth]", "ssh_max_auth", "203.0.113.9", "root"},
        {"Dec  9 17:54:18 host sshd[11]: Connection closed by invalid user test 203.0.113.9 port 4000 [preauth]", "ssh_preauth_close", "203.0.113.9", "test"},
        {"Dec  9 17:54:18 host sshd[11]: Connection closed by 203.0.113.9 port 4000 [preauth]", "ssh_preauth_close", "203.0.113.9", nullptr},
        {"Dec  9 17:54:18 host sshd[11]: Received disconnect from 203.0.113.9 port 4000:11: Bye Bye [preauth]", "ssh_preauth_close", "203.0.113.9", nullptr},
        {"Dec  9 17:54:18 host sshd[11]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root", "ssh_pam_failure", "203.0.113.9", "root"},
        {"Dec  9 17:54:18 host sshd[11]: Accepted password for alice from 203.0.113.9 port 4000 ssh2", "ssh_success", "203.0.113.9", "alice"},
        {"Dec  9 17:54:18 host sshd[11]: Accepted publickey for alice from 203.0.113.9 port 4000 ssh2: ED25519 SHA256:xyz", "ssh_success", "203.0.113.9", "alice"},
        {"2026-12-09T17:54:18.120+00:00 host sshd-session[11]: Failed password for bob from 203.0.113.9 port 4000 ssh2", "ssh_failed", "203.0.113.9", "bob"},
    };
    for (const auto& c : cases) {
        ParsedLine r;
        ASSERT_TRUE(p.parse_line(c.line, r, T0)) << c.line;
        EXPECT_EQ(r.emit_type, c.type) << c.line;
        EXPECT_EQ(r.fields["ip"], c.ip) << c.line;
        if (c.user) { EXPECT_EQ(r.fields["user"], c.user) << c.line; }
        EXPECT_GT(r.event_time_ms, 0) << c.line;
    }
    ParsedLine r;
    EXPECT_FALSE(p.parse_line("Dec  9 17:54:18 host sshd[11]: Server listening on 0.0.0.0 port 22.", r));
}

TEST(ParserTime, NginxLineCarriesEventTime) {
    LogParser p("config/parsers/s01-parse/nginx-access.yaml");
    ParsedLine r;
    ASSERT_TRUE(p.parse_line(R"(203.0.113.9 - - [09/Dec/2026:23:24:18 +0530] "GET /x HTTP/1.1" 200 5 "-" "curl/8")", r));
    EXPECT_EQ(r.event_time_ms, T0);
    EXPECT_EQ(r.fields["target"], "/x");
}

// ---------------- event-time windows ----------------
TEST(EventTimeWindows, SlowAttemptsDoNotFireEvenIfProcessedInstantly) {
    RuleEngine re(write_rules(kBrute));
    size_t alerts = 0;
    // five failures, one every 20 s: never 5 inside 60 s of EVENT time, even
    // though the engine processes them in microseconds (offline replay).
    for (int i = 0; i < 5; i++) alerts += re.process(ev("ssh_failed", "203.0.113.9", T0 + i * 20000)).size();
    EXPECT_EQ(alerts, 0u);
}

TEST(EventTimeWindows, FastAttemptsFireOnTheFifth) {
    RuleEngine re(write_rules(kBrute));
    size_t fired_at = 0;
    for (int i = 1; i <= 5; i++) {
        if (!re.process(ev("ssh_failed", "203.0.113.9", T0 + i * 3000)).empty()) fired_at = i;
    }
    EXPECT_EQ(fired_at, 5u);
}

TEST(EventTimeWindows, SlightlyOutOfOrderEventsStillCount) {
    RuleEngine re(write_rules(kBrute));
    const int64_t order[] = {5000, 1000, 3000, 2000, 4000};  // all inside 60 s
    size_t alerts = 0;
    for (int64_t o : order) alerts += re.process(ev("ssh_failed", "203.0.113.9", T0 + o)).size();
    EXPECT_EQ(alerts, 1u);
}

TEST(EventTimeWindows, ReplayFollowsTheLogsOwnTiming) {
    RuleEngine slow(write_rules(kBrute)), fast(write_rules(kBrute));
    LogParser p("config/parsers/s01-parse/ssh-auth.yaml");
    std::vector<std::string> slow_lines, fast_lines;
    for (int i = 0; i < 6; i++) {
        char a[160], b[160];
        std::snprintf(a, sizeof a, "2026-12-09T17:%02d:00Z host sshd[1]: Failed password for root from 203.0.113.9 port %d ssh2", 10 + i * 2, 4000 + i);
        std::snprintf(b, sizeof b, "2026-12-09T17:10:%02dZ host sshd[1]: Failed password for root from 203.0.113.9 port %d ssh2", i * 5, 4000 + i);
        slow_lines.push_back(a);
        fast_lines.push_back(b);
    }
    auto rs = replay_lines(slow_lines, p, nullptr, slow);
    auto rf = replay_lines(fast_lines, p, nullptr, fast);
    EXPECT_EQ(rs.alerts.size(), 0u) << "one attempt every 2 minutes must not look like a burst";
    EXPECT_EQ(rf.alerts.size(), 1u);
    EXPECT_EQ(rs.lines_without_time, 0);
}

// ---------------- bounded state ----------------
TEST(BoundedState, TrackedSourcesNeverExceedTheCap) {
    RuleEngine re(write_rules(kBrute), /*max_tracked_per_rule=*/1000);
    for (int i = 0; i < 5000; i++) {
        std::string ip = "10." + std::to_string(i / 65536) + "." + std::to_string((i / 256) % 256) + "." + std::to_string(i % 256);
        re.process(ev("ssh_failed", ip, T0 + i));  // all inside one window: nothing can be swept
    }
    EXPECT_LE(re.tracked_sources(), 1000u);
    EXPECT_EQ(re.tracking_overflow(), 4000u);
}

TEST(BoundedState, SweepFreesExpiredState) {
    RuleEngine re(write_rules(std::string(kBrute) + kSeq));
    for (int i = 0; i < 300; i++) {
        std::string ip = "10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256);
        re.process(ev("ssh_failed", ip, T0));
        re.process(ev("port_scan", ip, T0));
    }
    EXPECT_EQ(re.tracked_sources(), 600u);
    re.sweep(T0 + 10 * 60 * 1000);
    EXPECT_EQ(re.tracked_sources(), 0u);
}

TEST(BoundedState, NonMatchingEventsCreateNoSequenceState) {
    RuleEngine re(write_rules(kSeq));
    for (int i = 0; i < 1000; i++) {
        re.process(ev("icmp_seen", "10.1." + std::to_string(i / 256) + "." + std::to_string(i % 256), T0));
    }
    EXPECT_EQ(re.tracked_sources(), 0u);
}

TEST(BoundedState, OldStateIsEvictedAsEventTimeAdvances) {
    RuleEngine re(write_rules(kBrute));
    for (int i = 0; i < 100; i++) re.process(ev("ssh_failed", "10.2.0." + std::to_string(i), T0));
    // much later, ordinary traffic drives the watermark forward; the periodic
    // sweep (every 10 s of event time) must drop the stale windows by itself
    re.process(ev("ssh_failed", "10.3.0.1", T0 + 5 * 60 * 1000));
    EXPECT_EQ(re.tracked_sources(), 1u);
}

TEST(SequenceRule, StillFiresAndExpiresOnEventTime) {
    RuleEngine re(write_rules(kSeq));
    EXPECT_TRUE(re.process(ev("port_scan", "203.0.113.5", T0)).empty());
    EXPECT_EQ(re.process(ev("ssh_failed", "203.0.113.5", T0 + 30000)).size(), 1u);
    EXPECT_TRUE(re.process(ev("port_scan", "203.0.113.6", T0)).empty());
    EXPECT_TRUE(re.process(ev("ssh_failed", "203.0.113.6", T0 + 5 * 60 * 1000)).empty()) << "outside within_seconds";
}

TEST(EventTime, UtcConversionMatchesTimegmEveryDay1970To2100) {
    for (int y = 1970; y <= 2100; y++) {
        for (int m = 0; m < 12; m++) {
            for (int d = 1; d <= 28; d += 9) {
                struct tm t{};
                t.tm_year = y - 1900; t.tm_mon = m; t.tm_mday = d; t.tm_hour = 13; t.tm_min = 7; t.tm_sec = 5;
                ASSERT_EQ(evtime::utc_seconds(y, m, d, 13, 7, 5), static_cast<int64_t>(timegm(&t)))
                    << y << "-" << m + 1 << "-" << d;
            }
        }
    }
}

// ---- reload ----
namespace {
std::string write_rules(const std::string& name, const std::string& yaml) {
    std::string path = tmp_path(name) + std::to_string(getpid()) + ".yaml";
    std::ofstream(path) << yaml;
    return path;
}
Event failed_login(int64_t t) {
    Event e{"", "ssh_log", "ssh_failed", "203.0.113.50", "root", 3};
    e.event_time_ms = t;
    return e;
}
const char* kReloadBrute = "- {name: BRUTE, type: threshold, match_type: ssh_failed, threshold: 5, window_seconds: 600, "
                     "severity: high, action: alert}\n";
}  // namespace

TEST(RuleReload, UnchangedRulesKeepTheirCounts) {
    RuleEngine engine(write_rules("reload_a_", kReloadBrute));
    int64_t t = 1796000000000;
    for (int i = 0; i < 4; i++) EXPECT_TRUE(engine.process(failed_login(t += 1000)).empty());
    // same rule plus a new one: BRUTE keeps its 4
    RuleEngine fresh(write_rules("reload_b_", std::string(kReloadBrute) +
                                                  "- {name: OTHER, type: threshold, match_type: ssh_success, threshold: 1, "
                                                  "window_seconds: 60, severity: low, action: alert}\n"));
    EXPECT_EQ(engine.adopt_rules(fresh), 1u);
    EXPECT_EQ(engine.get_rules().size(), 2u);
    EXPECT_EQ(engine.process(failed_login(t += 1000)).size(), 1u);
}

TEST(RuleReload, NewThresholdAppliesToTheKeptCount) {
    RuleEngine engine(write_rules("reload_c_", kReloadBrute));
    int64_t t = 1796000000000;
    for (int i = 0; i < 3; i++) engine.process(failed_login(t += 1000));
    RuleEngine fresh(write_rules("reload_d_", "- {name: BRUTE, type: threshold, match_type: ssh_failed, threshold: 4, "
                                              "window_seconds: 600, severity: high, action: alert}\n"));
    EXPECT_EQ(engine.adopt_rules(fresh), 0u);
    EXPECT_EQ(engine.process(failed_login(t += 1000)).size(), 1u);
}

TEST(RuleReload, ChangedRuleStartsEmpty) {
    RuleEngine engine(write_rules("reload_e_", kReloadBrute));
    int64_t t = 1796000000000;
    for (int i = 0; i < 4; i++) engine.process(failed_login(t += 1000));
    // now counted per user: the old per-address counts mean something else
    RuleEngine fresh(write_rules("reload_f_", "- {name: BRUTE, type: threshold, match_type: ssh_failed, threshold: 5, "
                                              "window_seconds: 600, group_by: user, severity: high, action: alert}\n"));
    EXPECT_EQ(engine.adopt_rules(fresh), 1u);
    EXPECT_TRUE(engine.process(failed_login(t += 1000)).empty());
}

// A reload lands while events are being processed (TSan checks this).
TEST(RuleReload, WhileEventsFlow) {
    RuleEngine engine(write_rules("reload_g_", kReloadBrute));
    RuleEngine fresh(write_rules("reload_h_", kReloadBrute));
    std::atomic<bool> stop{false};
    std::thread feeder([&] {
        int64_t t = 1796000000000;
        while (!stop) engine.process(failed_login(t += 10));
    });
    for (int i = 0; i < 200; i++) engine.adopt_rules(fresh);
    stop = true;
    feeder.join();
    EXPECT_EQ(engine.get_rules().size(), 1u);
}
