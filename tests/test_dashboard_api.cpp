// SPDX-License-Identifier: MIT
// local-api's dashboard JSON (dashboard_api.h) and Storage::query_rows.
#include <gtest/gtest.h>

#include <ctime>
#include <filesystem>
#include <string>

#include "dashboard_api.h"
#include "storage.h"
#include "test_support.h"

namespace {

int64_t now_ms() { return static_cast<int64_t>(std::time(nullptr)) * 1000; }

Event ssh_failed(const std::string& ip, int64_t ms) {
    Event e;
    e.source = "ssh";
    e.type = "ssh_failed";
    e.src_ip = ip;
    e.user = "admin";
    e.severity = 3;
    e.event_time_ms = ms;
    return e;
}

Alert alert(const std::string& rule, const std::string& ip, const std::string& sev, int64_t ms) {
    Alert a{};
    a.rule = rule;
    a.src_ip = ip;
    a.severity = sev;
    a.mitre = "T1110";
    a.action = "block";
    a.block_seconds = 600;
    a.ts_ms = ms;
    return a;
}

struct DashboardDb : ::testing::Test {
    std::string path = tmp_path("dashboard.db");
    void SetUp() override { std::filesystem::remove(path); }
    void TearDown() override { std::filesystem::remove(path); }
};

}  // namespace

TEST_F(DashboardDb, QueryRowsRefusesWrites) {
    Storage s(path);
    EXPECT_THROW(s.query_rows("DELETE FROM alerts"), std::runtime_error);
    EXPECT_THROW(s.query_rows("UPDATE decisions SET action = 'unblock'"), std::runtime_error);
    EXPECT_THROW(s.query_rows("SELECT 1; DELETE FROM alerts"), std::runtime_error);
    EXPECT_THROW(s.query_rows("PRAGMA user_version = 1"), std::runtime_error);
    auto rows = s.query_rows("SELECT ? AS n, ? AS t, NULL AS z", {int64_t{7}, std::string("x")});
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0]["n"], 7);
    EXPECT_EQ(rows[0]["t"], "x");
    EXPECT_TRUE(rows[0]["z"].is_null());
}

TEST_F(DashboardDb, EmptyDatabaseGivesAnEmptyOverview) {
    Storage s(path);
    auto o = dashboard::overview(s, now_ms(), 1234);
    EXPECT_FALSE(o["health"]["running"]);
    EXPECT_EQ(o["health"]["db_size_bytes"], 1234);
    EXPECT_TRUE(o["blocks"].empty());
    EXPECT_EQ(o["totals"]["alerts_24h"], 0);
    EXPECT_TRUE(o["alert_timeline"].empty());
    EXPECT_TRUE(dashboard::feed(s, 50).empty());
}

TEST_F(DashboardDb, OverviewReflectsBlocksAlertsAndHealth) {
    Storage s(path);
    const int64_t now = now_ms();
    s.insert_metrics(static_cast<uint64_t>(now / 1000) - 1, 10, 100, 80, 15, 5, 0, 200, "ENFORCE");
    s.insert_alert(alert("SSH_BRUTE_FORCE", "198.51.100.21", "high", now - 30000));
    s.insert_alert(alert("HTTP_SQLI", "203.0.113.77", "critical", now - 20000));
    s.insert_alert(alert("HTTP_SQLI", "203.0.113.77", "critical", now - 90LL * 60 * 1000));  // outside the strip
    s.insert_decision({"198.51.100.21", "block", "SSH_BRUTE_FORCE", "SSH_BRUTE_FORCE", now / 1000 + 600, 600, "h"});
    s.insert_decision({"192.0.2.9", "block", "manual", "manual", now / 1000 + 600, 600, "h"});
    s.insert_decision({"192.0.2.9", "unblock", "manual", "manual", 0, 0, "h"});           // lifted
    s.insert_decision({"192.0.2.10", "block", "manual", "manual", now / 1000 - 5, 600, "h"});  // expired
    s.write_counters(static_cast<uint64_t>(now / 1000), {{"kernel_events_lost", 3}});
    s.flush();

    auto o = dashboard::overview(s, now, 0);
    EXPECT_TRUE(o["health"]["running"]);
    EXPECT_EQ(o["health"]["engine_mode"], "ENFORCE");
    EXPECT_EQ(o["health"]["counters"]["kernel_events_lost"], 3);
    ASSERT_EQ(o["blocks"].size(), 1u);
    EXPECT_EQ(o["blocks"][0]["ip"], "198.51.100.21");
    EXPECT_EQ(o["totals"]["active_blocks"], 1);
    EXPECT_EQ(o["totals"]["alerts_24h"], 3);  // the 90-minute-old one counts here, not on the strip
    EXPECT_EQ(o["totals"]["packets_dropped"], 10);
    EXPECT_EQ(o["protocols"]["tcp"], 80);
    int strip_total = 0;
    for (const auto& m : o["alert_timeline"]) strip_total += m["n"].get<int>();
    EXPECT_EQ(strip_total, 2);
    ASSERT_FALSE(o["top_rules"].empty());
    EXPECT_EQ(o["top_rules"][0]["rule"], "HTTP_SQLI");  // twice in 24 h
}

TEST_F(DashboardDb, StaleOrOfflineEngineIsNotRunning) {
    Storage s(path);
    const int64_t now = now_ms();
    s.insert_metrics(static_cast<uint64_t>(now / 1000) - 60, 0, 0, 0, 0, 0, 0, 200, "ENFORCE");
    EXPECT_FALSE(dashboard::overview(s, now, 0)["health"]["running"]);  // a minute old
    s.insert_metrics(static_cast<uint64_t>(now / 1000), 0, 0, 0, 0, 0, 0, 200, "ENFORCE");
    EXPECT_TRUE(dashboard::overview(s, now, 0)["health"]["running"]);
    s.mark_offline(static_cast<uint64_t>(now / 1000));
    EXPECT_FALSE(dashboard::overview(s, now, 0)["health"]["running"]);
}

TEST_F(DashboardDb, FeedIsNewestFirstAndLimited) {
    Storage s(path);
    const int64_t now = now_ms();
    for (int i = 0; i < 20; ++i) s.insert_event(ssh_failed("198.51.100.21", now - 60000 + i * 1000));
    s.insert_alert(alert("SSH_BRUTE_FORCE", "198.51.100.21", "high", now - 1000));
    s.insert_action({"2026-12-12T10:00:00Z", "198.51.100.21", "block", "SSH_BRUTE_FORCE"});
    s.flush();
    auto f = dashboard::feed(s, 10);
    ASSERT_EQ(f.size(), 10u);
    for (std::size_t i = 1; i < f.size(); ++i) EXPECT_GE(f[i - 1]["ts_ms"].get<int64_t>(), f[i]["ts_ms"].get<int64_t>());
    EXPECT_EQ(f[0]["kind"], "alert");
    EXPECT_EQ(f[0]["type"], "SSH_BRUTE_FORCE");
    EXPECT_EQ(dashboard::feed(s, 100000).size(), 22u);  // clamped to 500, all 22 rows
    EXPECT_EQ(dashboard::feed(s, -5).size(), 1u);       // at least 1
}

TEST_F(DashboardDb, AlertDetailHasEvidence) {
    Storage s(path);
    const int64_t now = now_ms();
    for (int i = 0; i < 8; ++i) s.insert_event(ssh_failed("198.51.100.21", now - 20000 + i * 1000));
    s.insert_event(ssh_failed("198.51.100.99", now - 5000));  // someone else
    s.insert_alert(alert("SSH_BRUTE_FORCE", "198.51.100.21", "high", now));
    s.flush();
    const int64_t id = s.query_rows("SELECT MAX(id) AS id FROM alerts")[0]["id"].get<int64_t>();
    auto d = dashboard::alert_detail(s, id);
    ASSERT_FALSE(d.is_null());
    EXPECT_EQ(d["alert"]["rule"], "SSH_BRUTE_FORCE");
    EXPECT_EQ(d["events"].size(), 8u);
    EXPECT_TRUE(dashboard::alert_detail(s, id + 100).is_null());
}
