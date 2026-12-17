// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <unistd.h>
#include "storage.h"
#include "event_time.h"
#include "test_support.h"

namespace {

std::string fresh_db_path() {
    return tmp_path("test_storage_") + std::to_string(getpid()) + "_" +
           std::to_string(reinterpret_cast<uintptr_t>(&fresh_db_path)) + ".db";
}

std::string this_host() {
    char name[256] = {};
    return gethostname(name, sizeof name - 1) == 0 && name[0] ? name : "local";
}

} // namespace

// Exercises the Local API's data layer directly:
// decisions (what bouncers poll) and export (the CSV/JSON evidence dump).

TEST(StorageDecisionsTest, ActiveBlockIsServed) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    long long future = static_cast<long long>(std::time(nullptr)) + 600;
    storage.insert_decision({"10.0.0.5", "block", "SSH_BRUTE_FORCE", "SSH_BRUTE_FORCE", future, 600, "labhost1"});

    auto decisions = storage.get_active_decisions();
    ASSERT_EQ(decisions.size(), 1u);
    EXPECT_EQ(decisions[0].ip, "10.0.0.5");
    EXPECT_EQ(decisions[0].action, "block");
    EXPECT_EQ(decisions[0].host, "labhost1");

    std::filesystem::remove(path);
}

TEST(StorageDecisionsTest, UnblockSupersedesEarlierBlock) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    long long future = static_cast<long long>(std::time(nullptr)) + 600;
    storage.insert_decision({"10.0.0.5", "block", "SSH_BRUTE_FORCE", "SSH_BRUTE_FORCE", future, 600, "labhost1"});
    storage.insert_decision({"10.0.0.5", "unblock", "manual unblock", "", 0, 0, "labhost1"});

    EXPECT_TRUE(storage.get_active_decisions().empty());
    std::filesystem::remove(path);
}

TEST(StorageDecisionsTest, ExpiredBlockIsNotServed) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    long long past = static_cast<long long>(std::time(nullptr)) - 10;
    storage.insert_decision({"10.0.0.9", "block", "expired test", "RULE", past, 60, "labhost1"});

    EXPECT_TRUE(storage.get_active_decisions().empty());
    std::filesystem::remove(path);
}

TEST(StorageDecisionsTest, PermanentBlockHasZeroExpiry) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    storage.insert_decision({"10.0.0.10", "block", "manual", "manual", 0, 0, "labhost1"});

    auto decisions = storage.get_active_decisions();
    ASSERT_EQ(decisions.size(), 1u);
    EXPECT_EQ(decisions[0].expires_at_unix, 0);
    std::filesystem::remove(path);
}

TEST(StorageExportTest, AlertsExportAsJsonAndCsv) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    Alert a;
    a.rule = "SSH_BRUTE_FORCE";
    a.src_ip = "10.0.0.5";
    a.severity = "high";
    a.mitre = "T1110";
    a.action = "block";
    a.block_seconds = 600;
    a.ts_iso = "2026-11-26T22:00:00Z";
    a.label = "automatic";
    storage.insert_alert(a);

    auto json_str = storage.export_alerts("json", "", "");
    auto parsed = nlohmann::json::parse(json_str);
    ASSERT_EQ(parsed.size(), 1u);
    EXPECT_EQ(parsed[0]["rule"], "SSH_BRUTE_FORCE");
    EXPECT_EQ(parsed[0]["mitre"], "T1110");
    EXPECT_EQ(parsed[0]["host"], this_host());  // the machine that recorded it

    auto csv_str = storage.export_alerts("csv", "", "");
    EXPECT_NE(csv_str.find("rule,src_ip"), std::string::npos);
    EXPECT_NE(csv_str.find("SSH_BRUTE_FORCE"), std::string::npos);

    std::filesystem::remove(path);
}

TEST(StorageExportTest, SinceFilterExcludesEarlierRows) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    Alert early; early.rule = "OLD"; early.src_ip = "1.1.1.1"; early.severity = "low";
    early.mitre = ""; early.action = "block"; early.block_seconds = 60; early.ts_iso = "2026-01-01T00:00:00Z"; early.label = "";
    storage.insert_alert(early);

    Alert recent; recent.rule = "NEW"; recent.src_ip = "2.2.2.2"; recent.severity = "high";
    recent.mitre = ""; recent.action = "block"; recent.block_seconds = 60; recent.ts_iso = "2026-11-26T00:00:00Z"; recent.label = "";
    storage.insert_alert(recent);

    auto json_str = storage.export_alerts("json", "2026-06-01T00:00:00Z", "");
    auto parsed = nlohmann::json::parse(json_str);
    ASSERT_EQ(parsed.size(), 1u);
    EXPECT_EQ(parsed[0]["rule"], "NEW");

    std::filesystem::remove(path);
}

TEST(StorageExportTest, EventsExportIncludesHostColumn) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    Event e;
    e.ts_iso = "2026-11-26T22:00:00Z";
    e.source = "ssh_log";
    e.type = "ssh_failed";
    e.src_ip = "10.0.0.5";
    e.user = "root";
    e.severity = 3;
    storage.insert_event(e);

    auto json_str = storage.export_events("json", "", "");
    auto parsed = nlohmann::json::parse(json_str);
    ASSERT_EQ(parsed.size(), 1u);
    EXPECT_EQ(parsed[0]["type"], "ssh_failed");
    EXPECT_EQ(parsed[0]["host"], this_host());

    Alert a{};
    a.rule = "SSH_BRUTE_FORCE";
    a.src_ip = "10.0.0.5";
    a.ts_iso = "2026-11-26T22:00:01Z";
    storage.insert_alert(a);
    auto alerts = nlohmann::json::parse(storage.export_alerts("json", "", ""));
    ASSERT_EQ(alerts.size(), 1u);
    EXPECT_EQ(alerts[0]["host"], this_host());

    std::filesystem::remove(path);
}

// SshDetector accepts any non-whitespace string as the attempted username
// (the old in-code regex is `(\S+)`), so events.user can contain a value an
// attacker fully controls, such as a formula-injection payload. CSV export
// must neutralize that rather than passing it through to a spreadsheet.
TEST(StorageExportTest, CsvExportNeutralizesFormulaInjectionInUserField) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage storage(path);

    Event e;
    e.ts_iso = "2026-11-27T00:00:00Z";
    e.source = "ssh_log";
    e.type = "ssh_failed";
    e.src_ip = "10.0.0.9";
    e.user = "=HYPERLINK(\"http://evil/\",\"x\")";
    e.severity = 3;
    storage.insert_event(e);

    auto csv_str = storage.export_events("csv", "", "");
    // The raw payload must never appear un-neutralized: a leading '='
    // would be evaluated as a formula by Excel/LibreOffice/Sheets.
    EXPECT_EQ(csv_str.find("\"=HYPERLINK"), std::string::npos);
    // The mitigation (a leading single quote) should be present instead,
    // with the field still present and still comma/quote-escaped.
    EXPECT_NE(csv_str.find("'=HYPERLINK"), std::string::npos);

    std::filesystem::remove(path);
}

// ADR-0009: GET /metrics is served by local-api's own Storage connection,
// which is a *different process* from the one (the engine) actually
// writing packet-counter rows - exactly the two-connections-one-file
// shape this test builds directly, without needing two real processes.
// get_metrics_summary() must reset each prepared statement right after
// reading its row. A statement left in SQLITE_ROW keeps the connection's
// implicit read transaction open, and in WAL mode that pins it to an old
// snapshot: later rows written by another connection would never show.
TEST(StorageMetricsTest, SummaryReflectsEachNewRowAcrossSeparateConnections) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);

    Storage writer(path);   // stands in for the engine's connection
    Storage reader(path);   // stands in for local-api's connection

    writer.insert_metrics(1000, 0, 100, 50, 50, 0, 0, 200, "DETECT");
    auto first = reader.get_metrics_summary();
    ASSERT_TRUE(first.packets.has_data);
    EXPECT_EQ(first.packets.passed, 100u);

    writer.insert_metrics(1001, 0, 200, 90, 90, 20, 0, 200, "DETECT");
    auto second = reader.get_metrics_summary();
    EXPECT_EQ(second.packets.passed, 200u) << "reader is still serving a stale snapshot "
                                               "from before the second insert_metrics() call";
    EXPECT_EQ(second.packets.icmp, 20u);

    writer.insert_metrics(1002, 0, 300, 120, 120, 40, 0, 200, "DETECT");
    auto third = reader.get_metrics_summary();
    EXPECT_EQ(third.packets.passed, 300u) << "reader did not pick up the third insert_metrics() call either";
    EXPECT_EQ(third.packets.icmp, 40u);

    std::filesystem::remove(path);
}

// ---------------- integer timestamps, indexes, retention, writer ----------------
#include <sqlite3.h>

namespace {
long long scalar(const std::string& path, const std::string& sql) {
    sqlite3* db = nullptr;
    sqlite3_open(path.c_str(), &db);
    sqlite3_stmt* st = nullptr;
    long long v = -1;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        v = sqlite3_column_int64(st, 0);
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return v;
}
void exec(const std::string& path, const std::string& sql) {
    sqlite3* db = nullptr;
    sqlite3_open(path.c_str(), &db);
    sqlite3_busy_timeout(db, 5000);  // the Storage writer thread may hold the lock
    ASSERT_EQ(sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr), SQLITE_OK) << sql;
    sqlite3_close(db);
}
Event ev(const std::string& ip, int64_t ms) {
    Event e;
    e.source = "test"; e.type = "ssh_failed"; e.src_ip = ip; e.severity = 3;
    e.event_time_ms = ms; e.ts_iso = evtime::to_iso(ms);
    return e;
}
}  // namespace

TEST(StorageSchemaV2, OldDatabaseIsMigratedAndBackfilled) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    // A database as the previous release wrote it: text timestamps only,
    // decisions stamped by datetime('now') (space separator).
    exec(path, R"(
        CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, source TEXT, type TEXT, src_ip TEXT, user TEXT, severity INTEGER);
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, rule TEXT, src_ip TEXT, severity TEXT, mitre TEXT, action TEXT, block_seconds INTEGER, label TEXT);
        CREATE TABLE actions (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, src_ip TEXT, action TEXT, reason TEXT);
        CREATE TABLE decisions (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, ip TEXT, action TEXT, reason TEXT, rule TEXT, expires_at_unix INTEGER, ttl_seconds INTEGER, host TEXT);
        INSERT INTO events(ts, src_ip) VALUES('2026-12-09T17:54:18Z', '1.2.3.4');
        INSERT INTO alerts(ts, rule) VALUES('2026-12-09T17:54:19Z', 'R');
        INSERT INTO decisions(ts, ip, action, expires_at_unix) VALUES('2026-12-09 17:54:20', '1.2.3.4', 'block', 0);
    )");
    { Storage s(path); }
    EXPECT_EQ(scalar(path, "PRAGMA user_version"), Storage::kSchemaVersion);
    EXPECT_EQ(scalar(path, "SELECT ts_ms FROM events"), 1796838858000LL);
    EXPECT_EQ(scalar(path, "SELECT ts_ms FROM alerts"), 1796838859000LL);
    EXPECT_EQ(scalar(path, "SELECT ts_ms FROM decisions"), 1796838860000LL);
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_decisions_ip'"), 1);
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_events_ip_ts'"), 1);
    { Storage s(path); }  // reopening is a no-op
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM events"), 1);
    std::filesystem::remove(path);
}

TEST(StorageSchemaV2, RowsCarryEventTimeNotWriteTime) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage s(path);
    s.insert_event(ev("5.5.5.5", 1700000000123LL));
    s.flush();
    EXPECT_EQ(scalar(path, "SELECT ts_ms FROM events"), 1700000000123LL);
    s.insert_decision({"5.5.5.5", "block", "r", "R", 0, 0, "local"});
    long long d = scalar(path, "SELECT ts_ms FROM decisions");
    EXPECT_NEAR(static_cast<double>(d), static_cast<double>(evtime::now_ms()), 5000.0);
    std::filesystem::remove(path);
}

TEST(StorageRetention, PruneKeepsActiveDecisionsAndRecentHistory) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage s(path);
    const int64_t now = evtime::now_ms();
    const int64_t day = 24LL * 3600 * 1000;
    s.insert_event(ev("1.1.1.1", now - 2 * day));   // old
    s.insert_event(ev("1.1.1.1", now - 1000));      // recent
    s.insert_decision({"7.7.7.7", "block", "permanent", "R", 0, 0, "local"});
    s.insert_decision({"8.8.8.8", "block", "expired", "R", now / 1000 - 10, 60, "local"});
    s.insert_decision({"9.9.9.9", "block", "superseded", "R", 0, 0, "local"});
    s.insert_decision({"9.9.9.9", "unblock", "manual", "", 0, 0, "local"});
    s.flush();  // nothing queued may land after the UPDATE below
    exec(path, "UPDATE decisions SET ts_ms = " + std::to_string(now - 30 * day));  // all old
    RetentionPolicy r;
    r.events_ms = day;
    r.decisions_ms = 7 * day;
    s.set_retention(r);
    EXPECT_GT(s.prune(now), 0);
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM events"), 1);
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM decisions"), 1);
    auto active = s.get_active_decisions();
    ASSERT_EQ(active.size(), 1u);
    EXPECT_EQ(active[0].ip, "7.7.7.7");  // still enforced after pruning
    std::filesystem::remove(path);
}

TEST(StorageWriter, QueueIsBoundedAndCountsDrops) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    {
        Storage s(path, /*queue_limit=*/50);
        for (int i = 0; i < 20000; i++) s.insert_event(ev("3.3.3.3", 1700000000000LL + i));
        s.flush();
        EXPECT_EQ(s.written_rows() + s.dropped_rows(), 20000u);
        EXPECT_EQ(static_cast<uint64_t>(scalar(path, "SELECT count(*) FROM events")), s.written_rows());
    }
    std::filesystem::remove(path);
}

TEST(StorageWriter, DestructorWritesEverythingQueued) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    {
        Storage s(path);
        for (int i = 0; i < 5000; i++) s.insert_event(ev("4.4.4.4", 1700000000000LL + i));
        ActionRecord a{"2026-12-09T17:54:18Z", "4.4.4.4", "block", "test"};
        s.insert_action(a);
    }
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM events"), 5000);
    EXPECT_EQ(scalar(path, "SELECT ts_ms FROM actions"), 1796838858000LL);
    std::filesystem::remove(path);
}

TEST(StorageExportTest, BoundsAcceptDatesAndUnixSecondsAndRejectJunk) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage s(path);
    s.insert_event(ev("6.6.6.6", 1796838858000LL));  // 2026-12-09T17:54:18Z
    EXPECT_EQ(nlohmann::json::parse(s.export_events("json", "2026-12-09", "")).size(), 1u);
    EXPECT_EQ(nlohmann::json::parse(s.export_events("json", "2026-12-10", "")).size(), 0u);
    EXPECT_EQ(nlohmann::json::parse(s.export_events("json", "", "1796838857")).size(), 0u);
    EXPECT_THROW(s.export_events("json", "yesterday", ""), std::invalid_argument);
    std::filesystem::remove(path);
}

TEST(StorageReadOnly, MissingDatabaseIsAnErrorAndIsNotCreated) {
    const auto path = tmp_path("ro_missing.db");
    EXPECT_THROW(Storage(path, Storage::ReadOnly{}), std::runtime_error);
    EXPECT_FALSE(std::filesystem::exists(path));
}

TEST(StorageReadOnly, EmptyFileIsNotSetUpYet) {
    const auto path = tmp_path("ro_empty.db");
    { std::ofstream(path).put('\0').flush(); }
    std::filesystem::resize_file(path, 0);
    try {
        Storage s(path, Storage::ReadOnly{});
        FAIL() << "opened a database the engine never set up";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("start the engine once"), std::string::npos) << e.what();
    }
    EXPECT_EQ(std::filesystem::file_size(path), 0u);  // nothing written
}

TEST(StorageReadOnly, ReadsWhatTheEngineWrites) {
    const auto path = tmp_path("ro_shared.db");
    Storage engine(path);
    Storage api(path, Storage::ReadOnly{});
    EXPECT_TRUE(api.get_active_decisions().empty());
    const long long future = static_cast<long long>(std::time(nullptr)) + 600;
    engine.insert_decision({"203.0.113.4", "block", "SSH_BRUTE_FORCE", "SSH_BRUTE_FORCE", future, 600, "h1"});
    auto d = api.get_active_decisions();
    ASSERT_EQ(d.size(), 1u);
    EXPECT_EQ(d[0].ip, "203.0.113.4");
    EXPECT_EQ(api.export_alerts("json", "", ""), "[]");
}

TEST(StorageMetricsTest, OfflineRowKeepsCountersAndIsTheLatest) {
    const auto path = tmp_path("offline.db");
    Storage s(path);
    s.mark_offline(100);  // no rows yet: zeros
    s.insert_metrics(200, 5, 50, 40, 10, 5, 0, 200, "ENFORCE");
    s.mark_offline(210);
    auto m = s.get_metrics_summary();
    ASSERT_TRUE(m.packets.has_data);
    EXPECT_EQ(m.packets.ts, 210u);
    EXPECT_EQ(m.packets.engine_mode, "OFFLINE");
    EXPECT_EQ(m.packets.dropped, 5u);
    EXPECT_EQ(m.packets.passed, 50u);

    s.insert_metrics(300, 6, 60, 40, 10, 5, 0, 200, "ENFORCE");
    s.mark_offline(300);  // same second: the later row still wins
    EXPECT_EQ(s.get_metrics_summary().packets.engine_mode, "OFFLINE");
}

TEST(StorageSchemaV4, ModeColumnIsRenamedAndKeepsItsData) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    { Storage fresh(path); }
    // Turn it back into a version-3 database, which named the column xdp_mode.
    exec(path, R"(
        ALTER TABLE metrics RENAME COLUMN engine_mode TO xdp_mode;
        DROP TABLE engine_counters;
        INSERT INTO metrics(ts, dropped, passed, tcp, udp, icmp, other, syn_limit, xdp_mode)
            VALUES (100, 1, 2, 3, 4, 5, 6, 200, 'ENFORCE');
        PRAGMA user_version = 3;
    )");
    {
        Storage s(path);
        EXPECT_EQ(s.get_metrics_summary().packets.engine_mode, "ENFORCE");
    }
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM pragma_table_info('metrics') WHERE name = 'xdp_mode'"), 0);
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM pragma_table_info('metrics') WHERE name = 'engine_mode'"), 1);
    EXPECT_EQ(scalar(path, "PRAGMA user_version"), Storage::kSchemaVersion);
    std::filesystem::remove(path);
}

TEST(StorageMetricsTest, TotalsNeverGoDownWhenRowsArePruned) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage s(path);
    for (int i = 0; i < 3; ++i) {
        Alert a{};
        a.rule = "R";
        a.src_ip = "10.0.0.1";
        a.ts_ms = 1000;  // ancient: pruned below
        s.insert_alert(a);
        s.insert_event(ev("10.0.0.1", 1000));
    }
    s.flush();
    auto before = s.get_metrics_summary();
    EXPECT_EQ(before.alerts_total, 3);
    EXPECT_EQ(before.events_total, 3);
    s.prune(evtime::now_ms());
    EXPECT_EQ(scalar(path, "SELECT count(*) FROM alerts"), 0);
    auto after = s.get_metrics_summary();
    EXPECT_EQ(after.alerts_total, 3);
    EXPECT_EQ(after.events_total, 3);
    std::filesystem::remove(path);
}

TEST(StorageMetricsTest, EngineCountersAreReplacedAsASet) {
    auto path = fresh_db_path();
    std::filesystem::remove(path);
    Storage s(path);
    s.write_counters(50, {{"events_processed", 10}, {"kernel_events_lost", 2}});
    s.write_counters(60, {{"events_processed", 15}});
    auto m = s.get_metrics_summary();
    ASSERT_EQ(m.engine_counters.size(), 1u);
    EXPECT_EQ(m.engine_counters[0].first, "events_processed");
    EXPECT_EQ(m.engine_counters[0].second, 15u);
    EXPECT_EQ(m.engine_counters_ts, 60u);
    std::filesystem::remove(path);
}

TEST(StorageExport, PagesByIdAndLimit) {
    Storage storage(tmp_path("export_pages_") + std::to_string(getpid()) + ".db");
    for (int i = 0; i < 5; i++) {
        Event e;
        e.ts_iso = "2026-11-26T22:00:0" + std::to_string(i) + "Z";
        e.source = "ssh_log";
        e.type = "ssh_failed";
        e.src_ip = "10.0.0." + std::to_string(i + 1);
        storage.insert_event(e);
    }
    ExportPage page;
    auto first = nlohmann::json::parse(storage.export_events("json", "", "", 0, 2, &page));
    ASSERT_EQ(first.size(), 2u);
    EXPECT_EQ(page.rows, 2);
    EXPECT_EQ(page.last_id, first[1]["id"].get<int64_t>());
    auto rest = nlohmann::json::parse(storage.export_events("json", "", "", page.last_id, 10, &page));
    ASSERT_EQ(rest.size(), 3u);
    EXPECT_EQ(rest[0]["src_ip"], "10.0.0.3");
    EXPECT_EQ(page.rows, 3);
    storage.export_events("csv", "", "", page.last_id, 10, &page);
    EXPECT_EQ(page.rows, 0);
}

// Past max_bytes the oldest history goes, whatever its age; decisions stay.
TEST(StorageLimits, TrimsOldestHistoryToTheSizeLimit) {
    const std::string path = tmp_path("size_cap_") + std::to_string(getpid()) + ".db";
    std::filesystem::remove(path);
    {
        Storage storage(path);
        const long long later = std::time(nullptr) + 3600;
        storage.insert_decision({"203.0.113.9", "block", "test", "R", later, 3600, "h"});
        for (int i = 0; i < 6000; i++) {
            Event e;
            e.ts_iso = evtime::to_iso(evtime::now_ms());
            e.source = "xdp_ringbuf";
            e.type = "port_scan";
            e.src_ip = "198.51.100." + std::to_string(i % 250);
            e.detail = std::string(200, 'x');
            storage.insert_event(e);
        }
        storage.flush();
        RetentionPolicy r;
        r.max_bytes = 1024 * 1024;  // about half of the 6,000 rows, with room for a long host name in each
        storage.set_retention(r);
        EXPECT_GT(storage.prune(evtime::now_ms()), 0);
        auto events = nlohmann::json::parse(storage.export_events("json", "", ""));
        EXPECT_LT(events.size(), 6000u);
        EXPECT_GT(events.size(), 0u);
        // the newest rows are the ones kept
        EXPECT_EQ(events.back()["src_ip"], "198.51.100." + std::to_string(5999 % 250));
        EXPECT_EQ(storage.get_active_decisions().size(), 1u);
    }
    for (const char* suffix : {"", "-wal", "-shm"}) std::filesystem::remove(path + suffix);
}

// With less free space than min_free_bytes, events and alerts are skipped
// and counted; actions (and decisions) are still written.
TEST(StorageLimits, NearlyFullDiskSkipsEventsAndAlerts) {
    const std::string path = tmp_path("low_disk_") + std::to_string(getpid()) + ".db";
    std::filesystem::remove(path);
    {
        Storage storage(path);
        RetentionPolicy r;
        r.min_free_bytes = INT64_MAX;  // "the disk is always too full"
        storage.set_retention(r);
        EXPECT_TRUE(storage.low_disk());
        Event e;
        e.ts_iso = evtime::to_iso(evtime::now_ms());
        e.type = "port_scan";
        e.src_ip = "198.51.100.1";
        storage.insert_event(e);
        Alert a;
        a.rule = "PORT_SCAN";
        a.src_ip = "198.51.100.1";
        storage.insert_alert(a);
        EXPECT_EQ(storage.skipped_rows(), 2u);
        EXPECT_TRUE(storage.insert_decision({"203.0.113.10", "block", "test", "R", std::time(nullptr) + 600, 600, "h"}));
        EXPECT_EQ(storage.get_active_decisions().size(), 1u);
        r.min_free_bytes = 0;
        storage.set_retention(r);
        EXPECT_FALSE(storage.low_disk());
    }
    for (const char* suffix : {"", "-wal", "-shm"}) std::filesystem::remove(path + suffix);
}
