// SPDX-License-Identifier: MIT
#include "dashboard_api.h"

#include <algorithm>

namespace dashboard {

namespace {

int64_t count(Storage& db, const std::string& sql, const std::vector<Storage::QueryArg>& args) {
    auto rows = db.query_rows(sql, args);
    if (rows.empty()) return 0;
    const nlohmann::json v = rows[0].begin().value();
    return v.is_number_integer() ? v.get<int64_t>() : 0;
}

}  // namespace

nlohmann::json overview(Storage& db, int64_t now_ms, std::uint64_t db_size_bytes) {
    const int64_t now_s = now_ms / 1000;
    const int64_t day_ago_ms = now_ms - 24LL * 3600 * 1000;
    nlohmann::json out;

    auto latest = db.query_rows(
        "SELECT ts, dropped, passed, tcp, udp, icmp, other, syn_limit, engine_mode "
        "FROM metrics ORDER BY ts DESC, rowid DESC LIMIT 1");
    nlohmann::json last = latest.empty() ? nlohmann::json::object() : latest[0];
    const int64_t last_ts = last.value("ts", int64_t{0});
    std::string mode = last.value("engine_mode", std::string("unknown"));
    std::transform(mode.begin(), mode.end(), mode.begin(), [](unsigned char c) { return std::toupper(c); });
    const bool running = last_ts > 0 && now_s - last_ts < kRunningWindowS && mode != "OFFLINE" && mode != "UNKNOWN";

    nlohmann::json counters = nlohmann::json::object();
    int64_t counters_ts = 0;
    for (const auto& r : db.query_rows("SELECT name, value, ts FROM engine_counters")) {
        counters[r["name"].get<std::string>()] = r["value"];
        counters_ts = std::max(counters_ts, r["ts"].get<int64_t>());
    }

    out["health"] = {{"running", running},
                     {"engine_mode", mode},
                     {"last_metrics_ts", last_ts},
                     {"syn_limit", last.value("syn_limit", int64_t{0})},
                     {"db_size_bytes", db_size_bytes},
                     {"counters", counters},
                     {"counters_ts", counters_ts}};

    // Active blocks: the latest decision per address, if it is a block that
    // hasn't expired (the same rule /decisions follows).
    auto blocks = db.query_rows(
        "SELECT d.ip, d.rule, d.reason, d.expires_at_unix, d.ttl_seconds, d.ts_ms, "
        "       COALESCE(o.offense_count, 0) AS offenses "
        "FROM (SELECT ip, action, rule, reason, expires_at_unix, ttl_seconds, ts_ms, "
        "             ROW_NUMBER() OVER (PARTITION BY ip ORDER BY id DESC) AS rn FROM decisions) d "
        "LEFT JOIN offenders o ON o.ip = d.ip "
        "WHERE d.rn = 1 AND d.action = 'block' AND (d.expires_at_unix = 0 OR d.expires_at_unix > ?) "
        "ORDER BY d.ts_ms DESC LIMIT 200",
        {now_s});
    out["blocks"] = blocks;

    out["totals"] = {
        {"events_24h", count(db, "SELECT COUNT(*) FROM events WHERE ts_ms > ?", {day_ago_ms})},
        {"alerts_24h", count(db, "SELECT COUNT(*) FROM alerts WHERE ts_ms > ?", {day_ago_ms})},
        {"active_blocks", static_cast<int64_t>(blocks.size())},
        {"packets_dropped", last.value("dropped", int64_t{0})},
        {"packets_passed", last.value("passed", int64_t{0})},
    };

    out["protocols"] = {{"tcp", last.value("tcp", int64_t{0})},
                        {"udp", last.value("udp", int64_t{0})},
                        {"icmp", last.value("icmp", int64_t{0})},
                        {"other", last.value("other", int64_t{0})}};

    // Alerts per minute and severity over the last hour.
    out["alert_timeline"] = db.query_rows(
        "SELECT (ts_ms / 60000) * 60000 AS minute_ms, LOWER(severity) AS severity, COUNT(*) AS n "
        "FROM alerts WHERE ts_ms > ? GROUP BY minute_ms, severity ORDER BY minute_ms",
        {now_ms - 3600LL * 1000});

    // Packet counters over the last 10 minutes (cumulative; the page turns
    // them into rates). Only the newest row per second.
    out["traffic"] = db.query_rows(
        "SELECT ts, MAX(dropped) AS dropped, MAX(passed) AS passed FROM metrics "
        "WHERE ts > ? AND engine_mode != 'OFFLINE' GROUP BY ts ORDER BY ts",
        {now_s - 600});

    out["top_rules"] = db.query_rows(
        "SELECT rule, LOWER(severity) AS severity, COUNT(*) AS n FROM alerts WHERE ts_ms > ? "
        "GROUP BY rule ORDER BY n DESC LIMIT 8",
        {day_ago_ms});

    out["top_sources"] = db.query_rows(
        "SELECT src_ip, COUNT(*) AS n, MAX(ts_ms) AS last_ms FROM alerts WHERE ts_ms > ? AND src_ip != '' "
        "GROUP BY src_ip ORDER BY n DESC, last_ms DESC LIMIT 8",
        {day_ago_ms});

    out["now_ms"] = now_ms;
    return out;
}

nlohmann::json feed(Storage& db, int limit) {
    limit = std::clamp(limit, 1, 500);
    return db.query_rows(
        "SELECT * FROM ("
        "  SELECT 'event' AS kind, id, ts_ms, type, src_ip, CAST(severity AS TEXT) AS severity, "
        "         COALESCE(NULLIF(detail, ''), user, '') AS detail, '' AS action FROM events "
        "   WHERE id > (SELECT COALESCE(MAX(id), 0) FROM events) - ? "
        "  UNION ALL "
        "  SELECT 'alert', id, ts_ms, rule, src_ip, LOWER(severity), COALESCE(mitre, ''), action FROM alerts "
        "   WHERE id > (SELECT COALESCE(MAX(id), 0) FROM alerts) - ? "
        "  UNION ALL "
        "  SELECT 'action', id, ts_ms, action, src_ip, '', COALESCE(reason, ''), action FROM actions "
        "   WHERE id > (SELECT COALESCE(MAX(id), 0) FROM actions) - ? "
        ") ORDER BY ts_ms DESC, id DESC LIMIT ?",
        {int64_t{limit}, int64_t{limit}, int64_t{limit}, int64_t{limit}});
}

nlohmann::json alert_detail(Storage& db, int64_t id) {
    auto rows = db.query_rows(
        "SELECT a.id, a.ts_ms, a.rule, a.src_ip, LOWER(a.severity) AS severity, a.mitre, a.action, "
        "       a.block_seconds, a.label, a.host, COALESCE(o.offense_count, 0) AS offenses "
        "FROM alerts a LEFT JOIN offenders o ON o.ip = a.src_ip WHERE a.id = ?",
        {id});
    if (rows.empty()) return nullptr;
    nlohmann::json out;
    out["alert"] = rows[0];
    const std::string ip = rows[0]["src_ip"].get<std::string>();
    const int64_t t = rows[0]["ts_ms"].is_number() ? rows[0]["ts_ms"].get<int64_t>() : 0;
    out["events"] = db.query_rows(
        "SELECT id, ts_ms, type, user, detail FROM events WHERE src_ip = ? AND ts_ms BETWEEN ? AND ? "
        "ORDER BY ts_ms DESC LIMIT 200",
        {ip, t - 300000, t});
    out["actions"] = db.query_rows(
        "SELECT ts_ms, action, reason FROM actions WHERE src_ip = ? AND ts_ms BETWEEN ? AND ? ORDER BY ts_ms",
        {ip, t - 1000, t + 60000});
    return out;
}

}  // namespace dashboard
