// SPDX-License-Identifier: MIT
// dashboard_api.h - the JSON local-api serves to the web dashboard
// (dashboard/). Read-only: built from the same database as /decisions and
// /metrics, behind the same token.
//
//   GET /api/dashboard/overview          health, totals, blocks, charts
//   GET /api/dashboard/feed?limit=N      newest events, alerts and actions
//   GET /api/dashboard/alerts/<id>       one alert with the events before it
#pragma once

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "storage.h"

namespace dashboard {

// The engine counts as running if it wrote a metrics row in the last
// kRunningWindowS seconds and that row isn't the OFFLINE one it writes
// when it stops.
constexpr int64_t kRunningWindowS = 8;

nlohmann::json overview(Storage& db, int64_t now_ms, std::uint64_t db_size_bytes);

// At most `limit` rows (1..500), newest first, each:
// {kind: "event"|"alert"|"action", id, ts_ms, type, src_ip, severity, detail, action}
nlohmann::json feed(Storage& db, int limit);

// The alert, the events from its source in the 5 minutes before it, and
// the actions on that source in the minute after. Null if there's no such
// alert.
nlohmann::json alert_detail(Storage& db, int64_t id);

}  // namespace dashboard
