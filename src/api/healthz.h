// SPDX-License-Identifier: MIT
// healthz.h - the body of local-api's GET /healthz.
//
// {"status": "ok"} while local-api runs. When the engine has written its
// counters in the last 30 s, "engine": "running" and "inputs" (each log
// input's state, input_health.h), with "status": "degraded" if any input
// isn't being read. Older counters: "engine": "not running" (the API still
// answers, so status stays "ok": it is local-api's own liveness check).
#pragma once

#include <algorithm>
#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

// `rows`: engine_counters as [{"name", "value", "ts"}, ...].
inline nlohmann::json healthz_from_counters(const nlohmann::json& rows, std::int64_t now_s) {
    static const char* const kStates[] = {"ok", "missing", "unreadable", "stalled", "not understood"};
    nlohmann::json out{{"status", "ok"}};
    std::int64_t ts = 0;
    for (const auto& r : rows) ts = std::max(ts, r.value("ts", std::int64_t{0}));
    if (ts == 0) return out;  // no counters yet: say nothing about the engine
    if (now_s - ts > 30) {
        out["engine"] = "not running";
        return out;
    }
    out["engine"] = "running";
    nlohmann::json inputs = nlohmann::json::object();
    for (const auto& r : rows) {
        const std::string name = r.value("name", std::string());
        const std::string prefix = "input_", suffix = "_state";
        if (name.size() <= prefix.size() + suffix.size() || name.rfind(prefix, 0) != 0 ||
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
            continue;
        }
        const auto v = r.value("value", std::int64_t{0});
        const std::string state = v >= 0 && v < 5 ? kStates[v] : "unknown";
        inputs[name.substr(prefix.size(), name.size() - prefix.size() - suffix.size())] = state;
        if (state != "ok") out["status"] = "degraded";
    }
    out["inputs"] = inputs;
    return out;
}
