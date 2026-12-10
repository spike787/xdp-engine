// SPDX-License-Identifier: MIT
#ifndef REPLAY_CORE_H
#define REPLAY_CORE_H

#include <ctime>
#include <string>
#include <unordered_map>
#include <vector>

#include "event.h"
#include "event_time.h"
#include "http_classifier.h"
#include "log_parser.h"
#include "rule_engine.h"
#include "utils.h"

// Feeds a corpus of already-read log lines through a LogParser + (for
// HTTP-style sources) an HttpClassifier, exactly as the live engine would,
// and runs the resulting Events through a RuleEngine to see what fires.
// This is ROADMAP.md Phase 2's "replay/backtest CLI" item - see
// tools/replay_cli.cpp for the thin main() wrapper around this.
//
// Timing: each Event carries the time parsed from its own log line
// (Event::event_time_ms), and RuleEngine measures windows in that event time.
// A log whose lines were spread over hours replays with the same spacing, so
// a slow brute force stays slow and alerts match what the live engine did
// (review F21). Lines without a parseable timestamp fall back to the replay's
// wall clock and are counted in lines_without_time.
struct ReplayResult {
    int lines_read = 0;
    int lines_matched = 0;    // lines the parser successfully extracted fields from
    int lines_classified = 0; // of those, how many also classified as an attack type (HTTP-style sources only)
    int lines_without_time = 0; // matched lines whose timestamp couldn't be parsed (wall clock used)
    std::vector<Alert> alerts;
};

inline std::string replay_now_iso() { return evtime::to_iso(evtime::now_ms()); }

// `classifier` is nullptr for single-emit-type sources (e.g. SSH), where
// `parser.emit_type()` is already set and no further classification step
// is needed. Pass a real HttpClassifier for sources like HTTP, where
// `parser.emit_type()` is empty and the event type depends on the
// extracted fields.
inline ReplayResult replay_lines(const std::vector<std::string>& lines,
                                  const LogParser& parser,
                                  const HttpClassifier* classifier,
                                  RuleEngine& rule_engine) {
    ReplayResult result;
    result.lines_read = static_cast<int>(lines.size());

    for (const auto& line : lines) {
        ParsedLine p;
        if (!parser.parse_line(line, p)) continue;
        result.lines_matched++;

        auto ip_it = p.fields.find("ip");
        if (ip_it == p.fields.end() || !parse_ipv4(ip_it->second)) continue;

        std::string type = p.emit_type;
        if (type.empty()) {
            if (!classifier) continue; // no fixed emit_type and no classifier - nothing to emit
            std::string path = p.fields.count("path") ? p.fields.at("path") : "";
            std::string ua = p.fields.count("user_agent") ? p.fields.at("user_agent") : "";
            type = classifier->classify(path, ua);
            if (type.empty()) continue;
            result.lines_classified++;
        }

        Event e;
        if (p.event_time_ms > 0) {
            e.event_time_ms = p.event_time_ms;
        } else {
            e.event_time_ms = evtime::now_ms();
            result.lines_without_time++;
        }
        e.ts_iso = evtime::to_iso(e.event_time_ms);
        e.source = parser.source();
        e.type = type;
        e.src_ip = ip_it->second;
        auto user_it = p.fields.find("user");
        e.user = (user_it != p.fields.end()) ? user_it->second : "";
        e.severity = p.severity;

        auto alerts = rule_engine.process(e);
        for (auto& a : alerts) result.alerts.push_back(std::move(a));
    }

    return result;
}

#endif // REPLAY_CORE_H
