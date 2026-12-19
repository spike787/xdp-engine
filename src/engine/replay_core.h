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
#include "http_events.h"
#include "addr_prefix.h"
#include "dns_events.h"
#include "http_client_addr.h"
#include "log_parser.h"
#include "rule_engine.h"
#include "utils.h"

// Feeds a corpus of already-read log lines through a LogParser + (for
// HTTP-style sources) an HttpClassifier, exactly as the live engine would,
// and runs the resulting Events through a RuleEngine to see what fires.
// tools/replay_cli.cpp is the thin main() wrapper around this.
//
// Timing: each Event carries the time parsed from its own log line
// (Event::event_time_ms), and RuleEngine measures windows in that event time.
// A log whose lines were spread over hours replays with the same spacing, so
// a slow brute force stays slow and alerts match what the live engine did
//. Lines without a parseable timestamp fall back to the replay's
// wall clock and are counted in lines_without_time.
struct ReplayResult {
    int lines_read = 0;
    int lines_matched = 0;    // lines the parser successfully extracted fields from
    int lines_classified = 0; // of those, how many also classified as an attack type (HTTP-style sources only)
    int lines_without_time = 0; // matched lines whose timestamp couldn't be parsed (wall clock used)
    std::vector<Alert> alerts;
    // Every event a line raised (--events), with the line's number (from 1).
    std::vector<std::pair<int, Event>> events;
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
                                  RuleEngine& rule_engine, bool keep_events = false, bool local = false) {
    ReplayResult result;
    result.lines_read = static_cast<int>(lines.size());

    int number = 0;
    for (const auto& line : lines) {
        number++;
        ParsedLine p;
        // As HttpDetector: a JSON line in a text-format web log (nginx's
        // escape=json, Traefik's JSON) goes to the JSON reader.
        const bool json_line = parser.emit_type().empty() && !parser.json() && !line.empty() && line.front() == '{';
        if (json_line ? !parse_json_access_line(line, p) : !parser.parse_line(line, p)) continue;
        result.lines_matched++;

        // As PackDetector: a local account's event has a user, no address.
        auto ip_it = p.fields.find("ip");
        const bool has_ip = ip_it != p.fields.end() && addrpfx::canonical_addr(ip_it->second);
        if (local ? (has_ip || field_or(p, "user").empty()) : !has_ip) continue;
        if (p.event_time_ms <= 0) result.lines_without_time++;

        std::vector<Event> events;
        if (p.emit_type.empty()) {
            // HTTP-style source: decoded and classified exactly as the live
            // HttpDetector does (http_events.h).
            if (!classifier) continue;
            events = http_events_from_line(p, *classifier, parser.source(), evtime::now_ms());
            if (!events.empty()) result.lines_classified++;
        } else {
            if (p.emit_type == "dns_query") events.push_back(dns_event_from_line(p, parser.source(), evtime::now_ms()));
            else events.push_back(event_from_typed_line(p, parser.source(), evtime::now_ms()));
        }
        for (const auto& e : events) {
            if (keep_events) result.events.emplace_back(number, e);
            auto alerts = rule_engine.process(e);
            for (auto& a : alerts) result.alerts.push_back(std::move(a));
        }
    }

    return result;
}

#endif // REPLAY_CORE_H
