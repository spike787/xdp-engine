// SPDX-License-Identifier: MIT
#ifndef HTTP_EVENTS_H
#define HTTP_EVENTS_H

// Access-log line -> events. Used by the live HttpDetector and by
// replay-cli alike, so both see exactly the same events for the same line.

#include <optional>
#include <string>
#include <vector>

#include "event.h"
#include "event_time.h"
#include "http_classifier.h"
#include "addr_prefix.h"
#include "http_request.h"
#include "log_parser.h"

inline std::string field_or(const ParsedLine& p, const char* name, const std::string& dflt = "") {
    auto it = p.fields.find(name);
    return it == p.fields.end() ? dflt : it->second;
}

// A line whose parser pattern names the event type (SSH and the like).
inline Event event_from_typed_line(const ParsedLine& p, const std::string& source, int64_t fallback_ms) {
    Event e;
    e.event_time_ms = p.event_time_ms > 0 ? p.event_time_ms : fallback_ms;
    e.ts_iso = evtime::to_iso(e.event_time_ms);
    e.source = source;
    e.type = p.emit_type;
    e.src_ip = addrpfx::canonical_addr(field_or(p, "ip")).value_or(field_or(p, "ip"));
    e.user = sanitize_utf8(field_or(p, "user"), kDisplayFieldCap);
    std::string d = field_or(p, "detail");
    while (!d.empty() && d.back() == ' ') d.pop_back();
    e.detail = d;
    e.severity = p.severity;
    e.score = p.score;
    return e;
}

// Points for things ordinary clients almost never do. Each is weak alone;
// a source that keeps doing them is probing or evading (HTTP_ANOMALY sums
// these per source).
inline std::pair<int, std::string> http_anomaly_score(const HttpRequest& r) {
    int score = 0;
    std::string why;
    auto add = [&](int pts, const char* what) {
        score += pts;
        if (!why.empty()) why += ", ";
        why += what;
    };
    if (r.extra_decode_layers >= 1) add(3, "double encoding");
    if (r.overlong_utf8) add(5, "overlong UTF-8");
    if (r.null_byte) add(5, "NUL byte");
    if (r.backslash) add(2, "backslash");
    if (r.bad_encoding) add(2, "invalid % encoding");
    static const char* kNormalMethods[] = {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"};
    bool normal_method = false;
    for (const char* m : kNormalMethods) normal_method = normal_method || r.method == m;
    if (!normal_method) add(3, "unusual method");
    if (r.user_agent.empty() || r.user_agent == "-") add(2, "no User-Agent");
    if (r.status == 400 || r.status == 405 || r.status == 414 || r.status == 431) add(1, "rejected by the server");
    if (r.query.size() > 1024) add(1, "very long query");
    if (r.user_agent.size() > 2048 || r.referer.size() > 2048) add(3, "very long header");
    return {score, why};
}

// A web log line too long to parse (over kMaxLogLine): an http_oversized
// event for its client, taken from the first word as in every access-log
// format here. nullopt if that isn't an address.
inline std::optional<Event> oversized_line_event(const std::string& line, const std::string& source,
                                                 int64_t now_ms) {
    std::size_t sp = line.find(' ');
    if (line.front() == '{' || sp == std::string::npos || sp > 64) return std::nullopt;
    auto ip = addrpfx::canonical_addr(line.substr(0, sp));
    if (!ip) return std::nullopt;
    Event e;
    e.event_time_ms = now_ms;
    e.ts_iso = evtime::to_iso(now_ms);
    e.source = source;
    e.type = "http_oversized";
    e.src_ip = *ip;
    e.severity = 3;
    e.detail = "log line of " + std::to_string(line.size()) + " bytes, not inspected";
    return e;
}

// `fallback_ms` is used when the line has no parseable time.
inline std::vector<Event> http_events_from_line(const ParsedLine& p, const HttpClassifier& classifier,
                                                const std::string& source, int64_t fallback_ms,
                                                HttpRequest* request_out = nullptr) {
    std::vector<Event> events;
    const std::string ip = addrpfx::canonical_addr(field_or(p, "ip")).value_or(field_or(p, "ip"));
    // "target" from the current nginx parser; "path" from older parser files
    std::string target = field_or(p, "target", field_or(p, "path"));
    int status = 0;
    try {
        status = std::stoi(field_or(p, "status", "0"));
    } catch (...) {
        status = 0;
    }
    HttpRequest req = make_http_request(field_or(p, "method", "GET"), target, status, field_or(p, "user_agent"),
                                        field_or(p, "referer"));
    const int64_t t = p.event_time_ms > 0 ? p.event_time_ms : fallback_ms;

    auto base = [&](const std::string& type) {
        Event e;
        e.event_time_ms = t;
        e.ts_iso = evtime::to_iso(t);
        e.source = source;
        e.type = type;
        e.src_ip = ip;
        e.severity = p.severity;
        e.target = req.path;
        e.status = status;
        e.method = req.method;
        e.query = req.query;
        return e;
    };
    for (const auto& f : classifier.classify(req)) {
        Event e = base(f.type);
        e.score = f.score;
        e.detail = f.where + (f.detail.empty() ? "" : ": " + f.detail);
        if (e.detail.size() > 200) e.detail.resize(200);
        events.push_back(std::move(e));
    }
    if (classifier.enabled("http_anomaly")) {
        auto [score, why] = http_anomaly_score(req);
        if (score > 0) {
            Event e = base("http_anomaly");
            e.score = score;
            e.detail = why;
            e.persist = false;
            events.push_back(std::move(e));
        }
    }
    if (classifier.enabled("http_request")) {
        // Every request, for rate and 404 rules; not stored.
        Event e = base("http_request");
        e.persist = false;
        events.push_back(std::move(e));
    }
    if (request_out) *request_out = std::move(req);
    return events;
}

#endif  // HTTP_EVENTS_H
