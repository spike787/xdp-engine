// SPDX-License-Identifier: MIT
#ifndef HTTP_EVENTS_H
#define HTTP_EVENTS_H

// Access-log line -> events. Used by the live HttpDetector and by
// replay-cli alike, so both see exactly the same events for the same line.

#include <string>
#include <vector>

#include "event.h"
#include "event_time.h"
#include "http_classifier.h"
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
    e.src_ip = field_or(p, "ip");
    e.user = sanitize_utf8(field_or(p, "user"), kDisplayFieldCap);
    std::string d = field_or(p, "detail");
    while (!d.empty() && d.back() == ' ') d.pop_back();
    e.detail = d;
    e.severity = p.severity;
    return e;
}

// `fallback_ms` is used when the line has no parseable time.
inline std::vector<Event> http_events_from_line(const ParsedLine& p, const HttpClassifier& classifier,
                                                const std::string& source, int64_t fallback_ms,
                                                HttpRequest* request_out = nullptr) {
    std::vector<Event> events;
    const std::string ip = field_or(p, "ip");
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
        return e;
    };
    for (const auto& f : classifier.classify(req)) {
        Event e = base(f.type);
        e.detail = f.where + (f.detail.empty() ? "" : ": " + f.detail);
        if (e.detail.size() > 200) e.detail.resize(200);
        events.push_back(std::move(e));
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
