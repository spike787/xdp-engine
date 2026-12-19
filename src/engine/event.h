// SPDX-License-Identifier: MIT
#ifndef EVENT_H
#define EVENT_H

#include <cstdint>
#include <string>
#include <nlohmann/json.hpp>

struct Event {
    std::string ts_iso;   // ISO 8601 timestamp
    std::string source;   // "ssh_log", "http_log", "dns_log" (the parser's source) or "xdp"
    std::string type;     // e.g. "ssh_failed", "http_sqli", "port_scan" (rule_engine.cpp lists them all)
    std::string src_ip;   // canonical address, or a range for kernel IPv6 events (/64)
    std::string user;     // user name, for SSH events
    int severity = 1;     // 1 (least) to 5 (most), stored with the event; alerts use the rule's word instead
    // When it happened, Unix ms, from the log line / journald / kernel.
    // 0 = unknown: the rule engine then uses the wall clock.
    int64_t event_time_ms = 0;
    // What matched, e.g. "arg id: s&1UE" (libinjection fingerprint) or
    // "path: climbs above the web root". Shown and stored with the event.
    std::string detail;
    // Request target and HTTP status, for rules that count requests
    // (404 rate, distinct paths). Empty / 0 for non-HTTP events.
    std::string target;
    int status = 0;
    // HTTP method and decoded query string (after '?'), for rules that match
    // requests (rule packs: POST /wp-login.php). Not stored.
    std::string method;
    std::string query;
    // DNS events: the registered domain of the name looked up
    // ("tunnel.example" for "a1b2...c3.tunnel.example"). Not stored.
    std::string domain;
    // false: feeds the rule engine but is not stored or printed (one
    // http_request event per access-log line would swamp the events table).
    bool persist = true;
    // Points this event adds to rules with `sum: score` (anomaly scoring).
    int score = 1;
    // Break-in watch (host_watch.h): the process the event is about, and
    // its start time (/proc/PID/stat field 22), so a kill step can check it
    // is still the same process. 0 = none. Not stored.
    int pid = 0;
    uint64_t pid_start = 0;

    nlohmann::json to_json() const {
        return nlohmann::json{
            {"ts_iso", ts_iso},
            {"source", source},
            {"type", type},
            {"src_ip", src_ip},
            {"user", user},
            {"detail", detail},
            {"severity", severity}
        };
    }
};

#endif // EVENT_H
