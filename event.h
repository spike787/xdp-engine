// SPDX-License-Identifier: MIT
#ifndef EVENT_H
#define EVENT_H

#include <cstdint>
#include <string>
#include <nlohmann/json.hpp>

struct Event {
    std::string ts_iso;   // ISO 8601 timestamp
    std::string source;   // "ssh_log" or "xdp_ringbuf"
    std::string type;     // "ssh_failed" or "packet_dropped"
    std::string src_ip;   // The IP address associated with the event
    std::string user;     // Username (if applicable, e.g., for SSH)
    int severity;         // 1 to 5 (or similar scale)
    // When it happened, Unix ms, from the log line / journald / kernel.
    // 0 = unknown: the rule engine then uses the wall clock (review F21).
    int64_t event_time_ms = 0;

    nlohmann::json to_json() const {
        return nlohmann::json{
            {"ts_iso", ts_iso},
            {"source", source},
            {"type", type},
            {"src_ip", src_ip},
            {"user", user},
            {"severity", severity}
        };
    }
};

#endif // EVENT_H
