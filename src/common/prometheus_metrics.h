// SPDX-License-Identifier: MIT
// prometheus_metrics.h - pure formatting of Local API's GET /metrics
// (ADR-0005). Storage::get_metrics_summary()
// gathers the plain data this takes from the shared SQLite DB;
// format_prometheus_metrics() turns it into the Prometheus text exposition
// format (https://prometheus.io/docs/instrumenting/exposition_formats/),
// kept entirely separate from any DB/HTTP code so the format itself is
// unit-testable (tests/test_prometheus_metrics.cpp) the same way
// bouncer_diff.h and nft_bouncer_core.h keep their pure logic testable
// without BPF/nft respectively.
#ifndef PROMETHEUS_METRICS_H
#define PROMETHEUS_METRICS_H

#include <cctype>
#include <cstdint>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

// A snapshot of the most recent row the engine's MetricsMonitor (kernel_events.cpp) wrote to
// the 'metrics' table: packet counters maintained per-CPU inside the
// kernel and summed cumulatively since bouncer-xdp last attached fresh
// (see BlockList::get_stats() in blocklist.cpp) - genuine monotonic
// Prometheus-counter semantics, not a per-interval delta.
//
// has_data is false when the table has no rows at all yet (engine has
// never run against this DB, or history was wiped via `engine reset`).
// Callers must tell that apart from "all counters are legitimately
// zero" and omit these metrics entirely rather than reporting a
// misleading zero - the same "unknown state is not empty state"
// principle nft_bouncer_core.h's parse_set_elements() already applies.
struct PacketMetricsSnapshot {
    bool has_data = false;
    std::uint64_t ts = 0; // unix seconds this row was written
    std::uint64_t dropped = 0;
    std::uint64_t passed = 0;
    std::uint64_t tcp = 0;
    std::uint64_t udp = 0;
    std::uint64_t icmp = 0;
    std::uint64_t other = 0;
    int syn_limit = 0;
    std::string engine_mode; // "ENFORCE" / "DETECT" / "OFFLINE" / ... (case as stored)
};

struct MetricsSummary {
    PacketMetricsSnapshot packets;
    long long active_decisions = 0; // storage.get_active_decisions().size()
    long long alerts_total = 0;     // alerts ever recorded (pruning doesn't lower it)
    long long events_total = 0;     // events ever recorded (pruning doesn't lower it)
    // Address ranges from public blocklists, by list (lists.yaml; only
    // in enforce mode are they stored and sent to the bouncers).
    std::vector<std::pair<std::string, long long>> list_ranges;
    // The engine's own counters since it last started (engine_counters
    // table), and when it last wrote them (0: never).
    std::vector<std::pair<std::string, std::uint64_t>> engine_counters;
    std::uint64_t engine_counters_ts = 0;
};

// The engine counters /metrics shows, with their help text. Names not
// listed here are ignored, so the table can't inject arbitrary metrics.
inline const std::vector<std::pair<std::string, std::string>>& engine_counter_help() {
    static const std::vector<std::pair<std::string, std::string>> help = {
        {"events_processed", "Events the engine handled (log lines that matched a parser, kernel events)."},
        {"alerts_raised", "Alerts the rules raised."},
        {"rule_eval_microseconds", "Time spent evaluating rules, in microseconds."},
        {"kernel_events_suppressed", "Kernel events held back by the XDP program's per-second budget."},
        {"kernel_events_lost", "Kernel events lost because the ring buffer was full."},
        {"storage_rows_dropped", "Database rows dropped because the write queue was full."},
        {"storage_rows_skipped_low_disk", "Events and alerts not stored because the disk was nearly full."},
        {"forged_events_not_stored", "Forgeable kernel events over the per-minute storage budget."},
        {"forged_alerts_not_stored", "Alerts from forgeable signals over the per-minute budget (not stored or acted on)."},
        {"rule_state_overflow", "Times the rules had no room to track another source."},
        {"http_lines_oversized", "Web log lines skipped for being too long."},
        {"http_lines_unparsed", "Web log lines that matched no known log format."},
        {"http_lines_proxy_unattributed", "Web requests from a trusted proxy that didn't name their client (skipped)."},
        {"webhooks_sent", "Webhook notifications delivered."},
        {"webhooks_failed", "Webhook notifications given up on after every attempt."},
        {"webhooks_dropped", "Webhook notifications dropped because the queue was full."},
        {"telegram_sent", "Telegram messages delivered."},
        {"telegram_failed", "Telegram messages given up on after every attempt."},
        {"telegram_held", "Alerts not sent to Telegram because of its per-minute limit."},
        {"email_sent", "Alert emails delivered."},
        {"email_failed", "Alert emails given up on after every attempt."},
        {"email_held", "Alerts not emailed because of the per-hour limit."},
        {"json_log_lines", "Lines written to the JSON log (--json-log)."},
        {"json_log_failed", "Lines the JSON log could not write."},
    };
    return help;
}

// A label value: backslash, quote and newline escaped.
inline std::string prom_label(const std::string& v) {
    std::string out;
    for (char c : v) {
        if (c == '\\' || c == '"') out += '\\';
        if (c == '\n') {
            out += "\\n";
            continue;
        }
        out += c;
    }
    return out;
}

// Builds the full GET /metrics response body in Prometheus's classic text
// exposition format (content type text/plain; version=0.0.4). Always
// emits the alert/event/decision metrics (a real, meaningful zero for an
// empty table); only emits the packet-counter metrics when
// m.packets.has_data is true, per that field's own doc comment above.
inline std::string format_prometheus_metrics(const MetricsSummary& m) {
    std::ostringstream out;

    out << "# HELP xdp_engine_alerts_total Total alerts ever recorded.\n"
        << "# TYPE xdp_engine_alerts_total counter\n"
        << "xdp_engine_alerts_total " << m.alerts_total << "\n";

    out << "# HELP xdp_engine_events_total Total raw detection events ever recorded.\n"
        << "# TYPE xdp_engine_events_total counter\n"
        << "xdp_engine_events_total " << m.events_total << "\n";

    out << "# HELP xdp_engine_decisions_active Decisions currently serving an active block (see GET /decisions).\n"
        << "# TYPE xdp_engine_decisions_active gauge\n"
        << "xdp_engine_decisions_active " << m.active_decisions << "\n";

    if (!m.list_ranges.empty()) {
        out << "# HELP xdp_engine_list_ranges Address ranges from a public blocklist that the bouncers block.\n"
            << "# TYPE xdp_engine_list_ranges gauge\n";
        for (const auto& [list, n] : m.list_ranges) {
            out << "xdp_engine_list_ranges{list=\"" << prom_label(list) << "\"} " << n << "\n";
        }
    }

    // Alerts by severity, since the engine started.
    {
        bool header = false;
        for (const char* sev : {"low", "medium", "high", "critical"}) {
            for (const auto& [name, value] : m.engine_counters) {
                if (name != std::string("alerts_severity_") + sev) continue;
                if (!header) {
                    out << "# HELP xdp_engine_alerts_by_severity_total Alerts the rules raised, by severity, since the engine started.\n"
                        << "# TYPE xdp_engine_alerts_by_severity_total counter\n";
                    header = true;
                }
                out << "xdp_engine_alerts_by_severity_total{severity=\"" << sev << "\"} " << value << "\n";
            }
        }
    }

    // The engine's own counters: reset when it restarts, as Prometheus
    // counters may.
    for (const auto& [name, help] : engine_counter_help()) {
        for (const auto& [have, value] : m.engine_counters) {
            if (have != name) continue;
            out << "# HELP xdp_engine_" << name << "_total " << help << "\n"
                << "# TYPE xdp_engine_" << name << "_total counter\n"
                << "xdp_engine_" << name << "_total " << value << "\n";
        }
    }
    // Log inputs (input_health.h): input_<name>_state, _lines and
    // _last_line_unix become labelled series. Names are short lowercase
    // words ("ssh", "web", "dns"); anything else is ignored.
    {
        auto input_of = [](const std::string& n, const std::string& suffix) -> std::string {
            const std::string prefix = "input_";
            if (n.size() <= prefix.size() + suffix.size() || n.rfind(prefix, 0) != 0 ||
                n.compare(n.size() - suffix.size(), suffix.size(), suffix) != 0) {
                return "";
            }
            std::string name = n.substr(prefix.size(), n.size() - prefix.size() - suffix.size());
            for (char c : name) {
                if (c < 'a' || c > 'z') return "";
            }
            return name;
        };
        struct Series { const char* suffix; const char* metric; const char* type; const char* help; };
        static const Series kSeries[] = {
            {"_state", "input_ok", "gauge",
             "1 while the log input is being read, 0 when it is missing, unreadable, stalled or not understood."},
            {"_lines", "input_lines_total", "counter", "Lines read from the log input since the engine started."},
            {"_last_line_unix", "input_last_line_timestamp_seconds", "gauge",
             "When the log input's last line was read (0: none yet)."},
        };
        for (const auto& s : kSeries) {
            bool header = false;
            for (const auto& [name, value] : m.engine_counters) {
                const std::string input = input_of(name, s.suffix);
                if (input.empty()) continue;
                if (!header) {
                    out << "# HELP xdp_engine_" << s.metric << " " << s.help << "\n"
                        << "# TYPE xdp_engine_" << s.metric << " " << s.type << "\n";
                    header = true;
                }
                const std::uint64_t v = std::string(s.suffix) == "_state" ? (value == 0 ? 1 : 0) : value;
                out << "xdp_engine_" << s.metric << "{input=\"" << input << "\"} " << v << "\n";
            }
        }
    }
    if (m.engine_counters_ts > 0) {
        out << "# HELP xdp_engine_counters_timestamp_seconds When the engine last wrote its counters.\n"
            << "# TYPE xdp_engine_counters_timestamp_seconds gauge\n"
            << "xdp_engine_counters_timestamp_seconds " << m.engine_counters_ts << "\n";
    }

    if (!m.packets.has_data) return out.str();
    const auto& p = m.packets;

    out << "# HELP xdp_engine_packets_dropped_total Packets dropped by the XDP program, cumulative since bouncer-xdp last attached.\n"
        << "# TYPE xdp_engine_packets_dropped_total counter\n"
        << "xdp_engine_packets_dropped_total " << p.dropped << "\n";

    out << "# HELP xdp_engine_packets_passed_total Packets allowed through by the XDP program, cumulative since bouncer-xdp last attached.\n"
        << "# TYPE xdp_engine_packets_passed_total counter\n"
        << "xdp_engine_packets_passed_total " << p.passed << "\n";

    out << "# HELP xdp_engine_packets_by_protocol_total Packets seen by the XDP program by protocol, cumulative since bouncer-xdp last attached.\n"
        << "# TYPE xdp_engine_packets_by_protocol_total counter\n"
        << "xdp_engine_packets_by_protocol_total{protocol=\"tcp\"} " << p.tcp << "\n"
        << "xdp_engine_packets_by_protocol_total{protocol=\"udp\"} " << p.udp << "\n"
        << "xdp_engine_packets_by_protocol_total{protocol=\"icmp\"} " << p.icmp << "\n"
        << "xdp_engine_packets_by_protocol_total{protocol=\"other\"} " << p.other << "\n";

    out << "# HELP xdp_engine_syn_rate_limit Configured SYN-per-second rate limit threshold.\n"
        << "# TYPE xdp_engine_syn_rate_limit gauge\n"
        << "xdp_engine_syn_rate_limit " << p.syn_limit << "\n";

    // Prometheus's recommended "enum as gauge" pattern: every known state
    // is emitted every scrape (0 or 1), not just the current one, so a
    // dashboard or alert rule can reference a state that isn't active
    // right now without needing `absent()` tricks. Only the two states
    // the engine actually sets during normal operation (ENFORCE/DETECT)
    // are enumerated here; anything else (e.g. the one-shot "OFFLINE" row
    // written at shutdown) reads as neither, which is correct - the
    // engine isn't actively enforcing or detecting in that state.
    std::string mode_lower;
    mode_lower.reserve(p.engine_mode.size());
    for (char c : p.engine_mode) mode_lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    out << "# HELP xdp_engine_mode Whether the engine is currently in this enforcement mode (1) or not (0).\n"
        << "# TYPE xdp_engine_mode gauge\n"
        << "xdp_engine_mode{mode=\"enforce\"} " << (mode_lower == "enforce" ? 1 : 0) << "\n"
        << "xdp_engine_mode{mode=\"detect\"} " << (mode_lower == "detect" ? 1 : 0) << "\n";

    out << "# HELP xdp_engine_last_metrics_timestamp_seconds Unix timestamp of the most recent packet-counter sample the engine wrote.\n"
        << "# TYPE xdp_engine_last_metrics_timestamp_seconds gauge\n"
        << "xdp_engine_last_metrics_timestamp_seconds " << p.ts << "\n";

    return out.str();
}

#endif // PROMETHEUS_METRICS_H
