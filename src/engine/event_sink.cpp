// SPDX-License-Identifier: MIT
#include "event_sink.h"

#include <chrono>

#include "engine_log.h"

std::optional<std::pair<std::string, std::string>> describe_event(const Event& e) {
    auto paren = [](const std::string& s) { return s.empty() ? std::string() : " (" + s + ")"; };
    if (e.type == "ssh_failed") {
        return std::make_pair("AUTH", "SSH failure from " + e.src_ip + " (" + e.user +
                                          (e.detail.empty() ? "" : ", " + e.detail) + ")");
    }
    if (e.type == "ssh_invalid_user" || e.type == "ssh_max_auth") {
        return std::make_pair("AUTH", e.type + " from " + e.src_ip + " (" + e.user + ")");
    }
    if (e.type == "port_scan") return std::make_pair("SCAN", "Port scan from " + e.src_ip + paren(e.detail));
    if (e.type == "icmp_sweep") return std::make_pair("SCAN", "ICMP sweep from " + e.src_ip + " (" + e.detail + ")");
    if (e.type == "udp_flood") return std::make_pair("FLOOD", "UDP flood from " + e.src_ip + " (" + e.detail + ")");
    if (e.type == "traffic_surge") {
        return std::make_pair("FLOOD", "Traffic surge, e.g. from " + e.src_ip + " (" + e.detail + ")");
    }
    if (e.type.rfind("http_", 0) == 0) return std::make_pair("WEB", e.type + " from " + e.src_ip + paren(e.detail));
    if (e.type == "rate_limit_exceeded") {
        return std::make_pair("FLOOD", "SYN rate limit exceeded from " + e.src_ip + paren(e.detail));
    }
    return std::nullopt;
}

void EventSink::run_rules(const Event& e) {
    events_.fetch_add(1, std::memory_order_relaxed);
    const auto t0 = std::chrono::steady_clock::now();
    auto alerts = rules_.process(e);
    rule_ns_.fetch_add(static_cast<std::uint64_t>(
                           std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count()),
                       std::memory_order_relaxed);
    alerts_.fetch_add(alerts.size(), std::memory_order_relaxed);
    for (auto& a : alerts) {
        print_log("[ALERT]", a.rule + " from " + a.src_ip + " (" + a.severity + ", action " + a.action + ")",
                  "\x1b[35m",
                  {{"rule", a.rule}, {"ip", a.src_ip}, {"severity", a.severity}, {"action", a.action},
                   {"mitre", a.mitre}, {"event_ts", a.ts_iso}});
        runner_.execute(a);
        storage_.insert_alert(a);
    }
}

void EventSink::operator()(const Event& e) {
    if (!e.persist) {
        run_rules(e);
        return;
    }
    xlog::Fields ef = {{"ip", e.src_ip}, {"type", e.type}, {"user", e.user}, {"detail", e.detail},
                       {"event_ts", e.ts_iso}};
    if (auto line = describe_event(e)) {
        print_log(line->first, line->second, "\x1b[33m", ef);
    } else {
        xlog::debug("EVENT", e.type + " from " + e.src_ip, ef);
    }
    storage_.insert_event(e);
    run_rules(e);
}
