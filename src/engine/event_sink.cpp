// SPDX-License-Identifier: MIT
#include "event_sink.h"

#include <chrono>

#include "engine_log.h"
#include "event_time.h"

std::optional<std::pair<std::string, std::string>> describe_event(const Event& e) {
    auto paren = [](const std::string& s) { return s.empty() ? std::string() : " (" + s + ")"; };
    if (e.type == "ssh_failed") {
        return std::make_pair("AUTH", "SSH failure from " + e.src_ip + " (" + e.user +
                                          (e.detail.empty() ? "" : ", " + e.detail) + ")");
    }
    if (e.type == "ssh_invalid_user" || e.type == "ssh_max_auth") {
        return std::make_pair("AUTH", e.type + " from " + e.src_ip + " (" + e.user + ")");
    }
    if (e.type == "risk_cross_service") {
        return std::make_pair("RISK", e.src_ip + " was caught by more than one service (" + e.detail + ")");
    }
    if (e.type.rfind("host_", 0) == 0) {
        return std::make_pair("HOST", e.type + (e.src_ip.empty() ? " by user " + e.user : " from " + e.src_ip) +
                                          paren(e.detail));
    }
    if (e.type.rfind("local_", 0) == 0) return std::make_pair("LOCAL", e.type + " by user " + e.user + paren(e.detail));
    if (e.type.rfind("mail_", 0) == 0 || e.type.rfind("app_", 0) == 0 || e.type.rfind("db_", 0) == 0) {
        return std::make_pair("PACK", e.type + " from " + e.src_ip +
                                          paren(e.user.empty() ? e.detail
                                                               : "user " + e.user +
                                                                     (e.detail.empty() ? "" : ", " + e.detail)));
    }
    if (e.type == "ssh_probe") return std::make_pair("SCAN", "SSH probe from " + e.src_ip + paren(e.detail));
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

bool MinuteBudget::take(const std::string& kind, int64_t now_ms) {
    const int64_t minute = now_ms / 60000;
    std::uint64_t over_last_minute = 0;
    bool ok = false;
    {
        std::lock_guard<std::mutex> l(mutex_);
        Slot& s = slots_[kind];
        if (s.minute != minute) {
            over_last_minute = s.over;
            s = Slot{minute, 0, 0};
        }
        ok = s.used < per_minute_;
        if (ok) s.used++;
        else s.over++;
    }
    if (!ok) refused_.fetch_add(1, std::memory_order_relaxed);
    if (over_last_minute > 0) {
        xlog::warn("STORAGE", kind + ": " + std::to_string(over_last_minute) + " more " + what_ +
                                  " in a minute than the " + std::to_string(per_minute_) +
                                  " stored per minute (likely forged sources); not stored",
                   {{"kind", kind}, {"not_stored", std::to_string(over_last_minute)}});
    }
    return ok;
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
        // Forgeable alerts past the budget: no log line, no playbook, no row.
        if (a.spoofable && !alert_budget_.take(a.rule, evtime::now_ms())) continue;
        if (const int rank = jsonlog::severity_number(a.severity)) {
            by_severity_[rank - 1].fetch_add(1, std::memory_order_relaxed);
        }
        print_log("[ALERT]", a.rule + " " + a.who() + " (" + a.severity + ", action " + a.action + ")" +
                                 (a.detail.empty() ? "" : ": " + a.detail),
                  "\x1b[35m",
                  {{"rule", a.rule}, {"ip", a.src_ip}, {"severity", a.severity}, {"action", a.action},
                   {"mitre", a.mitre}, {"event_ts", a.ts_iso}});
        runner_.execute(a);
        storage_.insert_alert(a);
        if (json_) json_->alert(a);
        if (risk_) {
            if (auto cross = risk_->add(a, evtime::now_ms())) (*this)(*cross);
        }
    }
}

void EventSink::operator()(const Event& e) {
    if (!e.persist || (is_spoofable_event_type(e.type) && !event_budget_.take(e.type, evtime::now_ms()))) {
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
    if (json_) json_->event(e);
    run_rules(e);
}
