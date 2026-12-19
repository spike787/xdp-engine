// SPDX-License-Identifier: MIT
// event_sink.h - what the engine does with every event, from any source
// (log readers, kernel events, the surge monitor): log it, store it, run the
// rules, and run the playbook for each alert. Called from several threads at
// once.
#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>

#include "event.h"
#include "json_log.h"
#include "playbook_runner.h"
#include "risk.h"
#include "rule_engine.h"
#include "storage.h"

// The console line for an event: tag ("AUTH", "SCAN", "FLOOD", "WEB") and
// text. nullopt for types that are only logged at debug level.
std::optional<std::pair<std::string, std::string>> describe_event(const Event& e);

// At most `per_minute` of each kind (an event type, a rule) per wall-clock
// minute; the rest are counted, and the count is logged once when the
// minute is over. Safe to call from several threads.
class MinuteBudget {
public:
    MinuteBudget(std::string what, int per_minute) : what_(std::move(what)), per_minute_(per_minute) {}
    // true if this one fits in its kind's budget for the minute of `now_ms`.
    bool take(const std::string& kind, int64_t now_ms);
    std::uint64_t refused() const { return refused_.load(std::memory_order_relaxed); }

private:
    struct Slot {
        int64_t minute = -1;
        int used = 0;
        std::uint64_t over = 0;
    };
    std::string what_;
    int per_minute_;
    std::mutex mutex_;
    std::unordered_map<std::string, Slot> slots_;
    std::atomic<std::uint64_t> refused_{0};
};

class EventSink {
public:
    // Kernel events and the alerts from rules built on them can be forged
    // by anyone who can send packets, at any rate. At most this many of each
    // kind are stored (and acted on) per minute, so forged traffic can't
    // fill the disk; the rules still see every event.
    static constexpr int kSpoofableEventsPerMinute = 60;
    static constexpr int kSpoofableAlertsPerMinute = 30;

    EventSink(RuleEngine& rules, PlaybookRunner& runner, Storage& storage)
        : rules_(rules), runner_(runner), storage_(storage) {}
    // Every alert also adds to its address's risk score; a cross-service
    // event it produces is handled like any other event.
    void set_risk(RiskBook* risk) { risk_ = risk; }
    // Alerts (and, if it asks, stored events) also go to this JSON log.
    void set_json_log(jsonlog::Writer* j) { json_ = j; }

    // Events with persist=false (one per HTTP request, say) only feed the
    // rules; the rest are logged and stored first.
    void operator()(const Event& e);

    // Since start: events handled, alerts raised, and time spent in the rules.
    std::uint64_t events_processed() const { return events_.load(std::memory_order_relaxed); }
    std::uint64_t alerts_raised() const { return alerts_.load(std::memory_order_relaxed); }
    std::uint64_t rule_eval_microseconds() const { return rule_ns_.load(std::memory_order_relaxed) / 1000; }
    // Forgeable events and alerts over the per-minute budget: not stored.
    std::uint64_t events_not_stored() const { return event_budget_.refused(); }
    std::uint64_t alerts_not_stored() const { return alert_budget_.refused(); }
    // Alerts acted on, by severity: low, medium, high, critical.
    std::uint64_t alerts_of_severity(int rank) const {
        return rank >= 1 && rank <= 4 ? by_severity_[rank - 1].load(std::memory_order_relaxed) : 0;
    }

private:
    std::atomic<std::uint64_t> events_{0}, alerts_{0}, rule_ns_{0};
    std::atomic<std::uint64_t> by_severity_[4]{};
    void run_rules(const Event& e);
    RuleEngine& rules_;
    PlaybookRunner& runner_;
    Storage& storage_;
    RiskBook* risk_ = nullptr;
    jsonlog::Writer* json_ = nullptr;
    MinuteBudget event_budget_{"events", kSpoofableEventsPerMinute};
    MinuteBudget alert_budget_{"alerts", kSpoofableAlertsPerMinute};
};
