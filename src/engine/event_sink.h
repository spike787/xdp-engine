// SPDX-License-Identifier: MIT
// event_sink.h - what the engine does with every event, from any source
// (log readers, kernel events, the surge monitor): log it, store it, run the
// rules, and run the playbook for each alert. Called from several threads at
// once.
#pragma once

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "event.h"
#include "playbook_runner.h"
#include "rule_engine.h"
#include "storage.h"

// The console line for an event: tag ("AUTH", "SCAN", "FLOOD", "WEB") and
// text. nullopt for types that are only logged at debug level.
std::optional<std::pair<std::string, std::string>> describe_event(const Event& e);

class EventSink {
public:
    EventSink(RuleEngine& rules, PlaybookRunner& runner, Storage& storage)
        : rules_(rules), runner_(runner), storage_(storage) {}

    // Events with persist=false (one per HTTP request, say) only feed the
    // rules; the rest are logged and stored first.
    void operator()(const Event& e);

    // Since start: events handled, alerts raised, and time spent in the rules.
    std::uint64_t events_processed() const { return events_.load(std::memory_order_relaxed); }
    std::uint64_t alerts_raised() const { return alerts_.load(std::memory_order_relaxed); }
    std::uint64_t rule_eval_microseconds() const { return rule_ns_.load(std::memory_order_relaxed) / 1000; }

private:
    std::atomic<std::uint64_t> events_{0}, alerts_{0}, rule_ns_{0};
    void run_rules(const Event& e);
    RuleEngine& rules_;
    PlaybookRunner& runner_;
    Storage& storage_;
};
