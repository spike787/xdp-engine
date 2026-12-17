// SPDX-License-Identifier: MIT
// input_health.h - is each log reader still working?
//
// The engine only sees what its readers hand it. A log that was moved, a
// file it may not read, a journalctl that keeps exiting, a reader stuck on
// something, or a web log whose format changed all look the same from the
// outside: no alerts. That is indistinguishable from "no attacks", so each
// reader reports here and InputHealth turns that into a state per input:
//
//   ok              reading (a quiet log is fine: no lines is not a fault)
//   missing         the file has not existed for a minute
//   unreadable      the file can't be opened, or journalctl keeps stopping
//   stalled         the reader hasn't come round its loop for 30 s
//   not understood  100 lines in a row matched no known format (only for
//                   logs where every line should: the web access log)
//
// check() is called every few seconds; a change is logged (a warning when
// an input goes bad, info when it recovers) and passed to `on_change` (the
// webhook). counters() feeds engine_counters, so /healthz, the dashboard,
// Prometheus and `engine-cli inputs` all show it.
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "event_time.h"
#include "logger.h"

// What one reader reports. Written by the reader's thread, read by check().
class InputStatus {
public:
    enum class Source { Fine = 0, Missing = 1, Unreadable = 2 };

    // The reader came round its loop (or handled a line).
    void beat(std::int64_t now_ms = evtime::now_ms()) { heartbeat_ms_.store(now_ms, std::memory_order_relaxed); }

    // A line was read; `understood`: it matched a known format.
    void line(bool understood, std::int64_t now_ms = evtime::now_ms()) {
        lines_.fetch_add(1, std::memory_order_relaxed);
        last_line_ms_.store(now_ms, std::memory_order_relaxed);
        heartbeat_ms_.store(now_ms, std::memory_order_relaxed);
        if (understood) not_understood_run_.store(0, std::memory_order_relaxed);
        else not_understood_run_.fetch_add(1, std::memory_order_relaxed);
    }

    // The state of what is read from: the file, or journalctl.
    void source(Source s, std::int64_t now_ms = evtime::now_ms()) {
        const int v = static_cast<int>(s);
        if (source_.exchange(v, std::memory_order_relaxed) != v) source_since_ms_.store(now_ms, std::memory_order_relaxed);
        if (s == Source::Fine) seen_.store(true, std::memory_order_relaxed);
    }

    std::int64_t heartbeat_ms() const { return heartbeat_ms_.load(std::memory_order_relaxed); }
    std::int64_t last_line_ms() const { return last_line_ms_.load(std::memory_order_relaxed); }
    std::uint64_t lines() const { return lines_.load(std::memory_order_relaxed); }
    std::uint64_t not_understood_run() const { return not_understood_run_.load(std::memory_order_relaxed); }
    Source source() const { return static_cast<Source>(source_.load(std::memory_order_relaxed)); }
    std::int64_t source_since_ms() const { return source_since_ms_.load(std::memory_order_relaxed); }
    // The source has been read at least once.
    bool seen() const { return seen_.load(std::memory_order_relaxed); }

private:
    std::atomic<std::int64_t> heartbeat_ms_{0};
    std::atomic<std::int64_t> last_line_ms_{0};
    std::atomic<std::uint64_t> lines_{0};
    std::atomic<std::uint64_t> not_understood_run_{0};
    std::atomic<int> source_{0};
    std::atomic<std::int64_t> source_since_ms_{0};
    std::atomic<bool> seen_{false};
};

enum class InputState { Ok = 0, Missing = 1, Unreadable = 2, Stalled = 3, NotUnderstood = 4 };

inline const char* input_state_name(InputState s) {
    switch (s) {
        case InputState::Ok: return "ok";
        case InputState::Missing: return "missing";
        case InputState::Unreadable: return "unreadable";
        case InputState::Stalled: return "stalled";
        case InputState::NotUnderstood: return "not understood";
    }
    return "?";
}

inline const char* input_state_meaning(InputState s) {
    switch (s) {
        case InputState::Ok: return "reading";
        case InputState::Missing: return "the log file doesn't exist; nothing from it is being checked";
        case InputState::Unreadable: return "the log can't be read; nothing from it is being checked";
        case InputState::Stalled: return "the reader has stopped moving; nothing new is being checked";
        case InputState::NotUnderstood:
            return "lines arrive but match no known format (has the log format changed?); attacks in them are missed";
    }
    return "";
}

class InputHealth {
public:
    static constexpr std::int64_t kStalledAfterMs = 30'000;
    static constexpr std::int64_t kMissingAfterMs = 60'000;  // rotation leaves a gap of well under this
    static constexpr std::uint64_t kNotUnderstoodRun = 100;

    using OnChange = std::function<void(const std::string& input, InputState state, const std::string& text)>;

    // `name`: short ("ssh", "web", "dns"), used in counter names.
    // `where`: the file, or "journald". `every_line_parses`: lines that
    // match no format are a fault here, not just other programs' lines.
    // `required` false: a file that has never existed is not reported
    // missing (the default web log on a host with no web server); once
    // read, it is.
    void add(std::string name, std::string where, bool every_line_parses, const InputStatus& status,
             bool required = true, std::int64_t now_ms = evtime::now_ms()) {
        std::lock_guard<std::mutex> l(mutex_);
        inputs_.push_back(
            {std::move(name), std::move(where), every_line_parses, required, &status, now_ms, InputState::Ok});
    }

    void set_on_change(OnChange f) {
        std::lock_guard<std::mutex> l(mutex_);
        on_change_ = std::move(f);
    }

    // The state `s` is in now. Before the reader's first beat it has
    // kStalledAfterMs from `added_ms` to start.
    static InputState judge(const InputStatus& s, bool every_line_parses, bool required, std::int64_t added_ms,
                            std::int64_t now_ms) {
        const std::int64_t beat = s.heartbeat_ms() > 0 ? s.heartbeat_ms() : added_ms;
        if (now_ms - beat > kStalledAfterMs) return InputState::Stalled;
        if (s.source() == InputStatus::Source::Unreadable) return InputState::Unreadable;
        if (s.source() == InputStatus::Source::Missing && (required || s.seen()) &&
            now_ms - s.source_since_ms() >= kMissingAfterMs) {
            return InputState::Missing;
        }
        if (every_line_parses && s.not_understood_run() >= kNotUnderstoodRun) return InputState::NotUnderstood;
        return InputState::Ok;
    }

    // Re-judges every input; logs and reports the ones that changed.
    void check(std::int64_t now_ms = evtime::now_ms()) {
        std::vector<std::pair<std::string, std::pair<InputState, std::string>>> changes;
        OnChange report;
        {
            std::lock_guard<std::mutex> l(mutex_);
            report = on_change_;
            for (auto& in : inputs_) {
                const InputState now = judge(*in.status, in.every_line_parses, in.required, in.added_ms, now_ms);
                if (now == in.state) continue;
                const InputState before = in.state;
                in.state = now;
                std::string text = now == InputState::Ok
                                       ? in.name + " log (" + in.where + ") is being read again after being " +
                                             input_state_name(before)
                                       : in.name + " log (" + in.where + ") is " + input_state_name(now) + ": " +
                                             input_state_meaning(now);
                if (now == InputState::Ok) {
                    xlog::info("INPUT", text, {{"input", in.name}, {"state", input_state_name(now)}});
                } else {
                    xlog::warn("INPUT", text, {{"input", in.name}, {"state", input_state_name(now)}});
                }
                changes.push_back({in.name, {now, std::move(text)}});
            }
        }
        if (report) {
            for (const auto& [name, st] : changes) report(name, st.first, st.second);
        }
    }

    // For engine_counters: input_<name>_state (InputState as a number),
    // input_<name>_lines, input_<name>_last_line_unix (0: none yet).
    std::vector<std::pair<std::string, std::uint64_t>> counters() const {
        std::lock_guard<std::mutex> l(mutex_);
        std::vector<std::pair<std::string, std::uint64_t>> out;
        for (const auto& in : inputs_) {
            out.push_back({"input_" + in.name + "_state", static_cast<std::uint64_t>(in.state)});
            out.push_back({"input_" + in.name + "_lines", in.status->lines()});
            const std::int64_t last = in.status->last_line_ms();
            out.push_back({"input_" + in.name + "_last_line_unix", last > 0 ? static_cast<std::uint64_t>(last / 1000) : 0});
        }
        return out;
    }

    // For `engine-cli inputs`.
    std::string describe(std::int64_t now_ms = evtime::now_ms()) const {
        std::lock_guard<std::mutex> l(mutex_);
        if (inputs_.empty()) return "no log inputs";
        std::string out;
        for (const auto& in : inputs_) {
            const std::int64_t last = in.status->last_line_ms();
            out += in.name + "  " + in.where + "  " + input_state_name(in.state) + "  " +
                   std::to_string(in.status->lines()) + " lines, " +
                   (last > 0 ? "last " + ago(now_ms - last) + " ago" : std::string("none yet")) + "\n";
            if (in.state != InputState::Ok) out += "    " + std::string(input_state_meaning(in.state)) + "\n";
        }
        out.pop_back();
        return out;
    }

    bool all_ok() const {
        std::lock_guard<std::mutex> l(mutex_);
        for (const auto& in : inputs_) {
            if (in.state != InputState::Ok) return false;
        }
        return true;
    }

    static std::string ago(std::int64_t ms) {
        const std::int64_t s = ms < 0 ? 0 : ms / 1000;
        if (s < 120) return std::to_string(s) + " s";
        if (s < 7200) return std::to_string(s / 60) + " min";
        if (s < 172800) return std::to_string(s / 3600) + " h";
        return std::to_string(s / 86400) + " days";
    }

private:
    struct Input {
        std::string name, where;
        bool every_line_parses;
        bool required;
        const InputStatus* status;
        std::int64_t added_ms;
        InputState state;
    };
    mutable std::mutex mutex_;
    std::vector<Input> inputs_;
    OnChange on_change_;
};
