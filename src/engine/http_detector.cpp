// SPDX-License-Identifier: MIT
#include "http_detector.h"
#include "logger.h"
#include "http_events.h"
#include "addr_prefix.h"
#include <fstream>
#include <iostream>
#include <unordered_map>
#include <arpa/inet.h>
#include <chrono>
#include <ctime>

// IPv4 or IPv6 (review F18): a client the detector used to drop silently.
static bool is_valid_ip(const std::string& ip) {
    return addrpfx::canonical_addr(ip).has_value();
}
HttpDetector::HttpDetector(const std::string& log_file, const RuleEngine& rule_engine, EventCallback cb,
                           std::string state_dir)
    : log_file_{log_file}, state_dir_{std::move(state_dir)}, cb_{std::move(cb)}, classifier_(rule_engine) {
    watcher_ = std::jthread([this](std::stop_token st) { watch_loop(st); });
}

HttpDetector::~HttpDetector() {
    watcher_.request_stop();
    if (watcher_.joinable()) watcher_.join();
}

#include "log_tailer.h"

void HttpDetector::watch_loop(std::stop_token st) {
    LogTailer tailer(log_file_, [this](const std::string& line) {
        try { process_line(line); } catch(const std::exception& e) { static auto last_warn = std::chrono::steady_clock::time_point{}; auto now = std::chrono::steady_clock::now(); if (now - last_warn > std::chrono::seconds(5)) { xlog::warn("HTTP", std::string("exception in http_detector: ") + e.what()); last_warn = now; } }
    }, state_dir_);
    tailer.run(st);
}

void HttpDetector::process_line(const std::string& line) {
    // nginx limits a request line to 8 KiB by default, so no legitimate access
    // log entry comes anywhere near this. Longer lines are not classified,
    // but they are counted and reported - never silently dropped.
    if (line.size() > kMaxLineBytes) {
        oversized_dropped_.fetch_add(1, std::memory_order_relaxed);
        static auto last_warn = std::chrono::steady_clock::time_point{};
        auto now = std::chrono::steady_clock::now();
        if (now - last_warn > std::chrono::seconds(5)) {
            xlog::warn("HTTP", "dropped oversized log line (" + std::to_string(line.size()) +
                                   " bytes; total dropped " + std::to_string(oversized_dropped_.load()) + ")");
            last_warn = now;
        }
        return;
    }

    ParsedLine parsed;
    if (!parser_.parse_line(line, parsed)) return;
    auto ip_it = parsed.fields.find("ip");
    if (ip_it == parsed.fields.end() || !is_valid_ip(ip_it->second)) return;
    // Decoding and classification are shared with replay-cli (http_events.h).
    for (const auto& e : http_events_from_line(parsed, classifier_, parser_.source(), evtime::now_ms())) cb_(e);
}
