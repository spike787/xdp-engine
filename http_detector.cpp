// SPDX-License-Identifier: MIT
#include "http_detector.h"
#include "logger.h"
#include <fstream>
#include <iostream>
#include <unordered_map>
#include <arpa/inet.h>
#include <chrono>
#include <ctime>

static bool is_valid_ip(const std::string& ip) {
    struct in_addr addr;
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1;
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
    // log entry comes anywhere near this. Longer lines are not classified
    // (the std::regex envelope parser recurses per character), but they are
    // counted and reported - never silently dropped.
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

    // Envelope parsing (ip/path/user_agent) now lives in
    // parsers/s01-parse/nginx-access.yaml, loaded via parser_ - see
    // docs/adr/0003-staged-parser-pipeline.md. url_decode/sanitize_utf8
    // are applied inside LogParser::parse() itself now.
    ParsedLine parsed;
    if (!parser_.parse_line(line, parsed)) return;
    auto& fields = parsed.fields;

    auto ip_it = fields.find("ip");
    if (ip_it == fields.end() || !is_valid_ip(ip_it->second)) return;
    std::string ip = ip_it->second;
    auto path_it = fields.find("path");
    auto ua_it = fields.find("user_agent");
    std::string path = (path_it != fields.end()) ? path_it->second : "";
    std::string ua = (ua_it != fields.end()) ? ua_it->second : "";

    // Event time from nginx's $time_local; wall clock if the line has none.
    const int64_t t = parsed.event_time_ms > 0 ? parsed.event_time_ms : evtime::now_ms();

    std::string type = classifier_.classify(path, ua);
    if (type.empty()) return;

    Event e;
    e.event_time_ms = t;
    e.ts_iso = evtime::to_iso(t);
    e.source = parser_.source();
    e.type = type;
    e.src_ip = ip;
    e.user = "";
    e.severity = parser_.severity();
    cb_(e);
}
