// SPDX-License-Identifier: MIT
#include "http_detector.h"
#include "logger.h"
#include "http_events.h"
#include "addr_prefix.h"
#include "log_tailer.h"
#include <fstream>
#include <iostream>
#include <unordered_map>
#include <arpa/inet.h>
#include <chrono>
#include <ctime>

HttpDetector::HttpDetector(const std::string& log_file, const RuleEngine& rule_engine, EventCallback cb,
                           std::string state_dir, TrustedProxies trusted,
                           std::shared_ptr<const LogParser> parser)
    : log_file_{log_file},
      state_dir_{std::move(state_dir)},
      cb_{std::move(cb)},
      trusted_{std::move(trusted)},
      parser_(parser ? std::move(parser)
                     : std::make_shared<const LogParser>(paths::config("parsers/s01-parse/nginx-access.yaml"))),
      classifier_(std::make_shared<const HttpClassifier>(rule_engine)) {
    watcher_ = std::jthread([this](std::stop_token st) { watch_loop(st); });
}

HttpDetector::~HttpDetector() {
    watcher_.request_stop();
    if (watcher_.joinable()) watcher_.join();
}

void HttpDetector::watch_loop(std::stop_token st) {
    LogTailer tailer(log_file_, [this](const std::string& line) {
        try {
            process_line(line);
        } catch (const std::exception& e) {
            // at most one warning per 5 s, so a stream of bad lines can't flood the log
            static auto last_warn = std::chrono::steady_clock::time_point{};
            auto now = std::chrono::steady_clock::now();
            if (now - last_warn > std::chrono::seconds(5)) {
                xlog::warn("HTTP", std::string("exception in http_detector: ") + e.what());
                last_warn = now;
            }
        }
    }, state_dir_);
    tailer.set_status(&status_);
    tailer.run(st);
}

void HttpDetector::process_line(const std::string& line) {
    // Far beyond what nginx logs for one request even with every byte
    // escaped. Not classified, but never silently dropped: counted, and an
    // http_oversized event for the client so a rule can alert on it.
    if (line.size() > kMaxLineBytes) {
        status_.line(true);  // understood well enough: an oversized request
        oversized_dropped_.fetch_add(1, std::memory_order_relaxed);
        if (auto e = oversized_line_event(line, parser_->source(), evtime::now_ms())) cb_(*e);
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
    // nginx's JSON log format (escape=json) or the text formats.
    const bool ok = (!parser_->json() && !line.empty() && line.front() == '{') ? parse_json_access_line(line, parsed)
                                                                               : parser_->parse_line(line, parsed);
    if (!line.empty()) status_.line(ok);
    if (!ok) {
        if (!line.empty() && unparsed_.fetch_add(1, std::memory_order_relaxed) == 0) {
            xlog::warn("HTTP", "a line in " + log_file_ + " matched no known log format (counted in "
                               "xdp_engine_http_lines_unparsed_total); first one: " + line.substr(0, 200));
        }
        return;
    }
    auto ip_it = parsed.fields.find("ip");
    if (ip_it == parsed.fields.end() || !addrpfx::canonical_addr(ip_it->second)) return;  // a client address, IPv4 or IPv6
    if (!trusted_.empty()) {
        auto xff = parsed.fields.find("xff");
        auto client = client_address(ip_it->second, xff == parsed.fields.end() ? "" : xff->second, trusted_);
        if (!client) {
            if (proxy_unattributed_.fetch_add(1, std::memory_order_relaxed) == 0) {
                xlog::warn("HTTP", "a request from trusted proxy " + ip_it->second +
                                       " doesn't name its client (log $http_x_forwarded_for; see docs/detection.md); "
                                       "such lines are skipped, never credited to the proxy");
            }
            return;
        }
        ip_it->second = *client;
    }
    // Decoding and classification are shared with replay-cli (http_events.h).
    std::shared_ptr<const HttpClassifier> classifier;
    {
        std::lock_guard<std::mutex> lock(classifier_mutex_);
        classifier = classifier_;
    }
    for (const auto& e : http_events_from_line(parsed, *classifier, parser_->source(), evtime::now_ms())) cb_(e);
}
