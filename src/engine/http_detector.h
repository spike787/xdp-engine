// SPDX-License-Identifier: MIT
#ifndef HTTP_DETECTOR_H
#define HTTP_DETECTOR_H

#include <string>
#include <thread>
#include <atomic>
#include <cstdint>
#include <functional>
#include <vector>
#include "event.h"
#include "rule_engine.h"
#include "log_parser.h"
#include "paths.h"
#include "http_classifier.h"
#include "http_client_addr.h"

class HttpDetector {
public:
    using EventCallback = std::function<void(const Event&)>;
    HttpDetector(const std::string& log_file, const RuleEngine& rule_engine, EventCallback cb,
                 std::string state_dir = "", TrustedProxies trusted = {});
    ~HttpDetector();

    void process_line(const std::string& line);

    static constexpr std::size_t kMaxLineBytes = kMaxLogLine;
    // Lines longer than kMaxLineBytes: not classified, but each raises an
    // http_oversized event for its source (rule HTTP_OVERSIZED).
    std::uint64_t oversized_dropped() const { return oversized_dropped_.load(std::memory_order_relaxed); }

    // Lines from a trusted proxy that don't say which client they were for.
    std::uint64_t proxy_unattributed() const { return proxy_unattributed_.load(std::memory_order_relaxed); }

    // Lines that matched no known web log format.
    std::uint64_t unparsed_lines() const { return unparsed_.load(std::memory_order_relaxed); }

private:
    std::atomic<std::uint64_t> oversized_dropped_{0};
    std::atomic<std::uint64_t> unparsed_{0};
    std::atomic<std::uint64_t> proxy_unattributed_{0};
    void watch_loop(std::stop_token st);

    std::string log_file_;
    std::string state_dir_;
    EventCallback cb_;
    TrustedProxies trusted_;

    // Splits a line into fields (parsers/s01-parse/nginx-access.yaml).
    LogParser parser_{paths::config("parsers/s01-parse/nginx-access.yaml")};

    // Decides what a request is (http_classifier.h); replay-cli uses the
    // same class. Built in the constructor, from the rules.
    HttpClassifier classifier_;

    // Declared LAST on purpose: members are destroyed in reverse order, so
    // the watcher thread (which reads parser_/classifier_/cb_) must go first.
    // The destructor also stops and joins it explicitly.
    std::jthread watcher_;
};

#endif // HTTP_DETECTOR_H
