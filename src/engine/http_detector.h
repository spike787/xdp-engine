// SPDX-License-Identifier: MIT
#ifndef HTTP_DETECTOR_H
#define HTTP_DETECTOR_H

#include <string>
#include <thread>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>
#include "event.h"
#include "rule_engine.h"
#include "log_parser.h"
#include "paths.h"
#include "http_classifier.h"
#include "http_client_addr.h"
#include "input_health.h"

class HttpDetector {
public:
    using EventCallback = std::function<void(const Event&)>;
    // `parser`: how to split a line (a rule pack's, for Caddy or Traefik);
    // null: nginx's combined format, and nginx's JSON format.
    HttpDetector(const std::string& log_file, const RuleEngine& rule_engine, EventCallback cb,
                 std::string state_dir = "", TrustedProxies trusted = {},
                 std::shared_ptr<const LogParser> parser = nullptr);
    ~HttpDetector();

    void process_line(const std::string& line);

    // The classifier in use now (the inline check shares it).
    std::shared_ptr<const HttpClassifier> classifier() {
        std::lock_guard<std::mutex> lock(classifier_mutex_);
        return classifier_;
    }

    // Uses `classifier` from the next line on (a config reload).
    void set_classifier(std::shared_ptr<const HttpClassifier> classifier) {
        std::lock_guard<std::mutex> lock(classifier_mutex_);
        classifier_ = std::move(classifier);
    }

    static constexpr std::size_t kMaxLineBytes = kMaxLogLine;
    // Lines longer than kMaxLineBytes: not classified, but each raises an
    // http_oversized event for its source (rule HTTP_OVERSIZED).
    std::uint64_t oversized_dropped() const { return oversized_dropped_.load(std::memory_order_relaxed); }

    // Lines from a trusted proxy that don't say which client they were for.
    std::uint64_t proxy_unattributed() const { return proxy_unattributed_.load(std::memory_order_relaxed); }

    // Lines that matched no known web log format.
    std::uint64_t unparsed_lines() const { return unparsed_.load(std::memory_order_relaxed); }

    // For InputHealth: every line of an access log should parse.
    const InputStatus& status() const { return status_; }

private:
    InputStatus status_;
    std::atomic<std::uint64_t> oversized_dropped_{0};
    std::atomic<std::uint64_t> unparsed_{0};
    std::atomic<std::uint64_t> proxy_unattributed_{0};
    void watch_loop(std::stop_token st);

    std::string log_file_;
    std::string state_dir_;
    EventCallback cb_;
    TrustedProxies trusted_;

    // Splits a line into fields (parsers/s01-parse/nginx-access.yaml).
    std::shared_ptr<const LogParser> parser_;

    // Decides what a request is (http_classifier.h); replay-cli uses the
    // same class. Built in the constructor, from the rules; replaced on a
    // reload.
    std::mutex classifier_mutex_;
    std::shared_ptr<const HttpClassifier> classifier_;

    // Declared LAST on purpose: members are destroyed in reverse order, so
    // the watcher thread (which reads parser_/classifier_/cb_) must go first.
    // The destructor also stops and joins it explicitly.
    std::jthread watcher_;
};

#endif // HTTP_DETECTOR_H
