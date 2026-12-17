// SPDX-License-Identifier: MIT
// log_detectors.h - readers for the SSH auth log and the DNS query log. Each
// tails its log (or, for SSH, the journal), parses lines with the matching
// config/parsers/s01-parse/*.yaml, and hands an Event per line to `cb`. The
// web access log has its own reader, HttpDetector (http_detector.h).
#pragma once

#include <functional>
#include <memory>
#include <stop_token>
#include <string>

#include "addr_prefix.h"
#include "dns_events.h"
#include "event.h"
#include "event_time.h"
#include "http_events.h"
#include "input_health.h"
#include "journal_tailer.h"
#include "log_parser.h"
#include "log_tailer.h"
#include "paths.h"

using EventCallback = std::function<void(const Event&)>;

class SshDetector {
public:
    // `path` is a log file, or "journald" to read sshd's journal entries.
    // `state_dir` (may be empty) keeps the read position across restarts.
    SshDetector(std::string path, EventCallback cb, std::string state_dir = "")
        : cb_(std::move(cb)), parser_(paths::config("parsers/s01-parse/ssh-auth.yaml")) {
        auto on_line = [this](const std::string& line) { handle_line(line); };
        if (path == "journald") {
            journal_ = std::make_unique<JournalTailer>(on_line, state_dir);
            journal_->set_status(&status_);
        } else {
            tailer_ = std::make_unique<LogTailer>(std::move(path), on_line, state_dir);
            tailer_->set_status(&status_);
        }
    }

    const InputStatus& status() const { return status_; }

    void run(std::stop_token st) {
        if (journal_) journal_->run(st);
        else tailer_->run(st);
    }

private:
    void handle_line(const std::string& line) {
        ParsedLine p;
        const bool understood = parser_.parse_line(line, p);
        status_.line(understood);  // other programs' lines in auth.log are normal
        if (!understood) return;
        auto ip_it = p.fields.find("ip");
        // A line without a usable client address (either family) is skipped.
        if (ip_it == p.fields.end() || !addrpfx::canonical_addr(ip_it->second)) return;
        // Same construction as replay-cli (http_events.h).
        Event e = event_from_typed_line(p, parser_.source(), evtime::now_ms());
        if (cb_) cb_(e);
    }
    EventCallback cb_;
    LogParser parser_;
    InputStatus status_;
    std::unique_ptr<LogTailer> tailer_;
    std::unique_ptr<JournalTailer> journal_;
};

// --dns-log: a dnsmasq-style query log.
class DnsDetector {
public:
    DnsDetector(std::string path, EventCallback cb, std::string state_dir)
        : cb_(std::move(cb)),
          parser_(paths::config("parsers/s01-parse/dns-query.yaml")),
          tailer_(std::move(path), [this](const std::string& line) { handle_line(line); }, std::move(state_dir)) {
        tailer_.set_status(&status_);
    }
    void run(std::stop_token st) { tailer_.run(st); }
    const InputStatus& status() const { return status_; }

private:
    void handle_line(const std::string& line) {
        ParsedLine p;
        const bool understood = parser_.parse_line(line, p);
        status_.line(understood);  // replies and cache lines are normal
        if (!understood) return;
        auto ip_it = p.fields.find("ip");
        if (ip_it == p.fields.end() || !addrpfx::canonical_addr(ip_it->second)) return;
        if (cb_) cb_(dns_event_from_line(p, parser_.source(), evtime::now_ms()));
    }
    EventCallback cb_;
    LogParser parser_;
    InputStatus status_;  // before tailer_, which points at it
    LogTailer tailer_;
};
