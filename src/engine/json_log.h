// SPDX-License-Identifier: MIT
// json_log.h - alerts, actions (blocks, kills) and optionally every stored
// event as JSON lines in a file, with Elastic Common Schema (ECS) field
// names, for Filebeat / Elastic Agent, Splunk's forwarder, Vector, Loki
// and the like to pick up:
//
//   --json-log /var/log/xdp-engine/events.json [--json-log-events]
//
// One object per line, appended. When the file is moved away (logrotate),
// the next write opens a new one at the same path. Written from several
// threads: each line is written whole.
#pragma once

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

#include "event.h"
#include "event_time.h"
#include "logger.h"
#include "rule_engine.h"
#include "storage.h"

namespace jsonlog {

// ECS severity: a number, 1 (low) to 4 (critical); 0 unknown.
inline int severity_number(const std::string& s) {
    if (s == "low") return 1;
    if (s == "medium") return 2;
    if (s == "high") return 3;
    if (s == "critical") return 4;
    return 0;
}

inline void put_source(nlohmann::json& j, const std::string& ip) {
    if (ip.empty()) return;
    // IPv6 sources are kept per /64 ("2001:db8:1:2::/64"): ECS wants an
    // address in source.ip, so the range goes in source.address.
    if (ip.find('/') == std::string::npos) {
        j["source"]["ip"] = ip;
    } else {
        j["source"]["address"] = ip;
        j["source"]["ip"] = ip.substr(0, ip.find('/'));
    }
}

inline nlohmann::json alert_json(const Alert& a) {
    nlohmann::json j;
    j["@timestamp"] = a.ts_iso.empty() ? evtime::to_iso(evtime::now_ms()) : a.ts_iso;
    j["message"] = a.rule + " " + a.who() + " (" + a.severity + ")" + (a.detail.empty() ? "" : ": " + a.detail);
    j["event"] = {{"kind", "alert"},
                  {"category", {"intrusion_detection"}},
                  // The alert itself blocks nothing (detect mode, the
                  // never-block list): its action record says "denied".
                  {"type", {"info"}},
                  {"action", a.rule},
                  {"severity", severity_number(a.severity)},
                  {"module", "xdp-engine"},
                  {"dataset", "xdp_engine.alert"}};
    j["rule"] = {{"name", a.rule}, {"ruleset", "xdp-engine"}};
    put_source(j, a.src_ip);
    if (!a.user.empty()) j["user"]["name"] = a.user;
    if (!a.mitre.empty()) {
        j["threat"] = {{"framework", "MITRE ATT&CK"}, {"technique", {{"id", {a.mitre}}}}};
    }
    nlohmann::json x{{"severity", a.severity}, {"action", a.action}};
    if (a.action == "block") x["block_seconds"] = a.block_seconds;
    if (!a.service.empty()) x["service"] = a.service;
    if (!a.detail.empty()) x["detail"] = a.detail;
    if (a.simulate) x["simulated"] = true;
    j["xdp_engine"] = x;
    return j;
}

// An action record: what was done ("block", "block RANGE", "alert",
// "detected" in detect mode, "killed", "skipped: REASON", "mode_change")
// and why (the rule, or the mode).
inline nlohmann::json action_json(const ActionRecord& r) {
    nlohmann::json j;
    j["@timestamp"] = r.ts_iso.empty() ? evtime::to_iso(evtime::now_ms()) : r.ts_iso;
    j["message"] = r.action + (r.src_ip.empty() ? "" : " " + r.src_ip) + (r.reason.empty() ? "" : " (" + r.reason + ")");
    j["event"] = {{"kind", "event"},
                  {"category", {"intrusion_detection"}},
                  {"type", {r.action == "block" || r.action.rfind("block ", 0) == 0 || r.action == "killed" ? "denied"
                                                                                                         : "info"}},
                  {"action", r.action},
                  {"reason", r.reason},
                  {"module", "xdp-engine"},
                  {"dataset", "xdp_engine.action"}};
    put_source(j, r.src_ip);
    return j;
}

inline nlohmann::json event_json(const Event& e) {
    nlohmann::json j;
    j["@timestamp"] = e.ts_iso.empty() ? evtime::to_iso(e.event_time_ms ? e.event_time_ms : evtime::now_ms())
                                       : e.ts_iso;
    j["message"] = e.type + (e.src_ip.empty() ? "" : " from " + e.src_ip) + (e.detail.empty() ? "" : ": " + e.detail);
    j["event"] = {{"kind", "event"},
                  {"action", e.type},
                  {"module", "xdp-engine"},
                  {"dataset", "xdp_engine.event"}};
    put_source(j, e.src_ip);
    if (!e.user.empty()) j["user"]["name"] = e.user;
    if (!e.target.empty()) j["url"]["path"] = e.target;
    if (!e.method.empty()) j["http"]["request"]["method"] = e.method;
    nlohmann::json x{{"source", e.source}};
    if (!e.detail.empty()) x["detail"] = e.detail;
    j["xdp_engine"] = x;
    return j;
}

class Writer {
public:
    Writer(std::string path, bool events) : path_(std::move(path)), events_(events) {}
    ~Writer() {
        if (fd_ >= 0) close(fd_);
    }
    Writer(const Writer&) = delete;
    Writer& operator=(const Writer&) = delete;

    // Opens the file now, so a bad path shows at start. Empty if it worked.
    std::string open_now() {
        std::lock_guard<std::mutex> l(m_);
        return reopen();
    }
    bool events() const { return events_; }
    const std::string& path() const { return path_; }

    void alert(const Alert& a) { write(alert_json(a)); }
    void action(const ActionRecord& r) { write(action_json(r)); }
    void event(const Event& e) {
        if (events_) write(event_json(e));
    }
    std::uint64_t lines() const { return lines_.load(); }
    std::uint64_t failed() const { return failed_.load(); }

    void write(const nlohmann::json& j) {
        std::string line = j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
        line += '\n';
        std::lock_guard<std::mutex> l(m_);
        // Moved away or deleted (logrotate): start a new file.
        const int64_t now = evtime::now_ms();
        if (fd_ < 0 || now - checked_ms_ > 1000) {
            checked_ms_ = now;
            struct stat st{};
            if (fd_ < 0 || stat(path_.c_str(), &st) != 0 || st.st_ino != ino_ || st.st_dev != dev_) {
                if (!reopen().empty()) {
                    failed_++;
                    return;
                }
            }
        }
        if (::write(fd_, line.data(), line.size()) != static_cast<ssize_t>(line.size())) {
            if (failed_++ % 1000 == 0) {
                xlog::warn("JSONLOG", "can't write " + path_ + ": " + std::strerror(errno));
            }
            return;
        }
        lines_++;
    }

private:
    std::string reopen() {
        if (fd_ >= 0) close(fd_);
        fd_ = ::open(path_.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0640);
        if (fd_ < 0) {
            const std::string why = path_ + ": " + std::strerror(errno);
            if (failed_ % 1000 == 0) xlog::warn("JSONLOG", "can't open " + why);
            return why;
        }
        struct stat st{};
        if (fstat(fd_, &st) == 0) {
            ino_ = st.st_ino;
            dev_ = st.st_dev;
        }
        return "";
    }

    std::string path_;
    bool events_;
    std::mutex m_;
    int fd_ = -1;
    ino_t ino_ = 0;
    dev_t dev_ = 0;
    int64_t checked_ms_ = 0;
    std::atomic<std::uint64_t> lines_{0}, failed_{0};
};

}  // namespace jsonlog
