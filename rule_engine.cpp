// SPDX-License-Identifier: MIT
#include <unordered_set>
#include "rule_engine.h"
#include <arpa/inet.h>
#include <algorithm>
#include <iostream>
#include <regex>
#include <stdexcept>
#include "event_time.h"

const std::vector<std::string>& known_event_types() {
    // Every Event::type something in the engine can emit. Rules may only
    // match these; a typo would otherwise be a rule that never fires.
    // tests/test_config_check.cpp keeps this in step with the parsers.
    static const std::vector<std::string> types = {
        // parsers/s01-parse/ssh-auth.yaml
        "ssh_failed", "ssh_invalid_user", "ssh_max_auth", "ssh_preauth_close", "ssh_pam_failure", "ssh_success",
        // http_classifier.h
        "http_sqli", "http_traversal", "http_scanner",
        // XDP ring buffer (engine.cpp)
        "port_scan", "icmp_seen", "rate_limit_exceeded", "xdp_drop",
    };
    return types;
}

namespace {
bool is_known_event_type(const std::string& t) {
    const auto& k = known_event_types();
    return std::find(k.begin(), k.end(), t) != k.end();
}
}  // namespace

RuleEngine::RuleEngine(const std::string& yaml_path, std::size_t max_tracked_per_rule)
    : max_tracked_(max_tracked_per_rule ? max_tracked_per_rule : kDefaultMaxTrackedPerRule) {
    // Every problem in the file is collected and reported together, so one
    // run of `engine --check-config` shows all of them (review F38).
    YAML::Node config;
    try {
        config = YAML::LoadFile(yaml_path);
    } catch (const YAML::Exception& ex) {
        throw std::runtime_error(yaml_path + ": " + ex.what());
    }
    if (!config.IsSequence()) throw std::runtime_error(yaml_path + ": expected a list of rules");

    static const std::unordered_set<std::string> allowed_keys = {
        "name", "type", "match_type", "threshold", "window_seconds", "steps", "within_seconds", "severity",
        "mitre", "action", "block_seconds", "approval", "patterns", "spoofable"};
    static const std::unordered_set<std::string> severities = {"low", "medium", "high", "critical"};

    std::vector<std::string> errors;
    std::unordered_set<std::string> names;
    int index = 0;
    for (const auto& node : config) {
        index++;
        std::string where = yaml_path + " rule #" + std::to_string(index);
        auto err = [&](const std::string& m) { errors.push_back(where + ": " + m); };
        if (!node.IsMap()) { err("expected a map"); continue; }
        try {
            RuleDef r;
            if (!node["name"] || node["name"].as<std::string>().empty()) { err("missing name"); continue; }
            r.name = node["name"].as<std::string>();
            where += " (" + r.name + ")";
            if (!names.insert(r.name).second) err("duplicate rule name");
            for (const auto& kv : node) {
                const std::string key = kv.first.as<std::string>();
                if (!allowed_keys.count(key)) err("unknown key '" + key + "'");
            }

            r.type = node["type"] ? node["type"].as<std::string>() : "threshold";
            if (r.type == "threshold") {
                if (!node["match_type"]) err("threshold rule needs match_type");
                else {
                    r.match_type = node["match_type"].as<std::string>();
                    if (!is_known_event_type(r.match_type)) err("unknown match_type '" + r.match_type + "'");
                }
                if (!node["threshold"]) err("threshold rule needs threshold");
                else {
                    long long t = node["threshold"].as<long long>();
                    if (t < 1) err("threshold must be at least 1");
                    else r.threshold = static_cast<std::size_t>(t);
                }
                if (!node["window_seconds"]) err("threshold rule needs window_seconds");
                else {
                    int w = node["window_seconds"].as<int>();
                    if (w < 1) err("window_seconds must be at least 1");
                    r.window = std::chrono::seconds(w);
                }
                if (r.match_type.rfind("http_", 0) == 0 && !node["patterns"]) {
                    err(r.match_type + " rule needs patterns (the HTTP classifier matches only these)");
                }
            } else if (r.type == "sequence") {
                if (!node["steps"]) err("sequence rule needs steps");
                else {
                    r.steps = node["steps"].as<std::vector<std::string>>();
                    if (r.steps.size() < 2) err("sequence rule needs at least 2 steps");
                    for (const auto& step : r.steps) {
                        if (!is_known_event_type(step)) err("Unknown step: " + step);
                    }
                }
                if (!node["within_seconds"]) err("sequence rule needs within_seconds");
                else {
                    int w = node["within_seconds"].as<int>();
                    if (w < 1) err("within_seconds must be at least 1");
                    r.window = std::chrono::seconds(w);
                }
            } else {
                err("unknown type '" + r.type + "' (threshold or sequence)");
            }

            if (!node["severity"]) err("missing severity");
            else {
                r.severity = node["severity"].as<std::string>();
                if (!severities.count(r.severity)) err("severity must be low, medium, high or critical");
            }

            if (node["mitre"]) {
                if (node["mitre"].IsSequence()) r.mitre = node["mitre"].as<std::vector<std::string>>();
                else r.mitre.push_back(node["mitre"].as<std::string>());
            }

            // action decides whether the playbook's block step runs at all;
            // block_seconds is the first rung of the escalation ladder.
            r.action = node["action"] ? node["action"].as<std::string>() : "alert";
            if (r.action != "alert" && r.action != "block") err("action must be alert or block");
            r.block_seconds = node["block_seconds"] ? node["block_seconds"].as<int>() : 0;
            if (r.action == "block" && r.block_seconds <= 0) err("action: block needs block_seconds > 0");
            if (r.block_seconds < 0) err("block_seconds cannot be negative");

            if (node["approval"]) r.requires_approval = node["approval"].as<bool>();
            if (node["patterns"]) {
                r.patterns = node["patterns"].as<std::vector<std::string>>();
                for (const auto& pat : r.patterns) {
                    try {
                        std::regex test(pat, std::regex::icase);
                    } catch (const std::regex_error&) {
                        err("pattern is not a valid regex: " + pat);
                    }
                }
            }

            if (node["spoofable"]) {
                r.spoofable = node["spoofable"].as<bool>();
            } else if (r.type == "sequence") {
                // A sequence is only as forgeable as its strongest step: one
                // handshake-backed step (e.g. ssh_failed) makes it real.
                r.spoofable = !r.steps.empty();
                for (const auto& step : r.steps) r.spoofable = r.spoofable && is_spoofable_event_type(step);
            } else {
                r.spoofable = is_spoofable_event_type(r.match_type);
            }

            rules_.push_back(r);
        } catch (const YAML::Exception& ex) {
            err(std::string("bad value: ") + ex.what());
        }
    }
    if (!errors.empty()) {
        std::string msg = "invalid rules config:";
        for (const auto& e : errors) msg += "\n  " + e;
        throw std::runtime_error(msg);
    }
}

bool is_spoofable_event_type(const std::string& type) {
    return type == "port_scan" || type == "icmp_seen" ||
           type == "rate_limit_exceeded" || type == "xdp_drop";
}

// IP validation: NEVER trust logs when passing strings to a system
static bool is_valid_ip(const std::string& ip) {
    struct in_addr addr;
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1;
}

Alert RuleEngine::make_alert(const RuleDef& rule, const Event& e, int64_t t) const {
    Alert a;
    a.rule = rule.name;
    a.src_ip = e.src_ip;
    a.severity = rule.severity;
    if (!rule.mitre.empty()) {
        a.mitre = rule.mitre[0];
        for (size_t i = 1; i < rule.mitre.size(); ++i) a.mitre += "," + rule.mitre[i];
    }
    a.action = rule.action;
    a.block_seconds = rule.block_seconds;
    a.ts_iso = e.ts_iso.empty() ? evtime::to_iso(t) : e.ts_iso;
    a.ts_ms = t;
    a.requires_approval = rule.requires_approval;
    a.spoofable = rule.spoofable;
    return a;
}

std::vector<Alert> RuleEngine::process(const Event& e) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Alert> generated_alerts;

    // Strict IP validation
    if (!is_valid_ip(e.src_ip)) return generated_alerts;

    // Event time (review F21): when the log line / kernel says it happened.
    const int64_t t = e.event_time_ms > 0 ? e.event_time_ms : evtime::now_ms();
    if (t > watermark_ms_) watermark_ms_ = t;

    // Periodic eviction keeps memory bounded (review F15): every 4096
    // events or every 10 s of event time, whichever comes first.
    if (++since_sweep_ >= 4096 || watermark_ms_ - last_sweep_ms_ >= 10000) sweep_locked(watermark_ms_);

    for (const auto& rule : rules_) {
        const int64_t win = std::chrono::duration_cast<std::chrono::milliseconds>(rule.window).count();
        if (rule.type == "threshold") {
            if (rule.match_type != e.type) continue;
            auto& ip_map = windows_[rule.name];
            auto it = ip_map.find(e.src_ip);
            if (it == ip_map.end()) {
                if (ip_map.size() >= max_tracked_) {
                    sweep_locked(watermark_ms_);
                    if (ip_map.size() >= max_tracked_) { overflow_++; continue; }
                }
                it = ip_map.emplace(e.src_ip, std::vector<int64_t>{}).first;
            }
            auto& times = it->second;
            // Keep the deque sorted: log sources can arrive slightly out of
            // order (two files, second-resolution timestamps).
            times.insert(std::upper_bound(times.begin(), times.end(), t), t);
            auto keep = std::lower_bound(times.begin(), times.end(), times.back() - win);
            times.erase(times.begin(), keep);

            if (times.size() >= rule.threshold) {
                generated_alerts.push_back(make_alert(rule, e, t));
                ip_map.erase(it);
            }
        } else if (rule.type == "sequence") {
            if (rule.steps.empty()) continue;
            auto& ip_map = seq_states_[rule.name];
            auto it = ip_map.find(e.src_ip);
            if (it != ip_map.end() && t - it->second.start_ms > win) {
                ip_map.erase(it);  // expired
                it = ip_map.end();
            }
            if (it == ip_map.end()) {
                // Only a step-0 match creates state; any other event from an
                // unknown source costs nothing (review F15).
                if (rule.steps[0] != e.type) continue;
                if (ip_map.size() >= max_tracked_) {
                    sweep_locked(watermark_ms_);
                    if (ip_map.size() >= max_tracked_) { overflow_++; continue; }
                }
                it = ip_map.emplace(e.src_ip, SeqState{1, t}).first;
            } else if (rule.steps[it->second.next_step_idx] == e.type) {
                it->second.next_step_idx++;
            }
            if (it->second.next_step_idx == rule.steps.size()) {
                generated_alerts.push_back(make_alert(rule, e, t));
                ip_map.erase(it);
            }
        }
    }
    return generated_alerts;
}

void RuleEngine::sweep(int64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    sweep_locked(now_ms);
}

void RuleEngine::sweep_locked(int64_t now_ms) {
    since_sweep_ = 0;
    last_sweep_ms_ = now_ms;
    for (const auto& rule : rules_) {
        const int64_t win = std::chrono::duration_cast<std::chrono::milliseconds>(rule.window).count();
        if (rule.type == "threshold") {
            auto w = windows_.find(rule.name);
            if (w == windows_.end()) continue;
            for (auto it = w->second.begin(); it != w->second.end();) {
                // Nothing in the deque can ever count again once its newest
                // entry is a full window old.
                if (it->second.empty() || now_ms - it->second.back() > win) it = w->second.erase(it);
                else ++it;
            }
        } else if (rule.type == "sequence") {
            auto s = seq_states_.find(rule.name);
            if (s == seq_states_.end()) continue;
            for (auto it = s->second.begin(); it != s->second.end();) {
                if (now_ms - it->second.start_ms > win) it = s->second.erase(it);
                else ++it;
            }
        }
    }
}

std::size_t RuleEngine::tracked_sources() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::size_t n = 0;
    for (const auto& [_, m] : windows_) n += m.size();
    for (const auto& [_, m] : seq_states_) n += m.size();
    return n;
}

void RuleEngine::override_rules(int threshold, int window) {
    for (auto& r : rules_) {
        if (r.type == "threshold") {
            if (threshold > 0) r.threshold = threshold;
            if (window > 0) r.window = std::chrono::seconds(window);
        }
    }
}
