// SPDX-License-Identifier: MIT
#include <unordered_set>
#include "rule_engine.h"
#include <arpa/inet.h>
#include <algorithm>
#include <iostream>
#include "event_time.h"

RuleEngine::RuleEngine(const std::string& yaml_path, std::size_t max_tracked_per_rule)
    : max_tracked_(max_tracked_per_rule ? max_tracked_per_rule : kDefaultMaxTrackedPerRule) {
    YAML::Node config = YAML::LoadFile(yaml_path);
    for (const auto& node : config) {
        RuleDef r;
        r.name = node["name"].as<std::string>();
        if (node["type"]) r.type = node["type"].as<std::string>();
        if (node["match_type"]) r.match_type = node["match_type"].as<std::string>();
        
        if (r.type == "threshold") {
            r.threshold = node["threshold"].as<std::size_t>();
            r.window = std::chrono::seconds(node["window_seconds"].as<int>());
        } else if (r.type == "sequence") {
            r.steps = node["steps"].as<std::vector<std::string>>();
            r.window = std::chrono::seconds(node["within_seconds"].as<int>());
            
            static const std::unordered_set<std::string> valid = {"port_scan", "ssh_failed", "http_traversal", "http_sqli", "http_scanner"};
            for (const auto& step : r.steps) {
                if (valid.find(step) == valid.end()) {
                    throw std::runtime_error("Unknown step: " + step);
                }
            }
        }
        
        r.severity = node["severity"].as<std::string>();
        
        if (node["mitre"].IsSequence()) {
            r.mitre = node["mitre"].as<std::vector<std::string>>();
        } else {
            r.mitre.push_back(node["mitre"].as<std::string>());
        }
        
        r.action = node["action"].as<std::string>();
        r.block_seconds = node["block_seconds"] ? node["block_seconds"].as<int>() : 0;
        if (node["approval"]) r.requires_approval = node["approval"].as<bool>();
        if (node["patterns"]) r.patterns = node["patterns"].as<std::vector<std::string>>();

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
