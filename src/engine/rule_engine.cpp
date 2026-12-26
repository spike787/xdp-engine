// SPDX-License-Identifier: MIT
#include <unordered_set>
#include "rule_engine.h"
#include "tuning.h"
#include <arpa/inet.h>
#include <algorithm>
#include <tuple>
#include <cctype>
#include <iostream>
#include <re2/re2.h>
#include "addr_prefix.h"
#include <stdexcept>
#include "event_time.h"

const std::vector<std::string>& known_event_types() {
    // Every Event::type something in the engine can emit. Rules may only
    // match these; a typo would otherwise be a rule that never fires.
    // tests/test_config_check.cpp keeps this in step with the parsers.
    static const std::vector<std::string> types = {
        // parsers/s01-parse/ssh-auth.yaml
        "ssh_failed", "ssh_invalid_user", "ssh_max_auth", "ssh_preauth_close", "ssh_pam_failure", "ssh_success",
        "ssh_probe",
        // http_classifier.h
        "http_sqli", "http_xss", "http_traversal", "http_scanner", "http_jndi", "http_shellshock", "http_ssrf",
        "http_cmdi", "http_ssti", "http_xxe", "http_nosqli", "http_php", "http_deserialization", "http_redirect",
        "http_smuggling", "http_sensitive_file", "http_exploit",
        // http_events.h, one per access-log line (not stored), for rate and 404 rules
        "http_request",
        // http_events.h, a request with protocol/encoding oddities, scored
        "http_anomaly",
        // http_events.h, a log line too long to inspect
        "http_oversized",
        // dns_events.h, one per DNS query (not stored)
        "dns_query",
        // XDP ring buffer (kernel_events.cpp)
        "port_scan", "icmp_seen", "icmp_sweep", "udp_flood", "rate_limit_exceeded", "xdp_drop",
        // kernel_events.cpp SurgeMonitor: total SYN/UDP rate jumped (many sources)
        "traffic_surge",
        // risk.h: an address alerted on by two or more services
        "risk_cross_service",
        // host_watch.h, the break-in watch
        "host_web_shell", "host_miner", "host_webshell_file", "host_webshell_used", "host_web_outbound",
        "host_web_listen", "host_ssh_key", "host_cron", "host_web_cron", "host_web_root", "host_memfd_exec",
        "host_kernel_module",
    };
    return types;
}

namespace {
bool is_known_event_type(const std::string& t) {
    const auto& k = known_event_types();
    return std::find(k.begin(), k.end(), t) != k.end();
}
}  // namespace

RuleEngine::RuleEngine(const std::string& yaml_path, std::size_t max_tracked_per_rule,
                       const std::vector<RuleSource>& more)
    : source_(yaml_path), max_tracked_(max_tracked_per_rule ? max_tracked_per_rule : kDefaultMaxTrackedPerRule) {
    // Every problem in the file is collected and reported together, so one
    // run of `engine --check-config` shows all of them.
    YAML::Node config;
    try {
        config = YAML::LoadFile(yaml_path);
    } catch (const YAML::Exception& ex) {
        throw std::runtime_error(yaml_path + ": " + ex.what());
    }
    if (!config.IsSequence()) throw std::runtime_error(yaml_path + ": expected a list of rules");

    static const std::unordered_set<std::string> allowed_keys = {
        "name", "type", "match_type", "threshold", "window_seconds", "steps", "within_seconds", "severity",
        "mitre", "action", "block_seconds", "approval", "patterns", "spoofable", "group_by", "distinct",
        "detail_contains", "status", "cooldown_seconds", "reset_on", "sum", "max_blocks_per_minute",
        "skip_static", "ratio_of", "min_ratio", "simulate", "ignore_domains", "alert_each", "method", "path", "unless",
        "query", "country", "not_country"};
    static const std::unordered_set<std::string> severities = {"low", "medium", "high", "critical"};

    std::vector<std::string> errors;
    std::unordered_set<std::string> names;
    // rules.yaml first, then each rule pack's rules; pack event types count
    // as known.
    std::unordered_set<std::string> pack_types;
    std::vector<std::pair<std::string, YAML::Node>> lists{{yaml_path, config}};
    for (const auto& m : more) {
        pack_types.insert(m.event_types.begin(), m.event_types.end());
        if (m.rules && !m.rules.IsSequence()) {
            errors.push_back(m.origin + ": expected a list of rules");
            continue;
        }
        if (m.rules) lists.emplace_back(m.origin, m.rules);
    }
    auto known = [&](const std::string& t) { return is_known_event_type(t) || pack_types.count(t) > 0; };
    std::vector<std::tuple<std::string, std::string, YAML::Node>> nodes;
    for (const auto& [origin, list] : lists) {
        int i = 0;
        for (const auto& n : list) nodes.emplace_back(origin, origin + " rule #" + std::to_string(++i), n);
    }
    for (const auto& [origin, origin_where, node] : nodes) {
        std::string where = origin_where;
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
                    if (!known(r.match_type)) err("unknown match_type '" + r.match_type + "'");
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
                if (node["group_by"]) {
                    r.group_by = node["group_by"].as<std::string>();
                    if (r.group_by != "src_ip" && r.group_by != "user" && r.group_by != "target" && r.group_by != "global" &&
                        r.group_by != "src_ip+user" && r.group_by != "src_ip+domain" && r.group_by != "src_net" && r.group_by != "asn") {
                        err("group_by must be src_ip, user, target, src_net, asn, src_ip+user, src_ip+domain or global");
                    }
                }
                if (node["distinct"]) {
                    r.distinct = node["distinct"].as<std::string>();
                    if (r.distinct != "src_ip" && r.distinct != "user" && r.distinct != "target" && r.distinct != "query") {
                        err("distinct must be src_ip, user, target or query");
                    }
                    if (r.distinct == r.group_by) err("distinct and group_by can't be the same field");
                }
                if (node["alert_each"]) {
                    r.alert_each = node["alert_each"].as<bool>();
                    if (r.alert_each && r.distinct != "src_ip") err("alert_each needs distinct: src_ip");
                    if (r.alert_each && node["cooldown_seconds"]) err("alert_each can't be combined with cooldown_seconds");
                }
                if (node["detail_contains"]) r.detail_contains = node["detail_contains"].as<std::string>();
                if (node["method"]) {
                    r.methods = node["method"].IsSequence() ? node["method"].as<std::vector<std::string>>()
                                                            : std::vector<std::string>{node["method"].as<std::string>()};
                    for (auto& m : r.methods) {
                        for (char& c : m) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                    }
                }
                for (const char* key : {"path", "query"}) {
                    if (!node[key]) continue;
                    RE2::Options o;
                    o.set_case_sensitive(false);
                    o.set_log_errors(false);
                    const std::string text = node[key].as<std::string>();
                    auto re = std::make_shared<const RE2>(text, o);
                    if (!re->ok()) {
                        err(std::string(key) + " is not a valid RE2 pattern: " + re->error());
                        continue;
                    }
                    if (std::string(key) == "path") {
                        r.path_regex = text;
                        r.path_re = re;
                    } else {
                        r.query_regex = text;
                        r.query_re = re;
                    }
                }
                if (r.distinct == "query" && (!r.query_re || r.query_re->NumberOfCapturingGroups() < 1)) {
                    err("distinct: query needs a query pattern with a ( ) group around the part to count");
                }
                if (node["unless"]) {
                    const auto list = node["unless"].IsSequence() ? node["unless"].as<std::vector<std::string>>()
                                                                  : std::vector<std::string>{node["unless"].as<std::string>()};
                    for (const auto& text : list) {
                        RE2::Options o;
                        o.set_log_errors(false);
                        auto re = std::make_shared<const RE2>(text, o);
                        if (!re->ok()) {
                            err("unless is not a valid RE2 pattern: " + re->error());
                            continue;
                        }
                        r.unless_regex.push_back(text);
                        r.unless_re.push_back(re);
                    }
                }
                for (const char* key : {"country", "not_country"}) {
                    if (!node[key]) continue;
                    const auto list = node[key].IsSequence() ? node[key].as<std::vector<std::string>>()
                                                             : std::vector<std::string>{node[key].as<std::string>()};
                    auto& into = std::string(key) == "country" ? r.countries : r.not_countries;
                    for (const auto& c : list) {
                        const std::uint16_t code = AsnDb::encode_cc(c);
                        if (!code) {
                            err(std::string(key) + ": \"" + c + "\" is not a two-letter country code (US, DE, ...)");
                            continue;
                        }
                        into.push_back(AsnDb::decode_cc(code));
                    }
                }
                if (!r.countries.empty() && !r.not_countries.empty()) err("use country or not_country, not both");
                if (node["status"]) {
                    r.status = node["status"].IsSequence() ? node["status"].as<std::vector<int>>()
                                                           : std::vector<int>{node["status"].as<int>()};
                    for (int st : r.status) {
                        if (st < 100 || st > 599) err("status values must be HTTP status codes");
                    }
                }
                if (node["cooldown_seconds"]) {
                    int c = node["cooldown_seconds"].as<int>();
                    if (c < 0) err("cooldown_seconds can't be negative");
                    r.cooldown_ms = static_cast<int64_t>(c) * 1000;
                }
                if (node["sum"]) {
                    if (node["sum"].as<std::string>() != "score") err("sum: the only value is score");
                    r.sum_score = true;
                    if (node["distinct"]) err("sum and distinct can't be combined");
                }
                if (node["reset_on"]) {
                    r.reset_on = node["reset_on"].IsSequence() ? node["reset_on"].as<std::vector<std::string>>()
                                                               : std::vector<std::string>{node["reset_on"].as<std::string>()};
                    for (const auto& x : r.reset_on) {
                        if (!known(x)) err("reset_on: unknown event type '" + x + "'");
                    }
                }
                if (node["skip_static"]) r.skip_static = node["skip_static"].as<bool>();
                if (node["ignore_domains"]) {
                    for (auto d : node["ignore_domains"].as<std::vector<std::string>>()) {
                        for (auto& c : d) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                        while (!d.empty() && d.front() == '.') d.erase(d.begin());
                        if (d.empty()) err("ignore_domains: empty entry");
                        else r.ignore_domains.push_back(d);
                    }
                }
                if (node["ratio_of"] || node["min_ratio"]) {
                    if (!node["ratio_of"] || !node["min_ratio"]) err("ratio_of and min_ratio go together");
                    else {
                        r.ratio_of = node["ratio_of"].as<std::string>();
                        if (!known(r.ratio_of)) err("ratio_of: unknown event type '" + r.ratio_of + "'");
                        r.min_ratio = node["min_ratio"].as<double>();
                        if (!(r.min_ratio > 0 && r.min_ratio <= 1)) err("min_ratio must be above 0 and at most 1");
                        if (r.sum_score) err("ratio_of can't be combined with sum");
                    }
                }
                if (r.match_type == "http_scanner" && !node["patterns"]) {
                    err("http_scanner rule needs patterns (User-Agent substrings of scanning tools)");
                }
            } else if (r.type == "sequence") {
                if (node["country"] || node["not_country"]) err("country and not_country are for threshold rules");
                if (!node["steps"]) err("sequence rule needs steps");
                else {
                    r.steps = node["steps"].as<std::vector<std::string>>();
                    if (r.steps.size() < 2) err("sequence rule needs at least 2 steps");
                    for (const auto& step : r.steps) {
                        if (!known(step)) err("Unknown step: " + step);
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
            if (node["simulate"]) {
                r.simulate = node["simulate"].as<bool>();
                if (r.simulate && r.action != "block") err("simulate only makes sense with action: block");
            }
            if (node["max_blocks_per_minute"]) {
                r.max_blocks_per_minute = node["max_blocks_per_minute"].as<int>();
                if (r.max_blocks_per_minute < 1) err("max_blocks_per_minute must be at least 1");
            }
            if (node["patterns"]) {
                r.patterns = node["patterns"].as<std::vector<std::string>>();
                for (const auto& pat : r.patterns) {
                    RE2::Options opt;
                    opt.set_log_errors(false);
                    RE2 test(pat, opt);
                    if (!test.ok()) err("pattern is not a valid regex: " + pat + " (" + test.error() + ")");
                }
            }

            if (node["spoofable"]) {
                r.spoofable = node["spoofable"].as<bool>();
            } else if (r.type == "sequence") {
                // A sequence is as forgeable as its weakest step: forge the
                // scan "from" an admin and their next password typo would
                // complete it.
                r.spoofable = false;
                for (const auto& step : r.steps) r.spoofable = r.spoofable || is_spoofable_event_type(step);
            } else {
                r.spoofable = is_spoofable_event_type(r.match_type);
            }

            // A sequence is about where it ends (a scan, then an SSH login).
            r.origin = origin;
            r.service = service_of_event_type(r.type == "sequence" && !r.steps.empty() ? r.steps.back() : r.match_type);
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

bool in_domains(const std::string& name, const std::vector<std::string>& domains) {
    for (const auto& d : domains) {
        if (name == d) return true;
        if (name.size() > d.size() && name[name.size() - d.size() - 1] == '.' &&
            name.compare(name.size() - d.size(), d.size(), d) == 0) {
            return true;
        }
    }
    return false;
}

bool is_static_asset_path(const std::string& path) {
    static const char* const kExt[] = {".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp",
                                       ".avif", ".svg", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot",
                                       ".mp4", ".webm", ".mp3", ".ogg", ".wav"};
    const auto slash = path.rfind('/');
    const auto dot = path.rfind('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return false;
    std::string ext;
    for (std::size_t i = dot; i < path.size() && ext.size() < 8; i++) {
        ext += static_cast<char>(std::tolower(static_cast<unsigned char>(path[i])));
    }
    for (const char* x : kExt) {
        if (ext == x) return true;
    }
    return false;
}

std::string service_of_event_type(const std::string& type) {
    if (type.rfind("ssh_", 0) == 0) return "ssh";
    if (type.rfind("http_", 0) == 0) return "web";
    if (type.rfind("dns_", 0) == 0) return "dns";
    // Rule packs (packs.h): mail servers, web applications' own logs,
    // databases; local accounts have no address to score.
    if (type.rfind("mail_", 0) == 0) return "mail";
    if (type.rfind("app_", 0) == 0) return "app";
    if (type.rfind("db_", 0) == 0) return "db";
    // The break-in watch (host_*) is about this host, not one service.
    if (type.rfind("risk_", 0) == 0 || type.rfind("local_", 0) == 0 || type.rfind("host_", 0) == 0) return "";
    return "network";
}

bool is_spoofable_event_type(const std::string& type) {
    return type == "port_scan" || type == "icmp_seen" || type == "icmp_sweep" || type == "udp_flood" ||
           type == "traffic_surge" || type == "rate_limit_exceeded" || type == "xdp_drop";
}

// The event field a rule groups or counts by.
std::string RuleEngine::field_of(const Event& e, const std::string& name) const {
    if (name == "user") return e.user;
    if (name == "target") return e.target;
    if (name == "global") return "*";
    // one account from one source; '\n' can't be in either part
    if (name == "src_ip+user") return e.src_ip + "\n" + e.user;
    if (name == "src_ip+domain") return e.src_ip + "\n" + e.domain;
    if (name == "src_net") return addrpfx::neighbourhood(e.src_ip);
    // "" when the provider isn't known: such events count for nothing.
    if (name == "asn") {
        const std::uint32_t n = providers_ ? providers_->asn_of(e.src_ip) : 0;
        return n ? "AS" + std::to_string(n) : "";
    }
    return e.src_ip;
}

Alert RuleEngine::make_alert(const RuleDef& rule, const Event& e, int64_t t) const {
    Alert a;
    a.rule = rule.name;
    // A rule counted over everyone (global) or per target fires on the last
    // event, whose source is one of many, often an innocent client: name
    // no source rather than the wrong one.
    a.src_ip = (rule.type == "threshold" && (rule.group_by == "global" || rule.group_by == "target" ||
                                             rule.group_by == "user" || rule.group_by == "src_net" ||
                                             rule.group_by == "asn"))
                   ? ""
                   : e.src_ip;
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
    a.max_blocks_per_minute = rule.max_blocks_per_minute;
    a.spoofable = rule.spoofable;
    a.simulate = rule.simulate;
    a.service = rule.service;
    if (rule.group_by == "user" || rule.group_by == "src_ip+user") a.user = e.user;
    if (rule.group_by == "asn" && providers_) {
        if (auto p = providers_->lookup(e.src_ip)) a.detail = "provider " + p->label();
    }
    if (e.type.rfind("host_", 0) == 0) {
        a.detail = e.detail;
        a.pid = e.pid;
        a.pid_start = e.pid_start;
    }
    return a;
}

// For a rule with ratio_of: are `matched` events at least min_ratio of the
// key's ratio_of events in the window ending at t?
bool RuleEngine::ratio_ok(const RuleDef& rule, const std::string& key, std::size_t matched, int64_t t) const {
    if (rule.ratio_of.empty()) return true;
    const int64_t win = std::chrono::duration_cast<std::chrono::milliseconds>(rule.window).count();
    std::size_t total = 0;
    auto r = totals_.find(rule.name);
    if (r != totals_.end()) {
        auto k = r->second.find(key);
        if (k != r->second.end()) {
            total = static_cast<std::size_t>(k->second.end() - std::lower_bound(k->second.begin(), k->second.end(), t - win));
        }
    }
    if (total == 0) return true;  // the denominator isn't seen at all (no ratio_of events)
    return static_cast<double>(matched) >= rule.min_ratio * static_cast<double>(total);
}

std::vector<Alert> RuleEngine::process(const Event& in) {
    // An IPv6 host usually holds a whole /64 and can use any address in it:
    // rules count, key and block it by that prefix (ipv6_prefix_), as the
    // kernel already does. The stored event keeps the full address.
    Event ev = in;
    ev.src_ip = addrpfx::source_identity(in.src_ip, ipv6_prefix_);
    const Event& e = ev;
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Alert> generated_alerts;

    // Strict IP validation
    // An address of either family, or a range (kernel events for IPv6 name
    // the /64 they came from). Anything else is not acted on, except a
    // local account's event (rule packs: sudo) or one of the break-in
    // watch's (a process, a file), which have a user instead.
    const bool local = e.src_ip.empty() && !e.user.empty() &&
                       (e.type.rfind("local_", 0) == 0 || e.type.rfind("host_", 0) == 0);
    if (!local && !addrpfx::parse(e.src_ip)) return generated_alerts;

    // Event time: when the log line / kernel says it happened.
    const int64_t t = e.event_time_ms > 0 ? e.event_time_ms : evtime::now_ms();
    if (t > watermark_ms_) watermark_ms_ = t;

    // Periodic eviction keeps memory bounded: every 4096
    // events or every 10 s of event time, whichever comes first.
    if (++since_sweep_ >= 4096 || watermark_ms_ - last_sweep_ms_ >= 10000) sweep_locked(watermark_ms_);

    for (const auto& rule : rules_) {
        if (warming_ && !warmable(rule)) continue;
        // engine-cli rule disable / ignore (tuning.h): the event doesn't
        // count for this rule.
        if (tuning_ && (tuning_->disabled.count(rule.name) || tuning_->ignored(rule.name, e, t))) continue;
        const int64_t win = std::chrono::duration_cast<std::chrono::milliseconds>(rule.window).count();
        if (rule.type == "threshold") {
            if (!rule.reset_on.empty() &&
                std::find(rule.reset_on.begin(), rule.reset_on.end(), e.type) != rule.reset_on.end()) {
                const std::string k = field_of(e, rule.group_by);
                auto w = windows_.find(rule.name);
                if (w != windows_.end()) w->second.erase(k);
                auto d = distinct_.find(rule.name);
                if (d != distinct_.end()) d->second.erase(k);
                auto fl = flagged_.find(rule.name);
                if (fl != flagged_.end()) fl->second.erase(k);
                auto sc = scored_.find(rule.name);
                if (sc != scored_.end()) sc->second.erase(k);
                continue;
            }
            if (rule.skip_static && (rule.match_type == e.type || rule.ratio_of == e.type) &&
                is_static_asset_path(e.target)) {
                continue;
            }
            if (!rule.ratio_of.empty() && rule.ratio_of == e.type) {
                auto& tm = totals_[rule.name];
                const std::string k = field_of(e, rule.group_by);
                auto it = tm.find(k);
                if (it != tm.end() || tm.size() < max_tracked_) {
                    auto& times = it != tm.end() ? it->second : tm[k];
                    times.insert(std::upper_bound(times.begin(), times.end(), t), t);
                    times.erase(times.begin(), std::lower_bound(times.begin(), times.end(), times.back() - win));
                    if (times.size() > 8192) times.erase(times.begin(), times.end() - 8192);
                } else {
                    overflow_++;
                }
            }
            if (rule.match_type != e.type) continue;
            if (!rule.ignore_domains.empty() && in_domains(e.target, rule.ignore_domains)) continue;
            if (!rule.detail_contains.empty() && e.detail.find(rule.detail_contains) == std::string::npos) continue;
            if (!rule.status.empty() && std::find(rule.status.begin(), rule.status.end(), e.status) == rule.status.end()) {
                continue;
            }
            if (!rule.methods.empty() && std::find(rule.methods.begin(), rule.methods.end(), e.method) == rule.methods.end()) {
                continue;
            }
            if (rule.path_re && !RE2::PartialMatch(e.target, *rule.path_re)) continue;
            if (rule.query_re && !RE2::PartialMatch(e.query, *rule.query_re)) continue;
            if (std::any_of(rule.unless_re.begin(), rule.unless_re.end(),
                            [&](const auto& re) { return RE2::PartialMatch(e.detail, *re); })) {
                continue;
            }
            // country / not_country: only addresses whose network's country
            // is known (the provider database is on and has it).
            if (!rule.countries.empty() || !rule.not_countries.empty()) {
                const std::string cc = providers_ ? providers_->country_of(e.src_ip) : "";
                if (cc.empty()) continue;
                const auto in = [&cc](const std::vector<std::string>& v) {
                    return std::find(v.begin(), v.end(), cc) != v.end();
                };
                if (!rule.countries.empty() && !in(rule.countries)) continue;
                if (!rule.not_countries.empty() && in(rule.not_countries)) continue;
            }
            const std::string key = field_of(e, rule.group_by);
            if (key.empty() && rule.group_by == "asn") continue;
            if (rule.cooldown_ms > 0) {
                auto& cd = cooldowns_[rule.name];
                auto c = cd.find(key);
                if (c != cd.end()) {
                    if (t < c->second) continue;
                    cd.erase(c);
                }
            }
            bool fire = false;
            if (rule.sum_score) {
                auto& key_map = scored_[rule.name];
                auto it = key_map.find(key);
                if (it == key_map.end()) {
                    if (key_map.size() >= max_tracked_) {
                        sweep_locked(watermark_ms_);
                        if (key_map.size() >= max_tracked_) { overflow_++; continue; }
                    }
                    it = key_map.emplace(key, std::vector<std::pair<int64_t, int>>{}).first;
                }
                auto& v = it->second;
                std::pair<int64_t, int> item{t, std::max(0, e.score)};
                v.insert(std::upper_bound(v.begin(), v.end(), item,
                                          [](const auto& a, const auto& b) { return a.first < b.first; }),
                         item);
                const int64_t newest = v.back().first;
                v.erase(v.begin(), std::find_if(v.begin(), v.end(), [&](const auto& x) { return x.first >= newest - win; }));
                long long total = 0;
                for (const auto& x : v) total += x.second;
                if (total >= static_cast<long long>(rule.threshold)) {
                    fire = true;
                    key_map.erase(it);
                } else if (v.size() > 4096) {
                    v.erase(v.begin(), v.end() - 4096);  // bound memory; total is then a lower bound
                }
            } else if (rule.distinct.empty()) {
                auto& ip_map = windows_[rule.name];
                auto it = ip_map.find(key);
                if (it == ip_map.end()) {
                    if (ip_map.size() >= max_tracked_) {
                        sweep_locked(watermark_ms_);
                        if (ip_map.size() >= max_tracked_) { overflow_++; continue; }
                    }
                    it = ip_map.emplace(key, std::vector<int64_t>{}).first;
                }
                auto& times = it->second;
                // Keep it sorted: log sources can arrive slightly out of
                // order (two files, second-resolution timestamps).
                times.insert(std::upper_bound(times.begin(), times.end(), t), t);
                auto keep = std::lower_bound(times.begin(), times.end(), times.back() - win);
                times.erase(times.begin(), keep);
                // Only the newest `threshold` times can ever matter.
                if (times.size() > rule.threshold) times.erase(times.begin(), times.end() - static_cast<long>(rule.threshold));
                if (times.size() >= rule.threshold && ratio_ok(rule, key, times.size(), t)) {
                    fire = true;
                    ip_map.erase(it);
                }
            } else if (rule.alert_each) {
                // Over the threshold already: each new source alerts at once.
                auto& fl = flagged_[rule.name];
                auto f = fl.find(key);
                if (f != fl.end() && t > f->second.until) {
                    fl.erase(f);
                    f = fl.end();
                }
                if (f != fl.end()) {
                    if (f->second.alerted.size() < 4096 && f->second.alerted.insert(e.src_ip).second) {
                        generated_alerts.push_back(make_alert(rule, e, t));
                        generated_alerts.back().src_ip = e.src_ip;
                    }
                    continue;
                }
                auto& key_map = distinct_[rule.name];
                auto it = key_map.find(key);
                if (it == key_map.end()) {
                    if (key_map.size() >= max_tracked_) {
                        sweep_locked(watermark_ms_);
                        if (key_map.size() >= max_tracked_) { overflow_++; continue; }
                    }
                    it = key_map.emplace(key, std::unordered_map<std::string, int64_t>{}).first;
                }
                auto& seen = it->second;
                int64_t& last = seen[e.src_ip];
                last = std::max(last, t);
                for (auto v = seen.begin(); v != seen.end();) {
                    v = (t - v->second > win) ? seen.erase(v) : std::next(v);
                }
                if (seen.size() >= rule.threshold && ratio_ok(rule, key, seen.size(), t)) {
                    Flagged now_flagged;
                    now_flagged.until = t + win;
                    for (const auto& [src, _] : seen) {
                        now_flagged.alerted.insert(src);
                        generated_alerts.push_back(make_alert(rule, e, t));
                        generated_alerts.back().src_ip = src;
                    }
                    fl[key] = std::move(now_flagged);
                    key_map.erase(it);
                }
                continue;
            } else {
                auto& key_map = distinct_[rule.name];
                auto it = key_map.find(key);
                if (it == key_map.end()) {
                    if (key_map.size() >= max_tracked_) {
                        sweep_locked(watermark_ms_);
                        if (key_map.size() >= max_tracked_) { overflow_++; continue; }
                    }
                    it = key_map.emplace(key, std::unordered_map<std::string, int64_t>{}).first;
                }
                auto& seen = it->second;
                std::string value;
                if (rule.distinct == "query") {
                    RE2::PartialMatch(e.query, *rule.query_re, &value);
                } else {
                    value = field_of(e, rule.distinct);
                }
                int64_t& last = seen[value];
                last = std::max(last, t);
                for (auto v = seen.begin(); v != seen.end();) {
                    v = (t - v->second > win) ? seen.erase(v) : std::next(v);
                }
                if (seen.size() >= rule.threshold && ratio_ok(rule, key, seen.size(), t)) {
                    fire = true;
                    key_map.erase(it);
                }
            }
            if (fire) {
                generated_alerts.push_back(make_alert(rule, e, t));
                if (rule.cooldown_ms > 0) cooldowns_[rule.name][key] = t + rule.cooldown_ms;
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
                // unknown source costs nothing.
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
    // engine-cli rule simulate: it alerts, its block step only records.
    if (tuning_) {
        for (auto& a : generated_alerts) {
            if (tuning_->simulate.count(a.rule)) a.simulate = true;
        }
    }
    return generated_alerts;
}

void RuleEngine::set_tuning(std::shared_ptr<const Tuning> tuning) {
    std::lock_guard<std::mutex> lock(mutex_);
    tuning_ = std::move(tuning);
}

std::shared_ptr<const Tuning> RuleEngine::tuning() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return tuning_;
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
            if (w != windows_.end()) {
                for (auto it = w->second.begin(); it != w->second.end();) {
                    // Nothing in it can ever count again once its newest
                    // entry is a full window old.
                    if (it->second.empty() || now_ms - it->second.back() > win) it = w->second.erase(it);
                    else ++it;
                }
            }
            auto sc = scored_.find(rule.name);
            if (sc != scored_.end()) {
                for (auto it = sc->second.begin(); it != sc->second.end();) {
                    it = (it->second.empty() || now_ms - it->second.back().first > win) ? sc->second.erase(it) : std::next(it);
                }
            }
            auto tt = totals_.find(rule.name);
            if (tt != totals_.end()) {
                for (auto it = tt->second.begin(); it != tt->second.end();) {
                    it = (it->second.empty() || now_ms - it->second.back() > win) ? tt->second.erase(it) : std::next(it);
                }
            }
            auto d = distinct_.find(rule.name);
            if (d != distinct_.end()) {
                for (auto it = d->second.begin(); it != d->second.end();) {
                    auto& seen = it->second;
                    for (auto v = seen.begin(); v != seen.end();) v = (now_ms - v->second > win) ? seen.erase(v) : std::next(v);
                    it = seen.empty() ? d->second.erase(it) : std::next(it);
                }
            }
            auto c = cooldowns_.find(rule.name);
            if (c != cooldowns_.end()) {
                for (auto it = c->second.begin(); it != c->second.end();) {
                    it = (now_ms >= it->second) ? c->second.erase(it) : std::next(it);
                }
            }
            auto fl = flagged_.find(rule.name);
            if (fl != flagged_.end()) {
                for (auto it = fl->second.begin(); it != fl->second.end();) {
                    it = (now_ms > it->second.until) ? fl->second.erase(it) : std::next(it);
                }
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
    for (const auto& [_, m] : distinct_) n += m.size();
    for (const auto& [_, m] : scored_) n += m.size();
    for (const auto& [_, m] : totals_) n += m.size();
    for (const auto& [_, m] : flagged_) n += m.size();
    return n;
}

namespace {
// What a rule's saved state means: if any of this changes, the old counts
// count something else.
std::string state_shape(const RuleDef& r) {
    std::string s = r.type + "|" + r.match_type + "|" + r.group_by + "|" + r.distinct + "|" +
                    (r.sum_score ? "sum" : "") + "|" + r.detail_contains + "|" + r.ratio_of + "|" +
                    (r.skip_static ? "static" : "") + "|" + (r.alert_each ? "each" : "") + "|";
    for (int st : r.status) s += std::to_string(st) + ",";
    s += "|" + r.path_regex + "|" + r.query_regex + "|";
    for (const auto& u : r.unless_regex) s += u + ",";
    s += "|";
    for (const auto& c : r.countries) s += c + ",";
    s += "!";
    for (const auto& c : r.not_countries) s += c + ",";
    s += "|";
    for (const auto& m : r.methods) s += m + ",";
    s += "|";
    for (const auto& x : r.steps) s += x + ",";
    s += "|";
    for (const auto& x : r.reset_on) s += x + ",";
    s += "|";
    for (const auto& x : r.ignore_domains) s += x + ",";
    return s;
}
}  // namespace

std::size_t RuleEngine::adopt_rules(const RuleEngine& fresh) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::unordered_map<std::string, std::string> before;
    for (const auto& r : rules_) before[r.name] = state_shape(r);
    std::size_t started_empty = 0;
    std::unordered_set<std::string> keep;
    for (const auto& r : fresh.rules_) {
        auto it = before.find(r.name);
        if (it != before.end() && it->second == state_shape(r)) keep.insert(r.name);
        else started_empty++;
    }
    auto prune = [&](auto& by_rule) {
        for (auto it = by_rule.begin(); it != by_rule.end();) it = keep.count(it->first) ? std::next(it) : by_rule.erase(it);
    };
    prune(windows_);
    prune(distinct_);
    prune(scored_);
    prune(totals_);
    prune(cooldowns_);
    prune(flagged_);
    prune(seq_states_);
    rules_ = fresh.rules_;
    return started_empty;
}

std::vector<std::string> RuleEngine::forget_block_cooldowns(const std::string& name) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> dropped;
    for (const auto& rule : rules_) {
        if (rule.action != "block" || (!name.empty() && rule.name != name)) continue;
        auto c = cooldowns_.find(rule.name);
        if (c == cooldowns_.end()) continue;
        if (!c->second.empty()) dropped.push_back(rule.name);
        cooldowns_.erase(c);
    }
    return dropped;
}

void RuleEngine::reset_state() {
    std::lock_guard<std::mutex> lock(mutex_);
    windows_.clear();
    distinct_.clear();
    scored_.clear();
    totals_.clear();
    cooldowns_.clear();
    flagged_.clear();
    seq_states_.clear();
    watermark_ms_ = 0;
    last_sweep_ms_ = 0;
    since_sweep_ = 0;
    overflow_ = 0;
}

bool RuleEngine::warmable(const RuleDef& r) {
    return !r.spoofable && r.ratio_of.empty() && r.window >= std::chrono::hours(1);
}

std::vector<std::string> RuleEngine::warm_types() const {
    std::unordered_set<std::string> types;
    for (const auto& r : rules_) {
        if (!warmable(r)) continue;
        if (!r.match_type.empty()) types.insert(r.match_type);
        for (const auto& t : r.reset_on) types.insert(t);
        for (const auto& t : r.steps) types.insert(t);
    }
    std::vector<std::string> out(types.begin(), types.end());
    std::sort(out.begin(), out.end());
    return out;
}

int64_t RuleEngine::warm_window_ms() const {
    int64_t w = 0;
    for (const auto& r : rules_) {
        if (warmable(r)) w = std::max<int64_t>(w, std::chrono::duration_cast<std::chrono::milliseconds>(r.window).count());
    }
    return w;
}

std::size_t RuleEngine::warm_up(const std::vector<Event>& events) {
    // Called at start, before any reader thread: process() takes the lock
    // itself, and warming_ is only read under it.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        warming_ = true;
    }
    for (const auto& e : events) process(e);
    std::lock_guard<std::mutex> lock(mutex_);
    warming_ = false;
    return events.size();
}
