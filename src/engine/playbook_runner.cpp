// SPDX-License-Identifier: MIT
#include "playbook_runner.h"
#include "logger.h"
#include <yaml-cpp/yaml.h>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <iostream>
#include <stdexcept>

#include "addr_prefix.h"

// Exact addresses go in a map; ranges ("203.0.113.0/24", "2001:db8::/32")
// in a short list checked in order. Either family.
void PlaybookRunner::add_known(const std::string& text, const std::string& label) {
    auto k = addrpfx::parse(text);
    if (!k) return;
    if (k->prefixlen == 128) known_ips_[addrpfx::format(*k)] = label;
    else known_ranges_.emplace_back(*k, label);
}

std::string PlaybookRunner::label_for(const std::string& src) const {
    auto it = known_ips_.find(src);
    if (it != known_ips_.end()) return it->second;
    auto k = addrpfx::parse(src);
    if (!k) return "unknown";
    for (const auto& [range, label] : known_ranges_) {
        if (addrpfx::contains(range, *k)) return label;
    }
    // On one of the downloaded blocklists (lists.h).
    if (listed_cb_ && !listed_cb_(src).empty()) return "in_public_blocklist";
    return "unknown";
}

PlaybookRunner::PlaybookRunner(const std::string& yaml_path, const std::string& known_ips_path,
                               const std::string& blocklist_path,
                               BlockCallback block_cb, RecordCallback record_cb, NotifyCallback notify_cb,
                               OffenseCallback off_cb, RecordOffenseCallback rec_off_cb,
                               const std::vector<std::pair<std::string, YAML::Node>>& more)
    : block_cb_(std::move(block_cb)), record_cb_(std::move(record_cb)), notify_cb_(std::move(notify_cb)),
      offense_cb_(std::move(off_cb)), record_offense_cb_(std::move(rec_off_cb))
{
    // Load known IPs
    std::ifstream in(known_ips_path);
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string ip, label;
        if (iss >> ip >> label) {
            add_known(ip, label);
        }
    }
    
    // Load public blocklist
    std::ifstream bl_in(blocklist_path);
    if (bl_in.is_open()) {
        while (std::getline(bl_in, line)) {
            // Trim whitespace and skip comments
            line.erase(0, line.find_first_not_of(" \t\r\n"));
            line.erase(line.find_last_not_of(" \t\r\n") + 1);
            if (line.empty() || line[0] == '#') continue;
            
            add_known(line, "in_public_blocklist");
        }
    }

    // Load playbooks; collect every problem and report them together.
    YAML::Node config;
    try {
        config = YAML::LoadFile(yaml_path);
    } catch (const YAML::Exception& ex) {
        throw std::runtime_error(yaml_path + ": " + ex.what());
    }
    std::vector<std::string> errors;
    std::vector<std::pair<std::string, YAML::Node>> maps{{yaml_path, config}};
    maps.insert(maps.end(), more.begin(), more.end());
    for (const auto& [origin, map] : maps) {
        if (!map.IsMap()) errors.push_back(origin + ": expected a map of rule name -> steps");
        for (YAML::const_iterator it = map.begin(); map.IsMap() && it != map.end(); ++it) {
            std::string rule_name = it->first.as<std::string>();
            auto err = [&](const std::string& m) { errors.push_back(origin + " (" + rule_name + "): " + m); };
            if (playbooks_.count(rule_name)) {
                err("a playbook for this rule is already defined");
                continue;
            }
            std::vector<std::string> steps;
            YAML::Node steps_node = it->second;
            if (!steps_node.IsSequence() || steps_node.size() == 0) { err("expected a list of steps"); continue; }
            for (const auto& step_node : steps_node) {
                try {
                    if (!step_node.IsMap() || !step_node["step"]) { err("each entry needs 'step:'"); continue; }
                    std::string step_name = step_node["step"].as<std::string>();
                    if (step_name != "enrich" && step_name != "block" && step_name != "notify" && step_name != "record" &&
                        step_name != "kill") {
                        err("Unknown playbook step: " + step_name);
                        continue;
                    }
                    for (const auto& kv : step_node) {
                        std::string key = kv.first.as<std::string>();
                        if (key != "step" && !((key == "ladder" || key == "ports" || key == "throttle") &&
                                               step_name == "block")) {
                            err("unknown key '" + key + "' on step " + step_name);
                        }
                    }
                    if (std::find(steps.begin(), steps.end(), step_name) != steps.end()) {
                        err("step " + step_name + " listed twice");
                    }
                    steps.push_back(step_name);
                    if (step_name == "block" && (step_node["ports"] || step_node["throttle"])) {
                        BlockScope sc;
                        bool ok = true;
                        if (const auto& pn = step_node["ports"]) {
                            if (pn.IsScalar() && pn.as<std::string>() == "service") {
                                sc.service = true;
                            } else if (pn.IsSequence()) {
                                std::string text;
                                for (const auto& x : pn) text += (text.empty() ? "" : ",") + x.as<std::string>();
                                std::string why;
                                auto ports = scope::parse_ports(text, &why);
                                if (!ports || ports->empty()) {
                                    err("ports: " + (why.empty() ? std::string("no ports") : why));
                                    ok = false;
                                } else if (ports->size() > scope::kMaxPorts) {
                                    err("ports: at most " + std::to_string(scope::kMaxPorts));
                                    ok = false;
                                } else {
                                    sc.ports = *ports;
                                }
                            } else {
                                err("ports: service, or a list such as [tcp/22, tcp/2222]");
                                ok = false;
                            }
                        }
                        if (const auto& tn = step_node["throttle"]) {
                            const int r = tn.as<int>();
                            if (r < 1 || r > 1000000) {
                                err("throttle: packets a second, 1 to 1000000");
                                ok = false;
                            }
                            sc.rate = r;
                        }
                        if (ok) scopes_[rule_name] = sc;
                    }
                    if (step_name == "block" && step_node["ladder"]) {
                        auto ladder = step_node["ladder"].as<std::vector<int>>();
                        bool ok = !ladder.empty();
                        for (std::size_t i = 0; i < ladder.size(); i++) {
                            if (ladder[i] <= 0 || (i > 0 && ladder[i] < ladder[i - 1])) ok = false;
                        }
                        if (!ok) err("ladder must be positive seconds in non-decreasing order");
                        else ladders_[rule_name] = ladder;
                    }
                } catch (const YAML::Exception& ex) {
                    err(std::string("bad value: ") + ex.what());
                }
            }
            playbooks_[rule_name] = steps;
        }
    }
    if (!errors.empty()) {
        std::string msg = "invalid playbooks config:";
        for (const auto& e : errors) msg += "\n  " + e;
        throw std::runtime_error(msg);
    }
}

bool PlaybookRunner::add_never_block(const std::string& text) {
    std::lock_guard<std::mutex> lock(exec_mutex_);
    auto k = addrpfx::parse(text);
    if (!k) return false;
    const std::string f = addrpfx::format(*k);
    for (const auto& n : guard_.never_block()) {
        if (n == f) return false;
    }
    return guard_.add_never_block(f);
}

void PlaybookRunner::trust(const std::string& addr, std::chrono::seconds for_how_long) {
    std::lock_guard<std::mutex> lock(exec_mutex_);
    const auto now = BanGuard::Clock::now();
    guard_.trust(addr, now + for_how_long, now);
}

std::string PlaybookRunner::protection(const std::string& text) {
    std::lock_guard<std::mutex> lock(exec_mutex_);
    return guard_.protection(text);
}

void PlaybookRunner::adopt_config(const PlaybookRunner& fresh) {
    std::lock_guard<std::mutex> lock(exec_mutex_);
    playbooks_ = fresh.playbooks_;
    ladders_ = fresh.ladders_;
    scopes_ = fresh.scopes_;
    known_ips_ = fresh.known_ips_;
    known_ranges_ = fresh.known_ranges_;
}

int PlaybookRunner::do_block(const std::string& target, const Alert& alert, int seconds, std::string& what) {
    what.clear();
    auto sc = scopes_.find(alert.rule);
    if (sc != scopes_.end() && scoped_block_cb_) return scoped_block_cb_(target, alert, seconds, sc->second, what);
    return block_cb_ ? block_cb_(target, alert.rule, seconds) : -1;
}

int PlaybookRunner::ladder_seconds(const Alert& alert, int offense_count) const {
    auto it = ladders_.find(alert.rule);
    if (it != ladders_.end() && !it->second.empty()) {
        int max_idx = static_cast<int>(it->second.size()) - 1;
        return it->second[std::max(0, std::min(offense_count, max_idx))];
    }
    int idx = std::max(0, std::min(offense_count, 2));
    long long secs = static_cast<long long>(alert.block_seconds) * kLadderMultipliers[idx];
    return static_cast<int>(std::min<long long>(secs, 30LL * 24 * 3600));
}

void PlaybookRunner::forget_runs(const std::vector<std::string>& rules) {
    if (rules.empty()) return;
    std::lock_guard<std::mutex> lock(exec_mutex_);
    for (auto r = last_run_.begin(); r != last_run_.end();) {
        const bool match = std::any_of(rules.begin(), rules.end(), [&](const std::string& name) {
            return r->first.size() > name.size() && r->first.compare(0, name.size(), name) == 0 &&
                   r->first[name.size()] == ':';
        });
        r = match ? last_run_.erase(r) : std::next(r);
    }
}

void PlaybookRunner::execute(Alert& alert) {
    std::lock_guard<std::mutex> lock(exec_mutex_);
    auto it = playbooks_.find(alert.rule);
    if (it == playbooks_.end()) {
        return; // No playbook for this rule
    }

    auto now = std::chrono::steady_clock::now();
    std::string run_key = alert.rule + ":" + alert.src_ip;
    // Each process the break-in watch names gets its own run (and kill).
    if (alert.pid > 0) run_key += ":" + std::to_string(alert.pid) + ":" + std::to_string(alert.pid_start);
    if (last_run_.count(run_key) > 0 && (now - last_run_[run_key]) < std::chrono::seconds(60)) {
        return; // Cooldown active
    }
    if (last_run_.size() > 50000) {
        // A spoofed flood creates one key per forged source; drop the ones
        // whose cooldown is already over so this can't grow without bound.
        for (auto r = last_run_.begin(); r != last_run_.end();) {
            r = (now - r->second) >= std::chrono::seconds(60) ? last_run_.erase(r) : std::next(r);
        }
    }
    last_run_[run_key] = now;
    // What the record step writes: the real outcome, never a block that did
    // not happen. "alert" until a block actually succeeds; every skip path
    // (BanGuard, rate cap, allowlist/dry-run) writes "skipped: <reason>".
    std::string record_action = "alert";

    for (const auto& step : it->second) {
        std::string result = "ok";
        
        if (step == "enrich") {
            alert.label = label_for(alert.src_ip);
        } else if (step == "block") {
            if (alert.action != "block") {
                // rules.yaml says this rule only alerts.
                result = "skipped: action=" + alert.action;
                record_action = "alert";
                xlog::info("PLAYBOOK", alert.rule + " step=" + step + " result=" + result,
                           {{"rule", alert.rule}, {"ip", alert.src_ip}, {"step", step}, {"result", result}});
                continue;
            }
            if (alert.simulate) {
                // rules.yaml simulate: true - record what would have happened.
                result = "simulated";
                record_action = "simulated";
                xlog::info("SIMULATE", "would block " + alert.src_ip + " (" + alert.rule + ")",
                           {{"rule", alert.rule}, {"ip", alert.src_ip}, {"step", step}, {"result", result}});
                continue;
            }
            if (alert.requires_approval) {
                std::lock_guard<std::mutex> lock(approval_mutex_);
                int id = next_approval_id_++;
                pending_approvals_[id] = {alert, now + std::chrono::minutes(2)};
                xlog::info("PLAYBOOK", alert.rule + " step=" + step + " result=pending (id=" + std::to_string(id) + ")",
                           {{"rule", alert.rule}, {"ip", alert.src_ip}, {"step", step}, {"result", "pending"},
                            {"approval_id", std::to_string(id)}});
                break; // Pause playbook
            }

            // BanGuard first (ban_guard.h): never-block list, then scoring
            // for spoofable alerts, then the per-/24 cap.
            int requested = alert.block_seconds;
            int count = 0;
            if (!alert.spoofable) {
                count = offense_cb_ ? offense_cb_(alert.src_ip) : 0;
                // A known-malicious IP (from enrichment) starts at the top tier.
                if (alert.label == "in_public_blocklist") count = 2;
                requested = ladder_seconds(alert, count);
            }

            BanDecision guard = guard_.evaluate(alert.src_ip, alert.spoofable, requested, now);
            auto& rule_blocks = recent_blocks_[alert.rule];
            while (!rule_blocks.empty() && (now - rule_blocks.front()) > std::chrono::seconds(60)) {
                rule_blocks.pop_front();
            }

            const bool go = guard.verdict == BanVerdict::Block || guard.verdict == BanVerdict::BlockNeighbourhood;
            const std::string target = guard.target.empty() ? alert.src_ip : guard.target;
            if (guard.verdict == BanVerdict::BlockNeighbourhood) {
                xlog::warn("PLAYBOOK", alert.rule + ": " + std::to_string(guard_.config().per_subnet_cap) +
                                           " blocks in " + target + " within " +
                                           std::to_string(guard_.config().subnet_window.count()) +
                                           " s; blocking the whole /48",
                           {{"ip", alert.src_ip}, {"rule", alert.rule}, {"range", target}});
            } else if (guard.verdict == BanVerdict::SubnetCap) {
                xlog::warn("PLAYBOOK", alert.rule + ": " + std::to_string(guard_.config().per_subnet_cap) +
                                           " blocks in " + BanGuard::neighbourhood(alert.src_ip) +
                                           " already; not blocking " + alert.src_ip,
                           {{"ip", alert.src_ip}, {"rule", alert.rule}});
            }
            if (!go) {
                result = std::string("skipped: ") + ban_verdict_name(guard.verdict);
                record_action = std::string("skipped: ") + ban_verdict_name(guard.verdict);
                if (guard.verdict == BanVerdict::ScoreOnly) {
                    result += " (" + std::to_string(guard.score) + "/" +
                              std::to_string(guard_.config().spoofable_score_threshold) + ")";
                }
            } else if (!alert.spoofable && rule_blocks.size() >= static_cast<std::size_t>(alert.max_blocks_per_minute)) {
                xlog::warn("PLAYBOOK", alert.rule + " reached its " + std::to_string(alert.max_blocks_per_minute) +
                                           " blocks per minute, not blocking",
                           {{"ip", alert.src_ip}, {"rule", alert.rule}});
                result = "skipped: ratecap";
                record_action = result;
            } else if (block_cb_ || scoped_block_cb_) {
                int duration = guard.block_seconds;
                std::string what;
                int cb_res = do_block(target, alert, duration, what);
                if (cb_res == 2) {
                    result = "skipped: " + what;
                    record_action = result;
                } else if (cb_res == 1) {
                    result = "skipped: allowlisted/dry-run";
                    record_action = result;
                } else if (cb_res == -1) {
                    result = "failed";
                    xlog::error("PLAYBOOK", alert.rule + " step=" + step + " result=" + result,
                                {{"rule", alert.rule}, {"ip", alert.src_ip}, {"step", step}, {"result", result}});
                    // The playbook stops here, so write the audit record now:
                    // a failed block must leave a trace, not silence.
                    if (record_cb_) record_cb_({alert.ts_iso, alert.src_ip, "block_failed", alert.rule});
                    break; // Stop on failed block
                } else {
                    record_action = !what.empty() ? (target == alert.src_ip ? what : what + " " + target)
                                    : target == alert.src_ip ? "block"
                                                             : "block " + target;
                    guard_.record_block(target, alert.spoofable, now);
                    alert.block_seconds = duration; // Update for record step
                    if (alert.spoofable) {
                        // Short, unescalated: a forged source must not
                        // climb the ladder for a later real offense.
                        xlog::info("SCORED", alert.src_ip + " spoofable score=" + std::to_string(guard.score) +
                                                 " short block=" + std::to_string(duration),
                                   {{"ip", alert.src_ip}, {"score", std::to_string(guard.score)}, {"ttl", std::to_string(duration)}});
                    } else {
                        rule_blocks.push_back(now);
                        if (record_offense_cb_) record_offense_cb_(alert.src_ip);
                        xlog::info("ESCALATE", alert.src_ip + " offense=" + std::to_string(count + 1) + " block=" + std::to_string(duration),
                                   {{"ip", alert.src_ip}, {"offense", std::to_string(count + 1)}, {"ttl", std::to_string(duration)}});
                    }
                }
            }
        } else if (step == "kill") {
            // Break-in watch: stop the process (the web server's shell, a
            // miner). The callback checks the mode and the process.
            if (alert.pid <= 0) {
                result = "skipped: no process";
            } else if (alert.simulate) {
                result = "simulated";
                xlog::info("SIMULATE", "would kill process " + std::to_string(alert.pid) + " (" + alert.rule + ")",
                           {{"rule", alert.rule}, {"pid", std::to_string(alert.pid)}, {"step", step}});
            } else if (!kill_cb_) {
                result = "skipped: no kill";
            } else {
                result = kill_cb_(alert);
                if (result.rfind("killed", 0) == 0 && record_action == "alert") record_action = "killed";
            }
        } else if (step == "notify") {
            if (notify_cb_) notify_cb_(alert);
        } else if (step == "record") {
            if (record_cb_) {
                ActionRecord act{alert.ts_iso, alert.src_ip, record_action, alert.rule};
                record_cb_(act);
            }
        }
        
        xlog::info("PLAYBOOK", alert.rule + " step=" + step + " result=" + result,
                   {{"rule", alert.rule}, {"ip", alert.src_ip}, {"step", step}, {"result", result}});
    }
}

void PlaybookRunner::approve(int id) {
    Alert alert;
    {
        std::lock_guard<std::mutex> lock(approval_mutex_);
        auto it = pending_approvals_.find(id);
        if (it == pending_approvals_.end()) {
            xlog::warn("PLAYBOOK", "invalid or expired approval id " + std::to_string(id));
            return;
        }
        alert = it->second.alert;
        pending_approvals_.erase(it);
    }
    xlog::info("PLAYBOOK", "approved block for " + alert.src_ip, {{"ip", alert.src_ip}, {"rule", alert.rule}});

    // Same length and escalation as an automatic block.
    int count = 0;
    int duration = alert.block_seconds;
    if (!alert.spoofable) {
        count = offense_cb_ ? offense_cb_(alert.src_ip) : 0;
        if (alert.label == "in_public_blocklist") count = 2;
        duration = ladder_seconds(alert, count);
    }
    std::string what;
    int res;
    {
        std::lock_guard<std::mutex> lock(exec_mutex_);  // scopes_ may be swapped by a reload
        res = do_block(alert.src_ip, alert, duration, what);
    }
    if (res == 0) {
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> lock(exec_mutex_);
            guard_.record_block(alert.src_ip, alert.spoofable, now);
            if (!alert.spoofable) recent_blocks_[alert.rule].push_back(now);
        }
        if (!alert.spoofable && record_offense_cb_) record_offense_cb_(alert.src_ip);
        xlog::info("ESCALATE", alert.src_ip + " offense=" + std::to_string(count + 1) + " block=" + std::to_string(duration),
                   {{"ip", alert.src_ip}, {"offense", std::to_string(count + 1)}, {"ttl", std::to_string(duration)}});
        if (record_cb_) {
            ActionRecord act{alert.ts_iso, alert.src_ip, what.empty() ? "block" : what, alert.rule};
            record_cb_(act);
        }
    }
}

void PlaybookRunner::deny(int id) {
    Alert alert;
    {
        std::lock_guard<std::mutex> lock(approval_mutex_);
        auto it = pending_approvals_.find(id);
        if (it == pending_approvals_.end()) {
            xlog::warn("PLAYBOOK", "invalid or expired approval id " + std::to_string(id));
            return;
        }
        alert = it->second.alert;
        pending_approvals_.erase(it);
    }
    xlog::info("PLAYBOOK", "denied block for " + alert.src_ip, {{"ip", alert.src_ip}, {"rule", alert.rule}});
    if (record_cb_) {
        ActionRecord act{alert.ts_iso, alert.src_ip, "deny", alert.rule};
        record_cb_(act);
    }
}

void PlaybookRunner::check_expiries() {
    std::lock_guard<std::mutex> lock(approval_mutex_);
    auto now = std::chrono::steady_clock::now();
    for (auto it = pending_approvals_.begin(); it != pending_approvals_.end(); ) {
        if (now > it->second.expiry) {
            xlog::info("PLAYBOOK", "auto-denied block for " + it->second.alert.src_ip, {{"ip", it->second.alert.src_ip}});
            if (record_cb_) {
                ActionRecord act{it->second.alert.ts_iso, it->second.alert.src_ip, "auto-deny", it->second.alert.rule};
                record_cb_(act);
            }
            it = pending_approvals_.erase(it);
        } else {
            ++it;
        }
    }
}
