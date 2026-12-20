// SPDX-License-Identifier: MIT
#include "commands.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <chrono>
#include <ctime>
#include <fstream>
#include <sstream>
#include <vector>

#include "addr_prefix.h"
#include "engine_log.h"
#include "scope.h"

CommandHandler::Next CommandHandler::handle(const std::string& line, const Reply& out, From from) {
    std::istringstream iss{line};
    std::string cmd, arg, arg2, arg3;
    iss >> cmd >> arg >> arg2 >> arg3;
    // A trailing "force" confirms an allow or block wider than a /16
    // (IPv4) or /32 (IPv6): `allow 10.0.0.0/8 force`.
    const bool force = arg2 == "force" || arg3 == "force";
    if (arg2 == "force") arg2.clear();
    auto too_wide = [&](const std::string& what) {
        auto k = addrpfx::parse(arg);
        if (!k || force || !addrpfx::broader_than(*k)) return false;
        out(what + " " + *addrpfx::canonical(arg) + " covers more than a /" + std::to_string(addrpfx::kMinPrefix4) +
            " (IPv4) or /" + std::to_string(addrpfx::kMinPrefix6) + " (IPv6); add \"force\" if you mean it");
        return true;
    };

    if (cmd == "shutdown") {
        running_ = false;
        out("stopping the engine");
    } else if (cmd == "quit" || cmd == "exit") {
        // Leaves the engine running: only `shutdown` stops it.
        if (from == From::Console) {
            out("console closed; the engine keeps running (stop it with Ctrl+C or engine-cli shutdown)");
            return Next::CloseConsole;
        }
        out("the engine keeps running; to stop it: engine-cli shutdown");
    } else if (cmd == "reload") {
        out(reload_ ? reload_() : "reload isn't available here");
    } else if (cmd == "help") {
        out("mode [detect|enforce|enforce trial [MINUTES]|show], block ADDR [SECONDS] [force], unblock ADDR|all, "
            "block-ports ADDR tcp/22[,udp/53...] [SECONDS] [force], throttle ADDR PACKETS_PER_SECOND [SECONDS] [force], "
            "why ADDR, risk [ADDR], allow ADDR [force], unallow ADDR, list, stats, filter, inputs, rules, "
            "rule disable|enable|simulate|enforce NAME, ignore RULE|* [ADDR] [path=/x] [user=NAME] [for=7d] "
            "[note=TEXT], ignores, unignore ID, "
            "alerts, approve ID, deny ID, export [events|alerts|all] [PREFIX], lists, providers [DAYS], reload, "
            "shutdown");
    } else if (cmd == "mode") {
        mode_command(arg, arg2, arg3, out);
    } else if (cmd == "enforce") {
        mode_command("enforce", arg, arg2, out);
    } else if (cmd == "detect") {
        mode_command("detect", "", "", out);
    } else if (cmd == "why") {
        if (!addrpfx::parse(arg)) out("Usage: why ADDR (an address or range)");
        else why(*addrpfx::canonical(arg), out);
    } else if (cmd == "risk") {
        if (!arg.empty() && !addrpfx::parse(arg)) out("Usage: risk [ADDR]");
        else risk(arg.empty() ? arg : addrpfx::source_identity(*addrpfx::canonical(arg)), out);
    } else if (cmd == "rules") {
        list_rules(out);
    } else if (cmd == "rule") {
        rule_command(arg, arg2, out);
    } else if (cmd == "ignore") {
        ignore_command(line, out);
    } else if (cmd == "ignores") {
        list_ignores(out);
    } else if (cmd == "unignore") {
        unignore(arg, out);
    } else if (cmd == "allow") {
        if (!addrpfx::parse(arg)) out("invalid address or range (e.g. 1.2.3.4, 10.0.0.0/8, 2001:db8::/48)");
        else if (too_wide("allowing")) return Next::Continue;
        else if (blocklist_.allow_entry(arg)) out("allowed " + *addrpfx::canonical(arg));
        else out("failed to allow " + arg);
    } else if (cmd == "unallow") {
        if (!addrpfx::parse(arg)) out("invalid address or range");
        else if (blocklist_.unallow_entry(arg)) out("unallowed " + *addrpfx::canonical(arg));
        else out("failed to unallow " + arg + " (not in the allowlist exactly as given?)");
    } else if (cmd == "alerts") {
        storage_.print_last_alerts(10, out);
    } else if (cmd == "export") {
        export_csv(arg.empty() ? "events" : arg, arg2, out);
    } else if (cmd == "list") {
        blocklist_.print_blocked(out);
    } else if (cmd == "lists") {
        if (!lists_) {
            out("lists aren't available here");
        } else {
            const std::string text = lists_->describe();
            for (std::size_t a = 0, b; a < text.size(); a = b + 1) {
                b = text.find('\n', a);
                if (b == std::string::npos) b = text.size();
                out(text.substr(a, b - a));
            }
        }
    } else if (cmd == "providers") {
        providers(arg, out);
    } else if (cmd == "stats") {
        blocklist_.print_stats(out);
    } else if (cmd == "filter") {
        if (!filter_status_) {
            out("the port filter needs bouncer-xdp");
        } else {
            const std::string text = filter_status_();
            for (std::size_t a = 0, b; a <= text.size(); a = b + 1) {
                b = text.find('\n', a);
                if (b == std::string::npos) b = text.size();
                out(text.substr(a, b - a));
            }
        }
    } else if (cmd == "block-ports" || cmd == "throttle") {
        // block-ports ADDR PORTS [SECONDS]; throttle ADDR RATE [SECONDS]
        const bool ports_cmd = cmd == "block-ports";
        if (!addrpfx::parse(arg) || arg2.empty()) {
            out(ports_cmd ? "Usage: block-ports ADDR tcp/22[,tcp/2222,udp/53] [SECONDS] [force]"
                          : "Usage: throttle ADDR PACKETS_PER_SECOND [SECONDS] [force]");
            return Next::Continue;
        }
        if (too_wide(ports_cmd ? "blocking" : "slowing down")) return Next::Continue;
        if (!blocklist_.scoped_available()) {
            out(ports_cmd ? "port blocks need bouncer-xdp (use block to block every port)"
                          : "slow-downs need bouncer-xdp");
            return Next::Continue;
        }
        if (!force) {
            const std::string why_not = runner_.protection(arg);
            if (!why_not.empty()) {
                out("refused: " + *addrpfx::canonical(arg) + " is " + why_not + "; add \"force\" to do it anyway");
                return Next::Continue;
            }
        }
        std::vector<scope::Port> ports;
        int rate = 0;
        if (ports_cmd) {
            std::string why;
            auto p = scope::parse_ports(arg2, &why);
            if (!p || p->empty() || p->size() > scope::kMaxPorts) {
                out("ports: " + (why.empty() ? "1 to 8 ports, e.g. tcp/22,tcp/2222" : why));
                return Next::Continue;
            }
            ports = *p;
        } else {
            try {
                rate = std::stoi(arg2);
            } catch (...) {
                rate = 0;
            }
            if (rate < 1 || rate > 1000000) {
                out("packets per second: 1 to 1000000");
                return Next::Continue;
            }
        }
        int seconds = 600;
        if (!arg3.empty() && arg3 != "force") {
            try {
                seconds = std::stoi(arg3);
            } catch (...) {
                seconds = -1;
            }
            if (seconds < 0) {
                out("error: invalid seconds (0 = no end)");
                return Next::Continue;
            }
        }
        std::string what;
        switch (blocklist_.block_scoped(arg, ports, rate, "manual", std::chrono::seconds(seconds), &what)) {
            case BlockList::Scoped::Recorded: out("ok: " + what); break;
            case BlockList::Scoped::AlreadyBlocked: out("already blocked on every port"); break;
            case BlockList::Scoped::KeptPortBlock: out("a port block is in force (" + what + "); unblock it first"); break;
            case BlockList::Scoped::Refused: out("refused (see log)"); break;
            case BlockList::Scoped::Failed: out("failed: not recorded (see log)"); break;
        }
    } else if (cmd == "inputs") {
        if (!inputs_) {
            out("no log inputs");
        } else {
            const std::string text = inputs_();
            for (std::size_t a = 0, b; a <= text.size(); a = b + 1) {
                b = text.find('\n', a);
                if (b == std::string::npos) b = text.size();
                out(text.substr(a, b - a));
            }
        }
    } else if (cmd == "unblock" && arg == "all") {
        unblock_all(out);
    } else if (cmd == "block" || cmd == "unblock") {
        if (!addrpfx::parse(arg)) {
            out("invalid address or range (e.g. 1.2.3.4, 10.0.0.0/24, 2001:db8::1, 2001:db8::/64)");
        } else if (cmd == "block") {
            if (too_wide("blocking")) return Next::Continue;
            if (!force) {
                const std::string why_not = runner_.protection(arg);
                if (!why_not.empty()) {
                    out("refused: " + *addrpfx::canonical(arg) + " is " + why_not +
                        "; add \"force\" to block it anyway");
                    return Next::Continue;
                }
            }
            try {
                int seconds = arg2.empty() ? 600 : std::stoi(arg2);
                out(blocklist_.block(arg, "manual", std::chrono::seconds(seconds), false, true) ? "ok"
                                                                                              : "refused (see log)");
            } catch (...) {
                out("error: invalid ttl");
            }
        } else {
            blocklist_.unblock(arg);
            out("ok");
        }
    } else if (cmd == "approve" || cmd == "deny") {
        try {
            int id = std::stoi(arg);
            if (cmd == "approve") runner_.approve(id);
            else runner_.deny(id);
            out("ok");
        } catch (...) {
            out("error: invalid approval id");
        }
    } else if (!cmd.empty()) {
        out("unknown command (try: help)");
    }
    return Next::Continue;
}

void CommandHandler::mode_command(const std::string& arg, const std::string& arg2, const std::string& arg3,
                                  const Reply& out) {
    const auto now = std::chrono::steady_clock::now();
    if (arg == "enforce" && arg2 == "trial") {
        int minutes = 10;
        if (!arg3.empty()) {
            try {
                minutes = std::stoi(arg3);
            } catch (...) {
                minutes = -1;
            }
        }
        if (minutes < 1 || minutes > 1440) {
            out("Usage: mode enforce trial [MINUTES] (1 to 1440, default 10)");
            return;
        }
        {
            std::lock_guard<std::mutex> lock(trial_mutex_);
            if (!trial_) trial_start_ = now;  // a second trial extends the first
            trial_ = true;
            trial_end_ = now + std::chrono::minutes(minutes);
        }
        set_mode(true, out);
        out("Trial: back to DETECT in " + std::to_string(minutes) +
            " min, lifting the automatic blocks made meanwhile, unless you confirm with: engine-cli mode enforce");
        return;
    }
    if (arg == "enforce" || arg == "detect") {
        bool was_trial;
        {
            std::lock_guard<std::mutex> lock(trial_mutex_);
            was_trial = trial_;
            trial_ = false;
        }
        set_mode(arg == "enforce", out);
        if (was_trial) out(arg == "enforce" ? "Trial confirmed: enforcing for good" : "Trial cancelled");
        return;
    }
    if (arg == "show" || arg.empty()) {
        std::string s = std::string("Current mode: ") + (enforce_mode_ ? "ENFORCE" : "DETECT");
        if (auto left = trial_seconds_left(now)) {
            s += " (trial: back to DETECT in " + std::to_string(*left / 60) + "m " + std::to_string(*left % 60) +
                 "s unless confirmed with: engine-cli mode enforce)";
        }
        out(s);
        return;
    }
    out("Usage: mode [detect|enforce|enforce trial [MINUTES]|show]");
}

std::optional<long long> CommandHandler::trial_seconds_left(std::chrono::steady_clock::time_point now) {
    std::lock_guard<std::mutex> lock(trial_mutex_);
    if (!trial_) return std::nullopt;
    return std::max<long long>(0, std::chrono::duration_cast<std::chrono::seconds>(trial_end_ - now).count());
}

void CommandHandler::tick(const Reply& log, std::chrono::steady_clock::time_point now) {
    std::chrono::steady_clock::time_point since;
    {
        std::lock_guard<std::mutex> lock(trial_mutex_);
        if (!trial_ || now < trial_end_) return;
        trial_ = false;
        since = trial_start_;
    }
    set_mode(false, log);
    std::vector<std::string> lifted;
    for (const auto& addr : blocklist_.automatic_blocks_since(since)) {
        if (std::find(lifted.begin(), lifted.end(), addr) != lifted.end()) continue;
        if (blocklist_.unblock(addr)) lifted.push_back(addr);
    }
    log("Trial of enforce mode not confirmed: back to DETECT, lifted " + std::to_string(lifted.size()) +
        " automatic block(s) made during it");
}

void CommandHandler::why(const std::string& addr, const Reply& out) {
    out(addr + ":");
    const auto key = addrpfx::parse(addr);
    const long long now = static_cast<long long>(std::time(nullptr));
    bool blocked = false;
    for (const auto& d : storage_.get_active_decisions()) {
        auto dk = addrpfx::parse(d.ip);
        if (!dk || !key || !(addrpfx::contains(*dk, *key) || addrpfx::contains(*key, *dk))) continue;
        blocked = true;
        std::string left = d.expires_at_unix == 0 ? std::string("permanently")
                                                  : "for another " + std::to_string((d.expires_at_unix - now) / 60) +
                                                        "m " + std::to_string((d.expires_at_unix - now) % 60) + "s";
        out("  Blocked: " + (d.ip == addr ? std::string() : "as part of " + d.ip + ", ") + left + ", by " +
            (d.rule.empty() || d.rule == "manual" ? std::string("a manual block") : "rule " + d.rule) +
            (blocklist_.blocked_in_kernel(addr) ? " (in the kernel block list)" : " (not in the kernel yet)"));
        out("  To lift it: engine-cli unblock " + d.ip);
    }
    if (!blocked) out("  Blocked: no");
    if (lists_) {
        if (const std::string on = lists_->listed(addr); !on.empty()) {
            out("  On a blocklist: " + on + (lists_->blocking() ? ", blocked by the bouncers" : ", not blocked (detect mode)"));
        }
        if (auto db = lists_->providers()) {
            const auto p = db->lookup(addr);
            out("  Provider: " + (p ? p->label() : std::string("none known (not announced on the internet)")));
        }
    }
    if (auto hit = blocklist_.allowlist_overlap(addr)) out("  Allow-listed: yes, by " + *hit + " (never blocked)");
    const std::string prot = runner_.protection(addr);
    out("  Protected from automatic blocks: " + (prot.empty() ? std::string("no") : "yes, " + prot));
    if (prot.empty() && !blocklist_.allowlist_overlap(addr)) {
        out("  To never block it: engine-cli allow " + addr + " (or --never-block " + addr + " in ENGINE_ARGS)");
    }
    if (risk_) {
        const int64_t now_ms = static_cast<int64_t>(now) * 1000;
        if (auto r = risk_->get(addrpfx::source_identity(addr))) {
            std::string svc;
            for (const auto& s : RiskBook::services(*r, now_ms)) svc += (svc.empty() ? "" : ", ") + s;
            out("  Risk: " + std::to_string(std::lround(RiskBook::decayed(*r, now_ms))) + " (" +
                std::to_string(r->alerts) + " alerts" + (svc.empty() ? "" : "; caught by " + svc + " in the last 2 weeks") +
                ")");
        } else {
            out("  Risk: 0");
        }
    }
    storage_.print_history(addr, 5, out);
}

// The providers behind the most addresses alerted on in the last DAYS
// (default 7), from the provider database.
void CommandHandler::providers(const std::string& days_text, const Reply& out) {
    auto db = lists_ ? lists_->providers() : nullptr;
    if (!db) {
        out("the provider database is off: sudo xdp-engine providers on");
        return;
    }
    int days = 7;
    if (!days_text.empty()) {
        if (days_text.find_first_not_of("0123456789") != std::string::npos || days_text.size() > 3 ||
            (days = std::stoi(days_text)) < 1) {
            out("usage: providers [DAYS]");
            return;
        }
    }
    storage_.flush();
    const int64_t since = (static_cast<int64_t>(std::time(nullptr)) - int64_t(days) * 86400) * 1000;
    nlohmann::json rows;
    try {
        rows = storage_.query_rows("SELECT src_ip, COUNT(*) AS n FROM alerts WHERE ts_ms >= ? AND src_ip != '' "
                                   "GROUP BY src_ip LIMIT 200000",
                                   {since});
    } catch (const std::exception& e) {
        out(std::string("cannot read the alerts: ") + e.what());
        return;
    }
    struct Agg {
        std::string label;
        std::size_t addresses = 0, alerts = 0;
    };
    std::map<std::uint32_t, Agg> by;
    std::size_t unknown = 0;
    for (const auto& r : rows) {
        const std::string ip = r.value("src_ip", "");
        const auto p = db->lookup(ip);
        if (!p) {
            unknown++;
            continue;
        }
        auto& a = by[p->asn];
        a.label = p->label();
        a.addresses++;
        a.alerts += static_cast<std::size_t>(r.value("n", 0));
    }
    std::vector<Agg> top;
    for (auto& [_, a] : by) top.push_back(a);
    std::sort(top.begin(), top.end(), [](const Agg& a, const Agg& b) {
        return a.addresses != b.addresses ? a.addresses > b.addresses : a.alerts > b.alerts;
    });
    if (top.empty()) {
        out("no alerts with a known provider in the last " + std::to_string(days) + " day(s)");
        return;
    }
    char head[128];
    std::snprintf(head, sizeof head, "%9s %8s  %s", "addresses", "alerts", "provider");
    out(head);
    for (std::size_t i = 0; i < top.size() && i < 15; i++) {
        char line[256];
        std::snprintf(line, sizeof line, "%9zu %8zu  %s", top[i].addresses, top[i].alerts, top[i].label.c_str());
        out(line);
    }
    out(std::to_string(by.size()) + " provider(s), last " + std::to_string(days) + " day(s)" +
        (unknown ? "; " + std::to_string(unknown) + " address(es) with no known provider" : ""));
}

void CommandHandler::risk(const std::string& addr, const Reply& out) {
    if (!risk_) {
        out("risk isn't available here");
        return;
    }
    const int64_t now_ms = static_cast<int64_t>(std::time(nullptr)) * 1000;
    auto line = [&](const RiskRow& r) {
        std::string svc;
        for (const auto& s : RiskBook::services(r, now_ms)) svc += (svc.empty() ? "" : ",") + s;
        char buf[256];
        std::snprintf(buf, sizeof buf, "%-40s %6ld  %-18s %6d  %s", r.ip.c_str(),
                      std::lround(RiskBook::decayed(r, now_ms)), svc.empty() ? "-" : svc.c_str(), r.alerts,
                      r.last_rule.c_str());
        out(buf);
    };
    char head[256];
    std::snprintf(head, sizeof head, "%-40s %6s  %-18s %6s  %s", "address", "risk", "services (2 weeks)", "alerts",
                  "last rule");
    if (!addr.empty()) {
        auto r = risk_->get(addr);
        if (!r) {
            out(addr + ": risk 0 (no alerts remembered)");
            return;
        }
        out(head);
        line(*r);
        return;
    }
    const auto top = risk_->top(20, now_ms);
    if (top.empty()) {
        out("No address has a risk score yet.");
        return;
    }
    out(head);
    for (const auto& r : top) line(r);
    out("Each alert adds 5 to 50 points by severity; the score halves every week.");
}

void CommandHandler::unblock_all(const Reply& out) {
    int n = 0;
    for (const auto& d : storage_.get_active_decisions()) {
        if (blocklist_.unblock(d.ip)) n++;
    }
    out("lifted " + std::to_string(n) + " block(s)");
}

// Records the switch (actions table and a metrics row, which is what the
// dashboard's mode badge reads) and answers.
void CommandHandler::set_mode(bool enforce, const Reply& out) {
    const char* name = enforce ? "ENFORCE" : "DETECT";
    const bool was_enforcing = enforce_mode_.exchange(enforce);
    // Alerts from before the switch blocked nothing: their cooldowns end
    // now, so an attacker who carries on is blocked at its next attempt.
    if (enforce && !was_enforcing && rules_) runner_.forget_runs(rules_->forget_block_cooldowns());
    storage_.insert_action({get_iso_time_str(), "", "mode_change", name});
    auto [d, p, t, u, ic, o] = blocklist_.get_stats();
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    storage_.insert_metrics(ts.tv_sec, d, p, t, u, ic, o, syn_limit_ ? syn_limit_() : 0, name);
    out(std::string("Mode switched to: ") + name);
}

// Writes the whole database's events and/or alerts as CSV (local-api's
// GET /export takes a time range). A relative prefix goes into the export
// folder (exports/ next to the database), created owner and group only.
// Files are always new: an existing file or a symlink in the way is an
// error, never overwritten or followed.
void CommandHandler::export_csv(const std::string& type, const std::string& prefix_arg, const Reply& out) {
    if (type != "events" && type != "alerts" && type != "all") {
        out("Usage: export [events|alerts|all] [output-prefix]");
        return;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    char tag[32];
    strftime(tag, sizeof(tag), "%Y%m%d_%H%M%S", gmtime(&ts.tv_sec));
    std::string prefix = prefix_arg.empty() ? (std::string("export_") + tag) : prefix_arg;
    if (prefix.front() != '/') {
        if (mkdir(export_dir_.c_str(), 0750) != 0 && errno != EEXIST) {
            out("FAILED to create " + export_dir_ + ": " + std::strerror(errno));
            return;
        }
        prefix = export_dir_ + "/" + prefix;
    }

    auto write_one = [&](const std::string& kind) -> std::string {
        std::string csv = (kind == "alerts") ? storage_.export_alerts("csv", "", "") : storage_.export_events("csv", "", "");
        std::string filename = prefix + "_" + kind + ".csv";
        const int fd = open(filename.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
        if (fd < 0) return "FAILED to write " + filename + ": " + std::strerror(errno);
        bool ok = true;
        for (std::size_t done = 0; ok && done < csv.size();) {
            const ssize_t n = write(fd, csv.data() + done, csv.size() - done);
            if (n < 0 && errno == EINTR) continue;
            ok = n > 0;
            if (ok) done += static_cast<std::size_t>(n);
        }
        if (close(fd) != 0) ok = false;
        if (!ok) return "FAILED to write " + filename;
        long rows = std::count(csv.begin(), csv.end(), '\n');
        if (rows > 0) rows -= 1;  // header line
        return filename + " (" + std::to_string(rows) + " rows)";
    };

    std::vector<std::string> written;
    if (type == "events" || type == "all") written.push_back(write_one("events"));
    if (type == "alerts" || type == "all") written.push_back(write_one("alerts"));
    std::string msg = "exported ";
    for (std::size_t i = 0; i < written.size(); ++i) {
        if (i) msg += ", ";
        msg += written[i];
    }
    out(msg);
}

bool CommandHandler::change_tuning(const std::function<void(Tuning&)>& change, const Reply& out) {
    if (!rules_ || tuning_file_.empty()) {
        out("rule changes need the engine's state folder (--state-dir) to keep them in");
        return false;
    }
    std::lock_guard<std::mutex> lock(tuning_mutex_);
    auto current = rules_->tuning();
    Tuning next = current ? *current : Tuning{};
    next.expire(static_cast<int64_t>(std::time(nullptr)) * 1000);
    change(next);
    std::string err;
    if (!next.save(tuning_file_, err)) {
        out("not changed: " + err);
        return false;
    }
    rules_->set_tuning(std::make_shared<const Tuning>(std::move(next)));
    return true;
}

void CommandHandler::list_rules(const Reply& out) {
    if (!rules_) {
        out("rules aren't available here");
        return;
    }
    const auto counts = storage_.alert_counts((static_cast<int64_t>(std::time(nullptr)) - 7 * 86400) * 1000);
    const auto tuning = rules_->tuning();
    char line[256];
    std::snprintf(line, sizeof line, "%-28s %-9s %-14s %8s  %s", "rule", "state", "action", "alerts", "from");
    out(line);
    for (const auto& r : rules_->get_rules()) {
        std::string state = "on";
        if (tuning && tuning->disabled.count(r.name)) state = "off";
        else if (r.simulate || (tuning && tuning->simulate.count(r.name))) state = "simulate";
        const std::string action =
            r.action == "block" ? "block " + std::to_string(r.block_seconds) + " s" : std::string("alert");
        auto c = counts.find(r.name);
        std::string from = r.origin;
        if (const auto slash = from.rfind('/'); slash != std::string::npos) from = from.substr(slash + 1);
        std::snprintf(line, sizeof line, "%-28s %-9s %-14s %8d  %s", r.name.c_str(), state.c_str(), action.c_str(),
                      c == counts.end() ? 0 : c->second, from.c_str());
        out(line);
    }
    out("alerts: the last 7 days. Change with: rule disable|enable|simulate|enforce NAME; ignore (help lists it)");
}

void CommandHandler::rule_command(const std::string& verb, const std::string& name, const Reply& out) {
    if (!rules_) {
        out("rules aren't available here");
        return;
    }
    if ((verb != "disable" && verb != "enable" && verb != "simulate" && verb != "enforce") || name.empty()) {
        out("Usage: rule disable|enable|simulate|enforce NAME");
        return;
    }
    const auto all = rules_->get_rules();
    const auto it = std::find_if(all.begin(), all.end(), [&](const RuleDef& r) { return r.name == name; });
    if (it == all.end()) {
        out("no rule named " + name + " (engine-cli rules lists them)");
        return;
    }
    const auto before = rules_->tuning();
    const bool was_simulated = before && before->simulate.count(name) > 0;
    const bool ok = change_tuning(
        [&](Tuning& t) {
            if (verb == "disable") t.disabled.insert(name);
            if (verb == "enable") t.disabled.erase(name);
            if (verb == "simulate") t.simulate.insert(name);
            if (verb == "enforce") t.simulate.erase(name);
        },
        out);
    if (!ok) return;
    // Its alerts while simulated blocked nothing (see set_mode).
    if (verb == "enforce" && was_simulated) runner_.forget_runs(rules_->forget_block_cooldowns(name));
    if (verb == "disable") out(name + " is off: it counts and alerts on nothing (rule enable " + name + " to undo)");
    if (verb == "enable") out(name + " is on");
    if (verb == "simulate") {
        out(name + " still alerts, but only records the blocks it would make (rule enforce " + name + " to undo)");
    }
    if (verb == "enforce") {
        out(name + (it->simulate ? " is simulated in its rules file (simulate: true); that stays"
                                 : " blocks again (when its action is block and the engine enforces)"));
    }
}

void CommandHandler::ignore_command(const std::string& line, const Reply& out) {
    std::istringstream iss{line};
    std::string word;
    iss >> word;  // "ignore"
    Tuning::Ignore ig;
    if (!(iss >> ig.rule)) {
        out("Usage: ignore RULE|* [ADDR] [path=/x] [user=NAME] [for=7d] [note=TEXT ...]");
        return;
    }
    if (ig.rule != "*") {
        const auto all = rules_ ? rules_->get_rules() : std::vector<RuleDef>{};
        if (std::none_of(all.begin(), all.end(), [&](const RuleDef& r) { return r.name == ig.rule; })) {
            out("no rule named " + ig.rule + " (engine-cli rules lists them; * means every rule)");
            return;
        }
    }
    const int64_t now_ms = static_cast<int64_t>(std::time(nullptr)) * 1000;
    while (iss >> word) {
        if (word.rfind("note=", 0) == 0) {
            std::string rest;
            std::getline(iss, rest);
            ig.note = word.substr(5) + rest;
            break;
        }
        if (word.rfind("path=", 0) == 0) {
            ig.path = word.substr(5);
            if (ig.path.empty() || ig.path[0] != '/') {
                out("path= needs a path starting with / (it matches that path and everything under it)");
                return;
            }
        } else if (word.rfind("user=", 0) == 0) {
            ig.user = word.substr(5);
        } else if (word.rfind("for=", 0) == 0) {
            const auto d = Tuning::duration_ms(word.substr(4));
            if (!d) {
                out("for= takes a time such as 30m, 24h, 7d or 2w");
                return;
            }
            ig.until_ms = now_ms + *d;
        } else if (auto k = addrpfx::canonical(word)) {
            ig.address = *k;
        } else {
            out("not understood: " + word + " (an address or range, path=, user=, for= or note=)");
            return;
        }
    }
    if (ig.address.empty() && ig.path.empty() && ig.user.empty()) {
        out("say what to ignore: an address or range, path=/x or user=NAME" +
            std::string(ig.rule == "*" ? "" : " (to turn the rule off: rule disable " + ig.rule + ")"));
        return;
    }
    ig.added_ms = now_ms;
    int id = 0;
    if (!change_tuning(
            [&](Tuning& t) {
                ig.id = id = t.next_id++;
                t.ignores.push_back(ig);
            },
            out)) {
        return;
    }
    std::string what = ig.rule == "*" ? "every rule" : ig.rule;
    std::string cond;
    if (!ig.address.empty()) cond += " from " + ig.address;
    if (!ig.path.empty()) cond += " for " + ig.path + "*";
    if (!ig.user.empty()) cond += " for user " + ig.user;
    out("ignore " + std::to_string(id) + ": events" + cond + " don't count for " + what +
        (ig.until_ms ? " until " + evtime::to_iso(ig.until_ms) : std::string()) + " (unignore " + std::to_string(id) +
        " to undo)");
}

void CommandHandler::list_ignores(const Reply& out) {
    const auto t = rules_ ? rules_->tuning() : nullptr;
    const int64_t now_ms = static_cast<int64_t>(std::time(nullptr)) * 1000;
    int shown = 0;
    if (t) {
        for (const auto& i : t->ignores) {
            if (i.until_ms && now_ms > i.until_ms) continue;
            std::string s = "  " + std::to_string(i.id) + ": " + i.rule;
            if (!i.address.empty()) s += " from " + i.address;
            if (!i.path.empty()) s += " path " + i.path + "*";
            if (!i.user.empty()) s += " user " + i.user;
            s += i.until_ms ? " until " + evtime::to_iso(i.until_ms) : std::string(" (no end)");
            if (!i.note.empty()) s += " - " + i.note;
            out(s);
            shown++;
        }
    }
    if (shown == 0) out("nothing is ignored");
}

void CommandHandler::unignore(const std::string& id, const Reply& out) {
    if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos || id.size() > 9) {
        out("Usage: unignore ID (ignores lists them)");
        return;
    }
    const int n = std::stoi(id);
    bool found = false;
    if (!change_tuning(
            [&](Tuning& t) {
                const auto before = t.ignores.size();
                std::erase_if(t.ignores, [n](const Tuning::Ignore& i) { return i.id == n; });
                found = t.ignores.size() != before;
            },
            out)) {
        return;
    }
    out(found ? "removed ignore " + id : "no ignore " + id + " (ignores lists them)");
}
