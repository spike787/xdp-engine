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
            "why ADDR, risk [ADDR], allow ADDR [force], unallow ADDR, list, stats, inputs, "
            "alerts, approve ID, deny ID, export [events|alerts|all] [PREFIX], reload, shutdown");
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
    } else if (cmd == "stats") {
        blocklist_.print_stats(out);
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
    enforce_mode_ = enforce;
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
