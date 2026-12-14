// SPDX-License-Identifier: MIT
#include "commands.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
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
        out("mode [detect|enforce], block ADDR [SECONDS] [force], unblock ADDR, allow ADDR [force], unallow ADDR, "
            "list, stats, "
            "alerts, approve ID, deny ID, export [events|alerts|all] [PREFIX], reload, shutdown");
    } else if (cmd == "mode") {
        if (arg == "enforce") set_mode(true, out);
        else if (arg == "detect") set_mode(false, out);
        else if (arg == "show" || arg.empty()) out(std::string("Current mode: ") + (enforce_mode_ ? "ENFORCE" : "DETECT"));
        else out("Usage: mode [detect|enforce|show]");
    } else if (cmd == "enforce") {
        set_mode(true, out);
    } else if (cmd == "detect") {
        set_mode(false, out);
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
    } else if (cmd == "block" || cmd == "unblock") {
        if (!addrpfx::parse(arg)) {
            out("invalid address or range (e.g. 1.2.3.4, 10.0.0.0/24, 2001:db8::1, 2001:db8::/64)");
        } else if (cmd == "block") {
            if (too_wide("blocking")) return Next::Continue;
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
