// SPDX-License-Identifier: MIT
#ifndef JOURNAL_TAILER_H
#define JOURNAL_TAILER_H

// Reads sshd's records from the systemd journal, for
// systems where sshd logs only to journald (no /var/log/secure).
//
// It runs `journalctl --follow --output=json` filtered to entries written
// by root processes named sshd or sshd-session, and turns each entry back
// into the classic line form
//
//     2026-12-09T17:54:18.123Z <host> sshd[<pid>]: <MESSAGE>
//
// so the same parsers/ YAML files apply, with journald's own timestamp
// (__REALTIME_TIMESTAMP, microseconds) as the event time.
//
// Only fields journald itself records about the sender count (_COMM, _UID,
// _PID). SYSLOG_IDENTIFIER and SYSLOG_PID are whatever the sender says: any
// user can run `logger -t sshd "Failed password ... from <victim>"`, and
// trusting them would let that user get any address blocked.
//
// Position is kept like a file offset: each entry's __CURSOR is saved in the
// state directory, and a restart continues with --after-cursor, so entries
// logged while the engine was down are still read. With no saved cursor it
// starts at the current end of the journal (-n 0).
//
// journalctl is used instead of linking libsystemd: no build dependency, and
// --after-cursor / JSON output exist in every systemd of the last decade.

#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iostream>
#include <poll.h>
#include <string>
#include <thread>
#include <vector>
#include "input_health.h"
#include "logger.h"

#include <nlohmann/json.hpp>

class JournalTailer {
public:
    using LineCallback = std::function<void(const std::string&)>;

    // `uids`: the accounts allowed to write those programs' entries (root
    // for sshd; a rule pack's service runs as its own, such as postfix).
    // `name` names the cursor file and the log messages ("sshd", "postfix").
    JournalTailer(LineCallback cb, std::string state_dir = "",
                  std::vector<std::string> programs = {"sshd", "sshd-session"},
                  std::string journalctl = "journalctl", std::vector<std::string> uids = {"0"},
                  std::string name = "sshd")
        : cb_(std::move(cb)), state_dir_(std::move(state_dir)),
          programs_(std::move(programs)), journalctl_(std::move(journalctl)), uids_(std::move(uids)),
          name_(std::move(name)) {
        if (!state_dir_.empty()) {
            state_file_ = state_dir_ + (name_ == "sshd" ? "/journal_cursor.state" : "/journal_" + name_ + ".state");
        }
    }

    ~JournalTailer() { stop_child(); }

    // Builds the classic syslog-style line from one journal JSON entry.
    // Returns false for entries that can't be used, and for any not written
    // by a root process named in `programs` (journald's own _COMM and _UID).
    static bool entry_to_line(const std::string& json_line, std::string& line, std::string& cursor,
                              const std::vector<std::string>& programs = {"sshd", "sshd-session"},
                              const std::vector<std::string>& uids = {"0"}) {
        auto j = nlohmann::json::parse(json_line, nullptr, false);
        if (j.is_discarded() || !j.is_object()) return false;
        if (j.contains("__CURSOR") && j["__CURSOR"].is_string()) cursor = j["__CURSOR"].get<std::string>();
        std::string comm, uid;
        if (!field_string(j, "_COMM", comm) || !field_string(j, "_UID", uid)) return false;
        if (std::find(uids.begin(), uids.end(), uid) == uids.end()) return false;
        if (std::find(programs.begin(), programs.end(), comm) == programs.end()) return false;
        std::string msg;
        if (!field_string(j, "MESSAGE", msg)) return false;
        for (char& c : msg) {
            if (c == '\n' || c == '\r') c = ' ';
        }
        std::string host = "localhost", pid = "0", rt;
        field_string(j, "_HOSTNAME", host);
        field_string(j, "_PID", pid);
        long long usec = 0;
        if (field_string(j, "__REALTIME_TIMESTAMP", rt)) {
            try { usec = std::stoll(rt); } catch (...) { usec = 0; }
        }
        if (usec <= 0) return false;
        time_t secs = static_cast<time_t>(usec / 1000000);
        struct tm t{};
        gmtime_r(&secs, &t);
        char ts[96];
        std::snprintf(ts, sizeof ts, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", t.tm_year + 1900, t.tm_mon + 1,
                      t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, static_cast<int>((usec / 1000) % 1000));
        line = std::string(ts) + " " + host + " " + comm + "[" + pid + "]: " + msg;
        return true;
    }

    // Where to report whether journalctl keeps running, and that the loop
    // is still going (input_health.h). Set before run().
    void set_status(InputStatus* status) { status_ = status; }

    void run(std::stop_token st) {
        while (!st.stop_requested()) {
            beat();
            if (!start_child()) {
                report(InputStatus::Source::Unreadable);
                std::this_thread::sleep_for(std::chrono::seconds(2));
                continue;
            }
            read_child(st);
            stop_child();
            // journalctl only exits on its own when something is wrong (no
            // permission to read the journal, journald gone). A journalctl
            // that then runs for a few seconds clears this (read_child).
            if (!st.stop_requested()) report(InputStatus::Source::Unreadable);
            if (!st.stop_requested()) std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        save_cursor(true);
    }

    const std::string& cursor() const { return cursor_; }

private:
    // journald exports non-UTF-8 values as arrays of byte values.
    static bool field_string(const nlohmann::json& j, const char* key, std::string& out) {
        if (!j.contains(key)) return false;
        const auto& v = j[key];
        if (v.is_string()) { out = v.get<std::string>(); return true; }
        if (v.is_array()) {
            std::string s;
            for (const auto& b : v) {
                if (b.is_number_integer()) s += static_cast<char>(b.get<int>() & 0xFF);
            }
            out = s;
            return true;
        }
        return false;
    }

    std::string load_cursor() const {
        if (state_file_.empty()) return "";
        std::ifstream f(state_file_);
        std::string c;
        std::getline(f, c);
        return c;
    }

    void save_cursor(bool force = false) {
        if (state_file_.empty() || cursor_.empty()) return;
        auto now = std::chrono::steady_clock::now();
        if (!force && cursor_ == saved_cursor_) return;
        if (!force && now - last_save_ < std::chrono::seconds(1)) return;
        std::string tmp = state_file_ + ".tmp";
        {
            std::ofstream f(tmp, std::ios::trunc);
            if (!f) return;
            f << cursor_ << "\n";
        }
        if (std::rename(tmp.c_str(), state_file_.c_str()) == 0) {
            saved_cursor_ = cursor_;
            last_save_ = now;
        }
    }

    bool start_child() {
        if (cursor_.empty()) cursor_ = load_cursor();
        std::vector<std::string> args = {journalctl_, "--follow", "--output=json", "--no-pager"};
        if (!cursor_.empty()) args.push_back("--after-cursor=" + cursor_);
        else args.push_back("--lines=0");
        // Matches on one field are ORed, on different fields ANDed.
        for (const auto& p : programs_) args.push_back("_COMM=" + p);
        for (const auto& u : uids_) args.push_back("_UID=" + u);

        int fds[2];
        if (::pipe2(fds, O_CLOEXEC) != 0) return false;
        pid_t pid = ::fork();
        if (pid < 0) {
            ::close(fds[0]);
            ::close(fds[1]);
            return false;
        }
        if (pid == 0) {
            ::dup2(fds[1], STDOUT_FILENO);
            std::vector<char*> argv;
            for (auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
            argv.push_back(nullptr);
            ::execvp(argv[0], argv.data());
            std::fprintf(stderr, "[journal] cannot run %s: %s\n", argv[0], std::strerror(errno));
            ::_exit(127);
        }
        ::close(fds[1]);
        child_ = pid;
        pipe_ = fds[0];
        if (!announced_) {
            xlog::info("JOURNAL", "reading " + name_ + " entries from journald" +
                                      (cursor_.empty() ? " (from now)" : " (resuming after saved cursor)"));
            announced_ = true;
        }
        return true;
    }

    void read_child(std::stop_token& st) {
        std::string buf;
        char chunk[65536];
        const auto started = std::chrono::steady_clock::now();
        while (!st.stop_requested()) {
            struct pollfd p{pipe_, POLLIN, 0};
            int r = ::poll(&p, 1, 200);
            beat();
            if (std::chrono::steady_clock::now() - started >= std::chrono::seconds(3)) {
                report(InputStatus::Source::Fine);
            }
            if (r < 0 && errno != EINTR) break;
            if (r <= 0) {
                save_cursor();
                continue;
            }
            ssize_t n = ::read(pipe_, chunk, sizeof chunk);
            if (n <= 0) break;  // journalctl exited
            buf.append(chunk, static_cast<std::size_t>(n));
            std::size_t start = 0, nl;
            while ((nl = buf.find('\n', start)) != std::string::npos) {
                std::string line, cur;
                if (entry_to_line(buf.substr(start, nl - start), line, cur, programs_, uids_)) {
                    cb_(line);
                }
                if (!cur.empty()) cursor_ = cur;
                start = nl + 1;
            }
            buf.erase(0, start);
            if (buf.size() > (1u << 20)) buf.clear();
            save_cursor();
        }
    }

    void beat() {
        if (status_) status_->beat();
    }
    void report(InputStatus::Source s) {
        if (status_) status_->source(s);
    }

    void stop_child() {
        if (pipe_ >= 0) ::close(pipe_);
        pipe_ = -1;
        if (child_ > 0) {
            ::kill(child_, SIGTERM);
            int status = 0;
            ::waitpid(child_, &status, 0);
            child_ = -1;
        }
    }

    LineCallback cb_;
    std::string state_dir_;
    std::string state_file_;
    std::vector<std::string> programs_;
    std::string journalctl_;
    std::vector<std::string> uids_;
    std::string name_;
    std::string cursor_;
    std::string saved_cursor_;
    std::chrono::steady_clock::time_point last_save_{};
    pid_t child_ = -1;
    int pipe_ = -1;
    bool announced_ = false;
    InputStatus* status_ = nullptr;
};

#endif // JOURNAL_TAILER_H
