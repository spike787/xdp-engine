// SPDX-License-Identifier: MIT
#ifndef LOG_TAILER_H
#define LOG_TAILER_H

// LogTailer follows a log file the way fail2ban / Filebeat do:
//
//  * Registry: with a state directory, the tailer persists (device, inode,
//    offset) of what it has consumed. On restart it resumes from there, so
//    lines written while the engine was down are still read. Without saved
//    state (first run) it starts at the end, so it doesn't replay old logs.
//  * Rotation: when the path starts pointing at a new file, the old file is
//    read to its end FIRST (it is still open), then the new one is read from
//    the start. The old file stays open and is read too until it has been
//    quiet for a minute: a writer such as nginx keeps writing to it until
//    logrotate tells it to reopen. If the engine was down across a rotation, the rotated file
//    (path.1 or path-YYYYMMDD) is found by its inode and its tail is drained.
//  * Truncation (copytruncate): the file shrinking below the offset means
//    it was truncated; reading restarts at 0.
//  * Only complete lines are delivered; a line still being written is held
//    until its newline arrives.
//  * Waking: run() sleeps on inotify, so a line is read the moment it is
//    written (within a millisecond), not on the next check. It watches the
//    file for writes and its folder for rotation, re-reads every second
//    anyway in case an event was missed, and falls back to checking every
//    200 ms where inotify can't watch (some network file systems).

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <vector>
#include <iostream>
#include <string>
#include <stop_token>
#include <thread>
#include "input_health.h"
#include "logger.h"

class LogTailer {
public:
    using LineCallback = std::function<void(const std::string&)>;

    // `reader` tells two readers of one file apart (a rule pack reading
    // auth.log beside the SSH reader): each keeps its own position.
    LogTailer(std::string path, LineCallback cb, std::string state_dir = "", const std::string& reader = "")
        : path_(std::move(path)), cb_(std::move(cb)), state_dir_(std::move(state_dir)) {
        if (!state_dir_.empty()) {
            std::string key;
            for (char c : path_) key += (std::isalnum(static_cast<unsigned char>(c)) ? c : '_');
            if (!reader.empty()) key += "__" + reader;
            state_file_ = state_dir_ + "/tail" + key + ".state";
        }
    }

    // Where to report whether the file is there and readable, and that
    // the loop is still going (input_health.h). Set before run().
    void set_status(InputStatus* status) { status_ = status; }

    ~LogTailer() {
        close_fd();
        for (auto& r : retired_) ::close(r.fd);
    }

    // One pass: open/rotate/read, then save the position. run() loops over
    // this; tests call it directly. `save_now` false saves at most once a
    // second (a busy log would otherwise rewrite the state file per line).
    void poll_once(bool save_now = true) {
        struct stat st{};
        bool exists = ::stat(path_.c_str(), &st) == 0;

        if (fd_ < 0) {
            if (!exists) {
                report(errno == ENOENT ? InputStatus::Source::Missing : InputStatus::Source::Unreadable);
                drain_retired();
                return;
            }
            open_current(st);
            if (fd_ < 0) {
                report(errno == ENOENT ? InputStatus::Source::Missing : InputStatus::Source::Unreadable);
                drain_retired();
                return;
            }
        } else if (!exists) {
            report(InputStatus::Source::Missing);
            retire();  // deleted: keep reading it; reopen the path when it reappears
            drain_retired();
            return;
        } else if (st.st_ino != ino_ || st.st_dev != dev_) {
            xlog::info("TAIL", "rotation detected on " + path_, {{"path", path_}});
            retire();  // rotated: finish the old file before switching, and keep reading it
            fd_ = ::open(path_.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd_ < 0) {
                report(errno == ENOENT ? InputStatus::Source::Missing : InputStatus::Source::Unreadable);
                return;
            }
            dev_ = st.st_dev;
            ino_ = st.st_ino;
            offset_ = 0;
            carry_.clear();
        } else if (st.st_size < offset_) {
            xlog::warn("TAIL", "truncation detected on " + path_, {{"path", path_}});
            offset_ = 0;
            carry_.clear();
        }
        report(InputStatus::Source::Fine);
        drain();
        drain_retired();
        const auto now = std::chrono::steady_clock::now();
        if (save_now || now - last_save_ >= std::chrono::seconds(1)) {
            save_state();
            last_save_ = now;
        }
    }

    void run(std::stop_token st) {
        Watcher w{path_};
        std::stop_callback wake_on_stop(st, [&w] { w.wake(); });
        if (!w.ok()) {
            xlog::warn("TAIL", "cannot watch " + path_ + " for changes (" + w.error() + "); checking it every 200 ms",
                       {{"path", path_}});
        }
        bool check = true;
        while (!st.stop_requested()) {
            if (check) {
                poll_once(false);
                if (w.ok()) w.follow_files(fd_ >= 0 ? ino_ : 0, open_inodes());
            }
            if (status_) status_->beat();
            check = w.wait(w.ok() ? 1000 : 200);
        }
        save_state();
    }

    // The files being read: the current one first, then rotated ones still
    // being written to.
    std::vector<ino_t> open_inodes() const {
        std::vector<ino_t> v;
        if (fd_ >= 0) v.push_back(ino_);
        for (const auto& r : retired_) v.push_back(r.ino);
        return v;
    }

    // Offset of the last complete line delivered (what the registry stores).
    off_t committed_offset() const { return offset_ - static_cast<off_t>(carry_.size()); }

private:
    // inotify on the file (writes) and on its folder (the file being
    // created, renamed or deleted: rotation), plus an eventfd to wake it
    // for stopping.
    class Watcher {
    public:
        explicit Watcher(const std::string& path) {
            const auto slash = path.rfind('/');
            dir_ = slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
            base_ = slash == std::string::npos ? path : path.substr(slash + 1);
            path_ = path;
            wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            in_fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
            if (in_fd_ < 0) {
                error_ = std::strerror(errno);
                return;
            }
            watch_dir();
        }
        ~Watcher() {
            if (in_fd_ >= 0) ::close(in_fd_);
            if (wake_fd_ >= 0) ::close(wake_fd_);
        }
        Watcher(const Watcher&) = delete;
        Watcher& operator=(const Watcher&) = delete;

        bool ok() const { return dir_wd_ >= 0; }
        const std::string& error() const { return error_; }

        void wake() {
            const std::uint64_t one = 1;
            if (wake_fd_ >= 0) [[maybe_unused]] const ssize_t n = ::write(wake_fd_, &one, sizeof one);
        }

        // Watches the files the tailer has open: the one the path names now
        // (added when it is new) and rotated ones it still reads (kept from
        // before). Watches of files it has closed are removed.
        void follow_files(ino_t current, const std::vector<ino_t>& open) {
            for (auto it = file_wds_.begin(); it != file_wds_.end();) {
                if (std::find(open.begin(), open.end(), it->first) == open.end()) {
                    ::inotify_rm_watch(in_fd_, it->second);
                    it = file_wds_.erase(it);
                } else {
                    ++it;
                }
            }
            if (current == 0 || file_wds_.count(current)) return;
            struct stat st{};
            const int wd = ::inotify_add_watch(in_fd_, path_.c_str(), IN_MODIFY | IN_DELETE_SELF | IN_MOVE_SELF);
            if (wd >= 0 && ::stat(path_.c_str(), &st) == 0 && st.st_ino == current) file_wds_[current] = wd;
            else if (wd >= 0) ::inotify_rm_watch(in_fd_, wd);  // replaced again meanwhile: next pass
        }

        // Waits up to `timeout_ms`. True when the file may have changed (an
        // event for it, or the timeout: the periodic check); false when
        // woken for something else (another file in the folder, stopping).
        bool wait(int timeout_ms) {
            struct pollfd fds[2] = {{in_fd_, POLLIN, 0}, {wake_fd_, POLLIN, 0}};
            const int r = ::poll(fds, 2, timeout_ms);
            if (r == 0) {
                if (dir_wd_ < 0 && in_fd_ >= 0) watch_dir();  // the folder may exist again
                return true;
            }
            if (r < 0) return errno != EINTR;
            bool relevant = false;
            if (fds[1].revents & POLLIN) {
                std::uint64_t v;
                [[maybe_unused]] const ssize_t got = ::read(wake_fd_, &v, sizeof v);
            }
            if (fds[0].revents & POLLIN) {
                alignas(struct inotify_event) char buf[16384];
                ssize_t n;
                while ((n = ::read(in_fd_, buf, sizeof buf)) > 0) {
                    for (char* p = buf; p < buf + n;) {
                        const auto* e = reinterpret_cast<const struct inotify_event*>(p);
                        if (e->mask & IN_Q_OVERFLOW) relevant = true;
                        else if (auto f = std::find_if(file_wds_.begin(), file_wds_.end(),
                                                       [e](const auto& kv) { return kv.second == e->wd; });
                                 f != file_wds_.end()) {
                            relevant = true;
                            if (e->mask & IN_IGNORED) file_wds_.erase(f);
                        } else if (e->wd == dir_wd_) {
                            if (e->mask & IN_IGNORED) {
                                dir_wd_ = -1;  // folder gone: checks every 200 ms until it is back
                                relevant = true;
                            } else if (e->len > 0 && base_ == e->name) {
                                relevant = true;
                            }
                        }
                        p += sizeof(struct inotify_event) + e->len;
                    }
                }
            }
            return relevant;
        }

    private:
        void watch_dir() {
            dir_wd_ = ::inotify_add_watch(in_fd_, dir_.c_str(),
                                          IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_ONLYDIR);
            if (dir_wd_ < 0) error_ = dir_ + ": " + std::strerror(errno);
        }

        std::string dir_, base_, path_, error_;
        int in_fd_ = -1, wake_fd_ = -1, dir_wd_ = -1;
        std::map<ino_t, int> file_wds_;  // inode -> watch
    };

    void report(InputStatus::Source s) {
        if (status_) status_->source(s);
    }

    static constexpr std::size_t kMaxCarryBytes = 1 << 20; // never buffer an unbounded partial line

    struct Saved { bool ok = false; dev_t dev = 0; ino_t ino = 0; off_t off = 0; };

    Saved load_state() const {
        Saved s;
        if (state_file_.empty()) return s;
        std::ifstream f(state_file_);
        unsigned long long d = 0, i = 0;
        long long o = 0;
        if (f >> d >> i >> o) {
            s.ok = true;
            s.dev = static_cast<dev_t>(d);
            s.ino = static_cast<ino_t>(i);
            s.off = static_cast<off_t>(o);
        }
        return s;
    }

    void save_state() {
        if (state_file_.empty() || fd_ < 0) return;
        off_t off = committed_offset();
        if (off == saved_off_ && ino_ == saved_ino_) return;
        std::string tmp = state_file_ + ".tmp";
        {
            std::ofstream f(tmp, std::ios::trunc);
            if (!f) return;
            f << static_cast<unsigned long long>(dev_) << " " << static_cast<unsigned long long>(ino_)
              << " " << static_cast<long long>(off) << "\n";
        }
        if (std::rename(tmp.c_str(), state_file_.c_str()) == 0) {
            saved_off_ = off;
            saved_ino_ = ino_;
        }
    }

    // A rotated-away file with the given inode, if logrotate left one.
    std::string find_rotated(dev_t dev, ino_t ino) const {
        auto slash = path_.rfind('/');
        std::string dir = slash == std::string::npos ? "." : path_.substr(0, slash);
        std::string base = slash == std::string::npos ? path_ : path_.substr(slash + 1);
        DIR* d = ::opendir(dir.c_str());
        if (!d) return "";
        std::string found;
        while (dirent* e = ::readdir(d)) {
            std::string name = e->d_name;
            if (name.size() <= base.size() || name.compare(0, base.size(), base) != 0) continue;
            char sep = name[base.size()];
            if (sep != '.' && sep != '-') continue;
            if (name.size() > 3 && name.compare(name.size() - 3, 3, ".gz") == 0) continue;
            std::string full = dir + "/" + name;
            struct stat st{};
            if (::stat(full.c_str(), &st) == 0 && st.st_ino == ino && st.st_dev == dev) {
                found = full;
                break;
            }
        }
        ::closedir(d);
        return found;
    }

    void open_current(const struct stat& st) {
        fd_ = ::open(path_.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd_ < 0) return;
        dev_ = st.st_dev;
        ino_ = st.st_ino;
        carry_.clear();
        if (!started_) {
            started_ = true;
            Saved s = load_state();
            if (s.ok && s.dev == st.st_dev && s.ino == st.st_ino && s.off <= st.st_size) {
                offset_ = s.off;  // same file: resume where we stopped
                if (s.off < st.st_size) {
                    xlog::info("TAIL", "resuming " + path_ + " at offset " + std::to_string(s.off) + " (" +
                                           std::to_string(st.st_size - s.off) + " bytes written while stopped)",
                               {{"path", path_}, {"offset", std::to_string(s.off)}});
                }
                return;
            }
            if (s.ok) {
                // Rotated (or truncated) while we were down: drain the old
                // file's tail if it is still around, then read the new file
                // from its start.
                std::string old = find_rotated(s.dev, s.ino);
                if (!old.empty()) {
                    int ofd = ::open(old.c_str(), O_RDONLY | O_CLOEXEC);
                    if (ofd >= 0) {
                        xlog::info("TAIL", "draining rotated " + old + " from offset " + std::to_string(s.off),
                                   {{"path", old}, {"offset", std::to_string(s.off)}});
                        int keep = fd_;
                        off_t keep_off = 0;
                        fd_ = ofd;
                        offset_ = s.off;
                        drain();
                        ::close(ofd);
                        fd_ = keep;
                        offset_ = keep_off;
                        carry_.clear();
                        return;
                    }
                }
                offset_ = 0;  // can't find the old file: at least read all of the new one
                return;
            }
            offset_ = st.st_size;  // no saved state: start at the end
            return;
        }
        offset_ = 0;  // reappeared after deletion: it's a new file
    }

    void drain() { drain(fd_, offset_, carry_); }

    void drain(int fd, off_t& offset, std::string& carry) {
        if (fd < 0) return;
        char buf[65536];
        while (true) {
            ssize_t n = ::pread(fd, buf, sizeof(buf), offset);
            if (n <= 0) break;
            offset += n;
            std::size_t start = 0;
            for (std::size_t i = 0; i < static_cast<std::size_t>(n); i++) {
                if (buf[i] != '\n') continue;
                std::string line;
                line.reserve(carry.size() + (i - start));
                line.append(carry);
                line.append(buf + start, i - start);
                carry.clear();
                if (!line.empty() && line.back() == '\r') line.pop_back();
                cb_(line);
                start = i + 1;
            }
            if (start < static_cast<std::size_t>(n)) {
                if (carry.size() + (n - start) <= kMaxCarryBytes) carry.append(buf + start, n - start);
                else carry.clear();
            }
        }
    }

    // A file the path no longer names, still read until it goes quiet.
    struct Retired {
        int fd;
        ino_t ino;
        off_t offset;
        std::string carry;
        std::chrono::steady_clock::time_point last_growth;
    };
    static constexpr auto kRetiredQuiet = std::chrono::seconds(60);
    static constexpr std::size_t kMaxRetired = 4;

    // Reads the current file to its end and moves it to the retired list.
    void retire() {
        drain();
        if (fd_ < 0) return;
        if (retired_.size() >= kMaxRetired) {
            ::close(retired_.front().fd);
            retired_.erase(retired_.begin());
        }
        retired_.push_back({fd_, ino_, offset_, std::move(carry_), std::chrono::steady_clock::now()});
        fd_ = -1;
        carry_.clear();
    }

    void drain_retired() {
        const auto now = std::chrono::steady_clock::now();
        for (auto it = retired_.begin(); it != retired_.end();) {
            const off_t before = it->offset;
            drain(it->fd, it->offset, it->carry);
            if (it->offset != before) it->last_growth = now;
            if (now - it->last_growth > kRetiredQuiet) {
                ::close(it->fd);
                it = retired_.erase(it);
            } else {
                ++it;
            }
        }
    }

    void close_fd() {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
    }

    std::string path_;
    LineCallback cb_;
    std::string state_dir_;
    std::string state_file_;
    int fd_ = -1;
    dev_t dev_ = 0;
    ino_t ino_ = 0;
    off_t offset_ = 0;
    bool started_ = false;
    off_t saved_off_ = -1;
    ino_t saved_ino_ = 0;
    std::chrono::steady_clock::time_point last_save_{};
    std::string carry_; // incomplete trailing line from the previous read
    std::vector<Retired> retired_;
    InputStatus* status_ = nullptr;
};

#endif // LOG_TAILER_H
