// SPDX-License-Identifier: MIT
#ifndef LOG_TAILER_H
#define LOG_TAILER_H

// LogTailer follows a log file the way fail2ban / Filebeat do (review F23):
//
//  * Registry: with a state directory, the tailer persists (device, inode,
//    offset) of what it has consumed. On restart it resumes from there, so
//    lines written while the engine was down are still read. Without saved
//    state (first run) it starts at the end, so it doesn't replay old logs.
//  * Rotation: when the path starts pointing at a new file, the old file is
//    read to its end FIRST (it is still open), then the new one is read from
//    the start. If the engine was down across a rotation, the rotated file
//    (path.1 or path-YYYYMMDD) is found by its inode and its tail is drained.
//  * Truncation (copytruncate): the file shrinking below the offset means
//    it was truncated; reading restarts at 0.
//  * Only complete lines are delivered; a line still being written is held
//    until its newline arrives (review F22).

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#include "logger.h"

class LogTailer {
public:
    using LineCallback = std::function<void(const std::string&)>;

    LogTailer(std::string path, LineCallback cb, std::string state_dir = "")
        : path_(std::move(path)), cb_(std::move(cb)), state_dir_(std::move(state_dir)) {
        if (!state_dir_.empty()) {
            std::string key;
            for (char c : path_) key += (std::isalnum(static_cast<unsigned char>(c)) ? c : '_');
            state_file_ = state_dir_ + "/tail" + key + ".state";
        }
    }

    ~LogTailer() { close_fd(); }

    // One polling pass: open/rotate/read. run() loops over this; tests call
    // it directly.
    void poll_once() {
        struct stat st{};
        bool exists = ::stat(path_.c_str(), &st) == 0;

        if (fd_ < 0) {
            if (!exists) return;
            open_current(st);
        } else if (!exists) {
            drain();  // deleted: read what's left; reopen when it reappears
            close_fd();
            return;
        } else if (st.st_ino != ino_ || st.st_dev != dev_) {
            drain();  // rotated: finish the old file before switching
            xlog::info("TAIL", "rotation detected on " + path_, {{"path", path_}});
            close_fd();
            fd_ = ::open(path_.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd_ < 0) return;
            dev_ = st.st_dev;
            ino_ = st.st_ino;
            offset_ = 0;
            carry_.clear();
        } else if (st.st_size < offset_) {
            xlog::warn("TAIL", "truncation detected on " + path_, {{"path", path_}});
            offset_ = 0;
            carry_.clear();
        }
        drain();
        save_state();
    }

    void run(std::stop_token st) {
        while (!st.stop_requested()) {
            poll_once();
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        save_state();
    }

    // Offset of the last complete line delivered (what the registry stores).
    off_t committed_offset() const { return offset_ - static_cast<off_t>(carry_.size()); }

private:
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

    void drain() {
        if (fd_ < 0) return;
        char buf[65536];
        while (true) {
            ssize_t n = ::pread(fd_, buf, sizeof(buf), offset_);
            if (n <= 0) break;
            offset_ += n;
            std::size_t start = 0;
            for (std::size_t i = 0; i < static_cast<std::size_t>(n); i++) {
                if (buf[i] != '\n') continue;
                std::string line;
                line.reserve(carry_.size() + (i - start));
                line.append(carry_);
                line.append(buf + start, i - start);
                carry_.clear();
                if (!line.empty() && line.back() == '\r') line.pop_back();
                cb_(line);
                start = i + 1;
            }
            if (start < static_cast<std::size_t>(n)) {
                if (carry_.size() + (n - start) <= kMaxCarryBytes) carry_.append(buf + start, n - start);
                else carry_.clear();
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
    std::string carry_; // incomplete trailing line from the previous read
};

#endif // LOG_TAILER_H
