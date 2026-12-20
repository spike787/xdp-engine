// SPDX-License-Identifier: MIT
// host_watch.h - the break-in watch: signs on this host that an attack
// worked, as events for the rules (HOST_* in rules.yaml). What counts is in
// host_checks.h; this file watches:
//
//   processes  the kernel's process events (the proc connector, a netlink
//              socket opened as root before the privilege drop): every
//              program started, checked with its first ancestors from /proc
//   files      inotify on the web roots (scripts dropped there), on each
//              account's ~/.ssh (keys added to authorized_keys) and on the
//              cron folders (jobs added or changed)
//   sockets    /proc/net/tcp and tcp6 every few seconds: the web server's
//              account listening on a public address, or connected out to
//              an unusual port
//   modules    the kernel's uevents: a module loaded that is unsigned or
//              built outside the kernel tree (what rootkits are)
//
// Process checks that look at more than the program's name are limited to
// the web server's accounts: on a desktop, programs run from memory and
// set-user-ID helpers are everyday things.
//
// It also remembers the webshells it found, so the address that then
// requests one can be blocked (EventSink asks webshell_for()), and kills a
// process for a rule's kill step after checking it is still the same one.
#pragma once

#include <dirent.h>
#include <fcntl.h>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stop_token>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "event.h"
#include "event_time.h"
#include "host_checks.h"
#include "logger.h"

class HostWatch {
public:
    using EventCallback = std::function<void(const Event&)>;

    struct Options {
        std::vector<std::string> web_roots;  // folders whose scripts are watched
        std::vector<std::string> web_users;  // web server accounts, besides the usual ones
        std::string proc_root = "/proc";     // tests point these at a copy
        std::string root = "";               // prefix for /home, /root, /etc, /var (tests)
        int net_interval_ms = 5000;
    };

    // The usual web server accounts.
    static std::vector<std::string> default_web_users() {
        return {"www-data", "nginx", "apache", "http", "_www", "wwwrun", "lighttpd", "caddy"};
    }
    // Where web roots usually are; those that exist are watched.
    static std::vector<std::string> default_web_roots() {
        return {"/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html", "/var/lib/nginx/html"};
    }

    // Opens what needs root: the process-event socket and inotify, with the
    // watches on folders only root may read. Call before dropping privileges.
    HostWatch(Options o, EventCallback cb) : opt_(std::move(o)), cb_(std::move(cb)) {
        std::vector<std::string> users = default_web_users();
        users.insert(users.end(), opt_.web_users.begin(), opt_.web_users.end());
        for (const auto& u : users) {
            if (u.find_first_not_of("0123456789") == std::string::npos && !u.empty()) {
                web_uids_.insert(static_cast<unsigned>(std::stoul(u)));
            } else if (const passwd* pw = getpwnam(u.c_str())) {
                if (pw->pw_uid != 0) web_uids_.insert(pw->pw_uid);
            }
        }
        open_proc_events();
        open_uevents();
        inotify_fd_ = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (inotify_fd_ < 0) {
            files_note_ = std::string("inotify: ") + std::strerror(errno);
        } else {
            for (const auto& r : opt_.web_roots) {
                if (is_dir(r)) watch_tree(r, Kind::Web);
            }
            watch_ssh_and_cron();
        }
    }

    ~HostWatch() {
        if (nl_fd_ >= 0) close(nl_fd_);
        if (uevent_fd_ >= 0) close(uevent_fd_);
        if (inotify_fd_ >= 0) close(inotify_fd_);
    }

    HostWatch(const HostWatch&) = delete;
    HostWatch& operator=(const HostWatch&) = delete;

    // What is watched, for the start-up message and `engine-cli inputs`.
    std::string describe() const {
        std::ostringstream s;
        s << "processes " << (nl_fd_ >= 0 ? "yes" : "no (" + proc_note_ + ")");
        s << "; files " << (inotify_fd_ >= 0 ? std::to_string(watches_.size()) + " folders" : "no (" + files_note_ + ")");
        s << "; sockets yes; modules " << (uevent_fd_ >= 0 ? "yes" : "no (" + module_note_ + ")");
        s << "; web accounts " << web_uids_.size();
        return s.str();
    }
    bool processes_watched() const { return nl_fd_ >= 0; }
    const std::set<unsigned>& web_uids() const { return web_uids_; }

    // --- threads --------------------------------------------------------

    void run_processes(std::stop_token st) {
        if (nl_fd_ < 0) return;
        std::vector<char> buf(64 * 1024);
        while (!st.stop_requested()) {
            pollfd p{nl_fd_, POLLIN, 0};
            if (poll(&p, 1, 500) <= 0) continue;
            const ssize_t got = recv(nl_fd_, buf.data(), buf.size(), 0);
            if (got <= 0) continue;  // ENOBUFS: events were lost; carry on
            int n = static_cast<int>(got);
            for (auto* h = reinterpret_cast<nlmsghdr*>(buf.data()); NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
                if (h->nlmsg_type == NLMSG_ERROR || h->nlmsg_type == NLMSG_NOOP) continue;
                const auto* m = static_cast<const cn_msg*>(NLMSG_DATA(h));
                if (m->len < sizeof(proc_event)) continue;
                const auto* e = reinterpret_cast<const proc_event*>(m->data);
                // PROC_EVENT_EXEC and PROC_EVENT_UID (their names moved
                // between kernel headers)
                const unsigned what = static_cast<unsigned>(e->what);
                if (what == 0x00000002u) {
                    on_exec(e->event_data.exec.process_tgid);
                } else if (what == 0x00000004u) {
                    on_uid(e->event_data.id.process_tgid, e->event_data.id.r.ruid, e->event_data.id.e.euid);
                }
            }
        }
    }

    void run_files(std::stop_token st) {
        if (inotify_fd_ < 0) return;
        std::vector<char> buf(64 * 1024);
        while (!st.stop_requested()) {
            pollfd p{inotify_fd_, POLLIN, 0};
            if (poll(&p, 1, 500) <= 0) continue;
            const ssize_t n = read(inotify_fd_, buf.data(), buf.size());
            if (n <= 0) continue;
            for (ssize_t off = 0; off < n;) {
                const auto* ev = reinterpret_cast<const inotify_event*>(buf.data() + off);
                off += static_cast<ssize_t>(sizeof(inotify_event) + ev->len);
                on_file_event(*ev);
            }
        }
    }

    // Kernel uevents: "add@/module/NAME" when a module loads.
    void run_modules(std::stop_token st) {
        if (uevent_fd_ < 0) return;
        std::vector<char> buf(16 * 1024);
        while (!st.stop_requested()) {
            pollfd p{uevent_fd_, POLLIN, 0};
            if (poll(&p, 1, 500) <= 0) continue;
            const ssize_t n = recv(uevent_fd_, buf.data(), buf.size() - 1, 0);
            if (n <= 0) continue;
            buf[static_cast<std::size_t>(n)] = '\0';
            const std::string head(buf.data());
            if (head.rfind("add@/module/", 0) == 0) on_module(head.substr(12));
        }
    }

    void run_sockets(std::stop_token st) {
        while (!st.stop_requested()) {
            check_sockets();
            for (int i = 0; i < opt_.net_interval_ms / 100 && !st.stop_requested(); i++) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }

    // --- used by the rest of the engine ----------------------------------

    // The webshell file a request path leads to, if it is one found here
    // ("/wp-content/uploads/x.php" for /var/www/html/wp-content/uploads/x.php).
    std::string webshell_for(const std::string& path) const {
        std::lock_guard<std::mutex> lock(shells_mutex_);
        if (shells_.empty() || path.size() < 2 || path[0] != '/') return "";
        for (const auto& f : shells_) {
            if (f.size() >= path.size() && f.compare(f.size() - path.size(), path.size(), path) == 0) return f;
        }
        return "";
    }
    bool any_webshells() const {
        std::lock_guard<std::mutex> lock(shells_mutex_);
        return !shells_.empty();
    }

    // Kills `pid` if it is still the process an event named (same start
    // time), not root, not this program. Returns what happened.
    static std::string kill_process(int pid, uint64_t start, const std::string& proc_root = "/proc") {
        if (pid <= 1 || pid == getpid()) return "refused: not a process to kill";
        uint64_t now_start = 0;
        unsigned uid = 0;
        if (!read_start(proc_root, pid, now_start) || !read_uid_ppid(proc_root, pid, uid, nullptr)) {
            return "skipped: process " + std::to_string(pid) + " already gone";
        }
        if (start && now_start != start) return "skipped: process " + std::to_string(pid) + " already gone";
        if (uid == 0) return "refused: process " + std::to_string(pid) + " runs as root";
        if (::kill(pid, SIGKILL) != 0) return "failed: kill " + std::to_string(pid) + ": " + std::strerror(errno);
        return "killed " + std::to_string(pid);
    }

    // One program start, as the process-event thread sees it (tests).
    void on_exec(int pid) {
        hostcheck::Proc p;
        if (!read_proc(pid, p)) return;
        uint64_t start = 0;
        read_start(opt_.proc_root, pid, start);
        if (hostcheck::is_miner(p.comm, p.cmdline)) {
            emit("host_miner", "", user_name(p.uid), "a miner started: " + shown(p), pid, start, 5);
            return;
        }
        // A web account's program run from memory: fileless malware.
        if (web_uids_.count(p.uid) && hostcheck::ran_from_memory(p.comm)) {
            emit("host_memfd_exec", "", user_name(p.uid), "a program run from memory: " + shown(p), pid, start, 5);
        }
        // Root by way of a web account: a web account ran a set-user-ID
        // program (sudo, su, pkexec), or a web account's process started
        // one that runs as root (a kernel exploit's shell).
        unsigned ruid = 0, euid = 0;
        if (read_uids(opt_.proc_root, pid, ruid, euid) && euid == 0 && !hostcheck::harmless_setuid_helper(p.comm)) {
            const unsigned ppid = parent_of(pid);
            unsigned pruid = 0, peuid = 0;
            const bool web_parent = ppid > 1 && read_uids(opt_.proc_root, static_cast<int>(ppid), pruid, peuid) &&
                                    web_uids_.count(pruid);
            if (web_uids_.count(ruid) || web_parent) {
                const unsigned web = web_uids_.count(ruid) ? ruid : pruid;
                web_root(pid, start, web, shown(p) + (web_uids_.count(ruid) ? "" : ", started by a process of " +
                                                                                      user_name(pruid)));
            }
        }
        if (!hostcheck::is_attacker_tool(p.comm) || !web_uids_.count(p.uid)) return;
        std::vector<hostcheck::Proc> ancestors;
        unsigned ppid = parent_of(pid);
        for (int i = 0; i < 4 && ppid > 1; i++) {
            hostcheck::Proc a;
            if (!read_proc(static_cast<int>(ppid), a)) break;
            ancestors.push_back(a);
            ppid = parent_of(static_cast<int>(ppid));
        }
        if (auto server = hostcheck::web_shell(p, ancestors, web_uids_)) {
            emit("host_web_shell", "", user_name(p.uid), *server + " started " + shown(p), pid, start, 5);
        }
    }

    // A process changed its user IDs (setuid and the like), as the
    // process-event thread sees it (tests).
    void on_uid(int pid, unsigned ruid, unsigned euid) {
        if (euid != 0 || !web_uids_.count(ruid)) return;
        hostcheck::Proc p;
        if (!read_proc(pid, p) || hostcheck::harmless_setuid_helper(p.comm)) return;
        uint64_t start = 0;
        read_start(opt_.proc_root, pid, start);
        web_root(pid, start, ruid, shown(p) + " switched to root");
    }

    // A module loaded (from the uevent thread; tests). Its taint letters
    // say whether it is unsigned or from outside the kernel tree.
    void on_module(const std::string& name) {
        if (name.empty() || name.find('/') != std::string::npos) return;
        std::ifstream in(opt_.root + "/sys/module/" + name + "/taint");
        std::string taint;
        std::getline(in, taint);
        const std::string what = hostcheck::module_taint(taint);
        if (what.empty()) return;
        emit("host_kernel_module", "", "root", "kernel module " + name + " loaded (" + what + ")", 0, 0, 4);
    }

    // One file written, as the inotify thread sees it (tests).
    void on_file(const std::string& path, bool created_dir) {
        auto it = std::find_if(trees_.begin(), trees_.end(), [&](const auto& t) {
            return path.compare(0, t.first.size(), t.first) == 0;
        });
        if (it == trees_.end()) return;
        if (created_dir) {
            watch_tree(path, it->second);
            if (it->second == Kind::Web) scan_scripts(path);  // written before the watch was there
            return;
        }
        if (it->second == Kind::Web) check_script(path);
        else if (it->second == Kind::Ssh) check_keys(path);
        else check_cron(path);
    }

    // Listening ports are compared with what the web accounts already had
    // when the watch started (an app server on port 8000 is not news);
    // connections out are reported once each, including ones already open.
    void check_sockets() {
        std::unordered_set<unsigned long> now_seen;
        for (const char* f : {"/net/tcp", "/net/tcp6"}) {
            std::ifstream in(opt_.proc_root + f);
            if (!in) continue;
            std::stringstream ss;
            ss << in.rdbuf();
            for (const auto& s : hostcheck::parse_proc_net(ss.str())) {
                if (!web_uids_.count(s.uid)) continue;
                if (s.state == 10) {
                    const bool any = s.local == "0.0.0.0" || s.local == "::";
                    if (!any && hostcheck::is_local_address(s.local)) continue;
                    if (!known_listen_.insert({s.uid, s.local_port}).second || first_scan_) continue;
                    emit("host_web_listen", "", user_name(s.uid),
                         (any ? "listening on every address" : "listening on " + s.local) + ", port " +
                             std::to_string(s.local_port),
                         0, 0, 5);
                } else if (s.state == 1 && !hostcheck::is_local_address(s.remote) &&
                           !hostcheck::usual_outbound_port(s.remote_port)) {
                    now_seen.insert(s.inode);
                    if (seen_sockets_.count(s.inode)) continue;
                    emit("host_web_outbound", s.remote, user_name(s.uid),
                         "connected to " + s.remote + " port " + std::to_string(s.remote_port), 0, 0, 4);
                }
            }
        }
        seen_sockets_ = std::move(now_seen);
        first_scan_ = false;
    }

private:
    enum class Kind { Web, Ssh, Cron };

    void open_proc_events() {
        nl_fd_ = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
        if (nl_fd_ < 0) {
            proc_note_ = std::string("netlink: ") + std::strerror(errno);
            return;
        }
        int size = 4 << 20;
        setsockopt(nl_fd_, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof size);
        sockaddr_nl a{};
        a.nl_family = AF_NETLINK;
        a.nl_groups = CN_IDX_PROC;
        a.nl_pid = 0;
        // netlink header, connector header, then the "listen" operation.
        alignas(nlmsghdr) char req[NLMSG_SPACE(sizeof(cn_msg) + sizeof(proc_cn_mcast_op))] = {};
        auto* h = reinterpret_cast<nlmsghdr*>(req);
        h->nlmsg_len = NLMSG_LENGTH(sizeof(cn_msg) + sizeof(proc_cn_mcast_op));
        h->nlmsg_type = NLMSG_DONE;
        h->nlmsg_pid = static_cast<__u32>(getpid());
        auto* m = static_cast<cn_msg*>(NLMSG_DATA(h));
        m->id.idx = CN_IDX_PROC;
        m->id.val = CN_VAL_PROC;
        m->len = sizeof(proc_cn_mcast_op);
        const proc_cn_mcast_op op = PROC_CN_MCAST_LISTEN;
        std::memcpy(m->data, &op, sizeof op);
        if (bind(nl_fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || send(nl_fd_, h, h->nlmsg_len, 0) < 0) {
            proc_note_ = std::string("process events: ") + std::strerror(errno) + " (needs root at start)";
            close(nl_fd_);
            nl_fd_ = -1;
        }
    }

    static bool is_dir(const std::string& p) {
        struct stat st{};
        return lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    }

    static constexpr std::size_t kMaxWatches = 50000;

    void add_watch(const std::string& dir, Kind kind) {
        if (watches_.size() >= kMaxWatches) {
            if (!warned_full_) xlog::warn("HOST", "watching the most folders it will (" + std::to_string(kMaxWatches) + "); more are not watched");
            warned_full_ = true;
            return;
        }
        const int wd = inotify_add_watch(inotify_fd_, dir.c_str(),
                                         IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ONLYDIR | IN_DONT_FOLLOW);
        if (wd < 0) return;
        watches_[wd] = dir;
        if (std::none_of(trees_.begin(), trees_.end(), [&](const auto& t) { return dir.compare(0, t.first.size(), t.first) == 0; })) {
            trees_.emplace_back(dir, kind);
        }
    }

    // A folder and everything under it (not through symlinks).
    void watch_tree(const std::string& root, Kind kind) {
        std::vector<std::string> todo{root};
        while (!todo.empty() && watches_.size() < kMaxWatches) {
            const std::string d = todo.back();
            todo.pop_back();
            add_watch(d, kind);
            DIR* dir = opendir(d.c_str());
            if (!dir) continue;
            while (dirent* e = readdir(dir)) {
                const std::string n = e->d_name;
                if (n == "." || n == "..") continue;
                const std::string full = d + "/" + n;
                if (e->d_type == DT_DIR || (e->d_type == DT_UNKNOWN && is_dir(full))) todo.push_back(full);
            }
            closedir(dir);
        }
    }

    void watch_ssh_and_cron() {
        std::vector<std::string> homes{opt_.root + "/root"};
        if (DIR* d = opendir((opt_.root + "/home").c_str())) {
            while (dirent* e = readdir(d)) {
                const std::string n = e->d_name;
                if (n != "." && n != "..") homes.push_back(opt_.root + "/home/" + n);
            }
            closedir(d);
        }
        for (const auto& h : homes) {
            const std::string ssh = h + "/.ssh";
            if (is_dir(ssh)) {
                add_watch(ssh, Kind::Ssh);
                for (const char* f : {"/authorized_keys", "/authorized_keys2"}) remember_keys(ssh + f);
            }
        }
        for (const char* c : {"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
                              "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs"}) {
            if (is_dir(opt_.root + c)) add_watch(opt_.root + c, Kind::Cron);
        }
        crontab_file_ = opt_.root + "/etc/crontab";
        if (is_dir(opt_.root + "/etc")) {
            const int wd = inotify_add_watch(inotify_fd_, (opt_.root + "/etc").c_str(), IN_CLOSE_WRITE | IN_MOVED_TO);
            if (wd >= 0) etc_wd_ = wd;
        }
    }

    void on_file_event(const inotify_event& ev) {
        if (ev.len == 0) return;
        const std::string name = ev.name;
        if (ev.wd == etc_wd_) {
            if (name == "crontab") check_cron(crontab_file_);
            return;
        }
        auto w = watches_.find(ev.wd);
        if (w == watches_.end()) return;
        const bool dir = ev.mask & IN_ISDIR;
        // A new file is checked once it is written (IN_CLOSE_WRITE), a
        // moved-in one when it arrives; a new folder is watched at once.
        if ((ev.mask & IN_CREATE) && !dir) return;
        if (dir && !(ev.mask & (IN_CREATE | IN_MOVED_TO))) return;
        on_file(w->second + "/" + name, dir);
    }

    void scan_scripts(const std::string& dir) {
        DIR* d = opendir(dir.c_str());
        if (!d) return;
        while (dirent* e = readdir(d)) {
            const std::string full = dir + "/" + e->d_name;
            if (e->d_type == DT_REG && hostcheck::is_script(full)) check_script(full);
        }
        closedir(d);
    }

    // The path under the web root it is in ("/wp-content/uploads/a.php").
    std::string under_root(const std::string& path) const {
        for (const auto& r : opt_.web_roots) {
            if (path.size() > r.size() && path.compare(0, r.size(), r) == 0 && path[r.size()] == '/') {
                return path.substr(r.size());
            }
        }
        return path;
    }

    static std::string read_head(const std::string& path, std::size_t max) {
        std::ifstream in(path, std::ios::binary);
        std::string s(max, '\0');
        in.read(s.data(), static_cast<std::streamsize>(max));
        s.resize(static_cast<std::size_t>(in.gcount()));
        return s;
    }

    void check_script(const std::string& path) {
        if (!hostcheck::is_script(path)) return;
        struct stat st{};
        if (lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return;
        const std::string content = read_head(path, 512 * 1024);
        std::string why = hostcheck::webshell_code(content);
        if (why.empty() && hostcheck::in_upload_folder(under_root(path)) && !hostcheck::does_nothing(content)) {
            why = "a script in an uploads folder";
        }
        if (why.empty()) return;
        {
            std::lock_guard<std::mutex> lock(shells_mutex_);
            if (!shells_.insert(path).second && reported_mtime_[path] == st.st_mtime) return;
            reported_mtime_[path] = st.st_mtime;
            if (shells_.size() > 1000) shells_.erase(shells_.begin());
        }
        emit("host_webshell_file", "", user_name(st.st_uid), path + " (" + why + ")", 0, 0, 5);
    }

    // authorized_keys: report the keys added since last seen.
    // nullopt: the file exists but can't be read (the engine gave up the
    // right to read other accounts' files).
    static std::optional<std::set<std::string>> key_blobs(const std::string& path) {
        std::set<std::string> keys;
        std::ifstream in(path);
        if (!in) {
            if (errno == ENOENT) return keys;
            return std::nullopt;
        }
        std::string line;
        while (std::getline(in, line)) {
            std::istringstream w(line);
            std::string tok;
            while (w >> tok) {
                if (tok.size() > 60 && tok.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") == std::string::npos) {
                    keys.insert(tok);
                    break;
                }
            }
        }
        return keys;
    }
    void remember_keys(const std::string& path) { keys_[path] = key_blobs(path).value_or(std::set<std::string>{}); }

    void check_keys(const std::string& path) {
        const auto slash = path.rfind('/');
        const std::string name = path.substr(slash + 1);
        if (name != "authorized_keys" && name != "authorized_keys2") return;
        // The account is the one whose home this is (/home/NAME, /root).
        const std::string home = path.substr(0, path.rfind("/.ssh/"));
        const std::string owner = home.substr(home.rfind('/') + 1);
        const auto now = key_blobs(path);
        if (!now) {
            emit("host_ssh_key", "", owner, path + " changed (the engine may not read it to count the keys)", 0, 0, 4);
            return;
        }
        auto& before = keys_[path];
        std::size_t added = 0;
        for (const auto& k : *now) added += before.count(k) ? 0 : 1;
        before = *now;
        if (added == 0) return;
        emit("host_ssh_key", "", owner, std::to_string(added) + " key(s) added to " + path, 0, 0, 4);
    }

    void check_cron(const std::string& path) {
        const auto slash = path.rfind('/');
        const std::string name = path.substr(slash + 1);
        if (name.empty() || name[0] == '.' || name.find('~') != std::string::npos ||
            name.rfind("tmp.", 0) == 0 || name.find(".swp") != std::string::npos) {
            return;
        }
        // A user's own crontab is named after them (spool folders, which
        // the engine may not be allowed to look into after start: the name
        // is enough).
        const bool spool = path.find("/var/spool/cron") != std::string::npos;
        struct stat st{};
        const bool seen = lstat(path.c_str(), &st) == 0;
        if (seen && !S_ISREG(st.st_mode)) return;
        if (!seen && (!spool || errno == ENOENT)) return;
        const passwd* pw = spool ? getpwnam(name.c_str()) : nullptr;
        const std::string who = spool ? name : user_name(st.st_uid);
        const bool web = (pw && web_uids_.count(pw->pw_uid)) || (seen && !spool && web_uids_.count(st.st_uid));
        emit(web ? "host_web_cron" : "host_cron", "", who, "cron job written: " + path, 0, 0, web ? 5 : 3);
    }

    void open_uevents() {
        uevent_fd_ = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
        if (uevent_fd_ < 0) {
            module_note_ = std::string("uevents: ") + std::strerror(errno);
            return;
        }
        sockaddr_nl a{};
        a.nl_family = AF_NETLINK;
        a.nl_groups = 1;  // the kernel's own uevents, not udev's
        if (bind(uevent_fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
            module_note_ = std::string("uevents: ") + std::strerror(errno);
            close(uevent_fd_);
            uevent_fd_ = -1;
        }
    }

    // Once per process: the web account, and what happened.
    void web_root(int pid, uint64_t start, unsigned web_uid, const std::string& what) {
        if (!rooted_.insert({pid, start}).second) return;
        if (rooted_.size() > 4096) rooted_.clear();
        emit("host_web_root", "", user_name(web_uid), "root by way of " + user_name(web_uid) + ": " + what, pid, start,
             5);
    }

    // --- /proc ------------------------------------------------------------

    // Real and effective user IDs (the first two numbers of Uid:).
    static bool read_uids(const std::string& root, int pid, unsigned& ruid, unsigned& euid) {
        std::ifstream in(root + "/" + std::to_string(pid) + "/status");
        std::string line;
        while (std::getline(in, line)) {
            if (line.rfind("Uid:", 0) != 0) continue;
            std::istringstream w(line.substr(4));
            return static_cast<bool>(w >> ruid >> euid);
        }
        return false;
    }

    static bool read_uid_ppid(const std::string& root, int pid, unsigned& uid, unsigned* ppid) {
        std::ifstream in(root + "/" + std::to_string(pid) + "/status");
        if (!in) return false;
        std::string line;
        bool got_uid = false;
        while (std::getline(in, line)) {
            if (line.rfind("Uid:", 0) == 0) {
                uid = static_cast<unsigned>(std::strtoul(line.c_str() + 4, nullptr, 10));
                got_uid = true;
            } else if (ppid && line.rfind("PPid:", 0) == 0) {
                *ppid = static_cast<unsigned>(std::strtoul(line.c_str() + 5, nullptr, 10));
            }
        }
        return got_uid;
    }

    // Field 22 of /proc/PID/stat, after the ")" that ends the name.
    static bool read_start(const std::string& root, int pid, uint64_t& start) {
        std::ifstream in(root + "/" + std::to_string(pid) + "/stat");
        std::string s;
        if (!std::getline(in, s)) return false;
        const auto close = s.rfind(')');
        if (close == std::string::npos) return false;
        std::istringstream w(s.substr(close + 2));
        std::string f;
        for (int i = 3; i <= 22 && (w >> f); i++) {
            if (i == 22) {
                start = std::strtoull(f.c_str(), nullptr, 10);
                return true;
            }
        }
        return false;
    }

    bool read_proc(int pid, hostcheck::Proc& p) const {
        const std::string base = opt_.proc_root + "/" + std::to_string(pid);
        std::ifstream c(base + "/comm");
        if (!std::getline(c, p.comm)) return false;
        p.pid = pid;
        if (!read_uid_ppid(opt_.proc_root, pid, p.uid, nullptr)) return false;
        std::string cmd = read_head(base + "/cmdline", 512);
        for (char& ch : cmd) {
            if (ch == '\0') ch = ' ';
            else if (static_cast<unsigned char>(ch) < 0x20) ch = '?';
        }
        while (!cmd.empty() && cmd.back() == ' ') cmd.pop_back();
        p.cmdline = cmd.empty() ? p.comm : cmd;
        return true;
    }

    unsigned parent_of(int pid) const {
        unsigned uid = 0, ppid = 0;
        read_uid_ppid(opt_.proc_root, pid, uid, &ppid);
        return ppid;
    }

    static std::string shown(const hostcheck::Proc& p) {
        std::string c = p.cmdline;
        if (c.size() > 160) c = c.substr(0, 157) + "...";
        return c + " (pid " + std::to_string(p.pid) + ")";
    }

    static std::string user_name(unsigned uid) {
        if (const passwd* pw = getpwuid(uid)) return pw->pw_name;
        return std::to_string(uid);
    }

    void emit(const std::string& type, const std::string& ip, const std::string& user, const std::string& detail,
              int pid, uint64_t start, int severity) {
        Event e;
        e.event_time_ms = evtime::now_ms();
        e.ts_iso = evtime::to_iso(e.event_time_ms);
        e.source = "host";
        e.type = type;
        e.src_ip = ip;
        e.user = user.empty() ? "?" : user;
        e.detail = detail;
        e.severity = severity;
        e.pid = pid;
        e.pid_start = start;
        if (cb_) cb_(e);
    }

    Options opt_;
    EventCallback cb_;
    std::set<unsigned> web_uids_;
    int nl_fd_ = -1, inotify_fd_ = -1, etc_wd_ = -1, uevent_fd_ = -1;
    std::string proc_note_, files_note_, crontab_file_, module_note_;
    std::set<std::pair<int, uint64_t>> rooted_;
    std::unordered_map<int, std::string> watches_;
    std::vector<std::pair<std::string, Kind>> trees_;
    bool warned_full_ = false;
    std::map<std::string, std::set<std::string>> keys_;
    std::unordered_set<unsigned long> seen_sockets_;
    std::set<std::pair<unsigned, unsigned>> known_listen_;
    bool first_scan_ = true;
    mutable std::mutex shells_mutex_;
    std::set<std::string> shells_;
    std::map<std::string, time_t> reported_mtime_;
};
