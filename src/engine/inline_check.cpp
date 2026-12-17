// SPDX-License-Identifier: MIT
#include "inline_check.h"

#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>

#include "addr_prefix.h"
#include "engine_log.h"
#include "http_request.h"

namespace inlinecheck {

Rules rules_for(const RuleEngine& engine, const std::unordered_map<std::string, std::vector<std::string>>& playbooks) {
    Rules out;
    for (const auto& r : engine.get_rules()) {
        if (r.type != "threshold" || r.match_type.rfind("http_", 0) != 0 || !r.sum_score) continue;
        if (r.group_by != "src_ip" || !r.distinct.empty() || !r.detail_contains.empty() || !r.status.empty() ||
            !r.ratio_of.empty() || r.simulate || r.requires_approval) {
            continue;
        }
        if (r.threshold == 0 || r.threshold > static_cast<std::size_t>(httpscore::kStrong)) continue;
        auto pb = playbooks.find(r.name);
        if (pb == playbooks.end() || std::find(pb->second.begin(), pb->second.end(), "block") == pb->second.end()) {
            continue;
        }
        out.rules.push_back({r.name, r.match_type, static_cast<int>(r.threshold)});
    }
    return out;
}

Verdict judge(const Rules& rules, const HttpClassifier& classifier, const std::string& method,
              const std::string& target, const std::string& user_agent, const std::string& referer) {
    Verdict v;
    if (rules.rules.empty()) return v;
    const auto findings = classifier.classify(make_http_request(method, target, 0, user_agent, referer));
    for (const auto& rule : rules.rules) {
        int sum = 0;
        const HttpFinding* first = nullptr;
        for (const auto& f : findings) {
            if (f.type != rule.match_type) continue;
            sum += f.score;
            if (!first) first = &f;
        }
        // As the rules count it: one request is worth at most kStrong.
        if (first && std::min(sum, httpscore::kStrong) >= rule.threshold) {
            v.deny = true;
            v.rule = rule.name;
            v.detail = first->where + (first->detail.empty() ? "" : ": " + first->detail);
            if (v.detail.size() > 120) v.detail.resize(120);
            return v;
        }
    }
    return v;
}

int open_socket(const std::string& path, std::string& err) {
    sockaddr_un addr{};
    if (path.empty() || path.size() >= sizeof addr.sun_path) {
        err = "socket path too long";
        return -1;
    }
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        err = std::strerror(errno);
        return -1;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size());
    unlink(path.c_str());  // a socket left by an engine that didn't stop cleanly
    const mode_t old = umask(0);
    const int bound = bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    umask(old);
    if (bound != 0 || chmod(path.c_str(), 0666) != 0 || listen(fd, 128) != 0) {
        err = path + ": " + std::strerror(errno);
        close(fd);
        return -1;
    }
    return fd;
}

std::string default_path(const std::string& control_socket) {
    std::string p = control_socket;
    if (p.size() > 5 && p.compare(p.size() - 5, 5, ".sock") == 0) p.resize(p.size() - 5);
    return p + "-inline.sock";
}

std::string context_with_type(const std::string& context, const std::string& type) {
    std::string c = context;
    while (!c.empty() && c.back() == '\0') c.pop_back();
    const auto a = c.find(':');
    const auto b = a == std::string::npos ? a : c.find(':', a + 1);
    const auto t = b == std::string::npos ? b : c.find(':', b + 1);
    if (t == std::string::npos) return "";
    return c.substr(0, b + 1) + type + c.substr(t);
}

std::string label_for_nginx(const std::string& path) {
    if (access("/sys/fs/selinux/enforce", F_OK) != 0) return "";
    char buf[256]{};
    const ssize_t n = getxattr(path.c_str(), "security.selinux", buf, sizeof buf - 1);
    if (n <= 0) return std::string("SELinux: cannot read the socket's label: ") + std::strerror(errno);
    const std::string want = context_with_type(std::string(buf, static_cast<std::size_t>(n)), "httpd_var_run_t");
    if (want.empty()) return "SELinux: unexpected label " + std::string(buf);
    if (setxattr(path.c_str(), "security.selinux", want.c_str(), want.size() + 1, 0) != 0) {
        return "SELinux: cannot label the socket " + want + ": " + std::strerror(errno);
    }
    return "labelled httpd_var_run_t for nginx";
}

bool parse_question(const std::string& head, Question& q, bool& keep_alive) {
    std::size_t eol = head.find("\r\n");
    if (eol == std::string::npos) return false;
    const std::string request_line = head.substr(0, eol);
    if (request_line.find(' ') == std::string::npos) return false;
    keep_alive = request_line.size() >= 8 && request_line.compare(request_line.size() - 8, 8, "HTTP/1.1") == 0;
    std::size_t pos = eol + 2;
    while (pos < head.size()) {
        eol = head.find("\r\n", pos);
        if (eol == std::string::npos) eol = head.size();
        if (eol == pos) break;
        const std::string line = head.substr(pos, eol - pos);
        pos = eol + 2;
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::size_t vs = colon + 1;
        while (vs < line.size() && (line[vs] == ' ' || line[vs] == '\t')) vs++;
        std::string value = line.substr(vs);
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.pop_back();
        if (name == "x-original-uri") {
            q.target = std::move(value);
            q.has_target = true;
        } else if (name == "x-original-method") {
            q.method = std::move(value);
        } else if (name == "x-real-ip") {
            q.client = std::move(value);
        } else if (name == "user-agent") {
            q.user_agent = std::move(value);
        } else if (name == "referer") {
            q.referer = std::move(value);
        } else if (name == "connection") {
            for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (value == "close") keep_alive = false;
            else if (value == "keep-alive") keep_alive = true;
        }
    }
    return true;
}

Server::Server(int listen_fd, std::shared_ptr<const Rules> rules, ClassifierFn classifier, BlockList& blocks,
               const std::atomic<bool>& enforce)
    : listen_fd_(listen_fd),
      wake_fd_(eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)),
      rules_(std::move(rules)),
      classifier_(std::move(classifier)),
      blocks_(blocks),
      enforce_(enforce) {
    thread_ = std::jthread{[this](std::stop_token st) { run(st); }};
}

Server::~Server() {
    thread_.request_stop();
    const std::uint64_t one = 1;
    if (wake_fd_ >= 0) [[maybe_unused]] const ssize_t n = write(wake_fd_, &one, sizeof one);
    if (thread_.joinable()) thread_.join();
    if (wake_fd_ >= 0) close(wake_fd_);
    close(listen_fd_);
}

void Server::set_rules(std::shared_ptr<const Rules> rules) {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    rules_ = std::move(rules);
}

void Server::log_denial(const std::string& what) {
    // At most 20 lines a second: an attack run can be thousands of requests,
    // all counted in the metrics.
    std::lock_guard<std::mutex> lock(log_mutex_);
    const std::int64_t now = static_cast<std::int64_t>(time(nullptr));
    if (now != log_second_) {
        log_second_ = now;
        logged_this_second_ = 0;
    }
    if (logged_this_second_++ < 20) print_log("[WEB]", what, "\x1b[31m");
}

int Server::answer(const Question& q) {
    const auto t0 = std::chrono::steady_clock::now();
    int status = 204;
    const auto client = addrpfx::canonical_addr(q.client);
    std::string why;
    if (!q.has_target || (client && blocks_.allowlist_overlap(*client))) {
        status = 204;  // nothing to judge, or an allow-listed client
    } else if (client && blocks_.blocked_in_kernel(*client)) {
        status = 403;
        why = "the address is blocked";
    } else {
        std::shared_ptr<const Rules> rules;
        {
            std::lock_guard<std::mutex> lock(rules_mutex_);
            rules = rules_;
        }
        const auto classifier = classifier_();
        if (rules && classifier) {
            const Verdict v = judge(*rules, *classifier, q.method, q.target, q.user_agent, q.referer);
            if (v.deny) {
                status = 403;
                why = v.rule + ", " + v.detail;
            }
        }
    }
    if (status == 403 && !enforce_.load()) {
        would_deny_.fetch_add(1, std::memory_order_relaxed);
        log_denial("would refuse " + (client ? *client : std::string("?")) + " " + q.method + " " +
                   q.target.substr(0, 100) + " (" + why + "; detect mode)");
        status = 204;
    } else if (status == 403) {
        denied_.fetch_add(1, std::memory_order_relaxed);
        log_denial("refused " + (client ? *client : std::string("?")) + " " + q.method + " " + q.target.substr(0, 100) +
                   " before it reached the app (" + why + ")");
    } else {
        allowed_.fetch_add(1, std::memory_order_relaxed);
    }
    decide_ns_.fetch_add(static_cast<std::uint64_t>(
                             std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0)
                                 .count()),
                         std::memory_order_relaxed);
    return status;
}

void Server::run(std::stop_token st) {
    struct Conn {
        int fd;
        std::string buf;
    };
    constexpr std::size_t kMaxConns = 1024;
    constexpr std::size_t kMaxHead = 64 * 1024;  // nginx's own limit on a request head is about this
    std::vector<Conn> conns;
    std::vector<pollfd> fds;
    char chunk[16384];
    while (!st.stop_requested()) {
        fds.clear();
        fds.push_back({listen_fd_, POLLIN, 0});
        fds.push_back({wake_fd_, POLLIN, 0});
        for (const auto& c : conns) fds.push_back({c.fd, POLLIN, 0});
        if (poll(fds.data(), fds.size(), 1000) <= 0) continue;
        const std::size_t polled = conns.size();  // accepted below are polled next time round
        if (fds[0].revents & POLLIN) {
            for (;;) {
                const int c = accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (c < 0) break;
                if (conns.size() >= kMaxConns) {
                    close(c);  // nginx gets an error and lets the request through
                    continue;
                }
                conns.push_back({c, {}});
            }
        }
        std::vector<std::size_t> gone;
        for (std::size_t i = 0; i < polled; i++) {
            const short ev = fds[i + 2].revents;
            if (!ev) continue;
            Conn& c = conns[i];
            const ssize_t n = recv(c.fd, chunk, sizeof chunk, 0);
            if (n <= 0) {
                if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
                gone.push_back(i);
                continue;
            }
            c.buf.append(chunk, static_cast<std::size_t>(n));
            bool close_it = false;
            std::size_t end;
            while ((end = c.buf.find("\r\n\r\n")) != std::string::npos) {
                Question q;
                bool keep_alive = false;
                const bool ok = parse_question(c.buf.substr(0, end + 2), q, keep_alive);
                c.buf.erase(0, end + 4);
                const int status = ok ? answer(q) : 400;
                const char* reply = status == 204 ? "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n"
                                    : status == 403 ? "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n"
                                                    : "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n";
                std::string out = reply;
                out += keep_alive && ok ? "\r\n" : "Connection: close\r\n\r\n";
                if (send(c.fd, out.data(), out.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(out.size()) || !keep_alive ||
                    !ok) {
                    close_it = true;
                    break;
                }
            }
            if (close_it || c.buf.size() > kMaxHead) gone.push_back(i);
        }
        for (auto it = gone.rbegin(); it != gone.rend(); ++it) {
            close(conns[*it].fd);
            conns.erase(conns.begin() + static_cast<std::ptrdiff_t>(*it));
        }
        if (fds[1].revents & POLLIN) {
            std::uint64_t v;
            [[maybe_unused]] const ssize_t got = read(wake_fd_, &v, sizeof v);
        }
    }
    for (const auto& c : conns) close(c.fd);
}

}  // namespace inlinecheck
