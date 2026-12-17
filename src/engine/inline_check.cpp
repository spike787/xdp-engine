// SPDX-License-Identifier: MIT
#include "inline_check.h"

#include "event_time.h"

#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <pwd.h>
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
    if (rules.rules.empty()) return {};
    return judge(rules, classifier.classify(make_http_request(method, target, 0, user_agent, referer)));
}

Verdict judge(const Rules& rules, const std::vector<HttpFinding>& findings) {
    Verdict v;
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
    const auto sp = request_line.find(' ');
    if (sp == std::string::npos) return false;
    q.mirror = request_line.compare(sp + 1, 7, "/mirror") == 0;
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
        } else if (name == "x-original-host") {
            q.host = std::move(value);
        } else if (name == "x-request-id") {
            q.request_id = std::move(value);
        } else if (name == "connection") {
            for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (value == "close") keep_alive = false;
            else if (value == "keep-alive") keep_alive = true;
        } else if (name == "content-length") {
            q.content_length = 0;
            for (char ch : value) {
                if (ch < '0' || ch > '9' || q.content_length > (std::size_t{1} << 40)) break;
                q.content_length = q.content_length * 10 + static_cast<std::size_t>(ch - '0');
            }
        } else if (name == "content-type") {
            q.content_type = value;
            q.headers.emplace_back(std::move(name), q.content_type);
        } else if (name == "host" || name == "authorization" || name == "proxy-authorization") {
            // Host is nginx's own (the socket); credentials are never looked at.
        } else if (q.headers.size() < 100) {
            q.headers.emplace_back(std::move(name), std::move(value));
        }
    }
    return true;
}

bool Server::Seen::first(const std::string& id) {
    if (id.empty()) return true;  // an older snippet: no id to go by
    if (!ids.insert(id).second) return false;
    order.push_back(id);
    if (order.size() > 4096) {
        ids.erase(order.front());
        order.pop_front();
    }
    return true;
}

HttpRequest request_of(const Question& q) {
    HttpRequest r = make_http_request(q.method, q.target, 0, q.user_agent, q.referer);
    if (q.mirror) {
        // The body only: the auth_request half checked the headers and
        // cookies, and the access log the path and query.
        r.skip_url = true;
        add_body(r, q.content_type, q.body);
    } else {
        add_headers(r, q.headers);
    }
    r.host = q.host.substr(0, q.host.find(':'));
    for (auto& c : r.host) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return r;
}

Server::Server(int listen_fd, std::shared_ptr<const Rules> rules, ClassifierFn classifier, BlockList& blocks,
               const std::atomic<bool>& enforce, std::function<void(const Event&)> on_event,
               const std::vector<std::string>& trusted_users)
    : listen_fd_(listen_fd),
      wake_fd_(eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)),
      rules_(std::move(rules)),
      classifier_(std::move(classifier)),
      blocks_(blocks),
      enforce_(enforce),
      on_event_(std::move(on_event)) {
    trusted_uids_.push_back(0);
    std::vector<std::string> names = {"nginx", "www-data", "http", "apache", "_www"};
    names.insert(names.end(), trusted_users.begin(), trusted_users.end());
    for (const auto& n : names) {
        if (const passwd* pw = getpwnam(n.c_str())) trusted_uids_.push_back(pw->pw_uid);
        else if (!n.empty() && std::all_of(n.begin(), n.end(), ::isdigit)) {
            trusted_uids_.push_back(static_cast<uid_t>(std::stoul(n)));
        }
    }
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
    // Findings a log line can't show become events for the rules: from the
    // headers and cookies here, from the body in the mirror copy.
    auto report = [&](const HttpRequest& req, const std::vector<HttpFinding>& findings) {
        if (!on_event_ || !client || !q.trusted_peer) return;
        {
            std::lock_guard<std::mutex> lock(seen_mutex_);
            if (!(q.mirror ? seen_mirror_ : seen_check_).first(q.request_id)) return;
        }
        const std::int64_t now = evtime::now_ms();
        for (const auto& f : findings) {
            if (!q.mirror && f.where.rfind("cookie ", 0) != 0 && f.where.rfind("header ", 0) != 0 &&
                f.where != "transfer-encoding") {
                continue;  // the access log line reports these
            }
            Event e;
            e.event_time_ms = now;
            e.ts_iso = evtime::to_iso(now);
            e.source = "inline";
            e.type = f.type;
            e.src_ip = *client;
            e.score = f.score;
            e.detail = f.where + (f.detail.empty() ? "" : ": " + f.detail);
            if (e.detail.size() > 200) e.detail.resize(200);
            e.target = req.path;
            on_event_(e);
        }
    };
    if (!q.has_target || (client && blocks_.allowlist_overlap(*client))) {
        status = 204;  // nothing to judge, or an allow-listed client
    } else if (q.mirror) {
        if (!q.trusted_peer) return 204;  // nothing it may report, nothing to answer
        {
            std::lock_guard<std::mutex> lock(seen_mutex_);
            if (seen_mirror_.ids.count(q.request_id)) return 204;  // read already, before a redirect
        }
        if (const auto classifier = classifier_()) {
            bodies_.fetch_add(1, std::memory_order_relaxed);
            const HttpRequest req = request_of(q);
            report(req, classifier->classify(req));
        }
        return 204;  // the app has the request already; a block stops what follows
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
            const HttpRequest req = request_of(q);
            const auto findings = classifier->classify(req);
            const Verdict v = judge(*rules, findings);
            if (v.deny) {
                status = 403;
                why = v.rule + ", " + v.detail;
            }
            report(req, findings);
        }
    }
    if (status == 403 && !enforce_.load()) {
        // Allowed through, so nginx may ask again after an internal
        // redirect (/ to /index.html): say it once per request.
        bool first;
        {
            std::lock_guard<std::mutex> lock(seen_mutex_);
            first = seen_would_refuse_.first(q.request_id);
        }
        if (first) would_deny_.fetch_add(1, std::memory_order_relaxed);
        if (first) log_denial("would refuse " + (client ? *client : std::string("?")) + " " + q.method + " " +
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
        // A mirror request whose body is still arriving: the bytes to keep,
        // then the bytes to throw away (a body is checked up to kMaxBody).
        bool in_body = false;
        Question q;
        bool keep_alive = false;
        std::size_t keep = 0, skip = 0;
        bool trusted = false;  // SO_PEERCRED: root or the web server
    };
    constexpr std::size_t kMaxSkip = 16 * 1024 * 1024;  // a larger body: answer and hang up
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
                ucred cred{};
                socklen_t len = sizeof cred;
                const bool trusted = getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 &&
                                     std::find(trusted_uids_.begin(), trusted_uids_.end(), cred.uid) != trusted_uids_.end();
                if (!trusted && cred.uid != 0 && untrusted_told_.size() < 16 &&
                    std::find(untrusted_told_.begin(), untrusted_told_.end(), cred.uid) == untrusted_told_.end()) {
                    // Said once per account: if this is nginx, its header and
                    // body findings are being dropped.
                    untrusted_told_.push_back(cred.uid);
                    const passwd* pw = getpwuid(cred.uid);
                    const std::string who = pw ? pw->pw_name : std::to_string(cred.uid);
                    print_log("[WARN]",
                              "inline check: " + who +
                                  " isn't a web server account the engine knows, so findings in the cookies, headers"
                                  " and bodies it sends aren't stored. If nginx runs as " + who +
                                  ", add --inline-user " + who + ".",
                              "\x1b[33m");
                }
                conns.push_back({c, {}, false, {}, false, 0, 0, trusted});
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
            auto reply = [&](int status, bool ok) {
                const char* line = status == 204 ? "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n"
                                   : status == 403 ? "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n"
                                                   : "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n";
                std::string out = line;
                out += c.keep_alive && ok ? "\r\n" : "Connection: close\r\n\r\n";
                if (send(c.fd, out.data(), out.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(out.size()) ||
                    !c.keep_alive || !ok) {
                    close_it = true;
                }
            };
            for (;;) {
                if (c.in_body) {
                    // keep, then skip, then answer
                    const std::size_t take = std::min(c.keep - c.q.body.size(), c.buf.size());
                    c.q.body.append(c.buf, 0, take);
                    c.buf.erase(0, take);
                    if (c.q.body.size() < c.keep) break;
                    const std::size_t drop = std::min(c.skip, c.buf.size());
                    c.buf.erase(0, drop);
                    c.skip -= drop;
                    if (c.skip > 0) break;
                    c.in_body = false;
                    reply(answer(c.q), true);
                    if (close_it) break;
                    continue;
                }
                const std::size_t end = c.buf.find("\r\n\r\n");
                if (end == std::string::npos) break;
                c.q = Question{};
                c.keep_alive = false;
                const bool ok = parse_question(c.buf.substr(0, end + 2), c.q, c.keep_alive);
                c.q.trusted_peer = c.trusted;
                c.buf.erase(0, end + 4);
                if (ok && c.q.content_length > 0) {
                    if (c.q.content_length > HttpRequest::kMaxBody + kMaxSkip) {
                        c.keep_alive = false;
                        reply(204, true);  // too big to read through: no check
                        break;
                    }
                    c.in_body = true;
                    c.keep = c.q.mirror ? std::min(c.q.content_length, HttpRequest::kMaxBody) : 0;
                    c.skip = c.q.content_length - c.keep;
                    continue;
                }
                reply(ok ? answer(c.q) : 400, ok);
                if (close_it) break;
            }
            if (close_it || (!c.in_body && c.buf.size() > kMaxHead)) gone.push_back(i);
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
