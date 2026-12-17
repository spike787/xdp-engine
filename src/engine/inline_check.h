// SPDX-License-Identifier: MIT
// inline_check.h - answers nginx before it passes a request on.
//
// From the access log, the engine sees an attack only after the web app has
// already handled it: the first SQL injection reaches the app, and the
// address is blocked after. With nginx's auth_request (deploy/nginx/), nginx
// first asks the engine about each request over a local socket, and the
// engine answers 204 (pass it on) or 403 (refuse it), in well under a
// millisecond. A request is refused when:
//
//   - its client address is blocked (it reached nginx through a proxy or
//     CDN, where XDP sees only the proxy), or
//   - the request alone is enough for a rule that blocks: an http_* rule
//     summing scores per source, at a threshold one request can reach
//     (10), whose playbook has a block step. The same classifier as for
//     log lines decides (http_classifier.h).
//
// In detect mode nothing is refused; what would have been is logged.
//
// The answer is all the check does: it records nothing and blocks no
// one. nginx still logs the request (with status 403), and the engine reads
// that line as before, which is what raises the alert and blocks the
// address. So a forged question to the socket can't get anyone blocked,
// and the socket can be open to every local user, nginx's included.
//
// If the engine isn't running, nginx can't connect, and the shipped nginx
// snippet lets the request through (fail open).
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "blocklist.h"
#include "http_classifier.h"
#include "rule_engine.h"

namespace inlinecheck {

// The rules one request can trigger and that block (see above).
struct Rules {
    struct Rule {
        std::string name;
        std::string match_type;
        int threshold = 0;
    };
    std::vector<Rule> rules;
};
Rules rules_for(const RuleEngine& engine, const std::unordered_map<std::string, std::vector<std::string>>& playbooks);

struct Verdict {
    bool deny = false;
    std::string rule;    // the rule that would block
    std::string detail;  // where and what, for the log
};
Verdict judge(const Rules& rules, const HttpClassifier& classifier, const std::string& method,
              const std::string& target, const std::string& user_agent, const std::string& referer);

// The socket nginx connects to. Created as root before the engine switches
// user; mode 0666 (see above). -1 and `err` on failure.
int open_socket(const std::string& path, std::string& err);

// The default path: next to the control socket, so a second engine (the
// demo) gets its own.
std::string default_path(const std::string& control_socket);

// With SELinux on, labels the socket httpd_var_run_t so nginx (httpd_t) may
// write to it; deploy/selinux/ allows the connection itself. Returns what
// it did, "" when SELinux is off. Root, before the engine switches user.
std::string label_for_nginx(const std::string& path);

// "user:role:type:level" with the type replaced; "" if it isn't one.
std::string context_with_type(const std::string& context, const std::string& type);

// One HTTP request head from nginx, already split.
struct Question {
    std::string method = "GET";
    std::string target;   // X-Original-URI
    std::string client;   // X-Real-IP
    std::string user_agent;
    std::string referer;
    bool has_target = false;
};
// Parses a request head (up to the blank line). False if it isn't one.
bool parse_question(const std::string& head, Question& q, bool& keep_alive);

class Server {
public:
    using ClassifierFn = std::function<std::shared_ptr<const HttpClassifier>()>;
    Server(int listen_fd, std::shared_ptr<const Rules> rules, ClassifierFn classifier, BlockList& blocks,
           const std::atomic<bool>& enforce);
    ~Server();
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    void set_rules(std::shared_ptr<const Rules> rules);

    // What a question gets: 204 or 403 (or would-deny in detect mode).
    int answer(const Question& q);

    std::uint64_t allowed() const { return allowed_.load(std::memory_order_relaxed); }
    std::uint64_t denied() const { return denied_.load(std::memory_order_relaxed); }
    std::uint64_t would_deny() const { return would_deny_.load(std::memory_order_relaxed); }
    // Time spent deciding, summed (for an average in the metrics).
    std::uint64_t decide_nanoseconds() const { return decide_ns_.load(std::memory_order_relaxed); }

private:
    void run(std::stop_token st);
    void log_denial(const std::string& what);

    int listen_fd_;
    int wake_fd_;
    std::mutex rules_mutex_;
    std::shared_ptr<const Rules> rules_;
    ClassifierFn classifier_;
    BlockList& blocks_;
    const std::atomic<bool>& enforce_;
    std::atomic<std::uint64_t> allowed_{0}, denied_{0}, would_deny_{0}, decide_ns_{0};
    std::mutex log_mutex_;
    std::int64_t log_second_ = 0;
    int logged_this_second_ = 0;
    std::jthread thread_;  // last: stops first
};

}  // namespace inlinecheck
