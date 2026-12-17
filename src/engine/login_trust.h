// SPDX-License-Identifier: MIT
// login_trust.h - which addresses just logged in over SSH, so the engine
// doesn't lock out its own operator.
//
// The never-block list already holds the remote hosts of sessions logged
// in (utmp, read at start and every minute). That leaves two gaps: the
// minute between a login and the next read, and an operator who logs in,
// logs out, then trips a web rule from the same address (testing their
// own site's /admin pages, say) and loses SSH with it.
//
// So a successful login (sshd's "Accepted ... from ADDR") makes its
// address trusted for a day: automatic blocks skip it (an alert is still
// raised), and a manual block of it needs "force". Each login renews it.
//
// Not after guessing: an address with kMaxFailures or more failed logins
// in the last hour isn't trusted when it gets in. That login is exactly
// what SSH_LOGIN_AFTER_FAILURES alerts on, and trusting it would shield
// a lucky guesser.
#pragma once

#include <chrono>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

#include "event.h"

class LoginTrust {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr int kMaxFailures = 3;
    static constexpr std::chrono::hours kFailureWindow{1};
    static constexpr std::chrono::hours kTrustFor{24};
    static constexpr std::size_t kMaxTracked = 65536;

    // Looks at one event. Returns the address to trust when it is a
    // login that earns it; nullopt otherwise. Safe from several threads.
    std::optional<std::string> observe(const Event& e, Clock::time_point now = Clock::now()) {
        if (e.src_ip.empty() || e.source != "ssh_log") return std::nullopt;
        const bool failure = e.type == "ssh_failed" || e.type == "ssh_invalid_user" || e.type == "ssh_pam_failure" ||
                             e.type == "ssh_max_auth";
        if (!failure && e.type != "ssh_success") return std::nullopt;
        std::lock_guard<std::mutex> lock(mutex_);
        auto& q = failures_[e.src_ip];
        while (!q.empty() && now - q.front() > kFailureWindow) q.pop_front();
        if (failure) {
            q.push_back(now);
            if (q.size() > static_cast<std::size_t>(kMaxFailures)) q.pop_front();  // enough to decide
            if (failures_.size() > kMaxTracked) sweep(now);
            return std::nullopt;
        }
        const bool earned = q.size() < static_cast<std::size_t>(kMaxFailures);
        if (q.empty()) failures_.erase(e.src_ip);
        if (!earned) return std::nullopt;
        return e.src_ip;
    }

private:
    // Under a flood of guessing from many addresses: drop expired entries,
    // and everything if that isn't enough. Forgetting failures only means
    // a guesser who then gets in is trusted, and that login still alerts.
    void sweep(Clock::time_point now) {
        for (auto it = failures_.begin(); it != failures_.end();) {
            while (!it->second.empty() && now - it->second.front() > kFailureWindow) it->second.pop_front();
            it = it->second.empty() ? failures_.erase(it) : std::next(it);
        }
        if (failures_.size() > kMaxTracked) failures_.clear();
    }

    std::mutex mutex_;
    std::unordered_map<std::string, std::deque<Clock::time_point>> failures_;
};
