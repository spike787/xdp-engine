// SPDX-License-Identifier: MIT
#ifndef RISK_H
#define RISK_H

// One risk score per address, across services. Every alert adds points by
// severity (low 5, medium 10, high 25, critical 50); the score halves every
// week, so an address that attacked a month ago counts for little.
//
// It also remembers when each service (SSH, web, DNS, network; with rule
// packs mail, web applications' own logs, databases) last raised
// an alert for the address. An address caught by two or more services
// within two weeks is going after the host, not after one thing on it:
// add() then returns a risk_cross_service event (at most once a day per
// address), which the RISK_CROSS_SERVICE rule turns into a longer block.
//
// Alerts that rest on forgeable signals (bare SYN/ICMP) add nothing: a
// forged scan must not push an innocent address towards a block. Kept in
// memory and written through to the database, so it lasts weeks across
// restarts. Safe to call from several threads.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "event.h"
#include "event_time.h"
#include "rule_engine.h"
#include "storage.h"

class RiskBook {
public:
    static constexpr int64_t kDay = 24LL * 3600 * 1000;
    static constexpr int64_t kHalfLife = 7 * kDay;
    static constexpr int64_t kCrossWindow = 14 * kDay;
    static constexpr int64_t kCrossEvery = kDay;
    static constexpr std::size_t kMaxTracked = 100000;

    using Save = std::function<void(const RiskRow&)>;
    explicit RiskBook(Save save = {}) : save_(std::move(save)) {}

    static int points(const std::string& severity) {
        if (severity == "critical") return 50;
        if (severity == "high") return 25;
        if (severity == "medium") return 10;
        return 5;
    }

    // The score as of `now_ms`, decayed.
    static double decayed(const RiskRow& r, int64_t now_ms) {
        if (now_ms <= r.updated_ms) return r.score;
        return r.score * std::pow(0.5, static_cast<double>(now_ms - r.updated_ms) / static_cast<double>(kHalfLife));
    }

    // The services that raised an alert for it within the cross window.
    static std::vector<std::string> services(const RiskRow& r, int64_t now_ms) {
        std::vector<std::string> out;
        auto recent = [&](int64_t t) { return t > 0 && now_ms - t <= kCrossWindow; };
        if (recent(r.ssh_ms)) out.push_back("ssh");
        if (recent(r.web_ms)) out.push_back("web");
        if (recent(r.dns_ms)) out.push_back("dns");
        if (recent(r.net_ms)) out.push_back("network");
        if (recent(r.mail_ms)) out.push_back("mail");
        if (recent(r.app_ms)) out.push_back("app");
        if (recent(r.db_ms)) out.push_back("db");
        return out;
    }

    void load(const std::vector<RiskRow>& rows) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& r : rows) {
            if (book_.size() >= kMaxTracked) break;
            book_[r.ip] = r;
        }
    }

    // Counts an alert. Returns the cross-service event when this alert makes
    // the address one that two or more services have caught.
    std::optional<Event> add(const Alert& a, int64_t now_ms) {
        if (a.spoofable || a.src_ip.empty() || a.service.empty()) return std::nullopt;
        RiskRow saved;
        std::optional<Event> cross;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = book_.find(a.src_ip);
            if (it == book_.end()) {
                if (book_.size() >= kMaxTracked) prune_locked(now_ms);
                if (book_.size() >= kMaxTracked) return std::nullopt;
                it = book_.emplace(a.src_ip, RiskRow{}).first;
                it->second.ip = a.src_ip;
            }
            RiskRow& r = it->second;
            r.score = decayed(r, now_ms) + points(a.severity);
            r.updated_ms = now_ms;
            r.alerts++;
            r.last_rule = a.rule;
            if (a.service == "ssh") r.ssh_ms = now_ms;
            else if (a.service == "web") r.web_ms = now_ms;
            else if (a.service == "dns") r.dns_ms = now_ms;
            else if (a.service == "mail") r.mail_ms = now_ms;
            else if (a.service == "app") r.app_ms = now_ms;
            else if (a.service == "db") r.db_ms = now_ms;
            else r.net_ms = now_ms;
            const auto svc = services(r, now_ms);
            if (svc.size() >= 2 && now_ms - r.cross_ms >= kCrossEvery) {
                r.cross_ms = now_ms;
                Event e;
                e.event_time_ms = now_ms;
                e.ts_iso = evtime::to_iso(now_ms);
                e.source = "risk";
                e.type = "risk_cross_service";
                e.src_ip = a.src_ip;
                e.severity = 4;
                e.score = static_cast<int>(std::lround(r.score));
                std::string list;
                for (const auto& s : svc) list += (list.empty() ? "" : ", ") + s;
                e.detail = list + "; risk " + std::to_string(e.score);
                cross = e;
            }
            saved = r;
        }
        if (save_) save_(saved);
        return cross;
    }

    std::optional<RiskRow> get(const std::string& ip) const {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = book_.find(ip);
        if (it == book_.end()) return std::nullopt;
        return it->second;
    }

    // The `n` riskiest addresses now, highest first.
    std::vector<RiskRow> top(std::size_t n, int64_t now_ms) const {
        std::vector<RiskRow> all;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            all.reserve(book_.size());
            for (const auto& [_, r] : book_) all.push_back(r);
        }
        for (auto& r : all) {
            r.score = decayed(r, now_ms);
            r.updated_ms = now_ms;
        }
        const std::size_t k = std::min(n, all.size());
        std::partial_sort(all.begin(), all.begin() + static_cast<long>(k), all.end(),
                          [](const RiskRow& a, const RiskRow& b) { return a.score > b.score; });
        all.resize(k);
        return all;
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return book_.size();
    }

private:
    // Forget addresses whose score has decayed below 1 point.
    void prune_locked(int64_t now_ms) {
        for (auto it = book_.begin(); it != book_.end();) {
            it = decayed(it->second, now_ms) < 1.0 ? book_.erase(it) : std::next(it);
        }
    }

    Save save_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, RiskRow> book_;
};

#endif  // RISK_H
