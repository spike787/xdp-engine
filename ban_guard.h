// SPDX-License-Identifier: MIT
#ifndef BAN_GUARD_H
#define BAN_GUARD_H

// BanGuard: the safety layer between "a rule fired" and "an IP gets
// blocked". It exists because some of the engine's signals can be forged.
//
// bouncer-xdp's kernel-side port_scan and icmp_seen events (and the SYN
// rate-limit events) come from bare packets: a SYN or an ICMP echo needs
// no handshake, so the source address is whatever the sender wrote into
// the IP header. Before this guard, one spoofed SYN scan "from" the
// host's DNS resolver or a monitoring box was enough for PORT_SCAN to
// block it for 300s, and a stream of spoofed scans from random sources
// used up PlaybookRunner's global 20-blocks-per-minute cap, so real
// blocks (SSH brute force, SQLi) were skipped while the cap was full.
//
// What it does, per automatic block request:
//   1. never-block: addresses the engine must never block automatically
//      (loopback, its own interface IPs, the default gateway, the DNS
//      resolvers from resolv.conf, the remote hosts of SSH sessions logged
//      in at startup (utmp, so only authenticated sessions count),
//      and anything passed with --allow/--never-block). Kept in process
//      memory, separate from the kernel allowed_ips map, so a runtime
//      `unallow` can't remove it, and resolvers/SSH peers don't get the
//      kernel allowlist's packet-level bypass of rate limiting.
//   2. per-IP score for spoofable alerts: each one adds 1 to the source's
//      score (sliding window). Below the threshold nothing is blocked;
//      at or above it the block is short (spoofable_max_block_seconds),
//      draws from its own rate budget instead of the global one, and is
//      not recorded as an offense, so it never escalates the ban ladder.
//   3. per-/24 cap: at most per_subnet_cap automatic blocks per /24 in
//      subnet_window, so neither spoofing nor a bug can wall off a whole
//      neighbourhood of addresses.
//
// Not thread-safe by itself: PlaybookRunner calls it under exec_mutex_.
// Never-block entries are added during startup, before any worker thread
// runs. IPv4 only, like the rest of automatic blocking (ADR-0008).

#include <arpa/inet.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <istream>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct BanGuardConfig {
    // Spoofable alerts from one source within score_window needed before
    // any block at all.
    int spoofable_score_threshold = 3;
    std::chrono::seconds score_window{600};
    // Upper bound on a block caused only by spoofable signals.
    int spoofable_max_block_seconds = 60;
    // Spoofable blocks per rolling minute. Separate from the global cap in
    // PlaybookRunner so a spoofed flood can't use up the budget real
    // blocks need.
    std::size_t spoofable_rate_cap = 10;
    // Automatic blocks (any kind) per /24 within subnet_window.
    std::size_t per_subnet_cap = 8;
    std::chrono::seconds subnet_window{600};
    // Bounds memory under a random-source flood: once this many sources
    // are being scored, expired entries are pruned, and if that isn't
    // enough the table is cleared. Losing scores only ever means fewer
    // blocks, which is the safe direction.
    std::size_t max_tracked_sources = 50000;
};

enum class BanVerdict {
    Block,          // go ahead, for BanDecision::block_seconds
    NeverBlock,     // address is on the never-block list
    ScoreOnly,      // spoofable signal, score below threshold
    SpoofRateCap,   // spoofable block budget for this minute is used up
    SubnetCap,      // too many recent blocks in this /24
    InvalidIp,
};

struct BanDecision {
    BanVerdict verdict = BanVerdict::InvalidIp;
    int block_seconds = 0;
    int score = 0;  // current spoofable score for the source (0 if not spoofable)
};

inline const char* ban_verdict_name(BanVerdict v) {
    switch (v) {
        case BanVerdict::Block:        return "block";
        case BanVerdict::NeverBlock:   return "never-block";
        case BanVerdict::ScoreOnly:    return "scored";
        case BanVerdict::SpoofRateCap: return "spoof ratecap";
        case BanVerdict::SubnetCap:    return "subnet cap";
        case BanVerdict::InvalidIp:    return "invalid ip";
    }
    return "unknown";
}

class BanGuard {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    explicit BanGuard(BanGuardConfig cfg = {}) : cfg_(cfg) {}

    const BanGuardConfig& config() const { return cfg_; }

    // ip_net is in network byte order (inet_pton's s_addr), the same
    // representation engine.cpp uses for the kernel allowlist.
    void add_never_block(std::uint32_t ip_net) { never_block_.insert(ip_net); }
    bool add_never_block(const std::string& ip) {
        auto v = parse(ip);
        if (!v) return false;
        never_block_.insert(*v);
        return true;
    }
    bool is_never_block(std::uint32_t ip_net) const { return never_block_.count(ip_net) > 0; }
    const std::unordered_set<std::uint32_t>& never_block() const { return never_block_; }

    // Decides whether an automatic block may go ahead. Spoofable requests
    // always add to the source's score, even when the answer is no.
    // Does not count the block: call record_block() once it actually
    // happened, so a failed or dry-run block doesn't use up any budget.
    BanDecision evaluate(const std::string& ip, bool spoofable, int requested_seconds,
                         TimePoint now = Clock::now()) {
        BanDecision d;
        auto v = parse(ip);
        if (!v) return d;  // InvalidIp
        if (is_never_block(*v)) {
            d.verdict = BanVerdict::NeverBlock;
            return d;
        }

        d.block_seconds = requested_seconds;
        if (spoofable) {
            d.score = add_score(ip, now);
            if (d.score < cfg_.spoofable_score_threshold) {
                d.verdict = BanVerdict::ScoreOnly;
                return d;
            }
            prune(spoof_blocks_, now, std::chrono::seconds(60));
            if (spoof_blocks_.size() >= cfg_.spoofable_rate_cap) {
                d.verdict = BanVerdict::SpoofRateCap;
                return d;
            }
            if (d.block_seconds <= 0 || d.block_seconds > cfg_.spoofable_max_block_seconds) {
                d.block_seconds = cfg_.spoofable_max_block_seconds;
            }
        }

        auto it = subnet_blocks_.find(subnet24(*v));
        if (it != subnet_blocks_.end()) {
            prune(it->second, now, cfg_.subnet_window);
            if (it->second.size() >= cfg_.per_subnet_cap) {
                d.verdict = BanVerdict::SubnetCap;
                return d;
            }
        }

        d.verdict = BanVerdict::Block;
        return d;
    }

    void record_block(const std::string& ip, bool spoofable, TimePoint now = Clock::now()) {
        auto v = parse(ip);
        if (!v) return;
        if (spoofable) spoof_blocks_.push_back(now);
        auto& q = subnet_blocks_[subnet24(*v)];
        prune(q, now, cfg_.subnet_window);
        q.push_back(now);
        // A burst across many /24s leaves stale keys behind; sweep them.
        if (subnet_blocks_.size() > cfg_.max_tracked_sources) {
            for (auto s = subnet_blocks_.begin(); s != subnet_blocks_.end();) {
                prune(s->second, now, cfg_.subnet_window);
                s = s->second.empty() ? subnet_blocks_.erase(s) : std::next(s);
            }
        }
    }

    std::size_t tracked_sources() const { return scores_.size(); }

    // /24 key in host byte order (top 24 bits of the address).
    static std::uint32_t subnet24(std::uint32_t ip_net) { return ntohl(ip_net) & 0xFFFFFF00u; }

private:
    static std::optional<std::uint32_t> parse(const std::string& ip) {
        in_addr a{};
        if (inet_pton(AF_INET, ip.c_str(), &a) != 1) return std::nullopt;
        return a.s_addr;
    }

    static void prune(std::deque<TimePoint>& q, TimePoint now, std::chrono::seconds window) {
        while (!q.empty() && now - q.front() > window) q.pop_front();
    }

    int add_score(const std::string& ip, TimePoint now) {
        if (scores_.size() >= cfg_.max_tracked_sources && scores_.find(ip) == scores_.end()) {
            for (auto s = scores_.begin(); s != scores_.end();) {
                prune(s->second, now, cfg_.score_window);
                s = s->second.empty() ? scores_.erase(s) : std::next(s);
            }
            if (scores_.size() >= cfg_.max_tracked_sources) scores_.clear();
        }
        auto& q = scores_[ip];
        prune(q, now, cfg_.score_window);
        q.push_back(now);
        return static_cast<int>(q.size());
    }

    BanGuardConfig cfg_;
    std::unordered_set<std::uint32_t> never_block_;
    std::unordered_map<std::string, std::deque<TimePoint>> scores_;
    std::deque<TimePoint> spoof_blocks_;
    std::unordered_map<std::uint32_t, std::deque<TimePoint>> subnet_blocks_;
};

// ---- Never-block discovery helpers (pure parsers, unit-tested) ----

// IPv4 `nameserver` entries from resolv.conf content. IPv6 entries and
// anything malformed are skipped.
inline std::vector<std::uint32_t> parse_resolv_conf_nameservers(std::istream& in) {
    std::vector<std::uint32_t> out;
    std::string line;
    while (std::getline(in, line)) {
        auto hash = line.find_first_of("#;");
        if (hash != std::string::npos) line.erase(hash);
        std::istringstream iss(line);
        std::string key, value;
        if (!(iss >> key >> value) || key != "nameserver") continue;
        in_addr a{};
        if (inet_pton(AF_INET, value.c_str(), &a) == 1) out.push_back(a.s_addr);
    }
    return out;
}

// Client address from an SSH_CONNECTION/SSH_CLIENT value
// ("client_ip client_port [server_ip server_port]").
inline std::optional<std::uint32_t> parse_ssh_connection_env(const char* value) {
    if (!value) return std::nullopt;
    std::istringstream iss(value);
    std::string ip;
    if (!(iss >> ip)) return std::nullopt;
    in_addr a{};
    if (inet_pton(AF_INET, ip.c_str(), &a) != 1) return std::nullopt;
    return a.s_addr;
}

#endif // BAN_GUARD_H
