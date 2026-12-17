// SPDX-License-Identifier: MIT
#ifndef BAN_GUARD_H
#define BAN_GUARD_H

// BanGuard: the safety layer between "a rule fired" and "an IP gets
// blocked". It exists because some of the engine's signals can be forged.
//
// bouncer-xdp's kernel-side port_scan and icmp_seen events (and the SYN
// rate-limit events) come from bare packets: a SYN or an ICMP echo needs
// no handshake, so the source address is whatever the sender wrote into
// the IP header. Blocking on them would let anyone get the host's DNS
// resolver or monitoring box blocked with one forged scan, and use up the
// block budget that real attacks need.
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
//   1b. trusted: addresses that logged in over SSH recently
//      (login_trust.h), for a day from their last login. Same effect as
//      never-block, with an expiry.
//   3. per-neighbourhood cap: at most per_subnet_cap automatic blocks per
//      /24 (IPv4) or /48 (IPv6, one site's allocation) in subnet_window,
//      so neither spoofing nor a bug can wall off a whole neighbourhood.
//
// Not thread-safe by itself: PlaybookRunner calls it under exec_mutex_.
// Never-block entries are added during startup, before any worker thread
// runs. Addresses of both families; a block request may also name a
// range (kernel IPv6 events name the source /64).

#include "addr_prefix.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <istream>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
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
    // Automatic blocks (any kind) per /24 (IPv4) or /48 (IPv6) within
    // subnet_window.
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
    Trusted,        // address logged in over SSH recently (login_trust.h)
    ScoreOnly,      // spoofable signal, score below threshold
    SpoofRateCap,   // spoofable block budget for this minute is used up
    SubnetCap,      // too many recent blocks in this /24 (IPv4)
    BlockNeighbourhood,  // too many recent blocks in this /48 (IPv6): block the /48 (BanDecision::target)
    InvalidIp,
};

struct BanDecision {
    BanVerdict verdict = BanVerdict::InvalidIp;
    int block_seconds = 0;
    int score = 0;  // current spoofable score for the source (0 if not spoofable)
    std::string target;  // what to block if not the source itself (BlockNeighbourhood)
};

inline const char* ban_verdict_name(BanVerdict v) {
    switch (v) {
        case BanVerdict::Block:        return "block";
        case BanVerdict::NeverBlock:   return "never-block";
        case BanVerdict::Trusted:      return "trusted (logged in)";
        case BanVerdict::ScoreOnly:    return "scored";
        case BanVerdict::SpoofRateCap: return "spoof ratecap";
        case BanVerdict::SubnetCap:    return "subnet cap";
        case BanVerdict::BlockNeighbourhood: return "block /48";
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

    // An address or a range, either family.
    bool add_never_block(const std::string& text) {
        auto k = addrpfx::parse(text);
        if (!k) return false;
        never_block_.push_back(*k);
        return true;
    }
    // True when `text` (address or range) is, contains or lies inside a
    // never-block entry: a range block that would cover the resolver is
    // as bad as blocking the resolver.
    bool is_never_block(const std::string& text) const {
        auto k = addrpfx::parse(text);
        return k && is_never_block(*k);
    }
    // Trusts `text` (an address) until `until` (login_trust.h). A later
    // call moves the expiry. Bounded: the oldest entries go first.
    void trust(const std::string& text, TimePoint until, TimePoint now = Clock::now()) {
        auto k = addrpfx::parse(text);
        if (!k) return;
        const std::string f = addrpfx::format(*k);
        for (auto it = trusted_.begin(); it != trusted_.end();) {
            it = it->second.until <= now ? trusted_.erase(it) : std::next(it);
        }
        if (trusted_.size() >= kMaxTrusted && !trusted_.count(f)) {
            auto oldest = trusted_.begin();
            for (auto it = trusted_.begin(); it != trusted_.end(); ++it) {
                if (it->second.until < oldest->second.until) oldest = it;
            }
            trusted_.erase(oldest);
        }
        trusted_[f] = {*k, until};
    }

    // Why `text` (address or range) must not be blocked automatically:
    // "" when nothing protects it.
    std::string protection(const std::string& text, TimePoint now = Clock::now()) const {
        auto k = addrpfx::parse(text);
        if (!k) return "";
        if (is_never_block(*k)) return "on the never-block list (this host, its gateway or resolvers, a logged-in "
                                       "session, or --never-block)";
        if (auto t = trusted_until(*k, now)) {
            const auto left = std::chrono::duration_cast<std::chrono::minutes>(*t - now).count();
            return "logged in over SSH recently (trusted for another " + std::to_string(left / 60) + "h " +
                   std::to_string(left % 60) + "m)";
        }
        return "";
    }

    std::vector<std::string> never_block() const {
        std::vector<std::string> out;
        for (const auto& k : never_block_) out.push_back(addrpfx::format(k));
        return out;
    }

    // Decides whether an automatic block may go ahead. Spoofable requests
    // always add to the source's score, even when the answer is no.
    // Does not count the block: call record_block() once it actually
    // happened, so a failed or dry-run block doesn't use up any budget.
    BanDecision evaluate(const std::string& ip, bool spoofable, int requested_seconds,
                         TimePoint now = Clock::now()) {
        BanDecision d;
        auto v = addrpfx::parse(ip);
        if (!v) return d;  // InvalidIp
        if (is_never_block(*v)) {
            d.verdict = BanVerdict::NeverBlock;
            return d;
        }
        if (trusted_until(*v, now)) {
            d.verdict = BanVerdict::Trusted;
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

        const std::string hood = neighbourhood(*v);
        auto it = subnet_blocks_.find(hood);
        if (it != subnet_blocks_.end()) {
            prune(it->second, now, cfg_.subnet_window);
            if (it->second.size() >= cfg_.per_subnet_cap) {
                // IPv6: this many separately caught /64s in one /48 within
                // the window is one site rotating prefixes. Block the site,
                // for a confirmed (handshake-backed) attack only, and not if
                // it holds a never-block address. IPv4: a /24 can be many
                // unrelated people (carrier NAT), so the cap just holds.
                addr16 a{};
                std::memcpy(a.w, v->addr, 16);
                if (!spoofable && !addrpfx::is_v4_mapped(a) && !is_never_block(hood) &&
                    !trusted_until(*addrpfx::parse(hood), now)) {
                    d.verdict = BanVerdict::BlockNeighbourhood;
                    d.target = hood;
                    return d;
                }
                d.verdict = BanVerdict::SubnetCap;
                return d;
            }
        }

        d.verdict = BanVerdict::Block;
        return d;
    }

    void record_block(const std::string& ip, bool spoofable, TimePoint now = Clock::now()) {
        auto v = addrpfx::parse(ip);
        if (!v) return;
        if (spoofable) spoof_blocks_.push_back(now);
        auto& q = subnet_blocks_[neighbourhood(*v)];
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

    // The /24 (IPv4) or /48 (IPv6) an address or range falls in, as
    // canonical text. A wider range is its own key.
    static std::string neighbourhood(const lpm_key& k) {
        addr16 a{};
        std::memcpy(a.w, k.addr, 16);
        const __u32 bits = addrpfx::is_v4_mapped(a) && k.prefixlen >= 96 ? 96 + 24 : 48;
        lpm_key n = k;
        if (n.prefixlen > bits) n.prefixlen = bits;
        addrpfx::mask(a, n.prefixlen);
        std::memcpy(n.addr, a.w, 16);
        return addrpfx::format(n);
    }
    static std::string neighbourhood(const std::string& text) {
        auto k = addrpfx::parse(text);
        return k ? neighbourhood(*k) : std::string{};
    }

private:
    static constexpr std::size_t kMaxTrusted = 4096;
    struct Trust {
        lpm_key key;
        TimePoint until;
    };
    // The latest expiry of a trusted address `k` is, contains or lies in.
    std::optional<TimePoint> trusted_until(const lpm_key& k, TimePoint now) const {
        std::optional<TimePoint> out;
        for (const auto& [name, t] : trusted_) {
            if (t.until > now && (addrpfx::contains(t.key, k) || addrpfx::contains(k, t.key)) && (!out || t.until > *out)) {
                out = t.until;
            }
        }
        return out;
    }
    std::unordered_map<std::string, Trust> trusted_;

    bool is_never_block(const lpm_key& k) const {
        for (const auto& n : never_block_) {
            if (addrpfx::contains(n, k) || addrpfx::contains(k, n)) return true;
        }
        return false;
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
    std::vector<lpm_key> never_block_;
    std::unordered_map<std::string, std::deque<TimePoint>> scores_;
    std::deque<TimePoint> spoof_blocks_;
    std::unordered_map<std::string, std::deque<TimePoint>> subnet_blocks_;
};

// ---- Never-block discovery helpers (pure parsers, unit-tested) ----

// `nameserver` entries from resolv.conf content, both families, as
// canonical text. Malformed entries (and zone-scoped "fe80::1%eth0") are
// skipped.
inline std::vector<std::string> parse_resolv_conf_nameservers(std::istream& in) {
    std::vector<std::string> out;
    std::string line;
    while (std::getline(in, line)) {
        auto hash = line.find_first_of("#;");
        if (hash != std::string::npos) line.erase(hash);
        std::istringstream iss(line);
        std::string key, value;
        if (!(iss >> key >> value) || key != "nameserver") continue;
        if (auto c = addrpfx::canonical_addr(value)) out.push_back(*c);
    }
    return out;
}

// Client address from an SSH_CONNECTION/SSH_CLIENT value
// ("client_ip client_port [server_ip server_port]").
inline std::optional<std::string> parse_ssh_connection_env(const char* value) {
    if (!value) return std::nullopt;
    std::istringstream iss(value);
    std::string ip;
    if (!(iss >> ip)) return std::nullopt;
    return addrpfx::canonical_addr(ip);
}

#endif // BAN_GUARD_H
