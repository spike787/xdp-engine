// SPDX-License-Identifier: MIT
// blocklist.h - block decisions and the kernel allowlist.
//
// A block is first a decision in storage, then, when bouncer-xdp's maps are
// there, an entry the engine writes straight into blocked_ips, so packets
// drop the moment the engine decides (ADR-0017). bouncer-xdp still applies
// every decision from Local API on its poll, which covers remote engines,
// bouncer-nft and anything the direct write missed. allowed_ips is the
// engine's own safety rail, written directly. Both are LPM tries over
// 16-byte addresses (common.h), so entries are addresses or ranges, IPv4
// or IPv6, given as text (addr_prefix.h).
//
// A map fd of -1 makes the corresponding kernel step a no-op (lookups find
// nothing), which lets tests use a BlockList without BPF.
#pragma once

#include <chrono>
#include <deque>
#include <cstdint>
#include <functional>
#include <optional>
#include <mutex>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "common.h"
#include "scope.h"
#include "storage.h"

class BlockList {
public:
    BlockList(int allowed_fd, int blocked_fd, int stats_fd, int proto_stats_fd, const std::vector<std::string>& allow,
              Storage* storage = nullptr);

    // "1.2.3.4", "10.0.0.0/8", "2001:db8::1", "2001:db8::/48".
    bool allow_entry(const std::string& text);
    bool unallow_entry(const std::string& text);

    // The allowlist entry `text` overlaps (is, covers or lies inside), if
    // any. A block that would cover an allowed address is refused.
    std::optional<std::string> allowlist_overlap(const std::string& text) const;

    // Records a block decision and, with a kernel block list, writes it
    // there too; false (and a log line saying why) if it's not an address,
    // overlaps the allowlist, or there's no storage. Nothing reaches the
    // kernel unless the decision was recorded first: bouncer-xdp removes
    // entries Local API doesn't list.
    bool block(const std::string& text, std::string_view reason, std::chrono::seconds duration = std::chrono::seconds(600),
               bool detect_only = false, bool manual = false);
    // Ends a block, a port block and a slow-down of `text`.
    bool unblock(const std::string& text);

    // Port blocks and slow-downs (scope.h): the decision in storage, and
    // with bouncer-xdp's scoped_ips map, straight into the kernel too.
    void set_scoped_map(int scoped_fd, int limits_fd) {
        scoped_fd_ = scoped_fd;
        limits_fd_ = limits_fd;
    }
    bool scoped_available() const { return scoped_fd_ >= 0; }
    enum class Scoped {
        Recorded,       // recorded (and written to the kernel if it can be)
        AlreadyBlocked, // a full block is in force: nothing to add
        KeptPortBlock,  // a slow-down asked for, but a port block is in force
        Refused,        // not an address, allowlisted, too many ports, no storage
        Failed,         // the database write failed
    };
    // `ports` empty and `rate` set: slow every port down. A port block on an
    // address that has one merges the ports (at most 8) and keeps the later
    // end; a port block replaces a slow-down, not the other way round.
    // `what` says what is now in force ("block tcp/22", "throttle 20/s").
    Scoped block_scoped(const std::string& text, std::vector<scope::Port> ports, int rate, std::string_view reason,
                        std::chrono::seconds duration, std::string* what = nullptr);

    // The widest ranges written straight into blocked_ips are those
    // bouncer-xdp accepts (its --min-prefix4/6), asked of `limits` at each
    // block so a bouncer restarted with other limits is followed. Without
    // it, or when it answers nullopt, single addresses only.
    using PrefixLimitsFn = std::function<std::optional<std::pair<unsigned, unsigned>>()>;
    void set_direct_prefix_limits(PrefixLimitsFn limits) { direct_limits_ = std::move(limits); }

    // Called with each recorded block, after the kernel write when there is
    // one: the engine ends the address's open connections (conn_reset.h).
    void set_on_block(std::function<void(const lpm_key&)> f) { on_block_ = std::move(f); }

    // Automatic blocks recorded since `since`, oldest first: what a trial
    // run of enforce mode undoes (commands.h). The last 10,000 are kept.
    std::vector<std::string> automatic_blocks_since(std::chrono::steady_clock::time_point since) const;

    // Whether the kernel block list drops `addr` now: an entry covering it
    // that hasn't expired. False without a kernel block list.
    bool blocked_in_kernel(const std::string& addr) const;

    // Every active decision, with whether bouncer-xdp has applied it yet.
    void print_blocked(const std::function<void(const std::string&)>& out);

    // dropped, passed, tcp, udp, icmp, other: summed over CPUs.
    std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t> get_stats();
    void print_stats(const std::function<void(const std::string&)>& out);

private:
    int allowed_fd_;
    int blocked_fd_;
    int scoped_fd_ = -1;
    int limits_fd_ = -1;
    int stats_fd_;
    int proto_stats_fd_;
    Storage* storage_;
    std::string host_;
    PrefixLimitsFn direct_limits_;
    mutable std::mutex recent_mutex_;
    std::deque<std::pair<std::chrono::steady_clock::time_point, std::string>> recent_automatic_;
    std::function<void(const lpm_key&)> on_block_;

    // Writes one block into blocked_ips; false if it is wider than the
    // direct limits or the write failed (the bouncer's poll then does it).
    bool write_kernel(const lpm_key& key, std::chrono::seconds duration);
    // The allowlist when there is no kernel map (allowed_fd -1, --no-xdp).
    mutable std::mutex local_allow_mutex_;
    std::vector<lpm_key> local_allow_;
};
