// SPDX-License-Identifier: MIT
// blocklist.h - block decisions and the kernel allowlist.
//
// ADR-0002: the engine never writes blocked_ips; a block is a decision in
// storage, which bouncer-xdp applies on its next poll of Local API. The
// engine reads blocked_ips only to report [pending] or [enforced].
// allowed_ips is the engine's own safety rail, written directly. Both are LPM
// tries over 16-byte addresses (common.h), so entries are addresses or
// ranges, IPv4 or IPv6, given as text (addr_prefix.h).
//
// A map fd of -1 makes the corresponding kernel step a no-op (lookups find
// nothing), which lets tests use a BlockList without BPF.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <mutex>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "common.h"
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

    // Records a block decision; false (and a log line saying why) if it's
    // not an address, overlaps the allowlist, or there's no storage.
    bool block(const std::string& text, std::string_view reason, std::chrono::seconds duration = std::chrono::seconds(600),
               bool detect_only = false, bool manual = false);
    bool unblock(const std::string& text);

    // Every active decision, with whether bouncer-xdp has applied it yet.
    void print_blocked(const std::function<void(const std::string&)>& out);

    // dropped, passed, tcp, udp, icmp, other: summed over CPUs.
    std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t> get_stats();
    void print_stats(const std::function<void(const std::string&)>& out);

private:
    int allowed_fd_;
    int blocked_fd_;
    int stats_fd_;
    int proto_stats_fd_;
    Storage* storage_;
    std::string host_;
    // The allowlist when there is no kernel map (allowed_fd -1, --no-xdp).
    mutable std::mutex local_allow_mutex_;
    std::vector<lpm_key> local_allow_;
};
