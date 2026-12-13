// SPDX-License-Identifier: MIT
// map_sizes.h - how many sources the XDP program's per-source trackers hold.
//
// The SYN, UDP and port-probe trackers are LRU hash maps, which the kernel
// allocates in full when the program loads: about 370 bytes of locked
// memory per entry for the three together, so 262,144 entries take about
// 98 MB. That is fine on a server and a lot on a 2 GB VM. By default the
// size follows the machine's memory (about 1% of it, a power of two from
// 16,384 to 262,144); --state-entries sets it. When a tracker is full the
// least recently seen source is forgotten first. The ICMP sweep tracker
// gets a quarter as many. The block and allow lists take memory only for
// what is in them.
#pragma once

#include <sys/sysinfo.h>

#include <cstdint>
#include <optional>
#include <string>

namespace map_sizes {

inline constexpr std::uint32_t kMinEntries = 16384;
inline constexpr std::uint32_t kMaxEntries = 262144;
inline constexpr std::uint32_t kLargestAllowed = 4194304;  // --state-entries ceiling
inline constexpr std::uint64_t kBytesPerEntry = 370;

// Largest power of two from kMinEntries to kMaxEntries whose cost stays
// within 1% of `ram_bytes`.
inline std::uint32_t entries_for_ram(std::uint64_t ram_bytes) {
    const std::uint64_t budget = ram_bytes / 100;
    std::uint32_t n = kMaxEntries;
    while (n > kMinEntries && static_cast<std::uint64_t>(n) * kBytesPerEntry > budget) n /= 2;
    return n;
}

inline std::uint64_t total_ram() {
    struct sysinfo si{};
    if (sysinfo(&si) != 0) return 0;
    return static_cast<std::uint64_t>(si.totalram) * si.mem_unit;
}

// --state-entries: a whole number from 1,024 to 4,194,304.
inline std::optional<std::uint32_t> parse_entries(const std::string& s) {
    if (s.empty() || s.size() > 8) return std::nullopt;
    std::uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return std::nullopt;
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    if (v < 1024 || v > kLargestAllowed) return std::nullopt;
    return static_cast<std::uint32_t>(v);
}

inline std::uint32_t icmp_entries(std::uint32_t n) { return n / 4 < 4096 ? 4096 : n / 4; }

}  // namespace map_sizes
