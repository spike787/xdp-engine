// SPDX-License-Identifier: MIT
// kernel_time.h - block expiry in the clock the XDP program reads.
//
// blocked_ips holds each entry's expiry as CLOCK_MONOTONIC nanoseconds,
// the clock bpf_ktime_get_ns() reads, so the kernel stops dropping at the
// right time even if nothing in user space is running then. The engine
// and bouncer-xdp both write entries, and convert the same way.
#pragma once

#include <cstdint>
#include <ctime>

namespace ktime {

inline std::uint64_t mono_now_ns() {
    timespec mono{};
    clock_gettime(CLOCK_MONOTONIC, &mono);
    return static_cast<std::uint64_t>(mono.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(mono.tv_nsec);
}

// Unix expiry -> monotonic nanoseconds. 0 stays 0 (permanent); an expiry
// already past returns 1 (expired).
inline std::uint64_t unix_to_mono_ns(long long expires_unix) {
    if (expires_unix == 0) return 0;
    const long long left = expires_unix - static_cast<long long>(time(nullptr));
    if (left <= 0) return 1;
    return mono_now_ns() + static_cast<std::uint64_t>(left) * 1000000000ULL;
}

// Monotonic nanoseconds -> Unix seconds, rounded down. 0 stays 0.
inline long long mono_ns_to_unix(std::uint64_t expires_ns) {
    if (expires_ns == 0) return 0;
    const std::uint64_t mono = mono_now_ns();
    const long long unix_now = static_cast<long long>(time(nullptr));
    return unix_now + static_cast<long long>((expires_ns > mono ? expires_ns - mono : 0) / 1000000000ULL);
}

// Two expiries in Unix seconds that name the same moment, allowing for
// the rounding of a trip through the monotonic clock.
inline bool same_expiry(long long a, long long b) {
    if (a == 0 || b == 0) return a == b;
    return a - b <= 2 && b - a <= 2;
}

}  // namespace ktime
