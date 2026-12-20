// SPDX-License-Identifier: MIT
// xdp_maps.h - the engine's handles on bouncer-xdp's pinned BPF maps.
//
// ADR-0002: the engine doesn't load or attach the XDP program; bouncer-xdp
// does, and pins every map under XDP_ENGINE_PIN_DIR. The engine opens what it
// needs from there, as root, before it switches user; the open fds keep
// working afterwards.
#pragma once

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <string>
#include <vector>

template <typename K, typename V>
bool map_update(int fd, const K& key, const V& value, __u64 flags = BPF_ANY) {
    return bpf_map_update_elem(fd, &key, &value, flags) == 0;
}

struct RingBufDeleter {
    void operator()(struct ring_buffer* rb) const { ring_buffer__free(rb); }
};
using RingBufPtr = std::unique_ptr<struct ring_buffer, RingBufDeleter>;

class XdpMaps {
public:
    // Throws if bouncer-xdp's maps aren't there (it isn't running on
    // `ifname`), or the interface doesn't exist.
    explicit XdpMaps(const std::string& ifname);
    // No maps at all (--no-xdp): every fd is -1.
    static XdpMaps none(const std::string& ifname) { return XdpMaps{ifname, NoMaps{}}; }
    bool present() const { return blocked_fd_ >= 0; }

    int allowed_fd() const { return allowed_fd_; }
    int blocked_fd() const { return blocked_fd_; }
    int stats_fd() const { return stats_fd_; }
    int events_fd() const { return events_fd_; }
    int proto_stats_fd() const { return proto_stats_fd_; }
    int surge_fd() const { return surge_fd_; }
    // Port blocks and slow-downs (-1 from an older bouncer-xdp, or one whose
    // record differs from this engine's), the limits map, and the port
    // filter's per-port counts.
    int scoped_fd() const { return scoped_fd_; }
    int limits_fd() const { return limits_fd_; }
    // The port filter: its mode (FILTER_*), and new connections it dropped
    // (or would have, in test mode) per port, most first.
    struct FilterPort {
        std::uint8_t proto;
        std::uint16_t port;
        std::uint64_t count;
    };
    std::uint32_t filter_mode() const;
    std::vector<FilterPort> filter_hits() const;
    const std::string& ifname() const { return ifname_; }
    int syn_limit() const { return limit_; }

    // bouncer-xdp's --min-prefix4/6 as it published them in the limits
    // map; nullopt from a bouncer older than that.
    std::optional<std::pair<unsigned, unsigned>> bouncer_prefix_limits() const;

    // Per-source SYN rate (packets/s) above which the XDP program drops.
    void set_syn_limit(std::uint32_t limit);

    // Kernel events the XDP program could not send, summed over CPUs and
    // reasons: held back by the per-second budget, and lost to a full ring
    // buffer. Zeros if the loaded program has no event_budget map.
    struct EventLosses {
        std::uint64_t suppressed = 0;
        std::uint64_t lost = 0;
    };
    EventLosses event_losses() const;

private:
    struct NoMaps {};
    XdpMaps(const std::string& ifname, NoMaps) : ifname_{ifname} {}
    std::string ifname_;
    int allowed_fd_{-1}, blocked_fd_{-1}, stats_fd_{-1}, events_fd_{-1}, limits_fd_{-1}, proto_stats_fd_{-1},
        surge_fd_{-1}, event_budget_fd_{-1}, scoped_fd_{-1}, filter_hits_fd_{-1};
    int limit_{200};
};
