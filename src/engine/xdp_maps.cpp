// SPDX-License-Identifier: MIT
#include "xdp_maps.h"

#include <net/if.h>

#include <bpf/libbpf.h>

#include <stdexcept>
#include <algorithm>
#include <netinet/in.h>
#include <unistd.h>
#include <vector>

#include "common.h"
#include "engine_log.h"

XdpMaps::XdpMaps(const std::string& ifname) : ifname_{ifname} {
    if (if_nametoindex(ifname.c_str()) == 0) throw std::runtime_error("no such interface: " + ifname);

    auto open_pinned = [](const char* name) {
        std::string path = std::string(XDP_ENGINE_PIN_DIR) + "/" + name;
        return bpf_obj_get(path.c_str());
    };

    allowed_fd_ = open_pinned("allowed_ips");
    blocked_fd_ = open_pinned("blocked_ips");
    if (allowed_fd_ < 0 || blocked_fd_ < 0) {
        throw std::runtime_error("could not open pinned maps under " + std::string(XDP_ENGINE_PIN_DIR) +
                                 " - is bouncer-xdp running on " + ifname +
                                 "? Start it first: sudo ./build/bouncer-xdp " + ifname);
    }

    stats_fd_ = open_pinned("stats");
    events_fd_ = open_pinned("events");
    limits_fd_ = open_pinned("limits");
    proto_stats_fd_ = open_pinned("proto_stats");
    surge_fd_ = open_pinned("surge");
    event_budget_fd_ = open_pinned("event_budget");
    filter_hits_fd_ = open_pinned("filter_hits");
    scoped_fd_ = open_pinned("scoped_ips");
    if (scoped_fd_ >= 0) {
        bpf_map_info info{};
        __u32 len = sizeof info;
        if (bpf_obj_get_info_by_fd(scoped_fd_, &info, &len) != 0 || info.value_size != sizeof(scoped_record)) {
            log_warn("the loaded XDP program's port blocks differ from this engine's: restart bouncer-xdp to load "
                     "the new program. Until then they go through local-api only");
            close(scoped_fd_);
            scoped_fd_ = -1;
        }
    }
    if (surge_fd_ < 0) {
        log_warn("the loaded XDP program has no 'surge' map - it is older than this engine. "
                 "Flood totals, UDP scans and ICMP sweeps need the new one: restart bouncer-xdp to load it");
    }

    set_syn_limit(200);
}

std::uint32_t XdpMaps::filter_mode() const {
    if (limits_fd_ < 0) return FILTER_OFF;
    __u32 idx = LIMIT_FILTER, v = 0;
    if (bpf_map_lookup_elem(limits_fd_, &idx, &v) != 0) return FILTER_OFF;
    return v;
}

std::vector<XdpMaps::FilterPort> XdpMaps::filter_hits() const {
    std::vector<FilterPort> out;
    if (filter_hits_fd_ < 0) return out;
    const int ncpu = libbpf_num_possible_cpus();
    if (ncpu <= 0) return out;
    std::vector<std::uint64_t> per_cpu(static_cast<std::size_t>(ncpu));
    __u32 key = 0, next = 0;
    bool have = false;
    while (bpf_map_get_next_key(filter_hits_fd_, have ? &key : nullptr, &next) == 0) {
        if (bpf_map_lookup_elem(filter_hits_fd_, &next, per_cpu.data()) == 0) {
            std::uint64_t sum = 0;
            for (auto v : per_cpu) sum += v;
            out.push_back({static_cast<std::uint8_t>((next >> 16) ? IPPROTO_UDP : IPPROTO_TCP),
                           static_cast<std::uint16_t>(next & 0xffff), sum});
        }
        key = next;
        have = true;
    }
    std::sort(out.begin(), out.end(), [](const FilterPort& a, const FilterPort& b) { return a.count > b.count; });
    return out;
}

XdpMaps::EventLosses XdpMaps::event_losses() const {
    EventLosses total;
    if (event_budget_fd_ < 0) return total;
    const int ncpu = libbpf_num_possible_cpus();
    if (ncpu <= 0) return total;
    std::vector<event_budget> per_cpu(static_cast<std::size_t>(ncpu));
    for (std::uint32_t reason = 0; reason < EVENT_REASONS; ++reason) {
        if (bpf_map_lookup_elem(event_budget_fd_, &reason, per_cpu.data()) != 0) continue;
        for (const auto& b : per_cpu) {
            total.suppressed += b.suppressed;
            total.lost += b.lost;
        }
    }
    return total;
}

std::optional<std::pair<unsigned, unsigned>> XdpMaps::bouncer_prefix_limits() const {
    if (limits_fd_ < 0) return std::nullopt;
    std::uint32_t i4 = LIMIT_MIN_PREFIX4, i6 = LIMIT_MIN_PREFIX6, v4 = 0, v6 = 0;
    if (bpf_map_lookup_elem(limits_fd_, &i4, &v4) != 0 || bpf_map_lookup_elem(limits_fd_, &i6, &v6) != 0 || v4 == 0 ||
        v6 == 0 || v4 > 33 || v6 > 129) {
        return std::nullopt;
    }
    return std::make_pair(v4 - 1, v6 - 1);
}

void XdpMaps::set_syn_limit(std::uint32_t limit) {
    if (limits_fd_ < 0) return;
    std::uint32_t index = LIMIT_SYN_PPS;
    if (!map_update(limits_fd_, index, limit)) {
        log_warn("Failed to set limit");
    } else {
        limit_ = static_cast<int>(limit);
        log_info("SYN rate limit set to " + std::to_string(limit) + "/s");
    }
}
