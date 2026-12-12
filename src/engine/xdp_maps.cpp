// SPDX-License-Identifier: MIT
#include "xdp_maps.h"

#include <net/if.h>

#include <stdexcept>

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
    if (surge_fd_ < 0) {
        log_warn("the loaded XDP program has no 'surge' map - it is older than this engine. "
                 "Flood totals, UDP scans and ICMP sweeps need the new one: sudo ./build/bouncer-xdp cleanup " +
                 ifname + ", then start bouncer-xdp again");
    }

    set_syn_limit(200);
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
