// SPDX-License-Identifier: MIT
// scoped_sync.h - keeps the kernel's scoped_ips map (port blocks and
// slow-downs, common.h) in step with what Local API lists. Stateless: each
// poll reads the map, writes what is missing or different, and deletes
// what is no longer listed or has expired.
#pragma once

#include <bpf/bpf.h>

#include <cstring>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "addr_prefix.h"
#include "common.h"
#include "kernel_time.h"
#include "lapi_client.h"
#include "scope.h"

namespace scoped {

inline scoped_record to_record(const ScopedWant& w) {
    scoped_record r{};
    r.rate_pps = w.rate;
    r.expires_at_ns = ktime::unix_to_mono_ns(w.expires);
    for (std::size_t i = 0; i < w.ports.size() && i < SCOPE_MAX_PORTS; i++) {
        r.ports[i] = w.ports[i].port;
        r.protos[i] = w.ports[i].proto;
    }
    return r;
}

inline ScopedWant from_record(const scoped_record& r) {
    ScopedWant w;
    w.rate = r.rate_pps;
    w.expires = ktime::mono_ns_to_unix(r.expires_at_ns);
    for (int i = 0; i < SCOPE_MAX_PORTS && r.ports[i]; i++) w.ports.push_back({r.protos[i], r.ports[i]});
    return w;
}

inline bool same(const ScopedWant& a, const ScopedWant& b) {
    return a.ports == b.ports && a.rate == b.rate && ktime::same_expiry(a.expires, b.expires);
}

// "tcp/22" / "20/s on tcp/80" / "20/s": for log lines.
inline std::string describe(const ScopedWant& w) {
    if (!w.rate) return "ports " + scope::format_ports(w.ports);
    return std::to_string(w.rate) + " packets/s" + (w.ports.empty() ? "" : " on " + scope::format_ports(w.ports));
}

inline std::unordered_map<std::string, scoped_record> read_map(int fd) {
    std::unordered_map<std::string, scoped_record> out;
    lpm_key key{}, next{};
    bool have = false;
    while (bpf_map_get_next_key(fd, have ? &key : nullptr, &next) == 0) {
        scoped_record r{};
        if (bpf_map_lookup_elem(fd, &next, &r) == 0) out[addrpfx::format(next)] = r;
        key = next;
        have = true;
    }
    return out;
}

struct Counts {
    std::size_t added = 0, changed = 0, removed = 0, failed = 0;
};

// One poll. `desired` null: Local API didn't answer, so only what has
// expired goes. LIMIT_SCOPED is set as soon as there is an entry, so the
// program starts looking.
inline Counts sync(int scoped_fd, int limits_fd, const std::unordered_map<std::string, ScopedWant>* desired,
                   const std::function<void(const std::string&)>& log) {
    Counts c;
    if (scoped_fd < 0) return c;
    const auto have = read_map(scoped_fd);
    const long long now = static_cast<long long>(std::time(nullptr));
    for (const auto& [k, rec] : have) {
        const ScopedWant cur = from_record(rec);
        const bool expired = cur.expires != 0 && cur.expires <= now;
        if (expired || (desired && !desired->count(k))) {
            if (auto key = addrpfx::parse(k)) bpf_map_delete_elem(scoped_fd, &*key);
            c.removed++;
            log("[RELEASE] " + k + " (" + describe(cur) + "; " + (expired ? "expired" : "no longer listed") + ")");
        }
    }
    if (!desired) return c;
    for (const auto& [k, want] : *desired) {
        if (want.expires != 0 && want.expires <= now) continue;
        auto it = have.find(k);
        if (it != have.end() && same(from_record(it->second), want)) continue;
        auto key = addrpfx::parse(k);
        if (!key) continue;
        scoped_record rec = to_record(want);
        if (rec.expires_at_ns == 1) continue;  // already expired
        if (it != have.end()) {
            rec.hits = it->second.hits;
            rec.next_ns = it->second.next_ns;
        }
        if (bpf_map_update_elem(scoped_fd, &*key, &rec, BPF_ANY) != 0) {
            c.failed++;
            log("failed to write " + k + " (" + describe(want) + "): " + std::strerror(errno));
            continue;
        }
        (it == have.end() ? c.added : c.changed)++;
        log(std::string("[ENFORCE] ") + (want.rate ? "slowing " : "blocking ") + k + " (" + describe(want) + ")" +
            (want.expires ? " until " + std::to_string(want.expires) : std::string(" permanently")));
    }
    if (limits_fd >= 0 && (c.added || c.changed || have.size() > c.removed)) {
        __u32 idx = LIMIT_SCOPED, one = 1;
        bpf_map_update_elem(limits_fd, &idx, &one, BPF_ANY);
    }
    return c;
}

}  // namespace scoped
