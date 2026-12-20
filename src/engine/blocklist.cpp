// SPDX-License-Identifier: MIT
#include "blocklist.h"

#include <algorithm>
#include <iterator>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <sstream>

#include "addr_prefix.h"
#include "common.h"
#include "engine_log.h"
#include "kernel_time.h"

BlockList::BlockList(int allowed_fd, int blocked_fd, int stats_fd, int proto_stats_fd,
                     const std::vector<std::string>& allow, Storage* storage)
    : allowed_fd_{allowed_fd},
      blocked_fd_{blocked_fd},
      stats_fd_{stats_fd},
      proto_stats_fd_{proto_stats_fd},
      storage_{storage},
      host_{[] {
          char buf[256];
          return gethostname(buf, sizeof(buf)) == 0 ? std::string(buf) : std::string("local");
      }()} {
    for (const auto& a : allow) allow_entry(a);
}

bool BlockList::allow_entry(const std::string& text) {
    auto k = addrpfx::parse(text);
    if (!k) return false;
    if (allowed_fd_ < 0) {
        // No kernel allowlist (--no-xdp): kept here, where it still stops
        // blocks of these addresses.
        std::lock_guard<std::mutex> lock(local_allow_mutex_);
        const std::string f = addrpfx::format(*k);
        if (std::none_of(local_allow_.begin(), local_allow_.end(), [&](const lpm_key& x) { return addrpfx::format(x) == f; })) {
            local_allow_.push_back(*k);
        }
    } else {
        std::uint8_t one = 1;
        if (bpf_map_update_elem(allowed_fd_, &*k, &one, BPF_ANY) != 0) return false;
    }
    print_log("[ALLOWED]", addrpfx::format(*k));
    return true;
}

bool BlockList::unallow_entry(const std::string& text) {
    auto k = addrpfx::parse(text);
    if (!k) return false;
    if (allowed_fd_ < 0) {
        std::lock_guard<std::mutex> lock(local_allow_mutex_);
        const std::string f = addrpfx::format(*k);
        auto it = std::find_if(local_allow_.begin(), local_allow_.end(), [&](const lpm_key& x) { return addrpfx::format(x) == f; });
        if (it == local_allow_.end()) return false;
        local_allow_.erase(it);
        return true;
    }
    return bpf_map_delete_elem(allowed_fd_, &*k) == 0;
}

std::optional<std::string> BlockList::allowlist_overlap(const std::string& text) const {
    auto k = addrpfx::parse(text);
    if (!k) return std::nullopt;
    auto overlaps = [&](const lpm_key& e) {
        unsigned common_bits = std::min(k->prefixlen, e.prefixlen);
        addr16 a{}, b{};
        std::memcpy(a.w, k->addr, 16);
        std::memcpy(b.w, e.addr, 16);
        addrpfx::mask(a, common_bits);
        addrpfx::mask(b, common_bits);
        return std::memcmp(a.w, b.w, 16) == 0;
    };
    if (allowed_fd_ < 0) {
        std::lock_guard<std::mutex> lock(local_allow_mutex_);
        for (const auto& e : local_allow_) {
            if (overlaps(e)) return addrpfx::format(e);
        }
        return std::nullopt;
    }
    lpm_key cur{}, next{};
    bool have = false;
    while (bpf_map_get_next_key(allowed_fd_, have ? &cur : nullptr, &next) == 0) {
        if (overlaps(next)) return addrpfx::format(next);
        cur = next;
        have = true;
    }
    return std::nullopt;
}

bool BlockList::block(const std::string& text, std::string_view reason, std::chrono::seconds duration, bool detect_only,
                      bool manual) {
    if (detect_only) return false;
    auto canon = addrpfx::canonical(text);
    if (!canon) {
        log_warn("not an address or range: " + text);
        return false;
    }
    if (auto hit = allowlist_overlap(*canon)) {
        log_warn("refusing to block " + *canon + ": it overlaps allow-listed " + *hit);
        return false;
    }
    if (!storage_) {
        log_warn("no storage attached - cannot persist block decision for " + *canon);
        return false;
    }
    std::string label = manual ? "manual" : "automatic";
    long long expires_unix =
        (duration.count() > 0) ? static_cast<long long>(std::time(nullptr)) + duration.count() : 0;
    if (!storage_->insert_decision({*canon, "block", std::string(reason), std::string(reason), expires_unix,
                                    static_cast<int>(duration.count()), host_})) {
        // Not recorded, so no bouncer will enforce it: say so, and let the
        // caller record a failed block instead of a block.
        print_log("[ERROR]", "block of " + *canon + " NOT recorded (database write failed); not enforced",
                  "\x1b[31m", {{"ip", *canon}});
        return false;
    }
    const auto key = addrpfx::parse(*canon);
    const bool in_kernel = blocked_fd_ >= 0 && key && write_kernel(*key, duration);
    if (key && on_block_) on_block_(*key);
    if (!manual) {
        std::lock_guard<std::mutex> lock(recent_mutex_);
        recent_automatic_.emplace_back(std::chrono::steady_clock::now(), *canon);
        if (recent_automatic_.size() > 10000) recent_automatic_.pop_front();
    }
    const char* how = in_kernel             ? " (dropped in the kernel now)"
                      : blocked_fd_ >= 0    ? " (decision recorded, bouncer-xdp will enforce on its next poll)"
                                            : " (decision recorded, the bouncer will enforce)";
    print_log("[BLOCKED]", *canon + " ttl=" + std::to_string(duration.count()) + "s " + label + how, "\x1b[31m",
              {{"ip", *canon}, {"ttl", std::to_string(duration.count())}, {"kind", label}});
    return true;
}

bool BlockList::write_kernel(const lpm_key& key, std::chrono::seconds duration) {
    std::optional<std::pair<unsigned, unsigned>> limits;
    if (direct_limits_) limits = direct_limits_();
    if (addrpfx::broader_than(key, limits ? limits->first : 32, limits ? limits->second : 128)) return false;
    block_record rec{};
    bpf_map_lookup_elem(blocked_fd_, &key, &rec);  // keeps the hit count of an earlier block
    rec.expires_at_ns =
        duration.count() > 0 ? ktime::mono_now_ns() + static_cast<std::uint64_t>(duration.count()) * 1000000000ULL : 0;
    if (bpf_map_update_elem(blocked_fd_, &key, &rec, BPF_ANY) != 0) {
        log_warn("could not write " + addrpfx::format(key) + " into the kernel block list (" + std::strerror(errno) +
                 "); bouncer-xdp will on its next poll");
        return false;
    }
    return true;
}

namespace {
std::string scoped_text(const std::vector<scope::Port>& ports, int rate) {
    if (!rate) return "block " + scope::format_ports(ports);
    return "throttle " + std::to_string(rate) + "/s" + (ports.empty() ? "" : " " + scope::format_ports(ports));
}
}  // namespace

BlockList::Scoped BlockList::block_scoped(const std::string& text, std::vector<scope::Port> ports, int rate,
                                          std::string_view reason, std::chrono::seconds duration, std::string* what) {
    auto canon = addrpfx::canonical(text);
    if (!canon || (rate <= 0 && ports.empty()) || rate < 0) return Scoped::Refused;
    std::sort(ports.begin(), ports.end());
    ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
    if (ports.size() > scope::kMaxPorts) return Scoped::Refused;
    if (auto hit = allowlist_overlap(*canon)) {
        log_warn("refusing to limit " + *canon + ": it overlaps allow-listed " + *hit);
        return Scoped::Refused;
    }
    if (!storage_) return Scoped::Refused;
    for (const auto& d : storage_->get_active_decisions()) {
        if (d.ip == *canon) {
            if (what) *what = "already blocked";
            return Scoped::AlreadyBlocked;
        }
    }
    long long expires_unix =
        duration.count() > 0 ? static_cast<long long>(std::time(nullptr)) + duration.count() : 0;
    for (const auto& d : storage_->get_active_scoped()) {
        if (d.ip != *canon) continue;
        auto have = scope::parse_ports(d.ports).value_or(std::vector<scope::Port>{});
        if (d.action == scope::kBlockPorts && rate) {
            if (what) *what = "kept " + scoped_text(have, 0);
            return Scoped::KeptPortBlock;
        }
        const bool same_kind = (d.action == scope::kThrottle) == (rate > 0);
        if (same_kind && !rate) {
            // Two port blocks: every port of both, the later end.
            for (const auto& p : have) {
                if (std::find(ports.begin(), ports.end(), p) == ports.end() && ports.size() < scope::kMaxPorts) {
                    ports.push_back(p);
                }
            }
            std::sort(ports.begin(), ports.end());
        }
        if (same_kind && (d.expires_at_unix == 0 || (expires_unix != 0 && d.expires_at_unix > expires_unix))) {
            expires_unix = d.expires_at_unix;
            duration = std::chrono::seconds(expires_unix ? expires_unix - static_cast<long long>(std::time(nullptr)) : 0);
        }
    }
    const std::string desc = scoped_text(ports, rate);
    ScopedDecision d{*canon, rate ? scope::kThrottle : scope::kBlockPorts, scope::format_ports(ports), rate,
                     std::string(reason), std::string(reason), expires_unix, static_cast<int>(duration.count()), host_};
    if (!storage_->insert_scoped(d)) {
        print_log("[ERROR]", desc + " of " + *canon + " NOT recorded (database write failed); not enforced",
                  "\x1b[31m", {{"ip", *canon}});
        return Scoped::Failed;
    }
    bool in_kernel = false;
    if (scoped_fd_ >= 0) {
        if (auto key = addrpfx::parse(*canon)) {
            std::optional<std::pair<unsigned, unsigned>> limits;
            if (direct_limits_) limits = direct_limits_();
            if (!addrpfx::broader_than(*key, limits ? limits->first : 32, limits ? limits->second : 128)) {
                scoped_record rec{};
                bpf_map_lookup_elem(scoped_fd_, &*key, &rec);  // keeps hits and the throttle's timing
                rec.rate_pps = static_cast<std::uint32_t>(rate);
                rec.expires_at_ns = duration.count() > 0 ? ktime::mono_now_ns() +
                                                               static_cast<std::uint64_t>(duration.count()) * 1000000000ULL
                                                         : 0;
                std::fill(std::begin(rec.ports), std::end(rec.ports), 0);
                std::fill(std::begin(rec.protos), std::end(rec.protos), 0);
                for (std::size_t i = 0; i < ports.size(); i++) {
                    rec.ports[i] = ports[i].port;
                    rec.protos[i] = ports[i].proto;
                }
                in_kernel = bpf_map_update_elem(scoped_fd_, &*key, &rec, BPF_ANY) == 0;
                if (in_kernel && limits_fd_ >= 0) {
                    __u32 idx = LIMIT_SCOPED, one = 1;
                    bpf_map_update_elem(limits_fd_, &idx, &one, BPF_ANY);
                }
            }
        }
    }
    if (what) *what = desc;
    print_log("[BLOCKED]", *canon + " " + desc + " ttl=" + std::to_string(duration.count()) + "s" +
                               (in_kernel ? " (in the kernel now)" : " (decision recorded, bouncer-xdp will enforce)"),
              "\x1b[31m", {{"ip", *canon}, {"ttl", std::to_string(duration.count())}, {"scope", desc}});
    return Scoped::Recorded;
}

bool BlockList::unblock(const std::string& text) {
    auto canon = addrpfx::canonical(text);
    if (!canon) return false;
    if (storage_ && !storage_->insert_decision({*canon, "unblock", "manual unblock", "", 0, 0, host_})) {
        print_log("[ERROR]", "unblock of " + *canon + " NOT recorded (database write failed)", "\x1b[31m");
        return false;
    }
    if (storage_) {
        for (const auto& d : storage_->get_active_scoped()) {
            if (d.ip != *canon) continue;
            ScopedDecision end{*canon, scope::kUnscope, "", 0, "manual unblock", "", 0, 0, host_};
            storage_->insert_scoped(end);
        }
    }
    if (auto key = addrpfx::parse(*canon); key && scoped_fd_ >= 0) bpf_map_delete_elem(scoped_fd_, &*key);
    // Only after the decision is recorded: bouncer-xdp would otherwise put
    // the entry back from the old one.
    if (auto key = addrpfx::parse(*canon); key && blocked_fd_ >= 0) bpf_map_delete_elem(blocked_fd_, &*key);
    print_log("[RELEASE]", *canon + " (manual unblock, decision recorded)");
    return true;
}

std::vector<std::string> BlockList::automatic_blocks_since(std::chrono::steady_clock::time_point since) const {
    std::lock_guard<std::mutex> lock(recent_mutex_);
    std::vector<std::string> out;
    for (const auto& [when, addr] : recent_automatic_) {
        if (when >= since) out.push_back(addr);
    }
    return out;
}

bool BlockList::blocked_in_kernel(const std::string& addr) const {
    if (blocked_fd_ < 0) return false;
    auto key = addrpfx::parse(addr);
    if (!key) return false;
    key->prefixlen = 128;  // the address itself; the trie finds the entry covering it
    block_record rec{};
    if (bpf_map_lookup_elem(blocked_fd_, &*key, &rec) != 0) return false;
    return rec.expires_at_ns == 0 || rec.expires_at_ns > ktime::mono_now_ns();
}

void BlockList::print_blocked(const std::function<void(const std::string&)>& out) {
    if (!storage_) {
        out("Active Blocks: <storage unavailable>");
        return;
    }
    auto decisions = storage_->get_active_decisions();
    long long now_unix = static_cast<long long>(std::time(nullptr));

    out(blocked_fd_ >= 0 ? "Active Blocks ([pending]: not in the kernel block list yet):"
                         : "Active Blocks (decisions; bouncer-nft enforces within its poll interval):");
    const auto scoped = storage_->get_active_scoped();
    if (!scoped.empty()) {
        for (const auto& d : scoped) {
            long long left = d.expires_at_unix - now_unix;
            if (left < 0) left = 0;
            const auto ports = scope::parse_ports(d.ports).value_or(std::vector<scope::Port>{});
            std::string line = "  " + d.ip + " " + scoped_text(ports, d.action == scope::kThrottle ? d.rate : 0) + " (" +
                               (d.expires_at_unix == 0 ? std::string("permanent") : std::to_string(left) + "s left") +
                               ", " + d.reason + ")";
            if (auto k = addrpfx::parse(d.ip); k && scoped_fd_ >= 0) {
                scoped_record rec{};
                line += bpf_map_lookup_elem(scoped_fd_, &*k, &rec) == 0
                            ? " [enforced, " + std::to_string(rec.hits) + " dropped]"
                            : std::string(" [pending]");
            }
            out(line);
        }
    }
    if (decisions.empty()) {
        if (scoped.empty()) out("  <none>");
        return;
    }
    for (const auto& d : decisions) {
        long long left = d.expires_at_unix - now_unix;
        if (left < 0) left = 0;
        std::string exp = (d.expires_at_unix == 0) ? "permanent" : std::to_string(left) + "s left";
        std::string enforced = blocked_fd_ >= 0 ? "[pending]" : "";
        if (auto k = addrpfx::parse(d.ip); k && blocked_fd_ >= 0) {
            block_record rec;
            if (bpf_map_lookup_elem(blocked_fd_, &*k, &rec) == 0) enforced = "[enforced]";
        }
        out("  " + d.ip + " (" + exp + ", " + d.reason + ")" + (enforced.empty() ? "" : " " + enforced));
    }
}

std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t>
BlockList::get_stats() {
    // A per-CPU map lookup writes one u64 per possible CPU: the buffer must
    // be that big or the kernel writes past it.
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus < 1) ncpus = 1;
    std::vector<std::uint64_t> vals(static_cast<std::size_t>(ncpus), 0);
    auto sum_key = [&](int fd, std::uint32_t key) -> std::uint64_t {
        std::fill(vals.begin(), vals.end(), 0);
        if (bpf_map_lookup_elem(fd, &key, vals.data()) != 0) return 0;
        std::uint64_t total = 0;
        for (auto v : vals) total += v;
        return total;
    };
    std::uint64_t dropped = sum_key(stats_fd_, 0), passed = sum_key(stats_fd_, 1);
    std::uint64_t tcp = sum_key(proto_stats_fd_, 0), udp = sum_key(proto_stats_fd_, 1);
    std::uint64_t icmp = sum_key(proto_stats_fd_, 2), other = sum_key(proto_stats_fd_, 3);
    return {dropped, passed, tcp, udp, icmp, other};
}

void BlockList::print_stats(const std::function<void(const std::string&)>& out) {
    auto [dropped, passed, tcp, udp, icmp, other] = get_stats();
    std::ostringstream oss;
    oss << "Stats: dropped=" << dropped << " passed=" << passed << " | Proto: TCP=" << tcp << " UDP=" << udp
        << " ICMP=" << icmp << " Other=" << other;
    out(oss.str());
}
