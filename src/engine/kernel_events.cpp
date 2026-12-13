// SPDX-License-Identifier: MIT
#include "kernel_events.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <stdexcept>
#include <vector>

#include "addr_prefix.h"
#include "engine_log.h"
#include "event_time.h"
#include "surge_detector.h"

using namespace std::chrono_literals;

namespace {
// Sleeps one second, or returns true at once when `st` asks to stop.
bool stop_within_a_second(std::stop_token st) {
    std::mutex m;
    std::unique_lock lk(m);
    return std::condition_variable_any().wait_for(lk, st, 1s, [] { return false; });
}
}  // namespace

std::optional<Event> KernelEventDecoder::decode(const drop_event& d, std::int64_t now_ms) {
    const std::string src = addrpfx::format_addr(d.src, d.detail & EVENT_SRC_PREFIX64);
    if (d.reason == REASON_BLOCKLIST || d.reason == REASON_RATELIMIT) {
        const std::string key = src + "#" + std::to_string(d.reason);
        auto it = last_emit_ns_.find(key);
        if (it != last_emit_ns_.end() && d.ts_ns >= it->second && (d.ts_ns - it->second) < 2000000000ULL) {
            return std::nullopt;
        }
        if (last_emit_ns_.size() > 10000) last_emit_ns_.clear();
        last_emit_ns_[key] = d.ts_ns;
    }
    Event e;
    // Kernel timestamps are monotonic (bpf_ktime_get_ns); the ring buffer is
    // drained within milliseconds, so wall-clock now is the event time to
    // well within rule resolution.
    e.event_time_ms = now_ms;
    e.ts_iso = evtime::to_iso(e.event_time_ms);
    e.source = "xdp";
    const std::uint32_t detail = d.detail;
    if (d.reason == REASON_RATELIMIT) {
        e.type = "rate_limit_exceeded";
        e.detail = "SYN " + std::to_string(d.total_hits) + "/s";
    } else if (d.reason == REASON_PORTSCAN) {
        e.type = "port_scan";
        std::string kinds;
        auto add = [&](const char* k) { kinds += (kinds.empty() ? "" : "+") + std::string(k); };
        if (detail & SCAN_KIND_SYN) add("SYN");
        if (detail & SCAN_KIND_STEALTH) add("FIN/NULL/XMAS");
        if (detail & SCAN_KIND_UDP) add("UDP");
        e.detail = kinds + ", " + std::to_string(d.total_hits) + " ports" +
                   ((detail & SCAN_SLOW) ? " in 5 min (slow)" : " in 5 s");
    } else if (d.reason == REASON_UDPFLOOD) {
        e.type = "udp_flood";
        e.detail = "UDP " + std::to_string(d.total_hits) + "/s";
    } else if (d.reason == REASON_ICMPSWEEP) {
        e.type = "icmp_sweep";
        e.detail = std::to_string(d.total_hits) + " addresses pinged";
    } else if (d.reason == REASON_ICMP) {
        e.type = "icmp_seen";
    } else {
        e.type = "xdp_drop";
    }
    e.src_ip = src;
    if (detail & EVENT_SRC_PREFIX64) e.detail += (e.detail.empty() ? "" : ", ") + std::string("IPv6 /64");
    e.severity = 4;
    return e;
}

KernelEventReader::KernelEventReader(int events_fd, EventCallback sink, PlaybookRunner& runner)
    : sink_(std::move(sink)), rb_(ring_buffer__new(events_fd, &KernelEventReader::on_record, this, nullptr)) {
    if (!rb_) throw std::runtime_error("failed to create ring buffer");
    thread_ = std::jthread{[this, &runner](std::stop_token st) {
        while (!st.stop_requested()) {
            ring_buffer__poll(rb_.get(), 100);
            runner.check_expiries();
        }
    }};
}

int KernelEventReader::on_record(void* ctx, void* data, std::size_t size) {
    if (size < sizeof(drop_event)) return 0;
    auto* self = static_cast<KernelEventReader*>(ctx);
    if (auto e = self->decoder_.decode(*static_cast<const drop_event*>(data), evtime::now_ms())) self->sink_(*e);
    return 0;
}

SurgeMonitor::SurgeMonitor(int surge_fd, double min_syn_pps, double min_udp_pps, EventCallback sink)
    : fd_(surge_fd), min_syn_pps_(min_syn_pps), min_udp_pps_(min_udp_pps), sink_(std::move(sink)) {
    thread_ = std::jthread{[this](std::stop_token st) { run(st); }};
}

// Flood totals (struct surge_counter per CPU), once a second: floods from
// many forged sources that no per-source counter can see.
void SurgeMonitor::run(std::stop_token st) {
    if (fd_ < 0) return;
    const int ncpu = libbpf_num_possible_cpus();
    if (ncpu <= 0) return;
    std::vector<surge_counter> now_vals(static_cast<std::size_t>(ncpu)), prev(static_cast<std::size_t>(ncpu));
    SurgeDetector syn_surge({min_syn_pps_, 4.0, 0.05, 30}), udp_surge({min_udp_pps_, 4.0, 0.05, 30});
    std::uint32_t zero = 0;
    bool have_prev = false;
    auto last = std::chrono::steady_clock::now();
    while (!st.stop_requested()) {
        if (stop_within_a_second(st)) break;
        if (bpf_map_lookup_elem(fd_, &zero, now_vals.data()) != 0) continue;
        auto t = std::chrono::steady_clock::now();
        double secs = std::chrono::duration<double>(t - last).count();
        last = t;
        if (have_prev && secs > 0.2) {
            std::uint64_t dsyn = 0, dudp = 0, best_syn = 0, best_udp = 0;
            addr16 syn_src{}, udp_src{};
            for (int c = 0; c < ncpu; c++) {
                std::uint64_t s = now_vals[c].syn - prev[c].syn, u = now_vals[c].udp - prev[c].udp;
                dsyn += s;
                dudp += u;
                if (s > best_syn) {
                    best_syn = s;
                    syn_src = now_vals[c].last_syn_src;
                }
                if (u > best_udp) {
                    best_udp = u;
                    udp_src = now_vals[c].last_udp_src;
                }
            }
            auto report = [&](const char* what, double pps, double usual, const addr16& src) {
                Event e;
                e.event_time_ms = evtime::now_ms();
                e.ts_iso = evtime::to_iso(e.event_time_ms);
                e.source = "xdp";
                e.type = "traffic_surge";
                e.target = what;  // SYN or UDP: separate cooldowns (rules.yaml group_by: target)
                e.src_ip = addrpfx::format_addr(src);  // one recent source, to have something to name
                e.detail = std::string(what) + " " + std::to_string(static_cast<long>(pps)) + "/s (usual " +
                           std::to_string(static_cast<long>(usual)) + "/s)";
                e.severity = 4;
                sink_(e);
            };
            double syn_pps = dsyn / secs, udp_pps = dudp / secs;
            if (auto usual = syn_surge.update(syn_pps); usual && best_syn) report("SYN", syn_pps, *usual, syn_src);
            if (auto usual = udp_surge.update(udp_pps); usual && best_udp) report("UDP", udp_pps, *usual, udp_src);
        }
        prev.swap(now_vals);
        have_prev = true;
    }
}

MetricsMonitor::MetricsMonitor(BlockList& blocklist, Storage& storage, const XdpMaps& maps,
                               const std::atomic<bool>& enforce_mode, CounterSource counters)
    : blocklist_(blocklist), storage_(storage), maps_(maps), enforce_mode_(enforce_mode), counters_(std::move(counters)) {
    thread_ = std::jthread{[this](std::stop_token st) { run(st); }};
}

void MetricsMonitor::run(std::stop_token st) {
    std::uint64_t last_dropped = 0;
    auto write_counters = [this] {
        if (counters_) storage_.write_counters(static_cast<std::uint64_t>(time(nullptr)), counters_());
    };
    for (unsigned tick = 0; !st.stop_requested(); ++tick) {
        if (stop_within_a_second(st)) break;
        if (tick % 5 == 0) write_counters();
        auto [dropped, passed, tcp, udp, icmp, other] = blocklist_.get_stats();
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        storage_.insert_metrics(ts.tv_sec, dropped, passed, tcp, udp, icmp, other, maps_.syn_limit(),
                                enforce_mode_ ? "ENFORCE" : "DETECT");
        std::uint64_t delta = (dropped >= last_dropped) ? (dropped - last_dropped) : 0;
        if (delta > 0) {
            std::string rate_str = std::to_string(delta) + "/s";
            if (delta >= 1'000'000) {
                char buf[32];
                std::snprintf(buf, sizeof(buf), " (%.2fM/s)", static_cast<double>(delta) / 1'000'000.0);
                rate_str += buf;
            }
            print_log("[DROPPING]", "total=" + std::to_string(dropped) + " rate=" + rate_str, "\x1b[31m");
        }
        last_dropped = dropped;
    }
    write_counters();  // the final values
}
