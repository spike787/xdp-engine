// SPDX-License-Identifier: MIT
// kernel_events.h - what the engine reads from the XDP program: events from
// the ring buffer (scans, sweeps, floods), the whole-host SYN/UDP totals
// (surges from many sources), and the packet counters it stores once a
// second for the dashboard and /metrics.
#pragma once
#include <utility>
#include <vector>
#include <functional>

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>

#include "blocklist.h"
#include "common.h"
#include "event.h"
#include "log_detectors.h"
#include "playbook_runner.h"
#include "storage.h"
#include "xdp_maps.h"

// Turns ring-buffer records into Events. Repeats of a blocklist hit or a
// rate-limit drop from the same source within 2 s are dropped (nullopt): the
// kernel reports every one, a log line a second is plenty.
class KernelEventDecoder {
public:
    std::optional<Event> decode(const drop_event& d, std::int64_t now_ms);

private:
    std::unordered_map<std::string, std::uint64_t> last_emit_ns_;
};

// Drains the ring buffer on its own thread and hands each Event to `sink`.
// Also expires pending playbook approvals, on the same 100 ms beat.
class KernelEventReader {
public:
    KernelEventReader(int events_fd, EventCallback sink, PlaybookRunner& runner);

private:
    static int on_record(void* ctx, void* data, std::size_t size);
    EventCallback sink_;
    KernelEventDecoder decoder_;
    RingBufPtr rb_;
    std::jthread thread_;  // last: stops before rb_ is freed
};

// Once a second, compares total SYN and UDP rates against their usual level
// (surge_detector.h) and reports a traffic_surge event when one jumps.
class SurgeMonitor {
public:
    SurgeMonitor(int surge_fd, double min_syn_pps, double min_udp_pps, EventCallback sink);

private:
    void run(std::stop_token st);
    int fd_;
    double min_syn_pps_, min_udp_pps_;
    EventCallback sink_;
    std::jthread thread_;
};

// Once a second, stores the packet counters and mode (dashboard, /metrics)
// and logs the drop rate while packets are being dropped.
class MetricsMonitor {
public:
    // The engine's own counters, written to the database every few seconds
    // (and once more when stopping) for local-api's /metrics.
    using CounterSource = std::function<std::vector<std::pair<std::string, std::uint64_t>>()>;

    MetricsMonitor(BlockList& blocklist, Storage& storage, const XdpMaps& maps, const std::atomic<bool>& enforce_mode,
                   CounterSource counters = {});

    // Stops writing rows and waits for the thread (before the final
    // OFFLINE row, so nothing lands after it).
    void stop() {
        thread_.request_stop();
        if (thread_.joinable()) thread_.join();
    }

private:
    void run(std::stop_token st);
    BlockList& blocklist_;
    Storage& storage_;
    const XdpMaps& maps_;
    const std::atomic<bool>& enforce_mode_;
    CounterSource counters_;
    std::jthread thread_;
};
