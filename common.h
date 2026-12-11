// SPDX-License-Identifier: MIT
#ifndef COMMON_H
#define COMMON_H

/* 
 * Shared header between kernel (eBPF) and user space (C++).
 * Use standard fixed-width types compatible with both.
 */
struct block_record {
    __u64 hits;
    __u64 expires_at_ns; // 0 means permanent block
};

/* Event sent from XDP to user space: a drop, or something detected */
struct drop_event {
    __u64 ts_ns;      // Timestamp (bpf_ktime_get_ns)
    __u32 src_ip;     // Source address (network byte order)
    __u32 reason;     // REASON_*
    __u64 total_hits; // Count behind the event (drops, ports, pps, destinations)
    __u32 detail;     // REASON_PORTSCAN: SCAN_KIND_* bits seen in the window
    __u32 pad;
};

#define REASON_BLOCKLIST  0  // dropped: source is blocked
#define REASON_RATELIMIT  1  // SYNs from one source over the limit (dropped)
#define REASON_PORTSCAN   2  // many different ports probed (detail = kinds)
#define REASON_ICMP       3  // (no longer emitted; kept for old consumers)
#define REASON_UDPFLOOD   4  // UDP from one source over the alert rate (not dropped)
#define REASON_ICMPSWEEP  5  // echo requests to many different addresses

/* What a port scan's probes looked like (drop_event.detail) */
#define SCAN_KIND_SYN     0x1   // SYN-only (half-open or connect scan)
#define SCAN_KIND_STEALTH 0x2   // FIN / NULL / XMAS / SYN+FIN: never valid in a real connection
#define SCAN_KIND_UDP     0x4   // UDP to many ports
#define SCAN_SLOW         0x100 // reached the threshold only over the long window

/* limits map (ARRAY, key = index); 0 means "use the default" */
#define LIMIT_SYN_PPS        0  // SYNs per second per source before they are dropped (200)
#define LIMIT_UDP_ALERT_PPS  1  // UDP packets per second per source that raise udp_flood (250)
#define LIMIT_SCAN_FAST      2  // different ports in 5 s that make a port scan (10)
#define LIMIT_SCAN_SLOW      3  // different ports in 60 s that make a slow port scan (20)
#define LIMIT_COUNT          4

/* Per-CPU packet counters the engine reads every second to spot floods
 * from many (forged) sources, which no per-source counter can see. */
struct surge_counter {
    __u64 syn;          // SYN-only packets
    __u64 udp;          // UDP to non-ephemeral ports
    __u32 last_syn_src; // a recent source, to name in the alert
    __u32 last_udp_src;
};

/*
 * bouncer-xdp owns loading/attaching xdp_prog.bpf.c and pins every map it
 * defines under this bpffs directory, one file per map (named after the
 * map). engine (and any future bouncer/tool) opens the maps it needs from
 * here with bpf_obj_get() instead of loading the BPF object itself. See
 * docs/adr/0002-bouncer-xdp-separation.md.
 */
#define XDP_ENGINE_PIN_DIR "/sys/fs/bpf/xdp_engine"

#endif
