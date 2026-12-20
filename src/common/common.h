// SPDX-License-Identifier: MIT
#ifndef COMMON_H
#define COMMON_H

// __u32/__u64: shared by the BPF program and user space, so this header
// brings them itself rather than relying on what was included before it.
#include <linux/types.h>

/* 
 * Shared header between kernel (eBPF) and user space (C++).
 * Use standard fixed-width types compatible with both.
 */
/*
 * Addresses: every address is 16 bytes in network byte order. IPv4 is
 * stored IPv4-mapped (::ffff:a.b.c.d, RFC 4291), so one set of maps and
 * one code path serve both families, and an IPv4 range a.b.c.0/24 is the
 * 128-bit prefix ::ffff:a.b.c.0/120.
 */
struct addr16 {
    __u32 w[4];
};

/* Key of the allow / block LPM tries: the first `prefixlen` bits of addr. */
struct lpm_key {
    __u32 prefixlen;   /* host byte order, 0..128 */
    __u32 addr[4];     /* network byte order */
};

struct block_record {
    __u64 hits;
    __u64 expires_at_ns; // CLOCK_MONOTONIC (bpf_ktime_get_ns); 0 means permanent
};

/* scoped_ips: an address or range blocked only on some destination ports,
 * or slowed down. Same keys as blocked_ips; a full block there wins.
 *   rate_pps 0  drop packets to `ports`
 *   rate_pps N  let at most N packets a second through (to `ports`, or to
 *               any port when ports[0] is 0), the rest dropped */
#define SCOPE_MAX_PORTS 8
struct scoped_record {
    __u64 hits;                     // packets dropped
    __u64 expires_at_ns;            // CLOCK_MONOTONIC; 0 means permanent
    __u64 next_ns;                  // throttle: when the next packet is due
    __u32 rate_pps;
    __u16 ports[SCOPE_MAX_PORTS];   // host byte order; 0 = unused
    __u8  protos[SCOPE_MAX_PORTS];  // IPPROTO_TCP or IPPROTO_UDP, per port
    __u32 pad;
};

/* The port filter (filter.yaml): what new connections may reach. A new
 * connection is a TCP SYN without ACK, or UDP to a port below
 * limits[LIMIT_UDP_COUNT_BELOW] (replies come to higher ports). Each port
 * has two bits in port_filter (ARRAY of __u64, 32 ports per entry; TCP
 * ports first, then UDP: bit = proto_index * 65536 + port). */
#define PORT_CLOSED  0   // dropped while the filter is on
#define PORT_OPEN    1
#define PORT_SOURCES 2   // open to the sources in port_sources only
#define PORT_FILTER_ENTRIES (2 * 65536 / 32)

/* port_sources: LPM trie over protocol, port and source. prefixlen counts
 * from `proto`: 32 (protocol, zero, port) plus the source's prefix. */
struct port_src_key {
    __u32 prefixlen;
    __u8  proto;       // IPPROTO_TCP or IPPROTO_UDP
    __u8  zero;
    __u16 port;        // network byte order
    __u32 addr[4];     // network byte order, IPv4-mapped for IPv4
};

#define FILTER_OFF  0
#define FILTER_ON   1
#define FILTER_TEST 2   // count what would be dropped, drop nothing

/* Packets per second from one source (rate_state, udp_rate_state), as a
 * sliding window: the count in the current one-second window plus the
 * previous window's count weighted by how much of it still lies within the
 * last second. A fixed window would let 2x the limit through around each
 * boundary. */
struct rate_state_record {
    __u64 window_start_ns;   // start of the current window, a whole second of CLOCK_MONOTONIC
    __u64 count;             // this window
    __u64 prev;              // the window before, if it was the one just before
    __u64 reported_window;   // window_start_ns of the last over-limit event
};

/* Event sent from XDP to user space: a drop, or something detected */
struct drop_event {
    __u64 ts_ns;          // Timestamp (bpf_ktime_get_ns)
    struct addr16 src;    // Source (IPv4-mapped for IPv4; the /64 for IPv6 detections, see EVENT_SRC_PREFIX64)
    __u32 reason;         // REASON_*
    __u32 detail;         // REASON_PORTSCAN: SCAN_KIND_* bits; EVENT_SRC_PREFIX64
    __u64 total_hits;     // Count behind the event (drops, ports, pps, destinations)
};

/* drop_event.detail: `src` is an IPv6 /64, not one address. Detection state
 * for IPv6 is kept per /64, because one host normally holds a whole /64 and
 * can use a new address from it for every packet. */
#define EVENT_SRC_PREFIX64 0x10000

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
#define LIMIT_SCAN_SLOW      3  // different ports in 5 min that make a slow port scan (20)
#define LIMIT_UDP_COUNT_BELOW 4 // UDP is counted only to ports below this (32768; 65536 = all)
/* Not read by the program: bouncer-xdp publishes its --min-prefix4/6 here,
 * plus one (0 = not published), so the engine writes no block into
 * blocked_ips that the bouncer itself would refuse. */
#define LIMIT_MIN_PREFIX4    5
#define LIMIT_MIN_PREFIX6    6
#define LIMIT_FILTER         7  // FILTER_OFF / FILTER_ON / FILTER_TEST
#define LIMIT_SCOPED         8  // non-zero once scoped_ips holds (or held) an entry
#define LIMIT_COUNT          9

/* Per-CPU packet counters the engine reads every second to spot floods
 * from many (forged) sources, which no per-source counter can see. */
struct surge_counter {
    __u64 syn;                  // SYN-only packets
    __u64 udp;                  // UDP to non-ephemeral ports
    struct addr16 last_syn_src; // a recent source, to name in the alert
    struct addr16 last_udp_src;
};

/* Per-CPU, per-reason budget for ring-buffer events: at most
 * EVENT_BUDGET_PER_SEC events of one reason per CPU per second, so a flood
 * of one kind can't crowd the others out of the ring buffer. What's held
 * back, and what the ring buffer had no room for, is counted. */
#define EVENT_BUDGET_PER_SEC 1000
#define EVENT_REASONS        8
struct event_budget {
    __u64 window_start_ns;
    __u32 sent;
    __u32 pad;
    __u64 suppressed;   // over budget
    __u64 lost;         // ring buffer full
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
