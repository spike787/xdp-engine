// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>          // XDP_DROP, XDP_PASS, struct xdp_md, BPF_MAP_TYPE_* constants
#include <linux/if_ether.h>     // struct ethhdr, ETH_P_IP, ETH_P_IPV6
#include <linux/ip.h>           // struct iphdr (IPv4 header layout)
#include <linux/ipv6.h>         // struct ipv6hdr (IPv6 fixed header layout)
#include <bpf/bpf_helpers.h>    // SEC(), __uint(), __type(), bpf_map_lookup_elem()
#include <bpf/bpf_endian.h>     // bpf_htons() for byte-order conversion
#include "common.h"

#include <linux/tcp.h>          // struct tcphdr
#include <linux/udp.h>          // struct udphdr
#include <linux/in.h>           // IPPROTO_TCP
#include <linux/in6.h>          // IPPROTO_ICMPV6

/* Minimal ICMP header, defined here because <linux/icmp.h> pulls in libc
 * socket headers that don't build for the BPF target. */
#define ICMP_ECHO 8
struct icmphdr {
    __u8  type;
    __u8  code;
    __be16 checksum;
};

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

#define IP_FRAG_OFFSET_MASK 0x1FFF   /* non-zero => not the first fragment */
#define ICMPV6_ECHO_REQUEST 128

/* IPv6 extension headers walked to find the transport header */
#define NEXTHDR_HOP      0
#define NEXTHDR_ROUTING  43
#define NEXTHDR_FRAGMENT 44
#define NEXTHDR_AUTH     51
#define NEXTHDR_DEST     60
/* IPv6 extension headers walked to find the transport header. A longer
 * chain is dropped (as many routers do, RFC 9098): it would otherwise hide
 * the TCP/UDP header from every detector. */
#define MAX_EXT_HDRS     8

struct ipv6_opt_hdr_min {
    __u8 nexthdr;
    __u8 hdrlen;
};
struct ipv6_frag_hdr_min {
    __u8   nexthdr;
    __u8   reserved;
    __be16 frag_off;   /* offset in 8-byte units << 3 | flags */
    __be32 id;
};
#define DEFAULT_SYN_LIMIT   200      /* used while the limits map is unset (all zero) */

/* ---------- allow / block: LPM tries over 128-bit addresses ----------
 * Exact addresses and ranges, IPv4 (as ::ffff:a.b.c.d) and IPv6 alike.
 * Lookup takes the longest matching prefix. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key);
    __type(value, __u8);
} allowed_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key);
    __type(value, struct block_record);   /* drop counter + expiry */
} blocked_ips SEC(".maps");

/* Port blocks and slow-downs (struct scoped_record). Looked up only once
 * limits[LIMIT_SCOPED] says there has been an entry, so hosts that never
 * use them pay nothing. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key);
    __type(value, struct scoped_record);
} scoped_ips SEC(".maps");

/* The port filter: two bits per port (PORT_*), see common.h */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, PORT_FILTER_ENTRIES);
    __type(key, __u32);
    __type(value, __u64);
} port_filter SEC(".maps");

/* Sources allowed on a PORT_SOURCES port */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct port_src_key);
    __type(value, __u8);
} port_sources SEC(".maps");

/* New connections the filter dropped (or, in test mode, would have), per
 * port: key = proto_index << 16 | port */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u64);
} filter_hits SEC(".maps");

/* global counters, one slot per CPU: 0 = dropped, 1 = passed */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

/* events for user space (struct drop_event) */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} events SEC(".maps");

/* per-CPU, per-reason event budget and loss counters (struct event_budget) */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, EVENT_REASONS);
    __type(key, __u32);
    __type(value, struct event_budget);
} event_budget SEC(".maps");

/* SYN rate per source; the excess is dropped */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct addr16);
    __type(value, struct rate_state_record);
} rate_state SEC(".maps");

/* config limits (LIMIT_* in common.h; 0 = default) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, LIMIT_COUNT);
    __type(key, __u32);
    __type(value, __u32);
} limits SEC(".maps");

/* Port-scan tracking per source. Probes are SYN-only and "stealth" TCP
 * packets and UDP to non-ephemeral ports; each probe sets a bit for its
 * (protocol, port) in a small bitmap, and the count of set bits is the
 * number of different ports probed. Two windows: 5 s catches ordinary
 * scans quickly, 5 minutes catches scans paced to stay under the short
 * one (nmap -T1/-T2, --scan-delay). */
struct probe_state_record {
    __u64 fast_start_ns;
    __u64 slow_start_ns;
    __u64 fast_bits[2];    // 128-bit bitmap for the 5 s window
    __u64 slow_bits[4];    // 256-bit bitmap for the 5 min window
    __u16 fast_count;
    __u16 slow_count;
    __u8  fast_reported;
    __u8  slow_reported;
    __u8  kinds;           // SCAN_KIND_* seen since the slow window started
    __u8  pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct addr16);
    __type(value, struct probe_state_record);
} probe_state SEC(".maps");

/* ICMP sweep tracking: different destination addresses pinged by one
 * source within 60 s. A monitor pings the same one to three addresses
 * again and again; a sweep pings many different ones. */
struct icmp_sweep_record {
    __u64 start_ns;
    __u64 bits;            // 64-bit bitmap of destination addresses
    __u8  count;
    __u8  reported;
    __u8  pad[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct addr16);
    __type(value, struct icmp_sweep_record);
} icmp_sweep_state SEC(".maps");

/* UDP rate per source (sliding, as for SYN), alert only - UDP isn't dropped here */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct addr16);
    __type(value, struct rate_state_record);
} udp_rate_state SEC(".maps");

/* totals the engine reads every second (struct surge_counter, common.h) */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct surge_counter);
} surge SEC(".maps");

/* packets per transport: 0 = TCP, 1 = UDP, 2 = ICMP / ICMPv6, 3 = other */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} proto_stats SEC(".maps");

/* Blocked packets dropped on this CPU since load. A blocked entry's shared
 * `hits` counter is only written every HITS_STEP of these, so a flood from
 * one source doesn't make every CPU write the same cache line per packet. */
#define HITS_STEP 64
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_ticks SEC(".maps");

static __always_inline void bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v) (*v)++;                 /* per-CPU: no other CPU touches this slot */
}

static __always_inline void bump_proto(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&proto_stats, &idx);
    if (v) (*v)++;
}

static __always_inline __u32 limit_or(__u32 idx, __u32 dflt)
{
    __u32 *v = bpf_map_lookup_elem(&limits, &idx);
    return (v && *v) ? *v : dflt;
}

/* Send an event if this reason still has budget this second on this CPU. */
static __always_inline void emit(const struct addr16 *src, __u32 reason, __u64 hits, __u32 detail, __u64 now)
{
    __u32 r = reason & (EVENT_REASONS - 1);
    struct event_budget *b = bpf_map_lookup_elem(&event_budget, &r);
    if (b) {
        if (now - b->window_start_ns >= 1000000000ULL) {
            b->window_start_ns = now;
            b->sent = 0;
        }
        if (b->sent >= EVENT_BUDGET_PER_SEC) {
            b->suppressed++;
            return;
        }
        b->sent++;
    }
    struct drop_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        if (b) b->lost++;
        return;
    }
    e->ts_ns = now;
    e->src = *src;
    e->reason = reason;
    e->detail = detail;
    e->total_hits = hits;
    bpf_ringbuf_submit(e, 0);
}

/* One probe from `key` to (proto, port). Emits REASON_PORTSCAN once per
 * window when enough different ports have been probed. */
static __always_inline void record_probe(const struct addr16 *key, __u32 flags, __u8 proto, __u16 port,
                                         __u8 kind, __u64 now)
{
    __u32 h = ((__u32)proto << 16 | port) * 2654435761u;
    __u32 fb = (h >> 24) & 127, sb = (h >> 24) & 255;
    struct probe_state_record *ps = bpf_map_lookup_elem(&probe_state, key);
    if (!ps) {
        struct probe_state_record n = {};
        n.fast_start_ns = now;
        n.slow_start_ns = now;
        n.fast_bits[(fb >> 6) & 1] = 1ULL << (fb & 63);
        n.slow_bits[(sb >> 6) & 3] = 1ULL << (sb & 63);
        n.fast_count = 1;
        n.slow_count = 1;
        n.kinds = kind;
        bpf_map_update_elem(&probe_state, key, &n, BPF_ANY);
        return;
    }
    if (now - ps->fast_start_ns >= 5000000000ULL) {
        ps->fast_start_ns = now;
        ps->fast_bits[0] = 0;
        ps->fast_bits[1] = 0;
        ps->fast_count = 0;
        ps->fast_reported = 0;
    }
    if (now - ps->slow_start_ns >= 300000000000ULL) {
        ps->slow_start_ns = now;
        ps->slow_bits[0] = 0;
        ps->slow_bits[1] = 0;
        ps->slow_bits[2] = 0;
        ps->slow_bits[3] = 0;
        ps->slow_count = 0;
        ps->slow_reported = 0;
        ps->kinds = 0;
    }
    ps->kinds |= kind;
    __u64 fm = 1ULL << (fb & 63), sm = 1ULL << (sb & 63);
    __u32 fw = (fb >> 6) & 1, sw = (sb >> 6) & 3;
    if (!(ps->fast_bits[fw] & fm)) {
        ps->fast_bits[fw] |= fm;
        ps->fast_count++;
    }
    if (!(ps->slow_bits[sw] & sm)) {
        ps->slow_bits[sw] |= sm;
        ps->slow_count++;
    }
    if (!ps->fast_reported && ps->fast_count >= limit_or(LIMIT_SCAN_FAST, 10)) {
        ps->fast_reported = 1;
        ps->slow_reported = 1;   // one event per scan, not one per window
        emit(key, REASON_PORTSCAN, ps->fast_count, ps->kinds | flags, now);
    } else if (!ps->slow_reported && ps->slow_count >= limit_or(LIMIT_SCAN_SLOW, 20)) {
        ps->slow_reported = 1;
        emit(key, REASON_PORTSCAN, ps->slow_count, ps->kinds | SCAN_SLOW | flags, now);
    }
}

/* Echo request from `key` to a destination whose address hashes to `dhash`. */
static __always_inline void record_echo(const struct addr16 *key, __u32 flags, __u32 dhash, __u64 now)
{
    __u64 m = 1ULL << ((dhash * 2654435761u) >> 26);   /* 0..63 */
    struct icmp_sweep_record *sw = bpf_map_lookup_elem(&icmp_sweep_state, key);
    if (!sw) {
        struct icmp_sweep_record n = {};
        n.start_ns = now;
        n.bits = m;
        n.count = 1;
        bpf_map_update_elem(&icmp_sweep_state, key, &n, BPF_ANY);
        return;
    }
    if (now - sw->start_ns >= 60000000000ULL) {
        sw->start_ns = now;
        sw->bits = 0;
        sw->count = 0;
        sw->reported = 0;
    }
    if (!(sw->bits & m)) {
        sw->bits |= m;
        if (sw->count < 255) sw->count++;
    }
    if (!sw->reported && sw->count >= 5) {
        sw->reported = 1;
        emit(key, REASON_ICMPSWEEP, sw->count, flags, now);
    }
}

#define NS_PER_SEC 1000000000ULL

/* Counts one packet in `rs` and says whether the sliding-window rate is
 * now over `limit`. One CPU moves the window on (compare-and-swap on its
 * start), taking the old count atomically, so a source spread over several
 * CPUs is neither double-reset nor undercounted. Returns the new count in
 * this window through `count_out`. */
static __always_inline int rate_over(struct rate_state_record *rs, __u64 now, __u64 limit, __u64 *count_out)
{
    __u64 win = now - (now % NS_PER_SEC);
    __u64 start = rs->window_start_ns;
    if (start != win && __sync_val_compare_and_swap(&rs->window_start_ns, start, win) == start) {
        __u64 old = __sync_lock_test_and_set(&rs->count, 0);
        rs->prev = (win - start == NS_PER_SEC) ? old : 0;
    }
    __u64 count = __sync_fetch_and_add(&rs->count, 1) + 1;
    *count_out = count;
    /* prev * (part of the previous window still in the last second) +
     * count > limit, in nanosecond units to avoid rounding */
    __u64 into = now - win;
    return rs->prev * (NS_PER_SEC - into) + count * NS_PER_SEC > limit * NS_PER_SEC;
}

static __always_inline void new_rate_record(struct rate_state_record *n, __u64 now)
{
    n->window_start_ns = now - (now % NS_PER_SEC);
    n->count = 1;
}

/* UDP to a non-ephemeral port: scan probe, per-source rate, flood totals. */
static __always_inline void record_udp(const struct addr16 *key, __u32 flags, const struct addr16 *src,
                                       __u16 dport, __u64 now)
{
    record_probe(key, flags, IPPROTO_UDP, dport, SCAN_KIND_UDP, now);
    __u32 zero = 0;
    struct surge_counter *sc = bpf_map_lookup_elem(&surge, &zero);
    if (sc) {
        sc->udp++;
        sc->last_udp_src = *src;
    }
    struct rate_state_record *ur = bpf_map_lookup_elem(&udp_rate_state, key);
    if (!ur) {
        struct rate_state_record n = {};
        new_rate_record(&n, now);
        bpf_map_update_elem(&udp_rate_state, key, &n, BPF_ANY);
        return;
    }
    __u64 c;
    if (rate_over(ur, now, limit_or(LIMIT_UDP_ALERT_PPS, 250), &c) && ur->reported_window != ur->window_start_ns) {
        ur->reported_window = ur->window_start_ns;   /* once per window */
        emit(key, REASON_UDPFLOOD, c, flags, now);
    }
}

/* TCP: stealth probes, SYN probes, SYN rate limit. Returns 1 to drop. */
/* TCP flags byte (offset 13 of the header) */
#define TCPF_FIN 0x01
#define TCPF_SYN 0x02
#define TCPF_RST 0x04
#define TCPF_ACK 0x10

/* TCP: stealth probes, SYN probes, SYN rate limit. Returns 1 to drop. */
static __always_inline int record_tcp(const struct addr16 *key, __u32 flags, const struct addr16 *src,
                                      __u8 tflags, __u16 dport, __u64 now)
{
    int fin = tflags & TCPF_FIN, syn = tflags & TCPF_SYN, rst = tflags & TCPF_RST, ack = tflags & TCPF_ACK;
    /* Stealth scan probes: FIN, NULL (no flags), XMAS (FIN+PSH+URG) and the
     * like - no ACK, SYN or RST, which no packet of a real connection
     * lacks - or SYN together with FIN or RST. */
    if ((!ack && !syn && !rst) || (syn && (fin || rst)))
        record_probe(key, flags, IPPROTO_TCP, dport, SCAN_KIND_STEALTH, now);

    if (!(syn && !ack && !fin && !rst)) return 0;

    record_probe(key, flags, IPPROTO_TCP, dport, SCAN_KIND_SYN, now);
    __u32 zero = 0;
    struct surge_counter *sc = bpf_map_lookup_elem(&surge, &zero);
    if (sc) {
        sc->syn++;
        sc->last_syn_src = *src;
    }
    /* An ARRAY map always exists and starts zeroed, so "unset" reads as 0:
     * 0 means "use the default", or every first SYN would be dropped. */
    __u32 limit_val = limit_or(LIMIT_SYN_PPS, DEFAULT_SYN_LIMIT);
    struct rate_state_record *rs = bpf_map_lookup_elem(&rate_state, key);
    if (!rs) {
        struct rate_state_record n = {};
        new_rate_record(&n, now);
        bpf_map_update_elem(&rate_state, key, &n, BPF_ANY);
        return 0;
    }
    __u64 count;
    if (!rate_over(rs, now, limit_val, &count)) return 0;
    /* one event when a source first goes over the limit in a window, then
     * one per 4096 packets */
    if (rs->reported_window != rs->window_start_ns || (count % 4096) == 0) {
        rs->reported_window = rs->window_start_ns;
        emit(key, REASON_RATELIMIT, count, flags, now);
    }
    return 1;
}

/* Counts a drop in a scoped entry: the first at once, then in steps of
 * HITS_STEP per CPU, as for blocked_ips. */
static __always_inline void scoped_hit(struct scoped_record *r)
{
    __u32 zero = 0;
    __u64 *tick = bpf_map_lookup_elem(&drop_ticks, &zero);
    if (r->hits == 0)
        __sync_fetch_and_add(&r->hits, 1);
    else if (tick && (++(*tick) % HITS_STEP) == 0)
        __sync_fetch_and_add(&r->hits, HITS_STEP);
}

/* Whether a scoped entry drops this packet: a port block on its port, or
 * a slow-down over its rate. `dport` is 0 when the packet has no port
 * (other protocols, later fragments): a port block passes it. */
static __always_inline int scoped_drop(const struct lpm_key *lk, __u8 proto, __u16 dport, __u64 now)
{
    struct scoped_record *r = bpf_map_lookup_elem(&scoped_ips, lk);
    if (!r || (r->expires_at_ns && now > r->expires_at_ns))
        return 0;
    int match = r->ports[0] == 0;   /* no ports: every packet */
    if (!match && dport) {
#pragma unroll
        for (int i = 0; i < SCOPE_MAX_PORTS; i++) {
            if (r->ports[i] == dport && r->protos[i] == proto)
                match = 1;
        }
    }
    if (!match)
        return 0;
    __u32 rate = r->rate_pps;
    if (rate == 0) {
        scoped_hit(r);
        return 1;
    }
    /* At most `rate` packets a second, in bursts of up to a second's
     * worth (GCRA: next_ns is when the next packet is due). CPUs race on
     * next_ns; a few extra packets may pass, none is wrongly held. */
    __u64 interval = NS_PER_SEC / rate;
    __u64 due = r->next_ns;
    if (due < now)
        due = now;
    if (due - now > NS_PER_SEC) {
        scoped_hit(r);
        return 1;
    }
    r->next_ns = due + interval;
    return 0;
}

/* Whether the port filter drops this new connection (FILTER_ON), and
 * count it either way. pidx: 0 TCP, 1 UDP. */
static __always_inline int filter_drop(const struct lpm_key *lk, __u32 pidx, __u8 proto, __u16 dport, __u32 mode)
{
    __u32 bit = pidx * 65536 + dport;
    __u32 idx = bit >> 5;
    __u64 *w = bpf_map_lookup_elem(&port_filter, &idx);
    __u32 state = w ? (__u32)((*w >> ((bit & 31) * 2)) & 3) : PORT_CLOSED;
    if (state == PORT_OPEN)
        return 0;
    if (state == PORT_SOURCES) {
        struct port_src_key k = {};
        k.prefixlen = 160;
        k.proto = proto;
        k.port = bpf_htons(dport);
        k.addr[0] = lk->addr[0];
        k.addr[1] = lk->addr[1];
        k.addr[2] = lk->addr[2];
        k.addr[3] = lk->addr[3];
        if (bpf_map_lookup_elem(&port_sources, &k))
            return 0;
    }
    __u32 hk = pidx << 16 | dport;
    __u64 *c = bpf_map_lookup_elem(&filter_hits, &hk);
    if (c) {
        (*c)++;
    } else {
        __u64 one = 1;
        bpf_map_update_elem(&filter_hits, &hk, &one, BPF_NOEXIST);
    }
    return mode == FILTER_ON;
}

/* What the parsing found, handed to after_parse() through a per-CPU
 * scratch slot. */
struct pkt_info {
    struct addr16 src;     /* the source */
    struct addr16 key;     /* detection key: the IPv4 address, or the IPv6 /64 */
    __u32 key_flags;       /* EVENT_SRC_PREFIX64 for IPv6 */
    __u32 dhash;           /* destination, folded, for sweep counting */
    __u16 dport;           /* TCP / UDP destination port; 0 if none */
    __u8 l4proto;
    __u8 first_fragment;
    __u8 have_l4;          /* the transport header was in the packet */
    __u8 tcp_flags;
    __u8 icmp_type;
    __u8 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pkt_info);
} scratch SEC(".maps");

/* Everything after the parsing and the allow / block lists: detection,
 * port blocks, slow-downs and the port filter, and the verdict. A function
 * of its own (not inlined, not static), so the verifier checks it once
 * instead of once for every path through the header parsing - the IPv6
 * extension headers alone make thousands. Its input is in `scratch`. */
__noinline int after_parse(__u32 unused)
{
    __u32 zero = 0;
    struct pkt_info *pi = bpf_map_lookup_elem(&scratch, &zero);
    if (!pi)
        return XDP_PASS;
    __u64 now = bpf_ktime_get_ns();
    struct addr16 key = pi->key;
    struct addr16 src = pi->src;
    __u32 kf = pi->key_flags;
    __u8 proto = pi->l4proto;
    __u16 dport = 0;
    int new_conn = 0;
    __u32 pidx = 0;

    if (pi->first_fragment && pi->have_l4) {
        if (proto == IPPROTO_TCP) {
            dport = pi->dport;
            if (record_tcp(&key, kf, &src, pi->tcp_flags, dport, now)) {
                bump(0);
                return XDP_DROP;
            }
            new_conn = (pi->tcp_flags & (TCPF_SYN | TCPF_ACK)) == TCPF_SYN;
        } else if (proto == IPPROTO_UDP) {
            /* UDP to an ephemeral port (32768+, Linux's default client
             * range) is almost always a reply to something this host sent
             * (DNS, NTP, QUIC answers), so it isn't counted.
             * limits[LIMIT_UDP_COUNT_BELOW] moves that line, for services
             * on high ports (WireGuard on 51820); 65536 counts every port. */
            dport = pi->dport;
            pidx = 1;
            if (dport < limit_or(LIMIT_UDP_COUNT_BELOW, 32768)) {
                record_udp(&key, kf, &src, dport, now);
                new_conn = 1;
            }
        } else if ((proto == IPPROTO_ICMP && pi->icmp_type == ICMP_ECHO) ||
                   (proto == IPPROTO_ICMPV6 && pi->icmp_type == ICMPV6_ECHO_REQUEST)) {
            /* Only echo requests count: replies, errors and IPv6 neighbour
             * discovery are not probing. */
            record_echo(&key, kf, pi->dhash, now);
        }
    }

    struct lpm_key lk = {.prefixlen = 128};
    lk.addr[0] = src.w[0];
    lk.addr[1] = src.w[1];
    lk.addr[2] = src.w[2];
    lk.addr[3] = src.w[3];
    if (limit_or(LIMIT_SCOPED, 0) && scoped_drop(&lk, proto, dport, now)) {
        bump(0);
        return XDP_DROP;
    }
    if (new_conn) {
        __u32 mode = limit_or(LIMIT_FILTER, FILTER_OFF);
        if (mode != FILTER_OFF && filter_drop(&lk, pidx, proto, dport, mode)) {
            bump(0);
            return XDP_DROP;
        }
    }
    bump(1);
    return XDP_PASS;
}

SEC("xdp")
int xdp_firewall(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    /* Every access must be proven in bounds before it happens, or the
     * verifier refuses to load the program. */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    /* VLAN (802.1Q / 802.1ad): skip up to two tags; a third is dropped,
     * as the stack would (it couldn't see past it either) */
    __be16 h_proto = eth->h_proto;
    void *l3 = (void *)(eth + 1);
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
            struct vlan_hdr *vh = l3;
            if ((void *)(vh + 1) > data_end)
                return XDP_PASS;
            h_proto = vh->h_vlan_encapsulated_proto;
            l3 = (void *)(vh + 1);
        }
    }
    if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
        bump(0);
        return XDP_DROP;
    }

    struct addr16 src = {};   /* the source, 16 bytes */
    struct addr16 key = {};   /* detection key: the IPv4 address, or the IPv6 /64 */
    __u32 key_flags = 0;      /* EVENT_SRC_PREFIX64 for IPv6 */
    __u32 dhash = 0;          /* destination address, folded, for sweep counting */
    __u8 l4proto = 0;
    int first_fragment = 1;
    int chain_too_long = 0;   /* IPv6: more extension headers than MAX_EXT_HDRS */
    void *l4 = 0;

    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = l3;
        if ((void *)(ip + 1) > data_end || ip->ihl < 5)
            return XDP_PASS;
        src.w[2] = bpf_htonl(0x0000ffff);    /* ::ffff:a.b.c.d */
        src.w[3] = ip->saddr;
        key = src;
        dhash = ip->daddr;
        l4proto = ip->protocol;
        first_fragment = !(ip->frag_off & bpf_htons(IP_FRAG_OFFSET_MASK));
        l4 = (void *)ip + (ip->ihl * 4);
    } else if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = l3;
        if ((void *)(ip6 + 1) > data_end)
            return XDP_PASS;
        __builtin_memcpy(&src, &ip6->saddr, 16);
        key.w[0] = src.w[0];                 /* the /64 */
        key.w[1] = src.w[1];
        key_flags = EVENT_SRC_PREFIX64;
        dhash = ip6->daddr.in6_u.u6_addr32[0] ^ ip6->daddr.in6_u.u6_addr32[1] ^
                ip6->daddr.in6_u.u6_addr32[2] ^ ip6->daddr.in6_u.u6_addr32[3];
        __u8 nh = ip6->nexthdr;
        void *cur = (void *)(ip6 + 1);
        /* walk extension headers to the transport header */
#pragma unroll
        for (int i = 0; i < MAX_EXT_HDRS; i++) {
            if (nh == NEXTHDR_HOP || nh == NEXTHDR_ROUTING || nh == NEXTHDR_DEST) {
                struct ipv6_opt_hdr_min *oh = cur;
                if ((void *)(oh + 1) > data_end)
                    return XDP_PASS;
                nh = oh->nexthdr;
                cur += ((__u32)oh->hdrlen + 1) * 8;
            } else if (nh == NEXTHDR_AUTH) {
                struct ipv6_opt_hdr_min *oh = cur;
                if ((void *)(oh + 1) > data_end)
                    return XDP_PASS;
                nh = oh->nexthdr;
                cur += ((__u32)oh->hdrlen + 2) * 4;
            } else if (nh == NEXTHDR_FRAGMENT) {
                struct ipv6_frag_hdr_min *fh = cur;
                if ((void *)(fh + 1) > data_end)
                    return XDP_PASS;
                if (fh->frag_off & bpf_htons(0xFFF8))
                    first_fragment = 0;
                nh = fh->nexthdr;
                cur += sizeof(*fh);
            } else {
                break;
            }
        }
        if (nh == NEXTHDR_HOP || nh == NEXTHDR_ROUTING || nh == NEXTHDR_DEST || nh == NEXTHDR_AUTH ||
            nh == NEXTHDR_FRAGMENT)
            chain_too_long = 1;
        l4proto = nh;
        l4 = cur;
    } else {
        return XDP_PASS;   /* ARP and the like */
    }

    if (l4proto == IPPROTO_TCP) bump_proto(0);
    else if (l4proto == IPPROTO_UDP) bump_proto(1);
    else if (l4proto == IPPROTO_ICMP || l4proto == IPPROTO_ICMPV6) bump_proto(2);
    else bump_proto(3);

    /* ---- allowlist first, then blocklist (longest matching prefix) ---- */
    struct lpm_key lk = {.prefixlen = 128};
    lk.addr[0] = src.w[0];
    lk.addr[1] = src.w[1];
    lk.addr[2] = src.w[2];
    lk.addr[3] = src.w[3];
    if (bpf_map_lookup_elem(&allowed_ips, &lk)) {
        bump(1);
        return XDP_PASS;
    }
    __u64 now = bpf_ktime_get_ns();
    struct block_record *rec = bpf_map_lookup_elem(&blocked_ips, &lk);
    if (rec && (rec->expires_at_ns == 0 || now <= rec->expires_at_ns)) {
        bump(0);
        /* The first drop of an entry counts and reports at once. After
         * that, `hits` moves in steps of HITS_STEP, one write per
         * HITS_STEP drops on a CPU, and each step reports (the event budget
         * and user space thin these out further). */
        __u32 zero = 0;
        __u64 *tick = bpf_map_lookup_elem(&drop_ticks, &zero);
        if (rec->hits == 0) {
            if (__sync_fetch_and_add(&rec->hits, 1) == 0)
                emit(&src, REASON_BLOCKLIST, 1, 0, now);
        } else if (tick && (++(*tick) % HITS_STEP) == 0) {
            __u64 hits = __sync_fetch_and_add(&rec->hits, HITS_STEP) + HITS_STEP;
            emit(&src, REASON_BLOCKLIST, hits, 0, now);
        }
        return XDP_DROP;
    }
    /* An expired entry passes; bouncer-xdp deletes it. */

    if (chain_too_long) {
        bump(0);
        return XDP_DROP;
    }

    /* ---- the rest (after_parse): what the transport header says ---- */
    __u32 zero = 0;
    struct pkt_info *pi = bpf_map_lookup_elem(&scratch, &zero);
    if (!pi) {
        bump(1);
        return XDP_PASS;
    }
    pi->src = src;
    pi->key = key;
    pi->key_flags = key_flags;
    pi->dhash = dhash;
    pi->l4proto = l4proto;
    pi->first_fragment = first_fragment;
    pi->have_l4 = 0;
    pi->dport = 0;
    pi->tcp_flags = 0;
    pi->icmp_type = 0;
    if (first_fragment) {
        if (l4proto == IPPROTO_TCP) {
            struct tcphdr *tcp = l4;
            if ((void *)(tcp + 1) <= data_end) {
                pi->have_l4 = 1;
                pi->dport = bpf_ntohs(tcp->dest);
                pi->tcp_flags = ((__u8 *)tcp)[13];
            }
        } else if (l4proto == IPPROTO_UDP) {
            struct udphdr *udp = l4;
            if ((void *)(udp + 1) <= data_end) {
                pi->have_l4 = 1;
                pi->dport = bpf_ntohs(udp->dest);
            }
        } else if (l4proto == IPPROTO_ICMP || l4proto == IPPROTO_ICMPV6) {
            struct icmphdr *icmp = l4;
            if ((void *)(icmp + 1) <= data_end) {
                pi->have_l4 = 1;
                pi->icmp_type = icmp->type;
            }
        }
    }
    return after_parse(0);
}

char LICENSE[] SEC("license") = "GPL";
