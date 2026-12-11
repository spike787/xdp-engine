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
#define DEFAULT_SYN_LIMIT   200      /* used while the limits map is unset (all zero) */

/* ---------- MAP 1: allowlist (key = source IPv4, value = boolean dummy) ---------- */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} allowed_ips SEC(".maps");

/* ---------- MAP 2: blocklist (key = source IPv4, value = drop counter) ---------- */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);   // hash table: ~O(1) lookup
    __uint(max_entries, 1000000);        // capacity is fixed at creation; the kernel preallocates
    __type(key, __u32);                // IPv4 address as 32-bit integer (network byte order)
    __type(value, struct block_record); // drop counter + expiry timestamp
} blocked_ips SEC(".maps");            // SEC(".maps") puts this into the ELF ".maps" section
// so libbpf knows to create a map from it

/* ---------- MAP 3: global counters, one slot per CPU (no lock contention) ---------- */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);            // index 0 = dropped, index 1 = passed
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

/* ---------- MAP 4: ring buffer for sampled drop events ---------- */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);   // 256 KB buffer
} events SEC(".maps");

struct rate_state_record {
    __u64 window_start_ns;
    __u32 count;
    __u32 pad;
};

/* ---------- MAP 5: LRU hash for SYN rate limiting ---------- */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1000000);
    __type(key, __u32);
    __type(value, struct rate_state_record);
} rate_state SEC(".maps");

/* ---------- MAP 6: config limits (LIMIT_* in common.h; 0 = default) ---------- */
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
 * scans quickly, 60 s catches scans paced to stay under the short one. */
struct probe_state_record {
    __u64 fast_start_ns;
    __u64 slow_start_ns;
    __u64 fast_bits[2];    // 128-bit bitmap for the 5 s window
    __u64 slow_bits[4];    // 256-bit bitmap for the 60 s window
    __u16 fast_count;
    __u16 slow_count;
    __u8  fast_reported;
    __u8  slow_reported;
    __u8  kinds;           // SCAN_KIND_* seen since the slow window started
    __u8  pad;
};

/* ---------- MAP 8: port scan state ---------- */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, __u32);    // src_ip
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
    __type(key, __u32);
    __type(value, struct icmp_sweep_record);
} icmp_sweep_state SEC(".maps");

/* Per-source UDP rate (1 s windows), alert only - UDP isn't dropped here. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, __u32);
    __type(value, struct rate_state_record);
} udp_rate_state SEC(".maps");

/* Totals the engine reads every second (struct surge_counter, common.h). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct surge_counter);
} surge SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);            // 0=TCP, 1=UDP, 2=ICMP, 3=Other
    __type(key, __u32);
    __type(value, __u64);
} proto_stats SEC(".maps");

/* Helper: increment stats[idx]. __always_inline because old BPF disallowed real function
 calls; the compiler must paste this body into the caller. */
 static __always_inline void bump(__u32 idx)
 {
     __u64 *counter = bpf_map_lookup_elem(&stats, &idx); // returns pointer into kernel memory, or NULL
     if (counter)        // MANDATORY NULL CHECK: the verifier rejects the program if you
         (*counter)++;   // dereference the pointer without checking it. No atomic needed:
 }                       // per-CPU slots are only touched by the CPU that owns them.
 
 static __always_inline void bump_proto(__u32 idx)
 {
     __u64 *counter = bpf_map_lookup_elem(&proto_stats, &idx);
     if (counter)
         (*counter)++;
 }

static __always_inline __u32 limit_or(__u32 idx, __u32 dflt)
{
    __u32 *v = bpf_map_lookup_elem(&limits, &idx);
    return (v && *v) ? *v : dflt;
}

static __always_inline void emit(__u32 src_ip, __u32 reason, __u64 hits, __u32 detail, __u64 now)
{
    struct drop_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;
    e->ts_ns = now;
    e->src_ip = src_ip;
    e->reason = reason;
    e->total_hits = hits;
    e->detail = detail;
    e->pad = 0;
    bpf_ringbuf_submit(e, 0);
}

/* One probe from src to (proto, port). Emits REASON_PORTSCAN once per
 * window when enough different ports have been probed. */
static __always_inline void record_probe(__u32 src_ip, __u8 proto, __u16 port, __u8 kind, __u64 now)
{
    __u32 h = ((__u32)proto << 16 | port) * 2654435761u;
    __u32 fb = (h >> 24) & 127, sb = (h >> 24) & 255;
    struct probe_state_record *ps = bpf_map_lookup_elem(&probe_state, &src_ip);
    if (!ps) {
        struct probe_state_record n = {};
        n.fast_start_ns = now;
        n.slow_start_ns = now;
        n.fast_bits[(fb >> 6) & 1] = 1ULL << (fb & 63);
        n.slow_bits[(sb >> 6) & 3] = 1ULL << (sb & 63);
        n.fast_count = 1;
        n.slow_count = 1;
        n.kinds = kind;
        bpf_map_update_elem(&probe_state, &src_ip, &n, BPF_ANY);
        return;
    }
    if (now - ps->fast_start_ns >= 5000000000ULL) {
        ps->fast_start_ns = now;
        ps->fast_bits[0] = 0;
        ps->fast_bits[1] = 0;
        ps->fast_count = 0;
        ps->fast_reported = 0;
    }
    if (now - ps->slow_start_ns >= 60000000000ULL) {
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
        emit(src_ip, REASON_PORTSCAN, ps->fast_count, ps->kinds, now);
    } else if (!ps->slow_reported && ps->slow_count >= limit_or(LIMIT_SCAN_SLOW, 20)) {
        ps->slow_reported = 1;
        emit(src_ip, REASON_PORTSCAN, ps->slow_count, ps->kinds | SCAN_SLOW, now);
    }
}

static __always_inline struct surge_counter *surge_ctr(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&surge, &zero);
}

 SEC("xdp")                                  // marks this function as an XDP program
 int xdp_firewall(struct xdp_md *ctx)        // ctx holds two numbers: address of first byte
 {                                           // of the packet and address just past the last byte
     void *data     = (void *)(long)ctx->data;      // ctx->data is a 32-bit field; cast via long to
     void *data_end = (void *)(long)ctx->data_end;  // make a full pointer. Start/end of the packet.

     /* ---- Layer 2: Ethernet header (14 bytes: dst MAC 6, src MAC 6, ethertype 2) ---- */
     struct ethhdr *eth = data;                     // overlay the struct on the first 14 bytes
     if ((void *)(eth + 1) > data_end) {            // POINTER ARITHMETIC: eth + 1 advances by
         return XDP_PASS;                           // sizeof(struct ethhdr) = 14 bytes, i.e. one
     }                                              // struct past eth. If that lies beyond the end of
     // the packet, the packet is too short. VERIFIER
     // RULE: you must prove every access is in
     // bounds BEFORE you touch it; otherwise load fails.

     /* ---- IPv6 (ROADMAP.md "IPv6 header parsing"): visibility only ----
      * Parses the fixed 40-byte IPv6 header far enough to classify the
      * transport protocol for proto_stats and count the packet as
      * "passed" - unlike every other ethertype below, which was (and
      * remains) completely invisible to stats. Deliberately NOT extended
      * to blocklist/allowlist/rate-limit/port-scan/ICMP-flood enforcement
      * in this phase - every map below this point is keyed by a 32-bit
      * IPv4 address, and giving IPv6 real enforcement needs its own
      * 128-bit-keyed maps, drop_event/storage/API changes, and an IPv6
      * nftables set for bouncer-nft - out of scope here, see
      * docs/adr/0008-ipv6-header-parsing.md's Known gap. Also doesn't
      * walk IPv6 extension headers (Hop-by-Hop, Routing, Fragment,
      * Destination Options) - nexthdr is read directly, so a packet
      * carrying one of those ahead of its real TCP/UDP/ICMPv6 payload is
      * classified by the extension header's own protocol number instead
      * (falls into the "other" bucket), not the payload's - also a
      * stated, not silently-wrong, limitation.
      */
     /* ---- VLAN (802.1Q / 802.1ad): skip up to two tags so a tagged frame is
      * classified by its real ethertype instead of being passed unseen. ---- */
     __be16 h_proto = eth->h_proto;
     void *l3 = (void *)(eth + 1);
     #pragma unroll
     for (int i = 0; i < 2; i++) {
         if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
             struct vlan_hdr *vh = l3;
             if ((void *)(vh + 1) > data_end) {
                 return XDP_PASS;
             }
             h_proto = vh->h_vlan_encapsulated_proto;
             l3 = (void *)(vh + 1);
         }
     }

     if (h_proto == bpf_htons(ETH_P_IPV6)) {
         struct ipv6hdr *ip6 = l3;
         if ((void *)(ip6 + 1) > data_end) {        // prove the fixed 40-byte header is in bounds
             return XDP_PASS;                       // too short to even classify - same silent-pass
         }                                          // precedent the IPv4 path below uses for this case

         if (ip6->nexthdr == IPPROTO_TCP) bump_proto(0);
         else if (ip6->nexthdr == IPPROTO_UDP) bump_proto(1);
         else if (ip6->nexthdr == IPPROTO_ICMPV6) bump_proto(2); // shares the IPv4 ICMP counter -
         else bump_proto(3);                                    // see ADR-0008 on why

         bump(1);           // this project's "passed" counter has never counted IPv6 traffic
         return XDP_PASS;   // before now (the old unconditional `!= ETH_P_IP` check below passed
     }                      // it through uncounted) - unenforced, but now visible.

     if (h_proto != bpf_htons(ETH_P_IP)) {          // EtherType is big-endian on the wire (0x0800 = IPv4).
         return XDP_PASS;                           // Not IPv4 (ARP, ...)? Let it through.
     }

     /* ---- Layer 3: IPv4 header (starts right after Ethernet) ---- */
     struct iphdr *ip = l3;                         // first byte after Ethernet (+ any VLAN tags)
     if ((void *)(ip + 1) > data_end) {             // again prove the 20-byte base IPv4 header is in bounds
         return XDP_PASS;                           // (ip + 1 advances by sizeof(struct iphdr) = 20)
     }

     __u32 src_ip = ip->saddr;                      // source address; stays in network byte order, which
     // is what user space stores as key (inet_pton output)
     
     if (ip->protocol == IPPROTO_TCP) bump_proto(0);
     else if (ip->protocol == IPPROTO_UDP) bump_proto(1);
     else if (ip->protocol == IPPROTO_ICMP) bump_proto(2);
     else bump_proto(3);

     /* ---- Check Allowlist FIRST ---- */
     __u8 *allowed = bpf_map_lookup_elem(&allowed_ips, &src_ip);
     if (allowed) {
         bump(1);
         return XDP_PASS;
     }

     /* ---- Consult the shared whiteboard ---- */
     struct block_record *rec = bpf_map_lookup_elem(&blocked_ips, &src_ip);
     if (rec) {
         if (rec->expires_at_ns == 0 || bpf_ktime_get_ns() <= rec->expires_at_ns) {
             __u64 old_hits = __sync_fetch_and_add(&rec->hits, 1);       // atomic += 1
             bump(0);                                   // global "dropped" counter
             
             // Sample drop events (every 64th packet) so a flood doesn't flood user space
             if ((old_hits % 64) == 0) {
                 struct drop_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
                 if (e) { // MANDATORY NULL CHECK: verifier rejects without this
                     e->ts_ns = bpf_ktime_get_ns();
                     e->src_ip = src_ip;
                     e->reason = REASON_BLOCKLIST;
                     e->total_hits = old_hits + 1;
                     bpf_ringbuf_submit(e, 0);
                 }
             }
             return XDP_DROP;                           // verdict: discard now
         }
     }

     /* ---- ICMP sweep ----
      * After the allowlist/blocklist checks (an allowed or already-blocked
      * source must not generate events). Only echo-requests in a first
      * fragment count: replies, "fragmentation needed" and other control
      * messages are not probing. A sweep is 5+ different destination
      * addresses from one source within 60 s; pinging the same few
      * addresses on a schedule (monitoring) never gets there. */
     if (ip->protocol == IPPROTO_ICMP && ip->ihl >= 5 &&
         !(ip->frag_off & bpf_htons(IP_FRAG_OFFSET_MASK))) {
         struct icmphdr *icmp = (void *)ip + (ip->ihl * 4);
         if ((void *)(icmp + 1) <= data_end && icmp->type == ICMP_ECHO) {
             __u64 now = bpf_ktime_get_ns();
             __u32 db = (ip->daddr * 2654435761u) >> 26;   /* 0..63 */
             __u64 m = 1ULL << (db & 63);
             struct icmp_sweep_record *sw = bpf_map_lookup_elem(&icmp_sweep_state, &src_ip);
             if (!sw) {
                 struct icmp_sweep_record n = {};
                 n.start_ns = now;
                 n.bits = m;
                 n.count = 1;
                 bpf_map_update_elem(&icmp_sweep_state, &src_ip, &n, BPF_ANY);
             } else {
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
                     emit(src_ip, REASON_ICMPSWEEP, sw->count, 0, now);
                 }
             }
         }
     }

     /* ---- UDP: port scans, per-source flood alert, flood totals ----
      * UDP to an ephemeral port (32768+, Linux's default client range) is
      * almost always a reply to something this host sent (DNS, NTP, QUIC
      * answers), so it is never counted. */
     if (ip->protocol == IPPROTO_UDP && ip->ihl >= 5 &&
         !(ip->frag_off & bpf_htons(IP_FRAG_OFFSET_MASK))) {
         struct udphdr *udp = (void *)ip + (ip->ihl * 4);
         if ((void *)(udp + 1) <= data_end) {
             __u16 dport = bpf_ntohs(udp->dest);
             if (dport < 32768) {
                 __u64 now = bpf_ktime_get_ns();
                 record_probe(src_ip, IPPROTO_UDP, dport, SCAN_KIND_UDP, now);
                 struct surge_counter *sc = surge_ctr();
                 if (sc) {
                     sc->udp++;
                     sc->last_udp_src = src_ip;
                 }
                 struct rate_state_record *ur = bpf_map_lookup_elem(&udp_rate_state, &src_ip);
                 if (!ur) {
                     struct rate_state_record n = {};
                     n.window_start_ns = now;
                     n.count = 1;
                     bpf_map_update_elem(&udp_rate_state, &src_ip, &n, BPF_ANY);
                 } else if (now - ur->window_start_ns >= 1000000000ULL) {
                     ur->window_start_ns = now;
                     ur->count = 1;
                 } else {
                     ur->count++;
                     /* once per window, on crossing */
                     if (ur->count == limit_or(LIMIT_UDP_ALERT_PPS, 250) + 1)
                         emit(src_ip, REASON_UDPFLOOD, ur->count, 0, now);
                 }
             }
         }
     }

     /* ---- Rate Limiter for TCP SYN ---- */
     if (ip->protocol == IPPROTO_TCP) {
         // Verifier check: Ensure IP header length is valid before pointer arithmetic
         if (ip->ihl < 5) return XDP_PASS;
         // A non-first fragment has no TCP header: its bytes are payload and
         // must not be parsed as one.
         if (ip->frag_off & bpf_htons(IP_FRAG_OFFSET_MASK)) {
             bump(1);
             return XDP_PASS;
         }

         struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
         // Verifier check: Ensure TCP header is within packet bounds
         if ((void *)(tcp + 1) > data_end) {
             return XDP_PASS;
         }
         
         /* Stealth scan probes: FIN, NULL (no flags), XMAS (FIN+PSH+URG)
          * and the like - no ACK, SYN or RST, which no packet of a real
          * connection lacks - or SYN together with FIN or RST. */
         if ((!tcp->ack && !tcp->syn && !tcp->rst) || (tcp->syn && (tcp->fin || tcp->rst))) {
             record_probe(src_ip, IPPROTO_TCP, bpf_ntohs(tcp->dest), SCAN_KIND_STEALTH, bpf_ktime_get_ns());
         }

         if (tcp->syn && !tcp->ack && !tcp->fin && !tcp->rst) {
             __u64 now = bpf_ktime_get_ns();
             record_probe(src_ip, IPPROTO_TCP, bpf_ntohs(tcp->dest), SCAN_KIND_SYN, now);
             struct surge_counter *sc = surge_ctr();
             if (sc) {
                 sc->syn++;
                 sc->last_syn_src = src_ip;
             }
             struct rate_state_record *rs = bpf_map_lookup_elem(&rate_state, &src_ip);
             __u32 current_count = 1;
             
             if (rs) {
                 if (now - rs->window_start_ns >= 1000000000ULL) { // 1 second
                     rs->window_start_ns = now;
                     rs->count = 1;
                 } else {
                     rs->count++;
                     current_count = rs->count;
                 }
             } else {
                 struct rate_state_record new_rs = {};
                 new_rs.window_start_ns = now;
                 new_rs.count = 1;
                 bpf_map_update_elem(&rate_state, &src_ip, &new_rs, BPF_ANY);
             }
             
             /* An ARRAY map always exists and starts zeroed, so "unset" reads as 0,
              * never NULL: treat 0 as "use the default", otherwise every first SYN
              * is dropped until user space writes the limit. */
             __u32 limit_val = limit_or(LIMIT_SYN_PPS, DEFAULT_SYN_LIMIT);

             if (current_count > limit_val) {
                 bump(0);
                 /* one event when a source first goes over the limit in a
                  * window, then one per 4096 drops */
                 if (current_count == limit_val + 1 || (current_count % 4096) == 0)
                     emit(src_ip, REASON_RATELIMIT, current_count, 0, now);
                 return XDP_DROP;
             }
         }
     }

     bump(1);                                       // global "passed" counter
     return XDP_PASS;                               // verdict: continue into the normal network stack
 }

 char LICENSE[] SEC("license") = "GPL";             // Some helpers are GPL-only. The kernel checks this
 // string; without it many programs won't load.
