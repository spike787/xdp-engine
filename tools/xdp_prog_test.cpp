// SPDX-License-Identifier: MIT
// xdp-prog-test: loads the real xdp_prog.bpf.o and runs synthetic packets
// through it via BPF_PROG_TEST_RUN (libbpf's bpf_prog_test_run_opts) -
// this exercises xdp_firewall's actual packet-parsing and classification
// logic, including the verdict it returns and which proto_stats/stats
// counters it bumps, *without* attaching to a real network interface.
//
// This matters specifically for ADR-0008 (IPv6 header parsing): every
// prior change to xdp_prog.bpf.c in this project's
// history (ADR-0002, the SYN rate limiter, the port-scan detector) could
// only be verified by loading the verifier's static proof that the
// program is safe (`make all` building it, or bouncer-xdp loading it) -
// actual runtime packet-classification behavior always needed the user's
// real hardware to confirm. BPF_PROG_TEST_RUN closes that gap for
// anything that doesn't depend on real driver/NIC interaction: it's the
// same mechanism the kernel's own BPF selftests use to unit-test programs
// offline. Real XDP attach to a real interface - and whatever a real
// NIC's native-XDP fast path might do differently from this synthetic
// harness - is still the user's hardware to confirm, same as always.
//
// Not part of `make test` (needs CAP_BPF to load an XDP-type BPF program,
// unlike the googletest suite's pure userspace logic) or `make all` (a
// one-shot verification tool, not something this project ships) - same
// "separate opt-in target" reasoning as `asan`/`fuzz`.
//
// Build: make xdp-prog-test
// Run:   sudo ./tools/xdp-prog-test   (needs root or CAP_BPF, same as
//                                      loading xdp_prog.bpf.o ever does)
#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include <netinet/in.h> // IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6, IPPROTO_HOPOPTS

#include <linux/types.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "bpf_program.h"
#include "bpf_support.h"
#include "common.h" // block_record, drop_event, REASON_*
#include "addr_prefix.h"
#include "paths.h"

namespace {

#pragma pack(push, 1)
struct EthHdr {
    std::uint8_t dst[6];
    std::uint8_t src[6];
    std::uint16_t ethertype;
};
struct Ipv4Hdr {
    std::uint8_t ver_ihl;
    std::uint8_t tos;
    std::uint16_t total_len;
    std::uint16_t id;
    std::uint16_t flags_frag;
    std::uint8_t ttl;
    std::uint8_t proto;
    std::uint16_t checksum;
    std::uint32_t saddr;
    std::uint32_t daddr;
};
struct Ipv6Hdr {
    std::uint8_t ver_tc_hi; // version(4) | top 4 bits of traffic class
    std::uint8_t tc_lo_flow_hi;
    std::uint16_t flow_lo;
    std::uint16_t payload_len;
    std::uint8_t nexthdr;
    std::uint8_t hop_limit;
    std::uint8_t saddr[16];
    std::uint8_t daddr[16];
};
struct TcpHdr {
    std::uint16_t sport, dport;
    std::uint32_t seq, ack;
    std::uint8_t data_off;
    std::uint8_t flags;
    std::uint16_t window;
    std::uint16_t checksum;
    std::uint16_t urgptr;
};
#pragma pack(pop)

constexpr std::uint16_t kEthPIp = 0x0800;
constexpr std::uint16_t kEthPIpv6 = 0x86DD;
constexpr std::uint16_t kEthPArp = 0x0806;
constexpr std::uint32_t kXdpPass = 2; // XDP_PASS
constexpr int kProtoTcpIdx = 0, kProtoUdpIdx = 1, kProtoIcmpIdx = 2, kProtoOtherIdx = 3;
constexpr int kStatsPassedIdx = 1;

int g_pass = 0, g_fail = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        g_pass++;
        std::printf("  ok   %s\n", what.c_str());
    } else {
        g_fail++;
        std::printf("  FAIL %s\n", what.c_str());
    }
}

std::vector<std::uint8_t> make_eth_ipv4_tcp(bool syn) {
    std::vector<std::uint8_t> pkt(sizeof(EthHdr) + sizeof(Ipv4Hdr) + sizeof(TcpHdr), 0);
    auto* eth = reinterpret_cast<EthHdr*>(pkt.data());
    std::memset(eth->dst, 0x11, 6);
    std::memset(eth->src, 0x22, 6);
    eth->ethertype = htons(kEthPIp);

    auto* ip = reinterpret_cast<Ipv4Hdr*>(pkt.data() + sizeof(EthHdr));
    ip->ver_ihl = 0x45;
    ip->total_len = htons(sizeof(Ipv4Hdr) + sizeof(TcpHdr));
    ip->ttl = 64;
    ip->proto = 6; // TCP
    inet_pton(AF_INET, "203.0.113.9", &ip->saddr);
    inet_pton(AF_INET, "10.0.0.1", &ip->daddr);

    auto* tcp = reinterpret_cast<TcpHdr*>(pkt.data() + sizeof(EthHdr) + sizeof(Ipv4Hdr));
    tcp->sport = htons(51234);
    tcp->dport = htons(80);
    tcp->data_off = 5 << 4;
    tcp->flags = syn ? 0x02 : 0x00;
    return pkt;
}

std::vector<std::uint8_t> make_eth_ipv6(std::uint8_t nexthdr, bool include_tcp_header) {
    std::size_t size = sizeof(EthHdr) + sizeof(Ipv6Hdr) + (include_tcp_header ? sizeof(TcpHdr) : 0);
    std::vector<std::uint8_t> pkt(size, 0);
    auto* eth = reinterpret_cast<EthHdr*>(pkt.data());
    std::memset(eth->dst, 0x11, 6);
    std::memset(eth->src, 0x22, 6);
    eth->ethertype = htons(kEthPIpv6);

    auto* ip6 = reinterpret_cast<Ipv6Hdr*>(pkt.data() + sizeof(EthHdr));
    ip6->ver_tc_hi = 0x60; // version 6, rest of traffic class 0
    ip6->payload_len = htons(include_tcp_header ? sizeof(TcpHdr) : 0);
    ip6->nexthdr = nexthdr;
    ip6->hop_limit = 64;
    inet_pton(AF_INET6, "2001:db8::9", ip6->saddr);
    inet_pton(AF_INET6, "2001:db8::1", ip6->daddr);

    if (include_tcp_header) {
        auto* tcp = reinterpret_cast<TcpHdr*>(pkt.data() + sizeof(EthHdr) + sizeof(Ipv6Hdr));
        tcp->sport = htons(51234);
        tcp->dport = htons(80);
        tcp->data_off = 5 << 4;
    }
    return pkt;
}

std::vector<std::uint8_t> make_truncated_ipv6() {
    // Ethernet + only 20 of the required 40 IPv6 header bytes - must not
    // be read past, must still return XDP_PASS, must not bump anything
    // (same "too short to classify" precedent the IPv4 path uses).
    std::vector<std::uint8_t> pkt(sizeof(EthHdr) + 20, 0);
    auto* eth = reinterpret_cast<EthHdr*>(pkt.data());
    eth->ethertype = htons(kEthPIpv6);
    return pkt;
}

std::vector<std::uint8_t> make_eth_arp() {
    std::vector<std::uint8_t> pkt(sizeof(EthHdr) + 28, 0); // enough for a real ARP packet's body
    auto* eth = reinterpret_cast<EthHdr*>(pkt.data());
    eth->ethertype = htons(kEthPArp);
    return pkt;
}


constexpr std::uint32_t kXdpDrop = 1; // XDP_DROP
constexpr std::uint16_t kEthP8021Q = 0x8100;
constexpr std::uint16_t kEthP8021AD = 0x88A8;

struct PktOpts {
    const char* src = "203.0.113.9";
    std::uint8_t proto = 6;          // TCP
    std::uint8_t tcp_flags = 0x02;   // SYN
    std::uint16_t frag_off = 0;      // host-order flags+offset field
    int vlan_tags = 0;               // 0, 1 (802.1Q), 2 (802.1ad + 802.1Q) or more
    std::uint8_t icmp_type = 8;      // echo request (used when proto == 1)
    const char* dst = "10.0.0.1";
    std::uint16_t dport = 80;        // TCP / UDP destination port
    std::uint16_t sport = 51234;     // TCP / UDP source port
};

// Ethernet [+ VLAN tags] + IPv4 + (TCP | ICMP) packet builder.
std::vector<std::uint8_t> make_pkt(const PktOpts& o) {
    std::vector<std::uint8_t> pkt;
    auto put = [&](const void* p, std::size_t n) {
        const auto* b = static_cast<const std::uint8_t*>(p);
        pkt.insert(pkt.end(), b, b + n);
    };
    EthHdr eth{};
    std::memset(eth.dst, 0x11, 6);
    std::memset(eth.src, 0x22, 6);
    if (o.vlan_tags == 0) eth.ethertype = htons(kEthPIp);
    else eth.ethertype = htons(o.vlan_tags >= 2 ? kEthP8021AD : kEthP8021Q);
    put(&eth, sizeof(eth));
    for (int i = 0; i < o.vlan_tags; i++) {
        std::uint16_t tci = htons(10);
        bool last = (i == o.vlan_tags - 1);
        std::uint16_t inner = htons(last ? kEthPIp : kEthP8021Q);
        put(&tci, 2);
        put(&inner, 2);
    }
    Ipv4Hdr ip{};
    ip.ver_ihl = 0x45;
    ip.ttl = 64;
    ip.proto = o.proto;
    ip.flags_frag = htons(o.frag_off);
    inet_pton(AF_INET, o.src, &ip.saddr);
    inet_pton(AF_INET, o.dst, &ip.daddr);
    put(&ip, sizeof(ip));
    if (o.proto == 6) {
        TcpHdr tcp{};
        tcp.sport = htons(o.sport);
        tcp.dport = htons(o.dport);
        tcp.data_off = 5 << 4;
        tcp.flags = o.tcp_flags;
        put(&tcp, sizeof(tcp));
    } else if (o.proto == 17) {
        std::uint16_t udp[4] = {htons(o.sport), htons(o.dport), htons(8 + 4), 0};
        put(udp, sizeof(udp));
        std::uint8_t payload[4] = {1, 2, 3, 4};
        put(payload, sizeof(payload));
    } else {
        std::uint8_t icmp[8] = {o.icmp_type, 0, 0, 0, 0, 0, 0, 0};
        put(icmp, sizeof(icmp));
    }
    return pkt;
}

struct Pkt6Opts {
    const char* src = "2001:db8:1:2::5";
    const char* dst = "2001:db8::1";
    std::uint8_t proto = 6;
    std::uint8_t tcp_flags = 0x02;
    std::uint16_t dport = 80;
    std::uint16_t sport = 51234;
    std::uint8_t icmp_type = 128;   // echo request
    bool hop_by_hop = false;        // an 8-byte Hop-by-Hop header before the payload
    int fragment = -1;              // -1: none; else a Fragment header with this offset (8-byte units)
    int dest_opts = 0;              // this many 8-byte Destination Options headers first
};

std::vector<std::uint8_t> make_pkt6(const Pkt6Opts& o) {
    std::vector<std::uint8_t> l4;
    if (o.proto == 6) {
        TcpHdr tcp{};
        tcp.sport = htons(o.sport);
        tcp.dport = htons(o.dport);
        tcp.data_off = 5 << 4;
        tcp.flags = o.tcp_flags;
        auto* b = reinterpret_cast<std::uint8_t*>(&tcp);
        l4.assign(b, b + sizeof tcp);
    } else if (o.proto == 17) {
        std::uint16_t udp[4] = {htons(o.sport), htons(o.dport), htons(12), 0};
        auto* b = reinterpret_cast<std::uint8_t*>(udp);
        l4.assign(b, b + sizeof udp);
        l4.insert(l4.end(), {1, 2, 3, 4});
    } else {
        l4 = {o.icmp_type, 0, 0, 0, 0, 0, 0, 0};
    }
    std::vector<std::uint8_t> ext;
    std::uint8_t first = o.proto;
    if (o.fragment >= 0) {
        std::uint16_t off = htons(static_cast<std::uint16_t>(o.fragment << 3));
        std::vector<std::uint8_t> fh = {o.proto, 0, static_cast<std::uint8_t>(off & 0xff), static_cast<std::uint8_t>(off >> 8), 0, 0, 0, 1};
        ext.insert(ext.begin(), fh.begin(), fh.end());
        first = 44;
    }
    for (int i = 0; i < o.dest_opts; i++) {
        std::vector<std::uint8_t> dh = {first, 0, 1, 4, 0, 0, 0, 0};   // PadN option
        ext.insert(ext.begin(), dh.begin(), dh.end());
        first = 60;
    }
    if (o.hop_by_hop) {
        std::vector<std::uint8_t> hh = {first, 0, 1, 4, 0, 0, 0, 0};   // PadN option
        ext.insert(ext.begin(), hh.begin(), hh.end());
        first = 0;
    }
    std::vector<std::uint8_t> pkt(sizeof(EthHdr) + sizeof(Ipv6Hdr), 0);
    auto* eth = reinterpret_cast<EthHdr*>(pkt.data());
    std::memset(eth->dst, 0x11, 6);
    std::memset(eth->src, 0x22, 6);
    eth->ethertype = htons(kEthPIpv6);
    auto* ip6 = reinterpret_cast<Ipv6Hdr*>(pkt.data() + sizeof(EthHdr));
    ip6->ver_tc_hi = 0x60;
    ip6->payload_len = htons(static_cast<std::uint16_t>(ext.size() + l4.size()));
    ip6->nexthdr = first;
    ip6->hop_limit = 64;
    inet_pton(AF_INET6, o.src, ip6->saddr);
    inet_pton(AF_INET6, o.dst, ip6->daddr);
    pkt.insert(pkt.end(), ext.begin(), ext.end());
    pkt.insert(pkt.end(), l4.begin(), l4.end());
    return pkt;
}

// Kernel map key for an address or range ("1.2.3.4", "10.0.0.0/8", "2001:db8::/48").
lpm_key pk(const char* text) { return *addrpfx::parse(text); }
// An address as the kernel reports it in events (IPv4-mapped for IPv4).
addr16 a16(const char* text) {
    lpm_key k = pk(text);
    addr16 a{};
    std::memcpy(a.w, k.addr, 16);
    return a;
}
bool same(const addr16& a, const addr16& b) { return std::memcmp(&a, &b, sizeof a) == 0; }

struct EventSink {
    int count_icmp = 0, count_ratelimit = 0, count_other = 0;
    int by_reason[8] = {};
    std::uint32_t last_detail[8] = {};
    std::uint64_t last_hits[8] = {};
    addr16 last_src[8] = {};
};
int on_event(void* ctx, void* data, size_t len) {
    auto* sink = static_cast<EventSink*>(ctx);
    if (len < sizeof(drop_event)) return 0;
    const auto* e = static_cast<const drop_event*>(data);
    if (e->reason == REASON_ICMP) sink->count_icmp++;
    else if (e->reason == REASON_RATELIMIT) sink->count_ratelimit++;
    else sink->count_other++;
    if (e->reason < 8) {
        sink->by_reason[e->reason]++;
        sink->last_detail[e->reason] = e->detail;
        sink->last_hits[e->reason] = e->total_hits;
        sink->last_src[e->reason] = e->src;
    }
    return 0;
}

std::uint32_t run(int prog_fd, const std::vector<std::uint8_t>& pkt) {
    bpf_test_run_opts opts{};
    opts.sz = sizeof(opts);
    opts.data_in = pkt.data();
    opts.data_size_in = static_cast<std::uint32_t>(pkt.size());
    opts.repeat = 1;
    int ret = bpf_prog_test_run_opts(prog_fd, &opts);
    if (ret != 0) {
        std::fprintf(stderr, "bpf_prog_test_run_opts failed: %s\n", std::strerror(errno));
        return 0xFFFFFFFF;
    }
    return opts.retval;
}

// Average time, in ns, the program takes for `pkt` over a million runs
// (BPF_PROG_TEST_RUN with repeat): the program alone, no driver.
double time_ns(int prog_fd, const std::vector<std::uint8_t>& pkt) {
    bpf_test_run_opts opts{};
    opts.sz = sizeof(opts);
    opts.data_in = pkt.data();
    opts.data_size_in = static_cast<std::uint32_t>(pkt.size());
    opts.repeat = 1000000;
    if (bpf_prog_test_run_opts(prog_fd, &opts) != 0) return -1;
    return opts.duration;
}

std::uint64_t sum_percpu(int map_fd, std::uint32_t key, int ncpus) {
    std::vector<std::uint64_t> vals(ncpus, 0);
    if (bpf_map_lookup_elem(map_fd, &key, vals.data()) != 0) return 0;
    std::uint64_t total = 0;
    for (auto v : vals) total += v;
    return total;
}

} // namespace

int main(int argc, char** argv) {
    const bool bench = argc > 1 && std::string(argv[1]) == "--bench";
    // The same program bouncer-xdp carries (bpf_program.h).
    std::string from;
    struct bpf_object* obj = bpfprog::open(from);
    if (!obj) {
        std::fprintf(stderr, "cannot open the XDP program (%s): %s\n", from.c_str(), std::strerror(errno));
        return 1;
    }
    std::printf("Linux %s\n", bpfsupport::kernel_release().c_str());
    if (const auto missing = bpfsupport::missing(); !missing.empty()) {
        std::fprintf(stderr, "%s\n", bpfsupport::explain(missing).c_str());
        return 1;
    }
    // The verifier's statistics: how many instructions it walked for each
    // function, against its limit of 1,000,000. Shown so a change that
    // gets close is seen before some kernel refuses it.
    static char vlog[64 * 1024];
    struct bpf_program* p0 = bpf_object__find_program_by_name(obj, "xdp_firewall");
    if (p0) {
        bpf_program__set_log_buf(p0, vlog, sizeof vlog);
        bpf_program__set_log_level(p0, 4);
    }
    if (bpf_object__load(obj)) {
        std::fprintf(stderr, "bpf_object__load failed: %s (need root or CAP_BPF to load an "
                              "XDP-type BPF program at all - see ADR-0006)\n", std::strerror(errno));
        return 1;
    }
    std::printf("verifier accepted the XDP program (%s)\n", from.c_str());
    for (const char* line = vlog; *line;) {
        const char* end = std::strchr(line, '\n');
        const std::string l(line, end ? static_cast<std::size_t>(end - line) : std::strlen(line));
        if (l.rfind("processed ", 0) == 0 || l.find("insns") != std::string::npos) std::printf("  %s\n", l.c_str());
        if (!end) break;
        line = end + 1;
    }
    std::printf("\n");

    struct bpf_program* prog = bpf_object__find_program_by_name(obj, "xdp_firewall");
    int prog_fd = bpf_program__fd(prog);
    int proto_fd = bpf_object__find_map_fd_by_name(obj, "proto_stats");
    int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
    int ncpus = libbpf_num_possible_cpus();

    if (bench) {
        // xdp-prog-test --bench: what the program itself costs per packet.
        int blocked_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
        PktOpts ack; ack.src = "203.0.113.200"; ack.tcp_flags = 0x10;
        PktOpts syn; syn.src = "203.0.113.201";
        PktOpts bad; bad.src = "198.51.100.66";
        Pkt6Opts bad6; bad6.src = "2001:db8:66:1::9";
        std::printf("| Packet | Program time |\n|---|---|\n");
        std::printf("| TCP from an unblocked source (passed) | %.0f ns |\n", time_ns(prog_fd, make_pkt(ack)));
        std::printf("| TCP SYN from an unblocked source (SYN rate and scan state checked and updated) | %.0f ns |\n",
                    time_ns(prog_fd, make_pkt(syn)));
        block_record rec{};
        lpm_key k = pk("198.51.100.66");
        bpf_map_update_elem(blocked_fd, &k, &rec, BPF_ANY);
        std::printf("| From a blocked source, 1 entry (dropped) | %.0f ns |\n", time_ns(prog_fd, make_pkt(bad)));
        for (int i = 0; i < 9999; i++) {
            char ip[32];
            std::snprintf(ip, sizeof ip, "10.%d.%d.%d", 1 + i / 65536, (i / 256) % 256, i % 256);
            lpm_key f = pk(ip);
            bpf_map_update_elem(blocked_fd, &f, &rec, BPF_ANY);
        }
        lpm_key k6 = pk("2001:db8:66:1::/64");
        bpf_map_update_elem(blocked_fd, &k6, &rec, BPF_ANY);
        std::printf("| From a blocked source, 10,000 entries (dropped) | %.0f ns |\n", time_ns(prog_fd, make_pkt(bad)));
        std::printf("| From a blocked IPv6 /64, 10,000 entries (dropped) | %.0f ns |\n", time_ns(prog_fd, make_pkt6(bad6)));
        return 0;
    }

    auto proto_count = [&](int idx) { return sum_percpu(proto_fd, static_cast<std::uint32_t>(idx), ncpus); };
    auto passed_count = [&]() { return sum_percpu(stats_fd, kStatsPassedIdx, ncpus); };

    // --- IPv4 TCP: passed and counted ---
    {
        std::uint64_t tcp_before = proto_count(kProtoTcpIdx), passed_before = passed_count();
        auto pkt = make_eth_ipv4_tcp(/*syn=*/false);
        std::uint32_t verdict = run(prog_fd, pkt);
        check(verdict == kXdpPass, "IPv4 TCP: XDP_PASS");
        check(proto_count(kProtoTcpIdx) == tcp_before + 1, "IPv4 TCP: proto_stats[tcp] +1");
        check(passed_count() == passed_before + 1, "IPv4 TCP: stats[passed] +1");
    }

    // --- IPv6 TCP: classified as TCP and counted as passed ---
    {
        std::uint64_t tcp_before = proto_count(kProtoTcpIdx), passed_before = passed_count();
        auto pkt = make_eth_ipv6(IPPROTO_TCP, /*include_tcp_header=*/true);
        std::uint32_t verdict = run(prog_fd, pkt);
        check(verdict == kXdpPass, "IPv6 TCP: XDP_PASS");
        check(proto_count(kProtoTcpIdx) == tcp_before + 1, "IPv6 TCP: proto_stats[tcp] +1 (shared w/ IPv4)");
        check(passed_count() == passed_before + 1, "IPv6 TCP: stats[passed] +1");
    }

    // --- IPv6 UDP ---
    {
        std::uint64_t udp_before = proto_count(kProtoUdpIdx);
        auto pkt = make_eth_ipv6(IPPROTO_UDP, /*include_tcp_header=*/false);
        std::uint32_t verdict = run(prog_fd, pkt);
        check(verdict == kXdpPass, "IPv6 UDP: XDP_PASS");
        check(proto_count(kProtoUdpIdx) == udp_before + 1, "IPv6 UDP: proto_stats[udp] +1");
    }

    // --- IPv6 ICMPv6: shares the IPv4 ICMP bucket, by design (see ADR-0008) ---
    {
        std::uint64_t icmp_before = proto_count(kProtoIcmpIdx);
        auto pkt = make_eth_ipv6(IPPROTO_ICMPV6, /*include_tcp_header=*/false);
        std::uint32_t verdict = run(prog_fd, pkt);
        check(verdict == kXdpPass, "IPv6 ICMPv6: XDP_PASS");
        check(proto_count(kProtoIcmpIdx) == icmp_before + 1, "IPv6 ICMPv6: proto_stats[icmp] +1 (shared w/ IPv4 ICMP)");
    }

    // --- IPv6 with a Hop-by-Hop extension header ahead of TCP: the header
    // chain is walked, so the packet counts as TCP ---
    {
        std::uint64_t tcp_before = proto_count(kProtoTcpIdx);
        Pkt6Opts o; o.hop_by_hop = true; o.tcp_flags = 0x10;
        std::uint32_t verdict = run(prog_fd, make_pkt6(o));
        check(verdict == kXdpPass, "IPv6 Hop-by-Hop + TCP: XDP_PASS");
        check(proto_count(kProtoTcpIdx) == tcp_before + 1, "IPv6 Hop-by-Hop + TCP: counted as TCP (extension headers walked)");
    }
    // --- an IPv6 Hop-by-Hop header cut short: no read past the end ---
    {
        std::uint64_t passed_before = passed_count();
        auto pkt = make_eth_ipv6(IPPROTO_HOPOPTS, /*include_tcp_header=*/false);
        check(run(prog_fd, pkt) == kXdpPass, "IPv6 truncated extension header: XDP_PASS");
        check(passed_count() == passed_before, "IPv6 truncated extension header: not classified");
    }

    // --- Truncated IPv6 header: must not read out of bounds, must not crash,
    // must not bump any counter (same silent-pass precedent as a truncated
    // IPv4 header) ---
    {
        std::uint64_t other_before = proto_count(kProtoOtherIdx), passed_before = passed_count();
        auto pkt = make_truncated_ipv6();
        std::uint32_t verdict = run(prog_fd, pkt);
        check(verdict == kXdpPass, "Truncated IPv6 header: XDP_PASS");
        check(proto_count(kProtoOtherIdx) == other_before, "Truncated IPv6 header: no proto_stats bump");
        check(passed_count() == passed_before, "Truncated IPv6 header: no stats[passed] bump");
    }

    // --- Unrelated ethertype (ARP): confirms completely unchanged behavior ---
    {
        std::uint64_t passed_before = passed_count();
        auto pkt = make_eth_arp();
        std::uint32_t verdict = run(prog_fd, pkt);
        check(verdict == kXdpPass, "ARP: XDP_PASS");
        check(passed_count() == passed_before, "ARP: no stats[passed] bump");
    }


    int limits_fd = bpf_object__find_map_fd_by_name(obj, "limits");
    int blocked_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
    int allowed_fd = bpf_object__find_map_fd_by_name(obj, "allowed_ips");
    int events_fd = bpf_object__find_map_fd_by_name(obj, "events");
    EventSink sink;
    struct ring_buffer* rb = ring_buffer__new(events_fd, on_event, &sink, nullptr);
    auto drain = [&]() { sink = EventSink{}; ring_buffer__consume(rb); };
    // The program counts rates in whole seconds of the monotonic clock and
    // reports a flood once in each. A flood that runs over the end of a
    // second is rightly reported twice, so checks for "one event" start
    // early in one.
    auto early_in_a_second = []() {
        timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if (ts.tv_nsec < 100000000) return;
        timespec next{ts.tv_sec + 1, 1000000};
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, nullptr);
    };

    // --- limits map unset (all-zero ARRAY) must NOT drop every SYN ---
    {
        PktOpts o; o.src = "198.51.100.1";
        check(run(prog_fd, make_pkt(o)) == kXdpPass, "SYN with limits unset (0): first SYN passes (default limit applies)");
        check(run(prog_fd, make_pkt(o)) == kXdpPass, "SYN with limits unset (0): second SYN passes");
    }
    // --- explicit limit still enforced ---
    {
        std::uint32_t zero = 0, lim = 3;
        bpf_map_update_elem(limits_fd, &zero, &lim, BPF_ANY);
        PktOpts o; o.src = "198.51.100.2";
        bool p1 = run(prog_fd, make_pkt(o)) == kXdpPass;
        bool p2 = run(prog_fd, make_pkt(o)) == kXdpPass;
        bool p3 = run(prog_fd, make_pkt(o)) == kXdpPass;
        std::uint32_t v4 = run(prog_fd, make_pkt(o));
        check(p1 && p2 && p3, "SYN with limit=3: first three SYNs pass");
        check(v4 == kXdpDrop, "SYN with limit=3: fourth SYN in the window is dropped");
        lim = 0;
        bpf_map_update_elem(limits_fd, &zero, &lim, BPF_ANY); // back to "unset"
    }

    // --- blocklist must apply to VLAN-tagged frames too ---
    {
        lpm_key k = pk("198.51.100.3");
        block_record rec{};
        bpf_map_update_elem(blocked_fd, &k, &rec, BPF_ANY);
        PktOpts plain; plain.src = "198.51.100.3";
        PktOpts v1 = plain; v1.vlan_tags = 1;
        PktOpts v2 = plain; v2.vlan_tags = 2;
        check(run(prog_fd, make_pkt(plain)) == kXdpDrop, "blocked source, untagged: XDP_DROP");
        check(run(prog_fd, make_pkt(v1)) == kXdpDrop, "blocked source, 802.1Q tagged: XDP_DROP (was a bypass)");
        check(run(prog_fd, make_pkt(v2)) == kXdpDrop, "blocked source, 802.1ad+802.1Q (QinQ): XDP_DROP");
        PktOpts v3 = plain; v3.vlan_tags = 3;
        check(run(prog_fd, make_pkt(v3)) == kXdpDrop, "blocked source behind 3 VLAN tags: XDP_DROP (was a bypass)");
        bpf_map_delete_elem(blocked_fd, &k);
        check(run(prog_fd, make_pkt(v1)) == kXdpPass, "unblocked source, 802.1Q tagged: XDP_PASS");
        check(run(prog_fd, make_pkt(v3)) == kXdpDrop, "any frame with 3 VLAN tags: XDP_DROP, as the stack would");
    }

    // --- IPv6 extension header chains: detection sees through 8, longer is dropped ---
    {
        drain();
        Pkt6Opts o; o.src = "2001:db8:77::5"; o.dest_opts = 7;
        for (int port = 1; port <= 15; port++) { o.dport = static_cast<std::uint16_t>(port); run(prog_fd, make_pkt6(o)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 1, "SYNs behind 7 Destination Options headers: the scan is seen (was missed)");
        o.dest_opts = 8;
        check(run(prog_fd, make_pkt6(o)) == kXdpPass, "8 extension headers: walked, passed");
        o.dest_opts = 9;
        check(run(prog_fd, make_pkt6(o)) == kXdpDrop, "9 extension headers: XDP_DROP (would hide the TCP header)");
        Pkt6Opts allowed; allowed.src = "2001:db8:78::1"; allowed.dest_opts = 9;
        lpm_key ak = pk("2001:db8:78::1");
        std::uint8_t one = 1;
        bpf_map_update_elem(allowed_fd, &ak, &one, BPF_ANY);
        check(run(prog_fd, make_pkt6(allowed)) == kXdpPass, "9 extension headers from an allowlisted source: passed");
        bpf_map_delete_elem(allowed_fd, &ak);
    }

    // --- non-first fragments are payload, never parsed as TCP ---
    {
        std::uint32_t zero = 0, lim = 1;
        bpf_map_update_elem(limits_fd, &zero, &lim, BPF_ANY);
        drain();
        PktOpts f; f.src = "198.51.100.4"; f.frag_off = 185; // offset 185*8 = 1480
        bool all_pass = true;
        for (int i = 0; i < 50; i++) all_pass &= (run(prog_fd, make_pkt(f)) == kXdpPass);
        drain();
        check(all_pass, "50 non-first fragments w/ SYN-looking bytes, limit=1: all XDP_PASS");
        check(sink.count_ratelimit == 0, "non-first fragments: no rate-limit event");
        PktOpts first; first.src = "198.51.100.4"; // not a fragment: real SYNs still limited
        run(prog_fd, make_pkt(first));
        check(run(prog_fd, make_pkt(first)) == kXdpDrop, "real (unfragmented) SYNs from the same source are still rate limited");
        lim = 0;
        bpf_map_update_elem(limits_fd, &zero, &lim, BPF_ANY);
    }

    // --- ICMP sweep: echo requests to many addresses; monitoring stays quiet ---
    {
        drain();
        PktOpts echo; echo.proto = 1; echo.src = "198.51.100.5"; echo.icmp_type = 8;
        check(run(prog_fd, make_pkt(echo)) == kXdpPass, "ICMP echo request: XDP_PASS");
        for (int i = 0; i < 30; i++) run(prog_fd, make_pkt(echo));
        drain();
        check(sink.by_reason[REASON_ICMPSWEEP] == 0 && sink.count_icmp == 0,
              "31 pings to one address (monitoring): no event");

        PktOpts mon = echo; mon.src = "198.51.100.15";
        const char* three[] = {"10.0.0.1", "10.0.0.2", "10.0.0.3"};
        for (int round = 0; round < 10; round++)
            for (const char* d : three) { mon.dst = d; run(prog_fd, make_pkt(mon)); }
        drain();
        check(sink.by_reason[REASON_ICMPSWEEP] == 0, "pings to the same 3 addresses, 10 rounds: no event");

        PktOpts sweep = echo; sweep.src = "198.51.100.16";
        std::vector<std::string> hosts;
        for (int h = 1; h <= 20; h++) hosts.push_back("203.0.113." + std::to_string(h));
        for (const auto& h : hosts) { sweep.dst = h.c_str(); run(prog_fd, make_pkt(sweep)); }
        drain();
        check(sink.by_reason[REASON_ICMPSWEEP] == 1, "echo requests to 20 addresses: exactly one ICMP sweep event");
        check(same(sink.last_src[REASON_ICMPSWEEP], a16("198.51.100.16")), "ICMP sweep event names the sweeping source");

        PktOpts reply = echo; reply.src = "198.51.100.6"; reply.icmp_type = 0;
        PktOpts unreach = echo; unreach.src = "198.51.100.7"; unreach.icmp_type = 3;
        for (const auto& h : hosts) {
            reply.dst = h.c_str(); unreach.dst = h.c_str();
            run(prog_fd, make_pkt(reply));
            run(prog_fd, make_pkt(unreach));
        }
        drain();
        check(sink.by_reason[REASON_ICMPSWEEP] == 0, "echo replies / dest-unreachable to 20 addresses: no event (not probing)");

        lpm_key kb = pk("198.51.100.8");
        block_record rec{};
        bpf_map_update_elem(blocked_fd, &kb, &rec, BPF_ANY);
        PktOpts blocked = echo; blocked.src = "198.51.100.8";
        check(run(prog_fd, make_pkt(blocked)) == kXdpDrop, "ICMP from blocked source: XDP_DROP");
        for (const auto& h : hosts) { blocked.dst = h.c_str(); run(prog_fd, make_pkt(blocked)); }
        drain();
        check(sink.by_reason[REASON_ICMPSWEEP] == 0, "sweep from a blocked source: no event");
        bpf_map_delete_elem(blocked_fd, &kb);

        lpm_key ka = pk("198.51.100.9");
        std::uint8_t one = 1;
        bpf_map_update_elem(allowed_fd, &ka, &one, BPF_ANY);
        PktOpts allowed = echo; allowed.src = "198.51.100.9";
        for (const auto& h : hosts) { allowed.dst = h.c_str(); run(prog_fd, make_pkt(allowed)); }
        drain();
        check(sink.by_reason[REASON_ICMPSWEEP] == 0, "sweep from an allowlisted source: no event");
        bpf_map_delete_elem(allowed_fd, &ka);
    }

    // --- port-scan detection still fires (regression guard) ---
    {
        drain();
        int scans = 0;
        for (int port = 1; port <= 20; port++) {
            PktOpts o; o.src = "198.51.100.20";
            auto pkt = make_pkt(o);
            // patch dport in the TCP header: eth(14) + ip(20) + 2
            pkt[14 + 20 + 2] = static_cast<std::uint8_t>(port >> 8);
            pkt[14 + 20 + 3] = static_cast<std::uint8_t>(port & 0xff);
            run(prog_fd, pkt);
        }
        struct ScanSink { int n = 0; } ss;
        auto* rb2 = ring_buffer__new(events_fd, [](void* ctx, void* data, size_t len) -> int {
            if (len >= sizeof(drop_event) && static_cast<drop_event*>(data)->reason == REASON_PORTSCAN)
                static_cast<ScanSink*>(ctx)->n++;
            return 0; }, &ss, nullptr);
        ring_buffer__consume(rb2);
        ring_buffer__free(rb2);
        scans = ss.n;
        check(scans == 1, "SYNs to 20 distinct ports from one source: exactly one PORTSCAN event");
    }
    // --- stealth scans (FIN / NULL / XMAS) count as port scans ---
    {
        struct { const char* name; std::uint8_t flags; const char* src; } kinds[] = {
            {"FIN", 0x01, "198.51.100.30"}, {"NULL", 0x00, "198.51.100.31"}, {"XMAS", 0x29, "198.51.100.32"},
            {"SYN+FIN", 0x03, "198.51.100.33"}};
        for (const auto& k : kinds) {
            drain();
            PktOpts o; o.src = k.src; o.tcp_flags = k.flags;
            for (int port = 1; port <= 15; port++) {
                o.dport = static_cast<std::uint16_t>(port);
                run(prog_fd, make_pkt(o));
            }
            drain();
            check(sink.by_reason[REASON_PORTSCAN] == 1 && (sink.last_detail[REASON_PORTSCAN] & SCAN_KIND_STEALTH),
                  std::string(k.name) + " probes to 15 ports: one PORTSCAN event marked stealth");
        }
        // packets of real connections never count, however many ports
        drain();
        PktOpts est; est.src = "198.51.100.34";
        std::uint8_t real_flags[] = {0x10 /*ACK*/, 0x18 /*PSH+ACK*/, 0x11 /*FIN+ACK*/, 0x04 /*RST*/, 0x14 /*RST+ACK*/, 0x12 /*SYN+ACK*/};
        for (std::uint8_t f : real_flags) {
            est.tcp_flags = f;
            for (int port = 1; port <= 20; port++) { est.dport = static_cast<std::uint16_t>(port); run(prog_fd, make_pkt(est)); }
        }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 0, "ACK / PSH+ACK / FIN+ACK / RST / SYN+ACK to 20 ports: no scan event");
    }

    // --- UDP scans; replies to this host's own queries never count ---
    {
        drain();
        PktOpts u; u.src = "198.51.100.40"; u.proto = 17; u.sport = 40123;
        for (int port = 1; port <= 15; port++) { u.dport = static_cast<std::uint16_t>(port * 7); run(prog_fd, make_pkt(u)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 1 && (sink.last_detail[REASON_PORTSCAN] & SCAN_KIND_UDP),
              "UDP to 15 ports: one PORTSCAN event marked UDP");

        PktOpts reply; reply.src = "198.51.100.41"; reply.proto = 17; reply.sport = 53;
        for (int i = 0; i < 300; i++) { reply.dport = static_cast<std::uint16_t>(33000 + i * 17); run(prog_fd, make_pkt(reply)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 0 && sink.by_reason[REASON_UDPFLOOD] == 0,
              "300 DNS replies to ephemeral ports: no scan or flood event");

        PktOpts dns; dns.src = "198.51.100.42"; dns.proto = 17; dns.dport = 53;
        for (int i = 0; i < 100; i++) { dns.sport = static_cast<std::uint16_t>(40000 + i); run(prog_fd, make_pkt(dns)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 0, "100 DNS queries to port 53: no scan event");

        // --udp-count-below 65536: services on high ports (WireGuard) are watched too
        std::uint32_t idx = LIMIT_UDP_COUNT_BELOW, all = 65536, unset = 0;
        PktOpts high; high.src = "198.51.100.43"; high.proto = 17; high.sport = 40000;
        for (int i = 0; i < 15; i++) { high.dport = static_cast<std::uint16_t>(51820 + i); run(prog_fd, make_pkt(high)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 0, "UDP to 15 high ports, default: not counted");
        bpf_map_update_elem(limits_fd, &idx, &all, BPF_ANY);
        high.src = "198.51.100.44";
        for (int i = 0; i < 15; i++) { high.dport = static_cast<std::uint16_t>(51820 + i); run(prog_fd, make_pkt(high)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 1, "UDP to 15 high ports with the line at 65536: a scan");
        bpf_map_update_elem(limits_fd, &idx, &unset, BPF_ANY);
    }

    // --- slow scan: one new port per probe stays under the 5 s count but
    //     reaches the 60 s one (limits[LIMIT_SCAN_FAST] raised to emulate pacing) ---
    {
        std::uint32_t fast_idx = LIMIT_SCAN_FAST, big = 1000;
        bpf_map_update_elem(limits_fd, &fast_idx, &big, BPF_ANY);
        drain();
        PktOpts o; o.src = "198.51.100.43";
        for (int port = 1; port <= 25; port++) { o.dport = static_cast<std::uint16_t>(1000 + port); run(prog_fd, make_pkt(o)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 1 && (sink.last_detail[REASON_PORTSCAN] & SCAN_SLOW),
              "25 ports with the fast threshold out of reach: one PORTSCAN event marked slow");
        std::uint32_t zero_v = 0;
        bpf_map_update_elem(limits_fd, &fast_idx, &zero_v, BPF_ANY);
    }

    // --- per-source UDP flood: one alert on crossing, nothing dropped ---
    {
        drain();
        PktOpts u; u.src = "198.51.100.50"; u.proto = 17; u.dport = 53;
        bool all_pass = true;
        early_in_a_second();
        for (int i = 0; i < 600; i++) all_pass = all_pass && run(prog_fd, make_pkt(u)) == kXdpPass;
        drain();
        check(all_pass, "600 UDP packets from one source: all XDP_PASS (alert only)");
        check(sink.by_reason[REASON_UDPFLOOD] == 1, "600 UDP packets in one second: exactly one UDP flood event");
    }

    // --- SYN flood: an event when a source first goes over the limit ---
    {
        std::uint32_t zero = 0, lim3 = 3, unset = 0;
        bpf_map_update_elem(limits_fd, &zero, &lim3, BPF_ANY);
        drain();
        PktOpts o; o.src = "198.51.100.60";
        early_in_a_second();
        for (int i = 0; i < 10; i++) run(prog_fd, make_pkt(o));
        drain();
        check(sink.by_reason[REASON_RATELIMIT] == 1, "10 SYNs with limit 3: one rate-limit event (first excess)");
        bpf_map_update_elem(limits_fd, &zero, &unset, BPF_ANY);
    }

    // --- SYN limit is a sliding window: a full previous second still counts ---
    {
        int rate_fd = bpf_object__find_map_fd_by_name(obj, "rate_state");
        std::uint32_t zero = 0, lim = 50, unset = 0;
        bpf_map_update_elem(limits_fd, &zero, &lim, BPF_ANY);
        auto mono = [] {
            timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
        };
        // Start early in a second so "most of the previous second" holds.
        while (mono() % 1000000000ULL > 200000000ULL) {}
        const std::uint64_t win = mono() / 1000000000ULL * 1000000000ULL;

        addr16 busy = a16("198.51.104.20");
        rate_state_record full{};
        full.window_start_ns = win - 1000000000ULL;   // the second just gone: 100 SYNs
        full.count = 100;
        bpf_map_update_elem(rate_fd, &busy, &full, BPF_ANY);
        PktOpts o; o.src = "198.51.104.20";
        check(run(prog_fd, make_pkt(o)) == kXdpDrop,
              "limit 50, 100 SYNs in the second just gone: a SYN early in this one is dropped");

        addr16 idle = a16("198.51.104.21");
        rate_state_record old = full;
        old.window_start_ns = win - 2000000000ULL;     // two seconds ago: doesn't count
        bpf_map_update_elem(rate_fd, &idle, &old, BPF_ANY);
        PktOpts o2; o2.src = "198.51.104.21";
        check(run(prog_fd, make_pkt(o2)) == kXdpPass, "limit 50, 100 SYNs two seconds ago: a SYN now passes");
        rate_state_record now_rec{};
        bpf_map_lookup_elem(rate_fd, &idle, &now_rec);
        check(now_rec.window_start_ns == win && now_rec.count == 1 && now_rec.prev == 0,
              "the window moved on to this second, count 1, nothing carried over");
        bpf_map_update_elem(limits_fd, &zero, &unset, BPF_ANY);
    }

    // --- flood totals for the engine's surge detector ---
    {
        int surge_fd = bpf_object__find_map_fd_by_name(obj, "surge");
        std::vector<surge_counter> before(ncpus), after(ncpus);
        std::uint32_t k0 = 0;
        bpf_map_lookup_elem(surge_fd, &k0, before.data());
        PktOpts s1; s1.src = "198.51.100.70";
        PktOpts u1; u1.src = "198.51.100.71"; u1.proto = 17; u1.dport = 161;
        PktOpts r1; r1.src = "198.51.100.72"; r1.proto = 17; r1.sport = 123; r1.dport = 40000;
        for (int i = 0; i < 5; i++) { run(prog_fd, make_pkt(s1)); run(prog_fd, make_pkt(u1)); run(prog_fd, make_pkt(r1)); }
        bpf_map_lookup_elem(surge_fd, &k0, after.data());
        std::uint64_t dsyn = 0, dudp = 0;
        bool named = false;
        for (int c = 0; c < ncpus; c++) {
            dsyn += after[c].syn - before[c].syn;
            dudp += after[c].udp - before[c].udp;
            named = named || same(after[c].last_udp_src, a16("198.51.100.71"));
        }
        check(dsyn == 5 && dudp == 5, "surge counters: 5 SYNs and 5 UDP counted, replies to ephemeral ports not");
        check(named, "surge counters keep a recent UDP source");
    }

    // --- address ranges (LPM tries): block a /24, allow inside a blocked range ---
    {
        lpm_key net = pk("198.51.102.0/24");
        block_record rec{};
        bpf_map_update_elem(blocked_fd, &net, &rec, BPF_ANY);
        PktOpts in; in.src = "198.51.102.77"; in.tcp_flags = 0x10;
        PktOpts out; out.src = "198.51.103.1"; out.tcp_flags = 0x10;
        check(run(prog_fd, make_pkt(in)) == kXdpDrop, "blocked 198.51.102.0/24: an address inside is dropped");
        check(run(prog_fd, make_pkt(out)) == kXdpPass, "blocked 198.51.102.0/24: an address outside passes");
        lpm_key office = pk("198.51.102.64/26");
        std::uint8_t one = 1;
        bpf_map_update_elem(allowed_fd, &office, &one, BPF_ANY);
        check(run(prog_fd, make_pkt(in)) == kXdpPass, "allowed /26 inside a blocked /24: the allowlist wins");
        bpf_map_delete_elem(allowed_fd, &office);
        bpf_map_delete_elem(blocked_fd, &net);
        check(run(prog_fd, make_pkt(in)) == kXdpPass, "range unblocked: passes again");
    }

    // --- kernel-side expiry backstop ---
    {
        lpm_key k = pk("198.51.104.1");
        block_record expired{};
        expired.expires_at_ns = 1;   // long past on CLOCK_MONOTONIC
        bpf_map_update_elem(blocked_fd, &k, &expired, BPF_ANY);
        PktOpts o; o.src = "198.51.104.1"; o.tcp_flags = 0x10;
        check(run(prog_fd, make_pkt(o)) == kXdpPass, "expired block: passes even if user space never removed it");
        block_record future{};
        future.expires_at_ns = ~0ULL;
        bpf_map_update_elem(blocked_fd, &k, &future, BPF_ANY);
        check(run(prog_fd, make_pkt(o)) == kXdpDrop, "block not yet expired: dropped");
        bpf_map_delete_elem(blocked_fd, &k);
    }

    // --- drops from a blocked source: counted in steps, reported sparingly ---
    {
        lpm_key k = pk("198.51.104.9");
        block_record rec{};
        bpf_map_update_elem(blocked_fd, &k, &rec, BPF_ANY);
        drain();
        PktOpts o; o.src = "198.51.104.9"; o.tcp_flags = 0x10;
        bool all_drop = true;
        for (int i = 0; i < 300; i++) all_drop = all_drop && run(prog_fd, make_pkt(o)) == kXdpDrop;
        drain();
        block_record after{};
        bpf_map_lookup_elem(blocked_fd, &k, &after);
        check(all_drop, "300 packets from a blocked source: all XDP_DROP");
        check(after.hits >= 1 + 3 * 64 && after.hits <= 1 + 5 * 64 && (after.hits - 1) % 64 == 0,
              "300 drops: hits counted in steps of 64 (one shared write per 64 drops)");
        check(sink.by_reason[REASON_BLOCKLIST] >= 1 && sink.by_reason[REASON_BLOCKLIST] <= 6,
              "300 drops: the first is reported, then one event per step");
        bpf_map_delete_elem(blocked_fd, &k);
    }

    // --- IPv6 enforcement: exact address and /48 range ---
    {
        Pkt6Opts o; o.src = "2001:db8:bad:1::5"; o.tcp_flags = 0x10;
        check(run(prog_fd, make_pkt6(o)) == kXdpPass, "IPv6 source, not blocked: XDP_PASS");
        lpm_key one6 = pk("2001:db8:bad:1::5");
        block_record rec{};
        bpf_map_update_elem(blocked_fd, &one6, &rec, BPF_ANY);
        check(run(prog_fd, make_pkt6(o)) == kXdpDrop, "IPv6 address blocked: XDP_DROP");
        bpf_map_delete_elem(blocked_fd, &one6);
        lpm_key net6 = pk("2001:db8:bad::/48");
        bpf_map_update_elem(blocked_fd, &net6, &rec, BPF_ANY);
        Pkt6Opts other = o; other.src = "2001:db8:bad:ffff::1";
        Pkt6Opts outside = o; outside.src = "2001:db8:bae::1";
        check(run(prog_fd, make_pkt6(other)) == kXdpDrop, "IPv6 /48 blocked: another address inside is dropped");
        check(run(prog_fd, make_pkt6(outside)) == kXdpPass, "IPv6 /48 blocked: an address outside passes");
        Pkt6Opts hh = other; hh.hop_by_hop = true;
        check(run(prog_fd, make_pkt6(hh)) == kXdpDrop, "IPv6 /48 blocked: dropped with a Hop-by-Hop header too");
        bpf_map_delete_elem(blocked_fd, &net6);
        // an IPv4 range never matches IPv6 and the other way round
        lpm_key all4 = pk("0.0.0.0/0");
        bpf_map_update_elem(blocked_fd, &all4, &rec, BPF_ANY);
        check(run(prog_fd, make_pkt6(o)) == kXdpPass, "0.0.0.0/0 blocked: IPv6 still passes");
        bpf_map_delete_elem(blocked_fd, &all4);
    }

    // --- IPv6 detection, kept per /64 ---
    {
        drain();
        Pkt6Opts o;
        for (int i = 0; i < 15; i++) {
            std::string src = "2001:db8:5:6::" + std::to_string(100 + i);   // a new address every probe
            o.src = src.c_str();
            o.dport = static_cast<std::uint16_t>(1000 + i);
            run(prog_fd, make_pkt6(o));
        }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 1, "IPv6 SYNs to 15 ports, new address each time within one /64: one scan event");
        check((sink.last_detail[REASON_PORTSCAN] & EVENT_SRC_PREFIX64) && same(sink.last_src[REASON_PORTSCAN], a16("2001:db8:5:6::")),
              "IPv6 scan event names the /64");

        Pkt6Opts frag = o; frag.src = "2001:db8:7::1"; frag.fragment = 100;
        for (int i = 0; i < 20; i++) { frag.dport = static_cast<std::uint16_t>(2000 + i); run(prog_fd, make_pkt6(frag)); }
        drain();
        check(sink.by_reason[REASON_PORTSCAN] == 0, "IPv6 non-first fragments: never parsed as TCP");

        Pkt6Opts echo; echo.src = "2001:db8:8::1"; echo.proto = 58; echo.icmp_type = 128;
        Pkt6Opts ns = echo; ns.src = "2001:db8:9::1"; ns.icmp_type = 135;   // neighbour solicitation
        for (int h = 1; h <= 10; h++) {
            std::string d = "2001:db8:100::" + std::to_string(h);
            echo.dst = d.c_str();
            ns.dst = d.c_str();
            run(prog_fd, make_pkt6(echo));
            run(prog_fd, make_pkt6(ns));
        }
        drain();
        check(sink.by_reason[REASON_ICMPSWEEP] == 1, "ICMPv6 echo to 10 addresses: one sweep event; neighbour discovery: none");

        Pkt6Opts u; u.src = "2001:db8:a::1"; u.proto = 17; u.dport = 53;
        early_in_a_second();
        for (int i = 0; i < 400; i++) run(prog_fd, make_pkt6(u));
        drain();
        check(sink.by_reason[REASON_UDPFLOOD] == 1, "IPv6 UDP flood from one /64: one event");
    }

    // --- event budget: one kind can't take the whole ring buffer ---
    {
        int budget_fd = bpf_object__find_map_fd_by_name(obj, "event_budget");
        drain();
        // Start this second's budget nearly spent, so the test doesn't
        // depend on how many packets a slow runner pushes per second.
        std::uint32_t r = REASON_PORTSCAN;
        timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        std::vector<event_budget> b(ncpus);
        for (auto& x : b) {
            x = {};
            x.window_start_ns = static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
            x.sent = EVENT_BUDGET_PER_SEC - 5;
        }
        bpf_map_update_elem(budget_fd, &r, b.data(), BPF_ANY);
        const auto before = sink.by_reason[REASON_PORTSCAN];
        int scanners = 300;
        for (int s = 0; s < scanners; s++) {
            std::string src = "100.64." + std::to_string(s / 250) + "." + std::to_string(s % 250 + 1);
            PktOpts o; o.src = src.c_str();
            for (int port = 1; port <= 10; port++) { o.dport = static_cast<std::uint16_t>(port); run(prog_fd, make_pkt(o)); }
        }
        drain();
        bpf_map_lookup_elem(budget_fd, &r, b.data());
        std::uint64_t suppressed = 0;
        for (const auto& x : b) suppressed += x.suppressed;
        check(sink.by_reason[REASON_PORTSCAN] - before <= EVENT_BUDGET_PER_SEC * ncpus && suppressed > 0,
              "scanners past the per-second budget: events capped per reason, the rest counted (" +
                  std::to_string(suppressed) + ")");
        // another reason still gets through while this one is capped
        Pkt6Opts u; u.src = "2001:db8:b::1"; u.proto = 17; u.dport = 53;
        early_in_a_second();
        for (int i = 0; i < 400; i++) run(prog_fd, make_pkt6(u));
        drain();
        check(sink.by_reason[REASON_UDPFLOOD] == 1, "a UDP flood event still gets through while scans are capped");
    }

    // --- port blocks and slow-downs (scoped_ips) ---
    {
        int scoped_fd = bpf_object__find_map_fd_by_name(obj, "scoped_ips");
        int limits_fd = bpf_object__find_map_fd_by_name(obj, "limits");
        timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        const std::uint64_t now_ns =
            static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
        scoped_record ssh{};
        ssh.ports[0] = 22;
        ssh.protos[0] = IPPROTO_TCP;
        ssh.ports[1] = 2222;
        ssh.protos[1] = IPPROTO_TCP;
        lpm_key k = pk("203.0.113.30");
        bpf_map_update_elem(scoped_fd, &k, &ssh, BPF_ANY);
        PktOpts o; o.src = "203.0.113.30"; o.dport = 22;
        check(run(prog_fd, make_pkt(o)) == kXdpPass, "port block written but LIMIT_SCOPED unset: not looked up");
        std::uint32_t idx = LIMIT_SCOPED, one = 1;
        bpf_map_update_elem(limits_fd, &idx, &one, BPF_ANY);
        o.tcp_flags = 0x10;  // ACK: an open connection is cut too
        check(run(prog_fd, make_pkt(o)) == kXdpDrop, "port block tcp/22: ACK to 22 dropped");
        o.dport = 2222;
        check(run(prog_fd, make_pkt(o)) == kXdpDrop, "port block: its second port dropped");
        o.dport = 80;
        check(run(prog_fd, make_pkt(o)) == kXdpPass, "port block tcp/22: tcp/80 passes");
        PktOpts u; u.src = "203.0.113.30"; u.proto = 17; u.dport = 22;
        check(run(prog_fd, make_pkt(u)) == kXdpPass, "port block tcp/22: udp/22 passes");
        PktOpts frag; frag.src = "203.0.113.30"; frag.frag_off = 100;
        check(run(prog_fd, make_pkt(frag)) == kXdpPass, "port block: a later fragment (no port) passes");
        scoped_record got{};
        bpf_map_lookup_elem(scoped_fd, &k, &got);
        check(got.hits >= 1, "port block: drops counted in hits");

        // IPv6 /64
        scoped_record web{};
        web.ports[0] = 443;
        web.protos[0] = IPPROTO_TCP;
        lpm_key k6 = pk("2001:db8:30:1::/64");
        bpf_map_update_elem(scoped_fd, &k6, &web, BPF_ANY);
        Pkt6Opts p6; p6.src = "2001:db8:30:1::77"; p6.dport = 443;
        check(run(prog_fd, make_pkt6(p6)) == kXdpDrop, "port block on an IPv6 /64: tcp/443 dropped");
        p6.dport = 22;
        check(run(prog_fd, make_pkt6(p6)) == kXdpPass, "port block on an IPv6 /64: tcp/22 passes");

        // expired
        scoped_record old = ssh;
        old.expires_at_ns = now_ns - 1000000000ULL;
        lpm_key ke = pk("203.0.113.31");
        bpf_map_update_elem(scoped_fd, &ke, &old, BPF_ANY);
        PktOpts oe; oe.src = "203.0.113.31"; oe.dport = 22; oe.tcp_flags = 0x10;
        check(run(prog_fd, make_pkt(oe)) == kXdpPass, "an expired port block passes");

        // a full block still wins
        int blocked_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
        block_record br{};
        bpf_map_update_elem(blocked_fd, &k, &br, BPF_ANY);
        o.dport = 80;
        check(run(prog_fd, make_pkt(o)) == kXdpDrop, "full block and port block: tcp/80 dropped too");
        bpf_map_delete_elem(blocked_fd, &k);

        // slow-down: 20 packets a second, every port
        scoped_record slow{};
        slow.rate_pps = 20;
        lpm_key kt = pk("203.0.113.32");
        bpf_map_update_elem(scoped_fd, &kt, &slow, BPF_ANY);
        PktOpts t; t.src = "203.0.113.32"; t.tcp_flags = 0x10;
        int passed = 0;
        for (int i = 0; i < 200; i++) passed += run(prog_fd, make_pkt(t)) == kXdpPass;
        check(passed >= 20 && passed <= 30,
              "slow-down to 20/s: about a second's worth passes at once (" + std::to_string(passed) + " of 200)");
        PktOpts t2; t2.src = "203.0.113.33"; t2.tcp_flags = 0x10;
        int passed2 = 0;
        for (int i = 0; i < 200; i++) passed2 += run(prog_fd, make_pkt(t2)) == kXdpPass;
        check(passed2 == 200, "another source isn't slowed");

        // slow-down on one port only
        scoped_record slow80{};
        slow80.rate_pps = 5;
        slow80.ports[0] = 80;
        slow80.protos[0] = IPPROTO_TCP;
        lpm_key k80 = pk("203.0.113.34");
        bpf_map_update_elem(scoped_fd, &k80, &slow80, BPF_ANY);
        PktOpts s80; s80.src = "203.0.113.34"; s80.tcp_flags = 0x10; s80.dport = 80;
        int p80 = 0, p443 = 0;
        for (int i = 0; i < 100; i++) p80 += run(prog_fd, make_pkt(s80)) == kXdpPass;
        s80.dport = 443;
        for (int i = 0; i < 100; i++) p443 += run(prog_fd, make_pkt(s80)) == kXdpPass;
        check(p80 >= 5 && p80 <= 10 && p443 == 100,
              "slow-down on tcp/80: 80 slowed (" + std::to_string(p80) + "), 443 not (" + std::to_string(p443) + ")");
    }

    // --- the port filter ---
    {
        int limits_fd = bpf_object__find_map_fd_by_name(obj, "limits");
        int filter_fd = bpf_object__find_map_fd_by_name(obj, "port_filter");
        int sources_fd = bpf_object__find_map_fd_by_name(obj, "port_sources");
        int hits_fd = bpf_object__find_map_fd_by_name(obj, "filter_hits");
        int allowed_fd = bpf_object__find_map_fd_by_name(obj, "allowed_ips");
        auto set_port = [&](int pidx, std::uint16_t port, std::uint64_t state) {
            const std::uint32_t bit = static_cast<std::uint32_t>(pidx) * 65536 + port;
            std::uint32_t idx = bit >> 5;
            std::uint64_t w = 0;
            bpf_map_lookup_elem(filter_fd, &idx, &w);
            w &= ~(3ULL << ((bit & 31) * 2));
            w |= state << ((bit & 31) * 2);
            bpf_map_update_elem(filter_fd, &idx, &w, BPF_ANY);
        };
        auto add_source = [&](std::uint8_t proto, std::uint16_t port, const char* range) {
            lpm_key a = pk(range);
            port_src_key key{};
            key.prefixlen = 32 + a.prefixlen;
            key.proto = proto;
            key.port = htons(port);
            std::memcpy(key.addr, a.addr, 16);
            std::uint8_t v = 1;
            bpf_map_update_elem(sources_fd, &key, &v, BPF_ANY);
        };
        auto hits = [&](int pidx, std::uint16_t port) {
            return sum_percpu(hits_fd, static_cast<std::uint32_t>(pidx) << 16 | port, ncpus);
        };
        auto set_mode = [&](std::uint32_t mode) {
            std::uint32_t idx = LIMIT_FILTER;
            bpf_map_update_elem(limits_fd, &idx, &mode, BPF_ANY);
        };
        set_port(0, 80, PORT_OPEN);
        set_port(0, 22, PORT_SOURCES);
        set_port(1, 51820, PORT_OPEN);
        add_source(IPPROTO_TCP, 22, "10.1.0.0/16");
        add_source(IPPROTO_TCP, 22, "2001:db8:aa::/48");

        PktOpts syn; syn.src = "198.51.100.40"; syn.dport = 443;
        check(run(prog_fd, make_pkt(syn)) == kXdpPass, "filter off: SYN to a closed port passes");
        set_mode(FILTER_ON);
        check(run(prog_fd, make_pkt(syn)) == kXdpDrop, "filter on: SYN to tcp/443 (closed) dropped");
        check(hits(0, 443) == 1, "and counted for tcp/443");
        syn.dport = 80;
        check(run(prog_fd, make_pkt(syn)) == kXdpPass, "filter on: SYN to tcp/80 (open) passes");
        PktOpts ack; ack.src = "198.51.100.40"; ack.dport = 443; ack.tcp_flags = 0x10;
        check(run(prog_fd, make_pkt(ack)) == kXdpPass, "filter on: an ACK to a closed port passes (not a new connection)");
        PktOpts synack; synack.src = "198.51.100.40"; synack.dport = 443; synack.tcp_flags = 0x12;
        check(run(prog_fd, make_pkt(synack)) == kXdpPass, "filter on: a SYN+ACK (reply to our connection) passes");
        syn.dport = 22;
        check(run(prog_fd, make_pkt(syn)) == kXdpDrop, "filter on: SYN to tcp/22 from outside its sources dropped");
        PktOpts lan; lan.src = "10.1.2.3"; lan.dport = 22;
        check(run(prog_fd, make_pkt(lan)) == kXdpPass, "filter on: SYN to tcp/22 from 10.1.0.0/16 passes");
        Pkt6Opts s6; s6.src = "2001:db8:aa:5::1"; s6.dport = 22;
        check(run(prog_fd, make_pkt6(s6)) == kXdpPass, "filter on: SYN to tcp/22 from an allowed IPv6 range passes");
        s6.src = "2001:db8:bb::1";
        check(run(prog_fd, make_pkt6(s6)) == kXdpDrop, "filter on: SYN to tcp/22 from another IPv6 range dropped");
        PktOpts udp; udp.src = "198.51.100.40"; udp.proto = 17; udp.dport = 53;
        check(run(prog_fd, make_pkt(udp)) == kXdpDrop, "filter on: UDP to udp/53 (closed) dropped");
        udp.dport = 40000;
        check(run(prog_fd, make_pkt(udp)) == kXdpPass, "filter on: UDP to an ephemeral port (a reply) passes");
        udp.dport = 51820;
        check(run(prog_fd, make_pkt(udp)) == kXdpPass, "filter on: udp/51820, above the UDP line, passes as a reply");
        // the line moved up, as for WireGuard: every UDP port is filtered
        std::uint32_t below = LIMIT_UDP_COUNT_BELOW, all = 65536;
        bpf_map_update_elem(limits_fd, &below, &all, BPF_ANY);
        check(run(prog_fd, make_pkt(udp)) == kXdpPass, "with the UDP line at 65536: udp/51820 (open) passes");
        udp.dport = 40000;
        check(run(prog_fd, make_pkt(udp)) == kXdpDrop, "with the UDP line at 65536: udp/40000 (closed) dropped");
        std::uint32_t dflt = 0;
        bpf_map_update_elem(limits_fd, &below, &dflt, BPF_ANY);
        PktOpts ping; ping.src = "198.51.100.40"; ping.proto = 1;
        check(run(prog_fd, make_pkt(ping)) == kXdpPass, "filter on: ICMP passes");

        lpm_key admin = pk("198.51.100.41");
        std::uint8_t yes = 1;
        bpf_map_update_elem(allowed_fd, &admin, &yes, BPF_ANY);
        PktOpts adm; adm.src = "198.51.100.41"; adm.dport = 443;
        check(run(prog_fd, make_pkt(adm)) == kXdpPass, "filter on: an allowlisted source reaches a closed port");
        bpf_map_delete_elem(allowed_fd, &admin);

        set_mode(FILTER_TEST);
        syn.dport = 8443;
        check(run(prog_fd, make_pkt(syn)) == kXdpPass, "filter test mode: SYN to a closed port passes");
        check(hits(0, 8443) == 1, "and is counted as would-drop");
        set_mode(FILTER_OFF);
    }

    ring_buffer__free(rb);

    bpf_object__close(obj);

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
