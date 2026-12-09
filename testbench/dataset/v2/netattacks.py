# SPDX-License-Identifier: MIT
"""Network-layer traffic: port scans (real nmap), SYN/UDP floods (raw
packets at a controlled rate), ICMP sweeps (nmap -sn, or paced echo
requests), plus benign network traffic: scheduled monitoring pings, NTP
time queries, and clients misconfigured to hit a closed port.

Floods are rate-controlled on purpose. An unthrottled flood on loopback
produces millions of single-packet flows in seconds and would swamp the
dataset; real floods seen at a single host are also commonly in the
hundreds-to-low-thousands of packets per second.
"""
import ipaddress
import random
import socket
import struct
import subprocess
import threading
import time
import zlib

from common import SWEEP_HOSTS, SERVER_IPS, special_char_count
from clients import Scheduler, _bound_socket, _zipf_pick


def _csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _ip_hdr(src, dst, proto, payload_len, ident):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + payload_len, ident, 0x4000, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))


def syn_packet(src, sport, dst, dport, seq, ident):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x02, 64240, 0, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0, 6, len(tcp))
    c = _csum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", c) + tcp[18:]
    return _ip_hdr(src, dst, 6, len(tcp), ident) + tcp


def udp_packet(src, sport, dst, dport, payload, ident):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0, 17, len(udp))
    c = _csum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", c) + udp[8:]
    return _ip_hdr(src, dst, 17, len(udp), ident) + udp


def icmp_echo(ident, seq, payload=b"abcdefghijklmnopqrstuvwabcdefghi"):
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    c = _csum(hdr + payload)
    return struct.pack("!BBHHH", 8, 0, c, ident, seq) + payload


# Echo payloads as the common ping implementations build them.
PING_PROFILES = {
    "linux_iputils": 56, "windows": 32, "macos": 56, "fping": 56, "nagios_check_icmp": 68,
    "smokeping": 56, "busybox": 56, "uptime_kuma": 56, "prtg": 32,
}


def ping_payload(profile, seq):
    n = PING_PROFILES.get(profile, 56)
    if profile in ("windows", "prtg"):
        return (b"abcdefghijklmnopqrstuvwabcdefghi" * 4)[:n]
    # iputils/BSD: 8-byte timestamp, then bytes 0x10, 0x11, ...
    t = time.time()
    ts = struct.pack("<qq", int(t), int((t % 1) * 1e6))[:8 if profile != "macos" else 8]
    return (ts + bytes((0x10 + i) & 0xFF for i in range(n)))[:n]


def send_icmp_echo(src_ip, dst_ip, ident, seq, profile="linux_iputils"):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    try:
        s.bind((src_ip, 0))
        s.sendto(icmp_echo(ident, seq, ping_payload(profile, seq)), (dst_ip, 0))
    finally:
        s.close()


def raw_flood(rng, kind, dst, dport, count, pps, src_ip=None, src_cidr=None):
    """Send `count` SYN or UDP packets at `pps`. With src_cidr, every packet
    gets a random source address from that /24 (a spoofed, distributed
    flood); otherwise one source with a new random source port each time."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    hosts = None
    if src_cidr:
        hosts = [str(h) for h in ipaddress.ip_network(src_cidr).hosts()]
    t0 = time.time()
    sent = 0
    for i in range(count):
        src = rng.choice(hosts) if hosts else src_ip
        sport = rng.randint(1024, 65535)
        if kind == "syn":
            pkt = syn_packet(src, sport, dst, dport, rng.getrandbits(32), rng.getrandbits(16))
        else:
            pkt = udp_packet(src, sport, dst, dport, bytes(rng.getrandbits(8) for _ in range(rng.randint(32, 512))),
                             rng.getrandbits(16))
        try:
            s.sendto(pkt, (dst, 0))
            sent += 1
        except OSError:
            time.sleep(0.001)
        ahead = (i + 1) / pps - (time.time() - t0)
        if ahead > 0:
            time.sleep(ahead)
    s.close()
    return sent


NMAP_ARGS = {
    "syn_top_ports": lambda n: ["-sS", "--top-ports", str(n), "-T4"],
    "syn_port_range": lambda n: ["-sS", "-p", f"1-{n}", "-T4"],
    "connect_scan": lambda n: ["-sT", "--top-ports", str(n), "-T4"],
    "fin_scan": lambda n: ["-sF", "--top-ports", str(n), "-T4"],
    "xmas_scan": lambda n: ["-sX", "--top-ports", str(n), "-T4"],
    "null_scan": lambda n: ["-sN", "--top-ports", str(n), "-T4"],
    "udp_scan": lambda n: ["-sU", "--top-ports", str(n), "-T4"],
    "slow_syn": lambda n: ["-sS", "--top-ports", str(n), "--scan-delay", "1200ms"],
}


def run_net_worker(plan, ports, outdir, t0, stop_evt, iface="lo"):
    sch = Scheduler("net", plan, outdir, t0, stop_evt, pool_size=32)
    pop = plan["population"]
    ntp_ip, ntp_port = plan["servers"]["ntp"], ports["ntp"]
    ident_lock = threading.Lock()
    ident = [random.Random(plan["seed"]).randint(1, 30000)]

    def next_ident():
        with ident_lock:
            ident[0] = ident[0] % 65000 + 1
            return ident[0]

    # ---- benign: scheduled monitoring pings (each monitor has its own
    # targets and interval, like an uptime checker) ----
    budget = plan["benign_budget"]["net"]
    mrng = random.Random(plan["seed"] + 17)
    rng_ping = random.Random(plan["seed"] + 19)
    monitors = []
    for m in pop["monitors"]:
        # each monitoring box runs one tool: its payload size, how many echoes
        # per check, and how often it checks
        prof = mrng.choice(list(PING_PROFILES))
        count = mrng.choice([1, 1, 2, 3, 4, 5])
        monitors.append((m, mrng.sample(SERVER_IPS, mrng.randint(1, 3)), mrng.uniform(5.0, 30.0), prof, count))
    ping_rows = int(sum(len(x[1]) / x[2] for x in monitors) * plan["duration_s"])
    ping_rows = min(ping_rows, int(budget * 0.6))

    def ping_one(src, dst, prof="linux_iputils", count=1):
        rec = {"proto": "ICMP", "src_ip": src, "dst_ip": dst, "dst_port": 0, "service": "icmp"}
        rec["src_port"] = next_ident()
        rec["t_start"] = time.time()
        try:
            for seq in range(1, count + 1):
                send_icmp_echo(src, dst, rec["src_port"], seq, prof)
                if seq < count:
                    time.sleep(rng_ping.uniform(0.2, 1.0) if prof in ("fping", "nagios_check_icmp") else 1.0)
        except Exception as e:
            rec["error"] = type(e).__name__
        rec["t_end"] = time.time()
        sch.record(rec, variant="monitoring_ping")

    def monitoring_loop():
        made = 0
        nxt = {x[0]: t0 + mrng.uniform(0, x[2]) for x in monitors}
        while made < ping_rows and not stop_evt.is_set():
            m, tg, iv, prof, count = min(monitors, key=lambda x: nxt[x[0]])
            delay = nxt[m] - time.time()
            if delay > 0:
                time.sleep(min(delay, 0.5))
                continue
            for dst in tg:
                if made >= ping_rows:
                    break
                sch.pool.submit(sch._safe, ping_one, m, dst, prof, count)
                made += 1
            nxt[m] += iv * mrng.uniform(0.9, 1.1)

    mon_thread = threading.Thread(target=monitoring_loop, daemon=True)
    mon_thread.start()

    def ntp_packet(kind):
        """48-byte NTP client request as each implementation fills it."""
        t = time.time() + 2208988800
        ts = struct.pack(">II", int(t), int((t % 1) * 2**32))
        if kind == "chrony":     # v4, transmit timestamp is a random cookie
            return b"\x23" + b"\x00" * 39 + random.getrandbits(64).to_bytes(8, "big")
        if kind == "ntpd":       # v4, poll 6, precision, transmit time
            return b"\x23\x00\x06\xe9" + b"\x00" * 36 + ts
        if kind == "windows":    # v3, poll 10 (w32time)
            return b"\x1b\x00\x0a\xe9" + b"\x00" * 36 + ts
        return b"\x23" + b"\x00" * 47   # sntp / systemd-timesyncd

    def ntp_query(src):
        rec = {"proto": "UDP", "src_ip": src, "dst_ip": ntp_ip, "dst_port": ntp_port, "service": "ntp"}
        s, sport = _bound_socket(socket.SOCK_DGRAM, src, 2.0)
        rec["src_port"] = sport
        rec["t_start"] = time.time()
        kind = ["chrony", "ntpd", "windows", "timesyncd"][zlib.crc32(src.encode()) % 4]
        # at startup / after a gap, chrony and ntpd send a short burst (iburst)
        burst = random.choice([1, 1, 1, 2, 4]) if kind in ("chrony", "ntpd") else 1
        try:
            for i in range(burst):
                s.sendto(ntp_packet(kind), (ntp_ip, ntp_port))
                s.recvfrom(512)
                if i < burst - 1:
                    time.sleep(random.uniform(1.5, 2.5))
        except Exception as e:
            rec["error"] = type(e).__name__
        finally:
            s.close()
        rec["t_end"] = time.time()
        sch.record(rec, variant="ntp_sync")

    def closed_port(src):
        dst = random.choice(SERVER_IPS)
        port = random.choice([3306, 5432, 6379, 8443, 9200, 27017, 11211, 5672, 9092, 2379, 8086, 3000, 5000, 9000])
        rec = {"proto": "TCP", "src_ip": src, "dst_ip": dst, "dst_port": port, "service": "-"}
        s, sport = _bound_socket(socket.SOCK_STREAM, src, 2.0)
        rec["src_port"] = sport
        rec["t_start"] = time.time()
        try:
            s.connect((dst, port))
        except Exception as e:
            rec["error"] = type(e).__name__
        finally:
            s.close()
        rec["t_end"] = time.time()
        sch.record(rec, variant="misconfigured_client")

    def make_visit(rng, start, max_rows):
        ip = _zipf_pick(rng, pop["users"])
        if rng.random() < 0.9:
            sch.submit_at(start, ntp_query, ip)
        else:
            # a misconfigured client retries a dead endpoint a few times
            k = min(rng.randint(1, 3), max_rows)
            for j in range(k):
                sch.submit_at(start + j * rng.uniform(1, 3), closed_port, ip)
            return k
        return 1

    # ---- attacks ----
    def run_incident(inc):
        rng = random.Random(inc["seed"])
        label, v, n = inc["label"], inc["attack_variant"], inc["size"]
        src = inc["src_ips"][0] if inc["src_ips"] else None
        t_a = time.time()
        detail, tool, proto, dsts = "", "", "TCP", []
        if label == "port_scan":
            dst = rng.choice(SERVER_IPS + rng.sample(SWEEP_HOSTS, 2))
            cmd = ["nmap", "-Pn", "-n", "--max-retries", "0", "-e", iface, "-S", src] + NMAP_ARGS[v](n) + [dst]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            tool, detail, dsts = "nmap", " ".join(cmd), [dst]
            proto = "UDP" if v == "udp_scan" else "TCP"
        elif label in ("syn_flood", "udp_flood"):
            srv = plan["servers"]
            if label == "syn_flood":
                # floods aim at a real listening service (web or SSH)
                svc = rng.choice(["http", "http", "ssh"])
                dst, dport = srv[svc], ports[svc]
            elif rng.random() < 0.5:
                svc = rng.choice(["dns", "ntp"])
                dst, dport = srv[svc], ports[svc]
            else:  # UDP floods also commonly spray closed ports
                dst, dport = rng.choice(SERVER_IPS), rng.choice([161, 1900, 11211, 19, 389])
            pps = rng.randint(300, 1500)
            sent = raw_flood(rng, "syn" if label == "syn_flood" else "udp", dst, dport, n, pps,
                             src_ip=src, src_cidr=inc.get("src_cidr"))
            tool, detail, dsts = "rawsock", f"{label} dst={dst}:{dport} pps={pps} sent={sent}", [dst]
            proto = "TCP" if label == "syn_flood" else "UDP"
        elif label == "icmp_sweep":
            hosts = rng.sample(SWEEP_HOSTS, min(n, len(SWEEP_HOSTS)))
            proto = "ICMP"
            # nmap -sn marks locally-routed targets "up" without probing them,
            # so the echo requests are sent directly, at nmap-like speed for
            # the fast variant and spaced out for the slow one.
            gap = (0.005, 0.03) if v == "fast_sweep" else (2.0, 4.0)
            for h in hosts:
                send_icmp_echo(src, h, next_ident(), 1)
                time.sleep(rng.uniform(*gap))
            tool, detail = "rawsock", f"{v} echo sweep ({len(hosts)} hosts)"
            dsts = hosts
        sch.windows.write({"incident_id": inc["incident_id"], "label": label, "attack_variant": v,
                           "proto": proto, "src_ips": src or "-", "src_cidr": inc.get("src_cidr", "-"),
                           "dst_ips": " ".join(dsts), "t_start": t_a, "t_end": time.time(),
                           "tool": tool, "detail": detail})

    incidents = [i for i in plan["incidents"] if i["worker"] == "net"]
    sch.run(budget - ping_rows, make_visit, incidents, run_incident)
    while mon_thread.is_alive() and not stop_evt.is_set():
        mon_thread.join(timeout=1)
    sch.close()
