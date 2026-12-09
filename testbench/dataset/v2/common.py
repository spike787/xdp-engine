# SPDX-License-Identifier: MIT
"""Shared definitions for the v2 dataset generator.

Address space
-------------
All traffic runs over the loopback interface of the machine running the
generator. Two "AnyIP" local routes make whole prefixes local without
adding thousands of interface aliases:

    ip route add local 198.18.0.0/15  dev lo   # clients, benign and attacker
    ip route add local 203.0.113.0/24 dev lo   # servers / scan + sweep targets

198.18.0.0/15 is reserved for network benchmarking (RFC 2544) and
203.0.113.0/24 for documentation (RFC 5737), so neither collides with a
real network. Addresses on a local route are NOT interface addresses, so
the engine does not auto-allowlist them (it only allowlists addresses
configured on the interface it attaches to).

Benign users and attackers are drawn from the same 198.18.0.0/15 pool at
random, so the address range alone does not reveal the label. Every
attacker address is used by exactly one incident, and never by benign
traffic, so detections can be attributed to an incident without doubt.
"""
import csv
import ipaddress
import os
import random
import threading
import time

CLIENT_NET = ipaddress.ip_network("198.18.0.0/15")
SERVER_NET = ipaddress.ip_network("203.0.113.0/24")

SSH_SERVER = "203.0.113.10"
HTTP_SERVER = "203.0.113.20"
DNS_SERVER = "203.0.113.30"
NTP_SERVER = "203.0.113.40"
SERVER_IPS = [SSH_SERVER, HTTP_SERVER, DNS_SERVER, NTP_SERVER]
# Hosts an ICMP sweep walks across: the whole /24 answers echo requests
# because of the local route, like a populated subnet would.
SWEEP_HOSTS = [f"203.0.113.{i}" for i in range(1, 255)]

DEFAULT_PORTS = {"ssh": 22, "http": 80, "dns": 53, "ntp": 123}
ALT_PORTS = {"ssh": 2222, "http": 8080, "dns": 5353, "ntp": 1123}

LABEL_CATEGORY = {
    "benign": "benign",
    "ssh_brute_force": "auth",
    "credential_stuffing": "auth",
    "scan_then_brute": "auth",
    "sql_injection": "web",
    "path_traversal": "web",
    "xss_attack": "web",
    "web_recon": "recon",
    "port_scan": "recon",
    "icmp_sweep": "recon",
    "http_flood": "dos",
    "syn_flood": "dos",
    "udp_flood": "dos",
    "dns_tunneling": "exfiltration",
}

# Columns of the final dataset. The first 39 match the earlier 50k
# dataset; incident_id and attack_variant are new.
COLUMNS = [
    "timestamp", "flow_id", "src_ip", "src_port", "dst_ip", "dst_port",
    "protocol", "duration_ms", "bytes_in", "bytes_out", "packets_in",
    "packets_out", "avg_packet_size", "tcp_flags", "conn_state",
    "firewall_action", "packets_per_sec", "bytes_per_sec",
    "requests_per_sec", "unique_dst_ports_10s", "unique_dst_ips_10s",
    "syn_to_ack_ratio", "in_to_out_byte_ratio", "inter_arrival_time_ms",
    "service", "http_method", "uri_path", "query_string", "user_agent",
    "http_status", "payload_length", "special_char_count", "username",
    "auth_result", "dns_query", "dns_query_length", "dns_record_type",
    "attack_category", "label", "incident_id", "attack_variant",
]

# What a client worker writes for every connection it makes. Joined to the
# pcap flow with the same 5-tuple in finalize.py.
SESSION_FIELDS = [
    "incident_id", "label", "attack_variant", "service", "proto",
    "src_ip", "src_port", "dst_ip", "dst_port", "t_start", "t_end",
    "http_method", "uri_path", "query_string", "user_agent", "http_status",
    "payload_length", "special_char_count", "username", "auth_result",
    "dns_query", "dns_record_type", "error",
]

# What the network executor writes per incident (scans, floods, sweeps,
# benign pings): flows from these sources in this time window belong to it.
WINDOW_FIELDS = [
    "incident_id", "label", "attack_variant", "proto", "src_ips", "src_cidr",
    "dst_ips", "t_start", "t_end", "tool", "detail",
]

SPECIAL_CHARS = "'\"<>;=%()-/\\*`|&$#{}[]"


def special_char_count(text):
    return sum(1 for ch in text if ch in SPECIAL_CHARS)


class AddressPool:
    """Hands out unique client addresses from 198.18.0.0/15 in random order
    (seeded). Also hands out whole /24 blocks for incidents that spoof a
    random source per packet; addresses inside a handed-out block are never
    given to anyone else."""

    def __init__(self, seed):
        rng = random.Random(seed)
        blocks = list(range(CLIENT_NET.num_addresses // 256))  # 512 /24s
        rng.shuffle(blocks)
        # Reserve 24 /24 blocks for random-source floods; the rest are
        # individual addresses for users and attackers.
        self._spoof_blocks = blocks[:24]
        hosts = []
        base = int(CLIENT_NET.network_address)
        for b in blocks[24:]:
            for h in range(1, 255):
                hosts.append(base + b * 256 + h)
        rng.shuffle(hosts)
        self._hosts = hosts
        self._next = 0
        self._next_block = 0
        self._lock = threading.Lock()

    def take(self, n=1):
        with self._lock:
            if self._next + n > len(self._hosts):
                raise RuntimeError("client address pool exhausted")
            out = self._hosts[self._next:self._next + n]
            self._next += n
        return [str(ipaddress.ip_address(x)) for x in out]

    def take_block(self):
        with self._lock:
            if self._next_block >= len(self._spoof_blocks):
                raise RuntimeError("spoof /24 blocks exhausted")
            b = self._spoof_blocks[self._next_block]
            self._next_block += 1
        net = ipaddress.ip_network(int(CLIENT_NET.network_address) + b * 256)
        return str(ipaddress.ip_network(f"{net.network_address}/24"))


class CsvSink:
    """Thread-safe append-only CSV writer (one per worker process)."""

    def __init__(self, path, fields):
        self.fields = fields
        new = not os.path.exists(path)
        self._fh = open(path, "a", newline="")
        self._w = csv.DictWriter(self._fh, fieldnames=fields, extrasaction="ignore")
        if new:
            self._w.writeheader()
        self._lock = threading.Lock()
        self.count = 0

    def write(self, row):
        full = {k: row.get(k, "-") for k in self.fields}
        for k, v in full.items():
            if v is None or v == "":
                full[k] = "-"
        with self._lock:
            self._w.writerow(full)
            self.count += 1
            if self.count % 200 == 0:
                self._fh.flush()

    def close(self):
        with self._lock:
            self._fh.flush()
            self._fh.close()


def sleep_until(t):
    d = t - time.time()
    if d > 0:
        time.sleep(d)


def now():
    return time.time()
