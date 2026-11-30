#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
flowschema.py - the one shared row schema every real-traffic generator in
testbench/dataset/ writes to, so ssh_lab.py / http_lab.py / dns_lab.py /
the network-layer scripts and the final merge all agree on one CSV shape.

This mirrors the column layout of the evaluator's sample
(synthetic_network_attack_logs.csv) exactly, so the dataset we hand back
is a drop-in real replacement for that synthetic one - same shape, real
numbers.

Every column not meaningful for a given row's protocol is written as '-'
(matching the sample's own convention for N/A fields), never a fabricated
number. Only columns a generator actually measured from a real running
exchange are filled in.

label        = specific attack type (ssh_brute_force, sql_injection, ...)
               or 'benign' for normal traffic (the sample had no benign
               rows at all - we add them, since precision/false-positive
               rate can't be computed without real negative examples).
               One label beyond the sample's original 10 is added:
               'web_recon' (HTTP requests using known scanner-tool
               user-agents - rules.yaml's real HTTP_SCANNER rule, which
               the sample never exercised). It's kept distinct from
               'port_scan' (a real TCP SYN scan) since they're different
               techniques hitting different detectors.
attack_category = broad class: auth / web / dos / recon / exfiltration /
               benign. Mapping fixed to match the sample:
                 auth          <- ssh_brute_force, credential_stuffing
                 web           <- sql_injection, path_traversal, xss_attack
                 dos           <- volumetric_syn_flood, udp_flood, http_flood
                 recon         <- port_scan
                 exfiltration  <- dns_tunneling
                 benign        <- benign
firewall_action = left '-' at generation time; filled in by
               replay_and_score.py once we know, from a REAL replay
               through the engine's own rule_engine/XDP detection,
               whether this row's traffic was actually flagged/blocked.
"""
import csv
import threading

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
    "attack_category", "label",
]

CATEGORY_OF = {
    "ssh_brute_force": "auth",
    "credential_stuffing": "auth",
    "sql_injection": "web",
    "path_traversal": "web",
    "xss_attack": "web",
    "volumetric_syn_flood": "dos",
    "udp_flood": "dos",
    "http_flood": "dos",
    "port_scan": "recon",
    "scan_then_brute": "recon",
    "icmp_sweep": "recon",
    "web_recon": "recon",
    "dns_tunneling": "exfiltration",
    "benign": "benign",
}


def new_row(label, **fields):
    """Build one full-width row dict: every column defaults to '-', then
    the caller's real measured fields override. Unknown kwargs are an
    error (typo guard - every column name is spelled out above)."""
    row = {c: "-" for c in COLUMNS}
    row["label"] = label
    row["attack_category"] = CATEGORY_OF.get(label, "unknown")
    for k, v in fields.items():
        if k not in COLUMNS:
            raise ValueError(f"unknown column: {k}")
        row[k] = v
    return row


class FlowWriter:
    """Thread-safe incremental CSV writer sharing one flow_id counter and
    file handle, so several generator threads (e.g. many spoofed source
    IPs attacking concurrently) can append real rows as sessions
    complete, in whatever order they actually finish in."""

    def __init__(self, path, prefix):
        self._lock = threading.Lock()
        self._n = 0
        self._prefix = prefix
        self._fh = open(path, "w", newline="")
        self._writer = csv.DictWriter(self._fh, fieldnames=COLUMNS)
        self._writer.writeheader()
        self._fh.flush()

    def next_flow_id(self):
        with self._lock:
            self._n += 1
            return f"{self._prefix}-{self._n:06d}"

    def write(self, row):
        with self._lock:
            self._writer.writerow(row)
            self._fh.flush()

    def close(self):
        self._fh.close()


class RollingWindow:
    """Per-source-IP bookkeeping so 'unique_dst_ports_10s',
    'unique_dst_ips_10s', 'requests_per_sec' and 'inter_arrival_time_ms'
    are computed from the REAL sequence of sessions each source actually
    made, not guessed - same idea bouncer-xdp's own rate_state map uses
    (a short rolling window per source key), just kept here in the
    generator since we're observing our own real traffic as we make it."""

    def __init__(self, window_s=10.0):
        self.window_s = window_s
        self._lock = threading.Lock()
        self._by_src = {}  # src_ip -> list of (ts, dst_ip, dst_port)
        self._last_ts = {}  # src_ip -> ts of previous session start

    def record_and_compute(self, src_ip, ts, dst_ip, dst_port):
        with self._lock:
            hist = self._by_src.setdefault(src_ip, [])
            hist.append((ts, dst_ip, dst_port))
            cutoff = ts - self.window_s
            while hist and hist[0][0] < cutoff:
                hist.pop(0)
            unique_ports = len({h[2] for h in hist})
            unique_ips = len({h[1] for h in hist})
            reqs_per_sec = len(hist) / self.window_s
            prev = self._last_ts.get(src_ip)
            inter_arrival_ms = (ts - prev) * 1000.0 if prev is not None else None
            self._last_ts[src_ip] = ts
            return unique_ports, unique_ips, reqs_per_sec, inter_arrival_ms
