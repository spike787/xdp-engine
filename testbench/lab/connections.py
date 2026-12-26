# SPDX-License-Identifier: MIT
"""Turns a lab run and its packet capture into connections.csv: one row per
connection, with the same 41 columns as the dataset generator's
dataset.csv (testbench/dataset/README.md, "Columns").

    connections.py DIR [CAPTURE]     CAPTURE is DIR/capture.pcap by default

Packets, bytes, times and flags come from the capture. The web columns are
those of the connection's first request (browsers send several on one):
its request line is read from the packets and looked up in nginx's log.
The login columns come from sshd's log by address and port. Who is who
comes from the run's visits and notes."""
import bisect
import collections
import csv
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "dataset"))
import pcapflows  # noqa: E402
from common import COLUMNS, special_char_count  # noqa: E402
from finalize import HOLD_S, iso, load_engine  # noqa: E402

SERVERS = {"192.0.2.10", "192.0.2.20", "192.0.2.30"}
YOU = "198.19.255.254"
# Quiet connections here are open SSH sessions and WebSockets, not new ones.
pcapflows.TCP_IDLE = 900.0
REQUEST = re.compile(rb"^([A-Z]{3,10}) (/[^ \r\n]*)")
LOGIN = re.compile(r"^(\w{3} [ \d]\d \d\d:\d\d:\d\d) .*?(Accepted|Failed) \w+ for (?:invalid user )?(.*) from ([\d.]+) port (\d+)")


def lines(path):
    if not os.path.exists(path):
        return []
    return [json.loads(ln) for ln in open(path, encoding="utf-8", errors="replace") if ln.strip()]


class Capture:
    """Passes the packets on, keeping each request line and the first time."""
    def __init__(self):
        self.first, self.requests = None, collections.defaultdict(list)

    def packets(self, path):
        for ts, ip in pcapflows.iter_packets(path):
            if self.first is None:
                self.first = ts
            if len(ip) > 40 and ip[9] == 6:
                l4 = ip[(ip[0] & 15) * 4:]
                if len(l4) > 20 and l4[2:4] == b"\0P":  # to port 80
                    m = REQUEST.match(l4[(l4[12] >> 4) * 4:])
                    if m:
                        key = (pcapflows._ip(ip[12:16]), l4[0] << 8 | l4[1], pcapflows._ip(ip[16:20]))
                        self.requests[key].append((ts, m[1].decode(), m[2].decode("latin-1")))
            yield ts, ip


def convert(out, capture):
    run = json.load(open(os.path.join(out, "run.json")))
    visits = collections.defaultdict(list)
    for v in lines(os.path.join(out, "visits.jsonl")):
        visits[v["ip"]].append(v)
    notes = collections.defaultdict(list)
    for n in lines(os.path.join(out, "notes.jsonl")):
        notes[n["ip"]].append(n)
    web = collections.defaultdict(list)
    for r in lines(os.path.join(out, "requests.jsonl")):
        web[r["ip"], r["site"]].append({**r, "from": r["t"] - r["took"]})
    for v in web.values():
        v.sort(key=lambda r: r["from"])
    web_times = {k: [r["from"] for r in v] for k, v in web.items()}
    logins = collections.defaultdict(list)
    year = datetime.datetime.fromtimestamp(run["started"]).year
    for ln in open(os.path.join(out, "auth.log"), encoding="utf-8", errors="replace"):
        m = LOGIN.match(ln)
        if m:
            t = datetime.datetime.strptime(f"{year} {m[1]}", "%Y %b %d %H:%M:%S").timestamp()
            if t < run["started"] - 86400:  # past midnight on New Year's Eve
                t = datetime.datetime.strptime(f"{year + 1} {m[1]}", "%Y %b %d %H:%M:%S").timestamp()
            logins[m[4], int(m[5])].append((t, m[3], "SUCCESS" if m[2] == "Accepted" else "FAILED"))
    alerts, blocks, _, _ = load_engine(os.path.join(out, "engine.db"), run["started"], run["ended"])
    alerts = {ip: [t for t, _ in v] for ip, v in alerts.items()}

    cap, flows = Capture(), []
    stats = pcapflows.build_flows([capture], flows.append, packets=cap.packets)
    if not flows:
        sys.exit(f"{capture} has no connections")
    flows.sort(key=lambda f: f.start)
    counts, rows = collections.Counter(), []

    def first_request(fl):
        for ts, method, uri in cap.requests.get((fl.o_ip, fl.o_port, fl.r_ip), ()):
            if not fl.start <= ts <= fl.last:
                continue
            key = (fl.o_ip, fl.r_ip)
            i = bisect.bisect_left(web_times.get(key, []), ts - 2)
            near = [r for r in web.get(key, [])[i:i + 400] if r["from"] <= ts + 2 and r["method"] == method
                    and r["uri"].startswith(uri) and not r.get("used")]
            if near:
                best = min(near, key=lambda r: abs(r["from"] - ts))
                best["used"] = True
                return best
        return None

    def hit(times, fl):
        i = bisect.bisect_left(times, fl.start - HOLD_S)
        return i < len(times) and times[i] <= fl.last + 2

    for fl in flows:
        if fl.r_ip not in SERVERS:
            counts["not to the lab's servers"] += 1
            continue
        if fl.proto == "TCP" and not fl.o_syn and fl.start < cap.first + 60:
            counts["already open when the capture started"] += 1
            continue
        mine = [n for n in notes.get(fl.o_ip, []) if n["start"] - 2 <= fl.start <= n["end"] + 5]
        if mine:
            who = {"label": "by_hand", "attack_category": "by_hand", "incident_id": mine[0]["label"], "attack_variant": "-"}
        else:
            kind = next((v["kind"] for v in visits.get(fl.o_ip, []) if v["start"] - 2 <= fl.start <= v["end"] + 5),
                        "you" if fl.o_ip == YOU else None)
            if kind is None:
                counts["from no known visitor"] += 1
                continue
            who = {"label": "benign", "attack_category": "benign", "incident_id": "-", "attack_variant": kind}
        dur, pk, by = max(fl.last - fl.start, 0.0), fl.o_pkts + fl.r_pkts, fl.o_bytes + fl.r_bytes
        icmp = fl.proto == "ICMP"
        d = {**dict.fromkeys(COLUMNS, "-"), **who,
             "timestamp": iso(fl.start), "src_ip": fl.o_ip, "dst_ip": fl.r_ip, "protocol": fl.proto,
             "duration_ms": round(dur * 1000, 3), "bytes_in": fl.r_bytes, "bytes_out": fl.o_bytes,
             "packets_in": fl.r_pkts, "packets_out": fl.o_pkts, "avg_packet_size": round(by / pk, 2) if pk else 0,
             "tcp_flags": fl.flag_str(), "conn_state": fl.conn_state(),
             "in_to_out_byte_ratio": round(fl.r_bytes / max(fl.o_bytes, 1), 4),
             "service": "icmp" if icmp else {22: "ssh", 80: "http"}.get(fl.r_port, "-") if fl.proto == "TCP" else "-",
             "firewall_action": "BLOCK" if hit(blocks.get(fl.o_ip, []), fl) else "ALERT" if hit(alerts.get(fl.o_ip, []), fl) else "ALLOW"}
        if not icmp:
            d["src_port"], d["dst_port"] = fl.o_port, fl.r_port
        if dur > 0:
            d["packets_per_sec"], d["bytes_per_sec"] = round(pk / dur, 3), round(by / dur, 3)
        if fl.proto == "TCP":
            d["syn_to_ack_ratio"] = round(fl.syn / max(fl.ack, 1), 3)
        if d["service"] == "http":
            r = first_request(fl)
            counts["web connections"] += 1
            counts["web connections with their request"] += r is not None
            if r:
                path, _, query = r["uri"].partition("?")
                d.update(http_method=r["method"], uri_path=path, query_string=query or "-", user_agent=r["ua"] or "-",
                         http_status=r["status"], payload_length=len(r["uri"]), special_char_count=special_char_count(r["uri"]))
        elif d["service"] == "ssh":
            got = [x for x in logins.get((fl.o_ip, fl.o_port), []) if fl.start - 2 <= x[0] <= fl.last + 2]
            counts["SSH connections"] += 1
            counts["SSH connections with their login"] += bool(got)
            if got:
                d["username"], d["auth_result"] = got[-1][1:]
        rows.append((fl.start, d))

    recent, last = collections.defaultdict(collections.deque), {}
    for start, d in rows:
        ip, h = d["src_ip"], recent[d["src_ip"]]
        h.append((start, d["dst_ip"], d["dst_port"]))
        while h[0][0] < start - 10:
            h.popleft()
        d["unique_dst_ports_10s"], d["unique_dst_ips_10s"] = len({x[2] for x in h}), len({x[1] for x in h})
        d["requests_per_sec"] = round(len(h) / 10, 3)
        if ip in last:
            d["inter_arrival_time_ms"] = round((start - last[ip]) * 1000, 3)
        last[ip] = start

    path = os.path.join(out, "connections.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for i, (_, d) in enumerate(rows, 1):
            d["flow_id"] = f"F{i:07d}"
            w.writerow(d)
    print(f"{path}: {len(rows)} connections, {len(COLUMNS)} columns, from {stats['packets']} packets")
    missed = cap.first - run["started"]
    if missed > 5:
        print(f"  the capture started {missed / 60:.0f} min into the run: what came before isn't in it")
    for k, n in sorted(counts.items()):
        print(f"  {k}: {n}")
    return rows, counts


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: connections.py DIR [CAPTURE]")
    convert(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else os.path.join(sys.argv[1], "capture.pcap"))
