#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
network_join.py - turns network_lab.sh's own iteration log
(network_events.csv: start_ts,end_ts,src_ip,label,duration_s,real_stat,
dst_port) plus a real `engine-cli export alerts` dump into a flowschema-shaped
network_ground_truth.csv, by the same IP-level join
replay_and_score.py uses for SSH/HTTP: a row's src_ip appearing anywhere
in the real alert export means that instance was really blocked.

Usage:
  python3 network_join.py --events-csv E --alerts-csv A --out-csv OUT
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flowschema import COLUMNS, new_row

# dst_port now comes straight from the events CSV (network_lab.sh picks
# a real varied port per flood iteration rather than one fixed port
# forever), so this just maps label -> (protocol, service name).
PROTO = {
    "port_scan": ("TCP", "tcp"),
    "volumetric_syn_flood": ("TCP", "tcp"),
    "udp_flood": ("UDP", "udp"),
    "icmp_sweep": ("ICMP", "icmp"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events-csv", required=True)
    ap.add_argument("--alerts-csv", required=True)
    ap.add_argument("--out-csv", required=True)
    args = ap.parse_args()

    with open(args.alerts_csv, newline="") as f:
        alert_rows = list(csv.DictReader(f))
    blocked_ips = {r["src_ip"] for r in alert_rows if r.get("src_ip")}

    with open(args.events_csv, newline="") as f:
        events = list(csv.DictReader(f))

    out_rows = []
    for i, e in enumerate(events):
        label = e["label"]
        proto, service = PROTO.get(label, ("-", "-"))
        dst_port = e.get("dst_port", "-") or "-"
        blocked = e["src_ip"] in blocked_ips
        duration_ms = float(e["duration_s"]) * 1000.0 if e.get("duration_s") else "-"
        real_stat = int(e["real_stat"]) if e.get("real_stat", "").strip().isdigit() else 0

        row = new_row(
            label,
            timestamp=e["start_ts"],
            flow_id=f"net-{i + 1:06d}",
            src_ip=e["src_ip"], src_port="-",
            dst_ip="127.0.0.1", dst_port=dst_port,
            protocol=proto,
            duration_ms=round(duration_ms, 2) if duration_ms != "-" else "-",
            packets_out=real_stat,
            conn_state="-",
            service=service,
            firewall_action="BLOCKED" if blocked else "ALLOWED",
        )
        out_rows.append(row)

    with open(args.out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in out_rows:
            w.writerow(r)

    n_blocked = sum(1 for r in out_rows if r["firewall_action"] == "BLOCKED")
    print(f"[network_join] {len(out_rows)} rows, {n_blocked} marked BLOCKED -> {args.out_csv}")


if __name__ == "__main__":
    main()
