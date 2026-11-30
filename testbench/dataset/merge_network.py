#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
merge_network.py - combines an already-scored dataset (combined_dataset.csv,
as produced by replay_and_score.py - every row already carries a real
firewall_action) with a new network_ground_truth.csv (from
network_lab.sh + network_join.py on real hardware), and recomputes the
metrics report over the union.

This is the one you actually run after network_lab.sh: it doesn't need
the original ssh_auth.log/http_access.log/dns_queries.log at all (those
stay wherever they were first generated) - just the two already-labeled
CSVs, which is normally all you'll have on hand.

Usage:
  python3 merge_network.py --base-csv combined_dataset.csv \
      --network-csv network_ground_truth.csv \
      --out-csv final_dataset.csv --out-report final_metrics_report.md
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flowschema import COLUMNS
from replay_and_score import compute_metrics, write_report, fmt


def load_rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-csv", required=True)
    ap.add_argument("--network-csv", required=True)
    ap.add_argument("--out-csv", required=True)
    ap.add_argument("--out-report", required=True)
    args = ap.parse_args()

    rows = load_rows(args.base_csv) + load_rows(args.network_csv)

    with open(args.out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "-") for c in COLUMNS})

    per_label, overall = compute_metrics(rows)
    write_report(per_label, overall, args.out_report)

    print(f"[merge_network] {len(rows)} total rows -> {args.out_csv}")
    print(f"[merge_network] report -> {args.out_report}")
    print(f"[merge_network] overall: precision={fmt(overall['precision'])} "
          f"recall={fmt(overall['recall'])} f1={fmt(overall['f1'])} "
          f"accuracy={fmt(overall['accuracy'])}")
    for label in sorted(per_label):
        m = per_label[label]
        print(f"  {label:22s} support={m['support']:5d} "
              f"precision={fmt(m['precision'])} recall={fmt(m['recall'])} f1={fmt(m['f1'])}")


if __name__ == "__main__":
    main()
