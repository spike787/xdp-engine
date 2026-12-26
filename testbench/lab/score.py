# SPDX-License-Identifier: MIT
"""Scores a lab run: which ordinary visitors were alerted on, would have
been blocked, or had a request refused; and, for what was tried by hand
(lab.sh shell), what was noticed and how fast. Who is who comes from
visits.jsonl and notes.jsonl only, never from the engine.

    score.py DIR      writes report.md, dataset.csv; prints the report"""
import collections
import csv
import json
import math
import os
import sqlite3
import sys

GRACE = 60  # an alert this long after the last packet still counts
ROUNDING = 1  # alert times from log lines are whole seconds, rounded down


def lines(path):
    if not os.path.exists(path):
        return []
    return [json.loads(ln) for ln in open(path, encoding="utf-8", errors="replace") if ln.strip()]


def upper95(k, n):
    """Upper end of the 95% Wilson interval, for a rate of k in n."""
    if n == 0:
        return 1.0
    z, p = 1.96, k / n
    return (p + z * z / (2 * n) + z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n)


def rate(k, n):
    return f"{k} of {n}" + (f" ({100 * k / n:.2f}%, at most {100 * upper95(k, n):.2f}% with 95% confidence)" if n else "")


def lag(seconds):
    return "under 1 s" if seconds < 1 else f"{seconds:.0f} s"


def score(out):
    run = json.load(open(os.path.join(out, "run.json")))
    visits, notes = lines(os.path.join(out, "visits.jsonl")), lines(os.path.join(out, "notes.jsonl"))
    requests = lines(os.path.join(out, "requests.jsonl"))
    db = sqlite3.connect(f"file:{os.path.join(out, 'engine.db')}?mode=ro", uri=True)
    alerts = [(ts / 1000, rule, ip or "", action) for ts, rule, ip, action in
              db.execute("SELECT ts_ms, rule, src_ip, action FROM alerts ORDER BY ts_ms")]
    by_hand = {n["ip"] for n in notes}
    ordinary = {v["ip"] for v in visits} - by_hand
    kinds = collections.defaultdict(set)
    for v in visits:
        kinds[v["ip"]].add(v["kind"])
    counters = dict(db.execute("SELECT name, value FROM engine_counters"))
    # In detect mode a refusal is only counted; the request goes through.
    refused = counters.get("inline_refused" if run["enforce"] else "inline_would_refuse", 0)
    asked = counters.get("inline_refused", 0) + counters.get("inline_allowed", 0)
    flagged = {a[2] for a in alerts} & ordinary
    blocked = {a[2] for a in alerts if a[3] == "block"} & ordinary
    seen = [r for r in requests if r["ip"] in ordinary]

    o = [f"# Lab run: {run['engine']}", "",
         f"{(run['ended'] - run['started']) / 3600:.1f} h, {len(visits)} ordinary visits from {len(ordinary)} addresses, "
         f"{len(seen)} web requests, {'enforce' if run['enforce'] else 'detect'} mode, "
         f"XDP {'on' if run['xdp'] else '**off** (packet rules not tested)'}. "
         f"Commit {run['commit'][:9]}{', **with local changes to the engine or rules**' if run['engine_or_rules_changed'] else ''}.", ""]
    if run.get("skipped"):
        o += [f"{run['skipped']} planned visits didn't fit in the time (more `--hours` or `--parallel`).", ""]
    if run.get("engine_stopped"):
        o += ["**The engine stopped during the run: these results are incomplete.**", ""]
    o += ["## False alarms", "", "| Ordinary addresses | |", "|---|---|",
          f"| with any alert | {rate(len(flagged), len(ordinary))} |",
          f"| that {'were' if run['enforce'] else 'would have been'} blocked | {rate(len(blocked), len(ordinary))} |",
          f"| requests the inline check {'refused' if run['enforce'] else 'would have refused'} | "
          f"{refused} of {asked}{' (hand tests included)' if notes else ''} |", ""]
    if flagged:
        o += ["| Address | Doing | Rule | Action | Requests around it |", "|---|---|---|---|---|"]
        done = set()
        for t, rule, ip, action in alerts:
            if ip in flagged and (ip, rule) not in done:
                done.add((ip, rule))
                near = [r["uri"][:90].replace("|", "%7C").replace("`", "%60") for r in seen if r["ip"] == ip and abs(r["t"] - t) < 2]
                o.append(f"| {ip} | {', '.join(sorted(kinds[ip]))} | {rule} | {action} | {' '.join(f'`{u}`' for u in near[-2:])} |")
        o.append("")
    failed = collections.Counter(v["kind"] for v in visits if not v["ok"])
    o += ["## Visits", "", "| Kind | Visits | Addresses | Failed |", "|---|---|---|---|"]
    for k in sorted({v["kind"] for v in visits}):
        mine = [v for v in visits if v["kind"] == k]
        o.append(f"| {k} | {len(mine)} | {len({v['ip'] for v in mine})} | {failed[k]} |")
    o.append("")
    acts = collections.defaultdict(lambda: [0, 0])
    for v in visits:
        for i, part in enumerate(("done", "missed")):
            for act, n in v.get("actions", {}).get(part, {}).items():
                acts[v["kind"], act][i] += n
    if acts:
        o += ["What the browsers did (a miss is a link or button that couldn't be used):", "", "| Kind | Action | Done | Missed |", "|---|---|---|---|",
              *(f"| {k} | {act} | {d} | {m} |" for (k, act), (d, m) in sorted(acts.items())), ""]
    if notes:
        o += ["## Tried by hand", "", "| Label | Address | Lasted | Noticed | First alert after | Would block | Rules |",
              "|---|---|---|---|---|---|---|"]
        for n in notes:
            mine = [a for a in alerts if a[2] == n["ip"] and n["start"] - ROUNDING <= a[0] <= n["end"] + GRACE]
            first = min((r["t"] for r in requests if r["ip"] == n["ip"] and r["t"] >= n["start"]), default=n["start"])
            o.append(f"| {n['label']} | {n['ip']} | {n['end'] - n['start']:.0f} s | {'yes' if mine else '**no**'} | "
                     f"{lag(mine[0][0] - first) if mine else '-'} | "
                     f"{'yes' if any(a[3] == 'block' for a in mine) else 'no'} | {' '.join(sorted({a[1] for a in mine}))} |")
        o.append("")
    unknown = collections.Counter((a[2] or "no address", a[1]) for a in alerts if a[2] not in ordinary | by_hand)
    if unknown:
        o += ["## Other alerts", "", *(f"- {rule} for {ip}: {n}" for (ip, rule), n in unknown.items()), ""]
    text = "\n".join(o)
    open(os.path.join(out, "report.md"), "w").write(text)

    with open(os.path.join(out, "dataset.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["time", "address", "site", "method", "uri", "status", "bytes", "seconds", "referer", "user_agent", "who"])
        for r in requests:
            who = "by-hand" if r["ip"] in by_hand else "ordinary" if r["ip"] in ordinary else "you" if r["ip"] == "198.19.255.254" else "unknown"
            w.writerow([r["t"], r["ip"], r["site"], r["method"], r["uri"], r["status"], r["bytes"], r["took"], r["referer"], r["ua"], who])
    return text


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: score.py DIR")
    print(score(sys.argv[1]))
