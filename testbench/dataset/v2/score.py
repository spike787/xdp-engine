# SPDX-License-Identifier: MIT
"""Score a finished dataset run by attack incident, not by row.

Run after finalize.py, on the same directory:

    python3 testbench/dataset/v2/score.py --out ~/xdp_dataset

Two sets of alerts are scored the same way:

  live    what the engine raised while the run happened (engine.db)
  replay  the run's own ssh_auth.log, http_access.log and dns_queries.log fed through
          replay-cli, which uses the timestamps in the log lines (event
          time), so it should match the live engine exactly for the rules
          that read logs. Any difference is listed; it is a bug to explain.

Ground truth comes only from the generator (plan.json, incidents.csv,
dataset.csv labels), never from the engine.

An alert counts for an incident if it is for one of the incident's source
addresses and falls between the incident's first connection and 60 s after
its last. An alert for a benign source is a false alarm. Anything else is
"unattributed" (shown, not counted either way).

Numbers that don't depend on the 80/20 mix of this run:
  * incident recall per attack type and variant, and time to detect;
  * alert precision over alerts;
  * false alarms per benign source per day;
  * source-level detection and false-alarm rates, and from them the
    precision you would see where 50%, 10% or 1% of sources are hostile.

Writes score_report.md and score.json into the run directory.
"""
import argparse
import bisect
import csv
import json
import os
import re
import sqlite3
import statistics
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone

GRACE_S = 60.0
# Attacks the logs can't show: they are seen only by the XDP program, so a
# log replay can't detect them and they are left out of replay recall.
NOT_IN_LOGS = {"port_scan", "icmp_sweep", "syn_flood", "udp_flood"}
PREVALENCES = (0.5, 0.1, 0.01)

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))


def parse_iso(s):
    s = (s or "").strip()
    if not s or s == "-":
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    return None


def pct(n, d):
    return f"{100.0 * n / d:.1f}%" if d else "n/a"


def quantile(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]


def fmt_s(x):
    return "-" if x is None else f"{x:.1f}"


# ---------------------------------------------------------------- inputs
def load_ground_truth(out):
    plan = json.load(open(os.path.join(out, "plan.json")))
    run = json.load(open(os.path.join(out, "run_info.json")))
    inc_csv = os.path.join(out, "incidents.csv")
    if not os.path.exists(inc_csv):
        sys.exit("incidents.csv not found: run finalize.py on this directory first")
    spans = {r["incident_id"]: r for r in csv.DictReader(open(inc_csv, newline=""))}

    incidents = []
    for inc in plan["incidents"]:
        r = spans.get(inc["incident_id"])
        if not r or int(r["rows"] or 0) == 0:
            continue  # never produced traffic
        incidents.append({
            "id": inc["incident_id"], "label": inc["label"], "variant": inc["attack_variant"],
            "category": r.get("category", ""), "rows": int(r["rows"]),
            "t0": parse_iso(r["start"]), "t1": parse_iso(r["end"]),
            "ips": set(inc.get("src_ips") or []),
            "net": (inc["src_cidr"].rsplit(".", 1)[0] + ".") if inc.get("src_cidr") else None,
        })

    benign = defaultdict(int)
    t_first, t_last = None, None
    with open(os.path.join(out, "dataset.csv"), newline="") as f:
        for row in csv.DictReader(f):
            t = parse_iso(row["timestamp"])
            if t is not None:
                t_first = t if t_first is None else min(t_first, t)
                t_last = t if t_last is None else max(t_last, t)
            if row["label"] == "benign":
                benign[row["src_ip"]] += 1
    span_s = (t_last - t_first) if (t_first and t_last) else run.get("elapsed_s", 0)
    return plan, run, incidents, dict(benign), max(span_s, 1.0)


def load_live_snapshot(out):
    """engine_alerts.csv / engine_actions.csv written by finalize.py."""
    a_path, b_path = os.path.join(out, "engine_alerts.csv"), os.path.join(out, "engine_actions.csv")
    if not (os.path.exists(a_path) and os.path.exists(b_path)):
        return None, None
    alerts = [(int(r["ts_ms"]) / 1000.0, r["rule"], r["src_ip"]) for r in csv.DictReader(open(a_path, newline=""))]
    blocks = [(int(r["ts_ms"]) / 1000.0, r["src_ip"]) for r in csv.DictReader(open(b_path, newline=""))
              if r["action"] in ("detected", "block")]
    return sorted(alerts), sorted(blocks)


def load_live(db_path, t_min, t_max):
    """alerts [(t, rule, ip)] and block decisions [(t, ip)] from engine.db."""
    alerts, blocks = [], []
    if not db_path or not os.path.exists(db_path):
        return None, None
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    cols = {r[1] for r in con.execute("PRAGMA table_info(alerts)")}
    q = "SELECT ts, ts_ms, rule, src_ip FROM alerts" if "ts_ms" in cols else "SELECT ts, NULL, rule, src_ip FROM alerts"
    for ts, ts_ms, rule, ip in con.execute(q):
        t = ts_ms / 1000.0 if ts_ms else parse_iso(ts)
        if t is not None and ip and t_min - 5 <= t <= t_max + 3600:
            alerts.append((t, rule, ip))
    cols = {r[1] for r in con.execute("PRAGMA table_info(actions)")}
    q = "SELECT ts, ts_ms, src_ip, action FROM actions" if "ts_ms" in cols else "SELECT ts, NULL, src_ip, action FROM actions"
    for ts, ts_ms, ip, action in con.execute(q):
        t = ts_ms / 1000.0 if ts_ms else parse_iso(ts)
        if t is not None and ip and action in ("detected", "block") and t_min - 5 <= t <= t_max + 3600:
            blocks.append((t, ip))
    con.close()
    return sorted(alerts), sorted(blocks)


def live_from_incidents_csv(out, incidents):
    """Incident-level live results that finalize.py saved in incidents.csv.
    Used when the run's alerts are no longer in engine.db (the demo script
    used to delete it on every start). Alert-level numbers are unknown."""
    saved = {r["incident_id"]: r for r in csv.DictReader(open(os.path.join(out, "incidents.csv"), newline=""))}
    per = defaultdict(lambda: {"incidents": 0, "detected": 0, "latency": [], "rules": set()})
    lat_all, det = [], 0
    for inc in incidents:
        r = saved[inc["id"]]
        hit = r.get("detected") == "yes"
        lat = float(r["first_alert_latency_s"]) if hit and r.get("first_alert_latency_s") not in ("", "-") else None
        if hit:
            det += 1
            if lat is not None:
                lat_all.append(lat)
        for key in (("label", inc["label"], "-"), ("variant", inc["label"], inc["variant"])):
            p = per[key]
            p["incidents"] += 1
            if hit:
                p["detected"] += 1
                if lat is not None:
                    p["latency"].append(lat)
                p["rules"].update(x for x in (r.get("rules") or "").split() if x != "-")
    res = {k: None for k in ("alerts", "alerts_on_incidents", "alerts_on_benign", "alerts_unattributed",
                             "alert_precision", "benign_sources", "benign_sources_alerted",
                             "false_alerts_per_benign_source_per_day", "false_blocks_per_benign_source_per_day",
                             "attack_sources", "attack_sources_alerted", "source_detection_rate",
                             "source_false_alarm_rate")}
    res.update({
        "name": "live (saved)", "incidents": len(incidents), "incidents_detected": det,
        "incident_recall": det / len(incidents) if incidents else None,
        "latency_median_s": statistics.median(lat_all) if lat_all else None,
        "latency_p90_s": quantile(lat_all, 0.9),
        "precision_at_prevalence": {str(p): None for p in PREVALENCES}, "fp_by_rule": {},
        "per_class": {f"{k[1]}|{k[2]}" if k[0] == "variant" else k[1]: {
            "level": k[0], "label": k[1], "variant": k[2], "incidents": v["incidents"], "detected": v["detected"],
            "recall": v["detected"] / v["incidents"] if v["incidents"] else None,
            "latency_median_s": statistics.median(v["latency"]) if v["latency"] else None,
            "rules": sorted(v["rules"])} for k, v in sorted(per.items())},
        "_hits": {},
    })
    return res


def posix_tz(offset):
    """'+0530' -> 'UTC-05:30' (POSIX TZ signs are inverted)."""
    m = re.fullmatch(r"([+-])(\d\d)(\d\d)", offset or "")
    if not m:
        return None
    sign = "-" if m.group(1) == "+" else "+"
    return f"UTC{sign}{m.group(2)}:{m.group(3)}"


def run_replay(out, replay_cli, rules, run, tz_override):
    env = dict(os.environ)
    tz = tz_override or run.get("tz_env") or posix_tz(run.get("utc_offset"))
    if tz:
        env["TZ"] = tz
    alerts, info = [], {}
    for log, parser in (("ssh_auth.log", "config/parsers/s01-parse/ssh-auth.yaml"),
                        ("http_access.log", "config/parsers/s01-parse/nginx-access.yaml"),
                        ("dns_queries.log", "config/parsers/s01-parse/dns-query.yaml")):
        path = os.path.join(out, log)
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            info[log] = "missing"
            continue
        res = subprocess.run([replay_cli, "--rules", rules, "--parser", os.path.join(REPO, parser),
                              "--log", path, "--format", "json"],
                             capture_output=True, text=True, env=env, cwd=REPO)
        if res.returncode != 0:
            sys.exit(f"replay-cli failed on {log}: {res.stderr.strip()}")
        data = json.loads(res.stdout)
        info[log] = {k: data.get(k) for k in ("lines_read", "lines_matched", "lines_without_time", "alert_count")}
        for a in data["alerts"]:
            t = a["ts_ms"] / 1000.0 if a.get("ts_ms") else parse_iso(a["ts_iso"])
            alerts.append((t, a["rule"], a["src_ip"]))
    info["tz"] = tz or "local"
    return sorted(alerts), info


def log_rules(rules_path):
    """Rules every one of whose inputs comes from a log (ssh_*, http_*)."""
    text = open(rules_path).read()
    names = set()
    for block in re.split(r"^- ", text, flags=re.M)[1:]:
        name = re.search(r"name:\s*(\S+)", block)
        mt = re.search(r"match_type:\s*(\S+)", block)
        steps = re.search(r"steps:\s*\[([^\]]*)\]", block)
        inputs = [mt.group(1)] if mt else [s.strip() for s in steps.group(1).split(",")] if steps else []
        if name and inputs and all(i.startswith(("ssh_", "http_", "dns_")) for i in inputs):
            names.add(name.group(1))
    return names


# ---------------------------------------------------------------- scoring
def attribute(alerts, incidents, benign):
    by_ip = defaultdict(list)
    nets = []
    for inc in incidents:
        for ip in inc["ips"]:
            by_ip[ip].append(inc)
        if inc["net"]:
            nets.append(inc)
    hits = defaultdict(list)   # incident id -> [(t, rule, ip)]
    fp = []                    # alerts on benign sources
    unattributed = []
    for t, rule, ip in alerts:
        cands = by_ip.get(ip, []) + [i for i in nets if ip.startswith(i["net"])]
        match = [i for i in cands if i["t0"] is not None and i["t0"] - 1 <= t <= i["t1"] + GRACE_S]
        if match:
            hits[match[0]["id"]].append((t, rule, ip))
        elif ip in benign:
            fp.append((t, rule, ip))
        else:
            unattributed.append((t, rule, ip))
    return hits, fp, unattributed


def score(name, alerts, blocks, incidents, benign, span_s, only_logs):
    hits, fp, unattr = attribute(alerts, incidents, benign)
    scored = [i for i in incidents if not (only_logs and i["label"] in NOT_IN_LOGS)]

    per = defaultdict(lambda: {"incidents": 0, "detected": 0, "latency": [], "rules": set()})
    for inc in scored:
        for key in (("label", inc["label"], "-"), ("variant", inc["label"], inc["variant"])):
            p = per[key]
            p["incidents"] += 1
            h = sorted(hits.get(inc["id"], []))
            if h:
                p["detected"] += 1
                p["latency"].append(max(0.0, h[0][0] - inc["t0"]))
                p["rules"].update(r for _, r, _ in h)

    # source level: incidents with named sources only (a spoofed /24 has no
    # meaningful "source" to detect)
    attack_srcs = set()
    for inc in scored:
        attack_srcs |= inc["ips"]
    hit_srcs = {ip for h in hits.values() for _, _, ip in h}
    fp_srcs = {ip for _, _, ip in fp}
    tpr = len(attack_srcs & hit_srcs) / len(attack_srcs) if attack_srcs else 0.0
    fpr = len(fp_srcs) / len(benign) if benign else 0.0
    prec_at = {}
    for p in PREVALENCES:
        d = tpr * p + fpr * (1 - p)
        prec_at[str(p)] = (tpr * p / d) if d else None

    days = span_s / 86400.0
    tp_alerts = sum(len(h) for h in hits.values())
    fp_blocks = [(t, ip) for t, ip in (blocks or []) if ip in benign]
    det = sum(1 for i in scored if hits.get(i["id"]))
    lat = [max(0.0, sorted(hits[i["id"]])[0][0] - i["t0"]) for i in scored if hits.get(i["id"])]
    return {
        "name": name,
        "incidents": len(scored), "incidents_detected": det,
        "incident_recall": det / len(scored) if scored else None,
        "latency_median_s": statistics.median(lat) if lat else None,
        "latency_p90_s": quantile(lat, 0.9),
        "alerts": len(alerts), "alerts_on_incidents": tp_alerts, "alerts_on_benign": len(fp),
        "alerts_unattributed": len(unattr),
        "alert_precision": tp_alerts / (tp_alerts + len(fp)) if (tp_alerts + len(fp)) else None,
        "benign_sources": len(benign), "benign_sources_alerted": len(fp_srcs),
        "false_alerts_per_benign_source_per_day": len(fp) / len(benign) / days if benign else None,
        "false_blocks_per_benign_source_per_day": (len(fp_blocks) / len(benign) / days) if (benign and blocks is not None) else None,
        "attack_sources": len(attack_srcs), "attack_sources_alerted": len(attack_srcs & hit_srcs),
        "source_detection_rate": tpr, "source_false_alarm_rate": fpr,
        "precision_at_prevalence": prec_at,
        "fp_by_rule": dict(sorted(_count(r for _, r, _ in fp).items(), key=lambda kv: -kv[1])),
        "per_class": {f"{k[1]}|{k[2]}" if k[0] == "variant" else k[1]: {
            "level": k[0], "label": k[1], "variant": k[2], "incidents": v["incidents"], "detected": v["detected"],
            "recall": v["detected"] / v["incidents"] if v["incidents"] else None,
            "latency_median_s": statistics.median(v["latency"]) if v["latency"] else None,
            "rules": sorted(v["rules"])} for k, v in sorted(per.items())},
        "_hits": hits,
    }


def _count(it):
    c = defaultdict(int)
    for x in it:
        c[x] += 1
    return c


def consistency(live, replay, rules):
    """Compare live and replay alerts for rules that read only logs."""
    L, R = defaultdict(list), defaultdict(list)
    for t, rule, ip in live:
        if rule in rules:
            L[(rule, ip)].append(t)
    for t, rule, ip in replay:
        if rule in rules:
            R[(rule, ip)].append(t)
    same, diffs = 0, []
    for key in sorted(set(L) | set(R)):
        lt, rt = sorted(L.get(key, [])), sorted(R.get(key, []))
        if len(lt) == len(rt) and all(abs(a - b) <= 1.0 for a, b in zip(lt, rt)):
            same += 1
            continue
        if not lt:
            kind = "replay only"
        elif not rt:
            kind = "live only"
        elif len(lt) != len(rt):
            kind = "different count"
        else:
            kind = "different time"
        diffs.append({"rule": key[0], "ip": key[1], "kind": kind, "live": len(lt), "replay": len(rt),
                      "first_live": lt[0] if lt else None, "first_replay": rt[0] if rt else None})
    return {"pairs": same + len(diffs), "same": same, "different": len(diffs), "diffs": diffs}


# ---------------------------------------------------------------- report
def report(out, run, results, cons, replay_info, span_s, live_note=None):
    L = ["# Detection score (by incident)", ""]
    L.append(f"Run: {run.get('started_iso', '?')}, {span_s / 60:.0f} min of traffic. "
             "Ground truth is the generator's own record; the engine's output is only scored against it.")
    L.append("")
    if live_note:
        L.append(f"Note: {live_note}")
        L.append("")
    L.append("| | " + " | ".join(r["name"] for r in results) + " |")
    L.append("|---|" + "---|" * len(results))

    def row(label, f):
        def cell(r):
            try:
                v = f(r)
            except (TypeError, KeyError):
                return "-"
            return "-" if "None" in v else v  # not known for this column
        L.append(f"| {label} | " + " | ".join(cell(r) for r in results) + " |")

    row("incidents scored", lambda r: str(r["incidents"]))
    row("incident recall", lambda r: f"{r['incidents_detected']}/{r['incidents']} ({pct(r['incidents_detected'], r['incidents'])})")
    row("time to detect, median / p90 (s)", lambda r: f"{fmt_s(r['latency_median_s'])} / {fmt_s(r['latency_p90_s'])}")
    row("alert precision (over alerts)", lambda r: pct(r["alerts_on_incidents"], r["alerts_on_incidents"] + r["alerts_on_benign"]))
    row("alerts: on incidents / on benign / unattributed",
        lambda r: f"{r['alerts_on_incidents']} / {r['alerts_on_benign']} / {r['alerts_unattributed']}")
    row("benign sources alerted", lambda r: f"{r['benign_sources_alerted']}/{r['benign_sources']} ({pct(r['benign_sources_alerted'], r['benign_sources'])})")
    row("false alerts per benign source per day", lambda r: f"{r['false_alerts_per_benign_source_per_day']:.3f}")
    row("false block decisions per benign source per day",
        lambda r: "-" if r["false_blocks_per_benign_source_per_day"] is None else f"{r['false_blocks_per_benign_source_per_day']:.3f}")
    row("attack sources alerted", lambda r: f"{r['attack_sources_alerted']}/{r['attack_sources']} ({pct(r['attack_sources_alerted'], r['attack_sources'])})")
    for p in PREVALENCES:
        row(f"source precision if {p:.0%} of sources are hostile",
            lambda r, p=p: "-" if r["precision_at_prevalence"][str(p)] is None else f"{r['precision_at_prevalence'][str(p)]:.1%}")
    L.append("")
    L.append("Replay leaves out attacks only the XDP program sees (port scans, ICMP sweeps, SYN/UDP floods), "
             "so its recall is over the log-visible incidents.")
    L.append("")

    L.append("## Recall by attack type")
    L.append("")
    L.append("| type | " + " | ".join(f"{r['name']} recall | {r['name']} median TTD (s)" for r in results) + " | rules (live) |")
    L.append("|---|" + "---|---|" * len(results) + "---|")
    labels = sorted({v["label"] for r in results for v in r["per_class"].values() if v["level"] == "label"})
    for lab in labels:
        cells = []
        for r in results:
            v = r["per_class"].get(lab)
            cells.append("n/a | -" if not v else f"{v['detected']}/{v['incidents']} ({pct(v['detected'], v['incidents'])}) | {fmt_s(v['latency_median_s'])}")
        rules = results[0]["per_class"].get(lab, {}).get("rules", [])
        L.append(f"| {lab} | " + " | ".join(cells) + f" | {' '.join(rules) or '-'} |")
    L.append("")

    L.append("## Recall by variant")
    L.append("")
    L.append("| type | variant | " + " | ".join(f"{r['name']}" for r in results) + " |")
    L.append("|---|---|" + "---|" * len(results))
    keys = sorted({k for r in results for k, v in r["per_class"].items() if v["level"] == "variant"})
    for k in keys:
        lab, var = k.split("|", 1)
        cells = []
        for r in results:
            v = r["per_class"].get(k)
            cells.append("n/a" if not v else f"{v['detected']}/{v['incidents']}")
        L.append(f"| {lab} | {var} | " + " | ".join(cells) + " |")
    L.append("")

    L.append("## False alarms by rule")
    L.append("")
    for r in results:
        fr = ", ".join(f"{k} {v}" for k, v in r["fp_by_rule"].items()) or "none"
        L.append(f"- {r['name']}: {fr}")
    L.append("")

    if cons is not None:
        L.append("## Live vs replay")
        L.append("")
        L.append(f"Rules that read only logs, compared per (rule, source): {cons['same']} of {cons['pairs']} "
                 f"match (same number of alerts, first alert within 1 s).")
        if cons["diffs"]:
            kinds = _count(d["kind"] for d in cons["diffs"])
            L.append("Differences: " + ", ".join(f"{k} {v}" for k, v in kinds.items()) + ".")
            L.append("")
            L.append("| rule | source | kind | live | replay | first live | first replay |")
            L.append("|---|---|---|---|---|---|---|")
            for d in cons["diffs"][:30]:
                fl = datetime.fromtimestamp(d["first_live"], timezone.utc).strftime("%H:%M:%S") if d["first_live"] else "-"
                fr = datetime.fromtimestamp(d["first_replay"], timezone.utc).strftime("%H:%M:%S") if d["first_replay"] else "-"
                L.append(f"| {d['rule']} | {d['ip']} | {d['kind']} | {d['live']} | {d['replay']} | {fl} | {fr} |")
            if len(cons["diffs"]) > 30:
                L.append(f"\n({len(cons['diffs']) - 30} more in score.json)")
        L.append("")
        L.append(f"Replay input: {json.dumps(replay_info)}")
        L.append("")
    with open(os.path.join(out, "score_report.md"), "w") as f:
        f.write("\n".join(L) + "\n")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True, help="finished run directory (finalize.py already run)")
    ap.add_argument("--engine-db", default=None, help="default: the one recorded in run_info.json")
    ap.add_argument("--rules", default=os.path.join(REPO, "config", "rules.yaml"))
    ap.add_argument("--replay-cli", default=os.path.join(REPO, "build", "replay-cli"))
    ap.add_argument("--no-replay", action="store_true")
    ap.add_argument("--tz", default=None, help="TZ for the SSH log's syslog timestamps (default: from run_info.json)")
    args = ap.parse_args()
    out = os.path.abspath(os.path.expanduser(args.out))

    plan, run, incidents, benign, span_s = load_ground_truth(out)
    t0, t1 = run["t_start"], run.get("t_end", run["t_start"] + span_s)
    results, cons, replay_info = [], None, None

    live_alerts, live_blocks = (None, None) if args.engine_db else load_live_snapshot(out)
    if live_alerts is None:
        live_alerts, live_blocks = load_live(args.engine_db or run.get("engine_db"), t0, t1)
    live_note = None
    if live_alerts is not None and not live_alerts and os.path.exists(os.path.join(out, "incidents.csv")):
        live_note = ("The run's live alerts are no longer in engine.db (it was reset after the run), so the "
                     "live column comes from incidents.csv, which finalize.py wrote at the time: incident "
                     "results only, and no live-vs-replay comparison.")
        results.append(live_from_incidents_csv(out, incidents))
        live_alerts = None
    elif live_alerts is not None:
        results.append(score("live", live_alerts, live_blocks, incidents, benign, span_s, only_logs=False))
    if not args.no_replay:
        if not os.path.exists(args.replay_cli):
            sys.exit(f"{args.replay_cli} not found: run `make all` (or pass --no-replay)")
        replay_alerts, replay_info = run_replay(out, args.replay_cli, args.rules, run, args.tz)
        results.append(score("replay", replay_alerts, None, incidents, benign, span_s, only_logs=True))
        if live_alerts is not None:
            compared = log_rules(args.rules)
            if "--dns-log" not in (run.get("engine_cmdline") or ""):
                # the live engine wasn't reading the DNS log
                compared = {r for r in compared if not r.startswith("DNS_")}
            cons = consistency(live_alerts, replay_alerts, compared)
    if not results:
        sys.exit("nothing to score: no engine.db and --no-replay")

    text = report(out, run, results, cons, replay_info, span_s, live_note)
    for r in results:
        r.pop("_hits", None)
    with open(os.path.join(out, "score.json"), "w") as f:
        json.dump({"results": results, "consistency": cons, "replay_input": replay_info}, f, indent=1, default=list)
    print(text)


if __name__ == "__main__":
    main()
