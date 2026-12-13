# SPDX-License-Identifier: MIT
"""Build the final dataset from a finished run directory.

  flows (pcap)  +  sessions_*.csv / windows_*.csv (what the generators did)
                +  engine.db (what the live engine alerted on / decided)
  ->  dataset.csv, incidents.csv, metrics_report.md, manifest.json

Can be re-run on the same directory at any time (it only reads inputs).

Labeling: a flow gets its label from the client record with the same
5-tuple that started within 5 s of it, or, for scans/floods/sweeps, from
the incident whose source address(es) and time window contain it. Flows
that match neither (there should be very few) are left out and counted.

firewall_action, from the live engine running in detect mode:
  BLOCK  the engine had decided to block this source when the flow happened
         (a block it would enforce in --enforce mode)
  ALERT  the engine had raised an alert for this source, but no block
  ALLOW  nothing
A decision/alert counts for flows up to 600 s after it (the default block
time), never for flows before it.
"""
import argparse
import bisect
import csv
import hashlib
import ipaddress
import json
import os
import platform
import sqlite3
import statistics
import sys
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import COLUMNS, LABEL_CATEGORY  # noqa: E402
from pcapflows import build_flows, pcap_files  # noqa: E402

HOLD_S = 600.0
INCIDENT_GRACE_S = 60.0


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(s):
    s = s.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    return None


def load_csvs(outdir, prefix):
    rows = []
    for name in sorted(os.listdir(outdir)):
        if name.startswith(prefix) and name.endswith(".csv"):
            with open(os.path.join(outdir, name), newline="") as f:
                rows.extend(csv.DictReader(f))
    return rows


def load_engine(db_path, t_min, t_max):
    alerts, blocks = defaultdict(list), defaultdict(list)
    raw_alerts = []
    if not db_path or not os.path.exists(db_path):
        return alerts, blocks, raw_alerts, False
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    for ts, rule, ip in con.execute("SELECT ts, rule, src_ip FROM alerts"):
        t = parse_iso(ts or "")
        if t is None or not ip or t < t_min - 5 or t > t_max + 3600:
            continue
        alerts[ip].append((t, rule))
        raw_alerts.append((t, rule, ip))
    for ts, ip, action, reason in con.execute("SELECT ts, src_ip, action, reason FROM actions"):
        t = parse_iso(ts or "")
        if t is None or not ip or t < t_min - 5:
            continue
        if action in ("detected", "block"):
            blocks[ip].append(t)
    con.close()
    for d in (alerts, blocks):
        for k in d:
            d[k].sort()
    return alerts, blocks, raw_alerts, True


def snapshot_engine(db_path, out, t_min, t_max):
    """Copy this run's alerts and block decisions out of engine.db, so the
    run can be scored later even after the engine prunes or reuses its db."""
    if not db_path or not os.path.exists(db_path):
        return
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    for table, cols in (("alerts", "ts, rule, src_ip, severity, action"), ("actions", "ts, src_ip, action, reason")):
        have = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        sel = cols + (", ts_ms" if "ts_ms" in have else ", NULL AS ts_ms")
        rows = []
        dst = os.path.join(out, f"engine_{table}.csv")
        for r in con.execute(f"SELECT {sel} FROM {table}"):
            t = r[-1] / 1000.0 if r[-1] else parse_iso(r[0] or "")
            if t is not None and t_min - 5 <= t <= t_max + 3600:
                rows.append(list(r[:-1]) + [int(round(t * 1000))])
        if not rows and os.path.exists(dst) and os.path.getsize(dst) > 100:
            continue  # engine.db was reset since; keep the earlier snapshot
        with open(dst, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow([c.strip() for c in cols.split(",")] + ["ts_ms"])
            w.writerows(rows)
    con.close()


def _any_in(sorted_ts, lo, hi, key=None):
    i = bisect.bisect_left(sorted_ts, lo)
    return i < len(sorted_ts) and sorted_ts[i] <= hi


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="run directory")
    ap.add_argument("--engine-db", default=None)
    args = ap.parse_args()
    out = args.out
    t_begin = time.time()

    plan = json.load(open(os.path.join(out, "plan.json")))
    run = json.load(open(os.path.join(out, "run_info.json")))
    ports = run["ports"]
    engine_db = args.engine_db or run.get("engine_db")

    # ---------------- inputs from the generators ----------------
    sessions = load_csvs(out, "sessions_")
    windows = load_csvs(out, "windows_")
    sess_by_key = defaultdict(list)
    for s in sessions:
        try:
            s["_t"] = float(s["t_start"])
        except ValueError:
            continue
        k = (s["proto"], s["src_ip"], str(s["src_port"]), s["dst_ip"], str(s["dst_port"]))
        sess_by_key[k].append(s)
    for v in sess_by_key.values():
        v.sort(key=lambda r: r["_t"])

    win_by_ip = defaultdict(list)
    win_cidr = []
    for w in windows:
        w["_t0"], w["_t1"] = float(w["t_start"]), float(w["t_end"])
        if w["src_cidr"] not in ("", "-"):
            w["_net"] = w["src_cidr"].rsplit(".", 1)[0] + "."
            win_cidr.append(w)
        for ip in (w["src_ips"] or "").split():
            if ip != "-":
                win_by_ip[ip].append(w)

    service_of = {(plan["servers"][svc], int(ports[svc])): svc for svc in ("ssh", "http", "dns", "ntp")}
    t_run0, t_run1 = run["t_start"], run.get("t_end", time.time())
    alerts, blocks, raw_alerts, have_engine = load_engine(engine_db, t_run0, t_run1)
    snapshot_engine(engine_db, out, t_run0, t_run1)
    alert_ts = {ip: [t for t, _ in v] for ip, v in alerts.items()}

    # ---------------- flows -> labeled rows ----------------
    rows = []            # (start, src, dst, dport, fields-dict-without-rolling)
    unmatched = Counter()
    unmatched_sample = []
    used = 0

    def on_flow(fl):
        nonlocal used
        sport = str(fl.o_port)
        rec = None
        k = (fl.proto, fl.o_ip, sport, fl.r_ip, str(fl.r_port))
        cands = sess_by_key.get(k)
        if cands:
            best, bd = None, 5.0
            for c in cands:
                d = abs(c["_t"] - fl.start)
                if d <= bd and not c.get("_used"):
                    best, bd = c, d
            if best is not None:
                best["_used"] = True
                rec = best
                used += 1
        win = None
        if rec is None:
            for w in win_by_ip.get(fl.o_ip, ()):
                if w["_t0"] - 2 <= fl.start <= w["_t1"] + 5:
                    win = w
                    break
            if win is None:
                for w in win_cidr:
                    if fl.o_ip.startswith(w["_net"]) and w["_t0"] - 2 <= fl.start <= w["_t1"] + 5:
                        win = w
                        break
        if rec is None and win is None:
            unmatched[(fl.proto, fl.conn_state())] += 1
            if len(unmatched_sample) < 200:
                unmatched_sample.append({"start": iso(fl.start), "proto": fl.proto, "src": fl.o_ip,
                                         "sport": fl.o_port, "dst": fl.r_ip, "dport": fl.r_port,
                                         "state": fl.conn_state(), "pkts": fl.o_pkts + fl.r_pkts})
            return
        src = rec or win
        label = src["label"]
        dur = max(fl.last - fl.start, 0.0)
        pk = fl.o_pkts + fl.r_pkts
        by = fl.o_bytes + fl.r_bytes
        d = {
            "timestamp": iso(fl.start),
            "src_ip": fl.o_ip, "src_port": fl.o_port if fl.proto != "ICMP" else "-",
            "dst_ip": fl.r_ip, "dst_port": fl.r_port if fl.proto != "ICMP" else "-",
            "protocol": fl.proto, "duration_ms": round(dur * 1000, 3),
            "bytes_in": fl.r_bytes, "bytes_out": fl.o_bytes,
            "packets_in": fl.r_pkts, "packets_out": fl.o_pkts,
            "avg_packet_size": round(by / pk, 2) if pk else 0,
            "tcp_flags": fl.flag_str(), "conn_state": fl.conn_state(),
            "packets_per_sec": round(pk / dur, 3) if dur > 0 else "-",
            "bytes_per_sec": round(by / dur, 3) if dur > 0 else "-",
            "syn_to_ack_ratio": round(fl.syn / max(fl.ack, 1), 3) if fl.proto == "TCP" else "-",
            "in_to_out_byte_ratio": round(fl.r_bytes / max(fl.o_bytes, 1), 4),
            "label": label, "attack_category": LABEL_CATEGORY.get(label, "unknown"),
            "incident_id": src["incident_id"], "attack_variant": src["attack_variant"],
        }
        if rec is not None:
            for c in ("service", "http_method", "uri_path", "query_string", "user_agent", "http_status",
                      "payload_length", "special_char_count", "username", "auth_result",
                      "dns_query", "dns_record_type"):
                d[c] = rec.get(c, "-")
            d["dns_query_length"] = len(rec["dns_query"]) if rec.get("dns_query") not in (None, "", "-") else "-"
        else:
            d["service"] = service_of.get((fl.r_ip, fl.r_port), "icmp" if fl.proto == "ICMP" else "-")
        # detection
        lo, hi = fl.start - HOLD_S, fl.last + 2.0  # engine timestamps have 1 s resolution
        b = blocks.get(fl.o_ip)
        a = alert_ts.get(fl.o_ip)
        if b and _any_in(b, lo, hi, key=None):
            d["firewall_action"] = "BLOCK"
        elif a and _any_in(a, lo, hi, key=None):
            d["firewall_action"] = "ALERT"
        else:
            d["firewall_action"] = "ALLOW" if have_engine else "-"
        rows.append((fl.start, fl.o_ip, fl.r_ip, fl.r_port, d))

    pcaps = pcap_files(out)
    print(f"[finalize] reading {len(pcaps)} pcap file(s)...", flush=True)
    fstats = build_flows(pcaps, on_flow)
    print(f"[finalize] {fstats['packets']} packets -> {fstats['flows']} flows; "
          f"{len(rows)} labeled, {sum(unmatched.values())} unmatched", flush=True)

    # ---------------- rolling per-source features ----------------
    rows.sort(key=lambda r: r[0])
    hist = defaultdict(deque)
    last = {}
    for start, src, dst, dport, d in rows:
        h = hist[src]
        h.append((start, dst, dport))
        while h and h[0][0] < start - 10.0:
            h.popleft()
        d["unique_dst_ports_10s"] = len({x[2] for x in h})
        d["unique_dst_ips_10s"] = len({x[1] for x in h})
        d["requests_per_sec"] = round(len(h) / 10.0, 3)
        p = last.get(src)
        d["inter_arrival_time_ms"] = round((start - p) * 1000, 3) if p is not None else "-"
        last[src] = start
    hist.clear()

    ds_path = os.path.join(out, "dataset.csv")
    with open(ds_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        for i, (_, _, _, _, d) in enumerate(rows, 1):
            d["flow_id"] = f"F{i:07d}"
            w.writerow({c: (d.get(c, "-") if d.get(c, "-") not in ("", None) else "-") for c in COLUMNS})
    if unmatched_sample:
        with open(os.path.join(out, "unmatched_flows_sample.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(unmatched_sample[0]))
            w.writeheader()
            w.writerows(unmatched_sample)

    missing_sessions = sum(1 for s in sessions if not s.get("_used"))
    missing_by = Counter((s["label"], s.get("error", "-")) for s in sessions if not s.get("_used"))

    # ---------------- incidents ----------------
    inc_rows = defaultdict(int)
    inc_detect_rows = defaultdict(int)
    inc_t = {}
    for start, _, _, _, d in rows:
        iid = d["incident_id"]
        if iid == "-":
            continue
        inc_rows[iid] += 1
        if d["firewall_action"] in ("BLOCK", "ALERT"):
            inc_detect_rows[iid] += 1
        t0, t1 = inc_t.get(iid, (start, start))
        inc_t[iid] = (min(t0, start), max(t1, start))

    cidr_alerts = [(t, rule, ip) for t, rule, ip in raw_alerts]

    def alerts_for(inc):
        found = []
        for ip in inc.get("src_ips") or []:
            found.extend(alerts.get(ip, []))
        if inc.get("src_cidr"):
            prefix = inc["src_cidr"].rsplit(".", 1)[0] + "."
            found.extend((t, rule) for t, rule, ip in cidr_alerts if ip.startswith(prefix))
        return sorted(found)

    incident_out = []
    for inc in plan["incidents"]:
        iid = inc["incident_id"]
        t0, t1 = inc_t.get(iid, (None, None))
        found = [x for x in alerts_for(inc) if t0 is not None and t0 - 1 <= x[0] <= t1 + INCIDENT_GRACE_S]
        incident_out.append({
            "incident_id": iid, "label": inc["label"], "attack_variant": inc["attack_variant"],
            "category": LABEL_CATEGORY[inc["label"]],
            "src_count": len(inc.get("src_ips") or []) or ("/24" if inc.get("src_cidr") else 0),
            "rows": inc_rows.get(iid, 0), "rows_detected": inc_detect_rows.get(iid, 0),
            "start": iso(t0) if t0 else "-", "end": iso(t1) if t1 else "-",
            "duration_s": round(t1 - t0, 1) if t0 else "-",
            "detected": "yes" if found else "no",
            "first_alert_latency_s": max(0.0, round(found[0][0] - t0, 1)) if found else "-",
            "rules": " ".join(sorted({r for _, r in found})) or "-",
        })
    with open(os.path.join(out, "incidents.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(incident_out[0]))
        w.writeheader()
        w.writerows(incident_out)

    # ---------------- metrics ----------------
    report = write_report(out, plan, run, rows, incident_out, raw_alerts, alerts, have_engine,
                          fstats, unmatched, missing_sessions, missing_by)

    # ---------------- manifest ----------------
    write_manifest(out, plan, run, fstats, len(rows), t_begin)
    print(f"[finalize] dataset -> {ds_path} ({len(rows)} rows, {os.path.getsize(ds_path) / 1e6:.1f} MB)")
    print(f"[finalize] report  -> {report}")


RULE_SERVICE = {"HTTP_SQLI": "http", "HTTP_TRAVERSAL": "http", "HTTP_SCANNER": "http",
                "SSH_BRUTE_FORCE": "ssh", "SCAN_THEN_BRUTE": "ssh", "ICMP_SWEEP": "icmp"}


def load_rule_patterns():
    """name -> [compiled regex] for rules with literal patterns, read from the
    repo's rules.yaml (no YAML library needed: patterns are a JSON-style list)."""
    import re
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "config", "rules.yaml")
    out, name = {}, None
    try:
        for line in open(path):
            st = line.strip()
            if st.startswith("- name:"):
                name = st.split(":", 1)[1].strip()
            elif st.startswith("patterns:") and name:
                out[name] = [re.compile(p, re.I) for p in json.loads(st.split(":", 1)[1].strip())]
    except (OSError, ValueError):
        pass
    return out


def _in_net(ip, net):
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def _f(x):
    return "n/a" if x is None else f"{x:.3f}"


def write_report(out, plan, run, rows, incidents, raw_alerts, alerts, have_engine,
                 fstats, unmatched, missing_sessions, missing_by):
    det = lambda d: d["firewall_action"] in ("BLOCK", "ALERT")
    lab = Counter()
    lab_det = Counter()
    var = Counter()
    var_det = Counter()
    benign_var = Counter()
    benign_var_fp = Counter()
    tp = fp = fn = tn = 0
    benign_fp_ips = defaultdict(set)
    from urllib.parse import unquote_plus
    pats = load_rule_patterns()
    benign_rows_by_ip = defaultdict(list)
    for start, src, _, _, d in rows:
        if d["label"] == "benign":
            text = unquote_plus(f"{d.get('uri_path', '')}?{d.get('query_string', '')}")
            benign_rows_by_ip[src].append((start, d["attack_variant"], d.get("service", "-"), text,
                                           d.get("user_agent", "")))
    trig_alerts = Counter()
    trig_ips = defaultdict(set)
    trig_rules = defaultdict(Counter)
    for ip, lst in benign_rows_by_ip.items():
        starts = [x[0] for x in lst]
        for t, rule in alerts.get(ip, []):
            hi = bisect.bisect_right(starts, t + 1.0)
            svc = RULE_SERVICE.get(rule)
            cands = [x for x in lst[max(0, hi - 50):hi] if svc is None or x[2] == svc]
            if not cands:
                continue
            pick = cands[-1]
            if rule in pats:  # prefer the request that actually matches the rule
                field = 4 if rule == "HTTP_SCANNER" else 3
                hits = [x for x in cands if x[0] >= t - 5 and any(p.search(x[field]) for p in pats[rule])]
                if hits:
                    pick = hits[-1]
            scen = pick[1]
            trig_alerts[scen] += 1
            trig_ips[scen].add(ip)
            trig_rules[scen][rule] += 1
    for _, src, _, _, d in rows:
        l, v = d["label"], d["attack_variant"]
        lab[l] += 1
        var[(l, v)] += 1
        flagged = det(d)
        if flagged:
            lab_det[l] += 1
            var_det[(l, v)] += 1
        if l == "benign":
            benign_var[v] += 1
            if flagged:
                fp += 1
                benign_var_fp[v] += 1
                for t, rule in alerts.get(src, []):
                    benign_fp_ips[src].add(rule)
            else:
                tn += 1
        else:
            if flagged:
                tp += 1
            else:
                fn += 1
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)

    inc_by = defaultdict(list)
    for i in incidents:
        inc_by[(i["label"], i["attack_variant"])].append(i)
    inc_total = sum(1 for i in incidents if i["rows"] > 0)
    inc_det = sum(1 for i in incidents if i["rows"] > 0 and i["detected"] == "yes")

    L = []
    L.append("# xdp-engine dataset: generation and detection report\n")
    L.append(f"Generated {run.get('started_iso', '-')} on `{run.get('hostname', '-')}`, seed {plan['seed']}, "
             f"run length {run.get('elapsed_s', 0) / 60:.1f} min. Detection is from the live engine "
             f"({run.get('engine_mode', '-')} mode) tailing the generated logs and watching the XDP hook "
             f"while the traffic ran.\n")
    if not have_engine:
        L.append("**No engine database was found: firewall_action is '-' and no detection metrics are computed.**\n")
    total = len(rows)
    nb = lab.get("benign", 0)
    L.append("## Size and composition\n")
    L.append(f"- Rows (one per connection): **{total}**; benign {nb} ({100 * nb / max(total, 1):.1f}%), "
             f"attack {total - nb} ({100 * (total - nb) / max(total, 1):.1f}%)")
    L.append(f"- Attack incidents: {inc_total}")
    L.append(f"- Packets captured: {fstats['packets']}; flows built: {fstats['flows']}; "
             f"flows not matched to any session or incident (left out): {sum(unmatched.values())}")
    L.append(f"- Client sessions with no captured flow (left out): {missing_sessions}")
    nc = run.get("network_conditions") or {}
    L.append(f"- Network conditions: MTU {nc.get('mtu', '-')}, {nc.get('offload', '-')}, "
             f"latency per client group: {run.get('measured_rtt_ms', '-')} (measured round trip, ms)")
    cs = run.get("capture_stats", {})
    L.append(f"- Capture: {cs.get('packets_written', '-')} packets written; kernel socket drops: "
             f"{cs.get('socket_drops', '-')} (packets lost by the capture itself, should be 0)\n")

    L.append("| label | category | rows | % of rows | incidents |")
    L.append("|---|---|---:|---:|---:|")
    for l in sorted(lab, key=lambda x: (x != "benign", x)):
        n_inc = sum(1 for i in incidents if i["label"] == l and i["rows"] > 0)
        L.append(f"| {l} | {LABEL_CATEGORY.get(l, '-')} | {lab[l]} | {100 * lab[l] / max(total, 1):.2f} | {n_inc or '-'} |")

    if have_engine:
        L.append("\n## Detection: overall\n")
        L.append("A row counts as detected when firewall_action is BLOCK or ALERT. Row-level numbers depend on "
                 "this run's 80/20 mix and on how big each attack was; for numbers that don't, see "
                 "score_report.md (`score.py`).\n")
        L.append(f"- Row level: precision {_f(prec)}, recall {_f(rec)}, F1 {_f(f1)}, accuracy {_f(acc)} "
                 f"(TP {tp}, FN {fn}, FP {fp}, TN {tn})")
        L.append(f"- Incident level: {inc_det} of {inc_total} attack incidents raised at least one alert "
                 f"({100 * inc_det / max(inc_total, 1):.1f}%)")
        L.append(f"- Benign sources flagged (false-positive sources): {len(benign_fp_ips)} of "
                 f"{len({r[1] for r in rows if r[4]['label'] == 'benign'})}\n")

        L.append("## Detection by attack type and variant\n")
        L.append("Incident recall = incidents that raised any alert. Row recall = share of the incident's "
                 "connections covered by an alert on their source (from 600 s before the connection to 2 s "
                 "after it), so slow detection lowers it. Latency = first alert minus incident start; the "
                 "engine stamps alerts to the second, so values under 1 s mean 'immediately'.\n")
        L.append("| label | variant | incidents | detected | incident recall | rows | row recall | median latency (s) | rules |")
        L.append("|---|---|---:|---:|---:|---:|---:|---:|---|")
        for (l, v) in sorted(inc_by):
            ii = [i for i in inc_by[(l, v)] if i["rows"] > 0]
            if not ii:
                continue
            dd = [i for i in ii if i["detected"] == "yes"]
            lat = [i["first_alert_latency_s"] for i in dd if i["first_alert_latency_s"] != "-"]
            rules = sorted({r for i in dd for r in i["rules"].split() if r != "-"})
            L.append(f"| {l} | {v} | {len(ii)} | {len(dd)} | {len(dd) / len(ii):.2f} | {var[(l, v)]} | "
                     f"{var_det[(l, v)] / max(var[(l, v)], 1):.2f} | "
                     f"{round(statistics.median(lat), 1) if lat else '-'} | {' '.join(rules) or '-'} |")

        L.append("\n## False alarms on benign traffic\n")
        L.append("Each alert on a benign source is attributed to the benign connection from that source "
                 "just before it (the one that triggered it). 'Collateral rows' are benign connections "
                 "made while their source was flagged: what a block would have cut off.\n")
        L.append("| benign scenario | rows | false alerts triggered | sources flagged | rules | collateral rows |")
        L.append("|---|---:|---:|---:|---|---:|")
        for v in sorted(benign_var):
            rules = ", ".join(f"{r} ({n})" for r, n in trig_rules[v].most_common()) or "-"
            L.append(f"| {v} | {benign_var[v]} | {trig_alerts[v]} | {len(trig_ips[v])} | {rules} | {benign_var_fp[v]} |")
        if benign_fp_ips:
            rc = Counter(r for rules in benign_fp_ips.values() for r in rules)
            L.append("\nRules that fired on benign sources: " + ", ".join(f"{r} ({n} sources)" for r, n in rc.most_common()))

        L.append("\n## Alerts raised during the run\n")
        L.append("| rule | alerts |")
        L.append("|---|---:|")
        for r, n in Counter(r for _, r, _ in raw_alerts).most_common():
            L.append(f"| {r} | {n} |")

    if missing_by:
        L.append("\n## Data-quality notes\n")
        L.append("Client sessions with no matching captured flow, by label and client error:\n")
        for (l, e), n in missing_by.most_common(20):
            L.append(f"- {l}, error `{e}`: {n}")
    if unmatched:
        L.append("\nCaptured flows left out (no session or incident matched), by protocol and state:\n")
        for (p, s), n in unmatched.most_common(20):
            L.append(f"- {p} {s}: {n}")

    L.append("\n## How to use this dataset for ML\n")
    L.append("Drop identifiers before training: `flow_id`, `incident_id`, `timestamp`, `src_ip`, `dst_ip`, "
             "`src_port`, and `firewall_action` (the engine's output, not ground truth). Split by "
             "`incident_id`, never by row, so one attack's connections are not in both train and test. "
             "For a truly held-out test set, generate a second run with a different `--seed`.")
    path = os.path.join(out, "metrics_report.md")
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")
    return path


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(out, plan, run, fstats, nrows, t_begin):
    here = os.path.dirname(os.path.abspath(__file__))
    files = []
    for name in sorted(os.listdir(out)):
        p = os.path.join(out, name)
        if os.path.isfile(p) and name != "manifest.json":
            files.append({"file": name, "bytes": os.path.getsize(p), "sha256": sha256(p)})
    gen_src = []
    for name in sorted(os.listdir(here)):
        if name.endswith(".py"):
            gen_src.append({"file": name, "sha256": sha256(os.path.join(here, name))})
    m = {
        "what": "xdp-engine labeled connection dataset, generated from traffic on this machine (Python servers, real clients and packets)",
        "run": run,
        "plan_summary": {"seed": plan["seed"], "rows_target": plan["rows"], "attack_ratio": plan["attack_ratio"],
                         "duration_s": plan["duration_s"], "incidents": len(plan["incidents"])},
        "rows_written": nrows, "flow_stats": fstats,
        "finalized_at": datetime.now(timezone.utc).isoformat(), "finalize_seconds": round(time.time() - t_begin, 1),
        "generator_source_sha256": gen_src, "files": files,
        "python": sys.version.split()[0], "platform": platform.platform(),
    }
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump(m, f, indent=1)


if __name__ == "__main__":
    main()
