#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks deploy/grafana/xdp-engine.json against a running Grafana.

   tools/check_dashboard.py GRAFANA_URL DATASOURCE_UID [DASHBOARD_JSON]

Grafana must have loaded the dashboard (provisioning) and have the
Prometheus data source DATASOURCE_UID scraping a live xdp-engine. Checks:
the dashboard is there under its uid; every panel's query, run through
Grafana's own query API with the dashboard's variables filled in, is
accepted and (except for metrics that only exist when a feature is on)
returns data. Admin login admin:admin, as the CI job starts Grafana.
"""
import base64
import json
import sys
import urllib.error
import urllib.request

# Series that exist only when that feature is set up (Telegram, email, a
# blocklist in enforce mode, the JSON log): their queries must run, and
# may come back empty.
OPTIONAL = ("telegram_", "email_", "list_ranges", "json_log_")


def call(url, path, body=None):
    req = urllib.request.Request(url + path, data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Authorization", "Basic " + base64.b64encode(b"admin:admin").decode())
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def has_data(result):
    for frame in result.get("frames", []):
        values = frame.get("data", {}).get("values", [])
        if values and any(len(v) for v in values):
            return True
    return False


def main():
    url, ds_uid = sys.argv[1].rstrip("/"), sys.argv[2]
    path = sys.argv[3] if len(sys.argv) > 3 else "deploy/grafana/xdp-engine.json"
    dash = json.load(open(path))
    failures = 0

    status, got = call(url, "/api/dashboards/uid/" + dash["uid"])
    if status != 200:
        print(f"FAIL: Grafana has no dashboard {dash['uid']} (HTTP {status})")
        return 1
    print(f"PASS: Grafana loaded '{got['dashboard']['title']}' ({len(got['dashboard']['panels'])} panels)")

    checked = 0
    for panel in dash["panels"]:
        for t in panel.get("targets", []):
            expr = (t["expr"].replace('instance=~"$instance"', 'instance=~".*"')
                    .replace("$__rate_interval", "1m").replace("$__range", "5m"))
            body = {"from": "now-5m", "to": "now", "queries": [{
                "refId": "A", "datasource": {"type": "prometheus", "uid": ds_uid},
                "expr": expr, "instant": True, "range": False}]}
            status, got = call(url, "/api/ds/query", body)
            result = got.get("results", {}).get("A", {})
            optional = any(o in expr for o in OPTIONAL)
            name = f"{panel['title']} [{t.get('legendFormat', '')}]"
            checked += 1
            if status != 200 or result.get("error"):
                print(f"FAIL: {name}: HTTP {status} {result.get('error', '')}\n      {expr}")
                failures += 1
            elif not has_data(result) and not optional:
                print(f"FAIL: {name}: no data\n      {expr}")
                failures += 1
            else:
                print(f"PASS: {name}" + ("" if has_data(result) else " (empty: feature off)"))
    print(f"{checked} queries, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
