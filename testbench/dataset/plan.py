# SPDX-License-Identifier: MIT
"""Turns (rows, attack ratio, duration, seed) into a concrete, reproducible
plan: which attack incidents happen, when, from which addresses, with which
variant and size; and how many benign connections each worker must make.

Why 80/20 benign/attack
-----------------------
Real traffic is overwhelmingly benign. CICIDS2017 (a widely used IDS
benchmark built from a real testbed) is roughly 80% benign by flow. 50/50
splits make a detector look much better than it is, because precision
depends on how much benign traffic there is to raise false alarms on.

Rows are connections (one row per TCP/UDP/ICMP flow). An attack incident is
one attacker's campaign (one brute force, one scan, one flood...) and spans
many rows; incident_id ties them together so detection can be scored per
incident, not just per row (a 3000-row flood must not count 3000 times).
"""
import json
import random

from common import AddressPool, SSH_SERVER, HTTP_SERVER, DNS_SERVER, NTP_SERVER

BENIGN_SHARE = {"http": 0.62, "dns": 0.28, "ssh": 0.06, "net": 0.04}

ATTACK_SHARE = {
    "sql_injection": 0.12, "path_traversal": 0.07, "xss_attack": 0.06,
    "web_recon": 0.15, "http_flood": 0.12,
    "syn_flood": 0.07, "udp_flood": 0.03,
    "ssh_brute_force": 0.09, "credential_stuffing": 0.06, "scan_then_brute": 0.01,
    "port_scan": 0.12, "icmp_sweep": 0.02,
    "dns_tunneling": 0.08,
}

# label -> (worker, [(variant, weight, (min_rows, max_rows), (min_interval_s, max_interval_s), concurrency)])
# interval = pause between one attacker request and its next; concurrency =
# parallel connections the attacker keeps open (tools like hydra/gobuster
# use several threads).
CATALOG = {
    "ssh_brute_force": ("ssh", [
        ("single_user_fast", 3, (40, 250), (0.05, 0.4), 2),
        ("user_rotation", 3, (40, 250), (0.05, 0.5), 2),
        ("password_spray", 2, (20, 120), (0.3, 1.5), 1),
        ("low_and_slow", 2, (8, 25), (15.0, 40.0), 1),
    ]),
    "credential_stuffing": ("ssh", [
        ("distributed_combo_list", 1, (40, 400), (0.05, 0.4), 4),
    ]),
    "scan_then_brute": ("ssh", [
        ("syn_scan_then_ssh", 1, (106, 112), (0.5, 2.0), 1),
    ]),
    "sql_injection": ("http", [
        ("union_based", 3, (20, 300), (0.05, 0.6), 1),
        ("tautology", 2, (20, 200), (0.05, 0.6), 1),
        ("boolean_blind", 2, (40, 300), (0.05, 0.4), 1),
        ("error_based", 1, (20, 150), (0.05, 0.6), 1),
        ("time_based", 1, (20, 120), (0.5, 2.0), 1),
        ("stacked_queries", 1, (10, 80), (0.1, 0.8), 1),
        ("comment_obfuscation", 1, (20, 150), (0.05, 0.6), 1),
        ("double_encoded", 1, (20, 150), (0.05, 0.6), 1),
        ("post_body", 1, (20, 200), (0.05, 0.6), 1),
    ]),
    "path_traversal": ("http", [
        (v, 1, (15, 150), (0.05, 0.5), 1) for v in
        ["dotdot_plain", "url_encoded", "double_encoded", "overlong_utf8",
         "backslash", "null_byte", "absolute_path", "nested_dotdot"]
    ]),
    "xss_attack": ("http", [
        (v, 1, (10, 150), (0.1, 0.8), 1) for v in
        ["script_tag", "event_handler", "svg_payload", "javascript_uri", "polyglot"]
    ]),
    "web_recon": ("http", [
        ("gobuster", 2, (150, 1200), (0.0, 0.03), 8),
        ("nikto", 2, (150, 1000), (0.0, 0.05), 4),
        ("wpscan", 1, (100, 600), (0.0, 0.05), 4),
        ("dirbuster", 1, (150, 1000), (0.0, 0.03), 8),
        ("nuclei", 1, (100, 800), (0.0, 0.05), 8),
        ("ffuf_browser_ua", 2, (150, 1200), (0.0, 0.03), 8),
    ]),
    "http_flood": ("http", [
        ("single_source", 2, (500, 3000), (0.0, 0.0), 24),
        ("cache_busting", 1, (500, 3000), (0.0, 0.0), 24),
        ("multi_source", 1, (1000, 4000), (0.0, 0.01), 32),
    ]),
    "dns_tunneling": ("dns", [
        ("txt_base32", 2, (150, 1200), (0.02, 0.2), 1),
        ("null_hex", 1, (150, 1000), (0.02, 0.2), 1),
        ("cname_base64url", 1, (150, 1000), (0.02, 0.2), 1),
        ("rotating_domains", 1, (150, 1000), (0.02, 0.2), 1),
        ("a_record_beacon", 1, (30, 120), (2.0, 10.0), 1),
    ]),
    "port_scan": ("net", [
        ("syn_top_ports", 3, (100, 1000), None, 1),
        ("syn_port_range", 2, (100, 1024), None, 1),
        ("connect_scan", 1, (100, 500), None, 1),
        ("fin_scan", 1, (100, 300), None, 1),
        ("xmas_scan", 1, (100, 300), None, 1),
        ("null_scan", 1, (100, 300), None, 1),
        ("udp_scan", 1, (20, 100), None, 1),
        ("slow_syn", 1, (20, 40), None, 1),
    ]),
    "syn_flood": ("net", [
        ("single_source", 2, (500, 4000), None, 1),
        ("random_source", 1, (500, 4000), None, 1),
    ]),
    "udp_flood": ("net", [
        ("single_source", 2, (300, 2000), None, 1),
        ("random_source", 1, (300, 2000), None, 1),
    ]),
    "icmp_sweep": ("net", [
        ("fast_sweep", 2, (30, 254), None, 1),
        ("slow_sweep", 1, (10, 30), None, 1),
    ]),
}


def _est_seconds(label, variant, size, interval, conc):
    if label == "port_scan":
        return size * (1.2 if variant == "slow_syn" else 0.01) + 5
    if label in ("syn_flood", "udp_flood"):
        return size / 300.0 + 2
    if label == "icmp_sweep":
        return size * (3.0 if variant == "slow_sweep" else 0.02) + 3
    mean_iv = (interval[0] + interval[1]) / 2
    per_req = 0.03 if label != "ssh_brute_force" else 0.1
    return size * (mean_iv + per_req) / max(conc, 1) + 5


def build_plan(rows, attack_ratio, duration_s, seed):
    rng = random.Random(seed)
    pool = AddressPool(seed)

    attack_rows = int(rows * attack_ratio)
    benign_rows = rows - attack_rows
    benign_budget = {w: int(round(benign_rows * s)) for w, s in BENIGN_SHARE.items()}

    incidents = []
    next_id = 0
    ids = rng.sample(range(100000, 999999), 200000)

    for label, share in ATTACK_SHARE.items():
        worker, variants = CATALOG[label]
        budget = int(round(attack_rows * share))
        used = 0
        while used < budget:
            v = _pick(rng, variants)
            vname, _, (lo, hi), interval, conc = v
            remaining = budget - used
            if remaining < lo // 2 and incidents_for(incidents, label):
                break  # close enough; don't create a stub incident
            size = min(rng.randint(lo, hi), max(remaining, lo))
            interval = interval or (0.0, 0.0)
            est = _est_seconds(label, vname, size, interval, conc)
            latest = max(duration_s * 0.03, duration_s - est - 30)
            start = rng.uniform(duration_s * 0.02, latest)
            inc = {
                "incident_id": f"{ids[next_id]:06d}",
                "label": label, "attack_variant": vname, "worker": worker,
                "size": size, "start": round(start, 3),
                "interval": list(interval), "concurrency": conc,
                "seed": rng.getrandbits(32),
            }
            next_id += 1
            # Addresses: one per incident, or a set / a spoofed /24 block.
            if label == "credential_stuffing":
                inc["src_ips"] = pool.take(max(2, size // rng.randint(1, 3)))
            elif label == "http_flood" and vname == "multi_source":
                inc["src_ips"] = pool.take(rng.randint(10, 60))
            elif vname == "random_source":
                inc["src_cidr"] = pool.take_block()
                inc["src_ips"] = []
            else:
                inc["src_ips"] = pool.take(1)
            incidents.append(inc)
            used += size

    incidents.sort(key=lambda x: x["start"])

    # Benign populations (addresses never used by attackers).
    n_users = max(300, benign_rows // 40)
    population = {
        "users": pool.take(n_users),
        "monitors": pool.take(10),
        "crawlers": pool.take(12),
        "automation": pool.take(6),
        "office_nat": pool.take(2),
        "mail_servers": pool.take(8),
    }

    return {
        "version": 2, "seed": seed, "rows": rows, "attack_ratio": attack_ratio,
        "duration_s": duration_s, "benign_budget": benign_budget,
        "attack_budget": {l: int(round(attack_rows * s)) for l, s in ATTACK_SHARE.items()},
        "population": population, "incidents": incidents,
        "servers": {"ssh": SSH_SERVER, "http": HTTP_SERVER, "dns": DNS_SERVER, "ntp": NTP_SERVER},
    }


def incidents_for(incidents, label):
    return any(i["label"] == label for i in incidents)


def _pick(rng, variants):
    total = sum(v[1] for v in variants)
    x = rng.uniform(0, total)
    for v in variants:
        x -= v[1]
        if x <= 0:
            return v
    return variants[-1]


if __name__ == "__main__":
    import sys
    p = build_plan(int(sys.argv[1]), 0.2, int(sys.argv[2]), int(sys.argv[3]))
    from collections import Counter
    c = Counter()
    for i in p["incidents"]:
        c[i["label"]] += i["size"]
    print(json.dumps({"benign": p["benign_budget"], "attack_rows": dict(c),
                      "incidents": len(p["incidents"])}, indent=1))
