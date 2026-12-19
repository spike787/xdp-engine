#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""How many attacks the shipped rules catch, and how often they flag normal use.

    make && tools/accuracy.py [--data DIR] [--review FILE]

Public data, downloaded into DIR on the first run (default
~/.cache/xdp-engine-accuracy; nothing is added to this repository):

  - Attack strings: PayloadsAllTheThings (MIT), the "Intruder" lists for SQL
    injection, XSS, path traversal and command injection. Each string goes
    into one GET request, URL-encoded as a scanner sends it, in the
    parameter an attacker would use (`id`, `ref`, `file`, `host`), from its
    own address: once as the whole value, and once appended to an ordinary
    value (`1`, `hello`, `127.0.0.1`), which is how most of these lists are
    meant to be used. Caught = its address raised an alert that blocks.
    The lists are fuzzing lists: some entries aren't attacks on their own
    (an event-handler name, an HTML entity, a lone quote) and some are
    meant to be transformed by the tool first (a literal backslash-x09).
  - Real web traffic: the nginx and Apache access logs in elastic/examples
    (Apache-2.0), 61,462 requests to two public sites in 2015. These contain
    real attacks as well as normal use, so every flagged request is listed
    in --review for a person to judge.
  - Real SSH traffic: loghub's OpenSSH_2k.log, 2,000 lines from a server on
    the internet. Every address with failed logins counts as an attacker.
  - sshd log lines: fail2ban's test file for its sshd filter (GPL-2.0, only
    read here), 159 lines from many sshd versions, each marked with whether
    fail2ban counts it against an address and which one.
  - Rule packs: CrowdSec hub's test logs (MIT) for the same services, real
    lines from many versions, through each pack's parser and rules.

Everything runs through build/replay-cli with config/rules.yaml, exactly as
the engine would read those logs. Needs git and network access on the first
run, no root.
"""
import argparse
import collections
import glob
import json
import os
import re
import subprocess
import sys
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPLAY = os.path.join(REPO, "build", "replay-cli")
RULES = os.path.join(REPO, "config", "rules.yaml")
NGINX = os.path.join(REPO, "config", "parsers", "s01-parse", "nginx-access.yaml")
SSH = os.path.join(REPO, "config", "parsers", "s01-parse", "ssh-auth.yaml")

SOURCES = {
    "pat": ("https://github.com/swisskyrepo/PayloadsAllTheThings",
            ["SQL Injection/Intruder", "XSS Injection/Intruders", "Directory Traversal/Intruder",
             "Command Injection/Intruder", "Server Side Template Injection/Intruder", "XXE Injection/Intruders",
             "NoSQL Injection/Intruder", "Open Redirect/Intruder", "CRLF Injection/Files"]),
    "examples": ("https://github.com/elastic/examples",
                 ["Common Data Formats/nginx_logs", "Common Data Formats/apache_logs"]),
}
LOGHUB_SSH = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
F2B_SSHD = "https://raw.githubusercontent.com/fail2ban/fail2ban/master/fail2ban/tests/files/logs/sshd"

# Category -> (folder in PayloadsAllTheThings, request it goes into, the
# ordinary value it is appended to, or None where appending makes no sense).
# Name: (folder or file under PayloadsAllTheThings, URL template, an
# ordinary value to append the string to, or None to only test it alone).
# Traversal is split by list: dotdotpwn is a generated fuzz list (IIS-only
# %u encodings, Windows targets, literal "0x2e" text), so one number for
# all of it would hide how the hand-written lists do.
ATTACKS = {
    "SQL injection": ("SQL Injection/Intruder", "/item?id={}", "1"),
    "XSS": ("XSS Injection/Intruders", "/page?ref={}", "hello"),
    "Path traversal, hand-written list": ("Directory Traversal/Intruder/directory_traversal.txt",
                                          "/download?file={}", None),
    "Path traversal, deep": ("Directory Traversal/Intruder/deep_traversal.txt", "/download?file={}", None),
    "Path traversal, exotic encodings": ("Directory Traversal/Intruder/traversals-8-deep-exotic-encoding.txt",
                                         "/download?file={}", None),
    "Path traversal, dotdotpwn fuzz": ("Directory Traversal/Intruder/dotdotpwn.txt", "/download?file={}", None),
    "Command injection": ("Command Injection/Intruder", "/ping?host={}", "127.0.0.1"),
    "Template injection": ("Server Side Template Injection/Intruder", "/hello?name={}", "hello"),
    "XXE (in a parameter)": ("XXE Injection/Intruders", "/import?xml={}", None),
    "NoSQL injection": ("NoSQL Injection/Intruder", "/login?user=admin&password={}", "x"),
    "Open redirect": ("Open Redirect/Intruder/Open-Redirect-payloads.txt", "/login?next={}", None),
    "CRLF injection": ("CRLF Injection/Files/crlfinjection.txt", "/lang?l={}", None),
}
# Some lists leave the file for the tool to fill in.
FILE_PLACEHOLDER = ("{FILE}", "etc/passwd")
# Rules whose playbook blocks on web traffic (config/playbooks.yaml).
WEB_BLOCKING = {"HTTP_SQLI", "HTTP_XSS", "HTTP_TRAVERSAL", "HTTP_JNDI", "HTTP_SHELLSHOCK", "HTTP_METADATA_SSRF",
                "HTTP_CMD_INJECTION", "HTTP_SCANNER", "HTTP_RECON", "HTTP_FLOOD", "HTTP_SSTI", "HTTP_XXE",
                "HTTP_NOSQLI", "HTTP_PHP_INJECTION", "HTTP_DESERIALIZATION", "HTTP_OPEN_REDIRECT", "HTTP_SMUGGLING",
                "HTTP_SENSITIVE_FILE", "HTTP_EXPLOIT_PROBE"}
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"


def fetch(data):
    os.makedirs(data, exist_ok=True)
    for name, (url, paths) in SOURCES.items():
        dest = os.path.join(data, name)
        if not os.path.isdir(dest):
            print(f"downloading {url} ...", file=sys.stderr)
            subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", url, dest],
                           check=True)
            subprocess.run(["git", "-C", dest, "sparse-checkout", "set", *paths], check=True)
    for url, name in ((LOGHUB_SSH, "OpenSSH_2k.log"), (F2B_SSHD, "fail2ban-sshd.log")):
        path = os.path.join(data, name)
        if not os.path.exists(path):
            print(f"downloading {url} ...", file=sys.stderr)
            subprocess.run(["curl", "-fsSL", "-o", path, url], check=True)


def replay(parser, path):
    r = subprocess.run([REPLAY, "--rules", RULES, "--parser", parser, "--log", path, "--format", "json", "--events"],
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def address(n):
    # A distinct address per request, in 198.18.0.0/15 (no rule treats it
    # specially).
    return f"198.{18 + (n >> 16) % 2}.{(n >> 8) & 255}.{n & 255}"


def payloads(where):
    """The unique non-empty lines of a list file, or of every file in a folder."""
    files = [where] if os.path.isfile(where) else [os.path.join(where, f) for f in sorted(os.listdir(where))]
    seen, out = set(), []
    for p in files:
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.rstrip("\r\n").replace(*FILE_PLACEHOLDER)
                if s.strip() and s not in seen:
                    seen.add(s)
                    out.append(s)
    return out


def run_attacks(items, template, prefix, work):
    """(caught, seen): addresses alerted by a blocking rule, and with any finding."""
    path = os.path.join(work, "attacks.log")
    with open(path, "w", encoding="utf-8") as f:
        for i, p in enumerate(items):
            if p.startswith("[") and "={}" in template:
                # "[$ne]=1" goes after the parameter's name: password[$ne]=1
                target = template.replace("={}", urllib.parse.quote(p, safe="/:[]$="))
            else:
                target = template.format(urllib.parse.quote(prefix + p, safe="/:"))
            f.write(f'{address(i)} - - [17/Dec/2026:10:00:00 +0000] "GET {target} HTTP/1.1" 404 0 "-" "{UA}"\n')
    out = replay(NGINX, path)
    caught = {a["src_ip"] for a in out["alerts"] if a["rule"] in WEB_BLOCKING}
    seen = {e["src_ip"] for e in out["events"] if e["type"] != "http_request"}
    return caught, seen


def attacks(data, work):
    rows = []
    for name, (folder, template, ordinary) in ATTACKS.items():
        items = payloads(os.path.join(data, "pat", folder))
        alone, seen = run_attacks(items, template, "", work)
        appended = None
        if ordinary is not None:
            appended, appended_seen = run_attacks(items, template, ordinary, work)
            seen = seen | appended_seen
        either = alone | appended if appended is not None else alone
        rows.append((name, len(items), len(alone), None if appended is None else len(appended), len(either),
                     len(seen)))
    return rows


def real_web(data, work, review):
    rows = []
    for name, rel in (("nginx", "examples/Common Data Formats/nginx_logs/nginx_logs"),
                      ("Apache", "examples/Common Data Formats/apache_logs/apache_logs")):
        path = os.path.join(data, rel)
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        out = replay(NGINX, path)
        blocked = collections.Counter()
        for a in out["alerts"]:
            if a["rule"] in WEB_BLOCKING:
                blocked[a["src_ip"]] += 1
        rules = collections.Counter(a["rule"] for a in out["alerts"])
        by_ip = collections.defaultdict(list)
        for e in out["events"]:
            by_ip[e["src_ip"]].append(e)
        review.write(f"## {name}: {len(lines):,} requests, {len(blocked)} addresses blocked\n\n")
        for ip in sorted(blocked):
            review.write(f"### {ip} ({', '.join(sorted({a['rule'] for a in out['alerts'] if a['src_ip'] == ip}))})\n")
            shown = set()
            for e in by_ip[ip][:8]:
                if e["line"] in shown:
                    continue
                shown.add(e["line"])
                review.write(f"    {e['type']} ({e['detail']}): {lines[e['line'] - 1][:300]}\n")
            review.write("\n")
        addresses = len({line.split(" ", 1)[0] for line in lines if line})
        rows.append((name, len(lines), addresses, len(blocked), dict(rules)))
    return rows


def real_ssh(data):
    path = os.path.join(data, "OpenSSH_2k.log")
    # One attempt per password tried, plus one per unknown user name given
    # up on before a password ("Invalid user" without a "Failed password
    # for invalid user" after it).
    failed, invalid, failed_invalid = collections.Counter(), collections.Counter(), collections.Counter()
    logins = set()
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    for line in lines:
        ip = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
        if not ip:
            continue
        ip = ip.group(1)
        if "Failed password for invalid user" in line:
            failed[ip] += 1
            failed_invalid[ip] += 1
        elif "Failed password" in line:
            failed[ip] += 1
        elif re.search(r"sshd\[\d+\]: Invalid user", line):
            invalid[ip] += 1
        elif "Accepted " in line:
            logins.add(ip)
    tries = collections.Counter()
    for ip in set(failed) | set(invalid):
        tries[ip] = failed[ip] + max(0, invalid[ip] - failed_invalid[ip])
    out = replay(SSH, path)
    blocked = {a["src_ip"] for a in out["alerts"] if a["rule"].startswith("SSH_BRUTE_FORCE")}
    heavy = {ip for ip, n in tries.items() if n >= 8}
    return {
        "attackers": len(tries), "attempts": sum(tries.values()), "blocked": len(blocked & set(tries)),
        "blocked_attempts": sum(tries[ip] for ip in blocked if ip in tries),
        "heavy": len(heavy), "heavy_blocked": len(heavy & blocked),
        "light_max": max((n for ip, n in tries.items() if ip not in blocked), default=0),
        "logins": len(logins), "logins_blocked": len(logins & blocked),
    }


# Each pack and the CrowdSec hub test folders (.tests/NAME) with its
# service's logs. The brute-force ones should raise the pack's rule.
PACK_FIXTURES = {
    "caddy": ["caddy-logs"],
    "traefik": ["traefik_clf", "traefik_json"],
    "apache": ["apache2-logs"],
    "wordpress": ["http-bf-wordpress-bf", "http-wordpress-scan", "http-wordpress_user-enum"],
    "postfix": ["postfix-logs", "postfix-sasl-bf", "postfix-relay", "postfix-non-smtp", "postfix-spam"],
    "dovecot": ["dovecot-logs", "dovecot-slow-bf", "dovecot-time-based-bf", "dovecot-spam"],
    "nextcloud": ["nextcloud-logs", "nextcloud-bf"],
    "gitea": ["gitea-logs", "gitea-bf"],
    "vaultwarden": ["vaultwarden-logs", "vaultwarden-bf"],
    "jellyfin": ["jellyfin-logs", "jellyfin-bf", "jellyfin-syslog-logs", "jellyfin-syslog-bf"],
    "mysql": ["mysql-logs", "mysql-bf", "mariadb-logs", "mariadb-bf"],
    "sudo": ["pam-logs"],
}
HUB = "https://github.com/crowdsecurity/hub.git"


def pack_fixtures(data, review):
    """Every pack's parser and rules over CrowdSec's test logs."""
    hub = os.path.join(data, "crowdsec-hub")
    if not os.path.isdir(os.path.join(hub, ".tests")):
        print(f"downloading {HUB} (test logs only) ...", file=sys.stderr)
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", HUB, hub], check=True)
        dirs = [".tests/" + d for ds in PACK_FIXTURES.values() for d in ds]
        subprocess.run(["git", "-C", hub, "sparse-checkout", "set", *dirs], check=True)
    rows = []
    with open(review, "a", encoding="utf-8") as out:
        out.write("\n## Rule packs: lines not read\n")
        for pack, dirs in PACK_FIXTURES.items():
            for d in dirs:
                logs = sorted(glob.glob(os.path.join(hub, ".tests", d, "*.log")))
                if not logs:
                    continue
                cmd = [REPLAY, "--rules", RULES, "--pack", pack, "--log", logs[0], "--format", "json", "--events"]
                if pack == "wordpress":
                    cmd += ["--parser", NGINX]
                r = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)
                read = {e["line"] for e in r["events"]}
                with open(logs[0], encoding="utf-8", errors="replace") as f:
                    lines = f.read().split("\n")
                missed = [l for i, l in enumerate(lines, 1) if l.strip() and i not in read]
                out.write(f"\n### {pack}: {d}\n\n")
                for l in missed:
                    out.write(f"- `{l[:200]}`\n")
                alerts = sorted({a["rule"] for a in r["alerts"]})
                rows.append((pack, d, len([l for l in lines if l.strip()]), len(read), alerts))
    return rows


def counted(e):
    """An event that counts against its address in a blocking SSH rule."""
    if e["type"] == "ssh_failed":
        return True
    if e["type"] == "ssh_probe":
        return e["score"] > 0
    return e["type"] == "ssh_preauth_close" and "left without" in e["detail"]


def fail2ban_lines(data, review):
    """Each line fail2ban's sshd tests mark, against what the parser makes of it."""
    path = os.path.join(data, "fail2ban-sshd.log")
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().split("\n")
    events = collections.defaultdict(list)
    for e in replay(SSH, path)["events"]:
        events[e["line"]].append(e)
    out = {"lines": 0, "agree": 0, "only_fail2ban": [], "only_ours": [], "other_address": []}
    for i, text in enumerate(lines):
        if not text.startswith("# failJSON:"):
            continue
        try:
            want = json.loads(text[len("# failJSON:"):])
        except ValueError:
            continue
        k = i + 1
        while k < len(lines) and lines[k].startswith("#"):
            k += 1
        ours = [e for e in events.get(k + 1, []) if counted(e)]
        out["lines"] += 1
        row = f"{want.get('desc', '')[:70]} | `{lines[k][:160]}`"
        if want.get("match") and ours:
            host = want.get("host")
            if host and ours[0]["src_ip"] != host and re.match(r"[0-9a-fA-F.:]+$", host):
                out["other_address"].append(f"ours {ours[0]['src_ip']}, fail2ban {host} | {row}")
            else:
                out["agree"] += 1
        elif want.get("match"):
            out["only_fail2ban"].append(row)
        elif ours:
            out["only_ours"].append(row)
        else:
            out["agree"] += 1
    with open(review, "a", encoding="utf-8") as f:
        f.write("\n## fail2ban's sshd test lines\n")
        for key, title in (("only_fail2ban", "fail2ban counts, we don't"), ("only_ours", "we count, fail2ban doesn't"),
                           ("other_address", "both count, different address")):
            f.write(f"\n### {title}\n\n")
            for r in out[key]:
                f.write(f"- {r}\n")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default=os.path.expanduser("~/.cache/xdp-engine-accuracy"))
    ap.add_argument("--review", default="accuracy-review.md", help="where to list every flagged real request")
    a = ap.parse_args()
    if not os.access(REPLAY, os.X_OK):
        sys.exit("build/replay-cli is missing: run make")
    fetch(a.data)
    work = os.path.join(a.data, "work")
    os.makedirs(work, exist_ok=True)

    def pct(x, n):
        return "-" if x is None else f"{x:,} ({100 * x / n:.0f}%)"

    print("## Attack strings (PayloadsAllTheThings)\n")
    print("| Kind | Strings | Blocked, as the whole value | Blocked, appended to a normal value | Blocked either way "
          "| Any finding either way (also alert-only) |")
    print("|---|---|---|---|---|---|")
    for name, n, alone, appended, either, seen in attacks(a.data, work):
        print(f"| {name} | {n:,} | {pct(alone, n)} | {pct(appended, n)} | {pct(either, n)} | {pct(seen, n)} |")

    with open(a.review, "w", encoding="utf-8") as review:
        review.write("# Flagged requests in the real access logs\n\nEach address that would have been blocked, "
                     "with the requests that raised findings.\n\n")
        rows = real_web(a.data, work, review)
    print("\n## Real web traffic (elastic/examples)\n")
    print("| Log | Requests | Addresses | Addresses blocked | Alerts by rule |")
    print("|---|---|---|---|---|")
    for name, n, addrs, blocked, rules in rows:
        r = ", ".join(f"{k} {v}" for k, v in sorted(rules.items())) or "none"
        print(f"| {name} | {n:,} | {addrs:,} | {blocked} | {r} |")
    print(f"\nEvery blocked address and its requests: {a.review}")

    s = real_ssh(a.data)
    print("\n## Real SSH traffic (loghub OpenSSH_2k)\n")
    print(f"- Addresses with failed logins: {s['attackers']} ({s['attempts']} attempts)")
    print(f"- Blocked: {s['blocked']}, which made {s['blocked_attempts']} of the {s['attempts']} attempts "
          f"({100 * s['blocked_attempts'] / max(s['attempts'], 1):.0f}%)")
    print(f"- Addresses with 8 or more attempts: {s['heavy']}, blocked: {s['heavy_blocked']}")
    print(f"- Not blocked: the rest, each with at most {s['light_max']} attempts (under the 8-in-an-hour threshold)")
    print(f"- Successful logins: {s['logins']}, blocked: {s['logins_blocked']}")

    f = fail2ban_lines(a.data, a.review)
    print("\n## sshd log lines (fail2ban's sshd test file)\n")
    print(f"- Lines fail2ban marks: {f['lines']}")
    print(f"- Same verdict (counted or not, against the same address): {f['agree']}")
    print(f"- fail2ban counts, we don't: {len(f['only_fail2ban'])}")
    print(f"- We count, fail2ban doesn't: {len(f['only_ours'])}")
    print(f"- Both count, against a different address: {len(f['other_address'])}")
    print(f"Every difference: {a.review}")

    print("\n## Rule packs (CrowdSec hub test logs)\n")
    print("| Pack | Test log | Lines | Read | Alerts |")
    print("|---|---|---|---|---|")
    for pack, d, n, read, alerts in pack_fixtures(a.data, a.review):
        print(f"| {pack} | {d} | {n} | {read} | {', '.join(alerts) or '-'} |")
    print(f"Lines not read, each: {a.review}")


if __name__ == "__main__":
    main()
