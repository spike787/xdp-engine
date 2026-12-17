#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Sends a request corpus through a real web server and scores the engine.

  real_corpus.py send CORPUS PREFIX HOST PORT > MAP
      Run inside the test namespace. Sends each request in CORPUS (see
      tests/corpus/) once, request i from address PREFIX.(i+1), exactly as
      written (raw HTTP, no client-side normalising). Prints
      "address<TAB>status<TAB>target" per request.

  real_corpus.py score ATTACK_MAP BENIGN_MAP DB MIN_RECALL
      Counts the attack addresses that got an alert (recall) and the benign
      addresses that got an alert or a block. Fails if recall is under
      MIN_RECALL or anything benign was flagged.

  real_corpus.py inline ATTACK_MAP BENIGN_MAP MIN_REFUSED
      From the statuses nginx answered: the share of attacks refused (403)
      before reaching the app, and benign requests refused. Fails if the
      share is under MIN_REFUSED or anything benign was refused.
"""
import socket
import sqlite3
import sys


def corpus(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            target, _, ua = line.partition("\t")
            yield target, ua or "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"


def send(path, prefix, host, port):
    for i, (target, ua) in enumerate(corpus(path)):
        src = f"{prefix}.{i + 1}"
        req = (f"GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode("utf-8", "surrogateescape")
        status = "-"
        try:
            with socket.create_connection((host, int(port)), timeout=5, source_address=(src, 0)) as s:
                s.sendall(req)
                head = s.recv(64).decode("latin-1")
                status = head.split(" ")[1] if " " in head else "?"
        except OSError as e:
            status = f"error:{e.errno}"
        print(f"{src}\t{status}\t{target}", flush=True)


def read_map(path):
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n").split("\t", 2) for line in f if line.strip()]


def score(attack_map, benign_map, db_path, min_recall):
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)

    def rules(src):
        return sorted({r for (r,) in db.execute("SELECT rule FROM alerts WHERE src_ip = ?", (src,))})

    def blocked(src):
        return db.execute("SELECT COUNT(*) FROM decisions WHERE ip = ? AND action = 'block'", (src,)).fetchone()[0] > 0

    attacks = read_map(attack_map)
    hit, missed = 0, []
    for src, status, target in attacks:
        if rules(src):
            hit += 1
        else:
            missed.append(f"{target} (nginx {status})")
    recall = hit / len(attacks)
    print(f"attacks: {hit}/{len(attacks)} raised an alert ({recall:.0%}; the bar is {float(min_recall):.0%})")
    for m in missed:
        print(f"  missed: {m}")

    flagged = []
    benign = read_map(benign_map)
    for src, status, target in benign:
        r = rules(src)
        if r or blocked(src):
            flagged.append(f"{target}: {', '.join(r) or 'blocked'}")
    print(f"benign: {len(flagged)}/{len(benign)} flagged")
    for f in flagged:
        print(f"  flagged: {f}")
    return 0 if recall >= float(min_recall) and not flagged else 1


def inline(attack_map, benign_map, min_refused):
    attacks, benign = read_map(attack_map), read_map(benign_map)
    refused = [t for _, status, t in attacks if status == "403"]
    passed = [f"{t} (nginx {status})" for _, status, t in attacks if status != "403"]
    wrongly = [t for _, status, t in benign if status == "403"]
    share = len(refused) / len(attacks)
    print(f"inline: {len(refused)}/{len(attacks)} attacks refused before reaching the app ({share:.0%}; "
          f"the bar is {float(min_refused):.0%}); benign refused: {len(wrongly)}/{len(benign)}")
    for p in passed:
        print(f"  passed on (left to the log): {p}")
    for w in wrongly:
        print(f"  benign refused: {w}")
    return 0 if share >= float(min_refused) and not wrongly else 1


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "send":
        send(*sys.argv[2:])
    elif len(sys.argv) == 6 and sys.argv[1] == "score":
        sys.exit(score(*sys.argv[2:]))
    elif len(sys.argv) == 5 and sys.argv[1] == "inline":
        sys.exit(inline(*sys.argv[2:]))
    else:
        sys.exit(__doc__)
