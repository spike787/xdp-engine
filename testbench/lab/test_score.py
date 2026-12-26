# SPDX-License-Identifier: MIT
"""score.py on a small made-up run: python3 testbench/lab/test_score.py"""
import json
import os
import sqlite3
import tempfile

import score


def make(out, alerts, notes, enforce=False):
    T = 1000.7
    json.dump({"engine": "xdp-engine test", "started": T, "ended": T + 3600, "enforce": enforce, "xdp": True,
               "commit": "0" * 40, "engine_or_rules_changed": False}, open(os.path.join(out, "run.json"), "w"))
    with open(os.path.join(out, "visits.jsonl"), "w") as f:
        for ip in ("198.18.0.1", "198.18.0.2", "198.18.0.3"):
            f.write(json.dumps({"kind": "browse-shop", "ip": ip, "start": T, "end": T + 60, "ok": True}) + "\n")
    with open(os.path.join(out, "notes.jsonl"), "w") as f:
        for n in notes:
            f.write(json.dumps(n) + "\n")
    with open(os.path.join(out, "requests.jsonl"), "w") as f:
        for ip in ("198.18.0.1", "198.19.0.9", "198.19.255.254"):
            f.write(json.dumps({"t": T + 100, "ip": ip, "site": "192.0.2.10", "method": "GET", "uri": "/a|b", "status": 200,
                                "bytes": 1, "referer": "", "ua": "x", "took": 0.1}) + "\n")
    db = sqlite3.connect(os.path.join(out, "engine.db"))
    db.execute("CREATE TABLE alerts (ts_ms INTEGER, rule TEXT, src_ip TEXT, action TEXT)")
    db.execute("CREATE TABLE engine_counters (name TEXT, value INTEGER)")
    db.executemany("INSERT INTO alerts VALUES (?,?,?,?)", alerts)
    db.executemany("INSERT INTO engine_counters VALUES (?,?)", [("inline_allowed", 9), ("inline_would_refuse", 1), ("inline_refused", 0)])
    db.commit()
    db.close()


def report(*a, **k):
    with tempfile.TemporaryDirectory() as out:
        make(out, *a, **k)
        text = score.score(out)
        return text, open(os.path.join(out, "dataset.csv")).read()


note = {"label": "t", "ip": "198.19.0.9", "start": 1100.7, "end": 1110.0}
# The alert's time is rounded down to before the start; it still counts.
text, data = report([(1100000, "R1", "198.19.0.9", "block"), (1100000, "R2", "198.18.0.1", "alert")], [note])
assert "| t | 198.19.0.9 | 9 s | yes | under 1 s | yes | R1 |" in text, text
assert "| with any alert | 1 of 3 " in text and "| that would have been blocked | 0 of 3 " in text, text
assert "| 198.18.0.1 | browse-shop | R2 | alert | `/a%7Cb` |" in text, text
assert "would have refused | 1 of 9" in text, text
assert [ln.rsplit(",", 1)[1] for ln in data.splitlines()[1:]] == ["ordinary", "by-hand", "you"], data
# One from before the test, or long after it, doesn't; an unknown address is listed.
text, _ = report([(1090000, "R1", "198.19.0.9", "block"), (1190000, "R1", "198.19.0.9", "block"), (1100000, "R3", "", "alert")], [note])
assert "| 9 s | **no** | - | no |" in text and "- R3 for no address: 1" in text, text
assert 0.0366 < score.upper95(0, 101) < 0.0367 and score.upper95(0, 0) == 1.0
print("score.py: ok")
