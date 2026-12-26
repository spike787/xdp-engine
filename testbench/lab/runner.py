# SPDX-License-Identifier: MIT
"""Sends a few hours of ordinary use through the lab's servers: browsers,
SSH and SFTP sessions, git, feed readers, uptime checks and a polite
crawler, each from its own address, at random times. lab.sh starts it.

Everything is drawn from a seed taken from the system's random source; its
hash is printed at the start and the seed itself written at the end, so a
run can be repeated but not planned around."""
import argparse
import hashlib
import json
import os
import pwd
import random
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
WP, GIT, SHOP = "192.0.2.10", "192.0.2.20", "192.0.2.30"
KINDS = {  # how often each comes up
    "browse-wordpress": 28, "browse-shop": 20, "browse-git": 14, "ssh": 12, "sftp": 5, "git": 7,
    "feed": 6, "uptime": 5, "crawler": 3,
}
SSH = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]


class Lab:
    def __init__(self, a, out, seed):
        self.a, self.out, self.rng = a, out, random.Random(seed)
        self.lock, self.n, self.skipped, self.busy = threading.Lock(), 0, 0, set()
        self.truth = open(os.path.join(out, "visits.jsonl"), "a", buffering=1)
        self.logins = [ln.strip().split(":", 1) for ln in open(os.path.join(a.work, "logins"))]
        self.deadline = time.time() + 3600
        self.people_file = os.path.join(a.work, "people.json")
        self.people = json.load(open(self.people_file))
        u = pwd.getpwnam(a.owner)
        self.drop = ["setpriv", "--reuid", str(u.pw_uid), "--regid", str(u.pw_gid), "--clear-groups"] if u.pw_uid else []
        self.uid, self.gid = u.pw_uid, u.pw_gid
        os.chown(self.people_file, u.pw_uid, u.pw_gid)

    def address(self, rng, seen):
        """People come back: a third of the visits are from a known address."""
        if seen and rng.random() < 0.33:
            return rng.choice(seen)
        ip = f"198.18.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        seen.append(ip)
        return ip

    def plan(self, seconds, visits):
        seen, plan = [], []
        for kind in self.rng.choices(list(KINDS), list(KINDS.values()), k=visits):
            plan.append({"kind": kind, "ip": self.address(self.rng, seen), "at": self.rng.uniform(0, seconds),
                         "seed": self.rng.getrandbits(32)})
        return sorted(plan, key=lambda v: v["at"])

    def run(self, ns, home, cmd, timeout, env=None):
        full = ["ip", "netns", "exec", ns, *self.drop, "env",
                "-u", "http_proxy", "-u", "https_proxy", "-u", "HTTP_PROXY", "-u", "HTTPS_PROXY", "-u", "ALL_PROXY",
                f"HOME={home}", f"TMPDIR={home}",
                "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_TERMINAL_PROMPT=0", *cmd]
        try:
            r = subprocess.run(full, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                               cwd=home, env={**os.environ, **(env or {})})
            return r.returncode, r.stdout + r.stderr
        except subprocess.TimeoutExpired:
            return 124, "timed out"

    def visit(self, v):
        if time.time() > self.deadline:  # more visits than --parallel could do in time
            with self.lock:
                self.skipped += 1
            return None
        with self.lock:
            if v["ip"] in self.busy:  # one address, one visit at a time
                v = {**v, "ip": f"198.18.{random.randint(0, 255)}.{random.randint(1, 254)}"}
            self.busy.add(v["ip"])
            self.n += 1
            ns = f"xl-v{self.n}"
        home = os.path.join(self.a.work, "home", ns)
        os.makedirs(home)
        os.chown(home, self.uid, self.gid)
        start, code, text = time.time(), 1, ""
        try:
            subprocess.run(["bash", os.path.join(HERE, "servers.sh"), "client", ns, v["ip"]], check=True, capture_output=True)
            code, text = getattr(self, v["kind"].split("-")[0])(v, random.Random(v["seed"]), ns, home)
        except (subprocess.CalledProcessError, OSError) as e:
            text = str(e)
        finally:
            subprocess.run(["ip", "netns", "del", ns], capture_output=True)
            shutil.rmtree(home, ignore_errors=True)
            rec = {"kind": v["kind"], "ip": v["ip"], "start": start, "end": time.time(), "ok": code == 0}
            if "ACTIONS " in text:
                rec["actions"] = json.loads(text.split("ACTIONS ", 1)[1].splitlines()[0])
            if os.environ.get("LAB_DEBUG"):
                rec["output"] = text[-1500:]
            if code:
                rec["error"] = text.strip()[-300:]
            with self.lock:
                self.busy.discard(v["ip"])
                self.truth.write(json.dumps(rec) + "\n")
        return rec

    # --- the kinds of visit
    def browse(self, v, rng, ns, home):
        length = 12 if self.a.what == "check" else rng.lognormvariate(4.4, 0.7)
        length = max(10, min(length, self.deadline - time.time()))
        return self.run(ns, home, [sys.executable, os.path.join(HERE, "visitor.py"), v["kind"].split("-")[1],
                                   str(v["seed"]), f"{min(length, 600):.0f}", self.people_file], 760)

    def ssh(self, v, rng, ns, home):
        user, pw = rng.choice(self.logins)
        # Some people mistype their password once or twice first.
        for _ in range(rng.choices([0, 1, 2], [80, 15, 5])[0]):
            self.run(ns, home, ["sshpass", "-e", *SSH, "-o", "NumberOfPasswordPrompts=1", f"{user}@{WP}", "true"], 60,
                     {"SSHPASS": pw[:-1]})
            time.sleep(rng.uniform(1, 5))
        stay = 1 if self.a.what == "check" else rng.uniform(2, 240)
        stay = max(1, min(stay, self.deadline - time.time()))
        return self.run(ns, home, ["sshpass", "-e", *SSH, f"{user}@{WP}", f"uptime; ls -la; df -h; sleep {stay:.0f}"], 400,
                        {"SSHPASS": pw})

    def sftp(self, v, rng, ns, home):
        user, pw = rng.choice(self.logins)
        return self.run(ns, home, ["sshpass", "-e", "scp", *SSH[1:], os.path.join(REPO, rng.choice(["README.md", "LICENSE"])),
                                   f"{user}@{WP}:file-{rng.randint(1, 99)}"], 120, {"SSHPASS": pw})

    def git(self, v, rng, ns, home):
        p = rng.choice(self.people)
        url = f"http://{p['name']}:{p['password']}@{GIT}/{self.people[0]['name']}/xdp-engine.git"
        code, text = self.run(ns, home, ["git", "clone", "-q", "--depth", str(rng.choice([1, 50])), url, "w"], 300)
        if code == 0 and rng.random() < 0.4:
            who = ["git", "-C", "w", "-c", f"user.name={p['name']}", "-c", f"user.email={p['name']}@example.org"]
            branch = f"b{v['seed']}"
            for cmd in ([*who, "commit", "-q", "--allow-empty", "-m", "wip"], [*who, "push", "-q", url, f"HEAD:refs/heads/{branch}"]):
                code, text = self.run(ns, home, cmd, 120)
        return code, text

    def polls(self, rng, ns, home, urls, agent, every, times):
        code, text = 0, ""
        for i in range(1 if self.a.what == "check" else times):
            if i:
                if time.time() + every > self.deadline:
                    break
                time.sleep(every)
            c, text = self.run(ns, home, ["curl", "-sSf", "-m", "20", "-A", agent, "-o", "/dev/null", rng.choice(urls)], 30)
            code = code or c
        return code, text

    def feed(self, v, rng, ns, home):
        return self.polls(rng, ns, home, [f"http://{WP}/?feed=rss2"], "Feedly/1.0 (+http://www.feedly.com/fetcher.html)",
                          rng.uniform(60, 300), rng.randint(1, 5))

    def uptime(self, v, rng, ns, home):
        return self.polls(rng, ns, home, [f"http://{WP}/", f"http://{GIT}/", f"http://{SHOP}/"], "Uptime-Kuma/1.23.16",
                          rng.choice([20, 30, 60]), rng.randint(5, 30))

    def crawler(self, v, rng, ns, home):
        pages = 5 if self.a.what == "check" else rng.randint(30, 200)
        site = rng.choice([WP, GIT])
        self.run(ns, home, ["timeout", str(pages * 2), "wget", "-q", "-r", "-l", "3", "--wait=1", "--random-wait",
                            "--delete-after", f"http://{site}/"], pages * 2 + 30)
        return 0, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["check", "run"])
    ap.add_argument("--work", required=True)
    ap.add_argument("--owner", required=True)
    ap.add_argument("--cache")
    ap.add_argument("--hours", type=float, default=4)
    ap.add_argument("--visits", type=int, default=2000)
    ap.add_argument("--parallel", type=int, default=max(4, (os.cpu_count() or 4)))
    ap.add_argument("--seed", type=int)
    ap.add_argument("--enforce", action="store_true")
    ap.add_argument("--pcap", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    seed = a.seed if a.seed is not None else secrets.randbits(64)
    home = pwd.getpwnam(a.owner).pw_dir
    out = os.path.abspath(a.out or os.path.join(a.work if a.what == "check" else home,
                                                time.strftime("xdp-engine-lab-%Y%m%d-%H%M%S")))
    os.makedirs(out)
    lab = Lab(a, out, seed)
    open(os.path.join(os.environ.get("STATE", "/run/xdp-engine-lab"), "out"), "w").write(out)

    def git(*args):
        return subprocess.run(["git", "-c", "safe.directory=*", "-C", REPO, *args], capture_output=True, text=True).stdout.strip()

    info = {"started": time.time(), "engine": subprocess.run([os.path.join(REPO, "build/engine"), "--version"],
                                                             capture_output=True, text=True).stdout.strip(),
            "commit": git("rev-parse", "HEAD"), "engine_or_rules_changed": bool(git("status", "--porcelain", "src", "bpf", "config")),
            "enforce": a.enforce, "xdp": os.environ.get("LAB_NO_XDP") != "1", "hours": a.hours, "visits": a.visits,
            "seed_sha256": hashlib.sha256(str(seed).encode()).hexdigest()}
    print(f"lab: seed's SHA-256: {info['seed_sha256']}", flush=True)
    stopped = os.path.join(a.work, "engine-stopped")
    bad = 0
    try:
        if a.what == "check":
            for i, kind in enumerate(KINDS):
                r = lab.visit({"kind": kind, "ip": f"198.18.7.{i + 1}", "seed": i + 1, "at": 0})
                print(f"  {'ok   ' if r['ok'] else 'FAIL '} {kind} ({r['end'] - r['start']:.0f} s){'' if r['ok'] else ': ' + r['error']}", flush=True)
                bad += not r["ok"]
        else:
            plan = lab.plan(a.hours * 3600, a.visits)
            print(f"lab: {len(plan)} visits over {a.hours:g} h, results in {out}", flush=True)
            print("lab: Ctrl-C ends it early and scores what there is", flush=True)
            t0, last = time.time(), time.time()
            lab.deadline = t0 + a.hours * 3600
            with ThreadPoolExecutor(a.parallel) as pool:
                try:
                    for v in plan:
                        while time.time() < t0 + v["at"]:
                            time.sleep(min(1, max(0, t0 + v["at"] - time.time())))
                            if os.path.exists(stopped):
                                raise RuntimeError("the engine stopped")
                        pool.submit(lab.visit, v)
                        if time.time() - last > 600:
                            last = time.time()
                            print(f"lab: {(last - t0) / 3600:.1f} h, {lab.n} visits", flush=True)
                except (KeyboardInterrupt, RuntimeError) as e:
                    print(f"lab: ending early ({type(e).__name__}: {e})", flush=True)
                    info["ended_early"] = True
                    pool.shutdown(wait=True, cancel_futures=True)
        time.sleep(3)
    finally:
        info.update(ended=time.time(), skipped=lab.skipped, seed=seed, engine_stopped=os.path.exists(stopped))
        json.dump(info, open(os.path.join(out, "run.json"), "w"), indent=1)
        for f in ("auth.log", "access.log", "requests.jsonl", "engine.log"):
            shutil.copy(os.path.join(a.work, "logs", f), out)
        if a.pcap:
            shutil.copy(os.path.join(a.work, "logs", "capture.pcap"), out)
        src = sqlite3.connect(f"file:{a.work}/db/engine.db?mode=ro", uri=True)
        dst = sqlite3.connect(os.path.join(out, "engine.db"))
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")
        dst.close()
        lab.truth.close()
        subprocess.run(["chown", "-R", f"{lab.uid}:{lab.gid}", out])
    subprocess.run([sys.executable, os.path.join(HERE, "score.py"), out])
    if a.pcap:
        subprocess.run([sys.executable, os.path.join(HERE, "connections.py"), out])
        subprocess.run(["chown", "-R", f"{lab.uid}:{lab.gid}", out])
    if a.what == "check":
        print("lab: everything works" if not bad else f"lab: {bad} kind(s) of visit failed", flush=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
