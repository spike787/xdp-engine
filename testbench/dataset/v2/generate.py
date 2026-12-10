#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate the labeled connection dataset on THIS machine.

Run as root, with the engine already running in detect mode in another
terminal (sudo ./testbench/run_demo.sh start --detect):

    sudo python3 testbench/dataset/v2/generate.py --out ~/xdp_dataset \
        --rows 500000 --duration-min 75 --seed 42

What happens:
  1. preflight checks (root, tools, engine running and tailing our logs)
  2. plan.json is written (seeded: same seed -> same plan)
  3. two local routes make 198.18.0.0/15 and 203.0.113.0/24 local on lo
  4. every packet of the run is captured (capture.py, transmit side of lo,
     i.e. before the XDP hook, so packets the firewall drops are included)
  5. real SSH/HTTP/DNS/NTP servers start; client workers run benign traffic
     and attack incidents together for --duration-min minutes
  6. everything is stopped and the routes are removed
  7. finalize.py builds dataset.csv, incidents.csv, metrics_report.md and
     manifest.json (sha256 of every file)
"""
import argparse
import getpass
import json
import multiprocessing as mp
import os
import resource
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))

from common import DEFAULT_PORTS, ALT_PORTS  # noqa: E402
from plan import build_plan  # noqa: E402

ROUTES = ["198.18.0.0/15", "203.0.113.0/24"]


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def die(msg):
    print(f"\n[generate] ERROR: {msg}\n", flush=True)
    sys.exit(1)


def find_engine():
    out = sh(["pgrep", "-af", r"\./engine "]).stdout.strip().splitlines()
    for line in out:
        pid = line.split()[0]
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
            cwd = os.readlink(f"/proc/{pid}/cwd")
            return pid, [c.decode() for c in cmd if c], cwd
        except OSError:
            continue
    return None, None, None


def preflight(args):
    if os.geteuid() != 0:
        die("run with sudo (needs raw sockets, tcpdump, nmap -S and 'ip route').")
    missing = [t for t in ("nmap", "tcpdump", "ip") if not shutil.which(t)]
    if missing:
        die(f"missing tools: {' '.join(missing)}. Install: sudo dnf install -y nmap tcpdump")
    try:
        import paramiko  # noqa: F401
    except ImportError:
        die("python3 paramiko is missing for root's python. Install: sudo dnf install -y python3-paramiko")
    free = shutil.disk_usage(os.path.dirname(os.path.abspath(args.out)) or ".").free
    need = args.rows * 9000  # uncompressed capture (~6 KB/row) + csvs + logs, while running
    if free < need:
        die(f"not enough disk space: {free / 1e9:.1f} GB free, about {need / 1e9:.1f} GB needed.")
    info = {"engine_mode": "none", "engine_db": None}
    if args.no_engine:
        print("[generate] --no-engine: no detection, firewall_action will be '-'")
        return info
    pid, cmd, cwd = find_engine()
    if not pid:
        die("the engine is not running. In another terminal start it in detect mode:\n"
            "    sudo ./testbench/run_demo.sh start --detect\n"
            "  (or pass --no-engine to generate without detection)")
    joined = " ".join(cmd)
    if f"--auth-log {args.auth_log}" not in joined or f"--access-log {args.access_log}" not in joined:
        die(f"the running engine is not tailing {args.auth_log} and {args.access_log}.\n"
            f"  engine command: {joined}\n  pass --auth-log/--access-log to match it.")
    mode = "enforce" if "--enforce" in cmd else "detect"
    if mode == "enforce" and not args.allow_enforce:
        die("the engine is in ENFORCE mode. Blocks would cut attack traffic short and change the data.\n"
            "  Restart it with: sudo ./testbench/run_demo.sh start --detect\n"
            "  (or pass --allow-enforce if you really want enforcement during generation)")
    if not os.path.exists("/sys/fs/bpf/xdp_engine/link_xdp_firewall"):
        print("[generate] WARNING: XDP program pin not found; kernel-level detections (scans, floods, "
              "ICMP) will be missing.")
    info["engine_mode"] = mode
    info["engine_db"] = args.engine_db or os.path.join(cwd, "engine.db")
    info["engine_cmdline"] = joined
    print(f"[generate] engine pid {pid}, {mode} mode, db {info['engine_db']}")
    return info


def setup_routes():
    added = []
    for r in ROUTES:
        res = sh(["ip", "route", "add", "local", r, "dev", "lo"])
        if res.returncode == 0:
            added.append(r)
        elif "File exists" not in res.stderr:
            die(f"ip route add local {r} dev lo failed: {res.stderr.strip()}")
    return added


def teardown_routes(added):
    for r in added:
        sh(["ip", "route", "del", "local", r, "dev", "lo"])


def pick_ports(plan):
    ports = {}
    srv = plan["servers"]
    for svc, kind in (("ssh", socket.SOCK_STREAM), ("http", socket.SOCK_STREAM),
                      ("dns", socket.SOCK_DGRAM), ("ntp", socket.SOCK_DGRAM)):
        for p in (DEFAULT_PORTS[svc], ALT_PORTS[svc]):
            s = socket.socket(socket.AF_INET, kind)
            # SO_REUSEADDR like the real server: TIME_WAIT leftovers from an
            # earlier run don't block the port, an active listener (sshd) does.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((srv[svc], p))
                ports[svc] = p
                break
            except OSError:
                continue
            finally:
                s.close()
        if svc not in ports:
            die(f"no free port for {svc} on {srv[svc]}")
    return ports


def tool_versions():
    v = {}
    v["nmap"] = (sh(["nmap", "--version"]).stdout.splitlines() or ["?"])[0]
    t = sh(["tcpdump", "--version"])
    v["tcpdump"] = ((t.stdout or t.stderr).splitlines() or ["?"])[0]
    v["kernel"] = os.uname().release
    try:
        import paramiko
        v["paramiko"] = paramiko.__version__
    except Exception:
        pass
    g = sh(["git", "-C", REPO, "rev-parse", "HEAD"])
    v["repo_commit"] = g.stdout.strip() or "?"
    d = sh(["git", "-C", REPO, "status", "--porcelain", "--", "testbench/dataset/v2", "rules.yaml", "parsers"])
    v["repo_dirty"] = bool(d.stdout.strip())
    return v


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="output directory (must not exist or be empty)")
    ap.add_argument("--rows", type=int, default=500000, help="target number of rows (connections)")
    ap.add_argument("--duration-min", type=float, default=75.0, help="length of the traffic run")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--attack-ratio", type=float, default=0.20)
    ap.add_argument("--auth-log", default="/tmp/demo_auth.log")
    ap.add_argument("--access-log", default="/tmp/demo_access.log")
    ap.add_argument("--engine-db", default=None)
    ap.add_argument("--no-engine", action="store_true")
    ap.add_argument("--allow-enforce", action="store_true")
    ap.add_argument("--skip-finalize", action="store_true")
    ap.add_argument("--no-netem", action="store_true",
                    help="don't add internet-like latency/jitter/loss (MTU 1500 is still applied)")
    args = ap.parse_args()
    args.out = os.path.abspath(os.path.expanduser(args.out))

    if os.path.exists(args.out) and os.listdir(args.out):
        die(f"{args.out} already exists and is not empty; pick a new --out.")
    if args.no_engine:
        args.auth_log = os.path.join(args.out, "ssh_auth.log")
        args.access_log = os.path.join(args.out, "http_access.log")
    info = preflight(args)
    os.makedirs(args.out, exist_ok=True)

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(65536, hard), hard))

    duration_s = int(args.duration_min * 60)
    plan = build_plan(args.rows, args.attack_ratio, duration_s, args.seed)
    with open(os.path.join(args.out, "plan.json"), "w") as f:
        json.dump(plan, f, indent=1)
    print(f"[generate] plan: {args.rows} rows, {len(plan['incidents'])} attack incidents, "
          f"{duration_s // 60} min, seed {args.seed}")

    added = setup_routes()
    import netconditions
    nc_state = os.path.join(args.out, ".netconditions_state.json")
    want_netem = not args.no_netem and netconditions.ensure_modules()
    if not args.no_netem and not want_netem:
        print("[generate] WARNING: tc netem is not available, so there will be no internet-like latency.\n"
              "  On Fedora install it and re-run:  sudo dnf install -y kernel-modules-extra\n"
              "  (if dnf installs it for a newer kernel than the one running, reboot first)\n"
              "  Continuing with MTU 1500 only.", flush=True)
    nc_applied = netconditions.setup(nc_state) if want_netem else {}
    if not want_netem:
        nc_applied = netconditions.setup(nc_state)
        netconditions._sh("tc qdisc del dev lo root")
        nc_applied["netem"] = "not applied"
    nc_rtt = netconditions.measure()
    print(f"[generate] network: MTU {nc_applied.get('mtu')}, {nc_applied.get('offload')}; "
          f"measured round trip per client group (ms): {nc_rtt}", flush=True)
    ctx = mp.get_context("fork")
    stop_evt = ctx.Event()
    procs = []
    workers = []
    cap = None
    # The SSH log has syslog timestamps (local time, no zone); score.py
    # needs the zone to replay it with the right event times.
    run = {"started_iso": datetime.now(timezone.utc).isoformat(), "hostname": socket.gethostname(),
           "utc_offset": time.strftime("%z"), "tz_env": os.environ.get("TZ", ""),
           "user": os.environ.get("SUDO_USER") or getpass.getuser(), "argv": sys.argv,
           "tools": tool_versions(), "network_conditions": nc_applied, "measured_rtt_ms": nc_rtt, **info}
    log_offsets = {p: (os.path.getsize(p) if os.path.exists(p) else 0) for p in (args.auth_log, args.access_log)}
    try:
        ports = pick_ports(plan)
        run["ports"] = ports
        print(f"[generate] servers: ssh {plan['servers']['ssh']}:{ports['ssh']}, http {plan['servers']['http']}:{ports['http']}, "
              f"dns {plan['servers']['dns']}:{ports['dns']}, ntp {plan['servers']['ntp']}:{ports['ntp']}")
        import capture
        cap_stop, cap_ready, cap_q = ctx.Event(), ctx.Event(), ctx.Queue()
        cap = ctx.Process(target=capture.run_capture, name="capture",
                          args=(os.path.join(args.out, "capture.pcap"),
                                "net 198.18.0.0/15 or net 203.0.113.0/24", cap_stop, cap_ready, cap_q))
        cap.start()
        if not cap_ready.wait(15):
            die("packet capture did not start")
        time.sleep(1.0)

        import servers
        import clients
        import netattacks
        ready = [ctx.Event() for _ in range(3)]
        procs.append(ctx.Process(target=servers.run_ssh_server, name="ssh-server",
                                 args=(plan["servers"]["ssh"], ports["ssh"], args.auth_log,
                                       os.path.join(args.out, "ssh_server_errors.log"), stop_evt, ready[0])))
        procs.append(ctx.Process(target=servers.run_http_server, name="http-server",
                                 args=(plan["servers"]["http"], ports["http"], args.access_log, stop_evt, ready[1])))
        procs.append(ctx.Process(target=servers.run_udp_servers, name="udp-servers",
                                 args=(plan["servers"]["dns"], ports["dns"], plan["servers"]["ntp"], ports["ntp"],
                                       os.path.join(args.out, "dns_queries.log"), stop_evt, ready[2])))
        for p in procs:
            p.start()
        deadline = time.time() + 30
        while not all(e.is_set() for e in ready):
            dead = [p.name for p in procs if not p.is_alive()]
            if dead:
                die(f"server process failed to start: {', '.join(dead)} (see the traceback above)")
            if time.time() > deadline:
                die("a server did not start within 30 s")
            time.sleep(0.2)
        t0 = time.time() + 2.0
        run["t_start"] = t0
        for name, fn in (("http", clients.run_http_worker), ("ssh", clients.run_ssh_worker),
                         ("dns", clients.run_dns_worker), ("net", netattacks.run_net_worker)):
            w = ctx.Process(target=fn, name=f"{name}-worker", args=(plan, ports, args.out, t0, stop_evt))
            w.start()
            workers.append(w)
        print(f"[generate] running for about {duration_s // 60} min. Ctrl+C stops early "
              f"(what was generated so far is still finalized).", flush=True)
        try:
            while any(w.is_alive() for w in workers):
                time.sleep(2)
        except KeyboardInterrupt:
            print("\n[generate] stopping early...", flush=True)
            stop_evt.set()
            for w in workers:
                w.join(timeout=60)
        run["t_end"] = time.time()
        run["elapsed_s"] = run["t_end"] - t0
        print("[generate] traffic done; giving the engine 20 s to process the tail of the logs...", flush=True)
        time.sleep(20)
    finally:
        stop_evt.set()
        for p in procs + workers:
            p.join(timeout=15)
            if p.is_alive():
                p.terminate()
        if cap:
            time.sleep(1.0)
            cap_stop.set()
            try:
                st = cap_q.get(timeout=30)
            except Exception:
                st = {}
            cap.join(timeout=30)
            run["capture_stats"] = st
            print(f"[generate] capture: {st}")
        netconditions.teardown(nc_state)
        teardown_routes(added)

    # copy this run's part of the engine-tailed logs next to the data
    for src, name in ((args.auth_log, "ssh_auth.log"), (args.access_log, "http_access.log")):
        dst = os.path.join(args.out, name)
        if os.path.abspath(src) != dst and os.path.exists(src):
            with open(src, "rb") as fi, open(dst, "wb") as fo:
                fi.seek(log_offsets.get(src, 0))
                shutil.copyfileobj(fi, fo)
    with open(os.path.join(args.out, "run_info.json"), "w") as f:
        json.dump(run, f, indent=1)

    # The capture is large with a real 1500-byte MTU (about 6 KB per row) but
    # compresses well. Wireshark opens .pcap.gz directly; for tcpdump use
    # `zcat capture.pcap.gz | tcpdump -r -`.
    pcap = os.path.join(args.out, "capture.pcap")
    if os.path.exists(pcap):
        print("[generate] compressing the packet capture...", flush=True)
        import gzip
        with open(pcap, "rb") as fi, gzip.open(pcap + ".gz", "wb", compresslevel=3) as fo:
            shutil.copyfileobj(fi, fo, 8 << 20)
        os.remove(pcap)

    if not args.skip_finalize:
        sys.argv = ["finalize.py", "--out", args.out]
        import finalize
        finalize.main()

    owner = os.environ.get("SUDO_USER")
    if owner:
        sh(["chown", "-R", f"{owner}:", args.out])
    print(f"[generate] done -> {args.out}")


if __name__ == "__main__":
    main()
