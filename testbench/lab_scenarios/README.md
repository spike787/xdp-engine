# Lab scenarios (5, 6, 7, 9, 10) — real hardware only

The other 5 scenarios (1, 2, 3, 4, 8 — see `testbench/run_log_scenarios.sh`)
run anywhere, no root or kernel involved, because they're pure log-line
replay. These 5 are different: `port_scan`, `icmp_seen`, and
`rate_limit_exceeded` events only ever originate from `bouncer-xdp`'s
kernel-side telemetry (`xdp_prog.bpf.c`'s `scan_state`/`icmp_state`/
`rate_state` maps), so there's no way to exercise detection for them
without a real interface and a real `engine` process consuming that
telemetry. Per ROADMAP.md: **run these only inside the isolated multi-host
lab, never against a real public IP.**

This reuses `tools/multihost_lab.sh` exactly as set up for the earlier
real-hardware verifications in this project (the bpffs fix, the IPv6
dual-stack test) — if you haven't run that lab before, read
[docs/multihost-lab.md](../../docs/multihost-lab.md) first.

## One-time setup

Confirmed working end-to-end on real hardware with the exact steps below.
Two things bit the first attempt at this and are baked into this version
of the walkthrough rather than left as a trap for the next run:

1. **`bouncer-xdp` and `engine` must be launched from the same shared
   `exec host-xdp bash` shell**, not two separate `tools/multihost_lab.sh
   exec host-xdp <cmd>` invocations. Each separate `exec` call gets its
   own fresh mount namespace (`ip netns exec` does this), so a bpffs pin
   made by one invocation isn't visible to a process started via a
   second, separate invocation — `engine`'s own preflight check
   (`PASS: bouncer-xdp is attached...`) fails otherwise even though
   `bouncer-xdp` genuinely did attach and pin successfully.
2. **`local-api` must point at the exact same db file `engine` uses.**
   `engine` uses `engine.db` in its working folder unless given
   `--db FILE`; pass `local-api` that same path. If `local-api` is started
   against a different file, it'll run fine, answer every request with
   HTTP 200, and `bouncer-xdp` will poll it successfully forever — all
   while silently never seeing any of `engine`'s actual decisions. Not a
   startup error, just two processes each correctly serving a different,
   empty-of-the-other's-data SQLite file.

**Terminal 1 — topology + local-api (stays running)**
```bash
cd ~/xdp-engine
sudo ./tools/multihost_lab.sh start
sudo ./tools/multihost_lab.sh exec host-xdp touch /tmp/testbench_auth.log /tmp/testbench_access.log
```

`LOCAL_API_BIND=0.0.0.0`, because the bouncer in `host-xdp` reaches Local API via `10.99.0.1` and `local-api` listens on `127.0.0.1` only by default:

```bash
LOCAL_API_TOKEN=lab-secret LOCAL_API_BIND=0.0.0.0 ./build/local-api ~/xdp-engine/engine.db 8088
```

**Terminal 2 — bouncer-xdp AND engine, one shared shell (stays running)**
```bash
cd ~/xdp-engine
sudo ./tools/multihost_lab.sh exec host-xdp bash
```
Then, inside that same root shell — no new `sudo` needed, you're already
root:
```bash
LOCAL_API_TOKEN=lab-secret ./build/bouncer-xdp veth-xdp --lapi-url http://10.99.0.1:8088 --poll-interval 1 &
```
Wait for its attach/pin confirmation lines, then in the same shell:
```bash
./build/engine veth-xdp --auth-log /tmp/testbench_auth.log --access-log /tmp/testbench_access.log
```
Confirm you see `PASS: bouncer-xdp is attached to veth-xdp` before going
further. Leave this running and watch its output during each scenario
below — alerts, `[BLOCKED]`/`[DROPPING]`/`[FLOOD]` lines, and
`bouncer-xdp`'s own `[ENFORCE]`/`[RELEASE]` lines (same terminal, same
stdout) all print here.

`engine` starts in `DETECT` mode (logs/alerts, creates no decision). Flip
it to enforce before running any scenario you want actually blocked, not
just alerted on — from Terminal 3:
```bash
sudo ./build/engine-cli mode enforce
```

**Terminal 3 — checking results (plain `engine-cli`, needs `sudo` since
`/run/xdp_engine.sock` is root-owned; no `exec` wrapper needed — this is a
UNIX socket, unaffected by the bpffs/mount-namespace issue above):**
```bash
cd ~/xdp-engine
sudo ./build/engine-cli list
sudo ./build/engine-cli alerts
```

**Terminal 4 — generating traffic, from `client`:**
```bash
cd ~/xdp-engine
sudo ip netns exec client bash
```

## Running each scenario (from Terminal 4, inside `client`)

Paths are relative to `~/xdp-engine` (that's `ip netns exec`'s inherited
cwd, not a subdirectory — don't prefix these with `../`):

5. Port scan:

```bash
./testbench/lab_scenarios/port_scan.sh 10.99.0.11
```

6. Scan-then-brute (the ssh_failed half appends to the auth-log path you gave `engine` above)

```bash
./testbench/lab_scenarios/scan_then_brute.sh 10.99.0.11 10.99.0.2 /tmp/testbench_auth.log
```

7. Volumetric SYN flood (plain - a single real source, not spoofed). If 10.99.0.2 is already blocked from an earlier scenario, unblock it first (`sudo ./build/engine-cli unblock 10.99.0.2` from Terminal 3) so this actually isolates the in-kernel rate limiter rather than just re-confirming the existing blocklist entry:

```bash
sudo ./build/bench_flood 10.99.0.11 10.99.0.2 4 veth-cli 80
```

Let it run a few seconds, then Ctrl+C. Confirm via Terminal 2: `[FLOOD] SYN rate limit exceeded` + `[DROPPING]` climbing, with `engine-cli list` staying `<none>` throughout - this one self-enforces entirely in-kernel, instantly, with no local-api round trip and no decision ever created.

9. ICMP sweep:

```bash
./testbench/lab_scenarios/icmp_sweep.sh 10.99.0.11
```

10. Spoofed-source distributed flood (expected to partially evade - see the script's own comment for why, and report whatever you actually see, full/partial/none, honestly). Note: at bench_flood's actual packet rate, each spoofed source alone can easily exceed the per-source threshold even split across several of them - seeing all of them get caught doesn't necessarily mean the gap doesn't exist, just that this run's flood was heavy enough per-source to not need it.

```bash
sudo ./testbench/lab_scenarios/spoofed_flood.sh 10.99.0.11 veth-cli 8 80
```

After each one, check Terminal 2's live output and Terminal 3's
`engine-cli list`/`alerts` for the rule you'd expect (`PORT_SCAN`,
`SCAN_THEN_BRUTE`, `ICMP_SWEEP`) — or for 7/10, packet-level evidence
instead of an alert, per the notes above. See
[docs/testbench.md](../../docs/testbench.md) for this project's own
confirmed results from running exactly this walkthrough.

## Reporting back

For each of the 5, note: did the expected rule fire (or packets actually
drop, for 7/10)? Any unexpected log lines (especially `[warn] could not
parse` or similar)? For 10 specifically, how many of the N spoofed sources
(if any) individually crossed the rate limit — partial detection here is
the *expected*, documented result, not a failure of the test.

## Cleanup
```bash
sudo ./tools/multihost_lab.sh stop
```
