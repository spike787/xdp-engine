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

**Terminal 1 — topology + local-api (stays running)**
```bash
cd ~/xdp-engine
sudo ./tools/multihost_lab.sh start
LOCAL_API_TOKEN=lab-secret ./local-api /tmp/testbench_lab.db 8088
```

**Terminal 2 — bouncer-xdp + engine in host-xdp (stays running)**

`engine` needs `bouncer-xdp`'s pinned maps to already exist (same
dependency as always), and both need the bpffs-mount fix from
`tools/multihost_lab.sh exec` to run inside a namespace:

```bash
cd ~/xdp-engine
sudo ./tools/multihost_lab.sh exec host-xdp env LOCAL_API_TOKEN=lab-secret \
    ./bouncer-xdp veth-xdp --lapi-url http://10.99.0.1:8088 --poll-interval 1 &
sleep 2
sudo ./tools/multihost_lab.sh exec host-xdp \
    ./engine veth-xdp --auth-log /tmp/testbench_auth.log --access-log /tmp/testbench_access.log
```
(`--auth-log`/`--access-log` point at throwaway files in this namespace's
own filesystem view so nothing here touches your real `/var/log` — create
them first with `sudo ./tools/multihost_lab.sh exec host-xdp touch
/tmp/testbench_auth.log /tmp/testbench_access.log` if `engine` complains
they don't exist.)

Leave this running and watch its own terminal output during each scenario
below — alerts print here directly, and `[ENFORCE]`/`[DETECTED]` lines
tell you whether it's actually blocking or just logging (start it without
`--enforce` for a detect-only first pass, which is usually what you want
for measuring whether detection fires at all before worrying about
enforcement on top of it).

**Terminal 3 — checking results, via engine-cli over the same namespace:**
```bash
sudo ./tools/multihost_lab.sh exec host-xdp ./engine-cli list
sudo ./tools/multihost_lab.sh exec host-xdp ./engine-cli alerts
sudo ./tools/multihost_lab.sh exec host-xdp ./engine-cli export all
```

**Terminal 4 — generating traffic, from `client`:**
```bash
sudo ip netns exec client bash
```

## Running each scenario (from Terminal 4, inside `client`)

```bash
# 5. Port scan
../testbench/lab_scenarios/port_scan.sh 10.99.0.11

# 6. Scan-then-brute (the ssh_failed half appends to the auth-log path you
#    gave `engine` above - run that append from wherever that file
#    actually lives, i.e. inside host-xdp's mount namespace too)
../testbench/lab_scenarios/scan_then_brute.sh 10.99.0.11 10.99.0.2 /tmp/testbench_auth.log

# 7. Volumetric SYN flood (plain - a single real source, not spoofed)
sudo ../tools/bench_flood 10.99.0.11 10.99.0.2 4 veth-cli 80
# let it run a few seconds, then Ctrl+C. Confirm via Terminal 2/3:
# bouncer-xdp's own stats, and a ping to 10.99.0.11 from a second client
# shell showing loss while the flood runs (same proof style as the
# multihost-lab bpffs fix) - this one self-enforces entirely in-kernel,
# instantly, with no local-api round trip, so there's no "alert" to check,
# only the drop itself.

# 9. ICMP sweep
../testbench/lab_scenarios/icmp_sweep.sh 10.99.0.11

# 10. Spoofed-source distributed flood (expected to partially evade - see
#     the script's own comment for why, and report whatever you actually
#     see, full/partial/none, honestly)
sudo ../testbench/lab_scenarios/spoofed_flood.sh 10.99.0.11 veth-cli 8 80
```

After each one, check Terminal 2's live output and Terminal 3's
`engine-cli list`/`alerts` for the rule you'd expect (`PORT_SCAN`,
`SCAN_THEN_BRUTE`, `ICMP_SWEEP`) — or for 7/10, packet-level evidence
instead of an alert, per the notes above.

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
