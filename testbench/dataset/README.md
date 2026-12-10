# Real-traffic detection-evaluation dataset

> **Newer generator:** `v2/` builds a much larger dataset (default 500,000
> rows) with one row per real connection measured from captured packets,
> incident-level labels (`incident_id`, `attack_variant`), hard negatives,
> and live-engine scoring. See [`v2/README.md`](v2/README.md). This page
> documents the original pipeline.

Replaces `synthetic_network_attack_logs.csv` (AI-generated, 100 rows, no
real system behind it) with a real, labeled, flow-level dataset generated
by actually running real traffic against real services and the real
xdp-engine detection code - then reporting real precision/recall/F1 per
attack category, not a demo that just "worked once."

No new detection logic was added anywhere in this pipeline. Every number
comes from replaying real traffic through `rule_engine.cpp` + `rules.yaml`
(via `tools/replay-cli`, already in this repo) or from the real kernel
XDP hook on real hardware - exactly the engine that already exists.

## What's real and what isn't

Every generator here drives a REAL protocol exchange: a real paramiko
SSH server/client pair, a real local HTTP server/client pair, real raw
DNS packets over a real UDP socket, and (for the network layer) the
project's own already-proven-real `nmap`/`hping3`/`bench_flood`
scenarios. Every measured column (bytes, packet counts, timing, status
codes, ports) comes from something a generator actually observed on a
real socket or a real tool actually reported - never a guessed or
invented number. Where a column genuinely isn't measurable for a given
protocol, it's left as `-` (matching the sample CSV's own convention),
not filled with a fabricated value.

## Pipeline

```
ssh_lab.py   --out-dir OUT  -> OUT/ssh_auth.log,  OUT/ssh_ground_truth.csv
http_lab.py  --out-dir OUT  -> OUT/http_access.log, OUT/http_ground_truth.csv
dns_lab.py   --out-dir OUT  -> OUT/dns_ground_truth.csv  (no detector to replay - see below)

replay_and_score.py --dataset-dir OUT --repo-root <repo>
    -> replays ssh_auth.log / http_access.log through tools/replay-cli
       (the real rule_engine.cpp + rules.yaml)
    -> OUT/combined_dataset.csv   (final labeled dataset, sample's schema)
    -> OUT/metrics_report.md      (precision/recall/F1 per category)
```

The network-layer categories (`port_scan`, `volumetric_syn_flood`,
`udp_flood`, `icmp_sweep`) need real root + a live XDP hook, so they're
a separate script that must run on real hardware - see below.

## Running the part that works anywhere (no root needed)

```
cd testbench/dataset
python3 ssh_lab.py  --out-dir /tmp/dataset_run --port 2222 \
    --benign 2500 --brute-force 2500 --cred-stuffing 2500
python3 http_lab.py --out-dir /tmp/dataset_run --port 8080 \
    --benign 2500 --sqli 1250 --traversal 1250 --xss 1250 --flood 1250 --scanner 1250
python3 dns_lab.py  --out-dir /tmp/dataset_run --port 5353 \
    --benign 2500 --tunneling 2500

python3 replay_and_score.py --dataset-dir /tmp/dataset_run --repo-root "$(cd ../.. && pwd)" \
    --out-csv /tmp/dataset_run/combined_dataset.csv \
    --out-report /tmp/dataset_run/metrics_report.md
```

Validated timing (this sandbox, no special hardware): ~900 real SSH
sessions/70s, ~1050 real HTTP requests/26s, ~1000 real DNS queries/22s -
so the counts above (about 17,500 rows) take roughly 20-25 minutes
total. Scale the `--benign`/etc. counts up or down to hit whatever total
you're aiming for; nothing here requires root except adding the
loopback aliases some categories use for distinct spoofed source IPs
(`ip addr add` - if that's not permitted without sudo on your system,
run the whole thing with `sudo`).

## Running the network-layer part (needs your real hardware)

With `testbench/run_demo.sh start` already running (real XDP attached,
same as every other testbench scenario):

```
sudo testbench/dataset/network_lab.sh /tmp/dataset_run <iface> \
    500 500 500 500   # port_scan, syn_flood, udp_flood, icmp_sweep counts
```

Each count is a number of independent real instances (a real nmap scan,
a real 2-second flood burst, a real ping sweep), not a packet count -
a few hundred of each is an honest, affordable scale for one laptop in
one sitting (a few seconds each). It writes
`/tmp/dataset_run/network_ground_truth.csv`. Then redo the merge with
it included:

```
python3 replay_and_score.py --dataset-dir /tmp/dataset_run --repo-root "$(cd ../.. && pwd)" \
    --network-csv /tmp/dataset_run/network_ground_truth.csv \
    --out-csv /tmp/dataset_run/combined_dataset.csv \
    --out-report /tmp/dataset_run/metrics_report.md
```

This is the one part I (Claude) couldn't test myself - no root/XDP in
this sandbox - so if anything in `network_lab.sh` needs adjusting once
you actually run it, paste the output back same as every other
real-hardware scenario in this project.

## Expected, honest findings (not bugs)

Validated in this sandbox at ~3,000 rows: 100% precision (zero false
positives on benign traffic), and 100% recall on `ssh_brute_force`,
`sql_injection`, `path_traversal`, `web_recon`. Zero recall - correctly
- on:

- `credential_stuffing` - SSH_BRUTE_FORCE's threshold is per-source-IP;
  staying under it across many IPs is the documented gap this project
  already reports for scenario 2.
- `xss_attack` - no rule in `rules.yaml` checks for XSS payloads at all.
- `dns_tunneling` - there is no DNS detector anywhere in this project.
- `http_flood` - no HTTP-request-rate rule exists; only bouncer-xdp's
  kernel packet-rate limiter, which real-paced application-layer
  requests may not cross.

Report these the same way the rest of this project already reports
scenario 2 and scenario 10's gaps: honestly, as known scope, not
hidden or explained away.

## One addition beyond the original 10 categories

`web_recon` (HTTP requests using known scanner-tool user agents,
exercising the real `HTTP_SCANNER` rule) was added since it's a real,
existing detector this project has that the sample CSV never exercised.
`benign` traffic was added across all three generators since
precision/false-positive rate cannot be computed without real negative
examples - the sample CSV had none at all.
