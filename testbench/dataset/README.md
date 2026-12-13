# Dataset generator: labeled connections from local traffic

Generates a large labeled dataset (default 500,000 rows, about 140 MB of
CSV) entirely on your own machine. Every row is one network connection
that actually happened on the machine while the generator ran, measured
from captured packets. The clients make real connections, the scans are
run by real `nmap`, and the floods are real packets.

The servers are not sshd and nginx. They are small Python servers in
`servers.py`: an SSH server built on paramiko (real key exchange and
password checks) and a Python HTTP server, each writing log lines in the
sshd and nginx format themselves. So the logs the engine reads are tidy:
they have none of what real servers also write, such as PAM and
`preauth` lines from sshd, `\x` escapes and `"-"` request lines from
nginx, or HTTP/1.0 clients. A detection score from this dataset says the
rules work on well-formed lines. How the parsers cope with real logs is
checked separately, by the parser tests (`tests/`) and the fuzzers
(`fuzz/`); a run against real sshd and nginx would close the gap.

Each run produces evidence of how it was made: the full packet capture,
the server logs the engine read, every client's own record of every
connection, the seeded plan, and a `manifest.json` with the SHA-256 of
every file and of the generator source.

## What runs where

```
 terminal 1:  engine (detect mode)  <-- tails the SSH/HTTP logs, XDP on lo
 terminal 2:  generate.py
                ├─ servers: SSH 203.0.113.10, HTTP .20, DNS .30, NTP .40
                ├─ workers: http / ssh / dns / net clients (benign + attacks)
                ├─ capture: every packet on lo, before the XDP hook
                └─ finalize: flows + labels + engine alerts -> dataset.csv
```

Everything runs over the loopback interface. Two local routes make
`198.18.0.0/15` (clients) and `203.0.113.0/24` (servers) local on `lo`
for the duration of the run and are removed at the end. Both ranges are
reserved for testing/documentation, so nothing reaches a real network.

## Laptop commands

Install the tools once:

```bash
sudo dnf install -y nmap tcpdump python3-paramiko ethtool iproute-tc kernel-modules-extra
```

`kernel-modules-extra` provides `netem` (latency/jitter/loss). If dnf
installs it for a newer kernel than the one you are running, reboot once.
Without it the generator still runs, just without added latency, and says so.

Terminal 1, start the engine in detect mode (it alerts and records what it
would block, but does not block, so attacks are not cut short):

```bash
cd ~/xdp-engine
make all
sudo ./testbench/run_demo.sh stop
sudo ./testbench/run_demo.sh start --detect
```

Terminal 2, a short test run first (about 3 minutes):

```bash
cd ~/xdp-engine
sudo python3 testbench/dataset/generate.py --out ~/xdp_dataset_test --rows 5000 --duration-min 3 --seed 1
```

Then the full run (about 75 minutes of traffic plus a few minutes to build
the dataset):

```bash
sudo python3 testbench/dataset/generate.py --out ~/xdp_dataset --rows 500000 --duration-min 75 --seed 42
```

When it finishes, stop the engine with Ctrl+C in terminal 1 and run
`sudo ./testbench/run_demo.sh stop`.

Then score it by incident (live engine alerts, plus a replay of the
run's own logs through `build/replay-cli`):

```bash
python3 testbench/dataset/score.py --out ~/xdp_dataset
```

This writes `score_report.md` and `score.json`: incident recall per
attack type and variant, time to detect, alert precision over alerts,
false alarms per benign source per day, and the precision you'd get if
50%, 10% or 1% of sources were hostile. It also compares live and replay
alerts for the rules that read logs; they should match exactly, and every
difference is listed. Ground truth comes only from the generator, never
from the engine. `finalize.py` saves this run's alerts as
`engine_alerts.csv` / `engine_actions.csv`, so scoring doesn't need
`engine.db` later.

Options: `--attack-ratio` (default 0.20), `--seed` (same seed gives the same
plan), `--no-engine` (generate without detection), `--skip-finalize`.
`finalize.py --out DIR` can be re-run on a finished directory at any time.

## Output files

| file | what it is |
|---|---|
| `dataset.csv` | the dataset, one row per connection |
| `incidents.csv` | one row per attack incident: variant, size, time span, detected or not, latency, rules |
| `metrics_report.md` | composition, detection per attack type and variant, false alarms per benign scenario |
| `score_report.md`, `score.json` | from `score.py`: incident-based scores for live and replay, and live-vs-replay differences |
| `engine_alerts.csv`, `engine_actions.csv` | the engine's alerts and block decisions during the run |
| `manifest.json` | SHA-256 of every file and of the generator source, tool versions, kernel, git commit |
| `plan.json` | the seeded plan: every incident, its variant, size, start time and source addresses |
| `run_info.json` | when and where it ran, ports, engine mode, capture statistics |
| `capture.pcap.gz` | every packet of the run (Wireshark opens it directly; or `zcat capture.pcap.gz \| tcpdump -r -`) |
| `sessions_*.csv`, `windows_*.csv` | each client's own record of what it did |
| `ssh_auth.log`, `http_access.log`, `dns_queries.log` | the server logs (the engine read the first two live) |

## Columns

The first 39 columns match the earlier 50k dataset. Two are new:
`incident_id` (which attack incident the row belongs to; `-` for benign)
and `attack_variant` (the technique, for example `boolean_blind` or
`fin_scan`; for benign rows, the benign scenario such as `normal_browsing`
or `password_typo`).

Direction: `src_*` is whoever started the connection. `bytes_out` /
`packets_out` = sent by the source; `*_in` = sent back to it. Bytes are IP
packet lengths. `conn_state` follows Zeek's naming: `SF` normal, `S0` no
answer (often: the firewall dropped it), `REJ` refused / port closed,
`REJ_NOSYN` a FIN/XMAS/NULL probe answered with a reset, `RSTO`/`RSTR`
reset by source/destination, `S1` established but not closed, `OTH` other.

`firewall_action` is what the live engine did, not ground truth: `BLOCK`
(it decided to block this source), `ALERT` (alert, no block), `ALLOW`.

## Composition and why

* **80% benign, 20% attack**, by rows. Real traffic is mostly benign;
  CICIDS2017, a widely used IDS benchmark, is about 80% benign by flow. A
  50/50 split overstates precision because there is less benign traffic
  to raise false alarms on.
* **Benign by service**: HTTP 62%, DNS 28%, SSH 6%, other 4% (monitoring
  pings, NTP, clients misconfigured to hit a closed port).
* **Attacks**, 20% of rows: web (SQL injection, path traversal, XSS) 25%,
  web recon 15%, HTTP flood 12%, port scans 12%, SSH brute force 9%,
  credential stuffing 6%, DNS tunnelling 8%, SYN flood 7%, UDP flood 3%,
  ICMP sweeps 2%, scan-then-brute 1%.
* **Incidents, not just rows.** A 3000-connection flood is one incident.
  `incidents.csv` and the report score detection per incident, so big
  attacks don't dominate the numbers.
* **Variants include evasions the current rules miss** (boolean-blind and
  comment-obfuscated SQLi, double-encoded traversal, FIN/XMAS/NULL scans,
  low-and-slow brute force, distributed credential stuffing, randomly
  spoofed floods). The report shows recall per variant so the gaps are
  visible instead of hidden.
* **Hard negatives** in the benign traffic: searches containing SQL words
  ("credit union select savings"), a login redirect with `../`, users who
  mistype their password, an office NAT where many people share one
  address, monitoring that pings on a schedule. These are the realistic
  sources of false alarms.
* **Attacks overlap benign traffic in time.** Benign traffic runs for the
  whole run with a gently varying rate; incidents start at seeded random
  times, so rows are not grouped by label.
* **Addresses don't give the label away.** Benign users and attackers come
  from the same address pool at random. Each attacker address is used by
  one incident only, so detections can be attributed without doubt.

## Using it for machine learning

Drop identifiers before training: `flow_id`, `incident_id`, `timestamp`,
`src_ip`, `dst_ip`, `src_port`, and `firewall_action` (the engine's output,
not ground truth). Split train/test by `incident_id`, never by row. For a
held-out test set, run the generator again with a different `--seed`
(different incident times, sizes, payload choices and addresses).

## Known limits

* All traffic shares one host. During a run, loopback is given a 1500-byte
  MTU with segmentation offload off (real packet sizes and counts) and,
  with `netem`, internet-like latency, jitter and some loss per client
  group (home ~40 ms, mobile ~120 ms with 0.5% loss, far ~240 ms, nearby
  ~4 ms round trip). Everything is restored when the run ends. It is still
  one machine: no routers, NAT or middleboxes in between.
* HTTP clients send one request per connection (no keep-alive), so every
  HTTP request is its own row.
* The SSH server is paramiko, not OpenSSH; the protocol exchange is real,
  but packet sizes differ slightly from an OpenSSH server.
* Think times between a user's page views are compressed so the run fits
  in about an hour.
