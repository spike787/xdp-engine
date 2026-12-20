# Attack testbench

Ten scripted attacks against xdp-engine, each with a pass or fail result,
including the ones it is expected to miss. `testbench/` holds the
scripts; [testing](testing.md) has one-off commands to try by hand.

| # | Attack | How it runs | What the engine does today |
|---|---|---|---|
| 1 | SSH password guessing | log replay | `SSH_BRUTE_FORCE`, `SSH_BRUTE_FORCE_ACCOUNT`: blocks |
| 2 | Credential stuffing, spread over 25 addresses with 1–2 tries each | log replay | `SSH_CREDENTIAL_STUFFING` alerts (no single address to block); `SSH_BRUTE_FORCE_SUBNET` blocks the /24 |
| 3 | SQL injection | log replay | `HTTP_SQLI`: blocks |
| 4 | Path traversal | log replay | `HTTP_TRAVERSAL`: blocks |
| 5 | Port scan | packets, isolated lab | `PORT_SCAN` alerts (a packet's source can be forged, so it doesn't block) |
| 6 | Port scan, then SSH guessing from the same address | packets and a log line, isolated lab | `SCAN_THEN_BRUTE` alerts; the guessing itself blocks |
| 7 | SYN flood from one source | packets, isolated lab | dropped in XDP by the per-source SYN limit (200/s), no decision needed |
| 8 | Web scanner and recon | log replay | `HTTP_SCANNER`, `HTTP_RECON`: block |
| 9 | Ping sweep | packets, isolated lab | `ICMP_SWEEP` alerts |
| 10 | SYN flood from many forged sources | packets, isolated lab | `TRAFFIC_SURGE` alerts when the host's total jumps; each source is also held to the per-source limit |

## Log replay (1, 2, 3, 4, 8)

```bash
make replay-cli
./testbench/run_log_scenarios.sh
```

No root and no kernel: `testbench/generate_logs.sh` writes the log lines
and `build/replay-cli` feeds them through the same parser, classifier and
rule engine the engine uses. Today's output:

```
[1] SSH brute force: DETECTED (SSH_BRUTE_FORCE,SSH_BRUTE_FORCE_ACCOUNT)
[2] Credential stuffing (distributed/slow): DETECTED (SSH_BRUTE_FORCE_SUBNET,SSH_CREDENTIAL_STUFFING)
[3] SQL injection: DETECTED (HTTP_SQLI)
[4] Path traversal: DETECTED (HTTP_TRAVERSAL)
[8] Web recon/scanner: DETECTED (HTTP_RECON,HTTP_SCANNER)

=== 5/5 scenarios behaved as documented ===
```

The lines are written in exactly the format the parsers expect, so this
shows the rules fire on well-formed lines. Real sshd and nginx logs are
covered elsewhere: the parser tests, the fuzzers, real services in CI
(`tests/integration/real_services.sh`) and public logs
([accuracy](accuracy.md)).

## Packets (5, 6, 7, 9, 10)

These need the XDP program and real packets, so they run in the
isolated multi-host lab: `tools/multihost_lab.sh` builds network
namespaces joined by veth pairs, and
[testbench/lab_scenarios/README.md](../testbench/lab_scenarios/README.md)
walks through each. Run them only there, never against a public address.

Parts of this are also checked on every pull request, without the lab:
CI's end-to-end test sends forged SYN scans through a veth pair
(`PORT_SCAN` must fire, and no block may follow), and the in-kernel tests
(`tools/xdp_prog_test.cpp`, on seven kernels) check the scan, sweep, flood
and SYN-limit logic packet by packet.

What the last lab run showed:

- **7:** the SYN limit dropped the flood with no decision created
  (`engine-cli list` stayed empty).
- **10:** the flood generator (`tools/bench_flood.c`) sends millions of
  packets a second per thread, so even split over 8 forged sources each
  one was far over the per-source limit and was dropped. A flood spread
  over enough sources to stay under 200/s each would get through the
  per-source limit; that is what `TRAFFIC_SURGE` (the whole host's SYN and
  UDP totals against their usual level) is for, and it alerts rather than
  blocks, since such a flood has no source to block.

## What it doesn't cover

- IPv6 scenarios: the engine handles IPv6 (and counts an attacker by its
  /64), and the unit, in-kernel and end-to-end tests cover it, but these
  ten haven't been rewritten for IPv6.
- A large labeled dataset is a separate tool:
  [testbench/dataset/README.md](../testbench/dataset/README.md).
