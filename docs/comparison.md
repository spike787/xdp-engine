# How xdp-engine compares

Two groups of open-source projects come up next to xdp-engine: **XDP packet
filters**, which drop traffic early by packet rules and rates, and **eBPF
host intrusion detection systems (HIDS)**, which watch what happens on the
host. xdp-engine sits between them: it decides from what services log and
what the host does, and enforces in XDP. Read from each project's
repository in December 2026. (The tools that block from logs, fail2ban,
fail2ban-rs, reaction, CrowdSec and Inner Warden, are measured against it
in [benchmarks](benchmarks.md#against-fail2ban-fail2ban-rs-reaction-crowdsec-and-inner-warden).)

| | What it is | Decides from | Blocks | State |
|---|---|---|---|---|
| **xdp-engine** | log- and behaviour-driven intrusion prevention, XDP enforcement | SSH, web and app logs (rule packs), an inline nginx check, per-source SYN rate and port scans in XDP, the host's processes, files and sockets | automatically: escalating blocks in an XDP block table (or nftables), with guards so it can't block itself, its gateway or a logged-in admin; kills a webshell's process | active; MIT |
| [gamemann/XDP-Firewall](https://github.com/gamemann/XDP-Firewall) | stateless XDP firewall | packet rules: protocol, addresses, ports, TCP flags; per-IP and per-flow packet and byte rates | rules drop or pass; a match can block the source for a set time; a pinned block list for other programs to fill | active; MIT |
| [xdp-filter](https://github.com/xdp-project/xdp-tools/tree/master/xdp-filter) (xdp-tools) | a deliberately simple XDP packet filter | IP addresses, ports, MAC addresses you list | allow or deny lists; tens of millions of drops a second per core | active; GPL-2.0 / LGPL-2.1 / BSD-2-Clause |
| [tempesta-tech/xFW](https://github.com/tempesta-tech/xFW) | volumetric DDoS protection for a host, a gateway or a scrubbing node | packet validation, ACLs, GeoIP, TCP connection checks (SYN cookies), DNS checks, packet and byte rate limits | in XDP (TC for egress); an evaluation mode; rules over gRPC; Prometheus and ClickHouse | active; GPL-2.0 |
| [FlowSentryX](https://github.com/MeherRushi/FlowSentryX) | an XDP DoS/DDoS mitigation framework, research stage | per-source packet rates (fixed window, sliding window, token bucket); an ML model being added | drops the source past a rate | its README says 42% done; no commits since November 2024 |
| [gojue/ehids-agent](https://github.com/gojue/ehids-agent) | an eBPF HIDS demo | TCP, UDP, DNS and process events through kprobes and uprobes | nothing: it collects and reports | a demo; its README points to Tetragon, Tracee or Falco instead; no commits since 2023; AGPL-3.0 |
| [chriskaliX/Hades](https://github.com/chriskaliX/Hades) | an eBPF HIDS with an agent and a server, after Elkeid and Tracee | 21 kernel hooks (exec, memfd, ptrace, connect, bind, module loads, mounts, credential changes, ...) and the process connector | an experimental plugin (Eguard) restricts addresses in TC and DNS names; detection is the server's | under development; Apache-2.0 |

## Against the XDP filters

They and xdp-engine drop packets at the same place, in XDP, before the
kernel builds a packet. The difference is what tells them to.

- **They act on packets; xdp-engine acts on what attackers do.** A packet
  filter sees addresses, ports, flags and rates. It can't see a failed
  SSH password, a SQL injection in a URL, a webshell being written or a
  web server starting a shell: those are in logs, requests and process
  events, which is what xdp-engine reads. A slow password guesser that
  sends a few packets a minute never trips a packet rate.
- **For floods, they are the stronger tools.** xFW has SYN cookies, DNS
  checks, many flood types, GeoIP, gRPC control and published runs of
  about 200 million packets a second on one Xeon CPU; XDP-Firewall has
  flexible packet rules with per-flow rates. xdp-engine's XDP program only
  limits SYNs per source, spots port scans and counts UDP (its program
  takes about 30 ns per dropped packet on a laptop, without a driver);
  it isn't a DDoS scrubber. The two
  fit together: a volumetric filter in front, xdp-engine behind it for
  what a flood filter can't see.
- **Blocks come with guards.** The filters do what their rules say.
  xdp-engine's blocks are made automatically, so it never blocks the
  host's own addresses, its gateway or resolvers, an admin who just
  logged in, or more than a few addresses of one /24 at a time, and it
  escalates block times for repeat offenders.

## Against the eBPF HIDS

- **They watch more of the host.** Hades hooks 21 kernel functions
  (exec, memfd, ptrace, module loads, mounts, credential changes,
  ...); ehids-agent hooks network and process functions. xdp-engine's
  [break-in watch](break-in.md) is narrower: program starts through the
  process connector, files through inotify, sockets from `/proc`, aimed at
  what follows a web compromise (a shell under the web server, a dropped
  webshell, a miner, a reverse shell, new SSH keys or cron jobs).
- **xdp-engine acts on what it finds.** ehids-agent collects events;
  Hades sends them to a server for detection, with blocking still an
  experiment. xdp-engine blocks the address in XDP and kills the shell
  or miner itself, on one host, with no server.
- **Deployment.** Hades is an agent, a server and plugins; ehids-agent is
  a demo. xdp-engine is one package (engine, local-api, a bouncer) with a
  setup command.

## What isn't compared

No packet-rate numbers are put side by side: the filters publish theirs
on server hardware with real traffic, and xdp-engine's 27–35 ns per
dropped packet is the program alone on a laptop, run by the kernel's test
runner ([benchmarks](benchmarks.md#the-xdp-program-alone)). Measuring them on the same
machine would be a fair next step for the XDP filters.
