# Security policy

xdp-engine runs as root for a moment at start and drops packets in the
kernel, so a flaw in it matters. Thank you for reporting one.

## Reporting a vulnerability

Please report it privately, not in a public issue:
[open a security advisory](https://github.com/spike787/xdp-engine/security/advisories/new)
on GitHub. Say what you found, which version or commit, and how to
reproduce it, if you can.

This is a one-person project, so the answers are best effort:

- a reply within a week;
- for a confirmed flaw, a fix and a release as soon as it can be done
  well, usually within 30 days, with credit in the changelog and the
  advisory unless you'd rather not;
- the advisory is published when the fixed release is out.

## Supported versions

| Version | Security fixes |
|---|---|
| 2.0.x | yes |
| 1.x | no: upgrade to 2.0 |

## What counts

In scope, for example:

- anything that lets a remote attacker get an address blocked that
  shouldn't be (forged packets or log lines), or get around a block;
- crashing the engine, the bouncers or local-api, or making them use
  unbounded memory, from the network or from a log line;
- reading or changing decisions, settings or the database without the
  Local API token, or with the read-only bouncer token beyond `/decisions`
  and `/lists`;
- a way from a service's own account to root, or out of its systemd
  sandbox, seccomp filter or SELinux policy;
- a package or install script that leaves files writable by others.

Not a vulnerability by itself, though still worth an issue:

- a detection that misses an attack, or flags something harmless: the
  rules are heuristics, and their known gaps are written down
  ([accuracy](docs/accuracy.md), [limits](docs/THREAT_MODEL.md#known-limitations));
- anything that needs root, or write access to `/etc/xdp-engine`, to
  begin with;
- local users forging lines in a log file they can already write to
  (journald input is protected; see the threat model).

## How it is built to limit damage

- **Privileges:** each service runs as its own account. Root is used
  only at start (to load the XDP program, open the logs and the process
  events); after that the engine keeps only `CAP_KILL` (for the break-in
  watch's kill step), plus the right to read files if a log it watches
  can't be read otherwise (it says so at start), and the bouncers keep
  none ([privileges](docs/enforcement.md#privileges)).
- **System calls:** the engine, local-api and both bouncers install a
  seccomp filter once set up.
- **systemd:** the units run with `ProtectSystem=strict` and
  `ProtectHome`, with only their own folders writable.
- **Local API:** bound to 127.0.0.1 by default, with a bearer token, an
  optional read-only token for bouncers, and TLS or mutual TLS when it
  must be reached from other hosts.
- **Safety rails:** the host's own addresses, its gateways and resolvers,
  and the address you're logged in from are never blocked automatically;
  forged packet signals only alert; each rule and each /24 has a cap on
  blocks ([threat model](docs/THREAT_MODEL.md)).
- **Releases:** packages come with `SHA256SUMS` and a signed build record
  (a GitHub artifact attestation through Sigstore):
  `gh attestation verify FILE --repo spike787/xdp-engine`
  ([installing](docs/install.md)).
- **Testing:** fuzzers for the log parser, URL decoding and text
  clean-up, unit tests
  under AddressSanitizer, UndefinedBehaviorSanitizer and
  ThreadSanitizer, and the XDP program run on seven kernels in CI.
