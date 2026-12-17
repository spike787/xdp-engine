# Roadmap

xdp-engine aims to be the fastest, safest protection agent for a single
Linux server: block common attacks in about a millisecond, stop the first
web exploit, notice an attack that worked, and publish proof for every
claim.

## Done

- **Blocks in under a millisecond.** The engine writes each block into the
  kernel itself and reads logs the moment they are written: 0.8 ms from
  the 8th failed SSH login to dropped packets (1.65 s before).
- **Open connections reset** when their address is blocked.
- **Web attacks refused inline:** nginx asks the engine before passing a
  request on, so the first SQL injection gets a 403 (works under SELinux).
- **Measured against fail2ban and CrowdSec** (`tools/compare.py`,
  [benchmarks](docs/benchmarks.md#against-fail2ban-and-crowdsec)).
- **Services tell systemd when they are ready.**

## Next, in order

### A. Trust: safe and provably right
1. Lock-out protection: a successful login protects its address at once;
   manual blocks of protected addresses need `force`; a trial run of
   enforce mode that undoes itself unless confirmed; `engine-cli why ADDR`;
   `engine-cli unblock all`.
2. Rule testing: samples each rule must catch and must not catch, checked
   in CI; runs against public datasets (CSIC 2010 web traffic, loghub SSH
   logs); published catch and false-alarm rates.
3. Health checks for every input: a stalled reader, a rotated-away file or
   a silent journal raises an alert.

### B. Easy to try
4. Portable build (CO-RE): one binary for many kernels.
5. `xdp-engine setup`: detects services, switches on their rule packs,
   adds the nginx line, starts in detect mode.
6. Packages and signed releases: RPM (Fedora COPR), deb, one-command
   install.

### C. Depth: catch more of what is covered
7. A fuller inline web check: headers, cookies and request bodies.
8. OWASP Core Rule Set data files: scanner user agents, sensitive files,
   shell commands, PHP functions.
9. New web attack types: template injection, XXE, NoSQL injection, PHP
   code injection, open redirects, deserialization payloads, request
   smuggling.
10. Known-exploit paths, refreshed from public lists (CISA KEV).
11. Deeper SSH: probing before login, slow attacks over days, attacks
    spread across a subnet or provider.
12. One risk score per address across all services; weeks-long memory for
    repeat offenders.

### D. Range: more services
13. Rule packs: Caddy, Traefik, Apache; WordPress; Postfix and Dovecot.
14. More packs: Nextcloud, Gitea, Vaultwarden, Jellyfin; MySQL,
    PostgreSQL; `sudo`/`su`. Tuning commands: `ignore`, `rule simulate`,
    `rule disable`.
15. Optional: Sigma community rules.

### E. Stand out
16. Catch a break-in that worked: the web server starting a shell, a
    `.php` file dropped in the web root, outbound connections from the web
    server's user, crypto-mining pools, new SSH keys, cron jobs or
    listening ports. Kill the process and block the address that caused
    it.
17. Offline blocklists (Spamhaus DROP, FireHOL) in the kernel table.
18. A wider benchmark: Inner Warden, reaction and fail2ban-rs in
    `tools/compare.py`.

### F. Responses and integrations (optional)
19. Block only the attacked service, or slow the attacker down.
20. Email and Telegram alerts; JSON logs for Elastic or Splunk.

### G. Present
21. Remove leftover scripts and half-features.
22. README around the claim with a demo recording, an honest comparison
    page, `SECURITY.md`, a changelog, a `v2.0.0` release, and a write-up.

### H. Proof
23. A month on a public $5 VPS, with weekly reports.
24. Native-XDP numbers on two cloud VMs.

## Not planned

- A PAM module for SSH: it would save under a millisecond.
- AI in blocking decisions: blocks stay rule-based and predictable.
- Full host monitoring of every kind: item 16 is the focused version.
