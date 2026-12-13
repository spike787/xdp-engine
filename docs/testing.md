# Testing & attack simulation lab

Safe test commands to run from another machine (or WSL / VM / local
terminal) to simulate attacks and verify engine responses. Replace
`<SERVER_IP>` with the IP of the machine running the engine.

## 1. Web exploits (SQL injection & path traversal)

Sends malicious HTTP queries detected by the nginx access log parser:

SQL injection attempt:

```bash
curl -m 5 "http://<SERVER_IP>/?id=1%27%20OR%201=1--"
```

Directory traversal attempt:

```bash
curl -m 5 --path-as-is "http://<SERVER_IP>/../../../../etc/passwd"
```

## 2. SSH brute-force protection

Triggers `SSH_BRUTE_FORCE` (8 failed attempts from one source within an
hour, with no successful login in between):

Automated brute-force simulation using Hydra:

```bash
hydra -l testuser -p wrongpass <SERVER_IP> ssh
```

Or manually attempt 8 failed logins:

```bash
ssh wronguser@<SERVER_IP>
```

## 3. Network port scanning

Scans ports to trigger kernel-level port sweep detection:

Fast SYN scan across ports 1-30:

```bash
nmap -Pn -sS -p 1-30 <SERVER_IP>
```

## 4. Multi-stage attack correlation (the "killshot")

Tests the `SCAN_THEN_BRUTE` sequence correlation engine (it alerts; it
never blocks, because the scan can be forged):

1. First, run a port scan: `nmap -Pn -sS -p 1-25 <SERVER_IP>`
2. Within 5 minutes, attempt an SSH login failure: `ssh fakeuser@<SERVER_IP>`
3. The engine correlates both signals into an escalated, high-severity ban.

## 5. Volumetric SYN flood (DDoS mitigation)

Floods the server with SYN packets so you can watch the kernel drop the
excess:

High-speed TCP SYN flood:

```bash
sudo hping3 -S -p 80 --flood <SERVER_IP>
```

Multi-process parallel flood (higher PPS across multiple CPU cores):

```bash
for i in {1..8}; do sudo hping3 -S -p 80 --flood <SERVER_IP> & done
```

Random-source spoofed flood (exercises the per-source tracking maps, which hold up to 262,144 sources each, fewer on machines with little memory (`--state-entries`), and forget the least recently seen):

```bash
sudo hping3 -S -p 80 --flood --rand-source <SERVER_IP>
```

## 6. Drop-rate benchmark on a veth pair

Wi-Fi tops out around 30k–80k frames/sec (802.11 airtime and ACKs), far
below what XDP can drop. To see the drop rate without that limit, use the
in-memory virtual lab. Where this was written it dropped 1–2 million
packets per second. Read that number for what it is: a veth pair (no
network-card driver), one source address, and limited by the generator.
It says little about a physical card; at 10 Gbit/s, full speed with the
smallest packets is 14.88 million packets per second.

1. **Start the virtual lab interface:**
   ```bash
   ./tools/setup_veth_lab.sh start
   ```
   It only creates the namespace and the veth pair. Add `--start-services`
   to start nginx and sshd for the web and SSH attacks, and
   `--open-firewall` if firewalld drops the lab's traffic (it trusts the
   lab interface until `stop`; nothing else is opened).
2. **Start enforcement, Local API, and the engine on the virtual
   interface** (three terminals, in this order — see the main README's
   [startup sequence](../README.md#running-the-stack)):
   ```bash
   sudo ./build/bouncer-xdp veth-bench --lapi-token your-secret
   LOCAL_API_TOKEN=your-secret ./build/local-api engine.db 8088
   sudo ./build/engine veth-bench --enforce
   ```
   Type `block 198.51.100.2` in the engine console, then `list` — wait for
   it to show `[enforced]` (bouncer-xdp's next poll, ≤2s) before starting
   the flood below, or the first couple seconds of packets will pass
   through before enforcement catches up.
3. **Launch the multi-thread batch generator (another terminal)**, from
   the lab's `attacker` namespace, where `veth-gen` is:
   ```bash
   sudo ip netns exec attacker ./build/bench_flood 198.51.100.1 198.51.100.2 4 veth-gen 80
   ```
   Watch the dashboard's big-screen view at
   `http://127.0.0.1:8088/ui/?view=wall` show the drop rate.
4. **Clean up when finished:**
   ```bash
   ./tools/setup_veth_lab.sh stop
   ```
   (`stop` also runs `bouncer-xdp cleanup veth-bench`.)

---

See also: [Detection internals](detection.md) for what each test is
exercising under the hood, and [`THREAT_MODEL.md`](THREAT_MODEL.md) for
the attacker-capability assumptions these tests are built against.
