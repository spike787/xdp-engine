# Port blocks, slow-downs and the port filter

Three things the XDP program can do besides blocking an address outright.
All three need bouncer-xdp; bouncer-nft doesn't do them.

| | What | Set by |
|---|---|---|
| Port block | an address can't reach some ports (the service it attacked); the rest still works | a playbook's block step (`ports:`), or `engine-cli block-ports` |
| Slow-down | an address gets at most N packets a second through, the rest dropped | a block step (`throttle:`), or `engine-cli throttle` |
| Port filter | new connections only to the ports you list, from anyone or from some addresses | `/etc/xdp-engine/filter.yaml` |

## Port blocks and slow-downs

A full block cuts an address off from everything. Sometimes that is more
than you want: a shared address (an office, a mobile network) that
guessed SSH passwords may still have people using your website. A port
block keeps it away from SSH only.

In `playbooks.yaml`:

```yaml
SSH_BRUTE_FORCE:
  - step: enrich
  - step: block
    ports: service        # sshd's ports, from sshd_config (22 if none)
  - step: notify
  - step: record

HTTP_SCANNER:
  - step: block
    throttle: 20          # no block: 20 packets a second
    ports: [tcp/80, tcp/443]
  - step: record
```

`ports: service` takes the ports of the service the rule watches:

| Service | Ports |
|---|---|
| ssh | the `Port` lines of `/etc/ssh/sshd_config` and `sshd_config.d/*.conf`, else 22 |
| web, and web applications' own logs | tcp/80, tcp/443, udp/443 (HTTP/3) |
| mail | tcp/25, 110, 143, 465, 587, 993, 995 |
| dns | tcp/53, udp/53 |

A rule about anything else (a port scan, a flood) blocks every port.
`ports: [..]` lists them yourself, at most 8. The block length, the
escalation ladder, BanGuard and detect mode work as for any block. For the
step to run, the rule needs `action: block` (rules.yaml), as for any
block. Without bouncer-xdp a port block blocks every port, and a
slow-down is skipped (recorded as `skipped: slow-down needs bouncer-xdp`).

By hand:

```bash
engine-cli block-ports 203.0.113.5 tcp/22,tcp/2222 3600
engine-cli throttle 203.0.113.5 20 600
engine-cli unblock 203.0.113.5          # ends either, and a full block
engine-cli list                          # each, with how many packets it dropped
```

One address has one of these at a time: a second port block adds its
ports (up to 8) and keeps the later end; a port block replaces a
slow-down, not the other way round; and a full block makes both moot.

**How it works.** The kernel keeps them in a map of their own,
`scoped_ips` (keyed like the block list: addresses and ranges, IPv4 and
IPv6 /64s). The program looks it up only once an entry has ever been
written, so a host that never uses them pays nothing. A port block drops
every packet to those ports, so an open SSH session is cut too. A
slow-down lets through up to a second's worth of packets at once, then N
a second (GCRA); for TCP that makes the other side back off.

**For bouncers.** These decisions live in their own table and are served
only to bouncers that ask: `GET /decisions?scoped=1` adds entries with
`"action": "block_ports"` (and `"ports"`) or `"throttle"` (and `"rate"`).
An older bouncer asking `GET /decisions` never sees them, so it can't
take a port block for a full one.

## The port filter

With the filter on, a new connection to a port you didn't list is
dropped in XDP, before the kernel's network stack, so the port looks
filtered from outside (nmap says `filtered`, not `closed`). This is what
`xdp-filter`'s allow mode and XDP-Firewall's port rules do, in a form
that is hard to lock yourself out with.

```bash
sudo xdp-engine filter suggest     # writes filter.yaml in test mode, from what listens now
xdp-engine filter                  # what it would close, and what it counted
sudo xdp-engine filter on          # refuses while a listening service would be closed
sudo xdp-engine filter test        # count, drop nothing
sudo xdp-engine filter off
```

`/etc/xdp-engine/filter.yaml`:

```yaml
mode: test             # off, test or on
open:                  # anyone may connect
  - tcp/22
  - tcp/80
  - tcp/443
  - udp/51820
  - tcp/8000-8100
only_from:             # only these addresses may connect
  tcp/5432: [10.0.0.0/8, 2001:db8::/32]
```

bouncer-xdp reads the file when it changes (within a couple of
seconds); a file with a mistake is refused and the filter stays as it
was (bouncer-xdp's log says why).

What counts as a new connection, and what always passes:

- **TCP:** a SYN without ACK. Everything else passes: replies to this
  host's own connections, and connections already open when the filter
  went on.
- **UDP:** a datagram to a port below the UDP line (32768, or
  bouncer-xdp's `--udp-count-below`). Higher ports are where replies to
  this host's own queries arrive. A UDP service above the line (WireGuard
  on 51820) needs the line moved up, `--udp-count-below 65536`, before
  the filter guards it; until then it passes like a reply.
- **Always:** ICMP and every other protocol, allowlisted addresses
  (`engine-cli allow`), and the DHCP client ports (udp/68, udp/546).

`engine-cli filter` shows the mode and what was dropped (or, in test
mode, would have been) per port. Leave it in test mode for a day or two
and look: a port you forgot shows up there before anyone is locked out.

**How it works.** Two bits per port in an array map (`port_filter`:
closed, open, or some sources), and an LPM trie over protocol, port and
source for `only_from` (`port_sources`). The checks run after the
detection, so port scans are still seen while their probes are dropped.
