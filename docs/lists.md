# Blocklists and the provider database

Two kinds of data from outside, downloaded once a day and then used
locally: no address is ever looked up over the network.

- **Blocklists:** networks that send nothing but trouble, dropped in the
  kernel before they reach any service.
- **The provider database:** which network (autonomous system, "AS") each
  address belongs to, to see attacks spread over one provider and to show
  who is behind an address.

Both are off until you turn them on.

```
xdp-engine list                                    the lists, which are on, and what each blocks now
sudo xdp-engine list on spamhaus-drop
sudo xdp-engine list on firehol-level1
sudo xdp-engine list on mine https://example.com/bad.txt    your own, by URL
sudo xdp-engine list on office /etc/xdp-engine/bad.txt      or by file
sudo xdp-engine list off firehol-level1
sudo xdp-engine providers on|off
engine-cli lists                                   what each list blocks, what was left out, when it was downloaded
engine-cli providers [DAYS]                        the providers behind the most addresses alerted on
engine-cli why ADDR                                says which list an address is on, and its provider
```

Turning one on writes `/etc/xdp-engine/lists.yaml`, checks the settings
and reloads the engine; the download starts within a minute.

## The lists

| Name | What it is |
|---|---|
| `spamhaus-drop` | [Spamhaus DROP](https://www.spamhaus.org/drop/): networks hijacked or run by spam and cybercrime operations. Spamhaus says no legitimate network is on it |
| `spamhaus-drop-v6` | the same for IPv6 |
| `firehol-level1` | [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1): Spamhaus DROP, DShield's top 20 attacking networks, Feodo botnet servers, and bogons (taken out, below). Made for "maximum protection with minimum false positives". In December 2026: 4,621 entries, which became 4,673 ranges here (10 bogons out, 12 wide ranges split) |

Your own list can be a URL (`https://` only) or a file, one address or
range per line; `#` and `;` start comments, and Spamhaus' JSON format is
read too. A file is read again when it changes.

Spamhaus asks that DROP be downloaded at most once an hour and used with
credit to The Spamhaus Project; the engine downloads once a day and shows
the credit in `engine-cli lists`.

## What is never blocked

Before a list reaches the kernel, the engine takes out:

- ranges that could be your own network or aren't on the internet:
  private (10/8, 172.16/12, 192.168/16), loopback, link-local, carrier NAT
  (100.64/10), 0/8, 192.0.0/24, 198.18/15, multicast and reserved
  (224/4, 240/4); for IPv6 ::1, ::, NAT64, fc00::/7, fe80::/10 and ff00::/8.
  FireHOL level 1 lists the private ranges among its bogons (it is meant
  for the internet side of a router); here they would cut a server off
  from its own LAN;
- anything overlapping the allowlist or the never-block list (this host,
  its gateway and resolvers, logged-in SSH sessions, `--allow`,
  `--never-block`), and addresses that just logged in over SSH;
- entries wider than a /8 (IPv6: /24), which no sane list has.

Entries wider than the bouncers take (/16, IPv6 /32) are split into /16s
(/32s). At most 150,000 ranges in all; past that, no list is blocked and
the log says so. `engine-cli lists` counts what was left out of each list,
and the log names a few of the protected ones.

## Detect and enforce mode

In detect mode nothing is blocked: `engine-cli lists` says what would be,
`why` says which list an address is on, and alerts from listed addresses
are labelled `in_public_blocklist` (which also puts a repeat offender on
the longest block at once). In enforce mode the lists go to the bouncers.
A switch of mode reaches the lists within half a minute, and the bouncers
within another minute.

## How they reach the kernel

The engine keeps the lists in its database. local-api serves them at
`GET /lists` with the list version as `ETag`; bouncer-xdp and bouncer-nft
ask every minute (`--lists-interval`) with `If-None-Match`, so an
unchanged answer is a bodiless 304, and add the ranges to the decisions
they enforce, as permanent blocks. They log a count, not a line per range.
Blocks and lists share the kernel's block table (262,144 entries).

## The provider database

`sudo xdp-engine providers on` downloads [IPtoASN](https://iptoasn.com/)'s
table (public domain, PDDL; built from BGP tables) once a day and keeps it
in memory as sorted ranges. Then:

- `SSH_BRUTE_FORCE_PROVIDER` blocks each address of a provider from which
  30 or more different addresses failed to log in within an hour: a
  botnet in one cloud, or one ISP's hacked routers, spread over so many
  /24s that `SSH_BRUTE_FORCE_SUBNET` never sees five in one. The provider
  itself is never blocked. Rules count per provider with `group_by: asn`.
- `engine-cli why ADDR` names the provider; `engine-cli providers` lists
  the providers behind the most addresses alerted on in the last week.

Any file in IPtoASN's format works: `providers: /path/to/file.tsv` in
lists.yaml.

## Files

- `/etc/xdp-engine/lists.yaml`: what is on (written by the commands
  above; not shipped, so upgrades never touch it).
- `/var/lib/xdp-engine/state/lists/`: the downloaded copies, used at once
  after a restart, with nothing downloaded until a day has passed.
