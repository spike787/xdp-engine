# Lab: false alarms on real software

Real nginx, OpenSSH, WordPress, Gitea and Juice Shop on one machine, used
for a few hours by real browsers and clients, with the engine watching.
The report says how many ordinary visitors it alerted on or would have
blocked. Anything you try by hand from a lab shell is scored too: noticed
or not, how fast, by which rule.

Everything is inside network namespaces with no route to the internet or
to your network. The engine is this folder's build, with its own
database and settings; an installed xdp-engine isn't touched.

## Use (Fedora)

```bash
make
sudo ./testbench/lab/lab.sh setup
sudo ./testbench/lab/lab.sh check
sudo ./testbench/lab/lab.sh run --hours 4
```

`setup` installs packages, a browser, Gitea and Juice Shop (pinned
releases, checked by SHA-256) and four container images, a few GB in all.
`check` tries every kind of visit once, in about two minutes. `run`
writes a folder in your home:

| File | |
|---|---|
| `report.md` | the score |
| `dataset.csv` | every web request, labeled by who sent it |
| `visits.jsonl`, `notes.jsonl` | the answer key: who did what, from where, when |
| `access.log`, `auth.log`, `engine.db`, `engine.log` | what the engine read and decided |

Options: `--visits 2000`, `--parallel` (visits at once), `--enforce`,
`--pcap`, `--seed`, `--out DIR`. Ctrl-C ends a run early and scores it; `lab.sh
stop` removes one whose terminal was closed.

While it runs, http://192.0.2.10 (WordPress), http://192.0.2.20 (Gitea)
and http://192.0.2.30 (Juice Shop) open in your own browser; your
requests are labeled `you`.

## One row per connection

`run --pcap` also captures the packets' headers and writes
`connections.csv`: the same 41 columns as the generator's dataset
([Columns](../dataset/README.md#columns)). For a run started without it,
capture from another terminal and convert when the run has ended:

```bash
sudo ip netns exec xl-srv tcpdump -i srv0 -s 128 -U -Z root -w ~/lab.pcap
sudo ./testbench/lab/lab.sh connections ~/xdp-engine-lab-DATE-TIME ~/lab.pcap
```

A browser sends several requests on one connection; the web columns are
the first one's (`dataset.csv` has them all). `label` is `benign` or
`by_hand`, with the shell's label in `incident_id`. The DNS columns are
empty: the lab has no DNS server. Large replies are captured before they
are split into packets, so `packets_in` is lower and `avg_packet_size`
higher than on a wire; bytes are close.

## Trying something by hand

During a run, in another terminal:

```bash
sudo ./testbench/lab/lab.sh shell my-test
```

This opens a shell with an address of its own. Its label, address and
times go in the notes when you type `exit`, and the report lists it. Do
one thing per shell, and write down what you did before looking at the
report.

## What makes the score fair

- Who is who comes from the visits and notes, never from the engine.
- The visits, their times and addresses come from a random seed. Its hash
  is printed at the start and the seed is written at the end.
- Posts are this project's documentation and searches include code and
  quotes, so ordinary pages mention SQL injection and `/etc/passwd`.
- The report gives the commit, warns if the engine or rules were changed,
  and gives the 95% upper bound: 0 of 100 still means "up to 3.7%".
- Once a rule is changed because of a run, score the next version on a
  new run.

## What it can't tell you

- The visitors are a script clicking at random in a real browser, not
  people; strangers do things it doesn't.
- An address that logged in over SSH isn't blocked for a day, so a user
  who comes back is protected more than a new one.
- The break-in watch is off (it watches the whole machine, not the lab).
- sshd logs through the lab's own small syslog, which writes sshd's and
  PAM's messages unchanged in rsyslog's format.
