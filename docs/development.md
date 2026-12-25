# Development

## Building

Packages (Fedora / RHEL):

```bash
sudo dnf install -y clang llvm libbpf-devel elfutils-libelf-devel zlib-devel \
    sqlite-devel yaml-cpp-devel libcurl-devel openssl-devel json-devel cpp-httplib-devel \
    gtest-devel re2-devel make gcc-c++
```

Ubuntu / Debian:

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev libelf-dev zlib1g-dev libsqlite3-dev \
    libyaml-cpp-dev libcurl4-openssl-dev libssl-dev nlohmann-json3-dev libcpp-httplib-dev \
    libgtest-dev libre2-dev make g++
```

Then:

```bash
git clone https://github.com/spike787/xdp-engine.git
cd xdp-engine
make
```

This builds, into `build/`, the eBPF object (`xdp_prog.bpf.o`) and every
C++20 program: `engine`, `engine-cli`, `local-api`, the two bouncers
(`bouncer-xdp`, `bouncer-nft`), `replay-cli` and `bench_flood`. The XDP
program is built into `bouncer-xdp`, so the `.o` file isn't needed to run
it. `make clean` removes `build/`.

libbpf: `make` uses the system's when it is 1.0 or newer (Fedora,
Ubuntu 24.04, Debian 12), and otherwise builds the copy pinned in
`third_party/libbpf` (a git submodule, fetched on first use) and links it
in. `make LIBBPF=bundled` always uses the copy, so the programs don't
depend on the installed libbpf (release builds do this). See
[ADR-0018](adr/0018-portable-build.md).

`make` uses every CPU core, and compiles each source file once into
`build/obj/`. After an edit, only the changed files (and the files that
include a changed header) are compiled again, so `make && make test`
takes seconds. Optional: install `ccache` (`sudo dnf install ccache` /
`sudo apt install ccache`), and even a build after `make clean` reuses
everything that didn't change.

Requirements to run: Linux 5.12 or newer (the XDP program uses BPF atomic
instructions from that release); kernel BTF is not needed. `sudo
./build/bouncer-xdp check` says whether this kernel can run the program.
CI runs the program on 5.15, 6.1, 6.6, 6.12, 6.18, 7.0 and 7.3, and checks that
5.10 is refused with an explanation. Root for setup
only: loading XDP and editing nftables need it, and every program drops
what it doesn't need after that.

## Tests

Each pull request runs all of these on GitHub.

| Command | What it checks |
|---|---|
| `make test` | Unit tests (no root or kernel features needed; as root they also test switching users) |
| `make test-asan`, `make test-tsan` | The unit tests built with sanitizers: memory errors and undefined behaviour, then data races |
| `make xdp-prog-test` then `sudo ./build/xdp-prog-test` | The XDP program itself, with test packets run through it in the kernel |
| `tools/kernel_check.sh` (CI job `kernels`) | The same program and tests on other kernels, each booted in a VM with virtme-ng: 5.15 to 7.3 must pass, 5.10 must be refused with an explanation. The test prints how many instructions the verifier walked (its limit is 1,000,000; 7.3 walks the most, about 350,000). Locally: `vng -r v6.1 --user root -- tools/kernel_check.sh ok` |
| `sudo tools/bench.sh` | Drop cost against iptables and nftables, and block latency ([benchmarks](benchmarks.md)); not run on GitHub |
| `sudo tools/compare.py` | The same SSH attacks against xdp-engine, fail2ban, fail2ban-rs, reaction, CrowdSec and Inner Warden: time to block, CPU and memory on a heavy log ([benchmarks](benchmarks.md#against-fail2ban-fail2ban-rs-reaction-crowdsec-and-inner-warden)); on GitHub by the Compare workflow. `sudo tools/install_rivals.sh` installs the three that distributions do not ship |
| `make fuzz` | Fuzzers for the log parsers ([detection](detection.md)); CI also runs the log fuzzer from long seeds (to 300 KB) at full length |
| `sudo tests/integration/real_services.sh` | Real nginx and OpenSSH (`apt install nginx-light openssh-server sshpass`): 48 web attacks through nginx must reach 95% detection and 51 ordinary requests (`tests/corpus/`) none; an injection at the end of a 20 KB line is caught; SSH guessing is blocked, a user with typos isn't, a login after many failures alerts; the engine runs with no capabilities and refuses ordinary users |
| `sudo tests/integration/services.sh` | CI machines only (installs, then purges): the installed services under a real systemd, on a veth pair: they start as their own users, block a brute force, reload, recreate their pins, and uninstall cleanly |
| `sudo DEMO_CHECK=1 make demo` | The demo's five attacks, failing if any is missed |
| `sudo tests/integration/netns_e2e.sh` | The whole stack on a virtual network: clients connect, an SSH brute force gets blocked, blocks survive engine and bouncer restarts, reload works, packets with forged sources never cause a block, and the same with `bouncer-nft` instead of XDP |

[Testing](testing.md) has the attack commands and the drop-rate benchmark.

## Repository layout

| Folder | Contents |
|---|---|
| `bpf/` | the XDP program (`xdp_prog.bpf.c`, GPL-2.0) |
| `src/common/` | code several programs share: addresses, privileges, storage, logging |
| `src/engine/` | the detection engine: log parsers, rules, playbooks, BanGuard |
| `src/api/`, `src/bouncers/`, `src/cli/` | `local-api`; `bouncer-xdp` and `bouncer-nft`; `engine-cli` |
| `config/` | the default detection settings: `rules.yaml`, `playbooks.yaml`, `parsers/` |
| `build/` | everything `make` produces (not in git) |
| `third_party/` | libinjection (vendored), libbpf (pinned submodule) |
| `deploy/` | systemd units and the settings template used by `install.sh` |
| `dashboard/` | the web dashboard (HTML, CSS, JavaScript; local-api serves it) |
| `tests/`, `fuzz/` | unit and end-to-end tests, fuzzing corpora |
| `tools/` | the demo, replay, benchmark, lab and certificate helpers |
| `testbench/` | attack scenarios, dataset generator |
| `docs/` | documentation and design records (`docs/adr/`) |
