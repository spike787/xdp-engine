# Development

## Building

Packages (Fedora / RHEL):

```bash
sudo dnf install -y clang llvm libbpf-devel elfutils-libelf-devel \
    sqlite-devel yaml-cpp-devel libcurl-devel openssl-devel gtest-devel re2-devel make gcc-c++
```

Ubuntu / Debian:

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev libelf-dev libsqlite3-dev \
    libyaml-cpp-dev libcurl4-openssl-dev libssl-dev libgtest-dev libre2-dev make g++
```

Then:

```bash
git clone https://github.com/spike787/xdp-engine.git
cd xdp-engine
make
```

This builds, into `build/`, the eBPF object (`xdp_prog.bpf.o`) and every
C++20 program: `engine`, `engine-cli`, `local-api`, the two bouncers
(`bouncer-xdp`, `bouncer-nft`), `replay-cli` and `bench_flood`. `make
clean` removes `build/`.

`make` uses every CPU core, and compiles each source file once into
`build/obj/`. After an edit, only the changed files (and the files that
include a changed header) are compiled again, so `make && make test`
takes seconds. Optional: install `ccache` (`sudo dnf install ccache` /
`sudo apt install ccache`), and even a build after `make clean` reuses
everything that didn't change.

Requirements to run: Linux 5.12+ (the XDP program uses BPF atomic
instructions from that release); kernel BTF is not needed. Root for setup
only: loading XDP and editing nftables need it, and every program drops
what it doesn't need after that.

## Tests

Each pull request runs all of these on GitHub.

| Command | What it checks |
|---|---|
| `make test` | Unit tests (no root or kernel features needed; as root they also test switching users) |
| `make test-asan`, `make test-tsan` | The unit tests built with sanitizers: memory errors and undefined behaviour, then data races |
| `make xdp-prog-test` then `sudo ./build/xdp-prog-test` | The XDP program itself, with test packets run through it in the kernel |
| `make fuzz` | Fuzzers for the log parsers ([detection](detection.md)) |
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
| `deploy/` | systemd units and the settings template used by `install.sh` |
| `dashboard/` | the web dashboard (HTML, CSS, JavaScript; local-api serves it) |
| `tests/`, `fuzz/` | unit and end-to-end tests, fuzzing corpora |
| `tools/` | the demo, replay, benchmark, lab and certificate helpers |
| `testbench/` | attack scenarios, dataset generator |
| `docs/` | documentation and design records (`docs/adr/`) |
