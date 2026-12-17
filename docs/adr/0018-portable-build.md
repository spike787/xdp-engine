# ADR 0018: one build for every kernel from 5.12

## Status
Accepted.

## Context

A program built on one machine should run on other machines' kernels,
without a compiler or kernel headers on the server. There were three
reasons it might not:

1. **Kernel data structures.** BPF programs that read kernel structures
   (a `task_struct`, a `sk_buff`) break when a field moves between
   versions. CO-RE ("compile once, run everywhere") solves that: libbpf
   rewrites each field access at load time, using the running kernel's
   type information (BTF).
2. **libbpf.** bouncer-xdp and the engine linked the distribution's
   libbpf. Ubuntu 22.04 ships 0.5, which lacks functions they call, so
   they didn't build there, and a binary built against a newer libbpf
   won't start where only an older one is installed.
3. **The program file.** bouncer-xdp loaded `xdp_prog.bpf.o` from its own
   folder: a second file to install that could get out of step with the
   program loading it.

## Decision

1. **No CO-RE relocations, because none are needed.** The XDP program
   reads only packet headers (Ethernet, IPv4, IPv6, TCP, UDP, ICMP), whose
   layout is fixed by the network protocols. It reads no kernel
   structure, so there is nothing to relocate and kernel BTF is not
   required. The same compiled object loads on any kernel that has the BPF
   features it uses. If the program ever reads kernel structures, it must
   switch to `vmlinux.h` and `BPF_CORE_READ`.
2. **The program is built into bouncer-xdp.** The Makefile assembles
   `build/xdp_prog.bpf.o` into the binary (`.incbin`), and
   `bpf_object__open_mem` opens it (`bpf_program.h`). The installer stops
   installing the separate file and removes old copies.
   `XDP_ENGINE_BPF_OBJECT=FILE` loads a file instead, for development.
3. **A pinned libbpf.** `third_party/libbpf` is a git submodule at a
   release tag (v1.8.0). `make` uses the system libbpf when it is 1.0 or
   newer, and otherwise builds the pinned copy and links it statically.
   `make LIBBPF=bundled` always uses the copy. Release builds do this, so
   their binaries don't depend on the distribution's libbpf.
4. **Features are checked, not guessed from version numbers.** The newest
   feature the program uses is BPF atomic exchange and compare-and-swap
   (Linux 5.12). Distributions backport BPF features to older kernels, so
   the version number can't decide. `bpf_support.h` tries each feature for
   real: the XDP program type, the LRU hash, LPM trie and ring buffer
   maps, and a 7-instruction program that does an exchange and a
   compare-and-swap. On a kernel that lacks one, bouncer-xdp names what is
   missing and suggests `bouncer-nft`, instead of printing a verifier
   error. `bouncer-xdp check` runs the same checks, then loads the
   program and unloads it. `install.sh` reports the result.
5. **Proof on many kernels.** The CI job `kernels` builds once with the
   pinned libbpf, then boots each kernel in a VM (virtme-ng with Ubuntu's
   builds of upstream kernels). The kernels are the LTS releases 5.15,
   6.1, 6.6, 6.12 and 6.18, plus 7.0. In each VM, `bouncer-xdp check`
   must pass, and every packet test in `xdp-prog-test` must pass. On
   5.10 the check must refuse, and its message must name 5.12 and
   `bouncer-nft`.

## Consequences

- One `bouncer-xdp` file carries everything kernel-side.
- A git submodule. A plain `git clone` is enough wherever the system
  libbpf is 1.0 or newer. Otherwise `make` fetches the submodule itself
  on the first build, which needs network access once.
- The engine and bouncer-xdp still need glibc and libelf from the host.
  Packaging (the next roadmap step) decides how far back those go.
- The 5.12 floor excludes RHEL 8 and Ubuntu 20.04 kernels unless their
  vendors backported the atomics. `bouncer-xdp check` says so on the
  host, and `bouncer-nft` works there.
