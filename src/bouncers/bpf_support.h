// SPDX-License-Identifier: MIT
// bpf_support.h - can this kernel run the XDP program?
//
// The program reads only packet headers, so it needs no kernel type
// information (BTF) and no CO-RE relocations: one compiled object works on
// every kernel that has the BPF features it uses. The newest of those is
// atomic exchange and compare-and-swap in BPF (Linux 5.12). Each feature is
// tried for real (a tiny map or program), not guessed from the version
// number, since distributions backport BPF features to older kernels.
//
// Needs the privileges loading the program needs (root, or CAP_BPF with
// CAP_NET_ADMIN).
#pragma once

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cerrno>
#include <string>
#include <utility>
#include <vector>

// Older uapi headers lack the atomic instruction encodings (Linux 5.12).
#ifndef BPF_ATOMIC
#define BPF_ATOMIC 0xc0
#endif
#ifndef BPF_FETCH
#define BPF_FETCH 0x01
#endif
#ifndef BPF_XCHG
#define BPF_XCHG (0xe0 | BPF_FETCH)
#endif
#ifndef BPF_CMPXCHG
#define BPF_CMPXCHG (0xf0 | BPF_FETCH)
#endif

namespace bpfsupport {

struct Missing {
    std::string feature;  // in plain words
    std::string since;    // the upstream kernel that added it
};

inline std::string kernel_release() {
    struct utsname u{};
    return ::uname(&u) == 0 ? u.release : "unknown";
}

// True when the kernel accepts a program doing an atomic exchange and a
// compare-and-swap on the stack (the BPF_FETCH atomics of Linux 5.12).
inline bool has_fetch_atomics() {
    auto insn = [](__u8 code, __u8 dst, __u8 src, __s16 off, __s32 imm) {
        struct bpf_insn i{};
        i.code = code;
        i.dst_reg = dst;
        i.src_reg = src;
        i.off = off;
        i.imm = imm;
        return i;
    };
    const struct bpf_insn prog[] = {
        insn(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_1, 0, 0, 0),                  // r1 = 0
        insn(BPF_STX | BPF_MEM | BPF_DW, BPF_REG_10, BPF_REG_1, -8, 0),         // *(u64 *)(r10 - 8) = r1
        insn(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 1),                  // r2 = 1
        insn(BPF_STX | BPF_ATOMIC | BPF_DW, BPF_REG_10, BPF_REG_2, -8, BPF_XCHG),   // xchg
        insn(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),                  // r0 = 1 (expected)
        insn(BPF_STX | BPF_ATOMIC | BPF_DW, BPF_REG_10, BPF_REG_2, -8, BPF_CMPXCHG),  // cmpxchg
        insn(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),                  // r0 = 0
        insn(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),                                   // exit
    };
    const int fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, "atomics_probe", "GPL", prog,
                                 sizeof prog / sizeof prog[0], nullptr);
    if (fd < 0) return false;
    ::close(fd);
    return true;
}

// What the kernel lacks; empty when it can run the program.
inline std::vector<Missing> missing() {
    std::vector<Missing> out;
    if (libbpf_probe_bpf_prog_type(BPF_PROG_TYPE_XDP, nullptr) != 1) out.push_back({"XDP programs", "4.8"});
    const std::pair<enum bpf_map_type, Missing> maps[] = {
        {BPF_MAP_TYPE_LRU_HASH, {"LRU hash maps", "4.10"}},
        {BPF_MAP_TYPE_LPM_TRIE, {"longest-prefix-match maps", "4.11"}},
        {BPF_MAP_TYPE_RINGBUF, {"ring buffer maps", "5.8"}},
    };
    for (const auto& [type, what] : maps) {
        if (libbpf_probe_bpf_map_type(type, nullptr) != 1) out.push_back(what);
    }
    if (!has_fetch_atomics()) out.push_back({"atomic exchange and compare-and-swap in BPF", "5.12"});
    return out;
}

// One message: why this kernel can't run the program, and what to do.
inline std::string explain(const std::vector<Missing>& m) {
    std::string s = "this kernel (Linux " + kernel_release() + ") lacks what the XDP program needs:";
    for (const auto& x : m) s += "\n  - " + x.feature + " (Linux " + x.since + " and later)";
    s += "\nUse a kernel from Linux 5.12 on (any current distribution), or bouncer-nft, which enforces "
         "the same decisions with nftables on any kernel.";
    return s;
}

}  // namespace bpfsupport
