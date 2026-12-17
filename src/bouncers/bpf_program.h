// SPDX-License-Identifier: MIT
// bpf_program.h - the compiled XDP program, carried inside the programs
// that load it (the Makefile assembles build/xdp_prog.bpf.o into
// build/obj/xdp_prog_embed.o). bouncer-xdp is then a single file, and
// can't meet an object built from other sources.
//
// XDP_ENGINE_BPF_OBJECT=FILE loads FILE instead (trying a change to
// bpf/xdp_prog.bpf.c without relinking).
#pragma once

#include <bpf/libbpf.h>

#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <string>

extern "C" {
extern const unsigned char xdp_prog_bpf_start[];
extern const unsigned char xdp_prog_bpf_end[];
}

namespace bpfprog {

inline std::size_t embedded_size() {
    return static_cast<std::size_t>(xdp_prog_bpf_end - xdp_prog_bpf_start);
}

// Opens the program (not loaded yet). `from` says which: "built in" or the
// file named by XDP_ENGINE_BPF_OBJECT. Null with errno set on failure.
inline struct bpf_object* open(std::string& from) {
    if (const char* file = std::getenv("XDP_ENGINE_BPF_OBJECT"); file && *file) {
        from = file;
        return bpf_object__open_file(file, nullptr);
    }
    from = "built in";
    struct bpf_object_open_opts opts{};  // LIBBPF_OPTS warns in C++
    opts.sz = sizeof opts;
    opts.object_name = "xdp_prog";
    return bpf_object__open_mem(xdp_prog_bpf_start, embedded_size(), &opts);
}

}  // namespace bpfprog
