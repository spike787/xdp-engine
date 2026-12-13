// SPDX-License-Identifier: MIT
// syscall_filter.h - a seccomp filter the daemons install once setup is done.
//
// After the privilege drop (privdrop.h, capdrop.h) a daemon only reads logs,
// talks HTTP and SQLite and updates BPF maps. The filter refuses, with
// EPERM, system calls none of that uses but an attacker who got code
// running would reach for: debugging other processes, mounting, kernel
// modules, kexec, namespaces, the clock, raw I/O ports and the like. It
// applies to every thread and to anything the daemon runs later (nft,
// journalctl). A denylist rather than an allowlist: the daemons link
// libbpf, SQLite, OpenSSL and glibc, whose exact system calls vary by
// version and distribution, and a missed one in an allowlist would stop a
// firewall.
//
// Calls from another architecture's ABI (32-bit calls on x86-64, x32) end
// the process: nothing here uses them, and they are a classic way around a
// filter written for the native numbers.
#pragma once

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

namespace syscall_filter {

#if defined(__x86_64__)
inline constexpr unsigned kNativeArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
inline constexpr unsigned kNativeArch = AUDIT_ARCH_AARCH64;
#else
inline constexpr unsigned kNativeArch = 0;  // unknown: no filter
#endif

// The refused calls. #ifdef because not every architecture has every one
// (aarch64 has no iopl, ioperm or uselib).
inline std::vector<int> denied() {
    return {
#ifdef __NR_ptrace
        __NR_ptrace,
#endif
#ifdef __NR_process_vm_readv
        __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
        __NR_process_vm_writev,
#endif
#ifdef __NR_pidfd_getfd
        __NR_pidfd_getfd,
#endif
#ifdef __NR_perf_event_open
        __NR_perf_event_open,
#endif
#ifdef __NR_mount
        __NR_mount,
#endif
#ifdef __NR_umount2
        __NR_umount2,
#endif
#ifdef __NR_pivot_root
        __NR_pivot_root,
#endif
#ifdef __NR_chroot
        __NR_chroot,
#endif
#ifdef __NR_fsopen
        __NR_fsopen,
#endif
#ifdef __NR_fsmount
        __NR_fsmount,
#endif
#ifdef __NR_move_mount
        __NR_move_mount,
#endif
#ifdef __NR_open_tree
        __NR_open_tree,
#endif
#ifdef __NR_mount_setattr
        __NR_mount_setattr,
#endif
#ifdef __NR_unshare
        __NR_unshare,
#endif
#ifdef __NR_setns
        __NR_setns,
#endif
#ifdef __NR_init_module
        __NR_init_module,
#endif
#ifdef __NR_finit_module
        __NR_finit_module,
#endif
#ifdef __NR_delete_module
        __NR_delete_module,
#endif
#ifdef __NR_kexec_load
        __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
        __NR_kexec_file_load,
#endif
#ifdef __NR_reboot
        __NR_reboot,
#endif
#ifdef __NR_swapon
        __NR_swapon,
#endif
#ifdef __NR_swapoff
        __NR_swapoff,
#endif
#ifdef __NR_acct
        __NR_acct,
#endif
#ifdef __NR_settimeofday
        __NR_settimeofday,
#endif
#ifdef __NR_clock_settime
        __NR_clock_settime,
#endif
#ifdef __NR_clock_adjtime
        __NR_clock_adjtime,
#endif
#ifdef __NR_adjtimex
        __NR_adjtimex,
#endif
#ifdef __NR_iopl
        __NR_iopl,
#endif
#ifdef __NR_ioperm
        __NR_ioperm,
#endif
#ifdef __NR_open_by_handle_at
        __NR_open_by_handle_at,
#endif
#ifdef __NR_userfaultfd
        __NR_userfaultfd,
#endif
#ifdef __NR_keyctl
        __NR_keyctl,
#endif
#ifdef __NR_add_key
        __NR_add_key,
#endif
#ifdef __NR_request_key
        __NR_request_key,
#endif
#ifdef __NR_quotactl
        __NR_quotactl,
#endif
#ifdef __NR_uselib
        __NR_uselib,
#endif
#ifdef __NR_syslog
        __NR_syslog,
#endif
#ifdef __NR_vhangup
        __NR_vhangup,
#endif
#ifdef __NR_lookup_dcookie
        __NR_lookup_dcookie,
#endif
    };
}

// Sets no_new_privs (seccomp needs it without CAP_SYS_ADMIN) and installs
// the filter on every thread of the process. Returns "" or what failed.
inline std::string install() {
    if (kNativeArch == 0) return "no system call filter for this architecture";
    const std::vector<int> nrs = denied();

    std::vector<sock_filter> prog;
    auto stmt = [&](unsigned short code, unsigned k) { prog.push_back(BPF_STMT(code, k)); };
    auto jump = [&](unsigned short code, unsigned k, unsigned char jt, unsigned char jf) {
        prog.push_back(BPF_JUMP(code, k, jt, jf));
    };
#ifdef SECCOMP_RET_KILL_PROCESS
    const unsigned kill = SECCOMP_RET_KILL_PROCESS;
#else
    const unsigned kill = SECCOMP_RET_KILL;
#endif

    stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    jump(BPF_JMP | BPF_JEQ | BPF_K, kNativeArch, 1, 0);
    stmt(BPF_RET | BPF_K, kill);
    stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
#if defined(__x86_64__)
    // x32 calls are the native numbers with bit 30 set
    jump(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1);
    stmt(BPF_RET | BPF_K, kill);
#endif
    // One "equal: go to the EPERM return" per call. That return sits right
    // after the ALLOW at the end, so the i-th of n tests jumps n - i over
    // the remaining tests and the ALLOW.
    for (std::size_t i = 0; i < nrs.size(); i++) {
        jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(nrs[i]), static_cast<unsigned char>(nrs.size() - i), 0);
    }
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));

    sock_fprog fprog{static_cast<unsigned short>(prog.size()), prog.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return std::string("PR_SET_NO_NEW_PRIVS: ") + std::strerror(errno);
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &fprog) != 0) {
        return std::string("seccomp: ") + std::strerror(errno);
    }
    return "";
}

}  // namespace syscall_filter
