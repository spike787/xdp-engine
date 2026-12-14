// SPDX-License-Identifier: MIT
// The seccomp filter refuses the listed calls and leaves ordinary work
// (files, threads, child processes, sockets) alone. Each test runs in a
// child process: a filter can't be removed once installed.
#include <gtest/gtest.h>

#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sched.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <string>
#include <thread>

#include "syscall_filter.h"

namespace {

// Exit code of `body` run in a forked child; 100+ means the child died
// from a signal (100 + signal number).
template <typename F>
int in_child(F body) {
    pid_t pid = fork();
    if (pid == 0) _exit(body());
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status)) return 100 + WTERMSIG(status);
    return WEXITSTATUS(status);
}

bool supported() { return syscall_filter::kNativeArch != 0; }

}  // namespace

TEST(SyscallFilter, RefusesDangerousCallsWithEperm) {
    if (!supported()) GTEST_SKIP() << "no filter for this architecture";
    int rc = in_child([] {
        if (!syscall_filter::install().empty()) return 1;
        errno = 0;
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != -1 || errno != EPERM) return 2;
        errno = 0;
        if (unshare(CLONE_NEWUSER) != -1 || errno != EPERM) return 3;
        errno = 0;
        if (mount("none", "/tmp", "tmpfs", 0, nullptr) != -1 || errno != EPERM) return 4;
        errno = 0;
        if (syscall(SYS_init_module, nullptr, 0, "") != -1 || errno != EPERM) return 5;
        errno = 0;
        if (syscall(SYS_kexec_load, 0, 0, nullptr, 0) != -1 || errno != EPERM) return 6;
        return 0;
    });
    EXPECT_EQ(rc, 0);
}

TEST(SyscallFilter, OrdinaryWorkStillRuns) {
    if (!supported()) GTEST_SKIP() << "no filter for this architecture";
    int rc = in_child([] {
        if (!syscall_filter::install().empty()) return 1;
        int fd = open("/proc/self/status", O_RDONLY);
        if (fd < 0) return 2;
        close(fd);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) return 3;
        close(s);
        bool ran = false;
        std::thread([&ran] { ran = true; }).join();
        if (!ran) return 4;
        // A program started after the filter still starts (bouncer-nft runs
        // nft, the engine journalctl), and is filtered too.
        pid_t pid = fork();
        if (pid == 0) {
            execl("/bin/true", "true", static_cast<char*>(nullptr));
            _exit(127);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 5;
        return 0;
    });
    EXPECT_EQ(rc, 0);
}

// Threads that already exist get the filter too (the daemons start some
// before dropping privileges).
TEST(SyscallFilter, AppliesToThreadsStartedBefore) {
    if (!supported()) GTEST_SKIP() << "no filter for this architecture";
    int rc = in_child([] {
        std::atomic<int> step{0};
        int result = -1;
        std::thread t([&] {
            while (step.load() == 0) std::this_thread::yield();
            errno = 0;
            result = (unshare(CLONE_NEWUSER) == -1 && errno == EPERM) ? 0 : 7;
        });
        std::string e = syscall_filter::install();
        step = 1;
        t.join();
        if (!e.empty()) return 1;
        return result;
    });
    EXPECT_EQ(rc, 0);
}

#if defined(__x86_64__)
// A 32-bit call (int 0x80) ends the process: the filter is written for
// x86-64 numbers, so other ABIs are not let through. (SIGSEGV on a kernel
// without 32-bit support, where the call can't happen anyway.)
TEST(SyscallFilter, OtherAbiEndsTheProcess) {
    int rc = in_child([] {
        if (!syscall_filter::install().empty()) return 1;
        long ret;
        // 20 is getpid in the 32-bit table
        asm volatile("int $0x80" : "=a"(ret) : "a"(20) : "memory");
        return 2;
    });
    EXPECT_TRUE(rc == 100 + SIGSYS || rc == 100 + SIGSEGV) << rc;
}
#endif

// Namespaces through clone(), and io_uring, are refused too; clone3() says
// ENOSYS so glibc uses clone() (threads still start: see above).
TEST(SyscallFilter, CloneNamespacesAndIoUringAreRefused) {
    if (!supported()) GTEST_SKIP() << "no filter for this architecture";
    int rc = in_child([] {
        if (!syscall_filter::install().empty()) return 1;
        errno = 0;
        if (syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0) != -1 || errno != EPERM) return 2;
        errno = 0;
        if (syscall(SYS_clone, CLONE_NEWNET | SIGCHLD, 0, 0, 0, 0) != -1 || errno != EPERM) return 3;
#ifdef SYS_clone3
        errno = 0;
        if (syscall(SYS_clone3, nullptr, 0) != -1 || errno != ENOSYS) return 4;
#endif
#ifdef SYS_io_uring_setup
        errno = 0;
        if (syscall(SYS_io_uring_setup, 1, nullptr) != -1 || errno != EPERM) return 5;
#endif
        // a plain fork through clone() still works
        long pid = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) _exit(0);
        if (pid < 0) return 6;
        int status = 0;
        waitpid(static_cast<pid_t>(pid), &status, 0);
        return 0;
    });
    EXPECT_EQ(rc, 0);
}

TEST(SyscallFilter, BpfRefusedWhenNotAllowed) {
    if (!supported()) GTEST_SKIP() << "no filter for this architecture";
    int rc = in_child([] {
        if (!syscall_filter::install(false).empty()) return 1;
        errno = 0;
        if (syscall(SYS_bpf, 0, nullptr, 0) != -1 || errno != EPERM) return 2;
        return 0;
    });
    EXPECT_EQ(rc, 0);
}
