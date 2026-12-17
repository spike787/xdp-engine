// SPDX-License-Identifier: MIT
// Ending a blocked address's open connections (conn_reset.h). Needs root
// (CAP_NET_ADMIN) and a kernel with CONFIG_INET_DIAG_DESTROY.
#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>

#include "addr_prefix.h"
#include "conn_reset.h"

namespace {
struct Fd {
    int fd = -1;
    explicit Fd(int f = -1) : fd(f) {}
    ~Fd() {
        if (fd >= 0) close(fd);
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};

// A listener on 127.0.0.1 (dual-stack [::] when `v6`), any port.
int listener(bool v6, int& port) {
    const int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1, zero = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (v6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
        sockaddr_in6 a{};
        a.sin6_family = AF_INET6;
        a.sin6_addr = in6addr_any;
        bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
    } else {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
    }
    listen(fd, 8);
    sockaddr_storage s{};
    socklen_t len = sizeof s;
    getsockname(fd, reinterpret_cast<sockaddr*>(&s), &len);
    port = ntohs(v6 ? reinterpret_cast<sockaddr_in6*>(&s)->sin6_port : reinterpret_cast<sockaddr_in*>(&s)->sin_port);
    return fd;
}

// A client from `from` (a 127.x address) to 127.0.0.1:port.
int client(const char* from, int port) {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in src{}, dst{};
    src.sin_family = dst.sin_family = AF_INET;
    inet_pton(AF_INET, from, &src.sin_addr);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(static_cast<uint16_t>(port));
    bind(fd, reinterpret_cast<sockaddr*>(&src), sizeof src);
    if (connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

// The error a read on `fd` gets within `ms`, 0 if it is still open.
int read_error(int fd, int ms) {
    pollfd p{fd, POLLIN, 0};
    if (poll(&p, 1, ms) <= 0) return 0;
    char c;
    const ssize_t n = recv(fd, &c, 1, MSG_DONTWAIT);
    if (n < 0) return errno;
    return n == 0 ? -1 : 0;  // -1: closed in an orderly way
}

bool still_talks(int a, int b) {
    if (send(a, "x", 1, MSG_NOSIGNAL) != 1) return false;
    char c = 0;
    pollfd p{b, POLLIN, 0};
    return poll(&p, 1, 1000) == 1 && recv(b, &c, 1, 0) == 1 && c == 'x';
}

bool can_run(std::string& why) {
    if (geteuid() != 0) {
        why = "needs root";
        return false;
    }
    const connreset::Result r = connreset::reset_connections(*addrpfx::parse("192.0.2.123"));
    if (r.error != 0) {
        why = std::string("cannot use sock_diag here: ") + std::strerror(r.error);
        return false;
    }
    return true;
}
}  // namespace

TEST(ConnReset, ResetsOnlyTheBlockedPeer) {
    std::string why;
    if (!can_run(why)) GTEST_SKIP() << why;
    for (bool v6 : {false, true}) {  // v6: an IPv4 peer of a dual-stack socket
        SCOPED_TRACE(v6 ? "dual-stack listener" : "IPv4 listener");
        if (v6) {
            const int probe = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (probe < 0) continue;  // no IPv6 on this machine
            close(probe);
        }
        int port = 0;
        Fd l(listener(v6, port));
        Fd bad(client("127.0.0.2", port)), good(client("127.0.0.3", port));
        ASSERT_GE(bad.fd, 0);
        ASSERT_GE(good.fd, 0);
        Fd bad_srv(accept4(l.fd, nullptr, nullptr, SOCK_CLOEXEC)), good_srv(accept4(l.fd, nullptr, nullptr, SOCK_CLOEXEC));
        ASSERT_TRUE(still_talks(bad.fd, bad_srv.fd));

        const connreset::Result r = connreset::reset_connections(*addrpfx::parse("127.0.0.2"));
        EXPECT_EQ(r.error, 0);
        EXPECT_EQ(r.reset, 1);  // the server's end; the client's own peer is 127.0.0.1
        EXPECT_EQ(read_error(bad_srv.fd, 1000), ECONNABORTED);
        EXPECT_EQ(read_error(bad.fd, 1000), ECONNRESET);
        EXPECT_TRUE(still_talks(good.fd, good_srv.fd));
        EXPECT_TRUE(still_talks(good_srv.fd, good.fd));
    }
}

TEST(ConnReset, ARangeAndTheHelper) {
    std::string why;
    if (!can_run(why)) GTEST_SKIP() << why;
    std::string err;
    auto helper = connreset::Helper::start(std::nullopt, err);
    ASSERT_TRUE(helper) << err;
    int port = 0;
    Fd l(listener(false, port));
    Fd a(client("127.0.9.2", port)), b(client("127.0.9.3", port)), c(client("127.0.10.2", port));
    Fd as(accept4(l.fd, nullptr, nullptr, SOCK_CLOEXEC)), bs(accept4(l.fd, nullptr, nullptr, SOCK_CLOEXEC)),
        cs(accept4(l.fd, nullptr, nullptr, SOCK_CLOEXEC));
    ASSERT_TRUE(helper->reset(*addrpfx::parse("127.0.9.0/24")));
    EXPECT_EQ(read_error(as.fd, 2000), ECONNABORTED);
    EXPECT_EQ(read_error(bs.fd, 2000), ECONNABORTED);
    EXPECT_TRUE(still_talks(c.fd, cs.fd));
    helper.reset();  // closes its socket: the helper exits and is waited for
}
