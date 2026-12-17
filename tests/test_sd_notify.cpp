// SPDX-License-Identifier: MIT
// Readiness messages to systemd (sd_notify.h).
#include <gtest/gtest.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <string>

#include "sd_notify.h"

namespace {
// A datagram socket standing in for systemd's; `name` starting with '@'
// is abstract.
int listen_dgram(const std::string& name) {
    const int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    std::memcpy(sa.sun_path, name.data(), name.size());
    if (name[0] == '@') sa.sun_path[0] = '\0';
    if (bind(fd, reinterpret_cast<sockaddr*>(&sa), static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size())) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
std::string receive(int fd) {
    char buf[256]{};
    const ssize_t n = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
    return n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : std::string();
}
}  // namespace

TEST(SdNotify, SendsToThePathSystemdGives) {
    const std::string path = "/tmp/sdnotify_test_" + std::to_string(getpid());
    unlink(path.c_str());
    const int fd = listen_dgram(path);
    ASSERT_GE(fd, 0);
    setenv("NOTIFY_SOCKET", path.c_str(), 1);
    {
        sdnotify::Notifier n;
        EXPECT_TRUE(n.active());
        EXPECT_EQ(std::getenv("NOTIFY_SOCKET"), nullptr);  // not passed on to children
        EXPECT_TRUE(n.send("READY=1"));
        EXPECT_EQ(receive(fd), "READY=1");
    }
    close(fd);
    unlink(path.c_str());
}

TEST(SdNotify, AbstractSocket) {
    const std::string name = "@sdnotify_test_" + std::to_string(getpid());
    const int fd = listen_dgram(name);
    ASSERT_GE(fd, 0);
    setenv("NOTIFY_SOCKET", name.c_str(), 1);
    sdnotify::Notifier n;
    EXPECT_TRUE(n.send("STOPPING=1"));
    EXPECT_EQ(receive(fd), "STOPPING=1");
    close(fd);
}

TEST(SdNotify, OutsideSystemdDoesNothing) {
    unsetenv("NOTIFY_SOCKET");
    sdnotify::Notifier n;
    EXPECT_FALSE(n.active());
    EXPECT_FALSE(n.send("READY=1"));
    setenv("NOTIFY_SOCKET", "relative/path", 1);
    sdnotify::Notifier bad;
    EXPECT_FALSE(bad.active());
    unsetenv("NOTIFY_SOCKET");
}
