// SPDX-License-Identifier: MIT
// sd_notify.h - tells systemd when a Type=notify service is ready.
//
// systemd passes the address of its notification socket in NOTIFY_SOCKET;
// the service sends "READY=1" there once it can do its job, and only then
// does `systemctl start` or `restart` return and the units ordered after
// it start. The protocol is one datagram per message, so this needs no
// libsystemd. Opened before the service switches user, sent later. Outside
// systemd (no NOTIFY_SOCKET) every call does nothing.
#pragma once

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <string>

namespace sdnotify {

class Notifier {
public:
    Notifier() {
        const char* addr = std::getenv("NOTIFY_SOCKET");
        if (!addr || (addr[0] != '/' && addr[0] != '@')) return;
        const std::size_t len = std::strlen(addr);
        sockaddr_un sa{};
        if (len >= sizeof sa.sun_path) return;
        sa.sun_family = AF_UNIX;
        std::memcpy(sa.sun_path, addr, len);
        if (addr[0] == '@') sa.sun_path[0] = '\0';  // abstract socket
        fd_ = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd_ < 0) return;
        if (::connect(fd_, reinterpret_cast<sockaddr*>(&sa),
                      static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + len)) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        ::unsetenv("NOTIFY_SOCKET");  // not for programs this one starts
    }
    ~Notifier() {
        if (fd_ >= 0) ::close(fd_);
    }
    Notifier(const Notifier&) = delete;
    Notifier& operator=(const Notifier&) = delete;

    bool active() const { return fd_ >= 0; }

    // "READY=1", "STOPPING=1", "STATUS=...".
    bool send(const std::string& msg) const {
        return fd_ >= 0 && ::send(fd_, msg.data(), msg.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(msg.size());
    }

private:
    int fd_ = -1;
};

}  // namespace sdnotify
