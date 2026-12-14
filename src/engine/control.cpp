// SPDX-License-Identifier: MIT
#include "control.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <iostream>

#include "engine_log.h"
#include "privdrop.h"

int open_control_socket(gid_t& allowed_gid, std::string& note) {
    const char* const kControlSocket = control_socket_path();
    allowed_gid = static_cast<gid_t>(-1);
    unlink(kControlSocket);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        note = std::string("socket: ") + std::strerror(errno);
        return -1;
    }
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, kControlSocket, sizeof(addr.sun_path) - 1);
    // Owner-only from the start, so there's no moment with looser
    // permissions before the chown/chmod below.
    mode_t old_umask = umask(077);
    int rc = bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    umask(old_umask);
    if (rc != 0 || listen(fd, 5) != 0) {
        note = std::string("bind ") + kControlSocket + ": " + std::strerror(errno);
        close(fd);
        return -1;
    }
    if (auto gid = privdrop::group_id(kControlGroup)) {
        if (chown(kControlSocket, 0, *gid) == 0 && chmod(kControlSocket, 0660) == 0) {
            allowed_gid = *gid;
            note = std::string(kControlSocket) + " (root and group " + kControlGroup + ")";
            return fd;
        }
    }
    chmod(kControlSocket, 0600);
    note = std::string(kControlSocket) + " (root only; create group " + kControlGroup +
           " to use engine-cli without sudo)";
    return fd;
}

bool control_peer_allowed(int client_fd, gid_t allowed_gid) {
    struct ucred cred{};
    socklen_t len = sizeof cred;
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return false;
    // Root, or a member of the admin group. Not the engine's own user: the
    // service users must not be able to command the firewall.
    if (cred.uid == 0) return true;
    if (allowed_gid == static_cast<gid_t>(-1)) return false;
    if (cred.gid == allowed_gid) return true;
    gid_t groups[256];
    socklen_t glen = sizeof groups;
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERGROUPS, groups, &glen) != 0) return false;
    for (socklen_t i = 0; i < glen / sizeof(gid_t); ++i) {
        if (groups[i] == allowed_gid) return true;
    }
    return false;
}

ReadStatus read_command(int fd, std::string& out, int timeout_ms) {
    out.clear();
    char buf[512];
    for (;;) {
        struct pollfd p{fd, POLLIN, 0};
        const int r = poll(&p, 1, timeout_ms);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return out.empty() ? ReadStatus::Timeout : ReadStatus::Ok;
        const ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;  // end of input (or an error): use what arrived
        out.append(buf, static_cast<std::size_t>(n));
        if (const auto nl = out.find('\n'); nl != std::string::npos) {
            out.resize(nl);
            break;
        }
        if (out.size() > kMaxCommandBytes) return ReadStatus::TooLong;
    }
    if (out.size() > kMaxCommandBytes) return ReadStatus::TooLong;
    out.erase(out.find_last_not_of(" \t\r") + 1);
    return out.empty() ? ReadStatus::Empty : ReadStatus::Ok;
}

bool write_all(int fd, const std::string& data) {
    std::size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = send(fd, data.data() + done, data.size() - done, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<std::size_t>(n);
    }
    return true;
}

ControlServer::ControlServer(int listen_fd, gid_t allowed_gid, CommandHandler& commands)
    : fd_(listen_fd), allowed_gid_(allowed_gid), commands_(commands) {
    thread_ = std::jthread{[this](std::stop_token st) { run(st); }};
}

void ControlServer::run(std::stop_token st) {
    if (fd_ < 0) return;
    // accept() wakes at least once a second, so a stop request is noticed.
    struct timeval tv{1, 0};
    setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    while (!st.stop_requested()) {
        int client_fd = accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (client_fd < 0) continue;
        if (control_peer_allowed(client_fd, allowed_gid_)) {
            std::string req;
            switch (read_command(client_fd, req)) {
                case ReadStatus::Ok: {
                    bool peer_gone = false;
                    commands_.handle(req, [client_fd, &peer_gone](const std::string& msg) {
                        if (!peer_gone) peer_gone = !write_all(client_fd, msg + "\n");
                    });
                    break;
                }
                case ReadStatus::TooLong:
                    write_all(client_fd, "error: command longer than " + std::to_string(kMaxCommandBytes) + " bytes\n");
                    break;
                case ReadStatus::Empty:
                case ReadStatus::Timeout:
                    break;
            }
        } else {
            write_all(client_fd, "error: not allowed (needs root or group xdp-engine)\n");
        }
        close(client_fd);
    }
    close(fd_);
    // Fails harmlessly once running as the service user: /run is root's.
    // The next start removes the stale file before binding.
    unlink(control_socket_path());
}

void run_until_stopped(CommandHandler& commands, const std::atomic<bool>& running) {
    std::string line;
    if (isatty(STDIN_FILENO)) {
        while (running && std::getline(std::cin, line)) {
            auto next = commands.handle(line, [](const std::string& msg) { log_info(msg); },
                                        CommandHandler::From::Console);
            if (next == CommandHandler::Next::CloseConsole) break;
        }
    }
    if (running) {
        log_info("running without a console, control via engine-cli");
        while (running) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}
