// SPDX-License-Identifier: MIT
// control.h - how commands reach the engine: the UNIX socket engine-cli
// connects to, and the engine's own terminal when it runs in one.
#pragma once

#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <string>
#include <thread>

#include "commands.h"

// Root can always use the socket; so can members of the group, when it
// exists (install.sh creates it and adds the installing user), which is what
// lets engine-cli work without sudo.
// XDP_ENGINE_SOCKET moves it, so a second engine (make demo) doesn't take
// over the installed one's socket; engine-cli reads the same variable.
constexpr const char* kDefaultControlSocket = "/run/xdp_engine.sock";
inline const char* control_socket_path() {
    const char* p = std::getenv("XDP_ENGINE_SOCKET");
    return (p && *p) ? p : kDefaultControlSocket;
}
constexpr const char* kControlGroup = "xdp-engine";

// Creates and binds the socket. Done before the engine gives up root, since
// /run is root's to write. Returns the listening fd (or -1, with the reason
// in `note`) and the group allowed in (or -1 for root only).
int open_control_socket(gid_t& allowed_gid, std::string& note);

// Defence in depth on top of the socket file's permissions: the peer must be
// root, the engine's own user, or in the allowed group.
bool control_peer_allowed(int client_fd, gid_t allowed_gid);

// One command per connection: engine-cli sends a line ending in a newline
// (or closes its side). At most kMaxCommandBytes.
constexpr std::size_t kMaxCommandBytes = 4096;

enum class ReadStatus { Ok, Empty, TooLong, Timeout };

// Reads one command from a connected socket into `out` (without the
// newline). Stops at a newline, end of input, or `timeout_ms` without new
// data; what arrived before a timeout still counts.
ReadStatus read_command(int fd, std::string& out, int timeout_ms = 2000);

// Writes all of `data`, retrying short writes. False if the peer went away.
bool write_all(int fd, const std::string& data);

// Answers engine-cli on its own thread: one command per connection.
class ControlServer {
public:
    ControlServer(int listen_fd, gid_t allowed_gid, CommandHandler& commands);

private:
    void run(std::stop_token st);
    int fd_;
    gid_t allowed_gid_;
    CommandHandler& commands_;
    std::jthread thread_;
};

// Reads commands typed into the engine's terminal, if it has one, then waits
// until `running` is cleared (quit, SIGINT, SIGTERM).
void run_until_stopped(CommandHandler& commands, const std::atomic<bool>& running);
