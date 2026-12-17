// SPDX-License-Identifier: MIT
// conn_reset.h - ends a blocked address's open TCP connections at once.
//
// A block drops every new packet from the address, but connections it
// already had would only stall: sshd and nginx keep them until they time
// out, and if the block lapses an attacker's logged-in session carries on.
// The kernel can abort a socket from outside (sock_diag SOCK_DESTROY, what
// `ss -K` uses): the local program gets ECONNABORTED and the peer a reset.
//
// That needs CAP_NET_ADMIN, which the engine should not keep: it parses
// untrusted logs. So a small helper is forked while the engine is still
// root, before any thread starts. It switches to the same service user,
// keeps only CAP_NET_ADMIN, and reads fixed-size lpm_keys from a socket
// pair: it can do nothing but this. It exits when the engine closes its end
// (or dies). The engine never waits for it.
//
// Needs a kernel with CONFIG_INET_DIAG_DESTROY (most distributions); without
// it the helper says so once and the blocks still work.
#pragma once

#include <sys/types.h>

#include <memory>
#include <optional>
#include <string>

#include "common.h"
#include "privdrop.h"

namespace connreset {

struct Result {
    int reset = 0;      // connections aborted
    int failed = 0;     // matched but not aborted
    int error = 0;      // errno of a failure that stopped the whole pass
};

// Aborts every TCP connection of this host whose peer address is in `key`
// (IPv4 and IPv6, including IPv4 peers of IPv6 sockets). Listening sockets
// and TIME_WAIT are left alone. Needs CAP_NET_ADMIN.
Result reset_connections(const lpm_key& key);

class Helper {
public:
    // Forks the helper. Call as root before any other thread exists.
    // `target`: the service user it switches to, if any. nullopt (and a
    // reason in `err`) if it can't start.
    static std::unique_ptr<Helper> start(const std::optional<privdrop::Target>& target, std::string& err);

    ~Helper();
    Helper(const Helper&) = delete;
    Helper& operator=(const Helper&) = delete;

    // Hands `key` to the helper; never blocks. False if it couldn't be
    // handed over (helper gone, or a backlog of thousands).
    bool reset(const lpm_key& key);

private:
    Helper(int fd, pid_t pid) : fd_(fd), pid_(pid) {}
    int fd_;
    pid_t pid_;
};

}  // namespace connreset
