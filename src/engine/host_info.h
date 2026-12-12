// SPDX-License-Identifier: MIT
// host_info.h - facts about this host the engine needs at start-up: its own
// addresses and gateways (allow-listed), the addresses automatic blocks must
// never hit, and whether a process is running.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "privdrop.h"

std::string ip_to_string(std::uint32_t ip_net);

// The interface's own addresses, both families (link-local included:
// neighbours talk to us from and to those too).
void add_iface_ips(std::vector<std::string>& allow, const std::string& ifname);

// Default-route next hops, both families.
void add_gateway_ips(std::vector<std::string>& allow);

// Addresses a spoofed packet would most like to get blocked, beyond the
// allowlist: DNS resolvers, the remote ends of logged-in sessions, and the
// SSH connection the engine was started from.
std::vector<std::string> discover_never_block();

// Canonical form, first occurrence kept (127.0.0.1 listed twice, say).
void dedupe_addresses(std::vector<std::string>& v);

// Is a process with this name (as in /proc/<pid>/comm) running?
bool check_process(const std::string& name);

// Can `t` create files in the directory holding `path`? SQLite needs that
// for its -wal and -shm files, not just write access to the database.
bool dir_writable_by(const std::string& path, const privdrop::Target& t);
