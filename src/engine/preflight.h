// SPDX-License-Identifier: MIT
// preflight.h - the start-up checks (PASS/WARN/FAIL lines) and the banner.
#pragma once

#include <optional>
#include <ostream>
#include <string>
#include <vector>

#include "options.h"
#include "privdrop.h"

struct PreflightResult {
    bool ok = true;
    std::optional<privdrop::Target> drop_target;  // set when --user was given and is usable
};

// Checks root, kernel, BTF, the interface, the logs, the state folder and
// --user, then waits up to 20 s for bouncer-xdp on this interface. PASS and
// WARN lines go to `diag`, FAIL lines to stderr.
PreflightResult run_preflight(const Options& o, std::ostream& diag);

// How the XDP program is attached to `iface` (native, generic, ...), as
// reported by the kernel.
std::string xdp_attach_mode(const std::string& iface);

void print_banner(const Options& o, const std::vector<std::string>& allow, const std::vector<std::string>& never_block,
                  std::ostream& diag);
