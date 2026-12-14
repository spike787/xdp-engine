// SPDX-License-Identifier: MIT
// commands.h - the commands engine-cli sends (and that can be typed into the
// engine's own terminal): mode, block, unblock, allow, unallow, list, stats,
// alerts, export, approve, deny, quit.
#pragma once

#include <atomic>
#include <functional>
#include <string>

#include "blocklist.h"
#include "playbook_runner.h"
#include "storage.h"

class CommandHandler {
public:
    using Reply = std::function<void(const std::string&)>;

    // `syn_limit` reports the kernel SYN limit for the metrics row written
    // on a mode change. `running` is cleared by `shutdown`. `export` writes into
    // `export_dir` unless given an absolute path.
    CommandHandler(Storage& storage, BlockList& blocklist, PlaybookRunner& runner, std::atomic<bool>& enforce_mode,
                   std::atomic<bool>& running, std::function<int()> syn_limit, std::string export_dir)
        : storage_(storage),
          blocklist_(blocklist),
          runner_(runner),
          enforce_mode_(enforce_mode),
          running_(running),
          syn_limit_(std::move(syn_limit)),
          export_dir_(std::move(export_dir)) {}

    // Where a command came from: the terminal the engine runs in, or
    // engine-cli over the control socket.
    enum class From { Socket, Console };
    // What the console should do next.
    enum class Next { Continue, CloseConsole };

    // One command line; each reply line goes to `out`.
    Next handle(const std::string& line, const Reply& out, From from = From::Socket);

    // What `reload` runs: re-reads the settings, returns what happened.
    void set_reload(std::function<std::string()> reload) { reload_ = std::move(reload); }

private:
    void set_mode(bool enforce, const Reply& out);
    void export_csv(const std::string& type, const std::string& prefix_arg, const Reply& out);

    Storage& storage_;
    BlockList& blocklist_;
    PlaybookRunner& runner_;
    std::atomic<bool>& enforce_mode_;
    std::atomic<bool>& running_;
    std::function<int()> syn_limit_;
    std::string export_dir_;
    std::function<std::string()> reload_;
};
