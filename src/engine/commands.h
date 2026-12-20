// SPDX-License-Identifier: MIT
// commands.h - the commands engine-cli sends (and that can be typed into the
// engine's own terminal): mode, block, unblock, allow, unallow, list, stats,
// alerts, why, export, approve, deny, quit, lists, providers.
//
// Keeping the operator in: a manual block of a protected address (this
// host, its gateway or resolvers, a logged-in session, an address that
// just logged in over SSH) needs "force"; `mode enforce trial [MINUTES]`
// enforces for a while and, unless confirmed with `mode enforce`, goes
// back to detect mode and lifts the automatic blocks made meanwhile;
// `unblock all` lifts every block at once.
#pragma once

#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <string>

#include "blocklist.h"
#include "list_manager.h"
#include "playbook_runner.h"
#include "risk.h"
#include "rule_engine.h"
#include "tuning.h"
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

    // What `inputs` prints: each log being read and whether it works.
    void set_inputs(std::function<std::string()> inputs) { inputs_ = std::move(inputs); }
    // `filter`: the port filter's mode and what it dropped (xdp_maps.h).
    void set_filter_status(std::function<std::string()> f) { filter_status_ = std::move(f); }
    // The risk score across services, for `risk` and `why`.
    void set_risk(const RiskBook* risk) { risk_ = risk; }
    // The blocklists and provider database, for `lists`, `providers`, `why`.
    void set_lists(const ListManager* lists) { lists_ = lists; }
    // The rules `rules`, `rule`, `ignore` act on, and where their changes
    // are kept (tuning.h; empty: not kept, so refused).
    void set_tuning(RuleEngine* rules, std::string file) {
        rules_ = rules;
        tuning_file_ = std::move(file);
    }

    // Call about once a second: ends an unconfirmed trial of enforce mode
    // once its time is up. Messages go to `log`.
    void tick(const Reply& log, std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

    // Seconds left in a trial of enforce mode; nullopt when none runs.
    std::optional<long long> trial_seconds_left(std::chrono::steady_clock::time_point now =
                                                    std::chrono::steady_clock::now());

private:
    void set_mode(bool enforce, const Reply& out);
    void mode_command(const std::string& arg, const std::string& arg2, const std::string& arg3, const Reply& out);
    void why(const std::string& addr, const Reply& out);
    void risk(const std::string& addr, const Reply& out);
    void providers(const std::string& days, const Reply& out);
    void list_rules(const Reply& out);
    void rule_command(const std::string& verb, const std::string& name, const Reply& out);
    void ignore_command(const std::string& line, const Reply& out);
    void list_ignores(const Reply& out);
    void unignore(const std::string& id, const Reply& out);
    // Applies a change to a copy of the tuning, saves it and puts it in use;
    // false (with the reason sent to `out`) if it couldn't be saved.
    bool change_tuning(const std::function<void(Tuning&)>& change, const Reply& out);
    void unblock_all(const Reply& out);
    void export_csv(const std::string& type, const std::string& prefix_arg, const Reply& out);

    Storage& storage_;
    BlockList& blocklist_;
    PlaybookRunner& runner_;
    std::atomic<bool>& enforce_mode_;
    std::atomic<bool>& running_;
    std::function<int()> syn_limit_;
    std::string export_dir_;
    const ListManager* lists_ = nullptr;
    const RiskBook* risk_ = nullptr;
    RuleEngine* rules_ = nullptr;
    std::string tuning_file_;
    std::mutex tuning_mutex_;
    std::function<std::string()> reload_;
    std::function<std::string()> inputs_;
    std::function<std::string()> filter_status_;
    std::mutex trial_mutex_;
    bool trial_ = false;
    std::chrono::steady_clock::time_point trial_start_{}, trial_end_{};
};
