// SPDX-License-Identifier: MIT
#ifndef PLAYBOOK_RUNNER_H
#define PLAYBOOK_RUNNER_H

#include <string>
#include <vector>

#include <yaml-cpp/yaml.h>
#include <unordered_map>
#include <functional>
#include <mutex>
#include <deque>
#include <chrono>
#include "rule_engine.h"
#include "scope.h"
#include "storage.h"
#include "ban_guard.h"

// What a block step blocks (playbooks.yaml), when not every port:
//   ports: service          the ports of the service attacked (service_ports.h)
//   ports: [tcp/22, ...]    these ports (at most 8)
//   throttle: 20            no block: at most 20 packets a second (to those
//                           ports, or to every port)
struct BlockScope {
    bool service = false;
    std::vector<scope::Port> ports;
    int rate = 0;
};

class PlaybookRunner {
public:
    using BlockCallback = std::function<int(const std::string& ip, const std::string& rule, int seconds)>;
    using RecordCallback = std::function<void(const ActionRecord&)>;
    using NotifyCallback = std::function<void(const Alert&)>;
    using OffenseCallback = std::function<int(const std::string& ip)>;
    using RecordOffenseCallback = std::function<void(const std::string& ip)>;
    // A playbook's kill step (break-in watch): stops the process the alert
    // names; returns what happened ("killed 4242", "would kill ...",
    // "refused: ..."). Unset: the step is skipped.
    using KillCallback = std::function<std::string(const Alert&)>;
    // A block step with a BlockScope: 0 done (`what` says what is in force),
    // 1 skipped (detect mode, allowlisted), -1 failed, 2 not possible here
    // (`what` says why). Unset: such steps block every port.
    using ScopedBlockCallback = std::function<int(const std::string& ip, const Alert& alert, int seconds,
                                                  const BlockScope& scope, std::string& what)>;

    PlaybookRunner(const std::string& yaml_path, const std::string& known_ips_path,
                   const std::string& blocklist_path,
                   BlockCallback block_cb, RecordCallback record_cb, NotifyCallback notify_cb,
                   OffenseCallback off_cb, RecordOffenseCallback rec_off_cb,
                   // More playbooks (rule packs): where from, and the map.
                   const std::vector<std::pair<std::string, YAML::Node>>& more = {});

    void execute(Alert& alert);
    // Lets these rules' playbooks run again at once for every source (after
    // blocking was switched on; see RuleEngine::forget_block_cooldowns).
    void forget_runs(const std::vector<std::string>& rules);
    // Which downloaded blocklist an address is on ("" if none): the enrich
    // step labels it in_public_blocklist, like blocklist.txt.
    void set_listed(std::function<std::string(const std::string&)> cb) {
        std::lock_guard<std::mutex> lock(exec_mutex_);
        listed_cb_ = std::move(cb);
    }
    void set_kill(KillCallback cb) {
        std::lock_guard<std::mutex> lock(exec_mutex_);
        kill_cb_ = std::move(cb);
    }
    void set_scoped_block(ScopedBlockCallback cb) {
        std::lock_guard<std::mutex> lock(exec_mutex_);
        scoped_block_cb_ = std::move(cb);
    }
    // The block step's scope for `rule`, if it has one.
    const BlockScope* scope_of(const std::string& rule) const {
        auto it = scopes_.find(rule);
        return it == scopes_.end() ? nullptr : &it->second;
    }
    void approve(int id);
    void deny(int id);
    void check_expiries();

    // Never-block list, spoofable-signal scoring and per-/24 cap applied to
    // every automatic block (ban_guard.h). Populate never-block entries
    // before any thread calls execute().
    BanGuard& ban_guard() { return guard_; }
    // Adds a never-block entry while alerts may be running (the guard is
    // used under exec_mutex_). True if it wasn't there already.
    bool add_never_block(const std::string& text);
    // Trusts an address that just logged in (login_trust.h) for
    // `for_how_long`; safe while alerts run.
    void trust(const std::string& addr, std::chrono::seconds for_how_long);
    // Why automatic blocks skip `text`, "" if nothing protects it.
    std::string protection(const std::string& text);

    // rule name -> steps, as loaded (for the config cross-check).
    // Takes the playbooks, escalation ladders and address labels of
    // `fresh` (newly loaded files). Pending approvals, cooldowns, block
    // counts and BanGuard's scores carry on.
    void adopt_config(const PlaybookRunner& fresh);
    const std::unordered_map<std::string, std::vector<std::string>>& playbooks() const { return playbooks_; }

    // Block length for this alert at this offense count. With no explicit
    // `ladder:` in the playbook, the ladder is the rule's block_seconds
    // times 1, 6 and 144 (600 s gives the old 10 min / 1 h / 24 h).
    int ladder_seconds(const Alert& alert, int offense_count) const;
    static constexpr int kLadderMultipliers[3] = {1, 6, 144};

private:
    struct Pending {
        Alert alert;
        std::chrono::steady_clock::time_point expiry;
    };

    std::unordered_map<std::string, std::vector<std::string>> playbooks_;
    KillCallback kill_cb_;
    ScopedBlockCallback scoped_block_cb_;
    std::unordered_map<std::string, BlockScope> scopes_;
    // Blocks with the step's scope when it has one. 0 done, 1 skipped, -1
    // failed, 2 not possible; `what` is what to record ("" = "block").
    int do_block(const std::string& target, const Alert& alert, int seconds, std::string& what);
    std::function<std::string(const std::string&)> listed_cb_;
    std::unordered_map<std::string, std::vector<int>> ladders_;
    std::unordered_map<std::string, std::string> known_ips_;
    std::vector<std::pair<lpm_key, std::string>> known_ranges_;
    void add_known(const std::string& text, const std::string& label);
    std::string label_for(const std::string& src) const;
    BlockCallback block_cb_;
    RecordCallback record_cb_;
    NotifyCallback notify_cb_;
    OffenseCallback offense_cb_;
    RecordOffenseCallback record_offense_cb_;
    
    // Safety state
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> last_run_;
    // Handshake-backed blocks in the last minute, per rule, for each rule's
    // max_blocks_per_minute. Per rule so that one noisy rule can't use up
    // the budget of another. Spoofable blocks have their own budget inside
    // guard_.
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> recent_blocks_;
    BanGuard guard_;

    // execute() is called concurrently from the SSH-watcher, HTTP-watcher,
    // and XDP ring-buffer-poller threads (see event_sink.cpp), and it
    // reads/writes last_run_ and recent_blocks_ with no synchronization of
    // its own. This guards the whole body of execute() - it is distinct
    // from approval_mutex_ (which only protects pending_approvals_, and is
    // also taken from approve()/deny()/check_expiries(), none of which call
    // back into execute(), so there is no lock-ordering cycle between them).
    std::mutex exec_mutex_;

    // Approval state
    std::mutex approval_mutex_;
    std::unordered_map<int, Pending> pending_approvals_;
    int next_approval_id_ = 1;
};

#endif // PLAYBOOK_RUNNER_H
