// SPDX-License-Identifier: MIT
#ifndef RULE_ENGINE_H
#define RULE_ENGINE_H

#include <cstdint>
#include <string>
#include <vector>
#include <chrono>
#include <deque>
#include <atomic>
#include <mutex>
#include <memory>
#include <unordered_map>

#include <re2/re2.h>
#include <unordered_set>
#include <yaml-cpp/yaml.h>
#include <nlohmann/json.hpp>
#include "asn_db.h"
#include "event.h"

struct Alert {
    std::string rule;
    std::string src_ip;
    std::string severity;
    std::string mitre;
    std::string action;
    int block_seconds;
    std::string ts_iso;
    int64_t ts_ms = 0;  // event time of the event that fired the rule (Unix ms)
    std::string label;  // from known_ips.txt or blocklist.txt (the enrich step), or "unknown"
    // The account a rule counted per user is about (group_by user); empty
    // otherwise.
    std::string user;
    bool requires_approval = false;
    // Most automatic blocks this rule may cause per minute (rules.yaml
    // max_blocks_per_minute); past it, blocks are skipped and recorded so.
    int max_blocks_per_minute = 20;
    // True when the alert rests only on signals whose source address can
    // be forged (bare SYN/ICMP packets). PlaybookRunner hands these to
    // BanGuard for scoring instead of blocking outright - see ban_guard.h.
    bool spoofable = false;
    // rules.yaml `simulate: true`: the block step only records what it
    // would have blocked.
    bool simulate = false;
    // Which service the rule watches (ssh, web, dns, network; empty for
    // rules on the risk score itself): for the risk score across services.
    std::string service;
    // Break-in watch rules (host_watch.h): what was seen, and the process
    // a kill step stops (pid and its start time, so a reused pid is never
    // killed). Empty / 0 for other rules.
    std::string detail;
    int pid = 0;
    uint64_t pid_start = 0;

    // "from 203.0.113.9", "by local user eve", or "from many sources".
    std::string who() const {
        if (!src_ip.empty()) return "from " + src_ip;
        if (!user.empty()) return "by user " + user;
        return "from many sources";
    }

    nlohmann::json to_json() const {
        return nlohmann::json{
            {"rule", rule},
            {"src_ip", src_ip},
            {"severity", severity},
            {"mitre", mitre},
            {"action", action},
            {"block_seconds", block_seconds},
            {"ts_iso", ts_iso},
            {"ts_ms", ts_ms},
            {"label", label},
            {"requires_approval", requires_approval}
        };
    }
};

struct RuleDef {
    std::string name;
    std::string type = "threshold"; // "threshold" or "sequence"
    std::string match_type; // For threshold
    std::size_t threshold = 1; // For threshold
    std::chrono::seconds window;
    std::string severity;
    std::vector<std::string> mitre;  // ATT&CK technique IDs; one or a list in rules.yaml
    std::string action;
    int block_seconds;
    bool requires_approval = false;
    int max_blocks_per_minute = 20;  // see Alert
    // See Alert::spoofable. Set explicitly with `spoofable:` in rules.yaml,
    // otherwise derived from the event types the rule consumes
    // (is_spoofable_event_type()).
    bool spoofable = false;
    
    // Threshold-rule options:
    //   group_by   what a window is kept per: src_ip (default), user,
    //              target (request path), src_net (the /24 or /48), asn
    //              (the provider, with the provider database on;
    //              list_manager.h) or global (one window for all)
    //   distinct   count different values of src_ip / user / target in the
    //              window instead of events; "query" is what the first
    //              ( ) group of the rule's own query pattern matched
    //   detail_contains / status   only events whose detail contains the
    //              text / whose HTTP status is in the list
    //   cooldown   after an alert, none for the same key for this long
    std::string group_by = "src_ip";
    std::string distinct;
    //   alert_each (with distinct: src_ip)   once a group is over the
    //              threshold, alert on every source counted, one alert
    //              each, and on each new one until the window passes:
    //              each address is blocked, never the whole range
    bool alert_each = false;
    std::string detail_contains;
    std::vector<int> status;
    //   method / path / query   web requests only: the method is one of
    //              these; the decoded path, the raw query match these RE2
    //              patterns (case-insensitive, anywhere unless anchored)
    std::vector<std::string> methods;
    std::string path_regex, query_regex;
    std::shared_ptr<const RE2> path_re, query_re;
    //   unless     RE2 patterns: events whose detail matches one of them
    //              don't count (the PHP mail() function starting a shell
    //              for sendmail is not a webshell)
    std::vector<std::string> unless_regex;
    std::vector<std::shared_ptr<const RE2>> unless_re;
    //   country / not_country   only sources whose network is registered
    //              in one of these countries / in none of them (ISO codes;
    //              the provider database must be on: with it off, or the
    //              country unknown, the event doesn't count)
    std::vector<std::string> countries, not_countries;
    int64_t cooldown_ms = 0;
    //   reset_on   event types that clear this key's count (a successful
    //              login ends a run of a user's typos)
    std::vector<std::string> reset_on;
    //   sum: score   the threshold is on the sum of the events' scores in
    //                the window, not on how many there were
    bool sum_score = false;
    //   skip_static  ignore requests for images, scripts, styles and fonts
    //                (one page view pulls dozens; a broken theme 404s them)
    bool skip_static = false;
    //   ratio_of / min_ratio   fire only if the matching events are at
    //                least this share of all `ratio_of` events from the
    //                same key in the window (404s as a share of requests)
    std::string ratio_of;
    double min_ratio = 0;
    //   simulate   the block step records "would block" instead (try a
    //              rule on live traffic first)
    bool simulate = false;
    //   ignore_domains   skip events whose target is one of these names or
    //                    under one (DNS: services that encode data in
    //                    lookups on purpose, like antivirus hash checks)
    std::vector<std::string> ignore_domains;

    // For sequence rules
    std::vector<std::string> steps;
    
    // For signatures
    std::vector<std::string> patterns;

    // ssh, web, dns or network, from the event types it consumes; empty for
    // rules on the risk score itself (risk_*).
    std::string service;
    // The file it was read from (rules.yaml or a rule pack).
    std::string origin;
};

// The service an event type comes from: ssh_* ssh, http_* web, dns_* dns,
// mail_* mail, app_* app, db_* db; risk_*, local_* and host_* none (""); anything
// else (kernel events) network.
std::string service_of_event_type(const std::string& type);

// Event types produced from a single packet with no handshake, so the
// source address is whatever the sender put in the IP header. Everything
// else (ssh_failed, http_*) comes from a completed TCP connection.
// Every event type the engine can emit (what rules may match).
const std::vector<std::string>& known_event_types();

bool is_spoofable_event_type(const std::string& type);

// `name` is one of `domains` or a subdomain of one ("a.b.example" is under
// "b.example" and "example", not "ample").
bool in_domains(const std::string& name, const std::vector<std::string>& domains);

// A request path for an image, script, stylesheet, font or media file.
bool is_static_asset_path(const std::string& path);

struct Tuning;

class RuleEngine {
public:
    // Upper bound on sources tracked per rule (threshold windows or
    // sequence states). Past it, new sources are not tracked until the
    // sweep frees room, and tracking_overflow() counts the misses: memory
    // stays bounded even under a flood of spoofed addresses.
    static constexpr std::size_t kDefaultMaxTrackedPerRule = 200000;

    // More rules from elsewhere (a rule pack): where they come from (for
    // messages), the list, and the event types their parser makes.
    struct RuleSource {
        std::string origin;
        YAML::Node rules;
        std::vector<std::string> event_types;
    };
    RuleEngine(const std::string& yaml_path, std::size_t max_tracked_per_rule = kDefaultMaxTrackedPerRule,
               const std::vector<RuleSource>& more = {});
    std::vector<Alert> process(const Event& e);

    // Rules see an IPv6 source as its /N (default 64; 128 = each address on
    // its own). Set before processing starts.
    void set_ipv6_prefix(unsigned bits) { ipv6_prefix_ = bits; }
    unsigned ipv6_prefix() const { return ipv6_prefix_; }
    const std::vector<RuleDef>& get_rules() const { return rules_; }
    // The rules file this was read from.
    const std::string& source() const { return source_; }
    // Forgets everything learned from events (windows, counts, sequences,
    // cooldowns), as if freshly loaded. The rules themselves stay.
    void reset_state();

    // After a restart: feeds stored events through the rules whose windows
    // are long enough to matter (an hour or more; not ratio or forgeable
    // rules), so their counts carry on where they were. Alerts are
    // discarded: they fired, or not, before the restart. Returns how many
    // events were used.
    std::size_t warm_up(const std::vector<Event>& events);
    // The event types and how far back warm_up() wants (0: nothing).
    std::vector<std::string> warm_types() const;
    int64_t warm_window_ms() const;
    static bool warmable(const RuleDef& r);

    // engine-cli's changes to the rules (tuning.h); null: none.
    void set_tuning(std::shared_ptr<const Tuning> tuning);
    // The provider database for group_by: asn (nullptr: those rules count
    // nothing). Safe while events are processed.
    void set_providers(std::shared_ptr<const AsnDb> db) {
        std::lock_guard<std::mutex> lock(mutex_);
        providers_ = std::move(db);
    }
    std::shared_ptr<const Tuning> tuning() const;

    // Takes the rules of `fresh` (a newly loaded rules.yaml). A rule that
    // keeps its name and what it counts (type, match_type, group_by,
    // distinct, sum, steps and the event filters) keeps its windows and
    // counts; a new threshold or window applies to them from now. Other
    // rules start empty. Returns how many rules started empty.
    std::size_t adopt_rules(const RuleEngine& fresh);

    // Drop state whose window has passed, as of event time `now_ms`.
    // process() calls this itself periodically; exposed for tests.
    void sweep(int64_t now_ms);
    // Forgets the cooldowns of the rules whose action is block (only rule
    // `name`, if given). An alert made while the engine only detected, or
    // the rule was simulated, blocked nothing; its cooldown mustn't keep the
    // same attacker unblocked once blocking is on. Returns the rules whose
    // cooldowns were dropped.
    std::vector<std::string> forget_block_cooldowns(const std::string& name = "");
    std::size_t tracked_sources();
    uint64_t tracking_overflow() const { return overflow_.load(std::memory_order_relaxed); }

private:
    std::string source_;
    std::vector<RuleDef> rules_;
    std::size_t max_tracked_;
    // All times are event-time Unix milliseconds (Event::event_time_ms, or
    // the wall clock when an event has none), so windows mean the same thing
    // live and in replay.
    // rule_name -> (ip -> sorted event times inside the window). A vector,
    // not a deque: thresholds are small, and an empty-ish deque costs ~600 B.
    std::unordered_map<std::string, std::unordered_map<std::string, std::vector<int64_t>>> windows_;
    // distinct rules: rule -> key -> value -> last seen
    std::unordered_map<std::string, std::unordered_map<std::string, std::unordered_map<std::string, int64_t>>> distinct_;
    // `sum: score` rules: rule -> key -> (time, score), sorted by time
    std::unordered_map<std::string, std::unordered_map<std::string, std::vector<std::pair<int64_t, int>>>> scored_;
    // rule -> key -> times of `ratio_of` events (the denominator)
    std::unordered_map<std::string, std::unordered_map<std::string, std::vector<int64_t>>> totals_;
    // rule -> key -> no alerts before this time
    std::unordered_map<std::string, std::unordered_map<std::string, int64_t>> cooldowns_;
    // alert_each rules: rule -> group over the threshold -> until when, and
    // the sources already alerted on
    struct Flagged {
        int64_t until = 0;
        std::unordered_set<std::string> alerted;
    };
    std::unordered_map<std::string, std::unordered_map<std::string, Flagged>> flagged_;

    struct SeqState {
        std::size_t next_step_idx = 0;
        int64_t start_ms = 0;
    };
    // rule_name -> (ip -> SeqState); an entry exists only once step 0 matched
    std::unordered_map<std::string, std::unordered_map<std::string, SeqState>> seq_states_;

    bool warming_ = false;         // inside warm_up(): only warmable rules run
    std::shared_ptr<const Tuning> tuning_;
    int64_t watermark_ms_ = 0;     // latest event time seen
    int64_t last_sweep_ms_ = 0;
    uint64_t since_sweep_ = 0;
    std::atomic<uint64_t> overflow_{0};  // read without the lock by the metrics thread

    unsigned ipv6_prefix_ = 64;
    std::string field_of(const Event& e, const std::string& name) const;
    std::shared_ptr<const AsnDb> providers_;
    Alert make_alert(const RuleDef& rule, const Event& e, int64_t t) const;
    bool ratio_ok(const RuleDef& rule, const std::string& key, std::size_t matched, int64_t t) const;
    void sweep_locked(int64_t now_ms);

    // process() is called concurrently from the SSH-watcher, HTTP-watcher,
    // and XDP ring-buffer-poller threads (see event_sink.cpp); one
    // mutex guards all mutable state. rules_ is only written in the
    // constructor, before any of those threads start.
    mutable std::mutex mutex_;
};

#endif // RULE_ENGINE_H
