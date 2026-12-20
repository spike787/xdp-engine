// SPDX-License-Identifier: MIT
#ifndef STORAGE_H
#define STORAGE_H

#include <map>
#include <string>
#include <vector>
#include <sqlite3.h>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <variant>
#include <nlohmann/json.hpp>
#include "event.h"
#include "rule_engine.h"
#include "prometheus_metrics.h"

struct SqliteDeleter {
    void operator()(sqlite3* db) const noexcept {
        if (db) sqlite3_close(db);
    }
};
struct StmtDeleter {
    void operator()(sqlite3_stmt* stmt) const noexcept {
        if (stmt) sqlite3_finalize(stmt);
    }
};
using DbPtr = std::unique_ptr<sqlite3, SqliteDeleter>;
using StmtPtr = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

struct ActionRecord {
    std::string ts_iso;
    std::string src_ip;
    std::string action;
    std::string reason;
};

// A single enforcement decision, as served to bouncers via the Local API
// and persisted so the decision survives an agent restart.
struct Decision {
    std::string ip;
    std::string action;        // "block" (only value for now; "unblock" is logged but not served)
    std::string reason;
    std::string rule;
    long long expires_at_unix; // 0 = never expires
    int ttl_seconds;
    std::string host;          // the host whose engine decided it (every bouncer enforces every decision)
};

// A port block or a slow-down (scope.h): an address or range blocked only
// on some ports, or let through at most `rate` packets a second. Kept
// apart from Decision: older bouncers know nothing of these and must not
// take them for full blocks. Latest row per address wins.
struct ScopedDecision {
    std::string ip;
    std::string action;        // "block_ports", "throttle" or "unscope"
    std::string ports;         // "tcp/22,tcp/2222"; "" with throttle = every port
    int rate = 0;              // throttle: packets per second
    std::string reason;
    std::string rule;
    long long expires_at_unix = 0;  // 0 = never expires
    int ttl_seconds = 0;
    std::string host;
};

// Retention for the history tables. Rows are pruned by
// their integer ts_ms column, which is indexed; decisions that are still
// being enforced are never pruned, whatever their age.
struct RetentionPolicy {
    int64_t events_ms = 24LL * 3600 * 1000;
    int64_t alerts_ms = 7LL * 24 * 3600 * 1000;
    int64_t actions_ms = 7LL * 24 * 3600 * 1000;
    int64_t decisions_ms = 7LL * 24 * 3600 * 1000;
    // The history (events, then alerts and actions, oldest first) is cut
    // back when the data in the file passes this, whatever its age.
    // Decisions are never removed for size.
    int64_t max_bytes = 1024LL * 1024 * 1024;
    // Below this much free space on the database's file system, events and
    // alerts are no longer stored (counted in skipped_rows()); decisions and
    // actions still are, so blocking keeps working.
    int64_t min_free_bytes = 256LL * 1024 * 1024;
    // How long a block is remembered for the escalation ladder (a repeat
    // offender gets a longer block), and how long an address's risk is kept.
    int64_t offenders_ms = 30LL * 24 * 3600 * 1000;
};

// One address's risk across services (engine/risk.h), as stored.
struct RiskRow {
    std::string ip;
    double score = 0;          // as of updated_ms; it halves every week
    int64_t updated_ms = 0;
    int64_t ssh_ms = 0, web_ms = 0, dns_ms = 0, net_ms = 0;  // last alert per service
    int64_t mail_ms = 0, app_ms = 0, db_ms = 0;               // (rule packs)
    int64_t cross_ms = 0;      // last risk_cross_service event
    int alerts = 0;
    std::string last_rule;
};

struct ExportPage {
    int64_t rows = 0;
    int64_t last_id = 0;  // id of the last row, 0 if none
};

class Storage {
public:
    static constexpr int kSchemaVersion = 8;
    static constexpr std::size_t kDefaultQueueLimit = 100000;

    // Opens (creating if needed) and brings the schema up to date. Events
    // and alerts are recorded under this machine's host name.
    explicit Storage(const std::string& db_path, std::size_t queue_limit = kDefaultQueueLimit);

    // Read-only, for local-api: never creates the file or touches the
    // schema. Throws if the database is missing or the engine hasn't set it
    // up yet, so local-api never serves an empty block list by mistake.
    struct ReadOnly {};
    Storage(const std::string& db_path, ReadOnly);
    ~Storage();
    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    // Events, alerts and actions are queued and written by a background
    // thread in batched transactions, so the detection path never waits on
    // disk. If the queue is full the row is dropped and counted (see
    // dropped_rows()) rather than blocking detection.
    void insert_event(const Event& e);
    // Stored events of these types since `since_ms`, oldest first, at most
    // `limit` (the newest kept): what the rules had seen before a restart.
    std::vector<Event> recent_events(int64_t since_ms, const std::vector<std::string>& types, std::size_t limit);
    // Risk rows updated since `since_ms`, highest score first, at most
    // `limit`; and one row written (insert or replace).
    std::vector<RiskRow> load_risk(int64_t since_ms, std::size_t limit);
    void save_risk(const RiskRow& r);

    // --- Blocklists (lists.h) ---
    // Replaces every list entry with these (list name -> canonical ranges)
    // in one transaction and moves the version on, so bouncers fetch them
    // again. An empty map clears them (detect mode). False if not written.
    bool replace_list_entries(const std::map<std::string, std::vector<std::string>>& lists);
    // Version, and the entries by list, as bouncers get them (local-api).
    int64_t lists_version();
    std::map<std::string, std::vector<std::string>> list_entries();
    // Alerts per rule since `since_ms` (engine-cli rules).
    std::map<std::string, int> alert_counts(int64_t since_ms);
    void insert_alert(const Alert& a);
    void insert_action(const ActionRecord& act);
    // Also told of every action recorded (the engine's JSON log). Set
    // before other threads use this Storage.
    void set_action_observer(std::function<void(const ActionRecord&)> f) { action_observer_ = std::move(f); }

    // Blocks until every row queued so far is written. Reads call it first,
    // so the same process always sees its own writes.
    void flush();
    uint64_t dropped_rows() const { return dropped_.load(); }
    // Events and alerts not stored because the disk was nearly full.
    uint64_t skipped_rows() const { return skipped_.load(); }
    bool low_disk() const { return low_disk_.load(); }
    uint64_t written_rows() const { return written_.load(); }

    void set_retention(const RetentionPolicy& r) {
        {
            std::lock_guard<std::mutex> l(db_mutex_);
            retention_ = r;
        }
        check_free_space();
    }
    // Deletes history older than the retention policy. Returns rows deleted.
    // Called by the writer thread about once a minute; public for tests.
    long long prune(int64_t now_ms);
    void insert_metrics(uint64_t ts, uint64_t dropped, uint64_t passed, uint64_t tcp, uint64_t udp, uint64_t icmp,
                        uint64_t other, int syn_limit, const std::string& engine_mode);

    // The engine's own counters (name -> value since it started), replaced
    // as a set at `ts`. Shown by local-api's /metrics.
    void write_counters(uint64_t ts, const std::vector<std::pair<std::string, uint64_t>>& counters);

    // The engine stopped: a metrics row at `ts` that keeps the last counters
    // and says OFFLINE, so the dashboard shows it straight away.
    void mark_offline(uint64_t ts);

    int get_offense_count(const std::string& ip);
    void record_offense(const std::string& ip);

    void print_last_alerts(int limit, std::function<void(const std::string&)> out);
    // The latest `limit` alerts and events for one address, newest first,
    // each as "  [time] what".
    void print_history(const std::string& ip, int limit, std::function<void(const std::string&)> out);
    void generate_report(const std::string& path);

    // --- Local API support: decisions and export ---

    // Records a decision (block or unblock). The most recent row per IP
    // determines whether get_active_decisions() currently serves it. False
    // if it couldn't be written (disk full, say): nothing is enforced then.
    bool insert_decision(const Decision& d);

    // Returns every IP currently under an active, unexpired block decision.
    std::vector<Decision> get_active_decisions();

    // Port blocks and slow-downs: record one ("unscope" ends it), and every
    // one still in force.
    bool insert_scoped(const ScopedDecision& d);
    std::vector<ScopedDecision> get_active_scoped();

    // Runs one read-only query and returns its rows as JSON objects
    // (column name -> value), for local-api's dashboard endpoints. Anything
    // that would change the database is refused (std::runtime_error).
    using QueryArg = std::variant<int64_t, std::string>;
    nlohmann::json query_rows(const std::string& sql, const std::vector<QueryArg>& args = {});

    // Exports alerts/events as "csv" or "json", optionally filtered by an
    // ISO-8601 ts range (either bound may be empty to leave it open).
    // Bounds may be ISO 8601 ("2026-12-01T00:00:00Z"), a date ("2026-12-01")
    // or Unix seconds; anything else throws std::invalid_argument.
    // Rows with id > after_id, oldest first, at most `limit` (0: no
    // limit). `page`, if given, gets the row count and the last id.
    std::string export_alerts(const std::string& format, const std::string& since_iso, const std::string& until_iso,
                              int64_t after_id = 0, int64_t limit = 0, ExportPage* page = nullptr);
    std::string export_events(const std::string& format, const std::string& since_iso, const std::string& until_iso,
                              int64_t after_id = 0, int64_t limit = 0, ExportPage* page = nullptr);

    // --- Local API support: Prometheus metrics ---

    // Gathers the plain data GET /metrics needs: the most recent packet-
    // counter row the engine's MetricsMonitor (kernel_events.cpp) wrote (see
    // PacketMetricsSnapshot's own doc comment for why "no row yet" is
    // tracked explicitly rather than defaulted to zero), plus lifetime
    // alert/event counts and the current active-decision count. Formatting
    // this into the actual Prometheus exposition text is
    // format_prometheus_metrics()'s job (prometheus_metrics.h), kept pure
    // and separate so it's unit-testable without a real database.
    MetricsSummary get_metrics_summary();

private:
    std::function<void(const ActionRecord&)> action_observer_;
    using QueuedRow = std::variant<Event, Alert, ActionRecord>;

    void open_db(const std::string& db_path, int flags);
    void prepare_statements();
    void exec_schema();
    void migrate();
    void enqueue(QueuedRow row);
    void writer_loop();
    void write_row_locked(const QueuedRow& row);
    long long prune_locked(int64_t now_ms);
    long long trim_to_size_locked();
    void check_free_space();
    std::string run_export(const std::string& sql, const std::vector<int64_t>& binds, const std::string& format,
                           ExportPage* page);

    std::mutex db_mutex_;
    DbPtr db_;
    std::string host_;
    StmtPtr insert_event_stmt_;
    StmtPtr insert_alert_stmt_;
    StmtPtr insert_action_stmt_;
    StmtPtr get_alerts_stmt_;
    StmtPtr insert_metrics_stmt_;
    StmtPtr delete_metrics_stmt_;
    StmtPtr get_offense_stmt_;
    StmtPtr record_offense_stmt_;
    StmtPtr reset_offense_stmt_;
    StmtPtr insert_decision_stmt_;
    StmtPtr get_active_decisions_stmt_;
    StmtPtr get_latest_metrics_stmt_;
    StmtPtr count_alerts_stmt_;
    StmtPtr count_events_stmt_;
    StmtPtr get_counters_stmt_;

    RetentionPolicy retention_;
    std::string dir_;  // the database's folder, for the free-space check
    std::atomic<uint64_t> skipped_{0};
    std::atomic<bool> low_disk_{false};

    // writer thread state
    std::size_t queue_limit_;
    std::mutex q_mutex_;
    std::condition_variable q_cv_;
    std::condition_variable q_done_cv_;
    std::deque<QueuedRow> queue_;
    uint64_t enqueued_seq_ = 0;   // rows accepted so far
    uint64_t written_seq_ = 0;    // rows the writer has finished (written or failed)
    bool stopping_ = false;
    std::atomic<uint64_t> dropped_{0};
    std::atomic<uint64_t> written_{0};
    std::thread writer_;          // started on first queued row
};

#endif // STORAGE_H
