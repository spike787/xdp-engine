// SPDX-License-Identifier: MIT
// list_manager.h - keeps the lists on (lists.h) and the provider database
// up to date and in use:
//
//   - downloads each list and the provider database into
//     STATE_DIR/lists/ when its copy is older than a day (a list given as
//     a file is read where it is), on its own thread;
//   - takes out what must never be blocked (lists::clean) and, in enforce
//     mode, puts the rest in the database, where local-api's /lists hands
//     it to the bouncers (in detect mode the table stays empty: nothing
//     is blocked, `engine-cli lists` says what would be);
//   - says which list an address is on (labels, `engine-cli why`), and
//     hands the provider database to whoever asked (the rule engine).
//
// A copy from before a restart is used at once; nothing needs the network
// to start.
#pragma once

#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

#include "asn_db.h"
#include "event_time.h"
#include "list_fetch.h"
#include "lists.h"
#include "logger.h"
#include "storage.h"

class ListManager {
public:
    using ProtectedFn = std::function<std::optional<std::string>(const std::string&)>;
    using FetchFn = std::function<lists::FetchOutcome(const std::string& url, const std::string& dest)>;
    using ProvidersFn = std::function<void(std::shared_ptr<const AsnDb>)>;

    struct Status {
        std::string name, description, credit, source;
        std::size_t entries = 0, bad = 0, reserved = 0, protected_ = 0, too_wide = 0, split = 0;
        int64_t checked_ms = 0, changed_ms = 0;  // last download attempt that worked; the copy's time
        std::string error;
    };

    ListManager(std::string state_dir, Storage* storage, const std::atomic<bool>& enforce, ProtectedFn is_protected)
        : dir_(std::move(state_dir) + "/lists"), storage_(storage), enforce_(enforce),
          is_protected_(std::move(is_protected)), fetch_([](const std::string& u, const std::string& d) {
              return lists::fetch(u, d);
          }) {
        std::error_code ec;
        std::filesystem::create_directories(dir_, ec);
    }

    // Tests: downloads go through this instead.
    void set_fetch(FetchFn f) { fetch_ = std::move(f); }
    // Called with the provider database each time a new one is loaded, and
    // with nullptr when it is turned off.
    void on_providers(ProvidersFn f) { providers_cb_ = std::move(f); }

    // New settings (start, reload): applied on the next round.
    void configure(lists::Config c) {
        std::lock_guard<std::mutex> l(m_);
        config_ = std::move(c);
        config_changed_ = true;
    }

    // Loads the provider database's copy from before a restart, if there
    // is one, without downloading anything: so rules counting per provider
    // can pick up their stored counts at start.
    void preload_providers() {
        lists::Config cfg;
        {
            std::lock_guard<std::mutex> l(m_);
            cfg = config_;
        }
        if (!cfg.provider) return;
        const std::string file = file_for(*cfg.provider);
        if (!mtime_ms(file)) return;
        auto db = std::make_shared<AsnDb>();
        std::string err;
        if (!db->load(file, err)) return;
        Status& st = status_entry("providers:" + cfg.provider->name, *cfg.provider);
        st.changed_ms = mtime_ms(file);
        st.checked_ms = mtime_ms(stamp_for("providers:" + cfg.provider->name));
        st.entries = db->ranges();
        {
            std::lock_guard<std::mutex> l(m_);
            asn_ = db;
            status_ = work_;
        }
        if (providers_cb_) providers_cb_(db);
    }

    // One round: download what is due, rebuild what changed. The thread
    // calls this every 30 s; tests call it directly.
    void tick(int64_t now_ms = evtime::now_ms()) {
        lists::Config cfg;
        bool rebuild = false;
        {
            std::lock_guard<std::mutex> l(m_);
            cfg = config_;
            rebuild = config_changed_;
            config_changed_ = false;
        }
        const bool mode = enforce_.load();
        if (mode != applied_mode_) rebuild = true;
        for (const auto& s : cfg.lists) rebuild |= refresh(s, now_ms);
        if (rebuild || first_) rebuild_lists(cfg, mode);
        refresh_providers(cfg, now_ms);
        first_ = false;
        std::lock_guard<std::mutex> l(m_);
        status_ = work_;
    }

    void run(std::stop_token st) {
        while (!st.stop_requested()) {
            try {
                tick();
            } catch (const std::exception& e) {
                xlog::warn("LISTS", std::string("lists: ") + e.what());
            }
            for (int i = 0; i < 300 && !st.stop_requested(); i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    // "spamhaus-drop (192.0.2.0/24)" for an address on a list on, or "".
    std::string listed(const std::string& addr) const {
        std::lock_guard<std::mutex> l(m_);
        return index_ ? index_->find(addr) : "";
    }

    std::vector<Status> status() const {
        std::lock_guard<std::mutex> l(m_);
        std::vector<Status> out;
        for (const auto& s : config_.lists) {
            auto it = status_.find(s.name);
            out.push_back(it != status_.end() ? it->second : Status{s.name, s.description, s.credit, s.url});
        }
        if (config_.provider) {
            auto it = status_.find("providers:" + config_.provider->name);
            if (it != status_.end()) out.push_back(it->second);
        }
        return out;
    }
    bool blocking() const { return applied_mode_ && total_ > 0; }
    std::size_t total() const { return total_; }
    std::shared_ptr<const AsnDb> providers() const {
        std::lock_guard<std::mutex> l(m_);
        return asn_;
    }

    // `engine-cli lists`.
    std::string describe() const {
        std::ostringstream o;
        const auto st = status();
        lists::Config cfg;
        {
            std::lock_guard<std::mutex> l(m_);
            cfg = config_;
        }
        if (cfg.lists.empty() && !cfg.provider) {
            o << "No lists on. See them with xdp-engine list; turn one on with sudo xdp-engine list on NAME.\n";
            return o.str();
        }
        auto when = [](int64_t ms) {
            if (!ms) return std::string("never");
            const time_t t = static_cast<time_t>(ms / 1000);
            char buf[32];
            std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", std::gmtime(&t));
            return std::string(buf);
        };
        for (const auto& s : st) {
            const bool prov = s.name.rfind("providers:", 0) == 0;
            o << (prov ? s.name.substr(10) + " (provider database)" : s.name) << ": ";
            if (prov) {
                o << s.entries << " ranges";
                if (auto db = providers()) o << " (" << db->ranges4() << " IPv4, " << db->ranges6() << " IPv6)";
            } else {
                o << s.entries << " ranges " << (applied_mode_ ? "blocked" : "would be blocked (detect mode)");
                std::vector<std::string> out;
                if (s.reserved) out.push_back(std::to_string(s.reserved) + " private or reserved");
                if (s.protected_) out.push_back(std::to_string(s.protected_) + " on the allowlist or never-block list");
                if (s.too_wide) out.push_back(std::to_string(s.too_wide) + " too wide");
                if (s.bad) out.push_back(std::to_string(s.bad) + " unreadable lines");
                if (!out.empty()) {
                    o << "; left out:";
                    for (std::size_t i = 0; i < out.size(); i++) o << (i ? "," : "") << " " << out[i];
                }
            }
            o << "\n    from " << s.source << ", copy of " << when(s.changed_ms) << ", checked " << when(s.checked_ms);
            if (!s.error.empty()) o << "\n    last download failed: " << s.error;
            if (!s.credit.empty()) o << "\n    by " << s.credit;
            o << "\n";
        }
        return o.str();
    }

    std::string file_for(const lists::Source& s) const { return s.is_file() ? s.url : dir_ + "/" + s.name; }

private:
    static int64_t mtime_ms(const std::string& p) {
        struct stat st{};
        return stat(p.c_str(), &st) == 0 ? static_cast<int64_t>(st.st_mtime) * 1000 : 0;
    }

    // Downloads a list if due. True if its copy changed.
    bool refresh(const lists::Source& s, int64_t now_ms) {
        Status& st = status_entry(s.name, s);
        const std::string file = file_for(s);
        if (s.is_file()) {
            const int64_t m = mtime_ms(file);
            st.checked_ms = now_ms;
            st.error = m ? "" : "cannot read " + file;
            const bool changed = m != st.changed_ms;
            st.changed_ms = m;
            return changed;
        }
        const int64_t had = mtime_ms(file);
        if (st.changed_ms == 0 && had) st.changed_ms = had;  // a copy from before a restart
        if (st.checked_ms == 0) st.checked_ms = mtime_ms(stamp_for(s.name));
        if (!due(s, now_ms)) {
            return false;
        }
        const auto r = fetch_(s.url, file);
        mark_checked(s, now_ms, r.result != lists::FetchResult::Failed);
        if (r.result == lists::FetchResult::Failed) {
            st.error = r.message;
            xlog::warn("LISTS", s.name + ": download failed (" + r.message + "); keeping the copy we have",
                       {{"list", s.name}, {"error", r.message}});
            return false;
        }
        st.error.clear();
        st.checked_ms = now_ms;
        if (r.result == lists::FetchResult::Unchanged) return false;
        st.changed_ms = mtime_ms(file);
        xlog::info("LISTS", s.name + ": downloaded (" + std::to_string(r.bytes) + " bytes)", {{"list", s.name}});
        return true;
    }

    // When a list was last checked: the time of an empty file beside it.
    std::string stamp_for(const std::string& name) const { return dir_ + "/" + name + ".checked"; }

    // Due when never checked, or checked more than every_hours ago; after
    // a failure, again in an hour.
    bool due(const lists::Source& s, int64_t now_ms) {
        auto it = next_check_.find(s.name);
        if (it == next_check_.end()) {
            const int64_t last = mtime_ms(stamp_for(s.name));
            next_check_[s.name] = last ? last + int64_t(s.every_hours) * 3600000 : 0;
            it = next_check_.find(s.name);
        }
        return now_ms >= it->second;
    }
    void mark_checked(const lists::Source& s, int64_t now_ms, bool ok) {
        next_check_[s.name] = now_ms + (ok ? int64_t(s.every_hours) * 3600000 : 3600000);
        if (ok) {
            const std::string stamp = stamp_for(s.name);
            std::ofstream(stamp).flush();
            utime(stamp.c_str(), nullptr);
        }
    }

    // The thread's own copy; tick() publishes it.
    Status& status_entry(const std::string& key, const lists::Source& s) {
        auto& st = work_[key];
        st.name = key;
        st.description = s.description;
        st.credit = s.credit;
        st.source = s.url;
        return st;
    }

    void rebuild_lists(const lists::Config& cfg, bool mode) {
        std::map<std::string, std::vector<std::string>> all;
        auto index = std::make_shared<lists::Index>();
        std::size_t total = 0;
        for (const auto& s : cfg.lists) {
            Status& st = status_entry(s.name, s);
            std::ifstream in(file_for(s), std::ios::binary);
            if (!in) {
                st.entries = 0;
                continue;
            }
            std::stringstream ss;
            ss << in.rdbuf();
            const auto parsed = lists::parse_feed(ss.str());
            const auto c = lists::clean(parsed.entries, is_protected_);
            st.entries = c.kept.size();
            st.bad = parsed.bad;
            st.reserved = c.reserved;
            st.protected_ = c.protected_;
            st.too_wide = c.too_wide;
            st.split = c.split;
            for (const auto& ex : c.protected_examples) {
                xlog::info("LISTS", s.name + ": not blocking " + ex, {{"list", s.name}});
            }
            index->add(s.name, c.kept);
            total += c.kept.size();
            all[s.name] = c.kept;
        }
        if (total > kMaxEntries) {
            xlog::warn("LISTS", "the lists add up to " + std::to_string(total) + " ranges, more than " +
                                    std::to_string(kMaxEntries) + ": none are blocked; turn some off");
            all.clear();
        }
        const bool block = mode && !all.empty();
        if (storage_ && !storage_->replace_list_entries(block ? all : decltype(all){})) {
            xlog::warn("LISTS", "could not write the lists to the database; trying again on the next round");
            std::lock_guard<std::mutex> l(m_);
            config_changed_ = true;
            return;
        }
        {
            std::lock_guard<std::mutex> l(m_);
            index_ = index;
        }
        if (total || applied_total_) {
            xlog::info("LISTS", std::to_string(total) + " range(s) from " + std::to_string(cfg.lists.size()) +
                                    " list(s) " + (block ? "blocked" : "not blocked (detect mode)"),
                       {{"ranges", std::to_string(total)}});
        }
        applied_mode_ = mode;
        applied_total_ = block ? total : 0;
        total_ = total;
    }

    void refresh_providers(const lists::Config& cfg, int64_t now_ms) {
        if (!cfg.provider) {
            if (asn_) {
                {
                    std::lock_guard<std::mutex> l(m_);
                    asn_.reset();
                }
                if (providers_cb_) providers_cb_(nullptr);
            }
            return;
        }
        const auto& s = *cfg.provider;
        const std::string key = "providers:" + s.name;
        Status& st = status_entry(key, s);
        const std::string file = file_for(s);
        bool changed = false;
        if (s.is_file()) {
            const int64_t m = mtime_ms(file);
            changed = m != st.changed_ms;
            st.changed_ms = m;
            st.checked_ms = now_ms;
        } else {
            const int64_t had = mtime_ms(file);
            if (st.changed_ms == 0 && had) {
                st.changed_ms = had;
                changed = true;  // a copy from before a restart: load it now
            }
            if (st.checked_ms == 0) st.checked_ms = mtime_ms(stamp_for(key));
            lists::Source due_as = s;
            due_as.name = key;
            if (due(due_as, now_ms)) {
                const auto r = fetch_(s.url, file);
                mark_checked(due_as, now_ms, r.result != lists::FetchResult::Failed);
                if (r.result == lists::FetchResult::Failed) {
                    st.error = r.message;
                    xlog::warn("LISTS", s.name + ": download failed (" + r.message + ")", {{"list", s.name}});
                } else {
                    st.error.clear();
                    st.checked_ms = now_ms;
                    if (r.result == lists::FetchResult::Updated) {
                        st.changed_ms = mtime_ms(file);
                        changed = true;
                    }
                }
            }
        }
        if (!changed && (asn_ || !st.changed_ms)) return;
        auto db = std::make_shared<AsnDb>();
        std::string err;
        if (!db->load(file, err)) {
            st.error = err;
            xlog::warn("LISTS", s.name + ": " + err, {{"list", s.name}});
            return;
        }
        st.entries = db->ranges();
        st.bad = db->bad_lines();
        {
            std::lock_guard<std::mutex> l(m_);
            asn_ = db;
        }
        xlog::info("LISTS", s.name + ": " + std::to_string(db->ranges()) + " ranges of " +
                                std::to_string(db->providers()) + " providers loaded",
                   {{"list", s.name}});
        if (providers_cb_) providers_cb_(db);
    }

    // The kernel's block table holds 262,144 entries, shared with blocks.
    static constexpr std::size_t kMaxEntries = 150000;

    std::string dir_;
    Storage* storage_;
    const std::atomic<bool>& enforce_;
    ProtectedFn is_protected_;
    FetchFn fetch_;
    ProvidersFn providers_cb_;

    mutable std::mutex m_;
    lists::Config config_;
    bool config_changed_ = true;
    std::shared_ptr<lists::Index> index_;
    std::shared_ptr<const AsnDb> asn_;
    std::map<std::string, Status> status_, work_;
    std::map<std::string, int64_t> next_check_;
    bool first_ = true;
    std::atomic<bool> applied_mode_{false};
    std::atomic<std::size_t> total_{0};
    std::size_t applied_total_ = 0;
};
