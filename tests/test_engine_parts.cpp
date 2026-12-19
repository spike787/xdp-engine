// SPDX-License-Identifier: MIT
// Tests for the engine's parts: option parsing, event wording, kernel event
// decoding, engine-cli commands, and the block list (with a real BPF map
// when run as root).
#include <gtest/gtest.h>
#include <sys/stat.h>
#include "test_support.h"

#include <bpf/bpf.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <fstream>
#include <sstream>

#include "addr_prefix.h"
#include "blocklist.h"
#include "commands.h"
#include "event_sink.h"
#include "host_info.h"
#include "kernel_events.h"
#include "login_trust.h"
#include "ban_guard.h"
#include "options.h"
#include "playbook_runner.h"
#include "storage.h"

#include <sqlite3.h>

// ---- Options ----

namespace {
std::optional<Options> parse(std::vector<std::string> args, std::string* warnings = nullptr,
                             std::string* error = nullptr) {
    std::ostringstream warn;
    std::string err;
    auto o = parse_options(args, warn, err);
    if (warnings) *warnings = warn.str();
    if (error) *error = err;
    return o;
}
}  // namespace

TEST(EngineOptions, DefaultsAndFlags) {
    auto o = parse({"wlp8s0"});
    ASSERT_TRUE(o);
    EXPECT_EQ(o->iface, "wlp8s0");
    EXPECT_FALSE(o->enforce);
    EXPECT_EQ(o->db_path, "engine.db");
    EXPECT_EQ(o->state_dir, "state");
    EXPECT_EQ(o->access_log, "/var/log/nginx/access.log");
    EXPECT_FALSE(o->auth_log.empty());  // a file or "journald", whichever this host has
    EXPECT_DOUBLE_EQ(o->surge_min_syn_pps, 300);
    EXPECT_DOUBLE_EQ(o->surge_min_udp_pps, 250);
    EXPECT_EQ(o->json_log, "");
    EXPECT_FALSE(o->json_log_events);

    o = parse({"lo", "--json-log", "/var/log/xdp-engine/events.json", "--json-log-events"});
    ASSERT_TRUE(o);
    EXPECT_EQ(o->json_log, "/var/log/xdp-engine/events.json");
    EXPECT_TRUE(o->json_log_events);

    o = parse({"lo", "--enforce", "--db", "/var/lib/x/e.db", "--user", "xdp-engine", "--auth-log", "journald",
               "--dns-log", "/var/log/named/query.log", "--config-dir", "/etc/x", "--log-format", "json", "--log-level", "debug",
               "--surge-min-syn", "1000", "--allow", "10.0.0.0/8", "--never-block", "2001:db8::/48"});
    ASSERT_TRUE(o);
    EXPECT_TRUE(o->enforce);
    EXPECT_EQ(o->db_path, "/var/lib/x/e.db");
    EXPECT_EQ(o->run_as, "xdp-engine");
    EXPECT_EQ(o->auth_log, "journald");
    EXPECT_EQ(o->dns_log, "/var/log/named/query.log");
    EXPECT_EQ(o->config_dir, "/etc/x");
    EXPECT_TRUE(o->log_json);
    EXPECT_EQ(o->log_level, xlog::Level::Debug);
    EXPECT_DOUBLE_EQ(o->surge_min_syn_pps, 1000);
    EXPECT_EQ(o->allow_extra, std::vector<std::string>{"10.0.0.0/8"});
    EXPECT_EQ(o->never_block_extra, std::vector<std::string>{"2001:db8::/48"});
}

TEST(EngineOptions, BadAddressesAreWarnedAboutAndSkipped) {
    std::string warnings;
    auto o = parse({"lo", "--allow", "not-an-ip", "--never-block", "300.1.1.1", "--ttl", "60"}, &warnings);
    ASSERT_TRUE(o);
    EXPECT_TRUE(o->allow_extra.empty());
    EXPECT_TRUE(o->never_block_extra.empty());
    EXPECT_NE(warnings.find("--allow not-an-ip"), std::string::npos);
    EXPECT_NE(warnings.find("--never-block 300.1.1.1"), std::string::npos);
    EXPECT_NE(warnings.find("--ttl is ignored"), std::string::npos);
}

TEST(EngineOptions, ErrorsStopParsing) {
    std::string error;
    EXPECT_FALSE(parse({"lo", "--frobnicate"}, nullptr, &error));
    EXPECT_NE(error.find("unknown option --frobnicate"), std::string::npos);
    EXPECT_FALSE(parse({"lo", "--log-level", "loud"}, nullptr, &error));
    EXPECT_NE(error.find("--log-level"), std::string::npos);
    EXPECT_FALSE(parse({"lo", "--log-format", "xml"}, nullptr, &error));
    EXPECT_FALSE(parse({"lo", "--surge-min-udp", "lots"}, nullptr, &error));
    EXPECT_NE(error.find("needs a number"), std::string::npos);
    EXPECT_FALSE(parse({}, nullptr, &error));
    // An option missing its value is unknown, not silently ignored.
    EXPECT_FALSE(parse({"lo", "--db"}, nullptr, &error));
}

TEST(EngineOptions, DedupeAddressesKeepsFirstCanonicalForm) {
    std::vector<std::string> v{"127.0.0.1", "::1", "::ffff:127.0.0.1", "2001:DB8::1", "2001:db8::1", "10.0.0.0/8"};
    dedupe_addresses(v);
    EXPECT_EQ(v, (std::vector<std::string>{"127.0.0.1", "::1", "2001:db8::1", "10.0.0.0/8"}));
}

// ---- Event wording ----

TEST(EngineEvents, DescribeEvent) {
    Event e;
    e.src_ip = "203.0.113.9";
    e.type = "ssh_failed";
    e.user = "root";
    EXPECT_EQ(describe_event(e)->second, "SSH failure from 203.0.113.9 (root)");
    e.detail = "publickey";
    EXPECT_EQ(describe_event(e)->second, "SSH failure from 203.0.113.9 (root, publickey)");
    e.type = "port_scan";
    e.detail = "SYN, 10 ports in 5 s";
    EXPECT_EQ(*describe_event(e), std::make_pair(std::string("SCAN"), std::string("Port scan from 203.0.113.9 (SYN, 10 ports in 5 s)")));
    e.type = "http_sqli";
    e.detail = "";
    EXPECT_EQ(*describe_event(e), std::make_pair(std::string("WEB"), std::string("http_sqli from 203.0.113.9")));
    e.type = "traffic_surge";
    e.detail = "SYN 5000/s (usual 40/s)";
    EXPECT_EQ(describe_event(e)->first, "FLOOD");
    e.type = "icmp_seen";
    EXPECT_FALSE(describe_event(e));
}

// ---- Kernel event decoding ----

namespace {
drop_event make_drop(const char* src, std::uint32_t reason, std::uint32_t detail, std::uint64_t hits, std::uint64_t ts_ns) {
    drop_event d{};
    auto k = addrpfx::parse(src);
    EXPECT_TRUE(k);
    std::memcpy(&d.src, k->addr, sizeof d.src);
    d.reason = reason;
    d.detail = detail;
    d.total_hits = hits;
    d.ts_ns = ts_ns;
    return d;
}
}  // namespace

TEST(EngineKernelEvents, DecodesEachKind) {
    KernelEventDecoder dec;
    auto e = dec.decode(make_drop("198.51.100.7", REASON_PORTSCAN, SCAN_KIND_SYN | SCAN_KIND_UDP | SCAN_SLOW, 20, 1), 0);
    ASSERT_TRUE(e);
    EXPECT_EQ(e->type, "port_scan");
    EXPECT_EQ(e->src_ip, "198.51.100.7");
    EXPECT_EQ(e->detail, "SYN+UDP, 20 ports in 5 min (slow)");
    EXPECT_EQ(e->source, "xdp");

    e = dec.decode(make_drop("2001:db8:1:2::", REASON_ICMPSWEEP, EVENT_SRC_PREFIX64, 5, 1), 0);
    ASSERT_TRUE(e);
    EXPECT_EQ(e->type, "icmp_sweep");
    EXPECT_EQ(e->src_ip, "2001:db8:1:2::/64");
    EXPECT_EQ(e->detail, "5 addresses pinged, IPv6 /64");

    e = dec.decode(make_drop("198.51.100.8", REASON_UDPFLOOD, 0, 400, 1), 0);
    EXPECT_EQ(e->detail, "UDP 400/s");
    e = dec.decode(make_drop("198.51.100.8", 99, 0, 0, 1), 0);
    EXPECT_EQ(e->type, "xdp_drop");
}

TEST(EngineKernelEvents, RepeatedRateLimitDropsAreThinnedTo2Seconds) {
    KernelEventDecoder dec;
    const std::uint64_t s = 1'000'000'000ULL;
    auto first = dec.decode(make_drop("198.51.100.9", REASON_RATELIMIT, 0, 900, 10 * s), 0);
    ASSERT_TRUE(first);
    EXPECT_EQ(first->type, "rate_limit_exceeded");
    EXPECT_EQ(first->detail, "SYN 900/s");
    EXPECT_FALSE(dec.decode(make_drop("198.51.100.9", REASON_RATELIMIT, 0, 900, 11 * s), 0));
    EXPECT_TRUE(dec.decode(make_drop("198.51.100.10", REASON_RATELIMIT, 0, 900, 11 * s), 0));  // other source
    EXPECT_TRUE(dec.decode(make_drop("198.51.100.9", REASON_RATELIMIT, 0, 900, 13 * s), 0));
    // Scans are never thinned: each one is already a summary.
    EXPECT_TRUE(dec.decode(make_drop("198.51.100.9", REASON_PORTSCAN, SCAN_KIND_SYN, 10, 13 * s), 0));
    EXPECT_TRUE(dec.decode(make_drop("198.51.100.9", REASON_PORTSCAN, SCAN_KIND_SYN, 10, 13 * s), 0));
}

// ---- engine-cli commands ----

namespace {
struct CommandFixture : ::testing::Test {
    std::string db = tmp_path("engine_cmd.db");
    std::string export_dir = tmp_path("exports");
    std::unique_ptr<Storage> storage;
    std::unique_ptr<BlockList> blocklist;  // no BPF: map fds are -1
    std::unique_ptr<PlaybookRunner> runner;
    std::atomic<bool> enforce{false}, running{true};
    std::unique_ptr<CommandHandler> commands;

    void SetUp() override {
        std::remove(db.c_str());
        storage = std::make_unique<Storage>(db);
        blocklist = std::make_unique<BlockList>(-1, -1, -1, -1, std::vector<std::string>{}, storage.get());
        runner = std::make_unique<PlaybookRunner>("config/playbooks.yaml", "/dev/null", "/dev/null", nullptr,
                                                  nullptr, nullptr, nullptr, nullptr);
        commands = std::make_unique<CommandHandler>(*storage, *blocklist, *runner, enforce, running, [] { return 200; },
                                                    export_dir);
    }
    void TearDown() override {
        commands.reset();
        runner.reset();
        blocklist.reset();
        storage.reset();
        for (const char* suffix : {"", "-wal", "-shm"}) std::remove((db + suffix).c_str());
    }
    std::vector<std::string> run(const std::string& line) {
        std::vector<std::string> out;
        commands->handle(line, [&](const std::string& s) { out.push_back(s); });
        return out;
    }
};
}  // namespace

TEST_F(CommandFixture, ModeSwitching) {
    EXPECT_EQ(run("mode"), std::vector<std::string>{"Current mode: DETECT"});
    EXPECT_EQ(run("mode enforce"), std::vector<std::string>{"Mode switched to: ENFORCE"});
    EXPECT_TRUE(enforce);
    EXPECT_EQ(run("detect"), std::vector<std::string>{"Mode switched to: DETECT"});
    EXPECT_FALSE(enforce);
    EXPECT_EQ(run("mode sideways"), std::vector<std::string>{"Usage: mode [detect|enforce|enforce trial [MINUTES]|show]"});
}

TEST_F(CommandFixture, BlockRecordsCanonicalDecisions) {
    EXPECT_EQ(run("block 2001:DB8:0::7"), std::vector<std::string>{"ok"});
    EXPECT_EQ(run("block 198.51.100.0/24 30"), std::vector<std::string>{"ok"});
    EXPECT_EQ(run("block nonsense")[0].find("invalid address"), 0u);
    EXPECT_EQ(run("block 1.2.3.4 soon"), std::vector<std::string>{"error: invalid ttl"});
    storage->flush();
    std::vector<std::string> ips;
    for (const auto& d : storage->get_active_decisions()) ips.push_back(d.ip);
    std::sort(ips.begin(), ips.end());
    EXPECT_EQ(ips, (std::vector<std::string>{"198.51.100.0/24", "2001:db8::7"}));

    EXPECT_EQ(run("unblock 198.51.100.0/24"), std::vector<std::string>{"ok"});
    storage->flush();
    EXPECT_EQ(storage->get_active_decisions().size(), 1u);

    auto list = run("list");
    ASSERT_EQ(list.size(), 2u);
    EXPECT_NE(list[1].find("2001:db8::7"), std::string::npos);
    // no kernel maps here (as with --no-xdp): nothing to say pending or enforced
    EXPECT_EQ(list[1].find("[pending]"), std::string::npos);
    EXPECT_NE(list[0].find("bouncer-nft"), std::string::npos);
}

TEST_F(CommandFixture, ExportWritesCsvFiles) {
    const std::string prefix = tmp_path("export_abs");
    auto out = run("export all " + prefix);
    ASSERT_EQ(out.size(), 1u);
    EXPECT_NE(out[0].find(prefix + "_events.csv (0 rows)"), std::string::npos);
    EXPECT_NE(out[0].find(prefix + "_alerts.csv (0 rows)"), std::string::npos);
    for (const char* kind : {"_events.csv", "_alerts.csv"}) {
        EXPECT_TRUE(std::ifstream(prefix + kind).good());
        struct stat st{};
        ASSERT_EQ(stat((prefix + kind).c_str(), &st), 0);
        EXPECT_EQ(st.st_mode & 0007, 0u) << "exports must not be readable by everyone";
    }
    EXPECT_EQ(run("export everything"), std::vector<std::string>{"Usage: export [events|alerts|all] [output-prefix]"});
}

TEST_F(CommandFixture, ExportRelativePrefixGoesToExportFolder) {
    auto out = run("export alerts mine");
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0], "exported " + export_dir + "/mine_alerts.csv (0 rows)");
    struct stat st{};
    ASSERT_EQ(stat(export_dir.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0007, 0u);
}

TEST_F(CommandFixture, ExportNeverOverwritesOrFollowsLinks) {
    const std::string prefix = tmp_path("export_twice");
    ASSERT_EQ(run("export events " + prefix)[0].find("exported"), 0u);
    EXPECT_NE(run("export events " + prefix)[0].find("FAILED"), std::string::npos);  // already there

    const std::string target = tmp_path("precious.txt");
    { std::ofstream(target) << "keep me\n"; }
    const std::string link_prefix = tmp_path("export_link");
    ASSERT_EQ(symlink(target.c_str(), (link_prefix + "_events.csv").c_str()), 0);
    EXPECT_NE(run("export events " + link_prefix)[0].find("FAILED"), std::string::npos);
    std::ifstream in(target);
    std::string line;
    std::getline(in, line);
    EXPECT_EQ(line, "keep me");
}

TEST_F(CommandFixture, OtherCommands) {
    EXPECT_EQ(run("approve x"), std::vector<std::string>{"error: invalid approval id"});
    EXPECT_EQ(run("bogus"), std::vector<std::string>{"unknown command (try: help)"});
    EXPECT_TRUE(run("").empty());
    EXPECT_EQ(run("stats"), std::vector<std::string>{"Stats: dropped=0 passed=0 | Proto: TCP=0 UDP=0 ICMP=0 Other=0"});
    EXPECT_EQ(run("allow not-an-ip")[0].find("invalid address"), 0u);
    EXPECT_EQ(run("help").size(), 1u);
    EXPECT_EQ(run("reload"), std::vector<std::string>{"reload isn't available here"});
    commands->set_reload([] { return std::string("reloaded 3 rules"); });
    EXPECT_EQ(run("reload"), std::vector<std::string>{"reloaded 3 rules"});
    EXPECT_EQ(run("shutdown"), std::vector<std::string>{"stopping the engine"});
    EXPECT_FALSE(running);
}

// quit closes a console; it never stops the engine. shutdown does.
TEST_F(CommandFixture, QuitLeavesTheEngineRunning) {
    std::vector<std::string> out;
    auto reply = [&](const std::string& s) { out.push_back(s); };
    EXPECT_EQ(commands->handle("quit", reply), CommandHandler::Next::Continue);
    EXPECT_TRUE(running);
    EXPECT_NE(out.back().find("engine-cli shutdown"), std::string::npos);
    EXPECT_EQ(commands->handle("exit", reply, CommandHandler::From::Console), CommandHandler::Next::CloseConsole);
    EXPECT_TRUE(running);
    EXPECT_EQ(commands->handle("shutdown", reply, CommandHandler::From::Console), CommandHandler::Next::Continue);
    EXPECT_FALSE(running);
}

// A block that can't be written is reported as failed: nothing would
// enforce it, so the playbook must not count it as a block.
TEST(BlockListTest, UnrecordedBlockIsAFailure) {
    const std::string path = tmp_path("unrecorded_") + std::to_string(getpid()) + ".db";
    std::remove(path.c_str());
    {
        Storage storage(path);
        BlockList blocks(-1, -1, -1, -1, {}, &storage);
        EXPECT_TRUE(blocks.block("203.0.113.5", "R", std::chrono::seconds(600), false, true));
        sqlite3* raw = nullptr;
        ASSERT_EQ(sqlite3_open(path.c_str(), &raw), SQLITE_OK);
        sqlite3_exec(raw, "DROP TABLE decisions", nullptr, nullptr, nullptr);
        sqlite3_close(raw);
        EXPECT_FALSE(blocks.block("203.0.113.6", "R", std::chrono::seconds(600), false, true));
        EXPECT_FALSE(blocks.unblock("203.0.113.5"));
    }
    for (const char* suffix : {"", "-wal", "-shm"}) std::remove((path + suffix).c_str());
}

// Without kernel maps (--no-xdp) the allowlist is kept in the engine and
// still stops blocks.
TEST(BlockListTest, AllowlistWithoutKernelMaps) {
    const std::string path = tmp_path("noxdp_") + std::to_string(getpid()) + ".db";
    std::remove(path.c_str());
    {
        Storage storage(path);
        BlockList blocks(-1, -1, -1, -1, {"192.0.2.0/24", "2001:db8:5::/48"}, &storage);
        EXPECT_EQ(blocks.allowlist_overlap("192.0.2.9"), "192.0.2.0/24");
        EXPECT_FALSE(blocks.block("192.0.2.9", "R", std::chrono::seconds(60), false, true));
        EXPECT_FALSE(blocks.block("2001:db8:5:1::/64", "R", std::chrono::seconds(60), false, true));
        EXPECT_TRUE(blocks.allow_entry("198.51.100.7"));
        EXPECT_FALSE(blocks.block("198.51.100.7", "R", std::chrono::seconds(60), false, true));
        EXPECT_TRUE(blocks.unallow_entry("198.51.100.7"));
        EXPECT_FALSE(blocks.unallow_entry("198.51.100.7"));
        EXPECT_TRUE(blocks.block("198.51.100.7", "R", std::chrono::seconds(60), false, true));
        auto [dropped, passed, tcp, udp, icmp, other] = blocks.get_stats();
        EXPECT_EQ(dropped + passed + tcp + udp + icmp + other, 0u);
    }
    for (const char* suffix : {"", "-wal", "-shm"}) std::remove((path + suffix).c_str());
}

// Forgeable events and alerts: at most the budget per kind per minute.
TEST(MinuteBudgetTest, CapsEachKindPerMinute) {
    MinuteBudget b("events", 3);
    const int64_t t = 1'700'000'000'000;
    int ok = 0;
    for (int i = 0; i < 10; i++) ok += b.take("port_scan", t);
    EXPECT_EQ(ok, 3);
    EXPECT_TRUE(b.take("icmp_sweep", t));      // its own budget
    EXPECT_TRUE(b.take("port_scan", t + 60000));  // the next minute
    EXPECT_EQ(b.refused(), 7u);
}

// Very wide allows and blocks need "force": `allow 0.0.0.0/0` would let
// everything past the kernel's block list.
TEST_F(CommandFixture, WideRangesNeedForce) {
    EXPECT_NE(run("allow 0.0.0.0/0")[0].find("add \"force\""), std::string::npos);
    EXPECT_NE(run("allow ::/0")[0].find("add \"force\""), std::string::npos);
    EXPECT_NE(run("block 0.0.0.0/1")[0].find("add \"force\""), std::string::npos);
    EXPECT_NE(run("block 10.0.0.0/8 600")[0].find("add \"force\""), std::string::npos);
    EXPECT_EQ(run("allow 192.0.2.0/24")[0].find("add \"force\""), std::string::npos);
    EXPECT_EQ(run("allow 10.0.0.0/8 force")[0].find("add \"force\""), std::string::npos);
}

// With bouncer-xdp's block list there, a block is written straight into it
// once recorded: single addresses always, ranges only as wide as the
// bouncer accepts. Needs a real BPF map, so root.
TEST(BlockListTest, WritesTheKernelBlockList) {
    LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
    const int fd = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "test_blocked", sizeof(lpm_key), sizeof(block_record), 64, &opts);
    if (fd < 0) GTEST_SKIP() << "cannot create a BPF map here (needs root): " << std::strerror(errno);
    const std::string path = tmp_path("direct_") + std::to_string(getpid()) + ".db";
    std::remove(path.c_str());
    auto entry = [fd](const std::string& text) -> std::optional<block_record> {
        block_record rec{};
        auto k = addrpfx::parse(text);
        if (!k || bpf_map_lookup_elem(fd, &*k, &rec) != 0) return std::nullopt;
        return rec;
    };
    auto seconds_left = [](const block_record& r) {
        timespec mono{};
        clock_gettime(CLOCK_MONOTONIC, &mono);
        const std::uint64_t now = static_cast<std::uint64_t>(mono.tv_sec) * 1000000000ULL + mono.tv_nsec;
        return static_cast<long long>((r.expires_at_ns - now) / 1000000000ULL);
    };
    {
        Storage storage(path);
        BlockList blocks(-1, fd, -1, -1, {"192.0.2.0/24"}, &storage);

        EXPECT_TRUE(blocks.block("203.0.113.5", "R", std::chrono::seconds(600), false, false));
        auto rec = entry("203.0.113.5");
        ASSERT_TRUE(rec);
        EXPECT_GE(seconds_left(*rec), 598);
        EXPECT_LE(seconds_left(*rec), 600);

        // A later block of the same address sets the new expiry and keeps
        // the hit count; 0 seconds is permanent.
        rec->hits = 7;
        const lpm_key k5 = *addrpfx::parse("203.0.113.5");
        bpf_map_update_elem(fd, &k5, &*rec, BPF_ANY);
        EXPECT_TRUE(blocks.block("203.0.113.5", "R", std::chrono::seconds(60), false, false));
        rec = entry("203.0.113.5");
        ASSERT_TRUE(rec);
        EXPECT_EQ(rec->hits, 7u);
        EXPECT_LE(seconds_left(*rec), 60);
        EXPECT_TRUE(blocks.block("2001:db8:1::7", "R", std::chrono::seconds(0), false, true));
        ASSERT_TRUE(entry("2001:db8:1::7"));
        EXPECT_EQ(entry("2001:db8:1::7")->expires_at_ns, 0u);

        // Ranges: recorded either way, written only within the bouncer's limits.
        EXPECT_TRUE(blocks.block("198.51.100.0/24", "R", std::chrono::seconds(60), false, true));
        EXPECT_FALSE(entry("198.51.100.0/24"));
        blocks.set_direct_prefix_limits([] { return std::make_optional(std::make_pair(16u, 32u)); });
        EXPECT_TRUE(blocks.block("198.51.100.0/24", "R", std::chrono::seconds(60), false, true));
        EXPECT_TRUE(entry("198.51.100.0/24"));
        EXPECT_TRUE(blocks.block("2001:db8:2::/48", "R", std::chrono::seconds(60), false, true));
        EXPECT_TRUE(entry("2001:db8:2::/48"));
        EXPECT_TRUE(blocks.block("10.0.0.0/8", "R", std::chrono::seconds(60), false, true));
        EXPECT_FALSE(entry("10.0.0.0/8"));

        // Allow-listed: neither recorded nor written.
        EXPECT_FALSE(blocks.block("192.0.2.9", "R", std::chrono::seconds(60), false, false));
        EXPECT_FALSE(entry("192.0.2.9"));

        EXPECT_TRUE(blocks.unblock("203.0.113.5"));
        EXPECT_FALSE(entry("203.0.113.5"));

        // Not recorded, not written.
        sqlite3* raw = nullptr;
        ASSERT_EQ(sqlite3_open(path.c_str(), &raw), SQLITE_OK);
        sqlite3_exec(raw, "DROP TABLE decisions", nullptr, nullptr, nullptr);
        sqlite3_close(raw);
        EXPECT_FALSE(blocks.block("203.0.113.6", "R", std::chrono::seconds(600), false, false));
        EXPECT_FALSE(entry("203.0.113.6"));
    }
    close(fd);
    for (const char* suffix : {"", "-wal", "-shm"}) std::remove((path + suffix).c_str());
}

// ---- Keeping the operator in ----

TEST(LoginTrustTest, ALoginEarnsTrustUnlessItFollowedGuessing) {
    LoginTrust t;
    auto ev = [](const std::string& type, const std::string& ip) {
        Event e;
        e.source = "ssh_log";
        e.type = type;
        e.src_ip = ip;
        return e;
    };
    const auto t0 = LoginTrust::Clock::now();
    EXPECT_EQ(t.observe(ev("ssh_success", "203.0.113.1"), t0), "203.0.113.1");
    // Two typos, then in: still the operator.
    EXPECT_FALSE(t.observe(ev("ssh_failed", "203.0.113.2"), t0));
    EXPECT_FALSE(t.observe(ev("ssh_failed", "203.0.113.2"), t0));
    EXPECT_EQ(t.observe(ev("ssh_success", "203.0.113.2"), t0), "203.0.113.2");
    // Three or more failures in the hour before: a guesser who got lucky.
    for (int i = 0; i < 5; i++) t.observe(ev("ssh_invalid_user", "203.0.113.3"), t0);
    EXPECT_FALSE(t.observe(ev("ssh_success", "203.0.113.3"), t0));
    // ... unless they are over an hour old.
    EXPECT_EQ(t.observe(ev("ssh_success", "203.0.113.3"), t0 + std::chrono::minutes(61)), "203.0.113.3");
    // Only sshd's own log counts.
    Event web = ev("ssh_success", "203.0.113.4");
    web.source = "http_log";
    EXPECT_FALSE(t.observe(web, t0));
}

TEST(BanGuardTrust, TrustedAddressesAreSkippedUntilTheyExpire) {
    BanGuard g;
    const auto now = BanGuard::Clock::now();
    g.trust("203.0.113.9", now + std::chrono::hours(24), now);
    g.trust("2001:db8:7::5", now + std::chrono::hours(24), now);
    EXPECT_EQ(g.evaluate("203.0.113.9", false, 600, now).verdict, BanVerdict::Trusted);
    // A range covering a trusted address is refused too: an IPv6 /64.
    EXPECT_EQ(g.evaluate("2001:db8:7::/64", false, 600, now).verdict, BanVerdict::Trusted);
    EXPECT_EQ(g.evaluate("203.0.113.10", false, 600, now).verdict, BanVerdict::Block);
    EXPECT_NE(g.protection("203.0.113.9", now).find("logged in over SSH"), std::string::npos);
    EXPECT_EQ(g.protection("203.0.113.10", now), "");
    const auto later = now + std::chrono::hours(25);
    EXPECT_EQ(g.evaluate("203.0.113.9", false, 600, later).verdict, BanVerdict::Block);
    EXPECT_EQ(g.protection("203.0.113.9", later), "");
    g.add_never_block("192.0.2.53");
    EXPECT_NE(g.protection("192.0.2.53", now).find("never-block"), std::string::npos);
}

TEST_F(CommandFixture, AProtectedAddressNeedsForce) {
    runner->trust("203.0.113.9", std::chrono::hours(24));
    auto out = run("block 203.0.113.9");
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].find("refused: 203.0.113.9 is logged in over SSH recently"), 0u) << out[0];
    EXPECT_EQ(run("block 203.0.113.9 60 force"), std::vector<std::string>{"ok"});
    EXPECT_EQ(run("block 203.0.113.10"), std::vector<std::string>{"ok"});
}

TEST_F(CommandFixture, AnUnconfirmedTrialUndoesItsAutomaticBlocks) {
    blocklist->block("198.51.100.1", "SSH_BRUTE_FORCE", std::chrono::seconds(600));  // before the trial
    const auto t0 = std::chrono::steady_clock::now();
    auto out = run("mode enforce trial 5");
    EXPECT_TRUE(enforce);
    ASSERT_EQ(out.size(), 2u);
    EXPECT_NE(out[1].find("back to DETECT in 5 min"), std::string::npos);
    EXPECT_NE(run("mode")[0].find("trial: back to DETECT in"), std::string::npos);
    blocklist->block("198.51.100.2", "SSH_BRUTE_FORCE", std::chrono::seconds(600));         // automatic, during it
    blocklist->block("198.51.100.3", "manual", std::chrono::seconds(600), false, true);    // manual, during it
    std::vector<std::string> log;
    auto to_log = [&](const std::string& s) { log.push_back(s); };
    commands->tick(to_log, t0 + std::chrono::minutes(4));
    EXPECT_TRUE(enforce);
    EXPECT_TRUE(log.empty());
    commands->tick(to_log, t0 + std::chrono::minutes(6));
    EXPECT_FALSE(enforce);
    ASSERT_FALSE(log.empty());
    EXPECT_NE(log.back().find("lifted 1 automatic block"), std::string::npos) << log.back();
    storage->flush();
    std::vector<std::string> ips;
    for (const auto& d : storage->get_active_decisions()) ips.push_back(d.ip);
    std::sort(ips.begin(), ips.end());
    EXPECT_EQ(ips, (std::vector<std::string>{"198.51.100.1", "198.51.100.3"}));
    EXPECT_FALSE(commands->trial_seconds_left());
}

TEST_F(CommandFixture, AConfirmedTrialKeepsEnforcing) {
    const auto t0 = std::chrono::steady_clock::now();
    run("mode enforce trial");
    auto out = run("mode enforce");
    ASSERT_EQ(out.size(), 2u);
    EXPECT_EQ(out[1], "Trial confirmed: enforcing for good");
    std::vector<std::string> log;
    commands->tick([&](const std::string& s) { log.push_back(s); }, t0 + std::chrono::hours(2));
    EXPECT_TRUE(enforce);
    EXPECT_TRUE(log.empty());
    EXPECT_EQ(run("mode enforce trial 0")[0], "Usage: mode enforce trial [MINUTES] (1 to 1440, default 10)");
}

TEST_F(CommandFixture, WhyExplainsABlockAndUnblockAllLiftsEverything) {
    run("block 2001:db8:9::/64 600");
    run("block 203.0.113.20 600");
    storage->flush();
    auto out = run("why 2001:db8:9::42");
    ASSERT_GE(out.size(), 4u);
    EXPECT_EQ(out[0], "2001:db8:9::42:");
    EXPECT_NE(out[1].find("Blocked: as part of 2001:db8:9::/64"), std::string::npos) << out[1];
    EXPECT_NE(out[1].find("a manual block"), std::string::npos);
    EXPECT_EQ(out[2], "  To lift it: engine-cli unblock 2001:db8:9::/64");
    auto plain = run("why 198.51.100.200");
    EXPECT_EQ(plain[1], "  Blocked: no");
    EXPECT_NE(std::find(plain.begin(), plain.end(), "Alerts:"), plain.end());
    EXPECT_EQ(run("unblock all"), std::vector<std::string>{"lifted 2 block(s)"});
    storage->flush();
    EXPECT_TRUE(storage->get_active_decisions().empty());
}
