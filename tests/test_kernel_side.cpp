// SPDX-License-Identifier: MIT
// Port blocks, slow-downs and the port filter, outside the kernel: ports
// as text, the ports of a service, filter.yaml, what the filter writes,
// what listens here, scoped decisions in storage, in /decisions and in
// BlockList, and block steps with ports: or throttle:. (The XDP program
// itself is tested in the kernel by tools/xdp_prog_test.cpp.)
#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "blocklist.h"
#include "lapi_client.h"
#include "playbook_runner.h"
#include "port_filter.h"
#include "scope.h"
#include "service_ports.h"
#include "storage.h"
#include "test_support.h"

namespace fs = std::filesystem;

namespace {

std::string fresh_dir(const std::string& name) {
    const std::string d = tmp_path(name) + std::to_string(getpid());
    fs::remove_all(d);
    fs::create_directories(d);
    return d;
}

struct Db {
    std::string path;
    std::unique_ptr<Storage> storage;
    explicit Db(const std::string& name) : path(tmp_path(name) + std::to_string(getpid()) + ".db") {
        for (const char* s : {"", "-wal", "-shm"}) std::remove((path + s).c_str());
        storage = std::make_unique<Storage>(path);
    }
    ~Db() {
        storage.reset();
        for (const char* s : {"", "-wal", "-shm"}) std::remove((path + s).c_str());
    }
};

}  // namespace

// --- ports as text ------------------------------------------------------------------

TEST(ScopeTest, ParsesPorts) {
    auto p = scope::parse_ports("tcp/2222, tcp/22,udp/53,22");
    ASSERT_TRUE(p);
    EXPECT_EQ(scope::format_ports(*p), "tcp/22,tcp/2222,udp/53");
    EXPECT_TRUE(scope::parse_ports("")->empty());
    std::string why;
    EXPECT_FALSE(scope::parse_ports("sctp/22", &why));
    EXPECT_NE(why.find("tcp or udp"), std::string::npos);
    EXPECT_FALSE(scope::parse_ports("tcp/0"));
    EXPECT_FALSE(scope::parse_ports("tcp/65536"));
    EXPECT_FALSE(scope::parse_ports("tcp/80-90"));  // ranges only for the filter
    auto r = scope::parse_one("UDP/8000-8100", true);
    ASSERT_TRUE(r);
    EXPECT_EQ(r->proto, IPPROTO_UDP);
    EXPECT_EQ(r->first, 8000);
    EXPECT_EQ(r->last, 8100);
    EXPECT_FALSE(scope::parse_one("tcp/90-80", true));
}

TEST(ServicePortsTest, SshFromItsConfig) {
    const std::string d = fresh_dir("sshcfg_");
    EXPECT_EQ(scope::format_ports(svcports::ssh_ports(d)), "tcp/22");  // nothing there
    fs::create_directories(d + "/sshd_config.d");
    std::ofstream(d + "/sshd_config") << "# Port 9999\nport 2222\nPermitRootLogin no\nMatch User x\n  Port 7777\n";
    std::ofstream(d + "/sshd_config.d/10-more.conf") << "Port=2200\n";
    std::ofstream(d + "/sshd_config.d/notes.txt") << "Port 1\n";
    EXPECT_EQ(scope::format_ports(svcports::ssh_ports(d)), "tcp/2200,tcp/2222");
    EXPECT_EQ(scope::format_ports(svcports::for_service("web")), "tcp/80,tcp/443,udp/443");
    EXPECT_EQ(svcports::for_service("mail").size(), 7u);
    EXPECT_TRUE(svcports::for_service("net").empty());
    fs::remove_all(d);
}

// --- filter.yaml ----------------------------------------------------------------------

TEST(PortFilterTest, ParsesAndChecks) {
    std::string err;
    auto c = portfilter::parse(
        "mode: on\nopen: [tcp/22, tcp/80, tcp/443, udp/51820, tcp/8000-8002]\n"
        "only_from:\n  tcp/5432: [10.0.0.0/8, 2001:db8::/32]\n  udp/161: 192.0.2.7\n",
        err);
    ASSERT_TRUE(c) << err;
    EXPECT_EQ(c->mode, static_cast<std::uint32_t>(FILTER_ON));
    EXPECT_EQ(c->open.size(), 5u);
    ASSERT_EQ(c->only_from.size(), 2u);
    EXPECT_EQ((c->only_from[{IPPROTO_TCP, 5432}].size()), 2u);
    EXPECT_EQ(portfilter::reach(*c, {IPPROTO_TCP, 8001}), portfilter::Reach::Open);
    EXPECT_EQ(portfilter::reach(*c, {IPPROTO_TCP, 5432}), portfilter::Reach::Some);
    EXPECT_EQ(portfilter::reach(*c, {IPPROTO_TCP, 3306}), portfilter::Reach::Closed);
    EXPECT_EQ(portfilter::reach(*c, {IPPROTO_UDP, 68}), portfilter::Reach::Open);  // DHCP client

    for (const char* bad : {"mode: maybe\n", "open: tcp/22\n", "open: [ftp/21]\n", "colour: red\n",
                            "open: [tcp/22]\nonly_from:\n  tcp/22: [10.0.0.0/8]\n",
                            "only_from:\n  tcp/22: [not-an-address]\n", "only_from:\n  tcp/1-2000: [10.0.0.0/8]\n"}) {
        std::string e;
        EXPECT_FALSE(portfilter::parse(bad, e)) << bad;
        EXPECT_FALSE(e.empty()) << bad;
    }
    std::string e;
    auto empty = portfilter::parse("", e);
    ASSERT_TRUE(empty);
    EXPECT_EQ(empty->mode, static_cast<std::uint32_t>(FILTER_OFF));
}

TEST(PortFilterTest, KernelWordsAndSources) {
    std::string err;
    auto c = portfilter::parse("mode: test\nopen: [tcp/22, tcp/80-81]\nonly_from:\n  udp/53: [10.1.0.0/16]\n", err);
    ASSERT_TRUE(c) << err;
    const auto w = portfilter::words(*c);
    ASSERT_EQ(w.size(), static_cast<std::size_t>(PORT_FILTER_ENTRIES));
    auto state = [&](unsigned pidx, unsigned port) {
        const unsigned bit = pidx * 65536 + port;
        return (w[bit >> 5] >> ((bit & 31) * 2)) & 3;
    };
    EXPECT_EQ(state(0, 22), static_cast<std::uint64_t>(PORT_OPEN));
    EXPECT_EQ(state(0, 80), static_cast<std::uint64_t>(PORT_OPEN));
    EXPECT_EQ(state(0, 81), static_cast<std::uint64_t>(PORT_OPEN));
    EXPECT_EQ(state(0, 82), static_cast<std::uint64_t>(PORT_CLOSED));
    EXPECT_EQ(state(1, 22), static_cast<std::uint64_t>(PORT_CLOSED));
    EXPECT_EQ(state(1, 53), static_cast<std::uint64_t>(PORT_SOURCES));
    EXPECT_EQ(state(1, 68), static_cast<std::uint64_t>(PORT_OPEN));
    const auto keys = portfilter::source_keys(*c);
    ASSERT_EQ(keys.size(), 1u);
    EXPECT_EQ(keys[0].prefixlen, 32u + 112u);  // 10.1.0.0/16 is ::ffff:10.1.0.0/112
    EXPECT_EQ(keys[0].proto, IPPROTO_UDP);
    EXPECT_EQ(keys[0].port, htons(53));
}

TEST(PortFilterTest, WhatListensHere) {
    const std::string d = fresh_dir("procnet_");
    fs::create_directories(d + "/net");
    const std::string head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    std::ofstream(d + "/net/tcp") << head
                                  << "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 1\n"
                                  << "   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 2\n"
                                  << "   2: 0A00000A:01BB 0B00000A:D431 01 00000000:00000000 00:00000000 00000000     0 0 3\n";
    std::ofstream(d + "/net/tcp6") << head
                                   << "   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 0 0 0 0 0 4\n"
                                   << "   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0 0 0 0 0 5\n";
    std::ofstream(d + "/net/udp") << head
                                  << "   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0 0 6\n"
                                  << "   1: 00000000:A1B2 00000000:0000 07 00000000:00000000 00:00000000 00000000     0 0 7\n";
    std::ofstream(d + "/net/udp6") << head;
    const auto l = portfilter::listeners(d);
    std::vector<std::string> got;
    for (const auto& x : l) got.push_back(scope::format_ports({x.port}));
    EXPECT_EQ(got, (std::vector<std::string>{"tcp/22", "tcp/80", "udp/53"}));  // no loopback, no reply ports
    std::string err;
    auto c = portfilter::parse("mode: on\nopen: [tcp/80]\nonly_from:\n  tcp/22: [10.0.0.0/8]\n", err);
    ASSERT_TRUE(c);
    const auto closed = portfilter::closed_listeners(*c, l);
    ASSERT_EQ(closed.size(), 1u);
    EXPECT_EQ(scope::format_ports(closed), "udp/53");
    fs::remove_all(d);
}

// --- scoped decisions -------------------------------------------------------------------

TEST(ScopedDecisionsTest, StoredLatestWinsAndUnscoped) {
    Db db("scoped_store_");
    const long long future = static_cast<long long>(std::time(nullptr)) + 600;
    ASSERT_TRUE(db.storage->insert_scoped({"203.0.113.5", "block_ports", "tcp/22", 0, "R", "R", future, 600, "h"}));
    ASSERT_TRUE(db.storage->insert_scoped({"203.0.113.6", "throttle", "", 20, "R", "R", 0, 0, "h"}));
    ASSERT_TRUE(db.storage->insert_scoped({"203.0.113.7", "block_ports", "tcp/80", 0, "R", "R", 1, 600, "h"}));
    auto s = db.storage->get_active_scoped();
    ASSERT_EQ(s.size(), 2u);  // the third has expired
    EXPECT_EQ(s[0].ip, "203.0.113.5");
    EXPECT_EQ(s[0].ports, "tcp/22");
    EXPECT_EQ(s[1].rate, 20);
    db.storage->insert_scoped({"203.0.113.5", "unscope", "", 0, "manual unblock", "", 0, 0, "h"});
    s = db.storage->get_active_scoped();
    ASSERT_EQ(s.size(), 1u);
    EXPECT_EQ(s[0].ip, "203.0.113.6");
    // Full blocks are unaffected, and old bouncers' /decisions don't see these.
    EXPECT_TRUE(db.storage->get_active_decisions().empty());
}

TEST(ScopedDecisionsTest, BouncersParseThemApart) {
    const std::string body = R"([
        {"ip":"203.0.113.1","action":"block","expires_at_unix":0},
        {"ip":"203.0.113.2","action":"block_ports","ports":["tcp/22","tcp/2222"],"expires_at_unix":0},
        {"ip":"203.0.113.3","action":"throttle","rate":20,"ports":[],"expires_at_unix":100},
        {"ip":"203.0.113.3","action":"block_ports","ports":["tcp/80"],"expires_at_unix":50},
        {"ip":"203.0.113.4","action":"throttle","rate":0,"ports":[]},
        {"ip":"203.0.113.5","action":"block_ports","ports":[]},
        {"ip":"203.0.113.6","action":"block_ports","ports":["tcp/1","tcp/2","tcp/3","tcp/4","tcp/5","tcp/6","tcp/7","tcp/8","tcp/9"]},
        {"ip":"10.0.0.0/8","action":"block_ports","ports":["tcp/22"]},
        {"ip":"203.0.113.9","ports":["tcp/22"]}
    ])";
    std::unordered_map<std::string, long long> full;
    std::string err;
    ASSERT_TRUE(parse_decisions(body, full, err));
    EXPECT_EQ(full.size(), 2u);  // the block, and an entry without action (an old engine)
    EXPECT_TRUE(full.count("203.0.113.1"));
    EXPECT_TRUE(full.count("203.0.113.9"));
    const auto scoped = parse_scoped(body, PrefixLimits{16, 48});
    EXPECT_EQ(scoped.size(), 2u);
    ASSERT_TRUE(scoped.count("203.0.113.2"));
    EXPECT_EQ(scope::format_ports(scoped.at("203.0.113.2").ports), "tcp/22,tcp/2222");
    ASSERT_TRUE(scoped.count("203.0.113.3"));
    EXPECT_EQ(scoped.at("203.0.113.3").rate, 0u);  // the port block wins over the slow-down
    EXPECT_EQ(scoped.at("203.0.113.3").expires, 50);
}

TEST(ScopedDecisionsTest, BlockListMergesAndRanks) {
    Db db("scoped_bl_");
    BlockList bl(-1, -1, -1, -1, {"192.0.2.0/24"}, db.storage.get());
    std::string what;
    using S = BlockList::Scoped;
    EXPECT_EQ(bl.block_scoped("203.0.113.5", {{IPPROTO_TCP, 22}}, 0, "SSH", std::chrono::seconds(600), &what),
              S::Recorded);
    EXPECT_EQ(what, "block tcp/22");
    // a second port block on the same address: both ports, the later end
    EXPECT_EQ(bl.block_scoped("203.0.113.5", {{IPPROTO_TCP, 80}}, 0, "WEB", std::chrono::seconds(60), &what),
              S::Recorded);
    EXPECT_EQ(what, "block tcp/22,tcp/80");
    auto s = db.storage->get_active_scoped();
    ASSERT_EQ(s.size(), 1u);
    EXPECT_EQ(s[0].ports, "tcp/22,tcp/80");
    EXPECT_GT(s[0].expires_at_unix, static_cast<long long>(std::time(nullptr)) + 500);
    // a slow-down doesn't replace a port block
    EXPECT_EQ(bl.block_scoped("203.0.113.5", {}, 20, "WEB", std::chrono::seconds(600), &what), S::KeptPortBlock);
    // a port block replaces a slow-down
    EXPECT_EQ(bl.block_scoped("203.0.113.6", {}, 20, "WEB", std::chrono::seconds(600), &what), S::Recorded);
    EXPECT_EQ(what, "throttle 20/s");
    EXPECT_EQ(bl.block_scoped("203.0.113.6", {{IPPROTO_TCP, 443}}, 0, "WEB", std::chrono::seconds(600), &what),
              S::Recorded);
    EXPECT_EQ(what, "block tcp/443");
    // a full block in force: nothing to add
    ASSERT_TRUE(bl.block("203.0.113.7", "R", std::chrono::seconds(600)));
    EXPECT_EQ(bl.block_scoped("203.0.113.7", {{IPPROTO_TCP, 22}}, 0, "SSH", std::chrono::seconds(600), &what),
              S::AlreadyBlocked);
    // refused: allowlisted, nothing asked, too many ports
    EXPECT_EQ(bl.block_scoped("192.0.2.9", {{IPPROTO_TCP, 22}}, 0, "SSH", std::chrono::seconds(600)), S::Refused);
    EXPECT_EQ(bl.block_scoped("203.0.113.8", {}, 0, "SSH", std::chrono::seconds(600)), S::Refused);
    std::vector<scope::Port> nine;
    for (std::uint16_t p = 1; p <= 9; p++) nine.push_back({IPPROTO_TCP, p});
    EXPECT_EQ(bl.block_scoped("203.0.113.8", nine, 0, "SSH", std::chrono::seconds(600)), S::Refused);
    // unblock ends it
    EXPECT_TRUE(bl.unblock("203.0.113.5"));
    s = db.storage->get_active_scoped();
    ASSERT_EQ(s.size(), 1u);
    EXPECT_EQ(s[0].ip, "203.0.113.6");
    std::vector<std::string> shown;
    bl.print_blocked([&](const std::string& l) { shown.push_back(l); });
    bool listed = false;
    for (const auto& l : shown) listed |= l.find("203.0.113.6 block tcp/443") != std::string::npos;
    EXPECT_TRUE(listed);
}

// --- block steps with ports: or throttle: ----------------------------------------------

namespace {
struct Runner {
    std::string dir;
    std::vector<ActionRecord> records;
    int full_blocks = 0;
    std::vector<std::string> scoped_calls;
    int scoped_result = 0;
    std::unique_ptr<PlaybookRunner> runner;

    explicit Runner(const std::string& yaml) {
        dir = fresh_dir("pb_scope_");
        std::ofstream(dir + "/pb.yaml") << yaml;
        runner = std::make_unique<PlaybookRunner>(
            dir + "/pb.yaml", dir + "/known.txt", dir + "/bl.txt",
            [this](const std::string&, const std::string&, int) {
                full_blocks++;
                return 0;
            },
            [this](const ActionRecord& a) { records.push_back(a); }, [](const Alert&) {},
            [](const std::string&) { return 0; }, [](const std::string&) {});
        runner->set_scoped_block([this](const std::string& ip, const Alert& a, int secs, const BlockScope& sc,
                                        std::string& what) {
            scoped_calls.push_back(ip + " " + a.rule + " " + std::to_string(secs) + (sc.service ? " service" : "") +
                                   " " + scope::format_ports(sc.ports) + " " + std::to_string(sc.rate));
            what = scoped_result == 2 ? "slow-down needs bouncer-xdp" : sc.rate ? "throttle 20/s" : "block tcp/22";
            return scoped_result;
        });
    }
    ~Runner() { fs::remove_all(dir); }
};

Alert alert_for(const std::string& rule) {
    Alert a;
    a.rule = rule;
    a.src_ip = "203.0.113.5";
    a.action = "block";
    a.block_seconds = 600;
    a.service = "ssh";
    a.ts_iso = "2026-12-20T10:00:00Z";
    return a;
}
}  // namespace

TEST(BlockStepScopeTest, PortsAndThrottleGoToTheScopedStep) {
    Runner r("SSH:\n  - step: block\n    ports: service\n  - step: record\n"
             "WEB:\n  - step: block\n    ports: [tcp/443, tcp/80]\n    throttle: 20\n  - step: record\n"
             "ALL:\n  - step: block\n  - step: record\n");
    ASSERT_NE(r.runner->scope_of("SSH"), nullptr);
    EXPECT_TRUE(r.runner->scope_of("SSH")->service);
    EXPECT_EQ(r.runner->scope_of("ALL"), nullptr);
    auto a = alert_for("SSH");
    r.runner->execute(a);
    auto w = alert_for("WEB");
    w.src_ip = "203.0.113.6";
    r.runner->execute(w);
    auto all = alert_for("ALL");
    all.src_ip = "203.0.113.7";
    r.runner->execute(all);
    ASSERT_EQ(r.scoped_calls.size(), 2u);
    EXPECT_EQ(r.scoped_calls[0], "203.0.113.5 SSH 600 service  0");
    EXPECT_EQ(r.scoped_calls[1], "203.0.113.6 WEB 600 tcp/80,tcp/443 20");
    EXPECT_EQ(r.full_blocks, 1);
    ASSERT_EQ(r.records.size(), 3u);
    EXPECT_EQ(r.records[0].action, "block tcp/22");
    EXPECT_EQ(r.records[1].action, "throttle 20/s");
    EXPECT_EQ(r.records[2].action, "block");
}

TEST(BlockStepScopeTest, NotPossibleIsRecordedAsSkipped) {
    Runner r("WEB:\n  - step: block\n    throttle: 20\n  - step: record\n");
    r.scoped_result = 2;
    auto a = alert_for("WEB");
    r.runner->execute(a);
    ASSERT_EQ(r.records.size(), 1u);
    EXPECT_EQ(r.records[0].action, "skipped: slow-down needs bouncer-xdp");
}

TEST(BlockStepScopeTest, BadSettingsAreRefused) {
    for (const char* bad : {"R:\n  - step: block\n    ports: everything\n",
                            "R:\n  - step: block\n    ports: [ftp/21]\n",
                            "R:\n  - step: block\n    ports: [tcp/1, tcp/2, tcp/3, tcp/4, tcp/5, tcp/6, tcp/7, tcp/8, tcp/9]\n",
                            "R:\n  - step: block\n    throttle: 0\n", "R:\n  - step: notify\n    ports: service\n"}) {
        EXPECT_THROW(Runner r(bad), std::runtime_error) << bad;
    }
}
