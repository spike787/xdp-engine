// SPDX-License-Identifier: MIT
// The engine-cli socket protocol (control.h) and the bouncers' Local API
// client (lapi_client.h).
#include <gtest/gtest.h>
#include <httplib.h>
#include <grp.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <random>
#include <set>
#include <string>
#include <thread>

#include "control.h"
#include "lapi_client.h"

namespace {

struct SocketPair {
    int a = -1, b = -1;
    SocketPair() {
        int fds[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0) {
            a = fds[0];
            b = fds[1];
        }
    }
    ~SocketPair() {
        if (a >= 0) close(a);
        if (b >= 0) close(b);
    }
    void send_str(const std::string& s) const { ASSERT_EQ(write(a, s.data(), s.size()), static_cast<ssize_t>(s.size())); }
};

}  // namespace

TEST(ControlRead, LineWithNewline) {
    SocketPair p;
    p.send_str("block 198.51.100.7\n");
    std::string cmd;
    EXPECT_EQ(read_command(p.b, cmd, 1000), ReadStatus::Ok);
    EXPECT_EQ(cmd, "block 198.51.100.7");
}

TEST(ControlRead, TrailingSpaceAndCarriageReturnTrimmed) {
    SocketPair p;
    p.send_str("quit \r\n");
    std::string cmd;
    EXPECT_EQ(read_command(p.b, cmd, 1000), ReadStatus::Ok);
    EXPECT_EQ(cmd, "quit");
}

TEST(ControlRead, CommandSplitAcrossWritesWithoutNewline) {
    SocketPair p;
    p.send_str("exp");
    std::thread later([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        p.send_str("ort all");
        shutdown(p.a, SHUT_WR);
    });
    std::string cmd;
    EXPECT_EQ(read_command(p.b, cmd, 1000), ReadStatus::Ok);
    EXPECT_EQ(cmd, "export all");
    later.join();
}

TEST(ControlRead, OldClientWithoutNewlineStillWorksAfterTimeout) {
    SocketPair p;
    p.send_str("stats");
    std::string cmd;
    EXPECT_EQ(read_command(p.b, cmd, 100), ReadStatus::Ok);
    EXPECT_EQ(cmd, "stats");
}

TEST(ControlRead, NothingSent) {
    SocketPair p;
    std::string cmd;
    EXPECT_EQ(read_command(p.b, cmd, 100), ReadStatus::Timeout);
    shutdown(p.a, SHUT_WR);
    EXPECT_EQ(read_command(p.b, cmd, 100), ReadStatus::Empty);
}

TEST(ControlRead, TooLong) {
    SocketPair p;
    p.send_str(std::string(kMaxCommandBytes + 10, 'a') + "\n");
    std::string cmd;
    EXPECT_EQ(read_command(p.b, cmd, 1000), ReadStatus::TooLong);
}

TEST(ControlRead, LongestAllowedCommand) {
    SocketPair p;
    p.send_str(std::string(kMaxCommandBytes, 'a') + "\n");
    std::string cmd;
    EXPECT_EQ(read_command(p.b, cmd, 1000), ReadStatus::Ok);
    EXPECT_EQ(cmd.size(), kMaxCommandBytes);
}

TEST(ControlWrite, LargeReplyArrivesWhole) {
    SocketPair p;
    const std::string big(1 << 20, 'x');
    std::string got;
    std::thread reader([&] {
        char buf[65536];
        ssize_t n;
        while ((n = read(p.a, buf, sizeof buf)) > 0) got.append(buf, static_cast<std::size_t>(n));
    });
    EXPECT_TRUE(write_all(p.b, big));
    shutdown(p.b, SHUT_WR);
    reader.join();
    EXPECT_EQ(got.size(), big.size());
}

TEST(ControlWrite, PeerGoneIsAnErrorNotASignal) {
    SocketPair p;
    close(p.a);
    p.a = -1;
    EXPECT_FALSE(write_all(p.b, "hello\n"));  // SIGPIPE would kill the test binary
}

TEST(LapiPoll, IntervalParsing) {
    EXPECT_EQ(parse_poll_interval("2"), 2);
    EXPECT_EQ(parse_poll_interval("1"), 1);
    EXPECT_EQ(parse_poll_interval("3600"), 3600);
    for (const char* bad : {"", "0", "3601", "-1", "abc", "2s", " 5", "1e3", "99999", "0.5"}) {
        EXPECT_FALSE(parse_poll_interval(bad).has_value()) << bad;
    }
}

TEST(LapiPoll, JitterStaysWithinTenPercent) {
    std::mt19937 rng{42};
    std::set<long> seen;
    for (int i = 0; i < 1000; ++i) {
        const long ms = jittered_interval(2, rng).count();
        EXPECT_GE(ms, 1800);
        EXPECT_LE(ms, 2200);
        seen.insert(ms);
    }
    EXPECT_GT(seen.size(), 100u);
}

TEST(LapiPoll, SleepStopsEarlyWhenAskedTo) {
    std::atomic<bool> running{true};
    std::thread stopper([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        running = false;
    });
    const auto t0 = std::chrono::steady_clock::now();
    sleep_until_next_poll(std::chrono::seconds(30), [&] { return running.load(); });
    EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(2));
    stopper.join();
}

namespace {

struct FakeLapi {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    FakeLapi() {
        svr.Get("/decisions", [](const httplib::Request& req, httplib::Response& res) {
            if (req.get_header_value("Authorization") != "Bearer good") {
                res.status = 401;
                return;
            }
            res.set_content(R"([{"ip":"198.51.100.9"}])", "application/json");
        });
        port = svr.bind_to_any_port("127.0.0.1");
        th = std::thread([this] { svr.listen_after_bind(); });
        svr.wait_until_ready();
    }
    ~FakeLapi() {
        svr.stop();
        th.join();
    }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port); }
};

}  // namespace

TEST(LapiClientTest, FetchesWithTokenAndReusesTheConnection) {
    FakeLapi lapi;
    ASSERT_GT(lapi.port, 0);
    LapiClient client{lapi.url(), "good", {}};
    std::string body, error;
    ASSERT_TRUE(client.get_decisions(body, error)) << error;
    EXPECT_EQ(body, R"([{"ip":"198.51.100.9"}])");
    EXPECT_EQ(client.new_connections_last_request(), 1);
    ASSERT_TRUE(client.get_decisions(body, error)) << error;
    EXPECT_EQ(body, R"([{"ip":"198.51.100.9"}])");
    EXPECT_EQ(client.new_connections_last_request(), 0);  // kept alive
}

TEST(LapiClientTest, WrongTokenIsAnError) {
    FakeLapi lapi;
    LapiClient client{lapi.url(), "bad", {}};
    std::string body, error;
    EXPECT_FALSE(client.get_decisions(body, error));
    EXPECT_EQ(error, "Local API returned HTTP 401");
}

TEST(LapiClientTest, UnreachableIsAnError) {
    int port;
    {
        FakeLapi lapi;  // take a free port, then close it
        port = lapi.port;
    }
    LapiClient client{"http://127.0.0.1:" + std::to_string(port), "good", {}};
    std::string body, error;
    EXPECT_FALSE(client.get_decisions(body, error));
    EXPECT_EQ(error.rfind("Local API unreachable", 0), 0u) << error;
}

// GET /decisions' body -> canonical address or range -> expiry, shared by
// both bouncers.
TEST(LapiClient, ParsesDecisions) {
    std::unordered_map<std::string, long long> out;
    std::string error;
    ASSERT_TRUE(parse_decisions(R"([
        {"ip": "198.51.100.7", "expires_at_unix": 100},
        {"ip": "198.51.100.7", "expires_at_unix": 200},
        {"ip": "2001:DB8::1", "expires_at_unix": 0},
        {"ip": "2001:db8::1", "expires_at_unix": 50},
        {"ip": "10.0.0.0/16"},
        {"ip": "not an address"},
        "junk"
    ])", out, error)) << error;
    EXPECT_EQ(out.size(), 3u);
    EXPECT_EQ(out["198.51.100.7"], 200);   // the later expiry wins
    EXPECT_EQ(out["2001:db8::1"], 0);       // permanent wins
    EXPECT_EQ(out["10.0.0.0/16"], 0);
    EXPECT_FALSE(parse_decisions("{\"ip\": 1}", out, error));
    EXPECT_FALSE(parse_decisions("nope", out, error));
    EXPECT_EQ(out.size(), 3u);  // a failed parse leaves what was there
}

// Decisions wider than a /16 (IPv4) or /32 (IPv6) are refused by default:
// a bad or forged decision can't cut the host off from the world.
TEST(LapiClient, RefusesOverlyBroadDecisions) {
    std::unordered_map<std::string, long long> out;
    std::vector<std::string> refused;
    std::string error;
    ASSERT_TRUE(parse_decisions(R"([{"ip":"0.0.0.0/1"},{"ip":"::/1"},{"ip":"10.0.0.0/8"},)"
                                R"({"ip":"198.51.100.0/24"},{"ip":"2001:db8::/32"},{"ip":"2001:db8::/31"}])",
                                out, error, PrefixLimits{}, &refused));
    EXPECT_EQ(out.size(), 2u);
    EXPECT_TRUE(out.count("198.51.100.0/24"));
    EXPECT_TRUE(out.count("2001:db8::/32"));
    EXPECT_EQ(refused.size(), 4u);
    // configurable
    refused.clear();
    ASSERT_TRUE(parse_decisions(R"([{"ip":"10.0.0.0/8"}])", out, error, PrefixLimits{8, 32}, &refused));
    EXPECT_TRUE(out.count("10.0.0.0/8"));
    EXPECT_TRUE(refused.empty());
    EXPECT_EQ(parse_prefix_limit("16", 32), 16u);
    EXPECT_FALSE(parse_prefix_limit("33", 32).has_value());
    EXPECT_FALSE(parse_prefix_limit("x", 32).has_value());
}

// Who may command the engine: root and members of the admin group. A
// service user (here uid 65534) that isn't in it may not, even though the
// engine itself runs as a service user.
TEST(ControlAuth, OnlyRootAndTheAdminGroup) {
    if (geteuid() != 0) GTEST_SKIP() << "needs root to connect as other users";
    const std::string path = "/tmp/xdp-ctl-test-" + std::to_string(getpid()) + ".sock";
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path.c_str());
    unlink(path.c_str());
    ASSERT_EQ(bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    chmod(path.c_str(), 0666);
    ASSERT_EQ(listen(srv, 4), 0);
    const gid_t admin = 64999;
    auto connect_as = [&](uid_t uid, std::vector<gid_t> groups) {
        pid_t pid = fork();
        if (pid == 0) {
            if (setgroups(groups.size(), groups.data()) != 0 || setgid(65534) != 0 || setuid(uid) != 0) _exit(1);
            int c = socket(AF_UNIX, SOCK_STREAM, 0);
            if (connect(c, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) _exit(2);
            char b;
            (void)read(c, &b, 1);
            _exit(0);
        }
        int fd = accept(srv, nullptr, nullptr);
        bool ok = control_peer_allowed(fd, admin);
        close(fd);
        waitpid(pid, nullptr, 0);
        return ok;
    };
    EXPECT_FALSE(connect_as(65534, {}));
    EXPECT_TRUE(connect_as(65534, {admin}));
    EXPECT_TRUE(connect_as(0, {}));
    close(srv);
    unlink(path.c_str());
}
