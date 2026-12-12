// SPDX-License-Identifier: MIT
// Tests for the SHIPPED parsers/s01-parse/ssh-auth.yaml (not an inline copy),
// plus the detection-vs-display field cap and the tailer's partial-line
// handling. Run from the repo root (same as the rest of `make test`).
#include <gtest/gtest.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>
#include "log_parser.h"
#include "log_tailer.h"
#include "text_util.h"
#include "test_support.h"

namespace {

bool parse_ssh(const std::string& line, std::unordered_map<std::string, std::string>& f) {
    static LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    return parser.parse(line, f);
}

} // namespace

TEST(SshParserTest, ClassicSyslogPasswordFailure) {
    std::unordered_map<std::string, std::string> f;
    ASSERT_TRUE(parse_ssh("Nov 29 10:00:00 host sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 40000 ssh2", f));
    EXPECT_EQ(f["user"], "admin");
    EXPECT_EQ(f["ip"], "203.0.113.9");
}

TEST(SshParserTest, ValidUserAndSingleDigitDay) {
    std::unordered_map<std::string, std::string> f;
    ASSERT_TRUE(parse_ssh("Dec  2 07:05:09 web1 sshd[99]: Failed password for root from 198.51.100.7 port 22022 ssh2", f));
    EXPECT_EQ(f["user"], "root");
    EXPECT_EQ(f["ip"], "198.51.100.7");
}

TEST(SshParserTest, IsoTimestampAndSessionBinary) {
    std::unordered_map<std::string, std::string> f;
    ASSERT_TRUE(parse_ssh("2026-12-02T07:05:09.123456+00:00 web1 sshd-session[4321]: Failed password for bob from 192.0.2.5 port 5000 ssh2", f));
    EXPECT_EQ(f["ip"], "192.0.2.5");
}

TEST(SshParserTest, PublickeyFailureWithoutSsh2Suffix) {
    std::unordered_map<std::string, std::string> f;
    ASSERT_TRUE(parse_ssh("Nov 29 10:00:00 host sshd[1]: Failed publickey for carol from 192.0.2.8 port 61000", f));
    EXPECT_EQ(f["user"], "carol");
    EXPECT_EQ(f["ip"], "192.0.2.8");
}

// A username is attacker-chosen and sshd logs it verbatim. It must never let
// the attacker pick which IP the failure is attributed to.
TEST(SshParserTest, UsernameCannotForgeSourceIp) {
    std::unordered_map<std::string, std::string> f;
    ASSERT_TRUE(parse_ssh(
        "Nov 29 10:00:00 host sshd[1]: Failed password for invalid user x from 8.8.8.8 port 1 ssh2 "
        "from 203.0.113.50 port 40000 ssh2", f));
    EXPECT_EQ(f["ip"], "203.0.113.50");
}

TEST(SshParserTest, FakeFailureEmbeddedInAnotherMessageIsIgnored) {
    std::unordered_map<std::string, std::string> f;
    // sshd logs "Invalid user <name> from <ip> port <n>" for unknown users; the
    // name here smuggles in a complete fake "Failed password" record. It must
    // be read as what it is - an invalid-user record from the real source -
    // never as a failed login from 8.8.8.8.
    static LogParser parser("config/parsers/s01-parse/ssh-auth.yaml");
    ParsedLine p;
    ASSERT_TRUE(parser.parse_line(
        "Nov 29 10:00:00 host sshd[1]: Invalid user Failed password for root from 8.8.8.8 port 1 ssh2 from 203.0.113.50 port 40000", p));
    EXPECT_EQ(p.emit_type, "ssh_invalid_user");
    EXPECT_EQ(p.fields["ip"], "203.0.113.50");
    EXPECT_FALSE(parse_ssh(
        "Nov 29 10:00:00 host cron[7]: note Failed password for root from 8.8.8.8 port 1 ssh2", f));
    EXPECT_FALSE(parse_ssh("Failed password for root from 8.8.8.8 port 1 ssh2", f));
}

TEST(SshParserTest, UsernameWithSpacesIsKeptWhole) {
    std::unordered_map<std::string, std::string> f;
    ASSERT_TRUE(parse_ssh("Nov 29 10:00:00 host sshd[1]: Failed password for invalid user a b c from 203.0.113.9 port 40000 ssh2", f));
    EXPECT_EQ(f["user"], "a b c");
    EXPECT_EQ(f["ip"], "203.0.113.9");
}

TEST(SshParserTest, LongUsernameIsNotTruncatedForDetection) {
    std::unordered_map<std::string, std::string> f;
    std::string user(1000, 'u');
    ASSERT_TRUE(parse_ssh("Nov 29 10:00:00 host sshd[1]: Failed password for invalid user " + user +
                          " from 203.0.113.9 port 40000 ssh2", f));
    EXPECT_EQ(f["user"].size(), 1000u);
    EXPECT_EQ(sanitize_utf8(f["user"], kDisplayFieldCap).size(), 128u);
}

TEST(TextUtilCapTest, DetectionCapIsLargerThanDisplayCap) {
    std::string s(5000, 'A');
    EXPECT_EQ(sanitize_utf8(s).size(), kDisplayFieldCap);
    EXPECT_EQ(sanitize_utf8(s, kDetectionFieldCap).size(), 5000u);
    EXPECT_EQ(sanitize_utf8(s, 10).size(), 10u);
}

// A writer that is mid-line when we poll must not produce a torn line.
TEST(LogTailerPartialLineTest, FragmentIsHeldUntilNewline) {
    std::string path = tmp_path("test_tailer_partial_") + std::to_string(getpid()) + ".log";
    std::filesystem::remove(path);
    { std::ofstream out(path); }

    std::vector<std::string> lines;
    std::mutex mtx;
    std::jthread t([&](std::stop_token st) {
        LogTailer tailer(path, [&](const std::string& l) {
            std::lock_guard<std::mutex> lock(mtx);
            lines.push_back(l);
        });
        tailer.run(st);
    });
    auto wait_for = [&](size_t n) {
        for (int i = 0; i < 30; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            std::lock_guard<std::mutex> lock(mtx);
            if (lines.size() == n) return true;
        }
        return false;
    };

    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    {
        std::ofstream out(path, std::ios::app);
        out << "Nov 29 10:00:00 host sshd[1]: Failed password for ro";
        out.flush();
        std::this_thread::sleep_for(std::chrono::milliseconds(600)); // several polls pass mid-line
        {
            std::lock_guard<std::mutex> lock(mtx);
            EXPECT_EQ(lines.size(), 0u) << "torn fragment must not be delivered";
        }
        out << "ot from 203.0.113.9 port 40000 ssh2\n";
    }
    EXPECT_TRUE(wait_for(1));

    t.request_stop();
    t.join();
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_EQ(lines[0], "Nov 29 10:00:00 host sshd[1]: Failed password for root from 203.0.113.9 port 40000 ssh2");
    std::filesystem::remove(path);
}
