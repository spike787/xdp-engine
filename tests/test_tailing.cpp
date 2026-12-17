// SPDX-License-Identifier: MIT
// Tailer registry, log rotation and journald input.
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>
#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <fstream>
#include <thread>
#include <vector>
#include "journal_tailer.h"
#include "log_parser.h"
#include "log_tailer.h"

namespace fs = std::filesystem;

namespace {
struct TmpDir {
    fs::path dir;
    TmpDir() {
        dir = fs::temp_directory_path() / ("tailtest_" + std::to_string(getpid()) + "_" +
                                           std::to_string(reinterpret_cast<uintptr_t>(this)));
        fs::create_directories(dir / "state");
    }
    ~TmpDir() { fs::remove_all(dir); }
    std::string log() const { return (dir / "app.log").string(); }
    std::string state() const { return (dir / "state").string(); }
};

void append(const std::string& path, const std::string& text) {
    std::ofstream(path, std::ios::app) << text;
}
}  // namespace

TEST(TailerRegistry, FirstRunStartsAtTheEnd) {
    TmpDir t;
    append(t.log(), "old 1\nold 2\n");
    std::vector<std::string> got;
    LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
    tl.poll_once();
    append(t.log(), "new 1\n");
    tl.poll_once();
    EXPECT_EQ(got, std::vector<std::string>({"new 1"}));
}

TEST(TailerRegistry, RestartResumesAndReadsWhatWasMissed) {
    TmpDir t;
    append(t.log(), "before\n");
    {
        std::vector<std::string> got;
        LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
        tl.poll_once();
        append(t.log(), "seen 1\n");
        tl.poll_once();
        ASSERT_EQ(got, std::vector<std::string>({"seen 1"}));
    }
    append(t.log(), "while down 1\nwhile down 2\n");  // engine stopped
    std::vector<std::string> got;
    LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
    tl.poll_once();
    EXPECT_EQ(got, std::vector<std::string>({"while down 1", "while down 2"}));
}

TEST(TailerRegistry, RotationWhileRunningDrainsTheOldFileFirst) {
    TmpDir t;
    std::vector<std::string> got;
    LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
    append(t.log(), "");
    tl.poll_once();
    append(t.log(), "a1\n");
    tl.poll_once();
    // logrotate renames the file; the writer still appends to the old inode
    fs::rename(t.log(), t.log() + ".1");
    append(t.log() + ".1", "a2 (late write to old file)\n");
    append(t.log(), "b1\n");
    tl.poll_once();
    EXPECT_EQ(got, std::vector<std::string>({"a1", "a2 (late write to old file)", "b1"}));
}

TEST(TailerRegistry, RotationWhileStoppedDrainsTheRotatedTail) {
    TmpDir t;
    {
        std::vector<std::string> got;
        LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
        append(t.log(), "");
        tl.poll_once();
        append(t.log(), "x1\n");
        tl.poll_once();
    }
    append(t.log(), "x2 (missed)\n");
    fs::rename(t.log(), t.log() + "-20261209");  // dateext-style rotation
    append(t.log(), "y1\n");
    std::vector<std::string> got;
    LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
    tl.poll_once();
    EXPECT_EQ(got, std::vector<std::string>({"x2 (missed)", "y1"}));
}

TEST(TailerRegistry, TruncationRestartsAtZero) {
    TmpDir t;
    std::vector<std::string> got;
    LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
    append(t.log(), "");
    tl.poll_once();
    append(t.log(), "long line number one\n");
    tl.poll_once();
    { std::ofstream(t.log(), std::ios::trunc) << "z\n"; }  // copytruncate + new write
    tl.poll_once();
    EXPECT_EQ(got, std::vector<std::string>({"long line number one", "z"}));
}

TEST(TailerRegistry, PartialLineHeldAndNotCommitted) {
    TmpDir t;
    std::vector<std::string> got;
    LogTailer tl(t.log(), [&](const std::string& l) { got.push_back(l); }, t.state());
    append(t.log(), "");
    tl.poll_once();
    append(t.log(), "half");
    tl.poll_once();
    EXPECT_TRUE(got.empty());
    EXPECT_EQ(tl.committed_offset(), 0);
    append(t.log(), " done\n");
    tl.poll_once();
    EXPECT_EQ(got, std::vector<std::string>({"half done"}));
}

// ---------------- journald ----------------
TEST(JournalTailer, EntryBecomesAParsableSshdLine) {
    std::string line, cursor;
    ASSERT_TRUE(JournalTailer::entry_to_line(
        R"({"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1796838858123456","_HOSTNAME":"web1",)"
        R"("_COMM":"sshd","_UID":"0","_PID":"4242","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"1",)"
        R"("MESSAGE":"Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2"})",
        line, cursor));
    EXPECT_EQ(cursor, "s=abc;i=1");
    EXPECT_EQ(line, "2026-12-09T17:54:18.123Z web1 sshd[4242]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2");
    LogParser p("config/parsers/s01-parse/ssh-auth.yaml");
    ParsedLine r;
    ASSERT_TRUE(p.parse_line(line, r));
    EXPECT_EQ(r.emit_type, "ssh_failed");
    EXPECT_EQ(r.fields["ip"], "203.0.113.9");
    EXPECT_EQ(r.event_time_ms, 1796838858123);
}

TEST(JournalTailer, ByteArrayMessagesAndNewlinesAreHandled) {
    std::string line, cursor;
    // "Accepted\npassword" as journald's byte-array form (non-UTF-8-safe export)
    ASSERT_TRUE(JournalTailer::entry_to_line(
        R"({"__REALTIME_TIMESTAMP":"1796838858000000","_COMM":"sshd","_UID":"0","_PID":"9",)"
        R"("MESSAGE":[65,99,99,101,112,116,101,100,10,112,97,115,115]})", line, cursor));
    EXPECT_EQ(line, "2026-12-09T17:54:18.000Z localhost sshd[9]: Accepted pass");
    EXPECT_FALSE(JournalTailer::entry_to_line("not json", line, cursor));
    EXPECT_FALSE(JournalTailer::entry_to_line(R"({"MESSAGE":"x","_COMM":"sshd","_UID":"0"})", line, cursor));
}

// `logger -t sshd` sets SYSLOG_IDENTIFIER, which anyone can do; journald's
// own _COMM and _UID say who really wrote the entry.
TEST(JournalTailer, ForgedSshdEntriesAreIgnored) {
    std::string line, cursor;
    const std::string forged =
        R"({"__REALTIME_TIMESTAMP":"1796838858000000","_COMM":"logger","_UID":"30033","_PID":"77",)"
        R"("SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"4242",)"
        R"("MESSAGE":"Failed password for root from 203.0.113.50 port 50001 ssh2"})";
    EXPECT_FALSE(JournalTailer::entry_to_line(forged, line, cursor));
    // A process that names itself sshd but isn't root
    EXPECT_FALSE(JournalTailer::entry_to_line(
        R"({"__REALTIME_TIMESTAMP":"1796838858000000","_COMM":"sshd","_UID":"1000","_PID":"5",)"
        R"("MESSAGE":"Failed password for root from 203.0.113.50 port 50001 ssh2"})",
        line, cursor));
    // The newer sshd-session process
    EXPECT_TRUE(JournalTailer::entry_to_line(
        R"({"__REALTIME_TIMESTAMP":"1796838858000000","_COMM":"sshd-session","_UID":"0","_PID":"6",)"
        R"("MESSAGE":"Failed password for root from 203.0.113.50 port 50001 ssh2"})",
        line, cursor));
    EXPECT_NE(line.find(" sshd-session[6]: "), std::string::npos) << line;
}

TEST(JournalTailer, FollowsJournalctlAndResumesFromSavedCursor) {
    TmpDir t;
    std::string fake = (t.dir / "journalctl").string();
    std::string args_log = (t.dir / "args.log").string();
    {
        std::ofstream f(fake);
        f << "#!/bin/sh\n"
          << "echo \"$@\" >> " << args_log << "\n"
          << "n=$(wc -l < " << args_log << ")\n"
          << "echo '{\"__CURSOR\":\"c'$n'\",\"__REALTIME_TIMESTAMP\":\"1796838858000000\",\"_COMM\":\"sshd\","
             "\"_UID\":\"0\",\"_PID\":\"1\",\"MESSAGE\":\"Failed password for root from 203.0.113.9 port 4000 ssh2\"}'\n"
          << "sleep 30\n";
    }
    fs::permissions(fake, fs::perms::owner_all);
    auto run_once = [&](std::vector<std::string>& got) {
        std::mutex mu;
        JournalTailer jt([&](const std::string& l) { std::lock_guard<std::mutex> g(mu); got.push_back(l); },
                         t.state(), {"sshd"}, fake);
        std::stop_source ss;
        std::thread th([&] { jt.run(ss.get_token()); });
        auto have_line = [&] { std::lock_guard<std::mutex> g(mu); return !got.empty(); };
        for (int i = 0; i < 50 && !have_line(); i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        ss.request_stop();
        th.join();
    };
    std::vector<std::string> first, second;
    run_once(first);
    ASSERT_EQ(first.size(), 1u);
    EXPECT_NE(first[0].find("sshd[1]: Failed password for root from 203.0.113.9"), std::string::npos);
    run_once(second);
    ASSERT_EQ(second.size(), 1u);
    std::ifstream a(args_log);
    std::string l1, l2;
    std::getline(a, l1);
    std::getline(a, l2);
    EXPECT_NE(l1.find("--lines=0"), std::string::npos) << l1;            // first start: from now
    EXPECT_NE(l1.find("_COMM=sshd"), std::string::npos) << l1;
    EXPECT_NE(l1.find("_UID=0"), std::string::npos) << l1;
    EXPECT_NE(l2.find("--after-cursor=c1"), std::string::npos) << l2;    // restart: resume
}

// ---- run(): woken by the kernel, not a timer ----

namespace {
// Lines from a running tailer, with when each arrived.
struct LiveTail {
    std::mutex m;
    std::vector<std::string> lines;
    std::vector<std::chrono::steady_clock::time_point> at;
    std::unique_ptr<LogTailer> tailer;
    std::jthread th;

    LiveTail(const std::string& path, const std::string& state) {
        tailer = std::make_unique<LogTailer>(path, [this](const std::string& l) {
            std::lock_guard<std::mutex> g(m);
            lines.push_back(l);
            at.push_back(std::chrono::steady_clock::now());
        }, state);
        th = std::jthread([this](std::stop_token st) { tailer->run(st); });
        std::this_thread::sleep_for(std::chrono::milliseconds(100));  // watching by now
    }
    // Waits up to `ms` for `n` lines; the time from `t0` to the n-th.
    std::optional<std::chrono::milliseconds> wait_for(std::size_t n, std::chrono::steady_clock::time_point t0,
                                                      int ms = 3000) {
        for (int i = 0; i < ms; i++) {
            {
                std::lock_guard<std::mutex> g(m);
                if (lines.size() >= n)
                    return std::chrono::duration_cast<std::chrono::milliseconds>(at[n - 1] - t0);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return std::nullopt;
    }
};
// Far under the 1 s fallback check (and the old 200 ms poll): only inotify
// gets a line there this fast.
constexpr auto kPrompt = std::chrono::milliseconds(50);
}  // namespace

TEST(TailerLive, ALineIsReadAsSoonAsItIsWritten) {
    TmpDir t;
    append(t.log(), "old\n");
    LiveTail live(t.log(), t.state());
    for (int i = 1; i <= 3; i++) {
        const auto t0 = std::chrono::steady_clock::now();
        append(t.log(), "line " + std::to_string(i) + "\n");
        auto took = live.wait_for(static_cast<std::size_t>(i), t0);
        ASSERT_TRUE(took) << "line " << i << " never arrived";
        EXPECT_LT(*took, kPrompt) << "line " << i;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    std::lock_guard<std::mutex> g(live.m);
    EXPECT_EQ(live.lines, (std::vector<std::string>{"line 1", "line 2", "line 3"}));
}

TEST(TailerLive, FollowsRotationAndAFileCreatedLater) {
    TmpDir t;
    LiveTail live(t.log(), t.state());  // no file yet
    append(t.log(), "");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto t0 = std::chrono::steady_clock::now();
    append(t.log(), "first\n");
    auto took = live.wait_for(1, t0);
    ASSERT_TRUE(took);
    EXPECT_LT(*took, kPrompt);

    // logrotate: rename, create. The writer only reopens later, and keeps
    // writing to the old file until then; both files are read.
    fs::rename(t.log(), t.log() + ".1");
    append(t.log(), "");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    t0 = std::chrono::steady_clock::now();
    append(t.log() + ".1", "late in the old file\n");
    took = live.wait_for(2, t0);
    ASSERT_TRUE(took);
    EXPECT_LT(*took, kPrompt);
    t0 = std::chrono::steady_clock::now();
    append(t.log(), "in the new file\n");
    took = live.wait_for(3, t0);
    ASSERT_TRUE(took);
    EXPECT_LT(*took, kPrompt);
    std::lock_guard<std::mutex> g(live.m);
    EXPECT_EQ(live.lines, (std::vector<std::string>{"first", "late in the old file", "in the new file"}));
}

TEST(TailerLive, StopsPromptly) {
    TmpDir t;
    append(t.log(), "x\n");
    auto live = std::make_unique<LiveTail>(t.log(), t.state());
    const auto t0 = std::chrono::steady_clock::now();
    live->th.request_stop();
    live->th.join();
    EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::milliseconds(100));
}
