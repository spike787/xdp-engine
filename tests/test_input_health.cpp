// SPDX-License-Identifier: MIT
// InputHealth: when a log input counts as missing, unreadable, stalled or
// not understood, and what is reported when that changes.
#include <gtest/gtest.h>

#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include "input_health.h"
#include "log_tailer.h"

namespace {

constexpr std::int64_t T0 = 1'800'000'000'000;  // any fixed time (ms)

InputState judge(const InputStatus& s, std::int64_t now, bool every_line_parses = false, bool required = true) {
    return InputHealth::judge(s, every_line_parses, required, T0, now);
}

TEST(InputHealth, NewInputGetsTimeToStart) {
    InputStatus s;
    EXPECT_EQ(judge(s, T0 + 29'000), InputState::Ok);
    EXPECT_EQ(judge(s, T0 + 31'000), InputState::Stalled);
}

TEST(InputHealth, StalledWhenTheLoopStopsBeating) {
    InputStatus s;
    s.beat(T0);
    EXPECT_EQ(judge(s, T0 + 30'000), InputState::Ok);
    EXPECT_EQ(judge(s, T0 + 30'001), InputState::Stalled);
    s.beat(T0 + 40'000);
    EXPECT_EQ(judge(s, T0 + 41'000), InputState::Ok);
}

TEST(InputHealth, AQuietLogIsFine) {
    InputStatus s;
    s.source(InputStatus::Source::Fine, T0);
    for (std::int64_t t = T0; t <= T0 + 3'600'000; t += 1000) s.beat(t);  // an hour, no lines
    EXPECT_EQ(judge(s, T0 + 3'600'000), InputState::Ok);
}

TEST(InputHealth, MissingOnlyAfterAMinute) {
    InputStatus s;
    s.source(InputStatus::Source::Fine, T0);
    s.source(InputStatus::Source::Missing, T0 + 1000);  // rotated away
    s.beat(T0 + 50'000);
    EXPECT_EQ(judge(s, T0 + 50'000), InputState::Ok);
    s.source(InputStatus::Source::Fine, T0 + 52'000);  // the new file appeared
    s.beat(T0 + 80'000);
    EXPECT_EQ(judge(s, T0 + 80'000), InputState::Ok);
    s.source(InputStatus::Source::Missing, T0 + 90'000);
    s.beat(T0 + 150'000);
    EXPECT_EQ(judge(s, T0 + 150'000), InputState::Missing);
}

TEST(InputHealth, OptionalFileThatNeverExistedIsNotMissing) {
    InputStatus s;
    s.source(InputStatus::Source::Missing, T0);
    s.beat(T0 + 600'000);
    EXPECT_EQ(judge(s, T0 + 600'000, true, false), InputState::Ok);
    EXPECT_EQ(judge(s, T0 + 600'000, true, true), InputState::Missing);
    // Once it has been read, losing it counts.
    s.source(InputStatus::Source::Fine, T0 + 600'000);
    s.source(InputStatus::Source::Missing, T0 + 601'000);
    s.beat(T0 + 700'000);
    EXPECT_EQ(judge(s, T0 + 700'000, true, false), InputState::Missing);
}

TEST(InputHealth, UnreadableAtOnce) {
    InputStatus s;
    s.beat(T0);
    s.source(InputStatus::Source::Unreadable, T0);
    EXPECT_EQ(judge(s, T0 + 1), InputState::Unreadable);
}

TEST(InputHealth, NotUnderstoodOnlyWhereEveryLineShouldParse) {
    InputStatus s;
    for (int i = 0; i < 99; i++) s.line(false, T0);
    EXPECT_EQ(judge(s, T0, true), InputState::Ok);
    s.line(false, T0);
    EXPECT_EQ(judge(s, T0, true), InputState::NotUnderstood);
    EXPECT_EQ(judge(s, T0, false), InputState::Ok);  // auth.log: other programs' lines
    s.line(true, T0);
    EXPECT_EQ(judge(s, T0, true), InputState::Ok);
}

TEST(InputHealth, ReportsEachChangeOnce) {
    InputStatus s;
    InputHealth h;
    h.add("web", "/var/log/nginx/access.log", true, s, true, T0);
    std::vector<std::pair<InputState, std::string>> got;
    h.set_on_change([&](const std::string& name, InputState st, const std::string& text) {
        EXPECT_EQ(name, "web");
        got.push_back({st, text});
    });
    s.beat(T0);
    h.check(T0);
    EXPECT_TRUE(got.empty());
    s.source(InputStatus::Source::Unreadable, T0 + 1000);
    s.beat(T0 + 1000);
    h.check(T0 + 1000);
    h.check(T0 + 2000);
    ASSERT_EQ(got.size(), 1u);
    EXPECT_EQ(got[0].first, InputState::Unreadable);
    EXPECT_NE(got[0].second.find("/var/log/nginx/access.log"), std::string::npos);
    EXPECT_FALSE(h.all_ok());
    s.source(InputStatus::Source::Fine, T0 + 3000);
    s.beat(T0 + 3000);
    h.check(T0 + 3000);
    ASSERT_EQ(got.size(), 2u);
    EXPECT_EQ(got[1].first, InputState::Ok);
    EXPECT_NE(got[1].second.find("again"), std::string::npos);
    EXPECT_TRUE(h.all_ok());
}

TEST(InputHealth, Counters) {
    InputStatus s;
    InputHealth h;
    h.add("ssh", "journald", false, s, true, T0);
    s.line(true, T0 + 5000);
    s.line(false, T0 + 7000);
    h.check(T0 + 8000);
    const auto c = h.counters();
    ASSERT_EQ(c.size(), 3u);
    EXPECT_EQ(c[0], (std::pair<std::string, std::uint64_t>{"input_ssh_state", 0}));
    EXPECT_EQ(c[1], (std::pair<std::string, std::uint64_t>{"input_ssh_lines", 2}));
    EXPECT_EQ(c[2], (std::pair<std::string, std::uint64_t>{"input_ssh_last_line_unix", (T0 + 7000) / 1000}));
    EXPECT_NE(h.describe(T0 + 10'000).find("last 3 s ago"), std::string::npos);
}

// The file reader tells InputStatus whether its file is there.
TEST(InputHealth, LogTailerReportsTheFile) {
    char dir[] = "/tmp/xdp_input_health_XXXXXX";
    ASSERT_NE(::mkdtemp(dir), nullptr);
    const std::string path = std::string(dir) + "/access.log";
    InputStatus s;
    LogTailer t(path, [](const std::string&) {});
    t.set_status(&s);
    t.poll_once();
    EXPECT_EQ(s.source(), InputStatus::Source::Missing);
    EXPECT_FALSE(s.seen());
    { std::ofstream(path) << "a line\n"; }
    t.poll_once();
    EXPECT_EQ(s.source(), InputStatus::Source::Fine);
    EXPECT_TRUE(s.seen());
    std::remove(path.c_str());
    t.poll_once();
    EXPECT_EQ(s.source(), InputStatus::Source::Missing);
    ::rmdir(dir);
}

}  // namespace

#include "healthz.h"

namespace {

nlohmann::json row(const std::string& name, std::int64_t value, std::int64_t ts) {
    return {{"name", name}, {"value", value}, {"ts", ts}};
}

TEST(Healthz, OkWithoutCounters) {
    EXPECT_EQ(healthz_from_counters(nlohmann::json::array(), 1000), (nlohmann::json{{"status", "ok"}}));
}

TEST(Healthz, InputsFromFreshCounters) {
    const nlohmann::json rows = {row("events_processed", 5, 1000), row("input_ssh_state", 0, 1000),
                                 row("input_ssh_lines", 9, 1000), row("input_web_state", 1, 1000)};
    const auto h = healthz_from_counters(rows, 1010);
    EXPECT_EQ(h["status"], "degraded");
    EXPECT_EQ(h["engine"], "running");
    EXPECT_EQ(h["inputs"], (nlohmann::json{{"ssh", "ok"}, {"web", "missing"}}));
}

TEST(Healthz, StaleCountersMeanTheEngineIsDown) {
    const nlohmann::json rows = {row("input_web_state", 1, 1000)};
    const auto h = healthz_from_counters(rows, 1100);
    EXPECT_EQ(h["status"], "ok");
    EXPECT_EQ(h["engine"], "not running");
    EXPECT_FALSE(h.contains("inputs"));
}

}  // namespace
