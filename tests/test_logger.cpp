// SPDX-License-Identifier: MIT
// logger.h: levels, text lines and JSON lines.
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <cstdio>
#include <sstream>
#include <string>
#include <vector>
#include "logger.h"

namespace {
std::vector<std::string> capture(bool json, xlog::Level min, void (*fn)()) {
    std::FILE* f = std::tmpfile();
    auto& L = xlog::Logger::get();
    L.configure(min, json, false);
    L.set_stream(f);
    fn();
    L.set_stream(stdout);
    L.configure(xlog::Level::Info, false, false);
    std::rewind(f);
    std::vector<std::string> lines;
    char buf[4096];
    while (std::fgets(buf, sizeof buf, f)) {
        std::string l(buf);
        if (!l.empty() && l.back() == '\n') l.pop_back();
        lines.push_back(l);
    }
    std::fclose(f);
    return lines;
}
}  // namespace

TEST(Logger, JsonLinesParseAndCarryFields) {
    auto lines = capture(true, xlog::Level::Info, [] {
        xlog::info("BLOCKED", "203.0.113.9 ttl=600s", {{"ip", "203.0.113.9"}, {"ttl", "600"}});
        xlog::warn("AUTH", "user \"x\\y\"\nnext\x01", {{"user", "a\"b"}});
    });
    ASSERT_EQ(lines.size(), 2u);
    auto a = nlohmann::json::parse(lines[0]);
    EXPECT_EQ(a["level"], "info");
    EXPECT_EQ(a["tag"], "BLOCKED");
    EXPECT_EQ(a["ip"], "203.0.113.9");
    EXPECT_EQ(a["ttl"], "600");
    EXPECT_EQ(std::string(a["ts"]).back(), 'Z');
    auto b = nlohmann::json::parse(lines[1]);  // escaping survives a round trip
    EXPECT_EQ(b["msg"], "user \"x\\y\"\nnext\x01");
    EXPECT_EQ(b["user"], "a\"b");
}

TEST(Logger, LevelFiltersLowerLines) {
    auto lines = capture(false, xlog::Level::Warn, [] {
        xlog::debug("D", "no");
        xlog::info("I", "no");
        xlog::warn("W", "yes");
        xlog::error("E", "yes");
    });
    ASSERT_EQ(lines.size(), 2u);
    EXPECT_NE(lines[0].find("[W]"), std::string::npos);
    EXPECT_NE(lines[1].find("[E]"), std::string::npos);
}

TEST(Logger, TextLineShape) {
    auto lines = capture(false, xlog::Level::Info, [] { xlog::info("ALERT", "SSH_BRUTE_FORCE from 1.2.3.4"); });
    ASSERT_EQ(lines.size(), 1u);
    // 2026-12-10T15:00:33Z [ALERT]    SSH_BRUTE_FORCE from 1.2.3.4
    EXPECT_EQ(lines[0].size(), std::string("2026-12-10T15:00:33Z [ALERT]    SSH_BRUTE_FORCE from 1.2.3.4").size());
    EXPECT_EQ(lines[0][19], 'Z');
    EXPECT_NE(lines[0].find(" [ALERT]    SSH_BRUTE_FORCE from 1.2.3.4"), std::string::npos);
    EXPECT_EQ(lines[0].find("\x1b"), std::string::npos);
}

TEST(Logger, LevelNamesParse) {
    xlog::Level l;
    EXPECT_TRUE(xlog::parse_level("debug", l));
    EXPECT_EQ(l, xlog::Level::Debug);
    EXPECT_TRUE(xlog::parse_level("warning", l));
    EXPECT_EQ(l, xlog::Level::Warn);
    EXPECT_FALSE(xlog::parse_level("verbose", l));
}
