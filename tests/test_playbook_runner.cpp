// SPDX-License-Identifier: MIT
// The "record" step must write what actually happened: never "block" for a
// block that was skipped (rate cap, allowlist, dry-run) or that failed.
#include <gtest/gtest.h>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <unistd.h>
#include "playbook_runner.h"
#include "test_support.h"

namespace {

struct Harness {
    std::string dir;
    std::vector<ActionRecord> records;
    int blocks = 0;
    int block_result = 0;
    std::unique_ptr<PlaybookRunner> runner;

    Harness() {
        dir = tmp_path("test_pbr_") + std::to_string(getpid()) + "_" +
              std::to_string(reinterpret_cast<uintptr_t>(this));
        std::string mk = "mkdir -p " + dir;
        if (std::system(mk.c_str()) != 0) throw std::runtime_error("mkdir failed");
        std::ofstream(dir + "/pb.yaml") << "R:\n  - step: block\n  - step: record\n"
                                           "R2:\n  - step: block\n  - step: record\n";
        runner = std::make_unique<PlaybookRunner>(
            dir + "/pb.yaml", dir + "/known.txt", dir + "/bl.txt",
            [this](const std::string&, const std::string&, int) { blocks++; return block_result; },
            [this](const ActionRecord& a) { records.push_back(a); },
            [](const Alert&) {},
            [](const std::string&) { return 0; },
            [](const std::string&) {});
    }
    ~Harness() {
        std::string rm = "rm -rf " + dir;
        if (std::system(rm.c_str()) != 0) {}
    }
};

Alert make_alert(const std::string& ip) {
    Alert a;
    a.rule = "R";
    a.src_ip = ip;
    a.action = "block";
    a.block_seconds = 600;
    a.spoofable = false;
    a.ts_iso = "2026-01-01T00:00:00Z";
    return a;
}

} // namespace

TEST(PlaybookRecordTest, SuccessfulBlockIsRecordedAsBlock) {
    Harness h;
    auto a = make_alert("203.0.113.1");
    h.runner->execute(a);
    ASSERT_EQ(h.records.size(), 1u);
    EXPECT_EQ(h.records[0].action, "block");
}

TEST(PlaybookRecordTest, DryRunOrAllowlistedIsNotRecordedAsBlock) {
    Harness h;
    h.block_result = 1;
    auto a = make_alert("203.0.113.2");
    h.runner->execute(a);
    ASSERT_EQ(h.records.size(), 1u);
    EXPECT_EQ(h.records[0].action, "skipped: allowlisted/dry-run");
}

TEST(PlaybookRecordTest, FailedBlockLeavesARecord) {
    Harness h;
    h.block_result = -1;
    auto a = make_alert("203.0.113.3");
    h.runner->execute(a);
    ASSERT_EQ(h.records.size(), 1u);
    EXPECT_EQ(h.records[0].action, "block_failed");
}

TEST(PlaybookRecordTest, RateCappedBlockIsNotRecordedAsBlock) {
    Harness h;
    // 20 real blocks, each from a different /24 so BanGuard's per-/24 cap
    // stays out of the way and only the rule's cap of 20/min is exercised.
    for (int i = 1; i <= 20; i++) {
        auto a = make_alert("198.51." + std::to_string(i) + ".1");
        h.runner->execute(a);
    }
    ASSERT_EQ(h.blocks, 20);
    auto over = make_alert("198.51.200.1");
    h.runner->execute(over);
    EXPECT_EQ(h.blocks, 20);
    EXPECT_EQ(h.records.back().action, "skipped: ratecap");
}

// Each rule has its own budget: decoys that use up one rule's blocks must
// not stop a different attack from being blocked.
TEST(PlaybookRecordTest, BlockCapIsPerRule) {
    Harness h;
    for (int i = 1; i <= 20; i++) {
        auto a = make_alert("198.51." + std::to_string(i) + ".1");
        h.runner->execute(a);
    }
    auto other = make_alert("198.51.201.1");
    other.rule = "R2";
    h.runner->execute(other);
    EXPECT_EQ(h.blocks, 21);
    EXPECT_EQ(h.records.back().action, "block");
}

TEST(PlaybookRecordTest, BlockCapComesFromTheRule) {
    Harness h;
    for (int i = 1; i <= 3; i++) {
        auto a = make_alert("198.51." + std::to_string(i) + ".1");
        a.max_blocks_per_minute = 2;
        h.runner->execute(a);
    }
    EXPECT_EQ(h.blocks, 2);
    EXPECT_EQ(h.records.back().action, "skipped: ratecap");
}

// After blocking is switched on, a rule's playbook runs again at once for a
// source it ran for in the last minute; other rules' runs are kept, even one
// whose name starts with the same letters.
TEST(PlaybookRecordTest, ForgetRunsLetsTheRulesRunAgain) {
    Harness h;
    auto a = make_alert("203.0.113.80");
    h.runner->execute(a);
    auto b = make_alert("203.0.113.81");
    b.rule = "R2";
    h.runner->execute(b);
    ASSERT_EQ(h.blocks, 2);
    h.runner->execute(a);
    h.runner->execute(b);
    EXPECT_EQ(h.blocks, 2);  // both within their minute
    h.runner->forget_runs({"R"});
    h.runner->execute(a);
    h.runner->execute(b);
    EXPECT_EQ(h.blocks, 3);  // R ran again; R2 didn't
    h.runner->forget_runs({});
    h.runner->execute(b);
    EXPECT_EQ(h.blocks, 3);
}
