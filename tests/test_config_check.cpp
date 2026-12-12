// SPDX-License-Identifier: MIT
// Phase B5: rules.yaml/playbooks.yaml say what the engine does (review F37)
// and a bad config fails at load with every problem listed (F38).
#include <gtest/gtest.h>
#include <unistd.h>
#include <fstream>
#include <memory>
#include "config_check.h"
#include "log_parser.h"
#include "playbook_runner.h"
#include "rule_engine.h"
#include "test_support.h"

namespace {
std::string write_tmp(const std::string& name, const std::string& body) {
    std::string p = tmp_path("cfg_") + std::to_string(getpid()) + "_" + name;
    std::ofstream(p) << body;
    return p;
}

std::string load_error_rules(const std::string& yaml) {
    try {
        RuleEngine r(write_tmp("rules.yaml", yaml));
    } catch (const std::runtime_error& e) {
        return e.what();
    }
    return "";
}

std::string load_error_playbooks(const std::string& yaml) {
    try {
        PlaybookRunner p(write_tmp("pb.yaml", yaml), "/dev/null", "/dev/null", nullptr, nullptr, nullptr, nullptr,
                         nullptr);
    } catch (const std::runtime_error& e) {
        return e.what();
    }
    return "";
}

const char* kGoodRule =
    "- name: SSH\n  type: threshold\n  match_type: ssh_failed\n  threshold: 5\n  window_seconds: 60\n"
    "  severity: high\n  action: block\n  block_seconds: 300\n";

struct Runner {
    std::vector<ActionRecord> records;
    std::vector<int> durations;
    int offenses = 0;
    std::unique_ptr<PlaybookRunner> pr;
    explicit Runner(const std::string& pb_yaml) {
        pr = std::make_unique<PlaybookRunner>(
            write_tmp("runner_pb.yaml", pb_yaml), "/dev/null", "/dev/null",
            [this](const std::string&, const std::string&, int secs) { durations.push_back(secs); return 0; },
            [this](const ActionRecord& a) { records.push_back(a); }, [](const Alert&) {},
            [this](const std::string&) { return offenses; }, [this](const std::string&) { offenses++; });
    }
};

Alert alert_for(const std::string& rule, const std::string& action, int block_seconds, const std::string& ip) {
    Alert a;
    a.rule = rule;
    a.src_ip = ip;
    a.action = action;
    a.block_seconds = block_seconds;
    a.ts_iso = "2026-12-09T00:00:00Z";
    return a;
}
}  // namespace

// ---------- F37: config truth ----------
TEST(ConfigTruth, LadderStartsAtTheRulesBlockSeconds) {
    Runner r("SSH:\n  - step: block\n  - step: record\n");
    for (int i = 0; i < 3; i++) {
        Alert a = alert_for("SSH", "block", 300, "198.51.100." + std::to_string(i));
        r.offenses = i;
        r.pr->execute(a);
    }
    EXPECT_EQ(r.durations, std::vector<int>({300, 1800, 43200}));
}

TEST(ConfigTruth, ExplicitLadderWins) {
    Runner r("SSH:\n  - step: block\n    ladder: [120, 240]\n");
    Alert a = alert_for("SSH", "block", 300, "198.51.100.9");
    r.pr->execute(a);
    EXPECT_EQ(r.durations, std::vector<int>({120}));
    EXPECT_EQ(r.pr->ladder_seconds(a, 5), 240);
}

TEST(ConfigTruth, ActionAlertNeverBlocks) {
    Runner r("SSH:\n  - step: block\n  - step: record\n");
    Alert a = alert_for("SSH", "alert", 300, "198.51.100.10");
    r.pr->execute(a);
    EXPECT_TRUE(r.durations.empty());
    ASSERT_EQ(r.records.size(), 1u);
    EXPECT_EQ(r.records[0].action, "alert");
}

TEST(ConfigTruth, ApprovedBlockUsesTheLadderAndCountsTheOffense) {
    Runner r("SSH:\n  - step: block\n  - step: record\n");
    Alert a = alert_for("SSH", "block", 300, "198.51.100.11");
    a.requires_approval = true;
    r.offenses = 1;  // second offense
    r.pr->execute(a);
    EXPECT_TRUE(r.durations.empty());  // waiting for approval
    r.pr->approve(1);
    EXPECT_EQ(r.durations, std::vector<int>({1800}));
    EXPECT_EQ(r.offenses, 2);
}

// ---------- F38: validation ----------
TEST(ConfigValidation, RepoConfigIsClean) {
    RuleEngine rules("config/rules.yaml");
    PlaybookRunner pb("config/playbooks.yaml", "/dev/null", "/dev/null", nullptr, nullptr, nullptr, nullptr, nullptr);
    auto report = cross_check_config(rules, pb);
    EXPECT_TRUE(report.errors.empty()) << report.errors.front();
    EXPECT_TRUE(report.warnings.empty());
}

TEST(ConfigValidation, RuleProblemsAreAllReported) {
    std::string err = load_error_rules(std::string(kGoodRule) +
        "- name: SSH\n  type: signature\n  severity: high\n"                        // duplicate + unknown type
        "- name: B\n  match_type: ssh_faild\n  threshold: 0\n  window_seconds: 60\n"  // typo, zero
        "  severity: urgent\n  action: drop\n  treshold: 5\n"                        // bad values, unknown key
        "- name: C\n  type: threshold\n  match_type: http_scanner\n  threshold: 1\n  window_seconds: 60\n"
        "  severity: low\n"                                                           // http_* without patterns
        "- name: D\n  type: threshold\n  match_type: http_sqli\n  threshold: 1\n  window_seconds: 60\n"
        "  severity: low\n  patterns: [\"(unclosed\"]\n");
    for (const char* want : {"duplicate rule name", "unknown type 'signature'", "unknown match_type 'ssh_faild'",
                             "threshold must be at least 1", "severity must be", "action must be alert or block",
                             "unknown key 'treshold'", "needs patterns", "not a valid regex"}) {
        EXPECT_NE(err.find(want), std::string::npos) << "missing: " << want << "\n" << err;
    }
}

TEST(ConfigValidation, BlockWithoutDurationIsRejected) {
    std::string err = load_error_rules(
        "- name: A\n  type: threshold\n  match_type: ssh_failed\n  threshold: 5\n  window_seconds: 60\n"
        "  severity: high\n  action: block\n");
    EXPECT_NE(err.find("needs block_seconds"), std::string::npos) << err;
}

TEST(ConfigValidation, PlaybookProblemsAreAllReported) {
    std::string err = load_error_playbooks(
        "A:\n  - step: enrich\n  - step: blokc\n"
        "B:\n  - step: block\n    ladder: [600, 60]\n"
        "C:\n  - step: record\n    ladder: [60]\n"
        "D: []\n");
    for (const char* want : {"Unknown playbook step: blokc", "non-decreasing", "unknown key 'ladder' on step record",
                             "expected a list of steps"}) {
        EXPECT_NE(err.find(want), std::string::npos) << "missing: " << want << "\n" << err;
    }
}

TEST(ConfigValidation, CrossCheckCatchesRulesThatWouldNeverBlock) {
    RuleEngine rules(write_tmp("xr.yaml", std::string(kGoodRule) +
        "- name: QUIET\n  type: threshold\n  match_type: ssh_failed\n  threshold: 9\n  window_seconds: 60\n"
        "  severity: low\n  action: alert\n"));
    PlaybookRunner pb(write_tmp("xp.yaml", "QUIET:\n  - step: block\nGHOST:\n  - step: record\n"),
                      "/dev/null", "/dev/null", nullptr, nullptr, nullptr, nullptr, nullptr);
    auto report = cross_check_config(rules, pb);
    ASSERT_EQ(report.errors.size(), 2u);
    EXPECT_NE(report.errors[0].find("SSH has action: block but no playbook"), std::string::npos);
    EXPECT_NE(report.errors[1].find("GHOST does not match any rule"), std::string::npos);
    ASSERT_EQ(report.warnings.size(), 1u);
    EXPECT_NE(report.warnings[0].find("QUIET has action: alert"), std::string::npos);
}

TEST(ConfigValidation, ParserEventTypesAreKnownToRules) {
    LogParser ssh("config/parsers/s01-parse/ssh-auth.yaml");
    const auto& known = known_event_types();
    for (const auto& t : ssh.emit_types()) {
        EXPECT_NE(std::find(known.begin(), known.end(), t), known.end()) << t;
    }
}
