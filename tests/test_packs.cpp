// SPDX-License-Identifier: MIT
// Rule packs and tuning: the parser's JSON format, loading and checking
// packs, packs.yaml, the method/path/query rule filters, local-account
// events, and engine-cli's rule changes (tuning.h) applied and kept.
#include <gtest/gtest.h>

#include <unistd.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "blocklist.h"
#include "commands.h"
#include "log_detectors.h"
#include "log_parser.h"
#include "packs.h"
#include "playbook_runner.h"
#include "rule_engine.h"
#include "storage.h"
#include "test_support.h"
#include "tuning.h"

namespace {

std::string scratch(const std::string& name) {
    const std::string dir = tmp_path("packs_") + std::to_string(getpid());
    std::filesystem::create_directories(dir);
    return dir + "/" + name;
}

std::string write(const std::string& path, const std::string& text) {
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());
    std::ofstream(path) << text;
    return path;
}

LogParser json_parser(const std::string& patterns) {
    return LogParser(YAML::Load("name: t\nsource: t\nformat: json\ntimestamp: {field: ts, format: unix}\npatterns:\n" +
                                patterns),
                     "test");
}

Event request(const std::string& ip, const std::string& method, const std::string& path, const std::string& query,
              int status, int64_t t) {
    Event e;
    e.type = "http_request";
    e.src_ip = ip;
    e.method = method;
    e.target = path;
    e.query = query;
    e.status = status;
    e.event_time_ms = t;
    return e;
}

constexpr int64_t kT0 = 1797501600000;

}  // namespace

TEST(JsonParser, PathsArraysAndFallbacks) {
    const auto p = json_parser(R"(
  - name: access
    match: logger
    pattern: '^http\.log\.access'
    fields:
      - {name: ip, path: [request.client_ip, request.remote_ip]}
      - {name: ts, path: ts}
      - {name: status, path: status}
      - {name: ua, path: request.headers.User-Agent.0}
)");
    ParsedLine out;
    ASSERT_TRUE(p.parse_line(R"({"logger":"http.log.access.log0","ts":1797501600.25,"status":404,)"
                             R"("request":{"remote_ip":"203.0.113.1","headers":{"User-Agent":["curl/8","x"]}}})",
                             out));
    EXPECT_EQ(out.fields["ip"], "203.0.113.1");  // client_ip absent: remote_ip
    EXPECT_EQ(out.fields["status"], "404");
    EXPECT_EQ(out.fields["ua"], "curl/8");
    EXPECT_EQ(out.event_time_ms, kT0 + 250);
    // Another logger: not this pattern; not JSON or too deep: nothing.
    EXPECT_FALSE(p.parse_line(R"({"logger":"tls","ts":1})", out));
    EXPECT_FALSE(p.parse_line("203.0.113.1 - - [x] \"GET / HTTP/1.1\" 200 1", out));
    std::string deep = R"({"logger":"http.log.access","a":)";
    for (int i = 0; i < 40; i++) deep += "[";
    for (int i = 0; i < 40; i++) deep += "]";
    EXPECT_FALSE(p.parse_line(deep + "}", out));
}

TEST(JsonParser, PatternGroupsOnAField) {
    const auto p = json_parser(R"(
  - name: failed
    emit_type: app_x_auth_failed
    match: message
    pattern: '^Login failed: (.*) \(Remote IP: '
    fields:
      - {name: ip, path: remoteAddr}
      - {name: user, group: 1}
)");
    ParsedLine out;
    ASSERT_TRUE(p.parse_line(R"J({"remoteAddr":"2001:db8::1","message":"Login failed: bob (Remote IP: 192.0.2.9)"})J", out));
    EXPECT_EQ(out.emit_type, "app_x_auth_failed");
    EXPECT_EQ(out.fields["ip"], "2001:db8::1");  // the structured field, not the message's
    EXPECT_EQ(out.fields["user"], "bob");
    EXPECT_THROW(json_parser("  - {name: x, emit_type: a, pattern: 'x', fields: [{name: ip, path: a}]}\n"),
                 std::runtime_error);  // a pattern without match:
}

TEST(Packs, EveryShippedPackLoads) {
    std::vector<std::string> problems;
    const auto all = packs::available(&problems);
    EXPECT_TRUE(problems.empty()) << problems.front();
    for (const char* name : {"caddy", "traefik", "apache", "wordpress", "postfix", "dovecot", "nextcloud", "gitea",
                             "vaultwarden", "jellyfin", "mysql", "postgresql", "sudo"}) {
        EXPECT_TRUE(all.count(name)) << name;
    }
    // Together with rules.yaml and each other: no clashing names or types.
    std::vector<packs::Pack> every;
    for (const auto& [_, p] : all) every.push_back(p);
    RuleEngine engine("config/rules.yaml", 0, packs::rule_sources(every));
    PlaybookRunner runner("config/playbooks.yaml", "/dev/null", "/dev/null", nullptr, nullptr, nullptr, nullptr,
                          nullptr, packs::playbook_sources(every));
    // A pack rule without a playbook gets one, with a block step if it blocks.
    const auto& pb = runner.playbooks();
    ASSERT_TRUE(pb.count("POSTFIX_AUTH_GUESSING"));
    EXPECT_EQ(pb.at("POSTFIX_AUTH_GUESSING"), (std::vector<std::string>{"enrich", "block", "notify", "record"}));
    EXPECT_EQ(pb.at("SUDO_NOT_ALLOWED"), (std::vector<std::string>{"enrich", "notify", "record"}));
    std::unordered_map<std::string, std::string> svc;
    for (const auto& r : engine.get_rules()) svc[r.name] = r.service;
    EXPECT_EQ(svc["POSTFIX_AUTH_GUESSING"], "mail");
    EXPECT_EQ(svc["NEXTCLOUD_LOGIN_GUESSING"], "app");
    EXPECT_EQ(svc["MYSQL_LOGIN_GUESSING"], "db");
    EXPECT_EQ(svc["WP_LOGIN_GUESSING"], "web");
    EXPECT_EQ(svc["SUDO_PASSWORD_GUESSING"], "");
}

TEST(Packs, BadPacksAreRefusedWithTheReason) {
    auto refuse = [](const std::string& file, const std::string& body, const std::string& why) {
        write(file, body);
        try {
            packs::load(file);
            ADD_FAILURE() << "loaded: " << file;
        } catch (const std::exception& e) {
            EXPECT_NE(std::string(e.what()).find(why), std::string::npos) << e.what();
        }
    };
    const std::string rule = "rules: [{name: X_RULE, type: threshold, match_type: mail_x_failed, threshold: 1, "
                             "window_seconds: 60, severity: low}]\n";
    const std::string parser = "parser: {name: x, source: x, patterns: [{name: a, emit_type: mail_x_failed, "
                               "pattern: 'f (\\S+)', fields: [{name: ip, group: 1}]}]}\n";
    refuse(scratch("one.yaml"), "name: two\nservice: mail\nlogs: [/x]\n" + parser + rule, "must match the file name");
    refuse(scratch("svc.yaml"), "name: svc\nservice: email\nlogs: [/x]\n" + parser + rule, "service must be");
    refuse(scratch("pfx.yaml"),
           "name: pfx\nservice: app\nlogs: [/x]\n" + parser + rule, "must start with app_");
    refuse(scratch("nolog.yaml"), "name: nolog\nservice: mail\n" + parser + rule, "needs logs");
    refuse(scratch("norules.yaml"), "name: norules\nservice: mail\nlogs: [/x]\n" + parser, "needs a list of rules");
    refuse(scratch("key.yaml"), "name: key\nservice: mail\nlogs: [/x]\nfoo: 1\n" + parser + rule, "unknown key");
}

TEST(Packs, PacksYamlChoosesLogs) {
    const std::string dir = scratch("cfg");
    write(dir + "/rules.yaml", "[]\n");
    paths::init_config_dir(dir);
    const std::string log_dir = scratch("logs");
    write(log_dir + "/second.log", "");
    write(log_dir + "/app-1.log", "");
    std::filesystem::last_write_time(log_dir + "/app-1.log",
                                     std::filesystem::file_time_type::clock::now() - std::chrono::hours(48));
    write(log_dir + "/app-2.log", "");
    write(dir + "/packs/m.yaml", "name: m\nservice: mail\nlogs: [" + log_dir + "/first.log, " + log_dir +
                                     "/second.log]\nparser: {name: m, source: m, patterns: [{name: a, emit_type: "
                                     "mail_m_failed, pattern: 'f (\\S+)', fields: [{name: ip, group: 1}]}]}\n"
                                     "rules: [{name: M_RULE, type: threshold, match_type: mail_m_failed, threshold: 1, "
                                     "window_seconds: 60, severity: low}]\n");
    write(dir + "/packs/g.yaml", "name: g\nservice: app\nlogs: [" + log_dir + "/app-*.log]\n"
                                 "parser: {name: g, source: g, patterns: [{name: a, emit_type: app_g_failed, "
                                 "pattern: 'f (\\S+)', fields: [{name: ip, group: 1}]}]}\n"
                                 "rules: [{name: G_RULE, type: threshold, match_type: app_g_failed, threshold: 1, "
                                 "window_seconds: 60, severity: low}]\n");
    // No packs.yaml: nothing on.
    EXPECT_TRUE(packs::enabled(dir + "/packs.yaml").empty());
    write(dir + "/packs.yaml", "packs:\n  - m\n  - g\n");
    auto on = packs::enabled(dir + "/packs.yaml");
    ASSERT_EQ(on.size(), 2u);
    EXPECT_EQ(on[0].log, log_dir + "/second.log");  // the first that exists
    EXPECT_EQ(on[1].log, log_dir + "/app-2.log");   // the newest match
    write(dir + "/packs.yaml", "packs:\n  - m: /var/log/elsewhere.log\n");
    EXPECT_EQ(packs::enabled(dir + "/packs.yaml").at(0).log, "/var/log/elsewhere.log");
    write(dir + "/packs.yaml", "packs: [nope]\n");
    EXPECT_THROW(packs::enabled(dir + "/packs.yaml"), std::runtime_error);
    write(dir + "/packs.yaml", "packs: [m, m]\n");
    EXPECT_THROW(packs::enabled(dir + "/packs.yaml"), std::runtime_error);
    paths::init_config_dir("config");
}

TEST(Packs, PackEventTypesNeedTheirPack) {
    const std::string rules = write(scratch("r.yaml"), "- {name: R, type: threshold, match_type: mail_q_failed, "
                                                      "threshold: 1, window_seconds: 60, severity: low}\n");
    EXPECT_THROW(RuleEngine{rules}, std::runtime_error);  // unknown type without the pack
    RuleEngine::RuleSource pack{"pack", YAML::Node(YAML::NodeType::Sequence), {"mail_q_failed"}};
    EXPECT_NO_THROW((RuleEngine{rules, 0, {pack}}));
    // A pack rule with a name rules.yaml already has is refused.
    RuleEngine::RuleSource clash{"pack", YAML::Load("[{name: SSH_BRUTE_FORCE, type: threshold, match_type: ssh_failed, "
                                                    "threshold: 1, window_seconds: 60, severity: low}]"),
                                 {}};
    EXPECT_THROW((RuleEngine{"config/rules.yaml", 0, {clash}}), std::runtime_error);
}

TEST(RuleFilters, MethodPathQueryAndStatus) {
    const std::string rules = write(scratch("f.yaml"), R"(
- name: LOGIN
  type: threshold
  match_type: http_request
  method: post
  path: '^/wp-login\.php$'
  status: [200]
  threshold: 2
  window_seconds: 60
  severity: high
- name: AUTHOR
  type: threshold
  match_type: http_request
  query: '(^|&)author=[0-9]'
  threshold: 2
  window_seconds: 60
  severity: low
)");
    RuleEngine e{rules};
    EXPECT_TRUE(e.process(request("203.0.113.1", "POST", "/wp-login.php", "", 200, kT0)).empty());
    EXPECT_TRUE(e.process(request("203.0.113.1", "GET", "/wp-login.php", "", 200, kT0 + 1)).empty());   // method
    EXPECT_TRUE(e.process(request("203.0.113.1", "POST", "/wp-login.php", "", 302, kT0 + 2)).empty());  // status
    EXPECT_TRUE(e.process(request("203.0.113.1", "POST", "/x/wp-login.php", "", 200, kT0 + 3)).empty());  // path
    auto a = e.process(request("203.0.113.1", "POST", "/WP-LOGIN.php", "", 200, kT0 + 4));  // case-insensitive
    ASSERT_EQ(a.size(), 1u);
    EXPECT_EQ(a[0].rule, "LOGIN");
    EXPECT_TRUE(e.process(request("203.0.113.2", "GET", "/", "coauthor=1", 200, kT0)).empty());
    EXPECT_TRUE(e.process(request("203.0.113.2", "GET", "/", "author=1", 301, kT0 + 1)).empty());
    EXPECT_EQ(e.process(request("203.0.113.2", "GET", "/", "x=1&author=2", 301, kT0 + 2)).size(), 1u);
}

TEST(LocalEvents, CountPerAccountWithoutAnAddress) {
    std::vector<Event> seen;
    packs::Pack sudo = packs::available().at("sudo");
    sudo.log = scratch("auth.log");
    PackDetector d(sudo, [&](const Event& e) { seen.push_back(e); }, "");
    d.handle_line("Dec 17 10:00:00 h sudo: pam_unix(sudo:auth): authentication failure; logname=eve uid=1001 "
                  "euid=0 tty=/dev/pts/1 ruser=eve rhost=  user=eve");
    d.handle_line("Dec 17 10:00:00 h sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2");
    ASSERT_EQ(seen.size(), 1u);
    EXPECT_EQ(seen[0].type, "local_sudo_failed");
    EXPECT_EQ(seen[0].user, "eve");
    EXPECT_EQ(seen[0].src_ip, "");
    // An event with no address and no local_ type is still dropped.
    RuleEngine engine("config/rules.yaml");
    Event odd;
    odd.type = "ssh_failed";
    odd.user = "eve";
    EXPECT_TRUE(engine.process(odd).empty());
}

TEST(Tuning, DisableSimulateAndIgnore) {
    const std::string rules = write(scratch("t.yaml"), R"(
- {name: A, type: threshold, match_type: ssh_failed, threshold: 2, window_seconds: 60, severity: high, action: block, block_seconds: 60}
- {name: B, type: threshold, match_type: ssh_failed, threshold: 2, window_seconds: 60, severity: high, action: block, block_seconds: 60}
)");
    RuleEngine e{rules};
    auto failed = [](const std::string& ip, int64_t t, const std::string& user = "root") {
        Event ev;
        ev.type = "ssh_failed";
        ev.src_ip = ip;
        ev.user = user;
        ev.event_time_ms = t;
        return ev;
    };
    auto t = std::make_shared<Tuning>();
    t->disabled.insert("A");
    t->simulate.insert("B");
    e.set_tuning(t);
    e.process(failed("203.0.113.1", kT0));
    auto a = e.process(failed("203.0.113.1", kT0 + 1));
    ASSERT_EQ(a.size(), 1u);
    EXPECT_EQ(a[0].rule, "B");
    EXPECT_TRUE(a[0].simulate);
    // Ignore B for a range, and for a user; expired ignores do nothing.
    auto t2 = std::make_shared<Tuning>();
    t2->ignores.push_back({1, "B", "198.51.100.0/24", "", "", 0, kT0, ""});
    t2->ignores.push_back({2, "*", "", "", "deploy", 0, kT0, ""});
    t2->ignores.push_back({3, "*", "203.0.113.0/24", "", "", kT0 - 1, kT0 - 100, "ran out"});
    e.set_tuning(t2);
    e.process(failed("198.51.100.7", kT0 + 10));
    auto b = e.process(failed("198.51.100.7", kT0 + 11));
    ASSERT_EQ(b.size(), 1u);  // A only
    EXPECT_EQ(b[0].rule, "A");
    e.process(failed("192.0.2.7", kT0 + 20, "deploy"));
    EXPECT_TRUE(e.process(failed("192.0.2.7", kT0 + 21, "deploy")).empty());
    e.process(failed("203.0.113.9", kT0 + 30));
    EXPECT_EQ(e.process(failed("203.0.113.9", kT0 + 31)).size(), 2u);
}

TEST(Tuning, SavedAndReadBack) {
    Tuning t;
    t.disabled = {"A"};
    t.simulate = {"B"};
    t.ignores.push_back({4, "HTTP_SQLI", "2001:db8::/48", "/search", "", kT0 + 1000, kT0, "the search box"});
    t.next_id = 5;
    std::string err;
    const std::string file = scratch("tuning.yaml");
    ASSERT_TRUE(t.save(file, err)) << err;
    const Tuning back = Tuning::load(file);
    EXPECT_EQ(back.disabled, t.disabled);
    EXPECT_EQ(back.simulate, t.simulate);
    ASSERT_EQ(back.ignores.size(), 1u);
    EXPECT_EQ(back.ignores[0].path, "/search");
    EXPECT_EQ(back.ignores[0].until_ms, kT0 + 1000);
    EXPECT_EQ(back.next_id, 5);
    EXPECT_TRUE(Tuning::load(scratch("missing.yaml")).ignores.empty());
    EXPECT_EQ(Tuning::duration_ms("7d"), 7 * 86400000LL);
    EXPECT_EQ(Tuning::duration_ms("30m"), 1800000);
    EXPECT_FALSE(Tuning::duration_ms("7x"));
    EXPECT_FALSE(Tuning::duration_ms("d"));
}

TEST(Tuning, CommandsChangeRulesAndKeepThem) {
    const std::string db = scratch("cmd.db");
    std::filesystem::remove(db);
    Storage storage(db);
    BlockList blocklist(-1, -1, -1, -1, {}, &storage);
    PlaybookRunner runner("config/playbooks.yaml", "/dev/null", "/dev/null", nullptr, nullptr, nullptr, nullptr,
                          nullptr);
    std::atomic<bool> enforce{false}, running{true};
    CommandHandler commands(storage, blocklist, runner, enforce, running, [] { return 200; }, scratch("exports"));
    RuleEngine rules("config/rules.yaml");
    const std::string file = scratch("cmd-tuning.yaml");
    std::filesystem::remove(file);
    commands.set_tuning(&rules, file);
    auto run = [&](const std::string& line) {
        std::string all;
        commands.handle(line, [&](const std::string& s) { all += s + "\n"; });
        return all;
    };
    EXPECT_NE(run("rule disable NOPE").find("no rule named"), std::string::npos);
    EXPECT_NE(run("rule disable SSH_PROBE").find("is off"), std::string::npos);
    EXPECT_NE(run("rule simulate SSH_BRUTE_FORCE").find("only records"), std::string::npos);
    const std::string listing = run("rules");
    EXPECT_NE(listing.find("SSH_PROBE"), std::string::npos);
    EXPECT_NE(listing.find("off"), std::string::npos);
    EXPECT_NE(listing.find("simulate"), std::string::npos);
    EXPECT_NE(run("ignore HTTP_SQLI").find("say what to ignore"), std::string::npos);
    EXPECT_NE(run("ignore HTTP_SQLI path=search").find("starting with /"), std::string::npos);
    EXPECT_NE(run("ignore HTTP_SQLI 198.51.100.0/24 path=/search for=7d note=the search box").find("ignore 1:"),
              std::string::npos);
    EXPECT_NE(run("ignore * user=deploy").find("ignore 2:"), std::string::npos);
    EXPECT_NE(run("ignores").find("the search box"), std::string::npos);
    // Kept: a fresh read of the file has them.
    Tuning back = Tuning::load(file);
    EXPECT_TRUE(back.disabled.count("SSH_PROBE"));
    EXPECT_TRUE(back.simulate.count("SSH_BRUTE_FORCE"));
    EXPECT_EQ(back.ignores.size(), 2u);
    EXPECT_NE(run("unignore 1").find("removed"), std::string::npos);
    EXPECT_NE(run("unignore 1").find("no ignore"), std::string::npos);
    run("rule enable SSH_PROBE");
    run("rule enforce SSH_BRUTE_FORCE");
    back = Tuning::load(file);
    EXPECT_TRUE(back.disabled.empty());
    EXPECT_TRUE(back.simulate.empty());
    EXPECT_EQ(back.ignores.size(), 1u);
    // Without a state folder, nothing is changed.
    CommandHandler nowhere(storage, blocklist, runner, enforce, running, [] { return 200; }, scratch("exports"));
    nowhere.set_tuning(&rules, "");
    std::string out;
    nowhere.handle("rule disable SSH_PROBE", [&](const std::string& s) { out += s; });
    EXPECT_NE(out.find("--state-dir"), std::string::npos);
}

// An alert made in detect mode (or with the rule simulated) blocked nothing,
// so its cooldown ends when blocking is switched on: an attacker who carries
// on is blocked at its next attempt, not up to cooldown_seconds later.
TEST(Tuning, SwitchingToEnforceEndsBlockCooldowns) {
    const std::string db = scratch("cooldown.db");
    std::filesystem::remove(db);
    Storage storage(db);
    BlockList blocklist(-1, -1, -1, -1, {}, &storage);
    PlaybookRunner runner("config/playbooks.yaml", "/dev/null", "/dev/null", nullptr, nullptr, nullptr, nullptr,
                          nullptr);
    std::atomic<bool> enforce{false}, running{true};
    CommandHandler commands(storage, blocklist, runner, enforce, running, [] { return 200; }, scratch("exports"));
    const std::string rules_file = write(scratch("cooldown-rules.yaml"), R"(
- name: GUESS
  type: threshold
  match_type: ssh_failed
  threshold: 3
  window_seconds: 60
  cooldown_seconds: 300
  severity: high
  mitre: T1110
  action: block
  block_seconds: 600
- name: GUESS_NOTE
  type: threshold
  match_type: ssh_failed
  threshold: 3
  window_seconds: 60
  cooldown_seconds: 300
  severity: low
  mitre: T1110
  action: alert
)");
    RuleEngine rules(rules_file);
    const std::string file = scratch("cooldown-tuning.yaml");
    std::filesystem::remove(file);
    commands.set_tuning(&rules, file);
    auto run = [&](const std::string& line) {
        std::string all;
        commands.handle(line, [&](const std::string& s) { all += s + "\n"; });
        return all;
    };
    int64_t t = kT0;
    auto attack = [&] {
        std::vector<std::string> fired;
        for (int i = 0; i < 3; i++) {
            Event e;
            e.type = "ssh_failed";
            e.src_ip = "203.0.113.70";
            e.user = "root";
            e.event_time_ms = t += 1000;
            for (const auto& a : rules.process(e)) fired.push_back(a.rule);
        }
        return fired;
    };
    using V = std::vector<std::string>;
    EXPECT_EQ(attack(), (V{"GUESS", "GUESS_NOTE"}));  // detect mode: alerts only
    EXPECT_EQ(attack(), V{});                         // both cooling down
    run("mode enforce");
    EXPECT_EQ(attack(), V{"GUESS"});  // the blocking rule fires again; the note stays quiet
    EXPECT_EQ(attack(), V{});
    run("mode enforce");  // already enforcing: the new cooldown stays
    EXPECT_EQ(attack(), V{});

    // A rule simulated meanwhile, then enforced again, likewise.
    t += 400000;
    EXPECT_NE(run("rule simulate GUESS").find("only records"), std::string::npos);
    EXPECT_EQ(attack(), (V{"GUESS", "GUESS_NOTE"}));
    EXPECT_EQ(attack(), V{});
    run("rule enforce GUESS");
    EXPECT_EQ(attack(), V{"GUESS"});
    run("rule enforce GUESS");  // wasn't simulated: nothing changes
    EXPECT_EQ(attack(), V{});

    // Back to detect and on again: the same.
    run("mode detect");
    t += 400000;
    EXPECT_EQ(attack(), (V{"GUESS", "GUESS_NOTE"}));
    run("mode enforce trial 5");
    EXPECT_EQ(attack(), V{"GUESS"});
}
