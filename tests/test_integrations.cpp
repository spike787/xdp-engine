// SPDX-License-Identifier: MIT
// Sending alerts elsewhere: Telegram and email (with their severity
// floors and rate limits), the ECS JSON log, the new Prometheus series,
// and rules limited by the country a source's network is registered in.
#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <httplib.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "asn_db.h"
#include "json_log.h"
#include "notifier.h"
#include "notify_channels.h"
#include "prometheus_metrics.h"
#include "rule_engine.h"
#include "test_support.h"

namespace fs = std::filesystem;

namespace {

template <class F>
bool eventually(F f, int ms = 5000) {
    for (int i = 0; i < ms / 10; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return f();
}

Alert alert(const std::string& rule, const std::string& severity, const std::string& action = "block") {
    Alert a{};
    a.rule = rule;
    a.src_ip = "203.0.113.5";
    a.severity = severity;
    a.mitre = "T1110";
    a.action = action;
    a.block_seconds = action == "block" ? 600 : 0;
    a.ts_iso = "2026-12-20T10:00:00Z";
    return a;
}

std::vector<std::string> read_lines(const std::string& path) {
    std::ifstream in(path);
    std::vector<std::string> out;
    for (std::string l; std::getline(in, l);) out.push_back(l);
    return out;
}

// --- Telegram ---------------------------------------------------------------------

// Telegram's sendMessage, on 127.0.0.1.
struct FakeTelegram {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    std::mutex m;
    std::vector<nlohmann::json> got;
    std::vector<std::string> paths;
    std::atomic<int> fail_first{0};

    FakeTelegram() {
        svr.Post(R"(/bot([^/]+)/sendMessage)", [this](const httplib::Request& req, httplib::Response& res) {
            if (fail_first > 0) {
                --fail_first;
                res.status = 429;
                res.set_content(R"({"ok":false,"description":"Too Many Requests"})", "application/json");
                return;
            }
            std::lock_guard<std::mutex> l(m);
            paths.push_back(req.path);
            got.push_back(nlohmann::json::parse(req.body));
            res.set_content(R"({"ok":true})", "application/json");
        });
        port = svr.bind_to_any_port("127.0.0.1");
        th = std::thread([this] { svr.listen_after_bind(); });
        svr.wait_until_ready();
    }
    ~FakeTelegram() {
        svr.stop();
        th.join();
    }
    std::string api() const { return "http://127.0.0.1:" + std::to_string(port); }
    std::size_t count() {
        std::lock_guard<std::mutex> l(m);
        return got.size();
    }
};

}  // namespace

TEST(TelegramTest, ChecksSettings) {
    notify::Telegram::Config c;
    EXPECT_NE(notify::Telegram::check(c), "");
    c.token = "123:abc";
    c.chat = "42";
    EXPECT_EQ(notify::Telegram::check(c), "");
    c.api = "http://api.telegram.org";
    EXPECT_NE(notify::Telegram::check(c), "");  // in the clear
    c.api = "http://127.0.0.1:9";
    EXPECT_EQ(notify::Telegram::check(c), "");
    c.token = "123:abc/../x";
    EXPECT_NE(notify::Telegram::check(c), "");
    c.token = "123:abc";
    c.min_severity = "urgent";
    EXPECT_NE(notify::Telegram::check(c), "");
}

TEST(TelegramTest, SendsAlertsAtOrAboveItsSeverity) {
    FakeTelegram tg;
    NotifierConfig c;
    c.telegram.token = "123:abc";
    c.telegram.chat = "-1001";
    c.telegram.api = tg.api();
    c.telegram.min_severity = "high";
    {
        Notifier n{c};
        n.notify(alert("SSH_BRUTE_FORCE", "high"));
        n.notify(alert("HTTP_404_FLOOD", "medium"));  // under the floor
        n.notify(alert("HOST_WEBSHELL_EXEC", "critical", "alert"));
        ASSERT_TRUE(eventually([&] { return tg.count() == 2; }));
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        EXPECT_EQ(tg.count(), 2u);
        auto stats = n.channel_stats();
        ASSERT_EQ(stats.size(), 1u);
        EXPECT_EQ(stats[0].name, "telegram");
        EXPECT_EQ(stats[0].sent, 2u);
    }
    std::lock_guard<std::mutex> l(tg.m);
    EXPECT_EQ(tg.paths[0], "/bot123:abc/sendMessage");
    EXPECT_EQ(tg.got[0]["chat_id"], "-1001");
    const std::string text = tg.got[0]["text"];
    EXPECT_NE(text.find("Blocked: SSH_BRUTE_FORCE"), std::string::npos) << text;
    EXPECT_NE(text.find("From: 203.0.113.5"), std::string::npos);
    EXPECT_NE(text.find("Blocked for: 600 s"), std::string::npos);
    EXPECT_NE(text.find("engine-cli why 203.0.113.5"), std::string::npos);
    EXPECT_NE(std::string(tg.got[1]["text"]).find("Alert: HOST_WEBSHELL_EXEC"), std::string::npos);
}

TEST(TelegramTest, RateLimitHoldsBackAndSaysSo) {
    FakeTelegram tg;
    notify::Telegram::Config c;
    c.token = "1:x";
    c.chat = "5";
    c.api = tg.api();
    c.per_minute = 3;
    notify::Telegram t{c};
    for (int i = 0; i < 10; i++) t.offer("critical", {"", "alert " + std::to_string(i)});
    ASSERT_TRUE(eventually([&] { return tg.count() == 3; }));
    EXPECT_EQ(t.stats().held, 7u);
    // Messages about the engine itself ignore the severity floor, not the limit.
    t.offer("", {"", "log stopped"});
    EXPECT_EQ(t.stats().held, 8u);
}

TEST(TelegramTest, RetriesAndReportsTheReason) {
    FakeTelegram tg;
    tg.fail_first = 1;
    notify::Telegram::Config c;
    c.token = "1:x";
    c.chat = "5";
    c.api = tg.api();
    notify::Telegram t{c};
    t.set_retry(3, std::chrono::milliseconds(10));
    t.offer("high", {"", "one"});
    ASSERT_TRUE(eventually([&] { return t.stats().sent == 1; }));
    EXPECT_EQ(t.stats().failed, 0u);
}

// --- email ------------------------------------------------------------------------

namespace {

// Just enough SMTP for libcurl: one connection at a time, no TLS, every
// command accepted. Keeps what DATA carried.
struct FakeSmtp {
    int fd = -1;
    int port = 0;
    std::thread th;
    std::atomic<bool> stop{false};
    std::mutex m;
    std::vector<std::string> messages;
    std::vector<std::string> rcpts;

    FakeSmtp() {
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
        socklen_t len = sizeof a;
        getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
        port = ntohs(a.sin_port);
        listen(fd, 4);
        th = std::thread([this] { serve(); });
    }
    ~FakeSmtp() {
        stop = true;
        shutdown(fd, SHUT_RDWR);
        close(fd);
        th.join();
    }
    std::string url() const { return "smtp://127.0.0.1:" + std::to_string(port); }
    std::size_t count() {
        std::lock_guard<std::mutex> l(m);
        return messages.size();
    }

    void serve() {
        while (!stop) {
            const int c = accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) return;
            timeval tv{5, 0};
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            auto say = [c](const std::string& s) { (void)!::write(c, s.data(), s.size()); };
            say("220 fake ESMTP\r\n");
            std::string buf, data;
            bool in_data = false;
            char chunk[4096];
            for (;;) {
                const ssize_t n = ::read(c, chunk, sizeof chunk);
                if (n <= 0) break;
                buf.append(chunk, static_cast<std::size_t>(n));
                std::size_t eol;
                bool quit = false;
                while ((eol = buf.find("\r\n")) != std::string::npos) {
                    std::string line = buf.substr(0, eol);
                    buf.erase(0, eol + 2);
                    if (in_data) {
                        if (line == ".") {
                            in_data = false;
                            std::lock_guard<std::mutex> l(m);
                            messages.push_back(data);
                            data.clear();
                            say("250 queued\r\n");
                        } else {
                            data += line + "\r\n";
                        }
                        continue;
                    }
                    std::string up = line.substr(0, 4);
                    for (auto& ch : up) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                    if (up == "EHLO" || up == "HELO") {
                        say("250 fake\r\n");
                    } else if (up == "DATA") {
                        in_data = true;
                        say("354 go on\r\n");
                    } else if (up == "RCPT") {
                        std::lock_guard<std::mutex> l(m);
                        rcpts.push_back(line);
                        say("250 ok\r\n");
                    } else if (up == "QUIT") {
                        say("221 bye\r\n");
                        quit = true;
                        break;
                    } else {
                        say("250 ok\r\n");
                    }
                }
                if (quit) break;
            }
            close(c);
        }
    }
};

}  // namespace

TEST(EmailTest, ChecksSettings) {
    notify::Email::Config c;
    EXPECT_NE(notify::Email::check(c), "");
    c.url = "smtps://mail.example.com:465";
    c.from = "alerts@example.com";
    c.to = {"admin@example.com"};
    EXPECT_EQ(notify::Email::check(c), "");
    c.url = "http://mail.example.com";
    EXPECT_NE(notify::Email::check(c), "");
    c.url = "smtp://mail.example.com:587";
    EXPECT_EQ(notify::Email::check(c), "");
    c.to = {"admin@example.com\r\nBcc: x@evil.example"};
    EXPECT_NE(notify::Email::check(c), "");
    c.to = {"not an address"};
    EXPECT_NE(notify::Email::check(c), "");
}

TEST(EmailTest, ReadsRecipientsFromTheEnvironment) {
    setenv("NOTIFY_SMTP_URL", "smtps://mail.example.com", 1);
    setenv("NOTIFY_EMAIL_FROM", "a@example.com", 1);
    setenv("NOTIFY_EMAIL_TO", " one@example.com, two@example.com ,", 1);
    const auto c = notify::Email::from_env();
    unsetenv("NOTIFY_SMTP_URL");
    unsetenv("NOTIFY_EMAIL_FROM");
    unsetenv("NOTIFY_EMAIL_TO");
    ASSERT_EQ(c.to.size(), 2u);
    EXPECT_EQ(c.to[0], "one@example.com");
    EXPECT_EQ(c.to[1], "two@example.com");
    EXPECT_EQ(c.min_severity, "high");
    EXPECT_EQ(c.per_hour, 10);
}

TEST(EmailTest, ComposeKeepsHeadersOnOneLine) {
    const std::string msg = notify::Email::compose("a@example.com", {"b@example.com", "c@example.com"},
                                                   "SSH from 1.2.3.4\r\nBcc: x@evil.example", "line 1\n.\nline 3",
                                                   1766224800);
    const std::string head = msg.substr(0, msg.find("\r\n\r\n"));
    EXPECT_EQ(head.find("\r\nBcc:"), std::string::npos) << head;
    EXPECT_NE(head.find("Subject: SSH from 1.2.3.4  Bcc: x@evil.example"), std::string::npos) << head;
    EXPECT_NE(head.find("To: b@example.com, c@example.com"), std::string::npos);
    EXPECT_NE(head.find("Date: Sat, 20 Dec 2025 10:00:00 +0000"), std::string::npos) << head;
    // A lone "." would end the message early.
    EXPECT_NE(msg.find("\r\n..\r\nline 3\r\n"), std::string::npos);
    // Not plain ASCII: encoded.
    const std::string u = notify::Email::compose("a@example.com", {"b@example.com"}, "Zürich", "x", 0);
    EXPECT_NE(u.find("Subject: =?UTF-8?B?WsO8cmljaA==?="), std::string::npos) << u;
}

TEST(EmailTest, SendsOverSmtp) {
    FakeSmtp smtp;
    NotifierConfig c;
    c.email.url = smtp.url();
    c.email.from = "xdp@example.com";
    c.email.to = {"admin@example.com", "oncall@example.com"};
    c.email.min_severity = "critical";
    {
        Notifier n{c};
        n.notify(alert("SSH_BRUTE_FORCE", "high"));  // under the floor
        n.notify(alert("HOST_WEBSHELL_EXEC", "critical", "alert"));
        ASSERT_TRUE(eventually([&] { return smtp.count() == 1; }));
        ASSERT_TRUE(eventually([&] { return n.channel_stats().at(0).sent == 1; }));
    }
    std::lock_guard<std::mutex> l(smtp.m);
    const std::string& msg = smtp.messages[0];
    EXPECT_NE(msg.find("Subject: [xdp-engine] HOST_WEBSHELL_EXEC from 203.0.113.5 (critical)"), std::string::npos)
        << msg;
    EXPECT_NE(msg.find("Alert: HOST_WEBSHELL_EXEC"), std::string::npos);
    ASSERT_EQ(smtp.rcpts.size(), 2u);
    EXPECT_NE(smtp.rcpts[1].find("<oncall@example.com>"), std::string::npos);
}

TEST(EmailTest, PerHourLimit) {
    FakeSmtp smtp;
    notify::Email::Config c;
    c.url = smtp.url();
    c.from = "xdp@example.com";
    c.to = {"admin@example.com"};
    c.per_hour = 2;
    notify::Email e{c};
    for (int i = 0; i < 5; i++) e.offer("high", {"s", "t"});
    ASSERT_TRUE(eventually([&] { return smtp.count() == 2; }));
    EXPECT_EQ(e.stats().held, 3u);
}

TEST(NotifierChannels, BadSettingsLeaveTheChannelOff) {
    NotifierConfig c;
    c.telegram.token = "only-a-token";
    c.email.url = "ftp://x";
    c.email.to = {"a@example.com"};
    Notifier n{c};
    EXPECT_TRUE(n.channel_stats().empty());
}

// --- JSON log ---------------------------------------------------------------------

TEST(JsonLogTest, AlertInEcs) {
    Alert a = alert("SSH_BRUTE_FORCE", "high");
    a.user = "root";
    a.detail = "12 failures";
    const auto j = jsonlog::alert_json(a);
    EXPECT_EQ(j["@timestamp"], "2026-12-20T10:00:00Z");
    EXPECT_EQ(j["event"]["kind"], "alert");
    EXPECT_EQ(j["event"]["category"][0], "intrusion_detection");
    EXPECT_EQ(j["event"]["type"][0], "info");  // the block's action record says denied
    EXPECT_EQ(j["event"]["severity"], 3);
    EXPECT_EQ(j["event"]["dataset"], "xdp_engine.alert");
    EXPECT_EQ(j["rule"]["name"], "SSH_BRUTE_FORCE");
    EXPECT_EQ(j["source"]["ip"], "203.0.113.5");
    EXPECT_EQ(j["user"]["name"], "root");
    EXPECT_EQ(j["threat"]["technique"]["id"][0], "T1110");
    EXPECT_EQ(j["xdp_engine"]["block_seconds"], 600);

    Alert v6 = alert("SSH_BRUTE_FORCE", "low", "alert");
    v6.src_ip = "2001:db8:1:2::/64";
    const auto k = jsonlog::alert_json(v6);
    EXPECT_EQ(k["source"]["ip"], "2001:db8:1:2::");
    EXPECT_EQ(k["source"]["address"], "2001:db8:1:2::/64");
    EXPECT_EQ(k["event"]["type"][0], "info");
    EXPECT_FALSE(k["xdp_engine"].contains("block_seconds"));
}

TEST(JsonLogTest, WritesLinesAndStartsAgainAfterRotation) {
    const std::string dir = tmp_path("jsonlog_") + std::to_string(getpid());
    fs::create_directories(dir);
    const std::string path = dir + "/events.json";
    jsonlog::Writer w{path, false};
    ASSERT_EQ(w.open_now(), "");
    w.alert(alert("SSH_BRUTE_FORCE", "high"));
    w.action({"2026-12-20T10:00:01Z", "203.0.113.5", "block", "SSH_BRUTE_FORCE"});
    Event e;
    e.type = "ssh_failed";
    e.src_ip = "203.0.113.5";
    w.event(e);  // events are off
    auto lines = read_lines(path);
    ASSERT_EQ(lines.size(), 2u);
    const auto act = nlohmann::json::parse(lines[1]);
    EXPECT_EQ(act["event"]["action"], "block");
    EXPECT_EQ(act["event"]["type"][0], "denied");
    EXPECT_EQ(act["event"]["reason"], "SSH_BRUTE_FORCE");
    EXPECT_EQ(act["source"]["ip"], "203.0.113.5");

    // logrotate moves it away; the next line (after the 1 s check) goes to a new file.
    fs::rename(path, path + ".1");
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    w.alert(alert("HTTP_SQLI", "high"));
    EXPECT_EQ(read_lines(path + ".1").size(), 2u);
    lines = read_lines(path);
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_EQ(nlohmann::json::parse(lines[0])["rule"]["name"], "HTTP_SQLI");
    EXPECT_EQ(w.lines(), 3u);

    jsonlog::Writer all{dir + "/all.json", true};
    ASSERT_EQ(all.open_now(), "");
    e.user = "admin";
    e.detail = "bad\xff byte";
    all.event(e);
    lines = read_lines(dir + "/all.json");
    ASSERT_EQ(lines.size(), 1u);
    const auto ev = nlohmann::json::parse(lines[0]);
    EXPECT_EQ(ev["event"]["action"], "ssh_failed");
    EXPECT_EQ(ev["user"]["name"], "admin");

    jsonlog::Writer bad{dir + "/no/such/folder/x.json", false};
    EXPECT_NE(bad.open_now(), "");
    fs::remove_all(dir);
}

// --- Prometheus -------------------------------------------------------------------

TEST(PrometheusMore, ChannelsSeverityAndLists) {
    MetricsSummary m;
    m.engine_counters = {{"telegram_sent", 4},          {"email_held", 2},
                         {"alerts_severity_high", 7},   {"alerts_severity_critical", 1},
                         {"json_log_lines", 9},         {"not_a_known_counter", 5}};
    m.engine_counters_ts = 1;
    m.list_ranges = {{"spamhaus-drop", 1817}, {"we\"ird", 1}};
    const std::string out = format_prometheus_metrics(m);
    EXPECT_NE(out.find("xdp_engine_telegram_sent_total 4\n"), std::string::npos) << out;
    EXPECT_NE(out.find("xdp_engine_email_held_total 2\n"), std::string::npos);
    EXPECT_NE(out.find("xdp_engine_json_log_lines_total 9\n"), std::string::npos);
    EXPECT_NE(out.find("xdp_engine_alerts_by_severity_total{severity=\"high\"} 7\n"), std::string::npos);
    EXPECT_NE(out.find("xdp_engine_alerts_by_severity_total{severity=\"critical\"} 1\n"), std::string::npos);
    EXPECT_NE(out.find("xdp_engine_list_ranges{list=\"spamhaus-drop\"} 1817\n"), std::string::npos);
    EXPECT_NE(out.find("xdp_engine_list_ranges{list=\"we\\\"ird\"} 1\n"), std::string::npos);
    EXPECT_EQ(out.find("not_a_known_counter"), std::string::npos);
    EXPECT_EQ(out.find("alerts_severity_high_total"), std::string::npos);
}

// --- country rules ----------------------------------------------------------------

namespace {
const char* kCountries =
    "198.51.100.0\t198.51.100.255\t64500\tDE\tEXAMPLE-DE\n"
    "203.0.113.0\t203.0.113.255\t64501\tus\tEXAMPLE-US\n"
    "192.0.2.0\t192.0.2.255\t64502\tNone\tEXAMPLE-NOWHERE\n"
    "2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64503\tFR\tEXAMPLE-V6\n";

std::string write_file(const std::string& name, const std::string& body) {
    const std::string p = tmp_path(name);
    std::ofstream(p) << body;
    return p;
}

int alerts_for(RuleEngine& r, const std::string& ip, int n) {
    int got = 0;
    for (int i = 0; i < n; i++) {
        Event e;
        e.type = "ssh_failed";
        e.source = "ssh_log";
        e.src_ip = ip;
        e.user = "root";
        e.event_time_ms = 1766224800000 + i * 1000;
        got += static_cast<int>(r.process(e).size());
    }
    return got;
}
}  // namespace

TEST(CountryTest, LooksUpTheRegisteredCountry) {
    AsnDb db;
    std::string err;
    ASSERT_TRUE(db.load(write_file("countries.tsv", kCountries), err)) << err;
    EXPECT_EQ(db.country_of("198.51.100.7"), "DE");
    EXPECT_EQ(db.country_of("203.0.113.9"), "US");  // lower case in the file
    EXPECT_EQ(db.country_of("192.0.2.1"), "");      // "None"
    EXPECT_EQ(db.country_of("2001:db8:1:2::/64"), "FR");
    EXPECT_EQ(db.country_of("10.0.0.1"), "");
    EXPECT_EQ(db.lookup("203.0.113.9")->label(), "AS64501 EXAMPLE-US (US)");
    EXPECT_EQ(AsnDb::encode_cc("de"), AsnDb::encode_cc("DE"));
    EXPECT_EQ(AsnDb::encode_cc("D1"), 0);
    EXPECT_EQ(AsnDb::encode_cc("DEU"), 0);
}

TEST(CountryTest, RulesForSomeCountriesOnly) {
    const std::string rules = write_file("country_rules.yaml", R"(
- name: SSH_FOREIGN
  match_type: ssh_failed
  threshold: 3
  window_seconds: 60
  severity: high
  action: block
  block_seconds: 3600
  not_country: [us]
- name: SSH_FROM_DE
  match_type: ssh_failed
  threshold: 3
  window_seconds: 60
  severity: high
  action: alert
  block_seconds: 0
  country: DE
)");
    RuleEngine r(rules);
    // Without the provider database no country is known: neither counts.
    EXPECT_EQ(alerts_for(r, "198.51.100.7", 5), 0);

    auto db = std::make_shared<AsnDb>();
    std::string err;
    ASSERT_TRUE(db->load(write_file("countries2.tsv", kCountries), err)) << err;
    r.set_providers(db);
    EXPECT_EQ(alerts_for(r, "198.51.100.8", 3), 2);    // DE: both rules
    EXPECT_EQ(alerts_for(r, "203.0.113.4", 5), 0);     // US: neither
    EXPECT_EQ(alerts_for(r, "192.0.2.9", 5), 0);       // unknown: neither
    EXPECT_EQ(alerts_for(r, "2001:db8:5::/64", 3), 1);  // FR: not US
}

TEST(CountryTest, BadCountryOptionsAreRefused) {
    auto load = [](const std::string& extra) {
        const std::string p = write_file("bad_country.yaml",
                                         "- name: X\n  match_type: ssh_failed\n  threshold: 3\n  window_seconds: 60\n"
                                         "  severity: high\n  action: alert\n  block_seconds: 0\n" +
                                             extra);
        try {
            RuleEngine r(p);
            return std::string();
        } catch (const std::exception& e) {
            return std::string(e.what());
        }
    };
    EXPECT_EQ(load("  country: [DE, fr]\n"), "");
    EXPECT_NE(load("  country: Germany\n").find("two-letter"), std::string::npos);
    EXPECT_NE(load("  country: DE\n  not_country: FR\n").find("not both"), std::string::npos);
}
