// SPDX-License-Identifier: MIT
// The webhook notifier: URL policy, signing, payload, bounded queue, retries.
#include <gtest/gtest.h>
#include <httplib.h>

#include <atomic>
#include <chrono>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>
#include <vector>

#include "notifier.h"

namespace {

Alert make_alert(const std::string& action) {
    Alert a{};
    a.rule = "SSH_BRUTE_FORCE";
    a.src_ip = "203.0.113.5";
    a.severity = "high";
    a.mitre = "T1110";
    a.action = action;
    a.block_seconds = action == "block" ? 600 : 0;
    a.ts_iso = "2026-12-12T10:00:00Z";
    return a;
}

// A webhook receiver on 127.0.0.1. `fail_first` requests get HTTP 500.
struct Receiver {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    std::mutex m;
    std::vector<httplib::Request> got;
    std::atomic<int> fail_first{0};
    std::atomic<int> hits{0};

    Receiver() {
        svr.Post("/hook", [this](const httplib::Request& req, httplib::Response& res) {
            ++hits;
            if (fail_first > 0) {
                --fail_first;
                res.status = 500;
                return;
            }
            std::lock_guard<std::mutex> l(m);
            got.push_back(req);
        });
        port = svr.bind_to_any_port("127.0.0.1");
        th = std::thread([this] { svr.listen_after_bind(); });
        svr.wait_until_ready();
    }
    ~Receiver() {
        svr.stop();
        th.join();
    }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port) + "/hook"; }
    std::size_t count() {
        std::lock_guard<std::mutex> l(m);
        return got.size();
    }
};

template <class F>
bool eventually(F f, int ms = 5000) {
    for (int i = 0; i < ms / 10; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return f();
}

}  // namespace

TEST(NotifierUrl, HttpsOrLocalhostOnly) {
    EXPECT_EQ(check_webhook_url("https://hooks.example.com/x"), "");
    EXPECT_EQ(check_webhook_url("http://127.0.0.1:9000/hook"), "");
    EXPECT_EQ(check_webhook_url("http://localhost/hook"), "");
    EXPECT_EQ(check_webhook_url("http://[::1]:8080/"), "");
    for (const char* bad : {"http://hooks.example.com/x", "http://localhost.evil.com/", "http://127.0.0.1.evil.com/",
                            "ftp://example.com/", "file:///etc/passwd", "gopher://x", "https://", "", "hooks.example.com"}) {
        EXPECT_NE(check_webhook_url(bad), "") << bad;
    }
}

TEST(NotifierSignature, KnownAnswer) {
    // Python: hmac.new(b"s3cret", b'1700000000.{"a":1}', hashlib.sha256).hexdigest()
    EXPECT_EQ(webhook_signature("s3cret", "1700000000", R"({"a":1})"),
              "sha256=1698a50bc74d1ff1db85c4e0a5297c2ad9fdba245d5737cdb789e4cc6e098940");
    EXPECT_NE(webhook_signature("s3cret", "1700000001", R"({"a":1})"),
              webhook_signature("s3cret", "1700000000", R"({"a":1})"));  // the timestamp is signed too
}

TEST(NotifierPayload, SaysAlertOnlyWhenItIsNotABlock) {
    auto block = nlohmann::json::parse(webhook_payload(make_alert("block")));
    EXPECT_NE(block["text"].get<std::string>().find("block for 600 seconds"), std::string::npos);
    EXPECT_EQ(block["rule"], "SSH_BRUTE_FORCE");
    EXPECT_EQ(block["ip"], "203.0.113.5");
    auto alert = nlohmann::json::parse(webhook_payload(make_alert("alert")));
    EXPECT_NE(alert["text"].get<std::string>().find("alert only"), std::string::npos);
    EXPECT_EQ(alert["text"].get<std::string>().find("block for"), std::string::npos);
}

TEST(NotifierWebhook, DeliversSignedJson) {
    Receiver r;
    {
        Notifier n{{r.url(), "s3cret"}};
        ASSERT_TRUE(n.webhook_enabled());
        n.notify(make_alert("block"));
        ASSERT_TRUE(eventually([&] { return n.sent() == 1; }));
    }
    ASSERT_EQ(r.count(), 1u);
    const auto& req = r.got[0];
    EXPECT_EQ(req.get_header_value("Content-Type"), "application/json");
    const std::string ts = req.get_header_value("X-XDP-Engine-Timestamp");
    ASSERT_FALSE(ts.empty());
    EXPECT_EQ(req.get_header_value("X-XDP-Engine-Signature"), webhook_signature("s3cret", ts, req.body));
    EXPECT_EQ(nlohmann::json::parse(req.body)["rule"], "SSH_BRUTE_FORCE");
}

TEST(NotifierWebhook, NoSecretNoSignature) {
    Receiver r;
    Notifier n{{r.url(), ""}};
    n.notify(make_alert("alert"));
    ASSERT_TRUE(eventually([&] { return n.sent() == 1; }));
    EXPECT_FALSE(r.got[0].has_header("X-XDP-Engine-Signature"));
}

TEST(NotifierWebhook, RetriesThenDelivers) {
    Receiver r;
    r.fail_first = 2;
    NotifierConfig c{r.url(), ""};
    c.first_retry_delay = std::chrono::milliseconds(20);
    Notifier n{c};
    n.notify(make_alert("block"));
    ASSERT_TRUE(eventually([&] { return n.sent() == 1; }));
    EXPECT_EQ(r.hits.load(), 3);
    EXPECT_EQ(n.failed(), 0u);
}

TEST(NotifierWebhook, GivesUpAfterAllAttempts) {
    Receiver r;
    r.fail_first = 100;
    NotifierConfig c{r.url(), ""};
    c.first_retry_delay = std::chrono::milliseconds(10);
    Notifier n{c};
    n.notify(make_alert("block"));
    ASSERT_TRUE(eventually([&] { return n.failed() == 1; }));
    EXPECT_EQ(r.hits.load(), 3);
    EXPECT_EQ(n.sent(), 0u);
}

TEST(NotifierWebhook, QueueIsBounded) {
    // Nothing listens here, so messages pile up behind the first one.
    NotifierConfig c{"http://127.0.0.1:1/hook", ""};
    c.queue_limit = 5;
    c.first_retry_delay = std::chrono::milliseconds(2000);
    Notifier n{c};
    for (int i = 0; i < 50; ++i) n.notify(make_alert("alert"));
    EXPECT_GE(n.dropped(), 44u);
    EXPECT_LE(n.dropped(), 45u);
}

TEST(NotifierWebhook, RefusedUrlMeansConsoleOnly) {
    Notifier n{{"http://hooks.example.com/x", ""}};
    EXPECT_FALSE(n.webhook_enabled());
    n.notify(make_alert("block"));  // must not crash or queue
    EXPECT_EQ(n.dropped(), 0u);
}
