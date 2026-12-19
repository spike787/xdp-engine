// SPDX-License-Identifier: MIT
// notifier.h - the playbook `notify` step: a console line always, a JSON
// POST to a webhook when one is configured, and a Telegram message or an
// email when those are (notify_channels.h has their settings).
//
// Webhook settings (environment, e.g. /etc/xdp-engine/xdp-engine.env):
//   NOTIFY_WEBHOOK_URL     https:// only (http:// only to localhost)
//   NOTIFY_WEBHOOK_SECRET  optional: sign each POST with HMAC-SHA256
//
// With a secret, each POST carries
//   X-XDP-Engine-Timestamp: <unix seconds>
//   X-XDP-Engine-Signature: sha256=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>
// so the receiver can check it came from this engine and isn't a replay.
#ifndef NOTIFIER_H
#define NOTIFIER_H

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>
#include <thread>
#include <memory>

#include "notify_channels.h"
#include "rule_engine.h"

struct NotifierConfig {
    std::string url;     // empty: console only
    std::string secret;  // empty: unsigned
    std::size_t queue_limit = 1000;
    int attempts = 3;    // per message, with 1 s, 2 s, ... between them
    std::chrono::milliseconds first_retry_delay{1000};
    // Empty token / SMTP URL: that channel is off.
    notify::Telegram::Config telegram;
    notify::Email::Config email;
};

// Reads NOTIFY_WEBHOOK_URL / NOTIFY_WEBHOOK_SECRET and the Telegram and
// email settings.
NotifierConfig notifier_config_from_env();

// Empty when `url` may be used; otherwise why not.
std::string check_webhook_url(const std::string& url);

// "sha256=<hex>" of HMAC-SHA256(secret, timestamp + "." + body).
std::string webhook_signature(const std::string& secret, const std::string& timestamp, const std::string& body);

// The JSON body for an alert ({"text": ..., plus the alert's fields}).
std::string webhook_payload(const Alert& alert);

// The message a person reads (Telegram, email) and the email's subject.
notify::Message alert_message(const Alert& alert, const std::string& host);

class Notifier {
public:
    explicit Notifier(NotifierConfig config = notifier_config_from_env());
    ~Notifier();
    Notifier(const Notifier&) = delete;
    Notifier& operator=(const Notifier&) = delete;

    void notify(const Alert& alert);

    // A message about the engine itself (a log input stopped being read,
    // or works again): {"text": text, "kind": kind, plus `fields`}.
    void notify_text(const std::string& kind, const std::string& text,
                     const std::vector<std::pair<std::string, std::string>>& fields = {});

    // Since start: delivered, given up after every attempt, and dropped
    // because the queue was full.
    std::uint64_t sent() const { return sent_.load(); }
    std::uint64_t failed() const { return failed_.load(); }
    std::uint64_t dropped() const { return dropped_.load(); }
    bool webhook_enabled() const { return worker_.joinable(); }
    // Telegram and email: one entry per channel that is on.
    std::vector<notify::ChannelStats> channel_stats() const;

private:
    void enqueue(std::string body);
    void worker_loop(std::stop_token st);
    bool post(void* curl, const std::string& body, std::string& error);

    NotifierConfig config_;
    std::deque<std::string> queue_;
    std::mutex mutex_;
    std::condition_variable_any cv_;
    std::atomic<std::uint64_t> sent_{0}, failed_{0}, dropped_{0};
    std::string host_;
    std::vector<std::unique_ptr<notify::Channel>> channels_;
    std::jthread worker_;  // last: stops before the rest is destroyed
};

#endif  // NOTIFIER_H
