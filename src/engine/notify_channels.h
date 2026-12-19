// SPDX-License-Identifier: MIT
// notify_channels.h - alerts as messages a person reads: Telegram and
// email, beside the webhook (notifier.h). Each has its own queue and
// thread, sends only alerts at or above its minimum severity, and at most
// so many messages per period: an attack must not bury a phone or an
// inbox. What is held back is counted and said in the next message.
//
// Settings (environment, e.g. /etc/xdp-engine/xdp-engine.env):
//
//   NOTIFY_TELEGRAM_TOKEN         a bot's token (from @BotFather)
//   NOTIFY_TELEGRAM_CHAT          the chat to send to (a number, or @channel)
//   NOTIFY_TELEGRAM_MIN_SEVERITY  low | medium | high (default) | critical
//   NOTIFY_TELEGRAM_PER_MINUTE    at most this many messages a minute (20)
//
//   NOTIFY_SMTP_URL               smtps://mail.example.com:465, or
//                                 smtp://mail.example.com:587 (STARTTLS required)
//   NOTIFY_SMTP_USER, NOTIFY_SMTP_PASSWORD   if the server wants a login
//   NOTIFY_EMAIL_FROM             alerts@example.com
//   NOTIFY_EMAIL_TO               admin@example.com[,other@example.com]
//   NOTIFY_EMAIL_MIN_SEVERITY     as for Telegram (high)
//   NOTIFY_EMAIL_PER_HOUR         at most this many mails an hour (10)
//
// Messages about the engine itself (a log stopped being read) go to every
// channel whatever their severity.
#pragma once

#include <curl/curl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <memory>
#include <mutex>
#include <random>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "logger.h"

namespace notify {

inline int severity_rank(const std::string& s) {
    if (s == "low") return 1;
    if (s == "medium") return 2;
    if (s == "high") return 3;
    if (s == "critical") return 4;
    return 0;
}

inline std::string env(const char* name, const std::string& fallback = "") {
    const char* v = std::getenv(name);
    return v && *v ? v : fallback;
}

// http:// only to this host (tests, a local relay); everything else https.
inline bool local_http(const std::string& url, const std::string& scheme) {
    for (const char* h : {"127.0.0.1", "localhost", "[::1]"}) {
        const std::string p = scheme + "://" + h;
        if (url.rfind(p, 0) == 0 && (url.size() == p.size() || url[p.size()] == ':' || url[p.size()] == '/')) {
            return true;
        }
    }
    return false;
}

// This host's name, for the messages ("on web-1").
inline std::string host_name() {
    char buf[256] = {};
    if (gethostname(buf, sizeof buf - 1) != 0) return "?";
    return buf;
}

struct Message {
    std::string subject;  // email only
    std::string text;
};

struct ChannelStats {
    std::string name;
    std::uint64_t sent = 0, failed = 0, dropped = 0, held = 0;
};

// One channel: a bounded queue, a thread that sends with retries, a
// minimum severity and a rate limit.
class Channel {
public:
    Channel(std::string name, std::string min_severity, int per_period, std::chrono::seconds period)
        : name_(std::move(name)), min_rank_(severity_rank(min_severity)), per_period_(std::max(1, per_period)),
          period_(period) {
        if (!min_rank_) min_rank_ = 3;
    }
    virtual ~Channel() = default;
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;

    // An alert of `severity` ("" for a message about the engine itself).
    void offer(const std::string& severity, Message m) {
        if (!severity.empty() && severity_rank(severity) < min_rank_) return;
        std::lock_guard<std::mutex> l(m_);
        const auto now = std::chrono::steady_clock::now();
        while (!sent_at_.empty() && now - sent_at_.front() >= period_) sent_at_.pop_front();
        if (static_cast<int>(sent_at_.size()) >= per_period_) {
            held_++;
            held_since_last_++;
            return;
        }
        if (queue_.size() >= kQueueLimit) {
            dropped_++;
            return;
        }
        sent_at_.push_back(now);
        if (held_since_last_) {
            m.text += "\n\n(" + std::to_string(held_since_last_) +
                      " more alert(s) were held back since the last message: engine-cli alerts lists them.)";
            held_since_last_ = 0;
        }
        queue_.push_back(std::move(m));
        cv_.notify_one();
    }

    ChannelStats stats() const {
        return {name_, sent_.load(), failed_.load(), dropped_.load(), held_.load()};
    }
    const std::string& name() const { return name_; }

protected:
    // Starts the sender; call at the end of the subclass's constructor.
    void start() {
        worker_ = std::jthread{[this](std::stop_token st) { loop(st); }};
    }
    // Stops it; call first in the subclass's destructor.
    void stop() {
        if (worker_.joinable()) {
            worker_.request_stop();
            cv_.notify_all();
            worker_.join();
        }
    }
    virtual bool send(CURL* c, const Message& m, std::string& error) = 0;

    static constexpr std::size_t kQueueLimit = 200;
    int attempts_ = 3;
    std::chrono::milliseconds first_retry_{1000};

private:
    void loop(std::stop_token st) {
        CURL* c = curl_easy_init();
        if (!c) return;
        while (!st.stop_requested()) {
            Message m;
            {
                std::unique_lock<std::mutex> l(m_);
                cv_.wait(l, st, [this] { return !queue_.empty(); });
                if (st.stop_requested() || queue_.empty()) break;
                m = std::move(queue_.front());
                queue_.pop_front();
            }
            std::string error;
            bool ok = false;
            auto delay = first_retry_;
            for (int i = 1; i <= attempts_ && !st.stop_requested(); i++) {
                curl_easy_reset(c);
                curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
                curl_easy_setopt(c, CURLOPT_TIMEOUT, 20L);
                if ((ok = send(c, m, error))) break;
                if (i < attempts_) {
                    std::unique_lock<std::mutex> l(m_);
                    cv_.wait_for(l, st, delay, [] { return false; });
                    delay *= 2;
                }
            }
            if (ok) {
                sent_++;
            } else {
                failed_++;
                xlog::error("NOTIFY", name_ + " failed after " + std::to_string(attempts_) + " attempt(s): " + error);
            }
        }
        curl_easy_cleanup(c);
    }

    std::string name_;
    int min_rank_;
    int per_period_;
    std::chrono::seconds period_;
    mutable std::mutex m_;
    std::condition_variable_any cv_;
    std::deque<Message> queue_;
    std::deque<std::chrono::steady_clock::time_point> sent_at_;
    std::uint64_t held_since_last_ = 0;
    std::atomic<std::uint64_t> sent_{0}, failed_{0}, dropped_{0}, held_{0};
    std::jthread worker_;
};

namespace detail {
inline size_t discard(char*, size_t size, size_t n, void*) { return size * n; }
inline size_t keep(char* p, size_t size, size_t n, void* ud) {
    auto* s = static_cast<std::string*>(ud);
    if (s->size() < 4096) s->append(p, std::min<size_t>(size * n, 4096 - s->size()));
    return size * n;
}
}  // namespace detail

// Telegram's Bot API: POST /bot<token>/sendMessage.
class Telegram : public Channel {
public:
    struct Config {
        std::string token, chat, api = "https://api.telegram.org", min_severity = "high";
        int per_minute = 20;
    };
    static Config from_env() {
        Config c;
        c.token = env("NOTIFY_TELEGRAM_TOKEN");
        c.chat = env("NOTIFY_TELEGRAM_CHAT");
        c.api = env("NOTIFY_TELEGRAM_API", c.api);
        c.min_severity = env("NOTIFY_TELEGRAM_MIN_SEVERITY", c.min_severity);
        c.per_minute = std::atoi(env("NOTIFY_TELEGRAM_PER_MINUTE", "20").c_str());
        return c;
    }
    // Empty if usable; otherwise why not.
    static std::string check(const Config& c) {
        if (c.token.empty() || c.chat.empty()) return "NOTIFY_TELEGRAM_TOKEN and NOTIFY_TELEGRAM_CHAT are both needed";
        if (c.token.find_first_of("/?# \t\r\n") != std::string::npos) return "NOTIFY_TELEGRAM_TOKEN doesn't look like a bot token";
        if (c.api.rfind("https://", 0) != 0 && !local_http(c.api, "http")) return "NOTIFY_TELEGRAM_API must be https://";
        if (!severity_rank(c.min_severity)) return "NOTIFY_TELEGRAM_MIN_SEVERITY is low, medium, high or critical";
        return "";
    }
    explicit Telegram(Config c)
        : Channel("telegram", c.min_severity, c.per_minute > 0 ? c.per_minute : 20, std::chrono::seconds(60)),
          c_(std::move(c)) {
        start();
    }
    ~Telegram() override { stop(); }
    // Tests: shorter retries.
    void set_retry(int attempts, std::chrono::milliseconds first) {
        attempts_ = attempts;
        first_retry_ = first;
    }

protected:
    bool send(CURL* curl, const Message& m, std::string& error) override {
        const std::string url = c_.api + "/bot" + c_.token + "/sendMessage";
        const std::string body = nlohmann::json{{"chat_id", c_.chat},
                                                {"text", m.text.substr(0, 4000)},
                                                {"disable_web_page_preview", true}}
                                     .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
        curl_slist* h = curl_slist_append(nullptr, "Content-Type: application/json");
        std::string reply;
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, h);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, &detail::keep);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        const CURLcode res = curl_easy_perform(curl);
        curl_slist_free_all(h);
        if (res != CURLE_OK) {
            error = curl_easy_strerror(res);  // never the URL: it holds the token
            return false;
        }
        long code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
        if (code < 200 || code >= 300) {
            error = "HTTP " + std::to_string(code);
            try {
                const auto j = nlohmann::json::parse(reply);
                if (j.contains("description")) error += ": " + j["description"].get<std::string>();
            } catch (...) {
            }
            return false;
        }
        return true;
    }

private:
    Config c_;
};

// Email over SMTP: TLS from the start (smtps://) or STARTTLS (smtp://),
// never in the clear except to this host.
class Email : public Channel {
public:
    struct Config {
        std::string url, user, password, from, min_severity = "high";
        std::vector<std::string> to;
        int per_hour = 10;
    };
    static Config from_env() {
        Config c;
        c.url = env("NOTIFY_SMTP_URL");
        c.user = env("NOTIFY_SMTP_USER");
        c.password = env("NOTIFY_SMTP_PASSWORD");
        c.from = env("NOTIFY_EMAIL_FROM");
        c.min_severity = env("NOTIFY_EMAIL_MIN_SEVERITY", c.min_severity);
        c.per_hour = std::atoi(env("NOTIFY_EMAIL_PER_HOUR", "10").c_str());
        std::string to = env("NOTIFY_EMAIL_TO");
        for (std::size_t a = 0; a <= to.size();) {
            std::size_t b = to.find(',', a);
            if (b == std::string::npos) b = to.size();
            std::string one = to.substr(a, b - a);
            one.erase(0, one.find_first_not_of(" \t"));
            one.erase(one.find_last_not_of(" \t") + 1);
            if (!one.empty()) c.to.push_back(one);
            a = b + 1;
        }
        return c;
    }
    static bool address_ok(const std::string& a) {
        const auto at = a.find('@');
        return at != std::string::npos && at > 0 && at + 1 < a.size() && a.size() < 255 &&
               a.find_first_of(" \t\r\n<>,;\"") == std::string::npos;
    }
    static std::string check(const Config& c) {
        if (c.url.empty() || c.from.empty() || c.to.empty()) {
            return "NOTIFY_SMTP_URL, NOTIFY_EMAIL_FROM and NOTIFY_EMAIL_TO are all needed";
        }
        if (c.url.rfind("smtps://", 0) != 0 && c.url.rfind("smtp://", 0) != 0) {
            return "NOTIFY_SMTP_URL must be smtps://HOST:465 or smtp://HOST:587";
        }
        if (!address_ok(c.from)) return "NOTIFY_EMAIL_FROM is not an address";
        for (const auto& t : c.to) {
            if (!address_ok(t)) return "NOTIFY_EMAIL_TO: not an address: " + t;
        }
        if (!severity_rank(c.min_severity)) return "NOTIFY_EMAIL_MIN_SEVERITY is low, medium, high or critical";
        return "";
    }
    explicit Email(Config c)
        : Channel("email", c.min_severity, c.per_hour > 0 ? c.per_hour : 10, std::chrono::seconds(3600)),
          c_(std::move(c)) {
        start();
    }
    ~Email() override { stop(); }
    void set_retry(int attempts, std::chrono::milliseconds first) {
        attempts_ = attempts;
        first_retry_ = first;
    }

    // The whole message, headers and body, CRLF line ends. Header values
    // lose any line breaks (no header injection); a subject that isn't
    // plain ASCII is encoded (RFC 2047).
    static std::string compose(const std::string& from, const std::vector<std::string>& to, const std::string& subject,
                               const std::string& text, std::time_t now) {
        auto one_line = [](std::string s) {
            for (char& ch : s) {
                if (ch == '\r' || ch == '\n') ch = ' ';
            }
            return s;
        };
        std::string subj = one_line(subject).substr(0, 200);
        if (std::any_of(subj.begin(), subj.end(), [](char ch) { return static_cast<unsigned char>(ch) >= 0x80; })) {
            subj = "=?UTF-8?B?" + base64(subj) + "?=";
        }
        char date[64];
        std::tm tm{};
        gmtime_r(&now, &tm);
        std::strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S +0000", &tm);
        std::string to_line;
        for (std::size_t i = 0; i < to.size(); i++) to_line += (i ? ", " : "") + to[i];
        static std::mt19937_64 rng{std::random_device{}()};
        std::string msg = "Date: " + std::string(date) + "\r\nFrom: " + from + "\r\nTo: " + to_line +
                          "\r\nSubject: " + subj + "\r\nMessage-ID: <" + std::to_string(now) + "." +
                          std::to_string(rng()) + "@xdp-engine>\r\nMIME-Version: 1.0\r\n"
                          "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n"
                          "Auto-Submitted: auto-generated\r\n\r\n";
        // Body: CRLF line ends; a line that is a lone "." would end the
        // message, so lines starting with "." get another (RFC 5321).
        std::size_t a = 0;
        while (a <= text.size()) {
            std::size_t b = text.find('\n', a);
            if (b == std::string::npos) b = text.size();
            std::string line = text.substr(a, b - a);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty() && line[0] == '.') line.insert(line.begin(), '.');
            msg += line + "\r\n";
            a = b + 1;
        }
        return msg;
    }

    static std::string base64(const std::string& in) {
        static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        std::size_t i = 0;
        for (; i + 2 < in.size(); i += 3) {
            const unsigned v = (static_cast<unsigned char>(in[i]) << 16) | (static_cast<unsigned char>(in[i + 1]) << 8) |
                               static_cast<unsigned char>(in[i + 2]);
            out += {t[v >> 18], t[(v >> 12) & 63], t[(v >> 6) & 63], t[v & 63]};
        }
        if (i + 1 == in.size()) {
            const unsigned v = static_cast<unsigned char>(in[i]) << 16;
            out += {t[v >> 18], t[(v >> 12) & 63], '=', '='};
        } else if (i + 2 == in.size()) {
            const unsigned v = (static_cast<unsigned char>(in[i]) << 16) | (static_cast<unsigned char>(in[i + 1]) << 8);
            out += {t[v >> 18], t[(v >> 12) & 63], t[(v >> 6) & 63], '='};
        }
        return out;
    }

protected:
    bool send(CURL* curl, const Message& m, std::string& error) override {
        struct Reader {
            std::string data;
            std::size_t pos = 0;
        } r{compose(c_.from, c_.to, m.subject, m.text, std::time(nullptr)), 0};
        auto read_cb = +[](char* buf, size_t size, size_t n, void* ud) -> size_t {
            auto* rd = static_cast<Reader*>(ud);
            const size_t len = std::min(size * n, rd->data.size() - rd->pos);
            std::memcpy(buf, rd->data.data() + rd->pos, len);
            rd->pos += len;
            return len;
        };
        curl_slist* rcpt = nullptr;
        for (const auto& t : c_.to) rcpt = curl_slist_append(rcpt, ("<" + t + ">").c_str());
        curl_easy_setopt(curl, CURLOPT_URL, c_.url.c_str());
        // smtp:// must switch to TLS (STARTTLS), unless it's this host.
        if (c_.url.rfind("smtp://", 0) == 0) {
            curl_easy_setopt(curl, CURLOPT_USE_SSL,
                             static_cast<long>(local_http(c_.url, "smtp") ? CURLUSESSL_NONE : CURLUSESSL_ALL));
        }
        if (!c_.user.empty()) {
            curl_easy_setopt(curl, CURLOPT_USERNAME, c_.user.c_str());
            curl_easy_setopt(curl, CURLOPT_PASSWORD, c_.password.c_str());
        }
        curl_easy_setopt(curl, CURLOPT_MAIL_FROM, ("<" + c_.from + ">").c_str());
        curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, rcpt);
        curl_easy_setopt(curl, CURLOPT_READFUNCTION, read_cb);
        curl_easy_setopt(curl, CURLOPT_READDATA, &r);
        curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, &detail::discard);
        const CURLcode res = curl_easy_perform(curl);
        curl_slist_free_all(rcpt);
        if (res != CURLE_OK) {
            error = curl_easy_strerror(res);
            return false;
        }
        return true;
    }

private:
    Config c_;
};

}  // namespace notify
