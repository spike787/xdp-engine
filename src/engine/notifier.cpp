// SPDX-License-Identifier: MIT
#include "notifier.h"

#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <nlohmann/json.hpp>

#include "logger.h"

NotifierConfig notifier_config_from_env() {
    NotifierConfig c;
    if (const char* u = std::getenv("NOTIFY_WEBHOOK_URL")) c.url = u;
    if (const char* s = std::getenv("NOTIFY_WEBHOOK_SECRET")) c.secret = s;
    return c;
}

std::string check_webhook_url(const std::string& url) {
    const std::string why = "NOTIFY_WEBHOOK_URL must start with https:// (http:// is only allowed to localhost)";
    if (url.rfind("https://", 0) == 0) return url.size() > 8 ? "" : why;
    if (url.rfind("http://", 0) != 0) return why;
    const std::string rest = url.substr(7);
    const std::string host = rest.rfind("[", 0) == 0 ? rest.substr(0, rest.find(']') + 1)
                                                     : rest.substr(0, rest.find_first_of(":/"));
    return (host == "localhost" || host == "127.0.0.1" || host == "[::1]") ? "" : why;
}

std::string webhook_signature(const std::string& secret, const std::string& timestamp, const std::string& body) {
    const std::string msg = timestamp + "." + body;
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), mac, &len);
    std::string hex = "sha256=";
    char b[3];
    for (unsigned int i = 0; i < len; ++i) {
        std::snprintf(b, sizeof b, "%02x", mac[i]);
        hex += b;
    }
    return hex;
}

std::string webhook_payload(const Alert& alert) {
    const std::string action = alert.action == "block"
                                   ? "block for " + std::to_string(alert.block_seconds) + " seconds"
                                   : "alert only";
    const std::string text = "Intrusion alert: " + alert.rule + " " + alert.who() +
                             " (severity " + alert.severity + "). Action: " + action + "." +
                             (alert.detail.empty() ? "" : " " + alert.detail + ".");
    // "text" is what Slack/Mattermost show; the rest is for other receivers.
    auto j = nlohmann::json{{"text", text},
                          {"rule", alert.rule},
                          {"ip", alert.src_ip},
                          {"severity", alert.severity},
                          {"mitre", alert.mitre},
                          {"action", alert.action},
                          {"block_seconds", alert.block_seconds},
                          {"time", alert.ts_iso}};
    if (!alert.user.empty()) j["user"] = alert.user;
    if (!alert.detail.empty()) j["detail"] = alert.detail;
    return j.dump();
}

Notifier::Notifier(NotifierConfig config) : config_(std::move(config)) {
    if (config_.url.empty()) return;
    if (const std::string why = check_webhook_url(config_.url); !why.empty()) {
        xlog::error("NOTIFY", why + "; webhook notifications are off");
        return;
    }
    static const bool curl_ready = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    if (!curl_ready) {
        xlog::error("NOTIFY", "curl could not be initialised; webhook notifications are off");
        return;
    }
    worker_ = std::jthread{[this](std::stop_token st) { worker_loop(st); }};
}

Notifier::~Notifier() {
    if (worker_.joinable()) {
        worker_.request_stop();
        cv_.notify_all();
        worker_.join();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!queue_.empty()) xlog::warn("NOTIFY", std::to_string(queue_.size()) + " webhook message(s) not sent at shutdown");
}

void Notifier::notify(const Alert& alert) {
    xlog::info("NOTIFY", "Alert triggered: Rule=" + alert.rule + ", IP=" + alert.src_ip + ", Severity=" +
                             alert.severity +
                             (alert.action == "block" ? ", BlockDuration=" + std::to_string(alert.block_seconds) + "s"
                                                      : ", alert only"),
               {{"rule", alert.rule}, {"ip", alert.src_ip}, {"severity", alert.severity}});
    if (!worker_.joinable()) return;
    enqueue(webhook_payload(alert));
}

void Notifier::notify_text(const std::string& kind, const std::string& text,
                           const std::vector<std::pair<std::string, std::string>>& fields) {
    if (!worker_.joinable()) return;
    nlohmann::json body{{"text", text}, {"kind", kind}};
    for (const auto& [k, v] : fields) body[k] = v;
    enqueue(body.dump());
}

void Notifier::enqueue(std::string body) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.size() >= config_.queue_limit) {
            // Keep the oldest: they were raised first. Say so every 100 drops.
            if (++dropped_ % 100 == 1) {
                xlog::warn("NOTIFY", "webhook queue full (" + std::to_string(config_.queue_limit) +
                                         "), dropping messages; dropped so far: " + std::to_string(dropped_.load()));
            }
            return;
        }
        queue_.push_back(std::move(body));
    }
    cv_.notify_one();
}

namespace {
size_t discard(char*, size_t size, size_t nmemb, void*) { return size * nmemb; }
}  // namespace

bool Notifier::post(void* handle, const std::string& body, std::string& error) {
    CURL* curl = static_cast<CURL*>(handle);
    struct curl_slist* headers = curl_slist_append(nullptr, "Content-Type: application/json");
    if (!config_.secret.empty()) {
        const std::string ts = std::to_string(std::time(nullptr));
        headers = curl_slist_append(headers, ("X-XDP-Engine-Timestamp: " + ts).c_str());
        headers = curl_slist_append(headers, ("X-XDP-Engine-Signature: " + webhook_signature(config_.secret, ts, body)).c_str());
    }
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    const CURLcode res = curl_easy_perform(curl);
    curl_slist_free_all(headers);
    if (res != CURLE_OK) {
        error = curl_easy_strerror(res);
        return false;
    }
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (code < 200 || code >= 300) {
        error = "HTTP " + std::to_string(code);
        return false;
    }
    return true;
}

void Notifier::worker_loop(std::stop_token st) {
    CURL* curl = curl_easy_init();
    if (!curl) return;
    curl_easy_setopt(curl, CURLOPT_URL, config_.url.c_str());
    const bool https = config_.url.rfind("https://", 0) == 0;
#if LIBCURL_VERSION_NUM >= 0x075500  // 7.85: the bitmask form is deprecated there
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, https ? "https" : "http");
#else  // Ubuntu 22.04's curl 7.81
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, https ? CURLPROTO_HTTPS : CURLPROTO_HTTP);
#endif
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, &discard);

    while (!st.stop_requested()) {
        std::string body;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, st, [this] { return !queue_.empty(); });
            if (st.stop_requested() || queue_.empty()) break;
            body = std::move(queue_.front());
            queue_.pop_front();
        }

        std::string error;
        bool ok = false;
        auto delay = config_.first_retry_delay;
        for (int attempt = 1; attempt <= config_.attempts && !st.stop_requested(); ++attempt) {
            if ((ok = post(curl, body, error))) break;
            if (attempt < config_.attempts) {
                std::unique_lock<std::mutex> lock(mutex_);
                cv_.wait_for(lock, st, delay, [] { return false; });  // sleep unless stopping
                delay *= 2;
            }
        }
        if (ok) {
            ++sent_;
        } else {
            ++failed_;
            xlog::error("NOTIFY", "webhook failed after " + std::to_string(config_.attempts) + " attempt(s): " + error);
        }
    }
    curl_easy_cleanup(curl);
}
