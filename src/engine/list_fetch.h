// SPDX-License-Identifier: MIT
// list_fetch.h - downloads a list or the provider database to a file:
// https only (http only to this host), at most `max_bytes`, asking the
// server for it only if it changed since the copy we have
// (If-Modified-Since), and replacing the copy only once the whole file
// has arrived. The copy keeps the server's modification time.
#pragma once

#include <curl/curl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

#include <cstdio>
#include <string>

#include "lists.h"

namespace lists {

enum class FetchResult { Updated, Unchanged, Failed };

struct FetchOutcome {
    FetchResult result = FetchResult::Failed;
    std::string message;  // what went wrong, or ""
    long http_status = 0;
    std::size_t bytes = 0;
};

namespace detail {
struct Sink {
    FILE* f = nullptr;
    std::size_t written = 0, max = 0;
    bool too_big = false;
};
inline size_t write_cb(char* p, size_t size, size_t n, void* ud) {
    auto* s = static_cast<Sink*>(ud);
    const std::size_t len = size * n;
    if (s->written + len > s->max) {
        s->too_big = true;
        return 0;  // aborts the transfer
    }
    s->written += len;
    return std::fwrite(p, 1, len, s->f);
}
}  // namespace detail

inline FetchOutcome fetch(const std::string& url, const std::string& dest, std::size_t max_bytes = 64u << 20,
                          long timeout_s = 120) {
    FetchOutcome out;
    if (!valid_url(url)) {
        out.message = "not an https:// address: " + url;
        return out;
    }
    static const bool curl_ready = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    CURL* c = curl_ready ? curl_easy_init() : nullptr;
    if (!c) {
        out.message = "could not set up the HTTP client";
        return out;
    }
    const std::string tmp = dest + ".part";
    detail::Sink sink;
    sink.max = max_bytes;
    sink.f = std::fopen(tmp.c_str(), "wb");
    if (!sink.f) {
        curl_easy_cleanup(c);
        out.message = "cannot write " + tmp;
        return out;
    }
    struct stat st{};
    const bool have = stat(dest.c_str(), &st) == 0 && st.st_size > 0;
    curl_easy_setopt(c, CURLOPT_URL, url.c_str());
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, &detail::write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(c, CURLOPT_MAXREDIRS, 3L);
    // Redirects stay on https.
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, url.rfind("https://", 0) == 0 ? "https" : "http");
#else
    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
    curl_easy_setopt(c, CURLOPT_PROTOCOLS, url.rfind("https://", 0) == 0 ? CURLPROTO_HTTPS : CURLPROTO_HTTP);
#endif
    curl_easy_setopt(c, CURLOPT_TIMEOUT, timeout_s);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_FILETIME, 1L);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "xdp-engine-lists/1 (+https://github.com/spike787/xdp-engine)");
    curl_easy_setopt(c, CURLOPT_ACCEPT_ENCODING, "");  // gzip on the wire when the server offers it
    if (have) {
        curl_easy_setopt(c, CURLOPT_TIMECONDITION, static_cast<long>(CURL_TIMECOND_IFMODSINCE));
        curl_easy_setopt(c, CURLOPT_TIMEVALUE, static_cast<long>(st.st_mtime));
    }
    const CURLcode res = curl_easy_perform(c);
    std::fclose(sink.f);
    long code = 0, unmet = 0, filetime = -1;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    curl_easy_getinfo(c, CURLINFO_CONDITION_UNMET, &unmet);
    curl_easy_getinfo(c, CURLINFO_FILETIME, &filetime);
    curl_easy_cleanup(c);
    out.http_status = code;
    out.bytes = sink.written;
    if (sink.too_big) {
        unlink(tmp.c_str());
        out.message = "bigger than " + std::to_string(max_bytes >> 20) + " MB";
        return out;
    }
    if (res != CURLE_OK) {
        unlink(tmp.c_str());
        out.message = curl_easy_strerror(res);
        return out;
    }
    if (code == 304 || (have && unmet)) {
        unlink(tmp.c_str());
        out.result = FetchResult::Unchanged;
        return out;
    }
    if (code != 200) {
        unlink(tmp.c_str());
        out.message = "HTTP " + std::to_string(code);
        return out;
    }
    if (sink.written == 0) {
        unlink(tmp.c_str());
        out.message = "empty";
        return out;
    }
    if (filetime > 0) {
        utimbuf t{static_cast<time_t>(filetime), static_cast<time_t>(filetime)};
        utime(tmp.c_str(), &t);
    }
    if (std::rename(tmp.c_str(), dest.c_str()) != 0) {
        unlink(tmp.c_str());
        out.message = "cannot replace " + dest;
        return out;
    }
    out.result = FetchResult::Updated;
    return out;
}

}  // namespace lists
