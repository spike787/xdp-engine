// SPDX-License-Identifier: MIT
// libFuzzer harness for the log pipeline an attacker can reach: one line
// goes through the SSH and web parsers (config/parsers/s01-parse/), the web
// classifier and the real config/rules.yaml, exactly as replay-cli runs a
// log file (replay_core.h). SSH usernames, URLs and User-Agents all come
// from what a remote client sent. Each line is also tried as an nginx JSON
// log line, and as an X-Forwarded-For header from a trusted proxy.
//
// Run from the repository root (it reads config/):
//   make fuzz-log-parser
//   ./build/fuzz-log-parser -max_total_time=60 -max_len=100000 -timeout=5 fuzz/corpus/log_parser
//
// The parsers, classifier and rule engine are built once. Before each input
// the rule engine's state is cleared, so every input starts from a freshly
// loaded engine and a crash reproduces from that input alone.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "http_classifier.h"
#include "http_client_addr.h"
#include "log_parser.h"
#include "replay_core.h"
#include "rule_engine.h"

namespace {
std::unique_ptr<LogParser> g_ssh_parser;
std::unique_ptr<LogParser> g_http_parser;
std::unique_ptr<RuleEngine> g_rules;
std::unique_ptr<HttpClassifier> g_http_classifier;
}  // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
    g_ssh_parser = std::make_unique<LogParser>("config/parsers/s01-parse/ssh-auth.yaml");
    g_http_parser = std::make_unique<LogParser>("config/parsers/s01-parse/nginx-access.yaml");
    g_rules = std::make_unique<RuleEngine>("config/rules.yaml");
    g_http_classifier = std::make_unique<HttpClassifier>(*g_rules);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::vector<std::string> one_line{std::string(reinterpret_cast<const char*>(data), size)};
    g_rules->reset_state();
    replay_lines(one_line, *g_ssh_parser, nullptr, *g_rules);
    g_rules->reset_state();
    replay_lines(one_line, *g_http_parser, g_http_classifier.get(), *g_rules);

    // nginx JSON logs and the trusted-proxy client lookup.
    ParsedLine parsed;
    if (parse_json_access_line(one_line[0], parsed)) {
        static const TrustedProxies proxies = [] {
            TrustedProxies t;
            t.add("10.0.0.0/8");
            t.add("2001:db8::/32");
            return t;
        }();
        (void)client_address(parsed.fields["ip"], parsed.fields["xff"], proxies);
    }
    (void)client_address("10.0.0.1", one_line[0], TrustedProxies{});
    return 0;
}
