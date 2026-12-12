// SPDX-License-Identifier: MIT
// Web logs behind a trusted proxy, and nginx JSON logs (http_client_addr.h).
#include <gtest/gtest.h>

#include <string>

#include "http_client_addr.h"
#include "log_parser.h"

namespace {
TrustedProxies lb() {
    TrustedProxies t;
    EXPECT_TRUE(t.add("10.0.0.0/24"));
    EXPECT_TRUE(t.add("2001:db8:1b::/48"));
    return t;
}
}  // namespace

TEST(TrustedProxy, NoProxiesMeansRemoteAddrAndHeaderIgnored) {
    TrustedProxies none;
    EXPECT_EQ(client_address("203.0.113.7", "198.51.100.1", none), "203.0.113.7");
}

TEST(TrustedProxy, HeaderFromAnUntrustedClientIsIgnored) {
    // Anyone can send X-Forwarded-For: it must not let them frame someone.
    EXPECT_EQ(client_address("203.0.113.7", "198.51.100.1", lb()), "203.0.113.7");
}

TEST(TrustedProxy, ClientBehindTheProxy) {
    EXPECT_EQ(client_address("10.0.0.5", "198.51.100.1", lb()), "198.51.100.1");
}

TEST(TrustedProxy, RightmostUntrustedHopWins) {
    // The client claimed to be 1.1.1.1; only the hop our proxy saw counts.
    EXPECT_EQ(client_address("10.0.0.5", "1.1.1.1, 198.51.100.1", lb()), "198.51.100.1");
    // Two proxy layers: skip the inner trusted one too.
    EXPECT_EQ(client_address("10.0.0.5", "198.51.100.1, 10.0.0.9", lb()), "198.51.100.1");
}

TEST(TrustedProxy, PortsBracketsAndIpv6) {
    EXPECT_EQ(client_address("10.0.0.5", "198.51.100.1:51234", lb()), "198.51.100.1");
    EXPECT_EQ(client_address("10.0.0.5", "[2001:db8::7]:443", lb()), "2001:db8::7");
    EXPECT_EQ(client_address("2001:db8:1b::2", "2001:db8::7", lb()), "2001:db8::7");
}

TEST(TrustedProxy, ProxyWithoutClientIsNeverCreditedToTheProxy) {
    EXPECT_EQ(client_address("10.0.0.5", "-", lb()), std::nullopt);
    EXPECT_EQ(client_address("10.0.0.5", "", lb()), std::nullopt);
    EXPECT_EQ(client_address("10.0.0.5", "unknown", lb()), std::nullopt);
    EXPECT_EQ(client_address("10.0.0.5", "198.51.100.1, garbage", lb()), std::nullopt);
}

TEST(TrustedProxy, OnlyProxiesInTheChainGivesTheLeftmost) {
    EXPECT_EQ(client_address("10.0.0.5", "10.0.0.20, 10.0.0.9", lb()), "10.0.0.20");
}

TEST(TrustedProxy, BadRangeIsRefused) {
    TrustedProxies t;
    EXPECT_FALSE(t.add("10.0.0.0/33"));
    EXPECT_FALSE(t.add("loadbalancer"));
    EXPECT_TRUE(t.empty());
}

TEST(NginxTextLog, XForwardedForColumnIsCaptured) {
    LogParser p{"config/parsers/s01-parse/nginx-access.yaml"};
    ParsedLine out;
    ASSERT_TRUE(p.parse_line(R"(10.0.0.5 - - [12/Dec/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 12 "-" "curl/8" "198.51.100.1, 10.0.0.9")",
                             out));
    EXPECT_EQ(out.fields["ip"], "10.0.0.5");
    EXPECT_EQ(out.fields["user_agent"], "curl/8");
    EXPECT_EQ(out.fields["xff"], "198.51.100.1, 10.0.0.9");
    // Plain combined lines still parse, with no xff.
    ParsedLine plain;
    ASSERT_TRUE(p.parse_line(R"(203.0.113.7 - - [12/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "curl/8")", plain));
    EXPECT_EQ(plain.fields["ip"], "203.0.113.7");
    EXPECT_TRUE(plain.fields["xff"].empty());
}

TEST(NginxJsonLog, TypicalLine) {
    ParsedLine p;
    ASSERT_TRUE(parse_json_access_line(
        R"({"time":"2026-12-12T10:00:00+00:00","remote_addr":"203.0.113.7","request":"GET /x?id=1%27 HTTP/1.1","status":"200","http_referer":"","http_user_agent":"sqlmap/1.7","http_x_forwarded_for":""})",
        p));
    EXPECT_EQ(p.fields["ip"], "203.0.113.7");
    EXPECT_EQ(p.fields["method"], "GET");
    EXPECT_EQ(p.fields["target"], "/x?id=1%27");
    EXPECT_EQ(p.fields["status"], "200");
    EXPECT_EQ(p.fields["user_agent"], "sqlmap/1.7");
    EXPECT_EQ(p.event_time_ms, 1797069600000LL);  // 2026-12-12T10:00:00Z
}

TEST(NginxJsonLog, SeparateMethodAndUriAndNumericStatus) {
    ParsedLine p;
    ASSERT_TRUE(parse_json_access_line(
        R"({"remote_addr":"2001:db8::7","request_method":"POST","request_uri":"/login","status":401})", p));
    EXPECT_EQ(p.fields["method"], "POST");
    EXPECT_EQ(p.fields["target"], "/login");
    EXPECT_EQ(p.fields["status"], "401");
}

TEST(NginxJsonLog, EscapesAreDecoded) {
    ParsedLine p;
    ASSERT_TRUE(parse_json_access_line(
        R"({"remote_addr":"203.0.113.7","request":"GET /a HTTP/1.1","http_user_agent":"Mozilla \"quoted\" A"})", p));
    EXPECT_EQ(p.fields["user_agent"], "Mozilla \"quoted\" A");
}

TEST(NginxJsonLog, RejectsWhatIsNotAnAccessLine) {
    ParsedLine p;
    for (const char* bad : {
             R"({"remote_addr":"203.0.113.7"})",                            // no request
             R"({"request":"GET / HTTP/1.1"})",                             // no address
             R"({"remote_addr":"203.0.113.7","request":{"x":"GET /"}})",    // nested
             R"([1,2,3])", R"({"remote_addr":)", "{", "{}", "not json",
         }) {
        EXPECT_FALSE(parse_json_access_line(bad, p)) << bad;
    }
    // Deep nesting is refused before parsing.
    EXPECT_FALSE(parse_json_access_line("{\"a\":" + std::string(5000, '[') + std::string(5000, ']') + "}", p));
}
