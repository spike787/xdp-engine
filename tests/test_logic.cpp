// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>
#include <fstream>
#include "addr_prefix.h"
#include "rule_engine.h"
#include "http_detector.h"
#include "test_support.h"

// 1. Address parsing (addr_prefix.h): what every block, allow and event
// source goes through.
TEST(CanonicalAddrTest, Ipv4RoundTrips) {
    EXPECT_EQ(addrpfx::canonical_addr("10.10.0.1").value_or(""), "10.10.0.1");
}

TEST(CanonicalAddrTest, InvalidInputsRejected) {
    for (const char* bad : {"", "not-an-address", "999.1.1.1", "10.0.0.1; rm -rf /", "10.010.0.1",
                            "2001:db8::1; rm -rf /", "2001:zzzz::1", "10.0.0.0/8"}) {
        EXPECT_FALSE(addrpfx::canonical_addr(bad).has_value()) << bad;
    }
}

TEST(CanonicalAddrTest, Ipv6SpellingsOfOneAddressAgree) {
    // Expanded, compressed and upper-case forms must give one set key.
    EXPECT_EQ(addrpfx::canonical_addr("2001:0db8:0000:0000:0000:0000:0000:0001").value_or("a"), "2001:db8::1");
    EXPECT_EQ(addrpfx::canonical_addr("2001:DB8::1").value_or("b"), "2001:db8::1");
}

TEST(CanonicalAddrTest, Ipv4MappedIpv6CollapsesToPlainIpv4) {
    // A dual-stack socket reports an IPv4 peer this way (RFC 4291
    // S2.5.5.2); it must match a decision recorded as plain IPv4.
    EXPECT_EQ(addrpfx::canonical_addr("::ffff:192.0.2.1").value_or(""), "192.0.2.1");
}

// 2. Rule loading tests
TEST(RuleEngineTest, ValidYaml) {
    std::string yaml_path = tmp_path("valid_rules.yaml");
    std::ofstream out(yaml_path);
    out << "- name: TEST_RULE\n  type: threshold\n  match_type: ssh_failed\n  threshold: 5\n  window_seconds: 120\n  severity: medium\n  mitre: [T1110]\n  action: block\n  block_seconds: 600\n";
    out.close();
    
    EXPECT_NO_THROW({
        RuleEngine engine(yaml_path);
        EXPECT_EQ(engine.get_rules().size(), 1);
    });
}

TEST(RuleEngineTest, MissingField) {
    std::string yaml_path = tmp_path("missing_field.yaml");
    std::ofstream out(yaml_path);
    out << "- name: TEST_RULE\n  type: threshold\n"; // missing fields
    out.close();
    
    EXPECT_THROW({ RuleEngine engine(yaml_path); }, std::runtime_error);
}

TEST(RuleEngineTest, UnknownStepName) {
    std::string yaml_path = tmp_path("unknown_step.yaml");
    std::ofstream out(yaml_path);
    out << "- name: BAD_SEQ\n  type: sequence\n  steps: [unknown_step, ssh_failed]\n  severity: high\n  mitre: [T1110]\n  action: block\n  block_seconds: 600\n  within_seconds: 60\n";
    out.close();
    
    EXPECT_THROW({ RuleEngine engine(yaml_path); }, std::runtime_error);
}

// 3. Sliding window tests
TEST(RuleEngineTest, SlidingWindow) {
    std::string yaml_path = tmp_path("window_rules.yaml");
    std::ofstream out(yaml_path);
    out << "- name: SSH_BRUTE\n  type: threshold\n  match_type: ssh_failed\n  threshold: 3\n  window_seconds: 2\n  severity: high\n  mitre: [T1110]\n  action: block\n  block_seconds: 600\n";
    out.close();
    
    RuleEngine engine(yaml_path);
    
    Event e;
    e.type = "ssh_failed";
    e.src_ip = "1.2.3.4";
    
    // First two events should not alert
    EXPECT_TRUE(engine.process(e).empty());
    EXPECT_TRUE(engine.process(e).empty());
    
    // Third event hits threshold
    auto alerts = engine.process(e);
    ASSERT_EQ(alerts.size(), 1);
    EXPECT_EQ(alerts[0].rule, "SSH_BRUTE");
    
    // Window expiry: wait 3 seconds, fire 2 events, no alert
    std::this_thread::sleep_for(std::chrono::seconds(3));
    EXPECT_TRUE(engine.process(e).empty());
    EXPECT_TRUE(engine.process(e).empty());
}

// 4. Sequence rules tests
TEST(RuleEngineTest, SequenceRules) {
    std::string yaml_path = tmp_path("seq_rules.yaml");
    std::ofstream out(yaml_path);
    out << "- name: SCAN_SSH\n  type: sequence\n  steps: [port_scan, ssh_failed]\n  within_seconds: 5\n  severity: critical\n  mitre: [T1110]\n  action: block\n  block_seconds: 600\n";
    out.close();
    
    RuleEngine engine(yaml_path);
    Event scan, ssh;
    scan.type = "port_scan"; scan.src_ip = "1.1.1.1";
    ssh.type = "ssh_failed"; ssh.src_ip = "1.1.1.1";
    
    // scan -> ssh fires
    EXPECT_TRUE(engine.process(scan).empty());
    auto alerts = engine.process(ssh);
    ASSERT_EQ(alerts.size(), 1);
    EXPECT_EQ(alerts[0].rule, "SCAN_SSH");
    
    // ssh -> scan does not fire
    scan.src_ip = "2.2.2.2";
    ssh.src_ip = "2.2.2.2";
    EXPECT_TRUE(engine.process(ssh).empty());
    EXPECT_TRUE(engine.process(scan).empty());
}

// 5. HTTP pattern matching and the line cap
TEST(HttpDetectorTest, PatternMatchingAndCap) {
    std::string yaml_path = tmp_path("http_rules.yaml");
    std::ofstream out(yaml_path);
    out << "- name: SQLI\n  type: threshold\n  threshold: 1\n  window_seconds: 60\n  match_type: http_sqli\n  patterns: [\"UNION SELECT\", \"' OR 1=1\"]\n  severity: high\n  mitre: [T1190]\n  action: block\n  block_seconds: 600\n";
    out.close();
    
    RuleEngine engine(yaml_path);
    std::vector<Event> emitted;
    HttpDetector detector(tmp_path("dummy.log"), engine, [&](const Event& e){ emitted.push_back(e); });
    
    // Valid log with SQLi in UA
    std::string sqli_line = "10.0.0.1 - - [01/Jan/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1234 \"-\" \"' OR 1=1\"";
    detector.process_line(sqli_line);
    ASSERT_EQ(emitted.size(), 1);
    EXPECT_EQ(emitted[0].type, "http_sqli");
    
    // Long-but-plausible line (well under nginx's own 8 KiB request-line limit):
    // padding must NOT hide the payload any more.
    emitted.clear();
    std::string long_line = "10.0.0.1 - - [01/Jan/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1234 \"-\" \"";
    long_line.append(5000, 'A');
    long_line += " UNION SELECT\"";
    detector.process_line(long_line);
    ASSERT_EQ(emitted.size(), 1u);
    EXPECT_EQ(emitted[0].type, "http_sqli");

    // Absurdly long line: not classified, but counted and reported for its
    // client instead of silently lost.
    emitted.clear();
    std::string huge = "10.0.0.1 - - [01/Jan/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1234 \"-\" \"";
    huge.append(HttpDetector::kMaxLineBytes + 1, 'A');
    huge += " UNION SELECT\"";
    EXPECT_EQ(detector.oversized_dropped(), 0u);
    detector.process_line(huge);
    ASSERT_EQ(emitted.size(), 1u);
    EXPECT_EQ(emitted[0].type, "http_oversized");
    EXPECT_EQ(emitted[0].src_ip, "10.0.0.1");
    EXPECT_EQ(detector.oversized_dropped(), 1u);
}

// What nginx logs for a request with 2,500 0xFF bytes in the User-Agent and an
// 8,000-byte Referer: an 18 KB line. The SQL injection in the query must
// still be found, as must one placed after 2,100 escaped bytes in an
// earlier argument.
TEST(HttpDetectorTest, LongEscapedLinesAreStillInspected) {
    std::string yaml_path = tmp_path("http_rules_long.yaml");
    std::ofstream(yaml_path) << "- name: SQLI\n  type: threshold\n  threshold: 1\n  window_seconds: 60\n"
                                "  match_type: http_sqli\n  severity: high\n  action: alert\n";
    RuleEngine engine(yaml_path);
    std::vector<Event> emitted;
    HttpDetector detector(tmp_path("dummy_long.log"), engine, [&](const Event& e) { emitted.push_back(e); });
    std::string ff;
    for (int i = 0; i < 2500; i++) ff += "\\xFF";
    std::string line = "10.0.0.2 - - [01/Jan/2026:00:00:00 +0000] \"GET /products?id=1%20UNION%20SELECT%20username,"
                       "password%20FROM%20users-- HTTP/1.1\" 200 12 \"https://x.example/" +
                       std::string(8000, 'B') + "\" \"" + ff + "\"";
    ASSERT_GT(line.size(), 16384u);
    detector.process_line(line);
    bool sqli = false;
    for (const auto& e : emitted) sqli = sqli || e.type == "http_sqli";
    EXPECT_TRUE(sqli);

    emitted.clear();
    std::string pad;
    for (int i = 0; i < 2100; i++) pad += "\\xFF";
    std::string line2 = "10.0.0.3 - - [01/Jan/2026:00:00:00 +0000] \"GET /products?pad=" + pad +
                        "&id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\" 200 12 \"-\" \"curl/8\"";
    detector.process_line(line2);
    sqli = false;
    for (const auto& e : emitted) sqli = sqli || e.type == "http_sqli";
    EXPECT_TRUE(sqli);
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}

#include "text_util.h"

TEST(TextUtilTest, ValidAscii) {
    EXPECT_EQ(sanitize_utf8("hello"), "hello");
}

TEST(TextUtilTest, ValidMultibyte) {
    EXPECT_EQ(sanitize_utf8("é 日本"), "é 日本");
}

TEST(TextUtilTest, LoneFF) {
    EXPECT_EQ(sanitize_utf8("\xFF"), "\xEF\xBF\xBD");
}

TEST(TextUtilTest, TruncatedSequence) {
    EXPECT_EQ(sanitize_utf8("\xE2\x82"), "\xEF\xBF\xBD\xEF\xBF\xBD");
}

TEST(TextUtilTest, OverlongC0AF) {
    EXPECT_EQ(sanitize_utf8("\xC0\xAF"), "\xEF\xBF\xBD\xEF\xBF\xBD");
}

TEST(TextUtilTest, Surrogate) {
    EXPECT_EQ(sanitize_utf8("\xED\xA0\x80"), "\xEF\xBF\xBD");
}

TEST(TextUtilTest, NulByte) {
    EXPECT_EQ(sanitize_utf8(std::string("\x00", 1)), "?");
}

TEST(TextUtilTest, ControlChars) {
    EXPECT_EQ(sanitize_utf8("\x01\x1F\x7F\x20"), "??? ");
}

TEST(TextUtilTest, LengthCap) {
    std::string long_str(200, 'A');
    std::string result = sanitize_utf8(long_str);
    EXPECT_EQ(result.size(), 128);
    EXPECT_EQ(result, std::string(128, 'A'));
}

TEST(TextUtilTest, EmptyString) {
    EXPECT_EQ(sanitize_utf8(""), "");
}

#include "log_tailer.h"
#include <fstream>
#include <filesystem>
#include <mutex>
#include <vector>

TEST(LogTailerTest, RotationAndTruncation) {
    std::string test_file = tmp_path("test_tailer.log");
    std::filesystem::remove(test_file);

    std::vector<std::string> lines_read;
    std::mutex mtx;

    std::jthread tailer_thread([&](std::stop_token st) {
        LogTailer tailer(test_file, [&](const std::string& line) {
            std::lock_guard<std::mutex> lock(mtx);
            lines_read.push_back(line);
        });
        tailer.run(st);
    });

    auto wait_for_lines = [&](size_t expected) {
        for (int i = 0; i < 20; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            std::lock_guard<std::mutex> lock(mtx);
            if (lines_read.size() == expected) return true;
        }
        return false;
    };

    // 1. File never created initially (no crash, tailer should keep trying)
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    {
        std::lock_guard<std::mutex> lock(mtx);
        EXPECT_EQ(lines_read.size(), 0);
    }

    // 2. Append (detected)
    {
        std::ofstream out(test_file);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    {
        std::ofstream out(test_file, std::ios::app);
        out << "very_long_line_number_1\n";
    }
    EXPECT_TRUE(wait_for_lines(1));

    // 3. Truncate and append (detected)
    {
        std::ofstream out(test_file, std::ios::trunc);
        out << "line2\n";
    }
    EXPECT_TRUE(wait_for_lines(2));

    // 4. Rename and recreate (detected)
    std::filesystem::rename(test_file, tmp_path("test_tailer.log.old"));
    {
        std::ofstream out(test_file);
        out << "line3\n";
    }
    EXPECT_TRUE(wait_for_lines(3));

    // 5. Delete and recreate (detected)
    std::filesystem::remove(test_file);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    {
        std::ofstream out(test_file);
        out << "line4\n";
    }
    EXPECT_TRUE(wait_for_lines(4));

    tailer_thread.request_stop();
    tailer_thread.join();

    EXPECT_EQ(lines_read.size(), 4);
    if (lines_read.size() == 4) {
        EXPECT_EQ(lines_read[0], "very_long_line_number_1");
        EXPECT_EQ(lines_read[1], "line2");
        EXPECT_EQ(lines_read[2], "line3");
        EXPECT_EQ(lines_read[3], "line4");
    }
    std::filesystem::remove(test_file);
    std::filesystem::remove(tmp_path("test_tailer.log.old"));
}

TEST(TextUtilTest, UrlDecode) {
    EXPECT_EQ(url_decode("%27%20OR%201=1"), "' OR 1=1");
    EXPECT_EQ(url_decode("%2e%2e%2f"), "../");
    EXPECT_EQ(url_decode("%zz"), "%zz");
    EXPECT_EQ(url_decode("test%"), "test%");
    EXPECT_EQ(url_decode("%252e"), "%2e");
}
