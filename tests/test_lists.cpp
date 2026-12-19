// SPDX-License-Identifier: MIT
// Blocklists and the provider database: reading each feed's format,
// what is taken out before blocking, lists.yaml, the provider table,
// downloading (conditional, capped, https only), the list manager in
// detect and enforce mode, storage, and the bouncers' side of /lists.
#include <gtest/gtest.h>
#include <httplib.h>
#include <unistd.h>
#include <utime.h>
#include <zlib.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "asn_db.h"
#include "lapi_client.h"
#include "list_fetch.h"
#include "list_manager.h"
#include "lists.h"
#include "storage.h"
#include "test_support.h"

namespace fs = std::filesystem;

namespace {

struct Scratch {
    std::string dir;
    Scratch() {
        dir = tmp_path("lists_") + std::to_string(getpid()) + "_" +
              std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        fs::create_directories(dir);
    }
    ~Scratch() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    std::string write(const std::string& rel, const std::string& text) const {
        const std::string p = dir + "/" + rel;
        fs::create_directories(fs::path(p).parent_path());
        std::ofstream(p, std::ios::binary) << text;
        return p;
    }
};

std::vector<std::string> texts(const std::vector<lpm_key>& keys) {
    std::vector<std::string> out;
    for (const auto& k : keys) out.push_back(addrpfx::format(k));
    return out;
}

std::set<std::string> as_set(const std::vector<std::string>& v) { return {v.begin(), v.end()}; }

}  // namespace

// --- reading ----------------------------------------------------------------

TEST(ListFeeds, EachFormat) {
    // A FireHOL netset.
    auto a = lists::parse_feed("#\n# firehol_level1\n#\n1.10.16.0/20\n2.56.192.0/22\r\n\n5.42.92.7\n");
    EXPECT_EQ(texts(a.entries), (std::vector<std::string>{"1.10.16.0/20", "2.56.192.0/22", "5.42.92.7"}));
    EXPECT_EQ(a.bad, 0u);
    // Spamhaus' JSON lines, metadata last.
    auto b = lists::parse_feed(
        R"({"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"})" "\n"
        R"({"cidr":"2001:db8:4000::/34","sblid":"SBL1","rir":"ripencc"})" "\n"
        R"({"type":"metadata","timestamp":1766000000,"size":2,"records":2,"copyright":"(c) Spamhaus"})" "\n");
    EXPECT_EQ(texts(b.entries), (std::vector<std::string>{"1.10.16.0/20", "2001:db8:4000::/34"}));
    EXPECT_EQ(b.bad, 0u);
    // Spamhaus' older text, and lines that aren't addresses.
    auto c = lists::parse_feed("; Spamhaus DROP List\n1.19.0.0/16 ; SBL434604\nnot an address\n{broken json\n");
    EXPECT_EQ(texts(c.entries), (std::vector<std::string>{"1.19.0.0/16"}));
    EXPECT_EQ(c.bad, 2u);
}

TEST(ListFeeds, CleaningTakesOutWhatMustNeverBeBlocked) {
    // The start of a real FireHOL level 1, bogons and all.
    const auto parsed = lists::parse_feed(
        "0.0.0.0/8\n10.0.0.0/8\n100.64.0.0/10\n127.0.0.0/8\n169.254.0.0/16\n172.16.0.0/12\n192.168.0.0/16\n"
        "198.18.0.0/15\n224.0.0.0/3\n192.168.5.0/24\n1.10.16.0/20\n102.192.0.0/13\n203.0.113.0/24\n2.0.0.0/7\n"
        "203.0.113.0/24\nfe80::/10\nfd00:1::/48\n2001:db8::/30\n2001:db8:8000::/33\n198.51.100.0/24\n");
    auto protected_ = [](const std::string& r) -> std::optional<std::string> {
        if (r == "198.51.100.0/24") return std::string("allowlist: 198.51.100.7");
        return std::nullopt;
    };
    const auto c = lists::clean(parsed.entries, protected_);
    EXPECT_EQ(c.reserved, 12u);  // the bogons, a private /24 inside one, multicast, link-local and ULA
    EXPECT_EQ(c.too_wide, 1u);   // a /7
    EXPECT_EQ(c.protected_, 1u);
    ASSERT_EQ(c.protected_examples.size(), 1u);
    EXPECT_EQ(c.protected_examples[0], "198.51.100.0/24 (allowlist: 198.51.100.7)");
    EXPECT_EQ(c.split, 2u);  // the /13 into 8 /16s, the IPv6 /30 into 4 /32s
    const auto kept = as_set(c.kept);
    EXPECT_EQ(kept.size(), 1u + 8u + 1u + 4u + 1u);
    for (const char* k : {"1.10.16.0/20", "102.192.0.0/16", "102.199.0.0/16", "203.0.113.0/24", "2001:db8::/32",
                          "2001:dbb::/32", "2001:db8:8000::/33"}) {
        EXPECT_TRUE(kept.count(k)) << k;
    }
    for (const char* k : {"10.0.0.0/8", "192.168.5.0/24", "198.51.100.0/24", "102.192.0.0/13"}) {
        EXPECT_FALSE(kept.count(k)) << k;
    }
    // Nothing left that the bouncers would refuse.
    for (const auto& k : c.kept) EXPECT_FALSE(addrpfx::broader_than(*addrpfx::parse(k))) << k;
}

TEST(ListFeeds, IndexSaysWhichList) {
    lists::Index idx;
    idx.add("spamhaus-drop", {"1.10.16.0/20"});
    idx.add("firehol-level1", {"203.0.113.0/24", "2001:db8::/32"});
    EXPECT_EQ(idx.find("1.10.20.5"), "spamhaus-drop (1.10.16.0/20)");
    EXPECT_EQ(idx.find("2001:db8::7"), "firehol-level1 (2001:db8::/32)");
    EXPECT_EQ(idx.find("8.8.8.8"), "");
    EXPECT_EQ(idx.find("not an address"), "");
}

// --- lists.yaml ---------------------------------------------------------------

TEST(ListConfig, NamesUrlsFilesAndProviders) {
    Scratch s;
    EXPECT_TRUE(lists::load_config(s.dir + "/missing.yaml").lists.empty());
    const auto c = lists::load_config(s.write("a.yaml", R"(
lists:
  - spamhaus-drop
  - firehol-level1
  - mine: https://example.com/bad.txt
  - office: /etc/xdp-engine/bad.txt
providers: iptoasn
)"));
    ASSERT_EQ(c.lists.size(), 4u);
    EXPECT_EQ(c.lists[0].url, "https://www.spamhaus.org/drop/drop_v4.json");
    EXPECT_EQ(c.lists[2].url, "https://example.com/bad.txt");
    EXPECT_FALSE(c.lists[2].is_file());
    EXPECT_TRUE(c.lists[3].is_file());
    ASSERT_TRUE(c.provider);
    EXPECT_EQ(c.provider->name, "iptoasn");
    EXPECT_FALSE(lists::load_config(s.write("b.yaml", "lists: []\nproviders: off\n")).provider);

    for (const char* bad : {
             "lists:\n  - no-such-list\n",
             "lists:\n  - mine: http://example.com/x.txt\n",  // not https
             "lists:\n  - Mine: https://example.com/x\n",
             "lists:\n  - spamhaus-drop\n  - spamhaus-drop\n",
             "providers: maxmind\n",
             "blocklists: []\n",
             "lists: spamhaus-drop\n",
         }) {
        EXPECT_THROW(lists::load_config(s.write("bad.yaml", bad)), std::runtime_error) << bad;
    }
}

TEST(ListConfig, Urls) {
    EXPECT_TRUE(lists::valid_url("https://www.spamhaus.org/drop/drop_v4.json"));
    EXPECT_TRUE(lists::valid_url("http://127.0.0.1:8080/x"));
    EXPECT_TRUE(lists::valid_url("http://localhost/x"));
    EXPECT_FALSE(lists::valid_url("http://localhost.evil.example/x"));
    EXPECT_FALSE(lists::valid_url("http://203.0.113.5/x"));
    EXPECT_FALSE(lists::valid_url("ftp://example.com/x"));
    EXPECT_FALSE(lists::valid_url("https://"));
}

// --- the provider database ---------------------------------------------------------

namespace {
const char* kTable =
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"
    "1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n"
    "1.0.4.0\t1.0.7.255\t38803\tAU\tWPL-AS-AP Wirefreebroadband Pty Ltd\n"
    "garbage line\n"
    "2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64501\tZZ\tEXAMPLE-V6\n"
    "2.0.0.0\t1.0.0.0\t1\tZZ\tBACKWARDS\n";
}

TEST(AsnDbTest, LooksUpBothFamilies) {
    Scratch s;
    AsnDb db;
    std::string err;
    ASSERT_TRUE(db.load(s.write("t.tsv", kTable), err)) << err;
    EXPECT_EQ(db.ranges(), 3u);
    EXPECT_EQ(db.bad_lines(), 2u);
    EXPECT_EQ(db.asn_of("1.0.0.0"), 13335u);
    EXPECT_EQ(db.asn_of("1.0.0.255"), 13335u);
    EXPECT_EQ(db.asn_of("1.0.2.1"), 0u);  // not routed
    EXPECT_EQ(db.asn_of("1.0.7.255"), 38803u);
    EXPECT_EQ(db.asn_of("1.0.8.0"), 0u);
    EXPECT_EQ(db.asn_of("0.255.255.255"), 0u);
    EXPECT_EQ(db.asn_of("::ffff:1.0.0.9"), 13335u);
    EXPECT_EQ(db.asn_of("2001:db8:1:2::3"), 64501u);
    EXPECT_EQ(db.asn_of("2001:db8:1:2::/64"), 64501u);
    EXPECT_EQ(db.asn_of("2001:db9::1"), 0u);
    EXPECT_EQ(db.asn_of("nonsense"), 0u);
    auto p = db.lookup("1.0.5.5");
    ASSERT_TRUE(p);
    EXPECT_EQ(p->label(), "AS38803 WPL-AS-AP Wirefreebroadband Pty Ltd (AU)");
    EXPECT_FALSE(db.lookup("1.0.2.1"));
}

TEST(AsnDbTest, IPv4WrittenTheIPv6Way) {
    Scratch s;
    AsnDb db;
    std::string err;
    ASSERT_TRUE(db.load(s.write("m.tsv", "::ffff:8.8.8.0\t::ffff:8.8.8.255\t15169\tUS\tGOOGLE\n"
                                         "2001:4860::\t2001:4860:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE\n"),
                        err))
        << err;
    EXPECT_EQ(db.ranges4(), 1u);
    EXPECT_EQ(db.ranges6(), 1u);
    EXPECT_EQ(db.asn_of("8.8.8.8"), 15169u);
    EXPECT_EQ(db.asn_of("::ffff:8.8.8.8"), 15169u);
    EXPECT_EQ(db.asn_of("2001:4860:4860::8888"), 15169u);
}

TEST(AsnDbTest, ReadsGzipAndRefusesEmpty) {
    Scratch s;
    const std::string gz = s.dir + "/t.tsv.gz";
    gzFile f = gzopen(gz.c_str(), "wb");
    ASSERT_TRUE(f);
    gzputs(f, kTable);
    gzclose(f);
    AsnDb db;
    std::string err;
    ASSERT_TRUE(db.load(gz, err)) << err;
    EXPECT_EQ(db.asn_of("1.0.0.7"), 13335u);
    AsnDb empty;
    EXPECT_FALSE(empty.load(s.write("e.tsv", "nothing here\n"), err));
    EXPECT_FALSE(empty.load(s.dir + "/missing.tsv", err));
}

// --- downloading ------------------------------------------------------------------

namespace {
struct FeedServer {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    std::atomic<int> hits{0}, not_modified{0};
    std::string body = "1.2.3.0/24\n";
    FeedServer() {
        svr.Get("/feed", [this](const httplib::Request& req, httplib::Response& res) {
            hits++;
            res.set_header("Last-Modified", "Wed, 16 Dec 2026 10:00:00 GMT");
            if (req.has_header("If-Modified-Since")) {
                not_modified++;
                res.status = 304;
                return;
            }
            res.set_content(body, "text/plain");
        });
        svr.Get("/big", [](const httplib::Request&, httplib::Response& res) {
            res.set_content(std::string(3 << 20, '#'), "text/plain");
        });
        svr.Get("/gone", [](const httplib::Request&, httplib::Response& res) { res.status = 404; });
        port = svr.bind_to_any_port("127.0.0.1");
        th = std::thread([this] { svr.listen_after_bind(); });
        svr.wait_until_ready();
    }
    ~FeedServer() {
        svr.stop();
        th.join();
    }
    std::string url(const char* p) const { return "http://127.0.0.1:" + std::to_string(port) + p; }
};
}  // namespace

TEST(ListFetch, DownloadsOnceThenAsksIfChanged) {
    FeedServer srv;
    Scratch s;
    const std::string dest = s.dir + "/feed";
    auto r = lists::fetch(srv.url("/feed"), dest);
    ASSERT_EQ(r.result, lists::FetchResult::Updated) << r.message;
    std::ifstream in(dest);
    std::string got((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(got, "1.2.3.0/24\n");
    struct stat st{};
    ASSERT_EQ(stat(dest.c_str(), &st), 0);
    EXPECT_EQ(st.st_mtime, 1797415200);  // the server's Last-Modified
    r = lists::fetch(srv.url("/feed"), dest);
    EXPECT_EQ(r.result, lists::FetchResult::Unchanged);
    EXPECT_EQ(srv.not_modified.load(), 1);
}

TEST(ListFetch, FailuresKeepTheCopy) {
    FeedServer srv;
    Scratch s;
    const std::string dest = s.write("feed", "5.6.7.0/24\n");
    auto r = lists::fetch(srv.url("/gone"), dest);
    EXPECT_EQ(r.result, lists::FetchResult::Failed);
    EXPECT_EQ(r.message, "HTTP 404");
    r = lists::fetch(srv.url("/big"), dest, 1 << 20);
    EXPECT_EQ(r.result, lists::FetchResult::Failed);
    EXPECT_EQ(r.message, "bigger than 1 MB");
    r = lists::fetch("http://example.com/feed", dest);
    EXPECT_EQ(r.result, lists::FetchResult::Failed);
    EXPECT_NE(r.message.find("https"), std::string::npos);
    std::ifstream in(dest);
    std::string got((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(got, "5.6.7.0/24\n");
    EXPECT_FALSE(fs::exists(dest + ".part"));
}

// --- the list manager -------------------------------------------------------------

namespace {
struct ManagerHarness {
    Scratch s;
    std::atomic<bool> enforce{false};
    std::unique_ptr<Storage> storage;
    std::unique_ptr<ListManager> mgr;
    std::vector<std::string> fetched;
    std::map<std::string, std::string> served;  // url -> body ("" = fail)
    ManagerHarness() {
        storage = std::make_unique<Storage>(s.dir + "/engine.db");
        mgr = std::make_unique<ListManager>(s.dir + "/state", storage.get(), enforce,
                                            [](const std::string& r) -> std::optional<std::string> {
                                                if (r == "198.51.100.0/24") return std::string("allowlist");
                                                return std::nullopt;
                                            });
        mgr->set_fetch([this](const std::string& url, const std::string& dest) {
            fetched.push_back(url);
            lists::FetchOutcome o;
            auto it = served.find(url);
            if (it == served.end() || it->second.empty()) {
                o.message = "HTTP 503";
                return o;
            }
            std::ofstream(dest) << it->second;
            o.result = lists::FetchResult::Updated;
            o.bytes = it->second.size();
            return o;
        });
    }
};
}  // namespace

TEST(ListManagerTest, DetectModeLabelsEnforceModeBlocks) {
    ManagerHarness h;
    h.served["https://www.spamhaus.org/drop/drop_v4.json"] =
        R"({"cidr":"203.0.113.0/24","sblid":"SBL1"})" "\n" R"({"cidr":"198.51.100.0/24","sblid":"SBL2"})" "\n"
        R"({"cidr":"10.0.0.0/8","sblid":"SBL3"})" "\n" R"({"type":"metadata"})" "\n";
    lists::Config cfg;
    cfg.lists.push_back(*lists::find(lists::catalog(), "spamhaus-drop"));
    h.mgr->configure(cfg);
    const int64_t t0 = 1797501600000;
    h.mgr->tick(t0);
    EXPECT_EQ(h.fetched.size(), 1u);
    EXPECT_EQ(h.mgr->listed("203.0.113.9"), "spamhaus-drop (203.0.113.0/24)");
    EXPECT_EQ(h.mgr->listed("198.51.100.9"), "");  // allowlisted: left out
    EXPECT_FALSE(h.mgr->blocking());
    EXPECT_TRUE(h.storage->list_entries().empty());  // detect mode: nothing for the bouncers
    EXPECT_NE(h.mgr->describe().find("1 ranges would be blocked (detect mode); left out: 1 private or reserved, 1 on "
                                     "the allowlist or never-block list"),
              std::string::npos)
        << h.mgr->describe();

    const int64_t v0 = h.storage->lists_version();
    h.enforce = true;
    h.mgr->tick(t0 + 30000);
    EXPECT_EQ(h.fetched.size(), 1u);  // not due again for a day
    EXPECT_TRUE(h.mgr->blocking());
    auto entries = h.storage->list_entries();
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries["spamhaus-drop"], (std::vector<std::string>{"203.0.113.0/24"}));
    EXPECT_GT(h.storage->lists_version(), v0);

    // A day later the download fails: the copy stays in use.
    h.served.clear();
    h.mgr->tick(t0 + 25 * 3600000LL);
    EXPECT_EQ(h.fetched.size(), 2u);
    EXPECT_EQ(h.storage->list_entries().size(), 1u);
    EXPECT_NE(h.mgr->describe().find("last download failed: HTTP 503"), std::string::npos);

    // Back to detect mode, and the list turned off.
    h.enforce = false;
    h.mgr->tick(t0 + 26 * 3600000LL);
    EXPECT_TRUE(h.storage->list_entries().empty());
    h.mgr->configure({});
    h.mgr->tick(t0 + 27 * 3600000LL);
    EXPECT_EQ(h.mgr->listed("203.0.113.9"), "");
}

TEST(ListManagerTest, ACopyFromBeforeIsUsedAtOnce) {
    ManagerHarness h;
    fs::create_directories(h.s.dir + "/state/lists");
    std::ofstream(h.s.dir + "/state/lists/firehol-level1") << "203.0.113.0/24\n";
    std::ofstream(h.s.dir + "/state/lists/firehol-level1.checked").flush();
    lists::Config cfg;
    cfg.lists.push_back(*lists::find(lists::catalog(), "firehol-level1"));
    h.mgr->configure(cfg);
    h.enforce = true;
    h.mgr->tick();
    EXPECT_TRUE(h.fetched.empty());  // checked just now: not due
    EXPECT_EQ(h.mgr->describe().find("checked never"), std::string::npos) << h.mgr->describe();
    EXPECT_EQ(h.storage->list_entries()["firehol-level1"], (std::vector<std::string>{"203.0.113.0/24"}));
}

TEST(ListManagerTest, FileListsFollowTheirFile) {
    ManagerHarness h;
    const std::string f = h.s.write("mine.txt", "203.0.113.5\n");
    lists::Config cfg;
    cfg.lists.push_back(lists::Source{"mine", "your list", f, "", 24, false});
    h.mgr->configure(cfg);
    h.enforce = true;
    h.mgr->tick();
    EXPECT_EQ(h.storage->list_entries()["mine"], (std::vector<std::string>{"203.0.113.5"}));
    std::ofstream(f) << "203.0.113.5\n203.0.113.6\n";
    utimbuf later{time(nullptr) + 10, time(nullptr) + 10};
    utime(f.c_str(), &later);
    h.mgr->tick();
    EXPECT_EQ(h.storage->list_entries()["mine"].size(), 2u);
    EXPECT_TRUE(h.fetched.empty());
}

TEST(ListManagerTest, ProviderDatabase) {
    ManagerHarness h;
    h.served["https://iptoasn.com/data/ip2asn-combined.tsv.gz"] = kTable;
    std::shared_ptr<const AsnDb> got;
    int calls = 0;
    h.mgr->on_providers([&](std::shared_ptr<const AsnDb> db) {
        got = db;
        calls++;
    });
    lists::Config cfg;
    cfg.provider = *lists::find(lists::provider_catalog(), "iptoasn");
    h.mgr->configure(cfg);
    h.mgr->tick(1797501600000);
    ASSERT_TRUE(got);
    EXPECT_EQ(got->asn_of("1.0.0.1"), 13335u);
    EXPECT_EQ(h.mgr->providers(), got);
    h.mgr->tick(1797501630000);
    EXPECT_EQ(calls, 1);  // not loaded again until it changes
    EXPECT_NE(h.mgr->describe().find("iptoasn (provider database): 3 ranges"), std::string::npos) << h.mgr->describe();

    // A restart: the copy is loaded before anything is downloaded.
    ListManager again{h.s.dir + "/state", h.storage.get(), h.enforce, nullptr};
    again.set_fetch([](const std::string&, const std::string&) { return lists::FetchOutcome{}; });
    std::shared_ptr<const AsnDb> early;
    again.on_providers([&](std::shared_ptr<const AsnDb> db) { early = db; });
    again.configure(cfg);
    again.preload_providers();
    ASSERT_TRUE(early);
    EXPECT_EQ(early->asn_of("1.0.4.1"), 38803u);

    h.mgr->configure({});
    h.mgr->tick(1797501660000);
    EXPECT_FALSE(got);
}

TEST(ListStorage, ReplaceAndVersion) {
    Scratch s;
    Storage st(s.dir + "/engine.db");
    const int64_t v0 = st.lists_version();
    ASSERT_TRUE(st.replace_list_entries({{"a", {"203.0.113.0/24", "2001:db8::/32"}}, {"b", {"198.51.100.7"}}}));
    EXPECT_EQ(st.lists_version(), v0 + 1);
    auto e = st.list_entries();
    EXPECT_EQ(e["a"].size(), 2u);
    EXPECT_EQ(e["b"], (std::vector<std::string>{"198.51.100.7"}));
    ASSERT_TRUE(st.replace_list_entries({}));
    EXPECT_TRUE(st.list_entries().empty());
    EXPECT_EQ(st.lists_version(), v0 + 2);
}

// --- the bouncers' side -----------------------------------------------------------------

namespace {
struct ListsLapi {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    std::atomic<int> version{1};
    std::atomic<int> full{0}, not_modified{0};
    bool serve = true;
    ListsLapi() {
        svr.Get("/lists", [this](const httplib::Request& req, httplib::Response& res) {
            if (!serve) {
                res.status = 404;
                return;
            }
            const std::string etag = "\"" + std::to_string(version.load()) + "\"";
            res.set_header("ETag", etag);
            if (req.get_header_value("If-None-Match") == etag) {
                not_modified++;
                res.status = 304;
                return;
            }
            full++;
            res.set_content(version == 1 ? R"({"version":1,"lists":{"spamhaus-drop":["203.0.113.0/24","1.0.0.0/8"]}})"
                                         : R"({"version":2,"lists":{"spamhaus-drop":["203.0.113.0/24","198.51.100.0/24"]}})",
                            "application/json");
        });
        port = svr.bind_to_any_port("127.0.0.1");
        th = std::thread([this] { svr.listen_after_bind(); });
        svr.wait_until_ready();
    }
    ~ListsLapi() {
        svr.stop();
        th.join();
    }
};
}  // namespace

TEST(BouncerLists, PollsWithTheVersionAndMerges) {
    ListsLapi lapi;
    LapiClient client{"http://127.0.0.1:" + std::to_string(lapi.port), "t", {}};
    ListsPoller p("test", std::chrono::seconds(60));
    auto t = std::chrono::steady_clock::now();
    EXPECT_TRUE(p.poll(client, {}, t));
    EXPECT_EQ(p.ranges(), (std::unordered_set<std::string>{"203.0.113.0/24"}));  // the /8 refused
    EXPECT_FALSE(p.poll(client, {}, t + std::chrono::seconds(10)));          // not time yet
    EXPECT_EQ(lapi.full.load(), 1);
    EXPECT_FALSE(p.poll(client, {}, t + std::chrono::seconds(61)));  // asked: unchanged
    EXPECT_EQ(lapi.not_modified.load(), 1);
    lapi.version = 2;
    EXPECT_TRUE(p.poll(client, {}, t + std::chrono::seconds(122)));
    EXPECT_TRUE(p.has("198.51.100.0/24"));
    std::unordered_map<std::string, long long> desired{{"203.0.113.0/24", 1800000000}, {"192.0.2.1", 1800000000}};
    p.merge_into(desired);
    EXPECT_EQ(desired["203.0.113.0/24"], 0);  // permanent wins
    EXPECT_EQ(desired["192.0.2.1"], 1800000000);
    EXPECT_EQ(desired.size(), 3u);
    // A Local API from before lists: none.
    lapi.serve = false;
    EXPECT_TRUE(p.poll(client, {}, t + std::chrono::seconds(183)));
    EXPECT_TRUE(p.ranges().empty());
}

TEST(BouncerLists, ParsesAndRefusesTooWide) {
    std::unordered_set<std::string> out;
    std::string err;
    std::vector<std::string> refused;
    ASSERT_TRUE(parse_lists(R"({"version":3,"lists":{"a":["203.0.113.0/24","x","1.0.0.0/8"],"b":["2001:db8::/32"]}})",
                            out, err, {}, &refused));
    EXPECT_EQ(out, (std::unordered_set<std::string>{"203.0.113.0/24", "2001:db8::/32"}));
    ASSERT_EQ(refused.size(), 1u);
    EXPECT_EQ(refused[0], "1.0.0.0/8 (list a)");
    EXPECT_FALSE(parse_lists("[]", out, err));
    EXPECT_FALSE(parse_lists("{nope", out, err));
}
