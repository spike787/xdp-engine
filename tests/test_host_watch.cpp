// SPDX-License-Identifier: MIT
// The break-in watch: what counts as a sign that an attack worked
// (host_checks.h), the watcher on a fake /proc and real temporary folders
// (host_watch.h), the HOST_* rules, and the playbook's kill step.
#include <gtest/gtest.h>

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "host_checks.h"
#include "host_watch.h"
#include "playbook_runner.h"
#include "rule_engine.h"
#include "test_support.h"

namespace fs = std::filesystem;

namespace {

constexpr unsigned kWebUid = 4242;

struct Scratch {
    std::string dir;
    Scratch() {
        dir = tmp_path("hostwatch_") + std::to_string(getpid()) + "_" +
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
        std::ofstream(p) << text;
        return p;
    }
};

// A process in the fake /proc: comm, status (Uid, PPid), cmdline, stat.
void fake_proc(const Scratch& s, int pid, const std::string& comm, unsigned uid, int ppid, const std::string& cmdline,
               unsigned long long start = 777) {
    const std::string b = "proc/" + std::to_string(pid) + "/";
    s.write(b + "comm", comm + "\n");
    s.write(b + "status", "Name:\t" + comm + "\nPPid:\t" + std::to_string(ppid) + "\nUid:\t" + std::to_string(uid) +
                              "\t" + std::to_string(uid) + "\t" + std::to_string(uid) + "\t" + std::to_string(uid) + "\n");
    std::string nul = cmdline;
    for (char& c : nul) {
        if (c == ' ') c = '\0';
    }
    s.write(b + "cmdline", nul);
    std::string stat = std::to_string(pid) + " (" + comm + ") S " + std::to_string(ppid);
    for (int f = 5; f <= 21; f++) stat += " 0";
    stat += " " + std::to_string(start) + " 0 0\n";
    s.write(b + "stat", stat);
}

struct Collector {
    std::mutex m;
    std::vector<Event> events;
    HostWatch::EventCallback cb() {
        return [this](const Event& e) {
            std::lock_guard<std::mutex> l(m);
            events.push_back(e);
        };
    }
    std::vector<Event> of(const std::string& type) {
        std::lock_guard<std::mutex> l(m);
        std::vector<Event> out;
        for (const auto& e : events) {
            if (e.type == type) out.push_back(e);
        }
        return out;
    }
    // Waits up to 3 s for an event of this type.
    bool wait_for(const std::string& type, std::size_t n = 1) {
        for (int i = 0; i < 60; i++) {
            if (of(type).size() >= n) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }
};

HostWatch::Options options(const Scratch& s) {
    HostWatch::Options o;
    o.proc_root = s.dir + "/proc";
    o.root = s.dir;
    o.web_roots = {s.dir + "/www"};
    o.web_users = {std::to_string(kWebUid)};
    o.net_interval_ms = 100;
    return o;
}

}  // namespace

// --- what counts ----------------------------------------------------------

TEST(HostChecks, NamesWebServersToolsAndMiners) {
    for (const char* w : {"nginx", "apache2", "httpd", "php-fpm8.3", "php8.2-fpm", "php-cgi", "gunicorn", "caddy"}) {
        EXPECT_TRUE(hostcheck::is_web_server(w)) << w;
    }
    for (const char* n : {"sshd", "bash", "php", "phpstorm", "systemd"}) EXPECT_FALSE(hostcheck::is_web_server(n)) << n;
    for (const char* t : {"sh", "bash", "nc", "ncat", "socat", "curl", "wget", "python3", "python3.12", "perl", "id"}) {
        EXPECT_TRUE(hostcheck::is_attacker_tool(t)) << t;
    }
    for (const char* n : {"sendmail", "convert", "git", "php", "nginx"}) EXPECT_FALSE(hostcheck::is_attacker_tool(n)) << n;
    EXPECT_TRUE(hostcheck::is_miner("xmrig", "xmrig"));
    EXPECT_TRUE(hostcheck::is_miner("XMRig", ""));
    EXPECT_TRUE(hostcheck::is_miner("kworker", "./kworker -o stratum+tcp://pool.example:3333 -u x"));
    EXPECT_TRUE(hostcheck::is_miner("a", "./a --donate-level 1 -o pool:443"));
    EXPECT_FALSE(hostcheck::is_miner("python3", "python3 -m http.server"));
    EXPECT_FALSE(hostcheck::is_miner("ffmpeg", "ffmpeg -o out.mp4"));
}

TEST(HostChecks, WebShellNeedsAWebAccountAndAWebServerAbove) {
    const std::set<unsigned> web{33};
    const hostcheck::Proc sh{100, 33, "sh", "sh -c id"};
    const hostcheck::Proc fpm{50, 33, "php-fpm8.3", "php-fpm: pool www"};
    const hostcheck::Proc sudo{60, 0, "sudo", "sudo -u www-data sh"};
    const hostcheck::Proc bash{70, 1000, "bash", "-bash"};
    ASSERT_TRUE(hostcheck::web_shell(sh, {fpm}, web));
    EXPECT_EQ(*hostcheck::web_shell(sh, {fpm}, web), "php-fpm8.3");
    // Two levels down (sh -> sh -> php-fpm) still counts.
    EXPECT_TRUE(hostcheck::web_shell(sh, {sh, fpm}, web));
    // An admin's `sudo -u www-data sh`: no web server above it.
    EXPECT_FALSE(hostcheck::web_shell(sh, {sudo, bash}, web));
    // Root's child of nginx (piped logs, binary upgrade) is not a webshell.
    EXPECT_FALSE(hostcheck::web_shell(hostcheck::Proc{100, 0, "sh", "sh"}, {fpm}, {0, 33}));
    // Another account's shell under a web server name doesn't count.
    EXPECT_FALSE(hostcheck::web_shell(hostcheck::Proc{100, 1000, "sh", "sh"}, {fpm}, web));
    // A program that is not a tool (sendmail from PHP's mail()).
    EXPECT_FALSE(hostcheck::web_shell(hostcheck::Proc{100, 33, "sendmail", "sendmail -t"}, {fpm}, web));
}

TEST(HostChecks, ScriptsAndUploadFolders) {
    EXPECT_TRUE(hostcheck::is_script("/var/www/html/a.php"));
    EXPECT_TRUE(hostcheck::is_script("/var/www/x.PHTML"));
    EXPECT_TRUE(hostcheck::is_script("/srv/app/shell.jsp"));
    EXPECT_FALSE(hostcheck::is_script("/var/www/a.php.bak"));
    EXPECT_FALSE(hostcheck::is_script("/var/www/logo.png"));
    EXPECT_FALSE(hostcheck::is_script("/var/www/.d/readme"));
    EXPECT_TRUE(hostcheck::in_upload_folder("/var/www/html/wp-content/uploads/2026/12/a.php"));
    EXPECT_FALSE(hostcheck::in_upload_folder("/wp-includes/load.php"));
    EXPECT_FALSE(hostcheck::in_upload_folder("/var/cache/twig/a1/b2.php"));
    EXPECT_TRUE(hostcheck::does_nothing("<?php\n// Silence is golden.\n"));
    EXPECT_TRUE(hostcheck::does_nothing("<?php /* nothing */ ?>\n"));
    EXPECT_FALSE(hostcheck::does_nothing("<?php echo 1;"));
    EXPECT_FALSE(hostcheck::does_nothing("<?php /* unclosed"));
}

TEST(HostChecks, WebshellCode) {
    for (const char* bad : {
             "<?php eval(base64_decode('ZWNobyAxOw=='));",
             "<?php @eval($_POST['x']); ?>",
             "<?php system($_GET['cmd']); ?>",
             "<?php echo shell_exec( $_REQUEST[\"c\"] );",
             "<?php $_GET['f']($_GET['a']);",
             "<?php preg_replace('/.*/e', $_POST['c'], '');",
             "<?php // FilesMan\n",
             "<% Runtime.getRuntime().exec(request.getParameter(\"cmd\")); %>",
             "<%@ Page Language=\"Jscript\"%><% eval(Request.Item[\"pass\"],\"unsafe\"); %>",
         }) {
        EXPECT_NE(hostcheck::webshell_code(bad), "") << bad;
    }
    for (const char* ok : {
             "<?php require __DIR__ . '/wp-blog-header.php';",
             "<?php $data = base64_decode($row['blob']); echo htmlspecialchars($data);",
             "<?php exec('git rev-parse HEAD', $out);",
             "<?php if (isset($_POST['name'])) { $name = trim($_POST['name']); }",
             "<?php function evaluate($x) { return $x; }",
         }) {
        EXPECT_EQ(hostcheck::webshell_code(ok), "") << ok;
    }
}

TEST(HostChecks, ReadsProcNetTcp) {
    const std::string v4 =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  4242        0 11111 1 0 100 0 0 10 0\n"
        "   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 22222 1 0 100 0 0 10 0\n"
        "   2: 0F02000A:C350 08080808:115C 01 00000000:00000000 00:00000000 00000000  4242        0 33333 1 0 20 4 30 10 -1\n";
    const auto s = hostcheck::parse_proc_net(v4);
    ASSERT_EQ(s.size(), 3u);
    EXPECT_EQ(s[0].local, "0.0.0.0");
    EXPECT_EQ(s[0].local_port, 4444u);
    EXPECT_EQ(s[0].state, 10);
    EXPECT_EQ(s[0].uid, 4242u);
    EXPECT_EQ(s[0].inode, 11111u);
    EXPECT_EQ(s[1].local, "127.0.0.1");
    EXPECT_EQ(s[2].local, "10.0.2.15");
    EXPECT_EQ(s[2].remote, "8.8.8.8");
    EXPECT_EQ(s[2].remote_port, 4444u);
    EXPECT_EQ(s[2].state, 1);

    const std::string v6 =
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0\n"
        "   1: 0000000000000000FFFF00000F02000A:0050 0000000000000000FFFF00000A0A0A0A:D431 01 00000000:00000000 00:00000000 00000000    33        0 5 1 0 20 4 30 10 -1\n"
        "   2: B80D0120000000000000000001000000:0016 B80D0120000000000000000002000000:D431 01 00000000:00000000 00:00000000 00000000    33        0 6 1 0 20 4 30 10 -1\n";
    const auto t = hostcheck::parse_proc_net(v6);
    ASSERT_EQ(t.size(), 3u);
    EXPECT_EQ(t[0].local, "::");
    EXPECT_EQ(t[0].local_port, 80u);
    EXPECT_EQ(t[1].local, "10.0.2.15");  // IPv4-mapped
    EXPECT_EQ(t[1].remote, "10.10.10.10");
    EXPECT_EQ(t[2].local, "2001:db8::1");
    EXPECT_EQ(t[2].remote, "2001:db8::2");
    // Junk lines are skipped, not misread.
    EXPECT_TRUE(hostcheck::parse_proc_net("header\nnot a socket line\n   0: XYZ:1 0:0 0A\n").empty());
}

TEST(HostChecks, LocalAddressesAndUsualPorts) {
    for (const char* a : {"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.1.1",
                          "100.64.0.1", "0.0.0.0", "::1", "::", "fd00::1", "fe80::1"}) {
        EXPECT_TRUE(hostcheck::is_local_address(a)) << a;
    }
    for (const char* a : {"8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:db8::1"}) {
        EXPECT_FALSE(hostcheck::is_local_address(a)) << a;
    }
    EXPECT_TRUE(hostcheck::usual_outbound_port(443));
    EXPECT_TRUE(hostcheck::usual_outbound_port(3306));
    EXPECT_FALSE(hostcheck::usual_outbound_port(4444));
    EXPECT_FALSE(hostcheck::usual_outbound_port(1337));
}

// --- the watcher ------------------------------------------------------------

TEST(HostWatchTest, ShellUnderTheWebServer) {
    Scratch s;
    fake_proc(s, 50, "php-fpm8.3", kWebUid, 1, "php-fpm: pool www");
    fake_proc(s, 100, "sh", kWebUid, 50, "sh -c id", 9999);
    fake_proc(s, 60, "sudo", 0, 1, "sudo -u www-data sh");
    fake_proc(s, 101, "sh", kWebUid, 60, "sh");
    fake_proc(s, 102, "xmrig", 1000, 1, "./xmrig -o pool:3333");
    Collector c;
    HostWatch w{options(s), c.cb()};
    w.on_exec(100);
    w.on_exec(101);
    w.on_exec(102);
    w.on_exec(4040);  // already gone
    const auto shells = c.of("host_web_shell");
    ASSERT_EQ(shells.size(), 1u);
    EXPECT_EQ(shells[0].pid, 100);
    EXPECT_EQ(shells[0].pid_start, 9999u);
    EXPECT_EQ(shells[0].src_ip, "");
    EXPECT_EQ(shells[0].user, std::to_string(kWebUid));  // no account of that number here
    EXPECT_NE(shells[0].detail.find("php-fpm8.3 started sh -c id (pid 100)"), std::string::npos) << shells[0].detail;
    const auto miners = c.of("host_miner");
    ASSERT_EQ(miners.size(), 1u);
    EXPECT_EQ(miners[0].pid, 102);
}

TEST(HostWatchTest, WebshellDroppedInTheWebRoot) {
    Scratch s;
    s.write("www/html/index.php", "<?php echo 'hi';");
    Collector c;
    HostWatch w{options(s), c.cb()};
    std::jthread t{[&w](std::stop_token st) { w.run_files(st); }};
    s.write("www/html/about.php", "<?php echo 'about';");
    s.write("www/html/x.php", "<?php @eval($_POST['p']);");
    ASSERT_TRUE(c.wait_for("host_webshell_file"));
    // A new folder is watched too, and a script in an uploads folder counts
    // whatever is in it.
    fs::create_directories(s.dir + "/www/html/wp-content/uploads");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    s.write("www/html/wp-content/uploads/cat.php", "<?php echo 1;");
    s.write("www/html/wp-content/uploads/cat.jpg", "jpeg");
    s.write("www/html/wp-content/uploads/index.php", "<?php\n// Silence is golden.\n");
    ASSERT_TRUE(c.wait_for("host_webshell_file", 2));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto files = c.of("host_webshell_file");
    ASSERT_EQ(files.size(), 2u);
    EXPECT_NE(files[0].detail.find("/www/html/x.php (eval of decoded or request data)"), std::string::npos)
        << files[0].detail;
    EXPECT_NE(files[1].detail.find("cat.php (a script in an uploads folder)"), std::string::npos) << files[1].detail;
    // The engine can now tell which request used one.
    EXPECT_NE(w.webshell_for("/x.php"), "");
    EXPECT_NE(w.webshell_for("/wp-content/uploads/cat.php"), "");
    EXPECT_EQ(w.webshell_for("/about.php"), "");
    EXPECT_EQ(w.webshell_for("/"), "");
}

TEST(HostWatchTest, NewSshKeysAndCronJobs) {
    Scratch s;
    const std::string key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice";
    const std::string key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake12 evil";
    s.write("home/alice/.ssh/authorized_keys", key1 + "\n");
    fs::create_directories(s.dir + "/etc/cron.d");
    Collector c;
    HostWatch w{options(s), c.cb()};
    std::jthread t{[&w](std::stop_token st) { w.run_files(st); }};
    // The same keys written again: nothing new.
    s.write("home/alice/.ssh/authorized_keys", key1 + "\n");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_TRUE(c.of("host_ssh_key").empty());
    s.write("home/alice/.ssh/authorized_keys", key1 + "\n" + key2 + "\n");
    ASSERT_TRUE(c.wait_for("host_ssh_key"));
    EXPECT_NE(c.of("host_ssh_key")[0].detail.find("1 key(s) added to"), std::string::npos);
    s.write("etc/cron.d/backup", "* * * * * root /usr/local/bin/backup\n");
    ASSERT_TRUE(c.wait_for("host_cron"));
    EXPECT_NE(c.of("host_cron")[0].detail.find("/etc/cron.d/backup"), std::string::npos);
    // Editor leftovers are not jobs.
    s.write("etc/cron.d/.backup.swp", "x");
    s.write("etc/cron.d/backup~", "x");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_EQ(c.of("host_cron").size(), 1u);
}

TEST(HostWatchTest, ListeningAndOutboundSockets) {
    Scratch s;
    const std::string head =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    auto line = [](const char* local, const char* remote, const char* st, unsigned uid, unsigned long inode) {
        return std::string("   0: ") + local + " " + remote + " " + st +
               " 00000000:00000000 00:00000000 00000000 " + std::to_string(uid) + " 0 " + std::to_string(inode) +
               " 1 0 100 0 0 10 0\n";
    };
    // Already listening on 8000 when the watch starts: the app server.
    s.write("proc/net/tcp", head + line("00000000:1F40", "00000000:0000", "0A", kWebUid, 1));
    s.write("proc/net/tcp6", "header\n");
    Collector c;
    HostWatch w{options(s), c.cb()};
    w.check_sockets();
    EXPECT_TRUE(c.events.empty());
    s.write("proc/net/tcp",
            head + line("00000000:1F40", "00000000:0000", "0A", kWebUid, 1) +
                line("00000000:115C", "00000000:0000", "0A", kWebUid, 2) +       // new: 4444
                line("0100007F:2328", "00000000:0000", "0A", kWebUid, 3) +       // loopback only
                line("00000000:2329", "00000000:0000", "0A", 1000, 4) +          // another account
                line("0F02000A:C350", "08080808:115C", "01", kWebUid, 5) +       // out to 8.8.8.8:4444
                line("0F02000A:C351", "08080808:01BB", "01", kWebUid, 6) +       // out to :443
                line("0F02000A:C352", "0A0A0A0A:115C", "01", kWebUid, 7));       // out to a private address
    w.check_sockets();
    w.check_sockets();  // each reported once
    const auto listen = c.of("host_web_listen");
    ASSERT_EQ(listen.size(), 1u);
    EXPECT_EQ(listen[0].detail, "listening on every address, port 4444");
    const auto out = c.of("host_web_outbound");
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].src_ip, "8.8.8.8");
    EXPECT_EQ(out[0].detail, "connected to 8.8.8.8 port 4444");
}

TEST(HostWatchTest, KillsOnlyTheSameNonRootProcess) {
    EXPECT_EQ(HostWatch::kill_process(1, 0).rfind("refused", 0), 0u);
    EXPECT_EQ(HostWatch::kill_process(getpid(), 0).rfind("refused", 0), 0u);
    if (geteuid() != 0) GTEST_SKIP() << "needs root to start a process as another account";
    auto child = [](bool drop) {
        const pid_t p = fork();
        if (p == 0) {
            if (drop && setuid(65534) != 0) _exit(1);
            pause();
            _exit(0);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        return p;
    };
    const pid_t root_child = child(false);
    EXPECT_EQ(HostWatch::kill_process(root_child, 0).rfind("refused", 0), 0u);
    kill(root_child, SIGKILL);
    waitpid(root_child, nullptr, 0);

    const pid_t nobody = child(true);
    // A different start time: the pid was reused, leave it alone.
    EXPECT_EQ(HostWatch::kill_process(nobody, 1).rfind("skipped", 0), 0u);
    std::ifstream stat("/proc/" + std::to_string(nobody) + "/stat");
    std::string text;
    std::getline(stat, text);
    std::istringstream w(text.substr(text.rfind(')') + 2));
    std::string f;
    unsigned long long start = 0;
    for (int i = 3; i <= 22 && (w >> f); i++) {
        if (i == 22) start = std::stoull(f);
    }
    EXPECT_EQ(HostWatch::kill_process(nobody, start), "killed " + std::to_string(nobody));
    int status = 0;
    waitpid(nobody, &status, 0);
    EXPECT_TRUE(WIFSIGNALED(status));
    EXPECT_EQ(HostWatch::kill_process(nobody, start).rfind("skipped", 0), 0u);
}

// --- rules and playbooks ------------------------------------------------------

namespace {
Event host_event(const std::string& type, const std::string& user, const std::string& detail, int pid = 0) {
    Event e;
    e.type = type;
    e.source = "host";
    e.user = user;
    e.detail = detail;
    e.pid = pid;
    e.pid_start = 55;
    e.event_time_ms = 1767225600000;
    return e;
}
}  // namespace

TEST(HostRules, FireWithoutAnAddressAndCarryTheProcess) {
    RuleEngine rules("config/rules.yaml");
    auto a = rules.process(host_event("host_web_shell", "www-data", "php-fpm8.3 started sh -c id (pid 7)", 7));
    ASSERT_EQ(a.size(), 1u);
    EXPECT_EQ(a[0].rule, "HOST_WEB_SHELL");
    EXPECT_EQ(a[0].who(), "by user www-data");
    EXPECT_EQ(a[0].pid, 7);
    EXPECT_EQ(a[0].pid_start, 55u);
    EXPECT_EQ(a[0].severity, "critical");
    EXPECT_EQ(a[0].service, "");
    // The next shell fires again: each process is its own finding.
    EXPECT_EQ(rules.process(host_event("host_web_shell", "www-data", "php-fpm8.3 started sh (pid 8)", 8)).size(), 1u);
    // PHP's mail() is not a webshell.
    EXPECT_TRUE(rules
                    .process(host_event("host_web_shell", "www-data",
                                        "php-fpm8.3 started sh -c /usr/sbin/sendmail -t -i (pid 9)", 9))
                    .empty());
    // Without a user, an event with no address is still dropped.
    EXPECT_TRUE(rules.process(host_event("host_miner", "", "xmrig", 3)).empty());
    EXPECT_EQ(rules.process(host_event("host_miner", "bob", "a miner started: xmrig (pid 3)", 3)).size(), 1u);
    // A reverse shell's address is blocked.
    Event out = host_event("host_web_outbound", "www-data", "connected to 203.0.113.7 port 4444");
    out.src_ip = "203.0.113.7";
    auto b = rules.process(out);
    ASSERT_EQ(b.size(), 1u);
    EXPECT_EQ(b[0].action, "block");
    EXPECT_EQ(b[0].src_ip, "203.0.113.7");
}

TEST(HostRules, UnlessMustBeValid) {
    Scratch s;
    const std::string path = s.write("rules.yaml", R"(
- name: BAD
  type: threshold
  match_type: host_web_shell
  group_by: user
  threshold: 1
  window_seconds: 60
  unless: ['(unclosed']
  severity: high
  action: alert
)");
    EXPECT_THROW(RuleEngine{path}, std::exception);
}

TEST(HostRules, KillStep) {
    Scratch s;
    s.write("pb.yaml", "K:\n  - step: kill\n  - step: record\n");
    s.write("known.txt", "");
    s.write("bl.txt", "");
    std::vector<ActionRecord> records;
    PlaybookRunner runner{s.dir + "/pb.yaml",
                          s.dir + "/known.txt",
                          s.dir + "/bl.txt",
                          [](const std::string&, const std::string&, int) { return 0; },
                          [&records](const ActionRecord& a) { records.push_back(a); },
                          [](const Alert&) {},
                          [](const std::string&) { return 0; },
                          [](const std::string&) {}};
    std::vector<int> killed;
    runner.set_kill([&killed](const Alert& a) {
        killed.push_back(a.pid);
        return "killed " + std::to_string(a.pid);
    });
    Alert a;
    a.rule = "K";
    a.action = "alert";
    a.user = "www-data";
    a.ts_iso = "2026-01-01T00:00:00Z";
    a.pid = 41;
    a.pid_start = 1;
    runner.execute(a);
    a.pid = 42;  // another process right after: not held back by the cooldown
    runner.execute(a);
    a.pid = 43;
    a.simulate = true;
    runner.execute(a);
    a.pid = 0;
    a.simulate = false;
    runner.execute(a);  // no process to kill
    EXPECT_EQ(killed, (std::vector<int>{41, 42}));
    ASSERT_GE(records.size(), 2u);
    EXPECT_EQ(records[0].action, "killed");
}

// --- root by way of a web account, programs run from memory, modules -------

namespace {
// A process whose real and effective user IDs differ (a set-user-ID program).
void fake_setuid(const Scratch& s, int pid, const std::string& comm, unsigned ruid, unsigned euid, int ppid) {
    fake_proc(s, pid, comm, ruid, ppid, comm);
    s.write("proc/" + std::to_string(pid) + "/status",
            "Name:\t" + comm + "\nPPid:\t" + std::to_string(ppid) + "\nUid:\t" + std::to_string(ruid) + "\t" +
                std::to_string(euid) + "\t" + std::to_string(euid) + "\t" + std::to_string(euid) + "\n");
}
}  // namespace

TEST(HostChecks, RanFromMemoryAndModuleTaint) {
    EXPECT_TRUE(hostcheck::ran_from_memory("memfd:x"));
    EXPECT_TRUE(hostcheck::ran_from_memory("memfd:"));
    EXPECT_TRUE(hostcheck::ran_from_memory("3"));
    EXPECT_FALSE(hostcheck::ran_from_memory("php-fpm"));
    EXPECT_FALSE(hostcheck::ran_from_memory("7z"));
    EXPECT_FALSE(hostcheck::ran_from_memory(""));
    EXPECT_EQ(hostcheck::module_taint("OE"), "out of tree, unsigned");
    EXPECT_EQ(hostcheck::module_taint("POE"), "out of tree, unsigned, proprietary");
    EXPECT_EQ(hostcheck::module_taint(""), "");
    EXPECT_EQ(hostcheck::module_taint("X"), "");
}

TEST(HostWatchTest, RootByWayOfAWebAccount) {
    Scratch s;
    fake_proc(s, 50, "php-fpm8.3", kWebUid, 1, "php-fpm: pool www");
    fake_setuid(s, 200, "sudo", kWebUid, 0, 50);       // the web account ran sudo
    fake_proc(s, 202, "exploit", kWebUid, 50, "./exploit");
    fake_proc(s, 201, "sh", 0, 202, "sh");              // a root shell under a web process
    fake_setuid(s, 203, "unix_chkpwd", kWebUid, 0, 50);  // PAM's password check
    fake_setuid(s, 204, "sudo", 1000, 0, 1);            // an admin's sudo
    fake_proc(s, 60, "sudo", 0, 1, "sudo -i");
    fake_proc(s, 205, "sh", 0, 60, "sh");               // root under root
    fake_proc(s, 206, "php", kWebUid, 50, "php x.php");
    fake_proc(s, 207, "bash", 1000, 1, "bash");
    Collector c;
    HostWatch w{options(s), c.cb()};
    // An admin's `sudo -u www-data php`: the program runs as the web
    // account, started by root (sudo). Not root by way of the web account.
    fake_setuid(s, 70, "sudo", 1000, 0, 1);
    fake_proc(s, 208, "php", kWebUid, 70, "php x.php");
    for (int pid : {200, 201, 203, 204, 205, 206, 207, 208}) w.on_exec(pid);
    w.on_exec(200);  // the same process again: once
    const auto r = c.of("host_web_root");
    ASSERT_EQ(r.size(), 2u);
    EXPECT_EQ(r[0].pid, 200);
    EXPECT_NE(r[0].detail.find("root by way of " + std::to_string(kWebUid) + ": sudo (pid 200)"), std::string::npos)
        << r[0].detail;
    EXPECT_EQ(r[1].pid, 201);
    EXPECT_NE(r[1].detail.find("started by a process of " + std::to_string(kWebUid)), std::string::npos) << r[1].detail;
}

TEST(HostWatchTest, ProgramsRunFromMemory) {
    Scratch s;
    fake_proc(s, 300, "memfd:x", kWebUid, 1, "kworker");
    fake_proc(s, 301, "3", kWebUid, 1, "kworker");
    fake_proc(s, 302, "memfd:kwin", 1000, 1, "kwin");  // a desktop's own: not a web account
    fake_proc(s, 303, "php", kWebUid, 1, "php");
    Collector c;
    HostWatch w{options(s), c.cb()};
    for (int pid : {300, 301, 302, 303}) w.on_exec(pid);
    const auto m = c.of("host_memfd_exec");
    ASSERT_EQ(m.size(), 2u);
    EXPECT_EQ(m[0].pid, 300);
    EXPECT_EQ(m[1].pid, 301);
}

TEST(HostWatchTest, UnsignedKernelModules) {
    Scratch s;
    s.write("sys/module/evil/taint", "OE\n");
    s.write("sys/module/ext4/taint", "\n");
    Collector c;
    HostWatch w{options(s), c.cb()};
    w.on_module("evil");
    w.on_module("ext4");
    w.on_module("../../etc");
    w.on_module("gone");
    const auto m = c.of("host_kernel_module");
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].detail, "kernel module evil loaded (out of tree, unsigned)");
    EXPECT_EQ(m[0].user, "root");
}

TEST(HostRules, RootMemoryAndModules) {
    RuleEngine rules("config/rules.yaml");
    auto a = rules.process(host_event("host_web_root", "www-data", "root by way of www-data: sudo (pid 9)", 9));
    ASSERT_EQ(a.size(), 1u);
    EXPECT_EQ(a[0].rule, "HOST_WEB_ROOT");
    EXPECT_EQ(a[0].severity, "critical");
    auto m = rules.process(host_event("host_memfd_exec", "www-data", "a program run from memory: x (pid 8)", 8));
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].rule, "HOST_MEMFD_EXEC");
    auto k = rules.process(host_event("host_kernel_module", "root", "kernel module evil loaded (unsigned)"));
    ASSERT_EQ(k.size(), 1u);
    EXPECT_EQ(k[0].rule, "HOST_KERNEL_MODULE");
    EXPECT_EQ(k[0].severity, "high");
    EXPECT_EQ(rules.process(host_event("host_kernel_module", "root", "kernel module other loaded (unsigned)")).size(),
              1u);
}
