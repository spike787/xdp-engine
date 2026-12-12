// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/wait.h>

#include <fstream>

#include "../privdrop.h"

TEST(PrivDropTest, LookupRefusesRootAndUnknownUsers) {
    std::string err;
    EXPECT_FALSE(privdrop::lookup("root", err).has_value());
    EXPECT_NE(err.find("root"), std::string::npos);
    EXPECT_FALSE(privdrop::lookup("no-such-user-xdp-engine-test", err).has_value());
    EXPECT_NE(err.find("no such user"), std::string::npos);
}

TEST(PrivDropTest, LookupFindsAnOrdinaryUser) {
    std::string err;
    auto t = privdrop::lookup("nobody", err);
    if (!t) GTEST_SKIP() << "no 'nobody' user here: " << err;
    EXPECT_NE(t->uid, 0u);
    EXPECT_EQ(t->name, "nobody");
}

// Switching users needs root with CAP_SETUID/CAP_SETGID still held; the
// capdrop tests earlier in the same run shed those from this process.
bool can_switch_users() {
    const auto need = capdrop::mask_from_caps({CAP_SETUID, CAP_SETGID, CAP_CHOWN, CAP_DAC_READ_SEARCH});
    return geteuid() == 0 && (capdrop::current_effective_caps() & need) == need;
}

// Runs `body` in a child process (dropping privileges can't be undone, so
// never in the test runner itself). Returns the child's exit code.
template <typename F>
int in_child(F body) {
    pid_t pid = fork();
    if (pid == 0) _exit(body());
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 100;
}

TEST(PrivDropTest, DropIsPermanentAndKeepsOnlyTheNamedCapability) {
    if (!can_switch_users()) GTEST_SKIP() << "needs root with its capabilities";
    std::string err;
    auto t = privdrop::lookup("nobody", err);
    if (!t) GTEST_SKIP() << err;

    const std::string root_file = "/tmp/privdrop_test_" + std::to_string(getpid());
    std::ofstream(root_file) << "root's\n";
    chmod(root_file.c_str(), 0600);

    int rc = in_child([&] {
        if (!privdrop::drop_to(*t, {CAP_DAC_READ_SEARCH}).empty()) return 1;
        if (getuid() != t->uid || geteuid() != t->uid || getgid() != t->gid) return 2;
        if (setuid(0) == 0) return 3;
        if (capdrop::current_effective_caps() != capdrop::mask_from_caps({CAP_DAC_READ_SEARCH})) return 4;
        // Can read a root-only file, can't change it.
        int r = open(root_file.c_str(), O_RDONLY);
        if (r < 0) return 5;
        close(r);
        if (open(root_file.c_str(), O_WRONLY) >= 0) return 6;
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 7;
        return 0;
    });
    std::remove(root_file.c_str());
    EXPECT_EQ(rc, 0);
}

TEST(PrivDropTest, DropWithNothingKeptCannotReadRootFiles) {
    if (!can_switch_users()) GTEST_SKIP() << "needs root with its capabilities";
    std::string err;
    auto t = privdrop::lookup("nobody", err);
    if (!t) GTEST_SKIP() << err;
    const std::string root_file = "/tmp/privdrop_test2_" + std::to_string(getpid());
    std::ofstream(root_file) << "root's\n";
    chmod(root_file.c_str(), 0600);
    int rc = in_child([&] {
        if (!privdrop::drop_to(*t, {}).empty()) return 1;
        if (capdrop::current_effective_caps() != 0) return 2;
        if (open(root_file.c_str(), O_RDONLY) >= 0) return 3;
        return 0;
    });
    std::remove(root_file.c_str());
    EXPECT_EQ(rc, 0);
}

TEST(PrivDropTest, ChownTreeHandsOverAFolder) {
    if (!can_switch_users()) GTEST_SKIP() << "needs root with its capabilities";
    std::string err;
    auto t = privdrop::lookup("nobody", err);
    if (!t) GTEST_SKIP() << err;
    const std::string dir = "/tmp/privdrop_tree_" + std::to_string(getpid());
    std::filesystem::create_directories(dir + "/sub");
    std::ofstream(dir + "/sub/pos") << "1\n";
    EXPECT_EQ(privdrop::chown_tree(dir, *t), "");
    struct stat st{};
    ASSERT_EQ(stat((dir + "/sub/pos").c_str(), &st), 0);
    EXPECT_EQ(st.st_uid, t->uid);
    EXPECT_EQ(privdrop::chown_tree(dir + "/missing", *t), "");
    std::filesystem::remove_all(dir);
}
