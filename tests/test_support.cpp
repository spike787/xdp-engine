// SPDX-License-Identifier: MIT
// Test-run setup: work from the repository root (tests read config/) and
// keep scratch files in a private temporary folder.
#include "test_support.h"

#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <stdexcept>

namespace {

#ifdef XDP_REPO_ROOT
// Before main(): every test sees config/ whatever folder the binary was
// started from.
const bool g_in_repo_root = chdir(XDP_REPO_ROOT) == 0;
#endif

std::string& run_dir() {
    static std::string dir = [] {
        const char* base = std::getenv("TMPDIR");
        std::string tmpl = std::string(base && *base ? base : "/tmp") + "/xdp-engine-tests.XXXXXX";
        if (!mkdtemp(tmpl.data())) throw std::runtime_error("mkdtemp failed for " + tmpl);
        return tmpl;
    }();
    return dir;
}

// Removes the folder after the last test. Only the parent process runs
// this, so tests that fork can't delete it under the others.
class TmpCleanup : public ::testing::Environment {
public:
    void TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(run_dir(), ec);
    }
};
[[maybe_unused]] auto* const g_cleanup = ::testing::AddGlobalTestEnvironment(new TmpCleanup);

}  // namespace

std::string tmp_path(const std::string& name) { return run_dir() + "/" + name; }
