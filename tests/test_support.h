// SPDX-License-Identifier: MIT
// test_support.h - shared by the unit tests.
#pragma once

#include <string>

// A path inside this test run's own temporary folder (made on first use,
// removed when the tests finish), so parallel runs never share files.
std::string tmp_path(const std::string& name);
