CLANG   ?= clang
CXX     ?= g++
CLANGXX ?= clang++

# Everything `make` produces goes in build/.
B := build

# Sources, grouped by program (see README "Repository layout").
#   bpf/          the XDP program (kernel side)
#   src/common/   shared by several programs: addresses, privileges, storage
#   src/engine/   detection: parsers, rules, playbooks, BanGuard
#   src/api/      local-api
#   src/bouncers/ bouncer-xdp, bouncer-nft
#   src/cli/      engine-cli
INCLUDES := -I. -Isrc/common -Isrc/engine -Isrc/bouncers -Isrc/api
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -pthread $(INCLUDES)

# Ubuntu keeps architecture-specific headers (asm/types.h) in a multiarch directory.
ARCH_INC := $(firstword $(wildcard /usr/include/$(shell uname -m)-linux-gnu))

# -O2 is REQUIRED (the verifier rejects unoptimized code with function
# calls), -g emits debug info from which BTF is generated, -target bpf
# selects the BPF backend.
BPF_CFLAGS := -g -O2 -Wall -target bpf -Isrc/common
ifneq ($(ARCH_INC),)
BPF_CFLAGS += -I$(ARCH_INC)
endif

# libinjection (third_party/libinjection, BSD): SQLi/XSS detection.
LIBINJ_DIR := third_party/libinjection
LIBINJ_SRC := $(LIBINJ_DIR)/libinjection_sqli.c $(LIBINJ_DIR)/libinjection_xss.c $(LIBINJ_DIR)/libinjection_html5.c
LIBINJ := $(B)/libinjection.a
DETECT_LIBS := $(LIBINJ) -lre2

COMMON_H  := $(wildcard src/common/*.h)
ENGINE_H  := $(wildcard src/engine/*.h)
BOUNCER_H := $(wildcard src/bouncers/*.h)

# Engine sources other than main(); shared with the tests.
ENGINE_LIB_SRC := src/engine/rule_engine.cpp src/engine/playbook_runner.cpp \
                  src/engine/notifier.cpp src/engine/http_detector.cpp src/common/storage.cpp \
                  src/engine/options.cpp src/engine/preflight.cpp src/engine/host_info.cpp \
                  src/engine/xdp_maps.cpp src/engine/blocklist.cpp src/engine/event_sink.cpp \
                  src/engine/kernel_events.cpp src/engine/commands.cpp src/engine/control.cpp \
                  src/engine/check_config.cpp

HTTPLIB_FLAGS := $(shell pkg-config --cflags --libs cpp-httplib 2>/dev/null)

PROGRAMS := $(B)/xdp_prog.bpf.o $(B)/engine $(B)/engine-cli $(B)/local-api \
            $(B)/bouncer-xdp $(B)/bouncer-nft $(B)/bench_flood $(B)/replay-cli

.PHONY: all test test-asan test-tsan asan fuzz xdp-prog-test clean \
        engine engine-cli local-api bouncer-xdp bouncer-nft bench replay-cli \
        fuzz-url-decode fuzz-sanitize-utf8 fuzz-log-parser

all: $(PROGRAMS)

$(B):
	mkdir -p $(B)

$(LIBINJ): $(LIBINJ_SRC) $(wildcard $(LIBINJ_DIR)/*.h) | $(B)
	for f in libinjection_sqli libinjection_xss libinjection_html5; do \
	    gcc -O2 -fPIC -c $(LIBINJ_DIR)/$$f.c -o $(B)/$$f.o || exit 1; done
	ar rcs $@ $(B)/libinjection_sqli.o $(B)/libinjection_xss.o $(B)/libinjection_html5.o

# The XDP program: C -> BPF bytecode in an ELF object. bouncer-xdp loads it
# from its own folder.
$(B)/xdp_prog.bpf.o: bpf/xdp_prog.bpf.c src/common/common.h | $(B)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(B)/engine: src/engine/main.cpp $(ENGINE_LIB_SRC) $(COMMON_H) $(ENGINE_H) $(LIBINJ) | $(B)
	$(CXX) $(CXXFLAGS) src/engine/main.cpp $(ENGINE_LIB_SRC) -o $@ -lbpf -lelf -lz -lyaml-cpp -lsqlite3 -lcurl -lcrypto $(DETECT_LIBS)

$(B)/engine-cli: src/cli/engine-cli.cpp | $(B)
	$(CXX) -O2 -Wall -Wextra $< -o $@

# Local API: reads the engine's database and serves it over HTTP.
$(B)/local-api: src/api/local_api.cpp src/api/dashboard_api.cpp src/api/dashboard_api.h src/common/storage.cpp $(COMMON_H) | $(B)
	$(CXX) $(CXXFLAGS) src/api/local_api.cpp src/api/dashboard_api.cpp src/common/storage.cpp -o $@ -lsqlite3 $(HTTPLIB_FLAGS)

# bouncer-xdp (ADR-0002): loads and attaches the XDP program and keeps the
# kernel block list in step with Local API.
$(B)/bouncer-xdp: src/bouncers/bouncer_xdp.cpp $(BOUNCER_H) $(COMMON_H) | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ -lbpf -lelf -lz -lcurl

# bouncer-nft (ADR-0004): the same job with nftables; runs the nft binary.
$(B)/bouncer-nft: src/bouncers/bouncer_nft.cpp $(BOUNCER_H) $(COMMON_H) | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ -lcurl

$(B)/bench_flood: tools/bench_flood.c | $(B)
	gcc -O3 -Wall -Wextra $< -o $@ -pthread

# replay-cli: feeds a captured log through a parser and rules.yaml and
# reports what would have fired. No BPF or root needed.
$(B)/replay-cli: tools/replay_cli.cpp src/engine/rule_engine.cpp $(COMMON_H) $(ENGINE_H) $(LIBINJ) | $(B)
	$(CXX) $(CXXFLAGS) tools/replay_cli.cpp src/engine/rule_engine.cpp -o $@ -lyaml-cpp $(DETECT_LIBS)

# Short names: `make engine` builds build/engine, and so on.
engine engine-cli local-api bouncer-xdp bouncer-nft replay-cli: %: $(B)/%
bench: $(B)/bench_flood

TEST_SRC := $(wildcard tests/test_*.cpp)
TEST_LIBS := -lgtest -lgtest_main -lyaml-cpp -lsqlite3 -lbpf -lelf -lz -lcurl -lcrypto $(DETECT_LIBS) $(HTTPLIB_FLAGS)
TEST_DEPS := $(TEST_SRC) tests/test_support.h $(ENGINE_LIB_SRC) src/api/dashboard_api.cpp src/api/dashboard_api.h $(COMMON_H) $(ENGINE_H) $(BOUNCER_H) $(LIBINJ)
TEST_BUILD_SRC := $(TEST_SRC) $(ENGINE_LIB_SRC) src/api/dashboard_api.cpp
# Tests run from the repository root (they read config/), wherever started.
TEST_DEFS := -DXDP_REPO_ROOT='"$(CURDIR)"'

# Unit tests. Run from the repository root: they read config/.
test: $(B)/test_logic
	./$(B)/test_logic

$(B)/test_logic: $(TEST_DEPS) | $(B)
	$(CXX) $(CXXFLAGS) $(TEST_DEFS) $(TEST_BUILD_SRC) -o $@ $(TEST_LIBS)

# Sanitizer build of the engine.
ASAN_FLAGS := -fsanitize=address,undefined -g -O1
asan: $(B)/engine_asan
$(B)/engine_asan: src/engine/main.cpp $(ENGINE_LIB_SRC) $(COMMON_H) $(ENGINE_H) $(LIBINJ) | $(B)
	$(CXX) -std=c++20 $(ASAN_FLAGS) -Wall -Wextra -pthread $(INCLUDES) src/engine/main.cpp $(ENGINE_LIB_SRC) -o $@ \
	    -lbpf -lelf -lz -lyaml-cpp -lsqlite3 -lcurl -lcrypto $(DETECT_LIBS)

# Unit tests built with sanitizers: ASan+UBSan (memory errors, undefined
# behaviour) and TSan (data races). Run from the repository root.
test-asan: $(B)/test_logic_asan
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./$(B)/test_logic_asan
$(B)/test_logic_asan: $(TEST_DEPS) | $(B)
	$(CXX) -std=c++20 $(ASAN_FLAGS) -fno-sanitize-recover=undefined -Wall -Wextra -pthread $(INCLUDES) $(TEST_DEFS) \
	    $(TEST_BUILD_SRC) -o $@ $(TEST_LIBS)

test-tsan: $(B)/test_logic_tsan
	TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 ./$(B)/test_logic_tsan
$(B)/test_logic_tsan: $(TEST_DEPS) | $(B)
	$(CXX) -std=c++20 -fsanitize=thread -g -O1 -Wall -Wextra -pthread $(INCLUDES) $(TEST_DEFS) \
	    $(TEST_BUILD_SRC) -o $@ $(TEST_LIBS)

# Parser fuzzing (ADR-0007). Needs clang's libFuzzer+ASan+UBSan runtime
# (Fedora: compiler-rt; Ubuntu/Debian: libclang-rt-<ver>-dev). Not part of
# `all`/`test`: run each for a bounded time (-max_total_time=N).
FUZZ_FLAGS := -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined $(INCLUDES)

fuzz-url-decode: $(B)/fuzz-url-decode
fuzz-sanitize-utf8: $(B)/fuzz-sanitize-utf8
fuzz-log-parser: $(B)/fuzz-log-parser
fuzz: fuzz-url-decode fuzz-sanitize-utf8 fuzz-log-parser

$(B)/fuzz-url-decode: tools/fuzz_url_decode.cpp $(COMMON_H) | $(B)
	$(CLANGXX) $(FUZZ_FLAGS) $< -o $@

$(B)/fuzz-sanitize-utf8: tools/fuzz_sanitize_utf8.cpp $(COMMON_H) | $(B)
	$(CLANGXX) $(FUZZ_FLAGS) $< -o $@

$(B)/fuzz-log-parser: tools/fuzz_log_parser.cpp src/engine/rule_engine.cpp $(COMMON_H) $(ENGINE_H) $(LIBINJ) | $(B)
	$(CLANGXX) $(FUZZ_FLAGS) tools/fuzz_log_parser.cpp src/engine/rule_engine.cpp -o $@ -lyaml-cpp $(DETECT_LIBS)

# xdp-prog-test (ADR-0008/0014): loads build/xdp_prog.bpf.o and runs
# synthetic packets through it with BPF_PROG_TEST_RUN. Needs CAP_BPF, so
# it isn't part of `all`/`test`: run `sudo ./build/xdp-prog-test`.
xdp-prog-test: $(B)/xdp-prog-test
$(B)/xdp-prog-test: tools/xdp_prog_test.cpp $(B)/xdp_prog.bpf.o $(COMMON_H) | $(B)
	$(CXX) $(CXXFLAGS) tools/xdp_prog_test.cpp -o $@ -lbpf -lelf -lz

clean:
	rm -rf $(B)
