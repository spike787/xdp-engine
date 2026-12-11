CLANG ?= clang
CXX   ?= g++

# Ubuntu keeps architecture-specific headers (asm/types.h) in a multiarch directory.
ARCH_INC := $(firstword $(wildcard /usr/include/$(shell uname -m)-linux-gnu))

# Stage 1 flags: -O2 is REQUIRED (the verifier rejects unoptimized code with function calls),
# -g emits debug info from which BTF is generated, -target bpf selects the BPF backend.
BPF_CFLAGS := -g -O2 -Wall -target bpf
ifneq ($(ARCH_INC),)
BPF_CFLAGS += -I$(ARCH_INC)
endif

# libinjection (third_party/libinjection, BSD): SQLi/XSS detection.
LIBINJ_DIR := third_party/libinjection
LIBINJ_SRC := $(LIBINJ_DIR)/libinjection_sqli.c $(LIBINJ_DIR)/libinjection_xss.c $(LIBINJ_DIR)/libinjection_html5.c
LIBINJ := $(LIBINJ_DIR)/libinjection.a
DETECT_LIBS := $(LIBINJ) -lre2

$(LIBINJ): $(LIBINJ_SRC) $(wildcard $(LIBINJ_DIR)/*.h)
	cd $(LIBINJ_DIR) && for f in libinjection_sqli libinjection_xss libinjection_html5; do gcc -O2 -fPIC -c $$f.c -o $$f.o || exit 1; done && ar rcs libinjection.a libinjection_sqli.o libinjection_xss.o libinjection_html5.o

all: xdp_prog.bpf.o engine engine-cli local-api bouncer-xdp bouncer-nft bouncer-proxy bench replay-cli

# Stage 1: C -> BPF bytecode inside an ELF object
xdp_prog.bpf.o: xdp_prog.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# Stage 2: C++20 -> native executable, linked against libbpf and yaml-cpp
engine: engine.cpp rule_engine.cpp rule_engine.h storage.cpp storage.h playbook_runner.cpp playbook_runner.h ban_guard.h notifier.cpp notifier.h http_detector.cpp http_detector.h http_classifier.h http_request.h http_events.h dns_events.h surge_detector.h common.h log_parser.h capdrop.h $(LIBINJ)
	$(CXX) -std=c++20 -O2 -Wall -Wextra -pthread engine.cpp rule_engine.cpp storage.cpp playbook_runner.cpp notifier.cpp http_detector.cpp -o $@ -lbpf -lelf -lz -lyaml-cpp -lsqlite3 -lcurl $(DETECT_LIBS)

engine-cli: engine-cli.cpp
	$(CXX) -O2 -Wall -Wextra engine-cli.cpp -o $@

# bouncer-xdp (ADR-0002): the enforcement component. Loads xdp_prog.bpf.c,
# attaches it, pins the maps, and polls Local API's /decisions to keep
# blocked_ips in sync. Needs libbpf (attach/pin) and libcurl (poll), not
# yaml-cpp/sqlite3 - it has no rule engine or storage of its own.
bouncer-xdp: bouncer_xdp.cpp bouncer_diff.h common.h capdrop.h
	$(CXX) -std=c++20 -O2 -Wall -Wextra -pthread bouncer_xdp.cpp -o $@ -lbpf -lelf -lz -lcurl

# bouncer-nft (ADR-0004): the second Remediation Component. Enforces the
# same /decisions feed as bouncer-xdp but via an nftables set, so it works
# on hosts without a BPF/XDP-capable NIC or kernel. Needs libcurl (poll)
# but no libbpf/sqlite3/yaml-cpp - no rule engine or BPF maps of its own.
# The actual enforcement is the `nft` binary, invoked as a subprocess
# (see bouncer_nft.cpp) rather than linked against libnftables.
bouncer-nft: bouncer_nft.cpp nft_bouncer_core.h bouncer_diff.h capdrop.h
	$(CXX) -std=c++20 -O2 -Wall -Wextra -pthread bouncer_nft.cpp -o $@ -lcurl

# bouncer-proxy (ADR-0010): the third Remediation Component. Enforces the
# same /decisions feed as bouncer-xdp/bouncer-nft but as an HTTP reverse
# proxy in front of one backend, blocking at the application layer - the
# answer to traffic XDP/nftables can't see at all (TLS-terminated app
# traffic, a host with no kernel-level enforcement capability). Needs
# libcurl (poll) and cpp-httplib (both the listening server and the
# client used to forward to the backend); no libbpf/sqlite3/yaml-cpp.
bouncer-proxy: bouncer_proxy.cpp proxy_bouncer_core.h bouncer_diff.h capdrop.h utils.h
	$(CXX) -std=c++20 -O2 -Wall -Wextra -pthread bouncer_proxy.cpp -o $@ -lcurl $(HTTPLIB_FLAGS)

bench: tools/bench_flood.c
	gcc -O3 -Wall -Wextra tools/bench_flood.c -o tools/bench_flood -pthread

# replay-cli (ROADMAP.md phase 2): feeds a captured log file through a
# parsers/s01-parse/*.yaml + rules.yaml and reports what would have fired.
# No BPF/root/kernel dependency at all - just yaml-cpp (RuleEngine,
# LogParser) and nlohmann json (--format json, Alert::to_json).
replay-cli: tools/replay_cli.cpp replay_core.h http_classifier.h http_request.h http_events.h dns_events.h log_parser.h rule_engine.h rule_engine.cpp $(LIBINJ)
	$(CXX) -std=c++20 -O2 -Wall -Wextra tools/replay_cli.cpp rule_engine.cpp -o tools/$@ -lyaml-cpp $(DETECT_LIBS)

# Local API: the shared control plane (ROADMAP.md phase 1). No BPF/libcurl
# dependency — it only needs the storage layer and an HTTP server.
HTTPLIB_FLAGS := $(shell pkg-config --cflags --libs cpp-httplib 2>/dev/null)
local-api: local_api.cpp storage.cpp storage.h prometheus_metrics.h utils.h
	$(CXX) -std=c++20 -O2 -Wall -Wextra -pthread local_api.cpp storage.cpp -o $@ -lsqlite3 $(HTTPLIB_FLAGS)

clean:
	rm -f $(LIBINJ_DIR)/*.o $(LIBINJ)
	rm -f xdp_prog.bpf.o engine engine-cli local-api bouncer-xdp bouncer-nft bouncer-proxy tools/bench_flood tools/replay-cli tools/fuzz-url-decode tools/fuzz-sanitize-utf8 tools/fuzz-log-parser tools/xdp-prog-test

# Stage 3: Unit Tests
test: tests/test_logic.cpp tests/test_storage.cpp tests/test_bouncer_diff.cpp tests/test_log_parser.cpp tests/test_http_classifier.cpp tests/test_replay_core.cpp tests/test_nft_bouncer_core.cpp tests/test_prometheus_metrics.cpp tests/test_privdrop.cpp tests/test_capdrop.cpp tests/test_proxy_bouncer_core.cpp tests/test_ban_guard.cpp tests/test_ssh_parser.cpp tests/test_playbook_runner.cpp tests/test_phase_b.cpp tests/test_tailing.cpp tests/test_config_check.cpp tests/test_logger.cpp tests/test_http_detection.cpp rule_engine.cpp http_detector.cpp storage.cpp playbook_runner.cpp $(LIBINJ)
	$(CXX) -std=c++20 -O2 -Wall -Wextra -pthread $(filter %.cpp,$^) -o test_logic -lgtest -lgtest_main -lyaml-cpp -lsqlite3 $(DETECT_LIBS)
	./test_logic

# Stage 4: Sanitizer build
ASAN_FLAGS := -fsanitize=address,undefined -g -O1
engine_asan: engine.cpp rule_engine.cpp storage.cpp playbook_runner.cpp notifier.cpp http_detector.cpp $(LIBINJ)
	$(CXX) -std=c++20 $(ASAN_FLAGS) -Wall -Wextra -pthread $(filter %.cpp,$^) -o $@ -lbpf -lelf -lz -lyaml-cpp -lsqlite3 -lcurl $(DETECT_LIBS)

asan: engine_asan

# Stage 5: Parser fuzzing (ROADMAP.md phase 3, ADR-0007). Needs clang's
# libFuzzer+ASan+UBSan runtime - already present if you installed clang
# for Stage 1, but Ubuntu/Debian split it into a separate package the base
# `clang` package doesn't pull in (libclang-rt-<ver>-dev; Fedora's
# `compiler-rt` package bundles it already). Not part of `all`/`test` -
# these are developer/CI-triggered tools you run for a bounded time
# (-max_total_time=N), not binaries the project ships or a step that could
# hang a normal build.
CLANGXX ?= clang++
FUZZ_FLAGS := -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined

fuzz-url-decode: tools/fuzz_url_decode.cpp text_util.h
	$(CLANGXX) $(FUZZ_FLAGS) tools/fuzz_url_decode.cpp -o tools/$@

fuzz-sanitize-utf8: tools/fuzz_sanitize_utf8.cpp text_util.h
	$(CLANGXX) $(FUZZ_FLAGS) tools/fuzz_sanitize_utf8.cpp -o tools/$@

fuzz-log-parser: tools/fuzz_log_parser.cpp replay_core.h http_classifier.h http_request.h http_events.h dns_events.h log_parser.h rule_engine.h rule_engine.cpp $(LIBINJ)
	$(CLANGXX) $(FUZZ_FLAGS) tools/fuzz_log_parser.cpp rule_engine.cpp -o tools/$@ -lyaml-cpp $(DETECT_LIBS)

fuzz: fuzz-url-decode fuzz-sanitize-utf8 fuzz-log-parser

# Stage 6: xdp-prog-test (ROADMAP.md phase 3, ADR-0008 - IPv6 header
# parsing). Loads the real xdp_prog.bpf.o and runs synthetic packets
# through xdp_firewall via BPF_PROG_TEST_RUN (libbpf's
# bpf_prog_test_run_opts) - this is the kernel BPF selftests' own
# technique for unit-testing a BPF program's packet-parsing/classification
# logic without attaching it to a real interface. Needs CAP_BPF to load an
# XDP-type program at all (same as bouncer-xdp/engine ever need, see
# ADR-0006), so - like asan/fuzz - this is not part of `all`/`test`: run
# it explicitly, as root or with CAP_BPF.
xdp-prog-test: tools/xdp_prog_test.cpp xdp_prog.bpf.o
	$(CXX) -std=c++20 -O2 -Wall -Wextra -I. tools/xdp_prog_test.cpp -o tools/$@ -lbpf -lelf -lz
