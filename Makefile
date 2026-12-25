CLANG   ?= clang
CXX     ?= g++
CLANGXX ?= clang++

# Everything `make` produces goes in build/.
B := build

# Every source file is compiled once into build/obj/ (build/obj-asan/ and
# build/obj-tsan/ for the sanitizer builds), and the programs and tests
# link those objects. After an edit, only the files that changed (or that
# include a header that changed: see the .d files) are compiled again.
#
# Jobs run in parallel on every core unless you pass -j yourself, and if
# ccache is installed it remembers compiled files across `make clean`.
NPROC := $(shell nproc 2>/dev/null || echo 2)
ifeq ($(filter -j% j%,$(MAKEFLAGS)),)
MAKEFLAGS += -j$(NPROC)
endif
# Each job's output is printed in one piece when it ends, except for the
# demo, which prints as it goes and then waits for Enter.
ifeq ($(filter demo demo-stop,$(MAKECMDGOALS)),)
MAKEFLAGS += --output-sync=target
endif
CCACHE := $(shell command -v ccache 2>/dev/null)

# Sources, grouped by program (see README "Repository layout").
#   bpf/          the XDP program (kernel side)
#   src/common/   shared by several programs: addresses, privileges, storage
#   src/engine/   detection: parsers, rules, playbooks, BanGuard
#   src/api/      local-api and the dashboard's data
#   src/bouncers/ bouncer-xdp, bouncer-nft
#   src/cli/      engine-cli

# libbpf: the system's if it is 1.0 or newer, else the pinned copy in
# third_party/libbpf (a git submodule), built here and linked statically.
# `make LIBBPF=bundled` picks the copy anyway: the programs then don't
# depend on the distribution's libbpf (release builds do this).
LIBBPF ?= $(if $(shell pkg-config --atleast-version=1.0 libbpf 2>/dev/null && echo y),system,bundled)
ifeq ($(LIBBPF),bundled)
LIBBPF_DIR := $(B)/libbpf
LIBBPF_A := $(LIBBPF_DIR)/lib/libbpf.a
LIBBPF_CFLAGS := -I$(LIBBPF_DIR)/include
LIBBPF_LIBS := $(LIBBPF_A) -lelf -lz
else ifeq ($(LIBBPF),system)
LIBBPF_A :=
LIBBPF_CFLAGS :=
LIBBPF_LIBS := -lbpf -lelf -lz
else
$(error LIBBPF must be "system" or "bundled", not "$(LIBBPF)")
endif

INCLUDES := -I. -Isrc/common -Isrc/engine -Isrc/bouncers -Isrc/api
HTTPLIB_CFLAGS := $(shell pkg-config --cflags cpp-httplib 2>/dev/null)
HTTPLIB_LIBS := $(shell pkg-config --libs cpp-httplib 2>/dev/null)
# The version (VERSION): --version prints it, the packages carry it.
VERSION := $(shell cat VERSION 2>/dev/null || echo 0)
# Distribution packages pass their hardening flags in these two.
EXTRA_CXXFLAGS ?=
LDFLAGS ?=
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -pthread $(INCLUDES) $(LIBBPF_CFLAGS) $(HTTPLIB_CFLAGS) \
            $(EXTRA_CXXFLAGS) -DXDP_ENGINE_VERSION='"$(VERSION)"'
DEPFLAGS := -MMD -MP

# Ubuntu keeps architecture-specific headers (asm/types.h) in a multiarch directory.
ARCH_INC := $(firstword $(wildcard /usr/include/$(shell uname -m)-linux-gnu))

# -O2 is REQUIRED (the verifier rejects unoptimized code with function
# calls), -g emits debug info from which BTF is generated, -target bpf
# selects the BPF backend.
# -mcpu=v3: atomic fetch-add, exchange and compare-and-swap (kernel 5.12+)
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v3 -Isrc/common $(LIBBPF_CFLAGS)
ifneq ($(ARCH_INC),)
BPF_CFLAGS += -I$(ARCH_INC)
endif

# libinjection (third_party/libinjection, BSD): SQLi/XSS detection.
LIBINJ_DIR := third_party/libinjection
LIBINJ_SRC := $(LIBINJ_DIR)/libinjection_sqli.c $(LIBINJ_DIR)/libinjection_xss.c $(LIBINJ_DIR)/libinjection_html5.c
LIBINJ := $(B)/libinjection.a
DETECT_LIBS := $(LIBINJ) -lre2

# Engine sources other than main(); shared with the tests.
ENGINE_LIB_SRC := src/engine/rule_engine.cpp src/engine/playbook_runner.cpp \
                  src/engine/notifier.cpp src/engine/http_detector.cpp src/common/storage.cpp \
                  src/engine/options.cpp src/engine/preflight.cpp src/engine/host_info.cpp \
                  src/engine/xdp_maps.cpp src/engine/blocklist.cpp src/engine/event_sink.cpp \
                  src/engine/kernel_events.cpp src/engine/commands.cpp src/engine/control.cpp \
                  src/engine/check_config.cpp src/engine/conn_reset.cpp \
                  src/engine/inline_check.cpp
ENGINE_LIBS := $(LIBBPF_LIBS) -lyaml-cpp -lsqlite3 -lcurl -lcrypto $(DETECT_LIBS)

TEST_SRC := $(wildcard tests/test_*.cpp)
TEST_BUILD_SRC := $(TEST_SRC) $(ENGINE_LIB_SRC) src/api/dashboard_api.cpp
TEST_LIBS := -lgtest -lgtest_main $(ENGINE_LIBS) $(HTTPLIB_LIBS)
# Tests run from the repository root (they read config/), wherever started.
TEST_DEFS := -DXDP_REPO_ROOT='"$(CURDIR)"'

O  := $(B)/obj
OA := $(B)/obj-asan
OT := $(B)/obj-tsan
objs = $(patsubst %.cpp,$(1)/%.o,$(2))

ASAN_FLAGS := -fsanitize=address,undefined -g -O1
ASAN_CXXFLAGS := -std=c++20 $(ASAN_FLAGS) -fno-sanitize-recover=undefined -Wall -Wextra -pthread $(INCLUDES) $(LIBBPF_CFLAGS) $(HTTPLIB_CFLAGS)
TSAN_CXXFLAGS := -std=c++20 -fsanitize=thread -g -O1 -Wall -Wextra -pthread $(INCLUDES) $(LIBBPF_CFLAGS) $(HTTPLIB_CFLAGS)

PROGRAMS := $(B)/xdp_prog.bpf.o $(B)/engine $(B)/engine-cli $(B)/local-api \
            $(B)/bouncer-xdp $(B)/bouncer-nft $(B)/bench_flood $(B)/replay-cli

.PHONY: all test test-asan test-tsan asan fuzz xdp-prog-test clean demo demo-stop \
        engine engine-cli local-api bouncer-xdp bouncer-nft bench replay-cli \
        fuzz-url-decode fuzz-sanitize-utf8 fuzz-log-parser

all: $(PROGRAMS)

$(B):
	mkdir -p $(B)

# --- Compiling ------------------------------------------------------------
$(O)/%.o: %.cpp | $(LIBBPF_A)
	@mkdir -p $(@D)
	$(CCACHE) $(CXX) $(CXXFLAGS) $(DEPFLAGS) $(EXTRA_DEFS) -c $< -o $@
$(OA)/%.o: %.cpp | $(LIBBPF_A)
	@mkdir -p $(@D)
	$(CCACHE) $(CXX) $(ASAN_CXXFLAGS) $(DEPFLAGS) $(EXTRA_DEFS) -c $< -o $@
$(OT)/%.o: %.cpp | $(LIBBPF_A)
	@mkdir -p $(@D)
	$(CCACHE) $(CXX) $(TSAN_CXXFLAGS) $(DEPFLAGS) $(EXTRA_DEFS) -c $< -o $@
$(O)/%.o: %.c
	@mkdir -p $(@D)
	$(CCACHE) gcc -O2 -fPIC $(DEPFLAGS) -c $< -o $@

# The tests' own files know where the repository is.
$(O)/tests/%.o $(OA)/tests/%.o $(OT)/tests/%.o: EXTRA_DEFS := $(TEST_DEFS)
# --version is compiled into the engine from VERSION, so a new VERSION
# rebuilds it.
$(O)/src/engine/main.o $(OA)/src/engine/main.o $(OT)/src/engine/main.o: VERSION

$(LIBINJ): $(patsubst %.c,$(O)/%.o,$(LIBINJ_SRC)) | $(B)
	ar rcs $@ $^

# The pinned libbpf, built as a static library with its headers
# (LIBBPF=bundled). The submodule is fetched on first use.
$(B)/libbpf/lib/libbpf.a:
	@test -f third_party/libbpf/src/Makefile || git submodule update --init third_party/libbpf
	$(MAKE) -C third_party/libbpf/src BUILD_STATIC_ONLY=1 OBJDIR=$(CURDIR)/$(B)/libbpf/obj \
		DESTDIR=$(CURDIR)/$(B)/libbpf PREFIX= LIBSUBDIR=lib install

# The XDP program: C -> BPF bytecode in an ELF object. It only reads
# packet headers, whose layout every kernel shares, so it needs no CO-RE
# relocations; the same object loads on any kernel with the BPF features
# it uses (bpf_support.h checks them).
$(B)/xdp_prog.bpf.o: bpf/xdp_prog.bpf.c src/common/common.h | $(B) $(LIBBPF_A)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# The same object inside the programs that load it (bpf_program.h), so
# bouncer-xdp is one file and can't meet a mismatched .o.
$(O)/xdp_prog_embed.o: $(B)/xdp_prog.bpf.o
	@mkdir -p $(@D)
	printf '\t.section .rodata\n\t.balign 8\n\t.globl xdp_prog_bpf_start\nxdp_prog_bpf_start:\n\t.incbin "%s"\n\t.globl xdp_prog_bpf_end\nxdp_prog_bpf_end:\n\t.section .note.GNU-stack,"",@progbits\n' \
		'$(CURDIR)/$<' | $(CC) -x assembler -c - -o $@

# --- Programs ---------------------------------------------------------------
$(B)/engine: $(call objs,$(O),src/engine/main.cpp $(ENGINE_LIB_SRC)) $(LIBINJ)
	$(CXX) $(CXXFLAGS) $(filter %.o,$^) -o $@ $(LDFLAGS) $(ENGINE_LIBS)

$(B)/engine-cli: src/cli/engine-cli.cpp | $(B)
	$(CXX) -O2 -Wall -Wextra $< -o $@

# Local API: reads the engine's database and serves it (and the dashboard)
# over HTTP.
$(B)/local-api: $(call objs,$(O),src/api/local_api.cpp src/api/dashboard_api.cpp src/common/storage.cpp)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) -lsqlite3 $(HTTPLIB_LIBS)

# bouncer-xdp (ADR-0002): loads and attaches the XDP program and keeps the
# kernel block list in step with Local API.
$(B)/bouncer-xdp: $(O)/src/bouncers/bouncer_xdp.o $(O)/xdp_prog_embed.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) $(LIBBPF_LIBS) -lcurl -lyaml-cpp

# bouncer-nft (ADR-0004): the same job with nftables; runs the nft binary.
$(B)/bouncer-nft: $(O)/src/bouncers/bouncer_nft.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) -lcurl

$(B)/bench_flood: tools/bench_flood.c | $(B)
	gcc -O3 -Wall -Wextra $< -o $@ -pthread

# replay-cli: feeds a captured log through a parser and rules.yaml and
# reports what would have fired. No BPF or root needed.
$(B)/replay-cli: $(call objs,$(O),tools/replay_cli.cpp src/engine/rule_engine.cpp) $(LIBINJ)
	$(CXX) $(CXXFLAGS) $(filter %.o,$^) -o $@ $(LDFLAGS) -lyaml-cpp $(DETECT_LIBS)

# Short names: `make engine` builds build/engine, and so on.
engine engine-cli local-api bouncer-xdp bouncer-nft replay-cli: %: $(B)/%
bench: $(B)/bench_flood

# --- Tests ------------------------------------------------------------------
# Unit tests. Run from the repository root: they read config/.
test: $(B)/test_logic
	./$(B)/test_logic

$(B)/test_logic: $(call objs,$(O),$(TEST_BUILD_SRC)) $(LIBINJ)
	$(CXX) $(CXXFLAGS) $(filter %.o,$^) -o $@ $(LDFLAGS) $(TEST_LIBS)

# Sanitizer build of the engine.
asan: $(B)/engine_asan
$(B)/engine_asan: $(call objs,$(OA),src/engine/main.cpp $(ENGINE_LIB_SRC)) $(LIBINJ)
	$(CXX) $(ASAN_CXXFLAGS) $(filter %.o,$^) -o $@ $(ENGINE_LIBS)

# Unit tests built with sanitizers: ASan+UBSan (memory errors, undefined
# behaviour) and TSan (data races). Run from the repository root.
test-asan: $(B)/test_logic_asan
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./$(B)/test_logic_asan
$(B)/test_logic_asan: $(call objs,$(OA),$(TEST_BUILD_SRC)) $(LIBINJ)
	$(CXX) $(ASAN_CXXFLAGS) $(filter %.o,$^) -o $@ $(TEST_LIBS)

test-tsan: $(B)/test_logic_tsan
	TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 ./$(B)/test_logic_tsan
$(B)/test_logic_tsan: $(call objs,$(OT),$(TEST_BUILD_SRC)) $(LIBINJ)
	$(CXX) $(TSAN_CXXFLAGS) $(filter %.o,$^) -o $@ $(TEST_LIBS)

# --- Fuzzing (ADR-0007) ----------------------------------------------------
# Needs clang's libFuzzer+ASan+UBSan runtime (Fedora: compiler-rt;
# Ubuntu/Debian: libclang-rt-<ver>-dev). Not part of `all`/`test`: run each
# for a bounded time (-max_total_time=N).
FUZZ_FLAGS := -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined $(INCLUDES)
FUZZ_DEPS := $(wildcard src/common/*.h src/engine/*.h)

fuzz-url-decode: $(B)/fuzz-url-decode
fuzz-sanitize-utf8: $(B)/fuzz-sanitize-utf8
fuzz-log-parser: $(B)/fuzz-log-parser
fuzz: fuzz-url-decode fuzz-sanitize-utf8 fuzz-log-parser

$(B)/fuzz-url-decode: tools/fuzz_url_decode.cpp $(FUZZ_DEPS) | $(B)
	$(CLANGXX) $(FUZZ_FLAGS) $< -o $@

$(B)/fuzz-sanitize-utf8: tools/fuzz_sanitize_utf8.cpp $(FUZZ_DEPS) | $(B)
	$(CLANGXX) $(FUZZ_FLAGS) $< -o $@

$(B)/fuzz-log-parser: tools/fuzz_log_parser.cpp src/engine/rule_engine.cpp $(FUZZ_DEPS) $(LIBINJ) | $(B)
	$(CLANGXX) $(FUZZ_FLAGS) tools/fuzz_log_parser.cpp src/engine/rule_engine.cpp -o $@ -lyaml-cpp $(DETECT_LIBS)

# xdp-prog-test (ADR-0008/0014): loads build/xdp_prog.bpf.o and runs
# synthetic packets through it with BPF_PROG_TEST_RUN. Needs CAP_BPF, so
# it isn't part of `all`/`test`: run `sudo ./build/xdp-prog-test`.
# The whole stack and five attacks on a throwaway virtual network (build
# first as yourself, then: sudo make demo). See tools/demo.sh.
demo:
	./tools/demo.sh start
demo-stop:
	./tools/demo.sh stop

xdp-prog-test: $(B)/xdp-prog-test
$(B)/xdp-prog-test: $(O)/tools/xdp_prog_test.o $(O)/xdp_prog_embed.o
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) $(LIBBPF_LIBS)

clean:
	rm -rf $(B)

# Header dependencies recorded by -MMD while compiling.
-include $(shell find $(B) -name '*.d' 2>/dev/null)

# --- Installing -----------------------------------------------------------
# Copies the built programs and their files into DESTDIR (the packages; a
# fresh tree). install.sh uses it too, then does what only a live host
# needs: users, settings, services (deploy/postinstall.sh). Builds nothing:
# run `make` first, as yourself.
#   PREFIX   the programs and their files        /opt/xdp-engine
#   UNITDIR  systemd units                       /etc/systemd/system
#   BINDIR   engine-cli and xdp-engine commands  /usr/local/bin
#   CONFDIR  if set, the default settings too    (packages: /etc/xdp-engine)
DESTDIR ?=
PREFIX ?= /opt/xdp-engine
UNITDIR ?= /etc/systemd/system
BINDIR ?= /usr/local/bin
CONFDIR ?=
INSTALL_PROGRAMS := engine engine-cli local-api bouncer-xdp bouncer-nft

.PHONY: install
install:
	@for p in $(INSTALL_PROGRAMS); do test -x $(B)/$$p || { echo "build/$$p is missing: run make first" >&2; exit 1; }; done
	install -d -m 0755 $(DESTDIR)$(PREFIX) $(DESTDIR)$(PREFIX)/nginx $(DESTDIR)$(PREFIX)/selinux \
		$(DESTDIR)$(PREFIX)/dashboard/fonts $(DESTDIR)$(UNITDIR) $(DESTDIR)$(BINDIR)
	install -m 0755 $(addprefix $(B)/,$(INSTALL_PROGRAMS)) $(DESTDIR)$(PREFIX)/
	install -m 0755 deploy/xdp-engine $(DESTDIR)$(PREFIX)/xdp-engine
	install -m 0755 deploy/postinstall.sh $(DESTDIR)$(PREFIX)/postinstall
	install -m 0755 deploy/preremove.sh $(DESTDIR)$(PREFIX)/preremove
	install -m 0644 deploy/xdp-engine.env $(DESTDIR)$(PREFIX)/xdp-engine.env.template
	install -m 0644 VERSION $(DESTDIR)$(PREFIX)/VERSION
	install -m 0644 deploy/logrotate/xdp-engine $(DESTDIR)$(PREFIX)/logrotate.conf
	install -d $(DESTDIR)$(PREFIX)/grafana/provisioning/datasources $(DESTDIR)$(PREFIX)/grafana/provisioning/dashboards
	install -m 0644 deploy/grafana/xdp-engine.json deploy/grafana/prometheus.yml $(DESTDIR)$(PREFIX)/grafana/
	install -m 0644 deploy/grafana/provisioning/datasources/xdp-engine.yaml $(DESTDIR)$(PREFIX)/grafana/provisioning/datasources/
	install -m 0644 deploy/grafana/provisioning/dashboards/xdp-engine.yaml $(DESTDIR)$(PREFIX)/grafana/provisioning/dashboards/
	install -m 0644 deploy/nginx/xdp-engine.conf $(DESTDIR)$(PREFIX)/nginx/
	install -m 0644 deploy/selinux/xdp_engine_nginx.cil $(DESTDIR)$(PREFIX)/selinux/
	find dashboard -maxdepth 1 -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' \) \
		-exec install -m 0644 {} $(DESTDIR)$(PREFIX)/dashboard/ \;
	install -m 0644 dashboard/fonts/*.woff2 dashboard/fonts/*.txt $(DESTDIR)$(PREFIX)/dashboard/fonts/
	cd config && find . -type f \( -name '*.yaml' -o -name '*.yml' \) \
		-exec install -D -m 0644 {} $(DESTDIR)$(PREFIX)/config/{} \;
	# The web checks' word lists (web_data.h): the program's, replaced on
	# upgrade; a file of the same name in /etc/xdp-engine/data/ wins.
	rm -rf $(DESTDIR)$(PREFIX)/data
	cd config/data && find . -type f -exec install -D -m 0644 {} $(DESTDIR)$(PREFIX)/data/{} \;
	install -m 0644 deploy/systemd/*.service $(DESTDIR)$(UNITDIR)/
	ln -sf $(PREFIX)/engine-cli $(DESTDIR)$(BINDIR)/engine-cli
	ln -sf $(PREFIX)/xdp-engine $(DESTDIR)$(BINDIR)/xdp-engine
	if [ -n "$(CONFDIR)" ]; then \
		cd config && find . -type f \( -name '*.yaml' -o -name '*.yml' \) \
			-exec install -D -m 0644 {} $(DESTDIR)$(CONFDIR)/{} \; ; \
	fi
