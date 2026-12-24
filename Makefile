# Ghoti.io HTTP Server.
#
# The test-executable rules take the static archive as a normal prerequisite,
# because the recipe links it, and the shared library as an order-only one,
# because check-symbols wants it and the tests do not link it.

SUITE := ghoti.io
PROJECT := http-server

# The libraries this one depends on.  Each is found by pkg-config and is a hard
# error when it is not.  A library is listed only once this one uses a symbol
# from it, so the list grows with the code: the commit that first calls into a
# library adds it here, to EDGES_ALLOWED and to the suite manifest together.
# certificate - matching a request's authority against the certificate served;
# tls - TLS configuration and what a connection negotiated; http - the
# HTTP/1.1, HTTP/2 and WebSocket codecs; net - listening, connections,
# deadlines, TLS endpoints and the memory budget; certificate-fetch - the
# revocation evidence a client's certificate names.
DEPS := cutil certificate tls http net certificate-fetch

# The Ghoti libraries this one may include or link (check-edges): exactly DEPS,
# so an edge is allowed only once the suite manifest declares it.
EDGES_ALLOWED := cutil|certificate|tls|http|net|certificate-fetch

BUILD ?= release
# The build as given (release or debug), before the platform is prefixed to it
# below; check-defects passes it to its nested makes.
BUILD_TYPE := $(BUILD)
MAJOR_VERSION := 0
MINOR_VERSION := 0.0
VERSION_MINOR_ONLY := $(word 1,$(subst ., ,$(MINOR_VERSION)))
VERSION_PATCH_ONLY := $(or $(word 2,$(subst ., ,$(MINOR_VERSION))),0)
VERSION := $(MAJOR_VERSION).$(MINOR_VERSION)

# Names this build everywhere: the .pc file, the install directory, the soname
# and the symbol token. Defaults to the major version. Override for a build
# that wants its own identity: make BRANCH=-dev
BRANCH ?= -$(MAJOR_VERSION)

ifeq ($(BRANCH),-$(MAJOR_VERSION))
VERSION_STRING := $(VERSION)
else
VERSION_STRING := $(VERSION)$(BRANCH)
endif

# override: BRANCH may have come from the command line, and a command-line
# variable otherwise beats a plain assignment. Without it, `make BRANCH=-dev
# BUILD=debug` produced a debug build carrying the release token.
ifeq ($(BUILD),debug)
    override BRANCH := $(BRANCH)-debug
    override VERSION_STRING := $(VERSION_STRING)-debug
endif

# Decided here, before the platform rewrite below. `BUILD := linux/$(BUILD)`
# is a plain assignment, so a command-line BUILD=debug stays "debug" and an
# environment BUILD=debug becomes "linux/debug". Testing it up here is true
# in both cases. Release is -O2 because that is what ships.
ifeq ($(BUILD),debug)
OPT_CFLAGS := -O0
else
OPT_CFLAGS := -O2
endif

# The shared object records only the libraries it uses a symbol from.
# pkg-config --libs of a dependency lists that dependency's own dependencies
# too, and without this they would all appear in NEEDED.
ifeq ($(shell uname -s),Linux)
AS_NEEDED := -Wl,--as-needed
else
AS_NEEDED :=
endif

BASE_NAME := lib$(SUITE)-$(PROJECT)$(BRANCH).so
LIBVER_SYMBOL := $(shell echo "ghotiio_$(PROJECT)$(BRANCH)" | sed 's/[.-]/_/g')
BASE_NAME_PREFIX := lib$(SUITE)-$(PROJECT)$(BRANCH)
SO_NAME := $(BASE_NAME).$(MAJOR_VERSION)
STATIC_TARGET := $(BASE_NAME_PREFIX).a
ENV_VARS :=

# Do not assign PKG_CONFIG_PATH. Make exports an inherited variable with
# whatever value the makefile last gave it, so overwriting it handed every
# sub-make a different path from the parent's.
PKG_CONFIG_PATH_ENV := $(PKG_CONFIG_PATH)

UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S), Linux)
	OS_NAME := Linux
	LIB_EXTENSION := so
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG := -Wl,-soname,$(SO_NAME)
	TARGET := $(SO_NAME).$(MINOR_VERSION)
	EXE_EXTENSION :=
	PC_INSTALL_PATH := /usr/local/share/pkgconfig
	INCLUDE_INSTALL_PATH := /usr/local/include
	LIB_INSTALL_PATH := /usr/local/lib
	PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
	override BUILD := linux/$(BUILD)

else ifeq ($(UNAME_S), Darwin)
	OS_NAME := Mac
	LIB_EXTENSION := dylib
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG := -Wl,-install_name,$(BASE_NAME_PREFIX).dylib
	TARGET := $(BASE_NAME_PREFIX).dylib
	EXE_EXTENSION :=
	PC_INSTALL_PATH := /usr/local/share/pkgconfig
	INCLUDE_INSTALL_PATH := /usr/local/include
	LIB_INSTALL_PATH := /usr/local/lib
	PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
	override BUILD := mac/$(BUILD)

# TODO(windows): the MINGW64 branch has been run only cross-compiled, with its
# tests under Wine; the MINGW32 branch has never been run, and neither has run
# on a Windows machine.
else ifeq ($(findstring MINGW32_NT,$(UNAME_S)),MINGW32_NT)
	OS_NAME := Windows
	LIB_EXTENSION := dll
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG = -Wl,--out-implib,$(APP_DIR)/$(BASE_NAME_PREFIX).dll.a
	TARGET := $(BASE_NAME_PREFIX).dll
	EXE_EXTENSION := .exe
	PC_INSTALL_PATH := /mingw32/lib/pkgconfig
	INCLUDE_INSTALL_PATH := /mingw32/include
	LIB_INSTALL_PATH := /mingw32/lib
	BIN_INSTALL_PATH := /mingw32/bin
	PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
	PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
	override BUILD := win32/$(BUILD)

else ifeq ($(findstring MINGW64_NT,$(UNAME_S)),MINGW64_NT)
	OS_NAME := Windows
	LIB_EXTENSION := dll
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG = -Wl,--out-implib,$(APP_DIR)/$(BASE_NAME_PREFIX).dll.a
	TARGET := $(BASE_NAME_PREFIX).dll
	EXE_EXTENSION := .exe
	PC_INSTALL_PATH := /mingw64/lib/pkgconfig
	INCLUDE_INSTALL_PATH := /mingw64/include
	LIB_INSTALL_PATH := /mingw64/lib
	BIN_INSTALL_PATH := /mingw64/bin
	PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
	PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
	override BUILD := win64/$(BUILD)

else
    $(error Unsupported OS: $(UNAME_S))
endif

ifdef PREFIX
INCLUDE_INSTALL_PATH := $(PREFIX)/include
LIB_INSTALL_PATH := $(PREFIX)/lib
BIN_INSTALL_PATH := $(PREFIX)/bin
PC_INSTALL_PATH := $(PREFIX)/share/pkgconfig
ifeq ($(OS_NAME), Windows)
PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
else
PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
endif
LDCONF_INSTALL_PATH :=
endif

PKG_CONFIG_LOOKUP_PATH := $(if $(PKG_CONFIG_PATH_ENV),$(PKG_CONFIG_PATH_ENV):)$(PC_INSTALL_PATH)

CXX := g++
CXXFLAGS := -pedantic-errors -Wall -Wextra -Werror -Wno-error=unused-function -Wfatal-errors -std=c++20 -O1 -g $(EXTRA_CXXFLAGS)
CC := cc
# -Wstrict-aliasing=1 and -fstrict-aliasing, named rather than inherited.
# -Wall sets the aliasing warning to level 3, which is silent on the probe
# check-aliasing compiles. An explicit level beats -Wall from either side.
# -fstrict-aliasing is off below -O2 unless named, so a debug or coverage
# tree would otherwise have the warning armed and the assumption off.
# The probe is a pointer parameter stored through a second variable: that
# shape is reported at level 1 and silent at 0, 2, and 3. Do not simplify it
# to `*(int *)&local`, which fires at every level from 1 up and certifies
# nothing. check-aliasing is the measurement.
#
# Hardening: a stack protector, probes that keep a large frame from stepping
# over the guard page, landing pads for indirect branches, and the C library's
# checked calls. Each is probed, because a compiler does not have what its
# target does not (-fcf-protection outside x86). check-harden judges what came
# of it.
BASE_CFLAGS := -pedantic-errors -Wall -Wextra -Werror -Wfloat-conversion -fstrict-aliasing -Wstrict-aliasing=1 -Wno-error=unused-function -Wfatal-errors -std=c17 $(OPT_CFLAGS) -g
# ghsrv_flag_ok answers with the flags it was given if this compiler takes them, and
# with nothing if not. It asks the way the library is compiled, because an
# easier question gets a yes that the build then takes back:
#   - with the library's own flags, -Werror among them. Clang takes
#     -fstack-clash-protection for macOS and Windows with only a warning that it
#     did nothing, and that warning would stop the build at its first object;
#   - on a source that includes a C library header. Only those read
#     _FORTIFY_SOURCE, and glibc warns of level 3 under a compiler older than
#     GCC 12, where the answer has to be no for level 2 to be asked about.
# --coverage is left out, since it would write its notes file beside /dev/null.
# The source shows its array to another function, or clang does without it.
# \043 is a number sign: make versions differ on how one is quoted here.
HARDEN_PROBE_CFLAGS := $(BASE_CFLAGS) $(filter-out --coverage -fprofile%,$(EXTRA_CFLAGS))
HARDEN_PROBE_SOURCE := \043include <string.h>\n\
void ghsrv_harden_seen(char * copy);\n\
void ghsrv_harden_probe(char * into, const char * from, size_t n);\n\
void ghsrv_harden_probe(char * into, const char * from, size_t n) {\n\
  char copy[1 << 18];\n  memcpy(copy, from, n);\n  ghsrv_harden_seen(copy);\n\
  memcpy(into, copy, n);\n}\n
ghsrv_flag_ok = $(shell printf '$(HARDEN_PROBE_SOURCE)' | \
	$(CC) $(HARDEN_PROBE_CFLAGS) $(1) -x c -c -o /dev/null - >/dev/null 2>&1 && printf '%s' '$(1)')
HARDEN_CFLAGS := $(call ghsrv_flag_ok,-fstack-protector-strong) \
	$(call ghsrv_flag_ok,-fstack-clash-protection) \
	$(call ghsrv_flag_ok,-fcf-protection=full)
# _FORTIFY_SOURCE does nothing at -O0, whatever asked for that (a debug build,
# coverage), and some C libraries warn of it there. A sanitizer checks the C
# library's calls itself, and knows them by their ordinary names.
ifneq ($(lastword $(filter -O%,$(HARDEN_PROBE_CFLAGS))),-O0)
ifeq ($(filter -fsanitize=%,$(HARDEN_PROBE_CFLAGS)),)
HARDEN_CFLAGS += $(or \
	$(call ghsrv_flag_ok,-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3), \
	$(call ghsrv_flag_ok,-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2))
endif
endif

CFLAGS := $(BASE_CFLAGS) $(HARDEN_CFLAGS) $(EXTRA_CFLAGS)
ifeq ($(OS_NAME), Windows)
CFLAGS += -DGHSRV_STATIC
CXXFLAGS += -DGHSRV_STATIC
# winsock2.h is an error after windows.h, which cutil's headers include, and
# the tests' own sockets need it: so it comes before everything in every test.
CXXFLAGS += -include winsock2.h
endif
LIB_CFLAGS := $(CFLAGS) -fvisibility=hidden -DGHSRV_BUILD $(EXTRA_CFLAGS)
LDFLAGS := -L /usr/lib -lstdc++ -lm $(EXTRA_LDFLAGS)
ifeq ($(OS_NAME), Linux)
# Every call into another library is bound at load, and the table of them is
# read-only from then on. Bound late, a call's first use runs the dynamic
# linker, which saves the vector registers on the stack, and octets that a copy
# left in them would stay there. Windows binds a DLL's imports at load as it is.
HARDEN_LDFLAGS := -Wl,-z,relro,-z,now
LDFLAGS += $(HARDEN_LDFLAGS)
endif
ifdef PREFIX
LDFLAGS += -Wl,-rpath,$(LIB_INSTALL_PATH)/$(SUITE)
ifeq ($(OS_NAME), Windows)
export PATH := $(BIN_INSTALL_PATH):$(PATH)
endif
endif

BUILD_DIR := ./build/$(BUILD)
OBJ_DIR := $(BUILD_DIR)/objects
FLAGS_STAMP := $(OBJ_DIR)/.flags
GEN_DIR := $(BUILD_DIR)/generated
APP_DIR := $(BUILD_DIR)/apps

ifeq ($(UNAME_S), Linux)
	LIB_CFLAGS += -fPIC
endif

INCLUDE := -I include/ -I $(GEN_DIR)/

# libver-gen writes the generated header, which needs no dependency.
DEPLESS_GOALS := docs docs-pdf clean fuzz-clean cloc help libver-gen
ifeq ($(filter-out $(DEPLESS_GOALS),$(or $(MAKECMDGOALS),all)),)
SKIP_DEP_CHECK := 1
endif

# The names carry $(BRANCH). ghoti.io-cutil never matches the installed file.
DEP_PCS := $(foreach d,$(DEPS),ghoti.io-$(d)$(BRANCH))
$(foreach pc,$(DEP_PCS),$(if $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --exists $(pc) 2>/dev/null && echo yes),,$(if $(SKIP_DEP_CHECK),,$(error $(pc) was not found by pkg-config. Build and install the suite's libraries in dependency order into a local prefix (the suite repository's install.sh does it), then pass the same PREFIX here - or point PKG_CONFIG_PATH at the directory holding its .pc file. There is deliberately no sibling-checkout fallback.))))
DEP_CFLAGS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --cflags $(DEP_PCS) 2>/dev/null)
DEP_LIBS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs $(DEP_PCS) 2>/dev/null)
ifeq ($(OS_NAME), Windows)
# Winsock, after everything that calls it: the tests' clients use it directly.
DEP_LIBS += -lws2_32
endif
INCLUDE += $(DEP_CFLAGS)

SOURCES := $(shell find src -type f -name '*.c')
LIBOBJECTS := $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SOURCES))

TESTFLAGS := `PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs --cflags gtest`

# The fuzz harnesses: fuzz_core drives the settings and the engine's creation,
# fuzz_h1_engine and fuzz_h2_engine drive the two server engines with a peer's
# bytes, time and an application's calls, checking their promises after every
# step, and fuzz_forwarded reads what a gateway may write. `make fuzz`
# is a campaign, not a gate: it needs clang. `fuzz-replay`, which feeds the
# committed corpus through each harness built with the ordinary compiler, is
# the gate. Each harness has a corpus of its own under tests/fuzz/corpus.
#
# coverage clears this: --coverage links the gcov runtime, whose mangle_path
# check-symbols is right to reject in a shipping library.
# check-specs needs the pinned texts, which tools/specs/fetch.sh fetches once,
# and fails without them.
TEST_GATES ?= check-symbols check-aliasing check-stamps check-harden check-counters check-edges examples check-sanitizer-build \
	check-specs fuzz-replay check-fuzz-ub check-gate-tools check-defects-selftest check-defects check-lifetime-anchors check-bench \
	check-interop-runner check-interop-pins check-interop-differences check-interop-peers
# Gates of that list to leave out of one run (SKIP_GATES=check-defects).
SKIP_GATES ?=

# Valgrind runs one thread at a time. --fair-sched gives each its turn; without
# it a thread that takes a lock again and again can keep the others from it.
VALGRIND_FLAGS := --leak-check=full --show-leak-kinds=definite,indirect,possible --track-origins=yes --error-exitcode=1 --fair-sched=yes

TEST_HELPER_SRC := $(wildcard tests/test_helpers.cpp)
TEST_HELPER_OBJ := $(patsubst tests/%.cpp,$(OBJ_DIR)/tests/%.o,$(TEST_HELPER_SRC))

# The archive, not the shared library: a static link resolves hidden symbols.
# --whole-archive because a constructor-registered object would otherwise be
# dropped. The archive is a normal prerequisite of every test, so a clean
# tree builds it; the .so is order-only because check-symbols wants it and
# the tests do not link it.
SELF_LIBRARY := -Wl,--whole-archive $(APP_DIR)/$(STATIC_TARGET) -Wl,--no-whole-archive $(DEP_LIBS)

ifeq ($(OS_NAME), Windows)
TEST_LDFLAGS := -Wl,--wrap=__mingw_fprintf
else
TEST_LDFLAGS :=
endif

TEST_PAIRS := $(shell find tests -type f -name 'test_*.cpp' 2>/dev/null | sort | grep -v test_helpers | while read f; do \
	echo "$$f|$$(basename "$$f" .cpp | sed 's/test_/test/; s/^test\([a-z]\)/test\U\1/')"; done)
TEST_SOURCES := $(foreach pair,$(TEST_PAIRS),$(word 1,$(subst |, ,$(pair))))
TEST_NAMES := $(foreach pair,$(TEST_PAIRS),$(word 2,$(subst |, ,$(pair))))
TEST_EXECUTABLES := $(addprefix $(APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TEST_NAMES)))

# The gates that run the tests under an instrument run each program at once
# with others and through to the end, with tools/run-tests.py. TEST_ONLY names
# the programs to run (all when empty), TEST_FILTER is a --gtest_filter for
# them, TEST_JOBS bounds how many run together (0: one for each processor) and
# TEST_TIMEOUT is the seconds one program may take.
TEST_ONLY ?=
TEST_FILTER ?=
TEST_JOBS ?= 0
TEST_TIMEOUT ?= 1800
$(foreach t,$(TEST_ONLY),$(if $(filter $t,$(TEST_NAMES)),,$(error TEST_ONLY: there is no test program $t)))
chosen = $(if $(TEST_ONLY),$(filter $(addprefix %/,$(addsuffix $(EXE_EXTENSION),$(TEST_ONLY))),$1),$1)
RUN_TESTS = $(PYTHON) -B tools/run-tests.py --jobs $(TEST_JOBS) --timeout $(TEST_TIMEOUT) $(if $(TEST_FILTER),--filter '$(TEST_FILTER)')

EXAMPLE_SOURCES := $(shell find examples -type f -name '*.c' 2>/dev/null)
EXAMPLES := $(patsubst examples/%.c,$(APP_DIR)/examples/%$(EXE_EXTENSION),$(EXAMPLE_SOURCES))

all: $(APP_DIR)/$(TARGET) $(APP_DIR)/$(STATIC_TARGET) ## Build shared + static libraries

TEST_DEPFILES := $(foreach pair,$(TEST_PAIRS),$(OBJ_DIR)/tests/$(basename $(notdir $(word 1,$(subst |, ,$(pair))))).d)
DEPFILES := $(LIBOBJECTS:.o=.d) $(TEST_HELPER_OBJ:.o=.d) $(TEST_DEPFILES)
-include $(DEPFILES)

LIBVER_GEN := $(GEN_DIR)/ghoti.io/$(PROJECT)/libver_gen.h

.PHONY: force-libver
force-libver:

$(LIBVER_GEN): force-libver
	@if [ -z "$(LIBVER_SYMBOL)" ]; then \
		printf "### LIBVER_SYMBOL is empty ###\n" >&2; \
		printf "Every exported symbol would lose its version namespace.\n" >&2; \
		exit 1; \
	fi
	@mkdir -p $(@D)
	@printf '%s\n' \
		'// Generated by the Makefile. Do not edit; it is written from the Makefile'"'"'s BRANCH.' \
		'#ifndef GHOTI_IO_GHSRV_LIBVER_GEN_H' \
		'#define GHOTI_IO_GHSRV_LIBVER_GEN_H' \
		'' \
		'/** The symbol namespace for this build, from the Makefile'"'"'s BRANCH. */' \
		'#define GHOTIIO_HTTP_SERVER_NAME $(LIBVER_SYMBOL)' \
		'' \
		'/** Human-readable version of this build. */' \
		'#define GHOTIIO_HTTP_SERVER_VERSION "$(VERSION_STRING)"' \
		'' \
		'/** The same version as three integers. */' \
		'#define GHOTIIO_HTTP_SERVER_VERSION_MAJOR $(MAJOR_VERSION)' \
		'#define GHOTIIO_HTTP_SERVER_VERSION_MINOR $(VERSION_MINOR_ONLY)' \
		'#define GHOTIIO_HTTP_SERVER_VERSION_PATCH $(VERSION_PATCH_ONLY)' \
		'' \
		'#endif // GHOTI_IO_GHSRV_LIBVER_GEN_H' > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi

libver-gen: $(LIBVER_GEN) ## Write the generated version header (needs no dependency)

$(OBJ_DIR)/%.o: src/%.c $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(LIB_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(APP_DIR)/$(TARGET): $(LIBOBJECTS)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -shared -o $@ $^ $(LDFLAGS) $(AS_NEEDED) $(DEP_LIBS) $(OS_SPECIFIC_LIBRARY_NAME_FLAG)
ifeq ($(OS_NAME), Linux)
	@ln -f -s $(TARGET) $(APP_DIR)/$(SO_NAME)
	@ln -f -s $(SO_NAME) $(APP_DIR)/$(BASE_NAME)
endif

$(APP_DIR)/$(STATIC_TARGET): $(LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

ifneq ($(TEST_HELPER_SRC),)
$(TEST_HELPER_OBJ): $(TEST_HELPER_SRC) $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@
endif

$(OBJ_DIR)/tests/%.o: tests/%.cpp $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(OBJ_DIR)/tests/%.o: tests/unit/%.cpp $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -c $< -MMD -MP -MF $(@:.o=.d) -o $@

define test-executable-rule
TEST_OBJ_$1 := $(OBJ_DIR)/tests/$(basename $(notdir $1)).o

$(APP_DIR)/$2$(EXE_EXTENSION): $$(TEST_OBJ_$1) $(TEST_HELPER_OBJ) \
		$(APP_DIR)/$(STATIC_TARGET) | $(APP_DIR)/$(TARGET)
	@mkdir -p $$(@D)
	$(CXX) $(CXXFLAGS) -o $$@ $$(TEST_OBJ_$1) $(TEST_HELPER_OBJ) $(LDFLAGS) $(TEST_LDFLAGS) $(SELF_LIBRARY) $(DEP_LIBS) $(TESTFLAGS)
endef

$(foreach pair,$(TEST_PAIRS),\
	$(eval $(call test-executable-rule,$(word 1,$(subst |, ,$(pair))),$(word 2,$(subst |, ,$(pair))))))

# An example is compiled and linked in one step, so there is no .d file to say
# which headers it reads: it depends on every one beside it.
EXAMPLE_HEADERS := $(wildcard examples/*.h)
$(APP_DIR)/examples/%$(EXE_EXTENSION): examples/%.c $(EXAMPLE_HEADERS) $(APP_DIR)/$(STATIC_TARGET) \
		$(FLAGS_STAMP) | $(APP_DIR)/$(TARGET) $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS) $(SELF_LIBRARY) $(DEP_LIBS)

# The measuring server of tools/bench, built as an example is and never
# installed. The memory gate and the benchmark run it in containers and read the
# kernel's account of them, so they need a host with a container engine and
# cgroup version 2, and are no part of `test`; the benchmark's judging is.
# BENCH_ARGS goes to whichever is run: each has a --help.
BENCH_SERVER := $(APP_DIR)/bench/bench_server$(EXE_EXTENSION)
BENCH_RUN = --prefix $(or $(PREFIX),/usr/local) --program $(CURDIR)/$(BENCH_SERVER) $(BENCH_ARGS)

$(BENCH_SERVER): tools/bench/bench_server.c $(EXAMPLE_HEADERS) $(APP_DIR)/$(STATIC_TARGET) \
		$(FLAGS_STAMP) | $(APP_DIR)/$(TARGET) $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS) $(SELF_LIBRARY) $(DEP_LIBS)

.PHONY: bench-server check-budget bench bench-check bench-plant check-bench
bench-server: $(BENCH_SERVER) ## Build the server that tools/bench measures

check-budget: $(BENCH_SERVER) ## Fail unless the memory budget bounds the process by the kernel's account (needs a container engine)
	$(PYTHON) -B tools/bench/budget.py check $(BENCH_RUN)

bench: $(BENCH_SERVER) ## Measure a baseline (BENCH_COMMITS names the commits built, BENCH_ARGS='--out FILE')
	$(PYTHON) -B tools/bench/bench.py run $(BENCH_RUN)

bench-check: $(BENCH_SERVER) ## Fail on a regression against BENCH_REFERENCE, built from BENCH_BASELINE's commits (3: undecided)
	$(PYTHON) -B tools/bench/bench.py check $(BENCH_RUN)

bench-plant: $(BENCH_SERVER) ## Fail unless bench-check passes this tree against itself and catches a slower copy
	$(PYTHON) -B tools/bench/bench.py plant $(BENCH_RUN)

check-bench: ## Fail unless the benchmark's judging tells a slowdown from none and from noise
	$(PYTHON) -B tools/bench/bench.py selftest

.PHONY: test-tsan check-alloc-sweep check-gate-tools check-gate-plants
.PHONY: clean cloc docs docs-pdf examples coverage check-symbols check-stamps check-harden check-counters check-aliasing check-edges check-specs check-defects check-defects-selftest check-interop interop-plants interop-build check-lifetime-anchors check-container-lifetime interop-all interop-peers check-interop-runner check-interop-pins check-interop-differences check-interop-peers
.PHONY: libver-gen
.PHONY: all install test test-quiet test-asan test-valgrind test-valgrind-quiet test-watch uninstall watch check-sanitizer-build
.PHONY: all-debug install-debug test-debug test-valgrind-debug test-watch-debug uninstall-debug watch-debug
.PHONY: fuzz fuzz-clean fuzz-core fuzz-run-core fuzz-h1_engine \
	fuzz-run-h1_engine fuzz-h2_engine fuzz-run-h2_engine fuzz-forwarded \
	fuzz-run-forwarded \
	fuzz-early fuzz-run-early fuzz-replay check-fuzz-ub check-fuzz-ub-run

watch: ## Watch sources and rebuild
	@while true; do \
		make --no-print-directory all; \
		inotifywait -qr -e modify -e create -e delete -e move src include tests Makefile; \
		done

test-watch: ## Watch sources and rerun the tests
	@while true; do \
		make --no-print-directory test; \
		inotifywait -qr -e modify -e create -e delete -e move src include tests Makefile; \
		done

examples: $(APP_DIR)/$(TARGET) $(EXAMPLES) ## Build the examples

# The dependencies' library directories, from the -L words pkg-config gave, so
# a test run finds them when they are installed in a prefix of their own.
EMPTY :=
SPACE := $(EMPTY) $(EMPTY)
DEP_LIB_DIRS := $(subst $(SPACE),:,$(strip $(patsubst -L%,%,$(filter -L%,$(DEP_LIBS)))))
TEST_LD_PATH := $(APP_DIR):$(LIB_INSTALL_PATH)/$(SUITE)$(if $(DEP_LIB_DIRS),:$(DEP_LIB_DIRS))

check-aliasing: ## Fail if -Wstrict-aliasing is not armed at level 1
	@mkdir -p $(BUILD_DIR)
	@printf 'int ghsrv_alias_probe(float * f);\nint ghsrv_alias_probe(float * f) { int * i = (int *)f; *i = 7; return *i; }\n' > $(BUILD_DIR)/alias_probe.c
	@printf 'int ghsrv_alias_clean(int * i);\nint ghsrv_alias_clean(int * i) { *i = 7; return *i; }\n' > $(BUILD_DIR)/alias_clean.c
	@probe=$$($(CC) $(CFLAGS) -Wno-error -c $(BUILD_DIR)/alias_probe.c -o $(BUILD_DIR)/alias_probe.o 2>&1); \
	ctl=$$($(CC) $(CFLAGS) -Wno-error -c $(BUILD_DIR)/alias_clean.c -o $(BUILD_DIR)/alias_clean.o 2>&1); ctlrc=$$?; \
	if [ $$ctlrc -ne 0 ]; then \
		printf 'check-aliasing: the control file did not compile, so this gate is measuring nothing:\n%s\n' "$$ctl" >&2; \
		exit 1; \
	fi; \
	if printf '%s' "$$ctl" | grep -q 'strict-aliasing'; then \
		printf 'check-aliasing: the control file drew a strict-aliasing diagnostic, so the probe proves nothing:\n%s\n' "$$ctl" >&2; \
		exit 1; \
	fi; \
	if printf '%s' "$$probe" | grep -q 'strict-aliasing'; then \
		printf 'check-aliasing: the planted violation is reported\n'; \
		exit 0; \
	fi; \
	qout=$$($(CC) -Q --help=warnings $(CFLAGS) 2>/dev/null); qrc=$$?; \
	level=$$(printf '%s' "$$qout" | awk '/-Wstrict-aliasing=</{print $$2}'); \
	if [ $$qrc -ne 0 ] || [ -z "$$level" ]; then \
		printf 'check-aliasing: no diagnostic, and %s reports no -Wstrict-aliasing level. That is a compiler which accepts the option and implements nothing.\n' "$(CC)" >&2; \
	elif [ "$$level" = 1 ]; then \
		printf 'check-aliasing: level 1 is set and the planted store still drew no diagnostic.\n' >&2; \
	else \
		printf 'check-aliasing: CFLAGS resolves to -Wstrict-aliasing=%s; only level 1 reports this probe.\n' "$$level" >&2; \
	fi; \
	exit 1

# The hardening flags, read back: a probe that stops matching, a flag lost from a
# variable, or one a tool took and did nothing with, all look like flags that
# worked. On Linux:
#
#   what to ask for   is what this compiler and C library can do, found out here
#                     and not taken from HARDEN_CFLAGS, which is what is being
#                     judged: a flag is asked for if, with the library's own
#                     flags, it is accepted and changes the code of one function;
#   the compiler      has to make different code of that function when the flag
#                     is turned off after LIB_CFLAGS, so it was on in them. The
#                     same flags twice have to make the same code;
#   the library       has to have RELRO and BIND_NOW, the canary's failure call,
#                     and a checked copy. The control is that function built with
#                     none of them, where each has to be found missing.
HARDEN_DIR := $(BUILD_DIR)/harden
check-harden: ## Fail if the library was not built and linked with the hardening flags
check-harden: $(APP_DIR)/$(TARGET)
	@if [ -n '$(call ghsrv_flag_ok,-fghsrv-not-a-real-flag)' ]; then \
		printf 'check-harden: the probe accepted a flag that does not exist, so it certifies nothing\n' >&2; \
		exit 1; \
	fi
	@if [ -z '$(strip $(HARDEN_CFLAGS))' ]; then \
		printf 'check-harden: no hardening flag survived the probe on this platform\n' >&2; \
		exit 1; \
	fi
ifeq ($(OS_NAME), Linux)
	@fail() { printf '\033[0;31mcheck-harden: %s\033[0m\n' "$$*" >&2; exit 1; }; \
	command -v readelf >/dev/null 2>&1 || fail 'readelf is required'; \
	mkdir -p $(HARDEN_DIR) && printf '$(HARDEN_PROBE_SOURCE)' > $(HARDEN_DIR)/probe.c || exit 1; \
	base() { $(CC) $(HARDEN_PROBE_CFLAGS) "$$@" -g0 -S -o - $(HARDEN_DIR)/probe.c 2>/dev/null; }; \
	built() { $(CC) $(LIB_CFLAGS) "$$@" -g0 -S -o - $(HARDEN_DIR)/probe.c; }; \
	with=$$(built) && again=$$(built) || fail 'the probe did not compile with LIB_CFLAGS'; \
	[ "$$with" = "$$again" ] || fail 'the same flags made different code, so this certifies nothing'; \
	offs=; wanted='relro now'; \
	judge() { \
		off=$$1; mark=$$2; shift 2; \
		on=$$(base "$$@") && none=$$(base "$$off") && [ "$$on" != "$$none" ] || return 0; \
		offs="$$offs $$off"; wanted="$$wanted$$mark"; \
		without=$$(built "$$off") || fail "the probe did not compile with $$off"; \
		[ "$$with" != "$$without" ] || fail "$$off changes nothing, so what it turns off is not on in LIB_CFLAGS"; \
	}; \
	judge -fno-stack-protector ' canary' -fstack-protector-strong; \
	judge -fno-stack-clash-protection '' -fstack-clash-protection; \
	judge -fcf-protection=none '' -fcf-protection=full; \
	$(if $(filter -fsanitize=%,$(HARDEN_PROBE_CFLAGS)),,judge -U_FORTIFY_SOURCE ' checked-copies' \
		-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2;) \
	missing() { \
		dynamic=$$(readelf -dW "$$1") && segments=$$(readelf -lW "$$1") && \
			symbols=$$(readelf --dyn-syms -W "$$1") || { echo unreadable; return; }; \
		found=; \
		case $$segments in *GNU_RELRO*) found="$$found relro" ;; esac; \
		case $$dynamic in *BIND_NOW*) found="$$found now" ;; esac; \
		case $$symbols in *__stack_chk_fail*) found="$$found canary" ;; esac; \
		case $$symbols in *_chk@*|*"_chk "*) found="$$found checked-copies" ;; esac; \
		lacks=; \
		for property in $$wanted; do \
			case " $$found " in *" $$property "*) ;; *) lacks="$$lacks $$property" ;; esac; \
		done; \
		echo $$lacks; \
	}; \
	$(CC) $(LIB_CFLAGS) $$offs -shared -Wl,-z,norelro,-z,lazy \
		-o $(HARDEN_DIR)/control.so $(HARDEN_DIR)/probe.c || fail 'the control did not build'; \
	control=$$(missing $(HARDEN_DIR)/control.so); \
	[ "$$control" = "$$wanted" ] || \
		fail "built without any of it, the control was found missing only \"$$control\" of \"$$wanted\", so this certifies nothing"; \
	library=$$(missing $(APP_DIR)/$(TARGET)); \
	[ -z "$$library" ] || fail "$(TARGET) is missing: $$library"; \
	printf 'check-harden: the library has %s; each of%s changes the code\n' "$$wanted" "$$offs"
endif
	@printf 'check-harden: %s\n' '$(strip $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS))'

check-stamps: ## Fail if a compile rule names no flags stamp, or a stamp omits a variable
	@python3 tools/check-stamps.py

check-counters: ## Fail if a number the server counts has no exact test, no control or no row in the manual
	@python3 tools/check-counters.py

check-edges: $(APP_DIR)/$(TARGET) ## Fail on an #include or NEEDED edge outside EDGES_ALLOWED
	@tools/check-edges.sh --allowed '$(EDGES_ALLOWED)' --self $(PROJECT) --includes .
	@tools/check-edges.sh --allowed '$(EDGES_ALLOWED)' --self $(PROJECT) --links $(APP_DIR)

# check-defects.sh is itself a gate, so it is shown to fail: a stand-in for
# make drives it through a caught plant, a plant that passes, a stale anchor,
# a plant below its verdict and a miscount, and the exit status is required.
check-defects-selftest: ## Fail unless check-defects.sh turns red for a failing plant
	@tools/check-defects-selftest.sh

# The tests are a gate only if they are seen to fail. tools/check-defects.sh
# copies the tree, plants each defect it lists, and requires that the test
# written for it fails (and that the unpatched copy passes). It builds its
# copies itself, so it works on a tree nobody has built. The nested makes get
# this make's own -j (none given means 1) and the same BUILD. How many plants
# run at once is the script's to say, from GHOTI_PLANT_WORKERS or the machine,
# whatever -j is.
check-defects: ## Fail unless the tests catch each planted defect
	@GHOTI_CHECK_JOBS=$(or $(patsubst -j%,%,$(filter -j%,$(MAKEFLAGS))),1) \
		tools/check-defects.sh "$(MAKE)" "$(BUILD_DIR)" "$(EXE_EXTENSION)" \
		BUILD=$(BUILD_TYPE) $(if $(PREFIX),PREFIX=$(PREFIX))

# Interoperability (tools/oracle/interop.py): curl, slowhttptest, testssl.sh,
# haproxy, openssl s_client and gnutls-cli over HTTP/1.1, and curl, nghttp,
# h2load, a Go client, Python's h2, h2spec, Chromium and Firefox ESR over
# HTTP/2, and the Autobahn|Testsuite over WebSocket, against the example
# servers.
# These run on a host with a container engine, not in the build image: the
# example runs in the build image and each peer in the image
# tools/oracle/containers/IMAGES names, on the host's network. The openssl and
# gnutls-cli images are built by libs/certificate's and libs/tls's own
# targets. They are not part of `make test`, which needs no container engine.
# check-interop fails, never skips, when a peer is not the pinned version;
# interop-plants requires that each planted defect fail the case written for it;
# the plants that edit the HTTP library need HTTP_TREE=<its source tree>, and
# those that edit certificate-fetch CERTIFICATE_FETCH_TREE.
# README has the whole sequence, from a clone. interop-all is both, with
# interop-peers, and runs no case twice. INTEROP_JOBS=N is how many run at
# once; by default the machine's CPUs and memory say. check-interop-runner is
# the scheduler's own controls, which need no container engine.
PYTHON ?= python3
INTEROP_PEERS := $(shell awk -F'\t' '!/^\#/ && NF >= 2 {print $$2; exit}' tools/oracle/containers/IMAGES)
INTEROP_H2 := $(shell awk -F'\t' '$$1 == "h2" {print $$2; exit}' tools/oracle/containers/IMAGES)
INTEROP_BROWSERS := $(shell awk -F'\t' '$$1 == "chromium" {print $$2; exit}' tools/oracle/containers/IMAGES)
INTEROP_ARGS = --tree $(CURDIR) --build $(BUILD_TYPE) $(if $(PREFIX),--prefix $(PREFIX),--prefix /usr/local) \
	$(if $(INTEROP_JOBS),--jobs $(INTEROP_JOBS))

# The engine interop.py takes too. docker looks for no Containerfile unless told.
INTEROP_ENGINE = $(or $(GHSRV_CONTAINER),$(shell command -v podman >/dev/null 2>&1 && echo podman || echo docker))
interop-build: ## Build the pinned interoperability peers' images
	$(INTEROP_ENGINE) build -t $(INTEROP_PEERS) \
		-f tools/oracle/containers/peers/Containerfile tools/oracle/containers/peers
	$(INTEROP_ENGINE) build -t $(INTEROP_H2) \
		-f tools/oracle/containers/h2peers/Containerfile tools/oracle/containers/h2peers
	$(INTEROP_ENGINE) build -t $(INTEROP_BROWSERS) \
		-f tools/oracle/containers/browsers/Containerfile tools/oracle/containers/browsers

check-interop: ## Run the interoperability peers against the echo example (needs a container engine)
	$(PYTHON) tools/oracle/interop.py check $(INTEROP_ARGS)

check-lifetime-anchors: ## Fail if a plant of a container safeguard is stale, or a harness starts one without them
	@$(PYTHON) tools/oracle/lifetime.py --anchors

check-container-lifetime: ## Kill a harness holding a container, require it to go, and plant each safeguard away (needs the peers' image)
	$(PYTHON) tools/oracle/lifetime.py --control $(INTEROP_PEERS)
	$(PYTHON) tools/oracle/lifetime.py --plants $(INTEROP_PEERS)

interop-plants: ## Fail unless each planted defect fails its interoperability case (HTTP_TREE= and CERTIFICATE_FETCH_TREE=, those libraries' trees)
	$(PYTHON) tools/oracle/interop.py plants $(INTEROP_ARGS) $(if $(HTTP_TREE),--http-tree $(HTTP_TREE)) $(if $(CERTIFICATE_FETCH_TREE),--fetch-tree $(CERTIFICATE_FETCH_TREE))

interop-peers: ## Fail unless every peer notices its own defect in one copy that has them all
	$(PYTHON) tools/oracle/interop.py peers $(INTEROP_ARGS)

interop-all: ## check-interop, interop-plants and interop-peers in one run (HTTP_TREE= and CERTIFICATE_FETCH_TREE=, those libraries' trees)
	$(PYTHON) tools/oracle/interop.py all $(INTEROP_ARGS) $(if $(HTTP_TREE),--http-tree $(HTTP_TREE)) $(if $(CERTIFICATE_FETCH_TREE),--fetch-tree $(CERTIFICATE_FETCH_TREE))

check-interop-runner: ## Fail if a lost, stuck, skipped or repeated interoperability case could pass
	@$(PYTHON) -B tools/oracle/runner.py --selftest --plants

check-interop-pins: ## Fail if the peers' manifest and the images' sources disagree
	@$(PYTHON) -B tools/oracle/pin_sources.py --plants

check-interop-peers: ## Fail if a peer of the manifest has no case and planted defect of its own
	@$(PYTHON) -B tools/oracle/peers.py --plants

check-interop-differences: ## Fail if a row of a peer's known differences could match nothing
	@$(PYTHON) -B tools/oracle/differences.py --plants

# Every fuzz harness, built with the ordinary compiler and flags and no
# libFuzzer, fed each file of its own corpus once. A harness aborts when an
# invariant fails, so this is the corpus as a regression test inside `make
# test`, which a campaign (`make fuzz`, clang) is not. It fails on an empty
# corpus: a replay over nothing reports success over a population of zero.
FUZZ_HARNESSES := $(sort $(wildcard tests/fuzz/fuzz_*.cpp))
FUZZ_REPLAYS := $(patsubst tests/fuzz/fuzz_%.cpp,$(APP_DIR)/fuzz/replay_%$(EXE_EXTENSION),$(FUZZ_HARNESSES))
-include $(patsubst %$(EXE_EXTENSION),%.d,$(FUZZ_REPLAYS))

$(APP_DIR)/fuzz/replay_%$(EXE_EXTENSION): tests/fuzz/fuzz_%.cpp tests/fuzz/replay_main.cpp \
		$(APP_DIR)/$(STATIC_TARGET) $(FLAGS_STAMP) | $(APP_DIR)/$(TARGET) $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -MMD -MP -MF $(APP_DIR)/fuzz/replay_$*.d -o $@ $< tests/fuzz/replay_main.cpp $(LDFLAGS) $(SELF_LIBRARY) $(DEP_LIBS)

fuzz-replay: $(FUZZ_REPLAYS) ## Feed every corpus file once through its fuzz harness
	@for r in $(FUZZ_REPLAYS); do \
		name=$$(basename $$r $(EXE_EXTENSION) | sed 's/^replay_//'); \
		inputs=$$(find $(FUZZ_CORPUS)/$$name -type f 2>/dev/null | sort); \
		if [ -z "$$inputs" ]; then \
			printf 'fuzz-replay: no corpus files for %s; this measures nothing\n' "$$name" >&2; exit 1; \
		fi; \
		LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$r $$inputs || { printf 'fuzz-replay: %s failed\n' "$$name" >&2; exit 1; }; \
	done

# The allocation sweep: each harness over its corpus once for every allocation
# the C code makes, with that one refused, and again with every later one
# refused too. tests/fuzz/sweep_main.cpp says what has to hold. SWEEP_ONLY names
# the harnesses to sweep (all when empty), SWEEP_JOBS how many files at once,
# and SWEEP_ARGS passes more, such as --limit. A harness whose code allocates
# nothing is named in SWEEP_NONE, so that one that stops allocating is noticed.
FUZZ_SWEEPS := $(patsubst tests/fuzz/fuzz_%.cpp,$(APP_DIR)/fuzz/sweep_%$(EXE_EXTENSION),$(FUZZ_HARNESSES))
-include $(patsubst %$(EXE_EXTENSION),%.d,$(FUZZ_SWEEPS))
SWEEP_ONLY ?=
SWEEP_JOBS ?= $(shell nproc 2>/dev/null || echo 1)
SWEEP_ARGS ?=
SWEEP_NONE := forwarded
SWEEP_CHOSEN = $(if $(SWEEP_ONLY),$(patsubst %,$(APP_DIR)/fuzz/sweep_%$(EXE_EXTENSION),$(SWEEP_ONLY)),$(FUZZ_SWEEPS))

$(APP_DIR)/fuzz/sweep_%$(EXE_EXTENSION): tests/fuzz/fuzz_%.cpp tests/fuzz/sweep_main.cpp \
		$(APP_DIR)/$(STATIC_TARGET) $(FLAGS_STAMP) | $(APP_DIR)/$(TARGET) $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -rdynamic -MMD -MP -MF $(APP_DIR)/fuzz/sweep_$*.d -o $@ $< tests/fuzz/sweep_main.cpp $(LDFLAGS) $(SELF_LIBRARY) $(DEP_LIBS)

check-alloc-sweep: $(SWEEP_CHOSEN) ## Refuse every allocation of every corpus conversation, one at a time and from each on (glibc only)
	@failed=; for s in $(SWEEP_CHOSEN); do \
		name=$$(basename $$s $(EXE_EXTENSION) | sed 's/^sweep_//'); \
		inputs=$$(find $(FUZZ_CORPUS)/$$name -type f | sort); \
		[ -n "$$inputs" ] || { printf 'check-alloc-sweep: no corpus for %s\n' "$$name" >&2; exit 1; }; \
		printf '%s: ' "$$name"; want=0; \
		case ' $(SWEEP_NONE) ' in *" $$name "*) want=3;; esac; \
		LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$s --jobs $(SWEEP_JOBS) $(SWEEP_ARGS) $$inputs; got=$$?; \
		[ $$got -eq $$want ] || { printf 'check-alloc-sweep: %s: exit %s, not %s\n' "$$name" "$$got" "$$want" >&2; failed="$$failed $$name"; }; \
	done; \
	[ -z "$$failed" ] || { printf 'check-alloc-sweep: FAILED, again with SWEEP_ONLY="%s"\n' "$${failed# }" >&2; exit 1; }

# What the heavy gates are made of, shown to tell a fault from none without
# running them: the runner, the coverage judge, and where each planted fault of
# tools/gate-plants.tsv goes. check-gate-plants plants them (GATE: one gate).
check-gate-tools: ## Fail if the heavy gates' own tools judge wrongly, or a planted fault has no place
	@$(PYTHON) -B tools/run-tests.py --selftest
	@$(PYTHON) -B tools/coverage.py --selftest
	@$(PYTHON) -B tools/check-gate-plants.py --anchors

GATE ?= all
check-gate-plants: ## Plant each fault of tools/gate-plants.tsv and fail unless its gate reports it (GATE, GATE_ARGS)
	@$(PYTHON) -B tools/check-gate-plants.py $(GATE) --prefix "$(PREFIX)" $(GATE_ARGS)

# The pins checked against a copy of the texts, and then against the same copy
# with one byte changed, which must fail: a check never seen to fail would
# pass a corrupted mirror as readily as a good one.
SPECS_CHECK_DIR := $(BUILD_DIR)/specs-check
#
# The texts are the ones tools/specs/fetch.sh leaves in .specs/, or a copy that
# $GHSRV_SPECS_FROM names. Without either this fails: a check that passes over
# nothing reads as one that passed. GHSRV_SPECS_SKIP=1 leaves it out on purpose,
# and it says so. tools/specs/SOURCES has the publishers' own URLs; the hash is
# what is trusted, so any copy will do.
check-specs: ## Check the cited texts (.specs, or a copy) against tools/specs/SHA256SUMS
	@from="$${GHSRV_SPECS_FROM:-.specs}"; \
	if [ ! -d "$$from" ] && [ "$${GHSRV_SPECS_SKIP:-}" = 1 ]; then \
		printf 'check-specs: NOT RUN: there is no %s, and GHSRV_SPECS_SKIP=1\n' "$$from"; exit 0; \
	fi; \
	if [ ! -d "$$from" ]; then \
		printf 'check-specs: there is no %s. tools/specs/fetch.sh fetches the texts, GHSRV_SPECS_FROM names a copy, and GHSRV_SPECS_SKIP=1 leaves this check out\n' "$$from" >&2; \
		exit 1; \
	fi; \
	tools/specs/fetch.sh --check "$$from" || exit 1; \
	rm -rf $(SPECS_CHECK_DIR) && mkdir -p $(SPECS_CHECK_DIR) && \
	cp -R "$$from/." $(SPECS_CHECK_DIR)/ && \
	victim=$$(cd $(SPECS_CHECK_DIR) && find . -type f | LC_ALL=C sort | head -n 1) && \
	printf 'X' | dd of="$(SPECS_CHECK_DIR)/$$victim" bs=1 count=1 conv=notrunc 2>/dev/null || exit 1; \
	if tools/specs/fetch.sh --check $(SPECS_CHECK_DIR) >/dev/null 2>&1; then \
		printf 'check-specs: a copy with %s changed passed, so this check cannot fail\n' "$$victim" >&2; \
		exit 1; \
	fi; \
	rm -rf $(SPECS_CHECK_DIR) && mkdir -p $(SPECS_CHECK_DIR) && \
	cp -R "$$from/." $(SPECS_CHECK_DIR)/ && \
	printf 'unlisted\n' > $(SPECS_CHECK_DIR)/rfc/unlisted.txt || exit 1; \
	if tools/specs/fetch.sh --check $(SPECS_CHECK_DIR) >/dev/null 2>&1; then \
		printf 'check-specs: a copy with a file the pins do not list passed, so this check cannot fail\n' >&2; \
		exit 1; \
	fi; \
	rm -rf $(SPECS_CHECK_DIR); \
	printf 'check-specs: %s hashes as pinned, a changed byte in %s is refused, and so is a file the pins do not list\n' "$$from" "$$victim"

####################################################################
# Symbols
####################################################################

check-symbols: $(APP_DIR)/$(TARGET) $(APP_DIR)/$(STATIC_TARGET) ## Fail if any exported or archived symbol lacks the version namespace
ifeq ($(OS_NAME), Linux)
	@archived=$$(nm --defined-only $(APP_DIR)/$(STATIC_TARGET) 2>/dev/null \
		| awk 'NF == 3 && $$2 ~ /^[TDBR]$$/ {print $$3}' \
		| grep -v '^$(LIBVER_SYMBOL)_' | grep -v '^_' || true); \
	if [ -n "$$archived" ]; then \
		printf '### Archive symbols missing the $(LIBVER_SYMBOL)_ namespace ###\n%s\n' "$$archived" >&2; \
		printf 'Internal names are hidden from the shared library, but in the archive they\n' >&2; \
		printf 'meet a second version linked into the same program: rename them in namespace.h.\n' >&2; \
		exit 1; \
	fi
	@leaked=$$(nm -D --defined-only $(APP_DIR)/$(TARGET) \
		| awk '$$2 ~ /^[TDBR]$$/ {print $$3}' \
		| grep -v '^$(LIBVER_SYMBOL)_' | grep -v '^_' || true); \
	if [ -n "$$leaked" ]; then \
		printf '### Exported symbols missing the $(LIBVER_SYMBOL)_ namespace ###\n%s\n' "$$leaked" >&2; \
		exit 1; \
	fi
	@unexported=$$(find include -name '*.h' -exec awk '/^#if DOXYGEN/{d=1} d==0 && /^[a-z_][A-Za-z0-9_ ]*\**[[:space:]]*ghsrv_[a-z0-9_]+[[:space:]]*\(/{print FILENAME": "$$0} /^#endif/{d=0}' {} + \
		| grep -vE 'typedef|static inline' || true); \
	if [ -n "$$unexported" ]; then \
		printf '### Public declarations without GHSRV_API ###\n%s\n' "$$unexported" >&2; \
		exit 1; \
	fi
	@split=$$(nm -D --undefined-only $(APP_DIR)/$(TARGET) \
		| awk '{print $$2}' | grep '^$(LIBVER_SYMBOL)_' || true); \
	if [ -n "$$split" ]; then \
		printf '### Renamed but undefined - a split symbol ###\n%s\n' "$$split" >&2; \
		exit 1; \
	fi
	@nomacros=$$(find include src -name '*.h' \
		! -name 'libver.h' ! -name 'libver_gen.h' ! -name 'namespace.h' ! -name 'macros.h' \
		-exec grep -L '#include <ghoti.io/$(PROJECT)/macros.h>' {} + || true); \
	if [ -n "$$nomacros" ]; then \
		printf '### Headers that do not include macros.h ###\n%s\n' "$$nomacros" >&2; \
		exit 1; \
	fi
	@badguards=$$(find include src -name '*.h' -exec awk 'FNR==1{d=0} !d && /^#ifndef/{print $$2; d=1}' {} + \
		| awk '$$1 !~ /^GHOTI_IO_GHSRV_/ {print $$1}' || true); \
	if [ -n "$$badguards" ]; then \
		printf '### Include guards with the wrong prefix ###\n%s\n' "$$badguards" >&2; \
		exit 1; \
	fi
	@dupguards=$$(find include src -name '*.h' -exec awk 'FNR==1{d=0} !d && /^#ifndef/{print $$2; d=1}' {} + \
		| sort | uniq -d || true); \
	if [ -n "$$dupguards" ]; then \
		printf '### Headers sharing an include guard ###\n%s\n' "$$dupguards" >&2; \
		exit 1; \
	fi
	@printf 'Every exported and archived symbol carries the %s_ namespace.\n' "$(LIBVER_SYMBOL)"
else
	@printf 'check-symbols: skipped (Linux only)\n'
endif

# The programs are a target beside the gates, not the recipe of `test`: make does not run the recipe of a target one of
# whose prerequisites failed, with -k either, so one failing gate used to leave every test program unrun. With `make -k
# test` the programs now run whatever a gate does, and `test` fails if either does. .WAIT keeps them after the gates under
# -j; a make older than 4.4 takes it for the empty target it is here.
.PHONY: run-tests .WAIT
.WAIT:

test: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) $(filter-out $(SKIP_GATES),$(TEST_GATES)) .WAIT run-tests ## Build and run the tests and gates (once before it, run tools/specs/fetch.sh)

run-tests: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES)
	@failed=""; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		printf '\n### Running %s ###\n\n' "$$test_name"; \
		LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$test_exe --gtest_brief=1 || failed="$$failed $$test_name"; \
	done; \
	if [ -n "$$failed" ]; then printf '\n### Failing suites:%s ###\n' "$$failed" >&2; exit 1; fi

test-quiet: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) ## Run tests, one line per suite
	@total_tests=0; total_passed=0; total_failed=0; total_time=0; failed_suites=""; any_failed=0; \
	printf '\n%-30s %8s %10s %s\n' "Test Suite" "Tests" "Time" "Status"; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		output=$$(LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$test_exe --gtest_brief=1 2>&1); \
		exit_code=$$?; \
		num_tests=$$(echo "$$output" | grep -oP '\[\s*=+\s*\]\s*\K\d+(?=\s+tests?)' | head -1); \
		time_ms=$$(echo "$$output" | grep -oP '\(\K\d+(?=\s*ms\s*total\))' | head -1); \
		[ -z "$$num_tests" ] && num_tests=0; \
		[ -z "$$time_ms" ] && time_ms=0; \
		total_tests=$$((total_tests + num_tests)); \
		total_time=$$((total_time + time_ms)); \
		if [ $$exit_code -eq 0 ]; then \
			total_passed=$$((total_passed + num_tests)); \
			printf '%-30s %8d %8dms PASS\n' "$$test_name" "$$num_tests" "$$time_ms"; \
		else \
			any_failed=1; \
			failures=$$(echo "$$output" | grep -oP '\[\s*FAILED\s*\]\s*\K\d+' | head -1); \
			[ -z "$$failures" ] && failures=$$num_tests; \
			[ "$$failures" -eq 0 ] && failures=1; \
			total_failed=$$((total_failed + failures)); \
			total_passed=$$((total_passed + num_tests - failures)); \
			printf '%-30s %8d %8dms FAIL (exit %d)\n' "$$test_name" "$$num_tests" "$$time_ms" "$$exit_code"; \
			failed_suites="$$failed_suites\n=== $$test_name FAILURES ===\n$$output\n"; \
		fi; \
	done; \
	if [ $$any_failed -eq 0 ]; then \
		printf '%-30s %8d %6dms PASS\n\n' "TOTAL" "$$total_tests" "$$total_time"; \
	else \
		printf '%-30s %8d %6dms FAIL (%d failed)\n' "TOTAL" "$$total_tests" "$$total_time" "$$total_failed"; \
		printf '%s\n' "$$failed_suites"; \
		exit 1; \
	fi

test-valgrind: $(APP_DIR)/$(TARGET) $(call chosen,$(TEST_EXECUTABLES)) ## Run the tests under Valgrind (TEST_ONLY, TEST_FILTER, TEST_JOBS)
ifeq ($(OS_NAME), Linux)
	@$(RUN_TESTS) --title 'Valgrind' --logs $(BUILD_DIR)/logs/valgrind --wrapper 'valgrind $(VALGRIND_FLAGS)' \
		--env GHSRV_TEST_SLOW=$(or $(GHSRV_TEST_SLOW),3) \
		--env LD_LIBRARY_PATH="$(TEST_LD_PATH)" $(call chosen,$(TEST_EXECUTABLES))
else
	@printf 'Valgrind is only available on Linux\n' >&2; exit 1
endif

test-valgrind-quiet: test-valgrind ## The same: it already prints one line for each program

####################################################################
# ASan + UBSan, in their own tree
####################################################################


UBSAN_CHECKS := undefined,float-cast-overflow
ASAN_UBSAN_FLAGS := -fsanitize=address,$(UBSAN_CHECKS) -fno-sanitize-recover=$(UBSAN_CHECKS) -fno-omit-frame-pointer -g -O1
COV_BUILD_DIR := ./build/$(BUILD)-cov
ASAN_BUILD_DIR := ./build/$(BUILD)-asan
ASAN_OBJ_DIR := $(ASAN_BUILD_DIR)/objects
ASAN_FLAGS_STAMP := $(ASAN_OBJ_DIR)/.flags
ASAN_APP_DIR := $(ASAN_BUILD_DIR)/apps
ASAN_LIBOBJECTS := $(patsubst src/%.c,$(ASAN_OBJ_DIR)/%.o,$(SOURCES))
ASAN_DEPFILES := $(ASAN_LIBOBJECTS:.o=.d) \
	$(foreach pair,$(TEST_PAIRS),$(ASAN_OBJ_DIR)/tests/$(basename $(notdir $(word 1,$(subst |, ,$(pair))))).d)
-include $(ASAN_DEPFILES)
ASAN_ARCHIVE := $(ASAN_APP_DIR)/$(STATIC_TARGET)
ASAN_SELF_LIBRARY := -Wl,--whole-archive $(ASAN_ARCHIVE) -Wl,--no-whole-archive $(DEP_LIBS)
ASAN_CFLAGS := $(CFLAGS) -U_FORTIFY_SOURCE $(ASAN_UBSAN_FLAGS) -DGHSRV_BUILD
ASAN_CXXFLAGS := $(CXXFLAGS) $(ASAN_UBSAN_FLAGS)
ASAN_LDFLAGS := $(LDFLAGS) $(ASAN_UBSAN_FLAGS)
ifeq ($(UNAME_S), Linux)
	ASAN_CFLAGS += -fPIC
endif

$(ASAN_OBJ_DIR)/%.o: src/%.c $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(ASAN_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(ASAN_ARCHIVE): $(ASAN_LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

$(ASAN_OBJ_DIR)/tests/%.o: tests/%.cpp $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(ASAN_CXXFLAGS) $(INCLUDE) -Itests -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(ASAN_OBJ_DIR)/tests/%.o: tests/unit/%.cpp $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(ASAN_CXXFLAGS) $(INCLUDE) -Itests -c $< -MMD -MP -MF $(@:.o=.d) -o $@

define asan-test-executable-rule
ASAN_TEST_OBJ_$1 := $(ASAN_OBJ_DIR)/tests/$(basename $(notdir $1)).o

$(ASAN_APP_DIR)/$2$(EXE_EXTENSION): $$(ASAN_TEST_OBJ_$1) $(ASAN_ARCHIVE)
	@mkdir -p $$(@D)
	$(CXX) $(ASAN_CXXFLAGS) -o $$@ $$(ASAN_TEST_OBJ_$1) $(ASAN_LDFLAGS) $(ASAN_SELF_LIBRARY) $(DEP_LIBS) $(TESTFLAGS)
endef

$(foreach pair,$(TEST_PAIRS),\
	$(eval $(call asan-test-executable-rule,$(word 1,$(subst |, ,$(pair))),$(word 2,$(subst |, ,$(pair))))))

ASAN_TEST_EXECUTABLES := $(addprefix $(ASAN_APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TEST_NAMES)))
ASAN_RUNTIME := $(shell $(CC) -print-file-name=libasan.so 2>/dev/null)

test-asan: $(call chosen,$(ASAN_TEST_EXECUTABLES)) ## Build with ASan+UBSan and run the tests (TEST_ONLY, TEST_FILTER, TEST_JOBS)
	@$(RUN_TESTS) --title 'ASan+UBSan' --logs $(ASAN_BUILD_DIR)/logs \
		--env LD_PRELOAD="$(ASAN_RUNTIME)$${LD_PRELOAD:+:$$LD_PRELOAD}" \
		--env LD_LIBRARY_PATH="$(ASAN_APP_DIR):$(LIB_INSTALL_PATH)/$(SUITE)$(if $(DEP_LIB_DIRS),:$(DEP_LIB_DIRS))" \
		$(call chosen,$(ASAN_TEST_EXECUTABLES))

####################################################################
# ThreadSanitizer, in its own tree
####################################################################

# Every test runs, not a list of the ones that start threads, which someone
# would have to remember to extend. ThreadSanitizer sees only the code it
# instrumented, so every Ghoti.io library the tests load has to be built with
# it too: tools/require-tsan-deps.sh refuses the run, naming the library and
# the command that builds it, rather than report a clean result it could not
# see.
#
# No LD_PRELOAD of the runtime: -fsanitize=thread puts libtsan first in each
# program's NEEDED list. LD_PRELOAD is cleared, because one inherited from the
# session gets ahead of the runtime.
TSAN_FLAGS := -fsanitize=thread -fno-omit-frame-pointer -g -O1
TSAN_BUILD_DIR := ./build/$(BUILD)-tsan
TSAN_OBJ_DIR := $(TSAN_BUILD_DIR)/objects
TSAN_FLAGS_STAMP := $(TSAN_OBJ_DIR)/.flags
TSAN_APP_DIR := $(TSAN_BUILD_DIR)/apps
TSAN_LIBOBJECTS := $(patsubst src/%.c,$(TSAN_OBJ_DIR)/%.o,$(SOURCES))
TSAN_DEPFILES := $(TSAN_LIBOBJECTS:.o=.d) \
	$(foreach pair,$(TEST_PAIRS),$(TSAN_OBJ_DIR)/tests/$(basename $(notdir $(word 1,$(subst |, ,$(pair))))).d)
-include $(TSAN_DEPFILES)
TSAN_ARCHIVE := $(TSAN_APP_DIR)/$(STATIC_TARGET)
TSAN_SELF_LIBRARY := -Wl,--whole-archive $(TSAN_ARCHIVE) -Wl,--no-whole-archive $(DEP_LIBS)
TSAN_CFLAGS := $(CFLAGS) -U_FORTIFY_SOURCE $(TSAN_FLAGS) -DGHSRV_BUILD -fPIC
TSAN_CXXFLAGS := $(CXXFLAGS) $(TSAN_FLAGS)
TSAN_LDFLAGS := $(LDFLAGS) $(TSAN_FLAGS)

$(TSAN_OBJ_DIR)/%.o: src/%.c $(TSAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(TSAN_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(TSAN_ARCHIVE): $(TSAN_LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

$(TSAN_OBJ_DIR)/tests/%.o: tests/%.cpp $(TSAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(TSAN_CXXFLAGS) $(INCLUDE) -Itests -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(TSAN_OBJ_DIR)/tests/%.o: tests/unit/%.cpp $(TSAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(TSAN_CXXFLAGS) $(INCLUDE) -Itests -c $< -MMD -MP -MF $(@:.o=.d) -o $@

define tsan-test-executable-rule
TSAN_TEST_OBJ_$1 := $(TSAN_OBJ_DIR)/tests/$(basename $(notdir $1)).o

$(TSAN_APP_DIR)/$2$(EXE_EXTENSION): $$(TSAN_TEST_OBJ_$1) $(TSAN_ARCHIVE)
	@mkdir -p $$(@D)
	$(CXX) $(TSAN_CXXFLAGS) -o $$@ $$(TSAN_TEST_OBJ_$1) $(TSAN_LDFLAGS) $(TSAN_SELF_LIBRARY) $(DEP_LIBS) $(TESTFLAGS)
endef

$(foreach pair,$(TEST_PAIRS),\
	$(eval $(call tsan-test-executable-rule,$(word 1,$(subst |, ,$(pair))),$(word 2,$(subst |, ,$(pair))))))

TSAN_TEST_EXECUTABLES := $(addprefix $(TSAN_APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TEST_NAMES)))
# halt_on_error: the first report ends the program with exitcode, so a race is
# a failed program and not a warning in a passing log.
TSAN_RUN_OPTIONS := halt_on_error=1 exitcode=66 second_deadlock_stack=1

# LD_BIND_NOW: a call bound at its first use has the loader save the processor's vector
# registers on the stack, with whatever a copy left in them, which the wiping tests
# find. The released libraries are linked `-z now` and bind nothing late.
test-tsan: $(call chosen,$(TSAN_TEST_EXECUTABLES)) ## Build with ThreadSanitizer and run the tests (every Ghoti.io dependency in PREFIX built with it too)
	@sh tools/require-tsan-deps.sh $(firstword $(call chosen,$(TSAN_TEST_EXECUTABLES))) "$(LIB_INSTALL_PATH)/$(SUITE)"
	@$(RUN_TESTS) --title 'ThreadSanitizer' --logs $(TSAN_BUILD_DIR)/logs \
		--env LD_PRELOAD= --env TSAN_OPTIONS="$(TSAN_RUN_OPTIONS)" --env LD_BIND_NOW=1 \
		--env LD_LIBRARY_PATH="$(LIB_INSTALL_PATH)/$(SUITE)$(if $(DEP_LIB_DIRS),:$(DEP_LIB_DIRS))" \
		$(call chosen,$(TSAN_TEST_EXECUTABLES))

# The sanitizer trees are built with their own flags (-O1 and the
# instrumentation), and with -Werror a warning that only those flags raise
# fails test-asan or test-tsan while `make test` passes; that goes unseen until
# someone runs them, because nothing else builds the trees. So `make test`
# builds every sanitizer test program, library objects and test objects and the
# link, without running them: running is test-asan's and test-tsan's job. Linux
# only, where the sanitizers are part of the toolchain.
check-sanitizer-build: ## Fail if the ASan+UBSan or ThreadSanitizer test programs stop building
ifeq ($(OS_NAME), Linux)
check-sanitizer-build: $(ASAN_TEST_EXECUTABLES) $(TSAN_TEST_EXECUTABLES)
	@printf 'The ASan+UBSan and ThreadSanitizer test programs build.\n'
else
	@printf 'check-sanitizer-build: skipped (Linux only)\n'
endif

####################################################################
# Fuzzing (libFuzzer)
####################################################################
#
# The library is rebuilt with -fsanitize=fuzzer-no-link rather than linking
# the ordinary archive: libFuzzer steers its mutations by the coverage it
# observes, and a harness linked against uninstrumented objects sees none of
# the library's branches.
FUZZ_CC ?= clang
FUZZ_CXX ?= clang++
FUZZ_CC_OK := $(shell command -v $(FUZZ_CC) 2>/dev/null)
# -fstrict-aliasing is named so that the fuzz tree's aliasing assumption is
# stated rather than inherited from the fuzzing compiler's default. This line
# carries -w, so the fuzz tree is not a warning gate.
#
# -fno-sanitize-recover is not optional. Without it UBSan prints and the run
# goes on, libFuzzer sees no crash, and a campaign with undefined behavior in
# its log exits 0; check-fuzz-ub holds the flags to it. implicit-conversion is
# clang's and not GCC's, so it is asked for here, where the compiler has it.
FUZZ_EXTRA := $(shell printf 'int probe(void);\n' | \
	$(FUZZ_CC) -fsanitize=implicit-conversion -x c -c -o /dev/null - >/dev/null 2>&1 && \
	printf '%s' '-fsanitize=implicit-conversion -fno-sanitize-recover=implicit-conversion')
FUZZ_SAN := -fsanitize=address,$(UBSAN_CHECKS) -fno-sanitize-recover=$(UBSAN_CHECKS) $(FUZZ_EXTRA) \
	-fno-omit-frame-pointer -g -O1 -fstrict-aliasing
FUZZ_LIB_FLAGS := $(FUZZ_SAN) -fsanitize=fuzzer-no-link
FUZZ_BIN_FLAGS := $(FUZZ_SAN) -fsanitize=fuzzer
FUZZ_DIR := $(BUILD_DIR)/fuzz
FUZZ_OBJ_DIR := $(FUZZ_DIR)/objects
FUZZ_FLAGS_STAMP := $(FUZZ_OBJ_DIR)/.flags
FUZZ_APP_DIR := $(FUZZ_DIR)/apps
FUZZ_OBJECTS := $(patsubst src/%.c,$(FUZZ_OBJ_DIR)/%.o,$(SOURCES))
FUZZ_CORPUS := tests/fuzz/corpus

# A smoke-test length by default; for a real campaign: make fuzz FUZZ_TIME=3600
FUZZ_TIME ?= 60
# More options for libFuzzer; -runs=0 only goes over the corpus.
FUZZ_ARGS ?=

FUZZ_DEPFILES := $(FUZZ_OBJECTS:.o=.d) \
	$(patsubst tests/fuzz/%.cpp,$(FUZZ_APP_DIR)/%.d,$(wildcard tests/fuzz/fuzz_*.cpp))
-include $(FUZZ_DEPFILES)

$(FUZZ_OBJ_DIR)/%.o: src/%.c $(FUZZ_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_LIB_FLAGS) -std=c17 -w $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

# $1 = harness basename (fuzz_core), $2 = target suffix (core)
define fuzz-rule
fuzz-$2: ## Build the $2 fuzz harness (requires clang)
fuzz-$2: $$(FUZZ_APP_DIR)/$1

$$(FUZZ_APP_DIR)/$1: tests/fuzz/$1.cpp $$(FUZZ_OBJECTS) $$(FUZZ_FLAGS_STAMP) | $$(LIBVER_GEN)
	@if [ -z "$$(FUZZ_CC_OK)" ]; then \
		echo "fuzzing requires $$(FUZZ_CXX); install clang or set FUZZ_CC/FUZZ_CXX" >&2; \
		exit 1; \
	fi
	@mkdir -p $$(@D)
	$$(FUZZ_CXX) $$(FUZZ_BIN_FLAGS) -std=c++20 -w $$(INCLUDE) -MMD -MP -MT $$@ -MF $$(@D)/$1.d \
		-o $$@ $$< $$(FUZZ_OBJECTS) $$(DEP_LIBS)

fuzz-run-$2: ## Run the $2 fuzzer for $$(FUZZ_TIME) seconds, seeded from its corpus
fuzz-run-$2: $$(FUZZ_APP_DIR)/$1
	@mkdir -p $$(FUZZ_DIR)/found/$2 $$(FUZZ_DIR)/artifacts
	@printf '\n### Fuzzing $2 for $$(FUZZ_TIME)s ###\n'
	@LD_LIBRARY_PATH="$$(TEST_LD_PATH)" $$(FUZZ_APP_DIR)/$1 $$(FUZZ_DIR)/found/$2 $$(FUZZ_CORPUS)/$2 \
		-max_total_time=$$(FUZZ_TIME) -print_final_stats=1 -artifact_prefix=$$(FUZZ_DIR)/artifacts/$2- $$(FUZZ_ARGS)
endef

$(eval $(call fuzz-rule,fuzz_core,core))
$(eval $(call fuzz-rule,fuzz_h1_engine,h1_engine))
$(eval $(call fuzz-rule,fuzz_h2_engine,h2_engine))
$(eval $(call fuzz-rule,fuzz_forwarded,forwarded))
$(eval $(call fuzz-rule,fuzz_early,early))

fuzz: fuzz-run-core fuzz-run-h1_engine fuzz-run-h2_engine fuzz-run-forwarded fuzz-run-early ## Build and run every fuzzer for $(FUZZ_TIME) seconds each

# One harness with an overflow in it, built with the flags the fuzzers use, has
# to exit nonzero, and the same without it to exit 0: a gate that fails for
# another reason, a link error say, measures nothing. Skipped, and it says so,
# where there is no clang.
check-fuzz-ub: ## Fail unless the fuzz flags make undefined behavior a failing run
	@if command -v $(FUZZ_CC) >/dev/null 2>&1 && command -v $(FUZZ_CXX) >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory check-fuzz-ub-run; \
	else \
		printf 'check-fuzz-ub: SKIPPED: it needs %s and %s, so the fuzz flags are not gated here\n' \
			'$(FUZZ_CC)' '$(FUZZ_CXX)' >&2; \
	fi

FUZZ_UB_DIR := $(BUILD_DIR)/fuzzub
check-fuzz-ub-run:
	@rm -rf $(FUZZ_UB_DIR) && mkdir -p $(FUZZ_UB_DIR)/seed && printf 'A' > $(FUZZ_UB_DIR)/seed/one
	@for kind in ub:int clean:unsigned; do \
		printf '#include <cstddef>\n#include <cstdint>\nextern "C" int LLVMFuzzerTestOneInput(const uint8_t * d, size_t n) {\n  static %s v = 0x7ffffff0;\n  if (n > 0) { v += d[0] | 0x10; }\n  return v == 0 ? 0 : 0;\n}\n' \
			"$${kind#*:}" > $(FUZZ_UB_DIR)/$${kind%:*}.cpp; \
		$(FUZZ_CXX) $(FUZZ_BIN_FLAGS) -std=c++20 -w -o $(FUZZ_UB_DIR)/$${kind%:*} $(FUZZ_UB_DIR)/$${kind%:*}.cpp || { \
			printf 'check-fuzz-ub: a probe did not build, so this measures nothing\n' >&2; exit 1; }; \
	done
	@if ! $(FUZZ_UB_DIR)/clean $(FUZZ_UB_DIR)/seed -runs=0 -artifact_prefix=$(FUZZ_UB_DIR)/ >/dev/null 2>&1; then \
		printf 'check-fuzz-ub: the control failed, so a failure proves nothing\n' >&2; exit 1; \
	fi
	@if $(FUZZ_UB_DIR)/ub $(FUZZ_UB_DIR)/seed -runs=0 -artifact_prefix=$(FUZZ_UB_DIR)/ >/dev/null 2>&1; then \
		printf 'check-fuzz-ub: a planted signed overflow ran to exit 0, so no campaign can fail on undefined behavior\n' >&2; exit 1; \
	fi
	@printf 'check-fuzz-ub: planted undefined behavior fails the run, and the control does not\n'

fuzz-clean: ## Remove the fuzz build (keeps the corpus)
	-@rm -rf $(FUZZ_DIR)

####################################################################
# Install
####################################################################

LDCONF_INSTALL_PATH ?= /etc/ld.so.conf.d
PC_REQUIRES := $(DEP_PCS)
PKGCONFIG_INSTALL_PATH ?= $(PC_INSTALL_PATH)

install: all ## Install the library
	@mkdir -p $(LIB_INSTALL_PATH)/$(SUITE)
ifeq ($(OS_NAME), Linux)
	@cp $(APP_DIR)/$(TARGET) $(LIB_INSTALL_PATH)/$(SUITE)/
	@ln -f -s $(TARGET) $(LIB_INSTALL_PATH)/$(SUITE)/$(SO_NAME)
	@ln -f -s $(SO_NAME) $(LIB_INSTALL_PATH)/$(SUITE)/$(BASE_NAME)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then mkdir -p $(LDCONF_INSTALL_PATH); fi
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then echo "$(LIB_INSTALL_PATH)/$(SUITE)" > $(LDCONF_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).conf; fi
endif
ifeq ($(OS_NAME), Windows)
	@mkdir -p $(BIN_INSTALL_PATH) $(LIB_INSTALL_PATH)/$(SUITE)
	@cp $(APP_DIR)/$(TARGET).a $(LIB_INSTALL_PATH)/$(SUITE)/
	@cp $(APP_DIR)/$(TARGET) $(BIN_INSTALL_PATH)/
endif
	@rm -rf $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@mkdir -p $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@if [ -d include/ghoti.io ]; then \
		cp -r include/ghoti.io $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)/ ; \
	fi
	@if [ -d $(GEN_DIR)/ghoti.io ]; then \
		cp -r $(GEN_DIR)/ghoti.io $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)/ ; \
	fi
	@mkdir -p $(PKGCONFIG_INSTALL_PATH)
	@cat pkgconfig/$(SUITE)-$(PROJECT).pc | sed 's/(SUITE)/$(SUITE)/g; s/(PROJECT)/$(PROJECT)/g; s/(BRANCH)/$(BRANCH)/g; s/(VERSION)/$(VERSION)/g; s|(PC_LIB_DIR)|$(PC_LIB_DIR)|g; s|(PC_INCLUDE_DIR)|$(PC_INCLUDE_DIR)|g; s|(REQUIRES)|$(PC_REQUIRES)|g' > $(PKGCONFIG_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).pc
ifeq ($(OS_NAME), Linux)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then ldconfig >> /dev/null 2>&1; fi
endif
	@echo "Ghoti.io $(PROJECT)$(BRANCH) installed"

uninstall: ## Delete the installed files
ifeq ($(OS_NAME), Linux)
	@rm -f $(LIB_INSTALL_PATH)/$(SUITE)/$(BASE_NAME)*
	@rm -f $(LDCONF_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).conf
endif
ifeq ($(OS_NAME), Windows)
	@rm -f $(LIB_INSTALL_PATH)/$(SUITE)/$(TARGET).a
	@rm -f $(BIN_INSTALL_PATH)/$(TARGET)
endif
	@rm -rf $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@rm -f $(PKGCONFIG_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).pc
ifeq ($(OS_NAME), Linux)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then ldconfig >> /dev/null 2>&1; fi
endif
	@echo "Ghoti.io $(PROJECT)$(BRANCH) has been uninstalled"

debug: ## Build in DEBUG mode
	make all BUILD=debug

install-debug: ## Install the DEBUG library
	make install BUILD=debug

uninstall-debug: ## Uninstall the DEBUG library
	make uninstall BUILD=debug

test-debug: ## Run the tests in DEBUG mode
	make test BUILD=debug

test-valgrind-debug: ## Valgrind in DEBUG mode
	make test-valgrind BUILD=debug

watch-debug: ## Watch and rebuild in DEBUG mode
	make watch BUILD=debug

test-watch-debug: ## Watch and test in DEBUG mode
	make test-watch BUILD=debug

docs: ## Generate documentation under docs/
	doxygen

docs-pdf: docs ## Generate the PDF manual
	cd ./docs/latex/ && make
	mv -f ./docs/latex/refman.pdf ./docs/$(SUITE)-$(PROJECT)$(BRANCH)-docs.pdf

cloc: ## Count the lines of code used in the project
	cloc src include tests Makefile

# COVERAGE_MIN is the lowest total that passes. The reasons are held against
# what did not run when their file is there; COVERAGE_ARGS=--write adds rows.
COVERAGE_MIN ?= 0
COVERAGE_ARGS ?=
coverage: ## Build instrumented, run the tests, and report line coverage and every line not run
	@mkdir -p $(COV_BUILD_DIR)
	@find $(COV_BUILD_DIR) -name '*.gcda' -delete 2> /dev/null || true
	@$(MAKE) --no-print-directory test TEST_GATES= \
		BUILD_DIR=$(COV_BUILD_DIR) \
		EXTRA_CFLAGS="--coverage -O0 -fprofile-update=atomic" \
		EXTRA_LDFLAGS="--coverage" > $(COV_BUILD_DIR).log 2>&1 || { \
		tail -60 $(COV_BUILD_DIR).log; printf 'coverage: the instrumented test run failed; no report\n' >&2; exit 1; }
	@$(PYTHON) -B tools/coverage.py $(COV_BUILD_DIR)/objects --min $(COVERAGE_MIN) \
		--reasons tools/coverage-unexecuted.tsv --report $(COV_BUILD_DIR).unexecuted $(COVERAGE_ARGS)

clean: ## Remove the build directories
	-@rm -rf ./build

help: ## Display this help
	@grep -E '^[ a-zA-Z0-9_-]+:.*?## .*$$' Makefile | sort | sed 's/\([^:]*\):.*## \(.*\)/\1:\2/' | awk -F: '{printf "%-22s %s\n", $$1, $$2}'

####################################################################
# Flag stamps. At the end so they are not the default goal, and so the
# directories they name have already been assigned.
####################################################################

.PHONY: force-flags

$(FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CXX) $(LIB_CFLAGS) $(CFLAGS) $(CXXFLAGS) $(LDFLAGS) $(INCLUDE) $(SELF_LIBRARY) $(DEP_LIBS) $(AS_NEEDED) $(TESTFLAGS) $(TEST_LDFLAGS) $(OS_SPECIFIC_LIBRARY_NAME_FLAG)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(ASAN_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CXX) $(ASAN_CFLAGS) $(ASAN_CXXFLAGS) $(ASAN_LDFLAGS) $(INCLUDE) $(ASAN_SELF_LIBRARY) $(DEP_LIBS) $(TESTFLAGS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(TSAN_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CXX) $(TSAN_CFLAGS) $(TSAN_CXXFLAGS) $(TSAN_LDFLAGS) $(INCLUDE) $(TSAN_SELF_LIBRARY) $(DEP_LIBS) $(TESTFLAGS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(FUZZ_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(FUZZ_CC) $(FUZZ_CXX) $(FUZZ_SAN) $(FUZZ_LIB_FLAGS) $(FUZZ_BIN_FLAGS) $(INCLUDE) $(DEP_LIBS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@
