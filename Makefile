# cosmo-disasm Makefile
# Builds a cross-platform disassembler library using Cosmopolitan Libc
#
# Usage:
#   make              - Build static library and test program
#   make lib          - Build static library only
#   make test         - Build and run tests
#   make clean        - Remove build artifacts
#   make install      - Install to PREFIX (default: /opt/cosmo)
#   make toolchain    - Fetch the pinned cosmocc (cosmocc.mk) into .cosmocc/

include cosmocc.mk
COSMOCC_DIR ?= .cosmocc/$(COSMOCC_VERSION)

ifeq ($(origin CC),default)
CC := $(COSMOCC_DIR)/bin/cosmocc
endif
ifeq ($(notdir $(CC)),cosmocc)
AR := $(patsubst %cosmocc,%cosmoar,$(CC))
ifneq ($(filter-out toolchain clean,$(or $(MAKECMDGOALS),all)),)
ifeq ($(findstring (GCC) $(COSMOCC_GCC),$(shell $(CC) --version 2>/dev/null)),)
$(error $(CC) is not cosmocc $(COSMOCC_VERSION); run: make toolchain)
endif
endif
endif
CFLAGS = -Wall -Wextra -O2 -I$(SRCDIR) -Iinclude

# Directories
SRCDIR = src
BUILDDIR = build
TESTDIR = test

# Source files
SRCS = $(SRCDIR)/cosmo_disasm.c \
       $(SRCDIR)/cosmo_disasm_x86.c \
       $(SRCDIR)/cosmo_disasm_arm64.c

OBJS = $(patsubst $(SRCDIR)/%.c,$(BUILDDIR)/%.o,$(SRCS))

# Library output
LIB = $(BUILDDIR)/libcosmo_disasm.a

# Test program
TEST_SRC = $(TESTDIR)/test_disasm.c
TEST_PROG = $(BUILDDIR)/test_disasm.com

# Install prefix
PREFIX ?= /opt/cosmo

.PHONY: all lib test clean install dirs toolchain

all: dirs lib $(TEST_PROG)

dirs:
	@mkdir -p $(BUILDDIR) $(TESTDIR)

lib: dirs $(LIB)

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

$(BUILDDIR)/%.o: $(SRCDIR)/%.c
	$(CC) $(CFLAGS) -c $< -o $@

$(TEST_PROG): $(TEST_SRC) $(LIB)
	$(CC) $(CFLAGS) $< -L$(BUILDDIR) -lcosmo_disasm -o $@

test: $(TEST_PROG)
	@echo "Running tests..."
	./$(TEST_PROG)

toolchain:
	sh scripts/download-cosmocc.sh $(COSMOCC_DIR) $(COSMOCC_VERSION) $(COSMOCC_SHA256)

clean:
	rm -rf $(BUILDDIR)

install: lib
	install -d $(PREFIX)/lib $(PREFIX)/include
	install -m 644 $(LIB) $(PREFIX)/lib/
	install -m 644 include/cosmo_disasm.h $(PREFIX)/include/

# Debug build
debug: CFLAGS += -g -DDEBUG
debug: all

# Windows-specific targets
ifeq ($(OS),Windows_NT)
    # Use PowerShell mkdir on Windows
    dirs:
		@if not exist $(BUILDDIR) mkdir $(BUILDDIR)
		@if not exist $(TESTDIR) mkdir $(TESTDIR)
    clean:
		@if exist $(BUILDDIR) rmdir /s /q $(BUILDDIR)
endif
