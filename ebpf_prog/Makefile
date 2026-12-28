# OpenSnitch eBPF programs - BPF CO-RE build.
#
# The programs are compiled once against the BTF type information of a kernel
# (vmlinux.h, generated from the build host's own BTF by default) and relocated
# by libbpf to whatever kernel loads them (BPF CO-RE), so a single object works
# across kernel versions. The old build compiled the kernel headers for the
# host target and then ran `llc -march=bpf` on the host IR; that path broke with
# clang/LLVM 23, which turned the data-layout mismatch into a fatal error, and
# it also failed to compile recent kernel headers for the host target (see
# issue #1686). Compiling with `clang --target=bpf` against vmlinux.h avoids
# both problems.
#
# Requirements:
#   - clang (>= 12, for CO-RE)
#   - bpftool (to generate vmlinux.h)
#   - a kernel built with BTF (CONFIG_DEBUG_INFO_BTF=y) for the default
#     VMLINUX_BTF, or pass VMLINUX_BTF=/path/to/vmlinux to use another kernel.

CLANG       ?= clang
BPFTOOL     ?= bpftool
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux
# BPF instruction set. v1 is the most portable (oldest kernels); raise it
# (v2/v3) to allow newer instructions if you only target newer kernels.
MCPU        ?= v1

KERNEL_ARCH ?= $(shell uname -m)

# __TARGET_ARCH_* selects the PT_REGS_* register layout in bpf_tracing.h.
# ARCH_DEF sets the __x86_64__/__i386__/__arm__/__aarch64__ macro that the
# programs test directly; clang --target=bpf does not define it.
ifeq ($(KERNEL_ARCH),x86_64)
	TARGET_ARCH := x86
	ARCH_DEF := -D__x86_64__
else ifeq ($(KERNEL_ARCH),i686)
	TARGET_ARCH := x86
	ARCH_DEF := -D__i386__
else ifeq ($(KERNEL_ARCH),aarch64)
	TARGET_ARCH := arm64
	ARCH_DEF := -D__aarch64__
else ifeq ($(KERNEL_ARCH),armv7l)
	TARGET_ARCH := arm
	ARCH_DEF := -D__arm__
else ifeq ($(KERNEL_ARCH),armv8l)
	TARGET_ARCH := arm
	ARCH_DEF := -D__arm__
else ifeq ($(KERNEL_ARCH),loongarch64)
	TARGET_ARCH := loongarch
else ifeq ($(KERNEL_ARCH),riscv64)
	TARGET_ARCH := riscv
else ifeq ($(KERNEL_ARCH),s390x)
	TARGET_ARCH := s390
endif

SRC := $(wildcard *.c)
BIN := $(SRC:.c=.o)

CFLAGS = --target=bpf -D__TARGET_ARCH_$(TARGET_ARCH) $(ARCH_DEF) \
	-mcpu=$(MCPU) -I. \
	-Wall -Wno-unused-value -Wno-pointer-sign \
	-Wno-compare-distinct-pointer-types \
	-Wno-gnu-variable-sized-type-not-at-end \
	-Wno-address-of-packed-member \
	-Wno-tautological-compare \
	-Wno-unknown-warning-option \
	-Wno-missing-declarations \
	-fno-stack-protector -g -O2

$(info ebpf_prog CO-RE build:)
$(info   KERNEL_ARCH = $(KERNEL_ARCH))
$(info   TARGET_ARCH = $(TARGET_ARCH))
$(info   VMLINUX_BTF = $(VMLINUX_BTF))
$(info   MCPU        = $(MCPU))

all: $(BIN)

vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

$(BIN): %.o: %.c vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(BIN) vmlinux.h

.SUFFIXES:
