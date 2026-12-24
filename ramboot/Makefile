# ramboot.ko - freestanding x86-32 warm-jump module for the Logitech Revue.
#
# Built with a stock Linux host gcc (no kernel source tree required). The
# resulting .ko is loaded into stock Google TV 2.6.35.14 via nandpwn+
# revue-insmod, so it must present the exact ELF sections that kernel's
# loader checks: .gnu.linkonce.this_module (with the 2.6.35 struct layout
# hand-crafted in ramboot.c) and .modinfo with a matching vermagic.
#
# CI must install gcc-multilib (for -m32 on an x86_64 host) or gcc-i686-*.

CC          ?= gcc
STRIP       ?= strip

# vermagic MUST match the TARGET kernel's. The default here is the stock
# Revue kernel's string (with trailing space). Override at build time for a
# QEMU stand-in kernel, e.g.:
#   make RAMBOOT_VERMAGIC='2.6.35.14 SMP preempt mod_unload '
RAMBOOT_VERMAGIC ?= 2.6.35.14-g701bc01 SMP preempt mod_unload ATOM

CFLAGS_COMMON = -m32 \
                -nostdinc \
                -ffreestanding \
                -fno-pic \
                -fno-stack-protector \
                -fno-asynchronous-unwind-tables \
                -fno-common \
                -mregparm=3 \
                -Os \
                -Wall \
                -Wno-unused-parameter \
                -std=gnu99

all: ramboot.ko ramboot_trace_only.ko

ramboot.o: ramboot.c
	$(CC) $(CFLAGS_COMMON) \
	    -DRAMBOOT_VERMAGIC='"$(RAMBOOT_VERMAGIC) "' \
	    -c ramboot.c -o ramboot.o

# Trace-only diagnostic build: init_module writes one line to
# /data/local/tmp/ramboot_trace.log via the same k_write / addr_limit path
# the full build uses, then returns -1 so the module unloads before any
# kexec jump. Lets us isolate "is the on-disk trace mechanism working?"
# from "does the full init get far enough to call it?".
ramboot_trace_only.o: ramboot.c
	$(CC) $(CFLAGS_COMMON) \
	    -DRAMBOOT_VERMAGIC='"$(RAMBOOT_VERMAGIC) "' \
	    -DRAMBOOT_TRACE_ONLY \
	    -c ramboot.c -o ramboot_trace_only.o

# The stock Revue module loader accepts a plain relocatable .o as a .ko so
# long as it carries the magic sections ramboot.c builds by hand.
ramboot.ko: ramboot.o
	cp ramboot.o ramboot.ko

ramboot_trace_only.ko: ramboot_trace_only.o
	cp ramboot_trace_only.o ramboot_trace_only.ko

clean:
	rm -f ramboot.o ramboot.ko ramboot_trace_only.o ramboot_trace_only.ko

.PHONY: all clean
