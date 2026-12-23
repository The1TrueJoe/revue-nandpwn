# Cross-compile for the Logitech Revue (CE4100, x86-32).
# Default: zig cc, static musl.  Override CC for a different toolchain.
CC      ?= zig cc -target x86-linux-musl
CFLAGS  ?= -static -O2 -Wno-implicit-function-declaration

all: nandpwn scan-test

nandpwn: nandpwn.c nand.c kstack.c leak.c nand.h kstack.h
	$(CC) $(CFLAGS) nandpwn.c nand.c kstack.c leak.c -o nandpwn

scan-test: scan-test.c nand.h
	$(CC) $(CFLAGS) scan-test.c -o scan-test

clean:
	rm -f nandpwn scan-test
