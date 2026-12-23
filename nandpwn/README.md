# nandpwn - Logitech Revue local root exploit

Originally by [Dan Rosenberg](https://github.com/djrbliss/revue).

This fork fixes five bugs that caused the original exploit to fail on
modern toolchains and when run via `adb shell` after boot.

## What it does

The exploit uses the CE4100's Denali NAND flash controller to DMA a
NAND page into the running kernel's `thread_info` structure, expanding
`addr_limit` past the user/kernel boundary.  With full address space
access it overwrites `restart_block.fn` with a `commit_creds(0)`
payload and triggers it via `restart_syscall`.

## Bugs fixed

1. **DMA_DONE never fires.**  Stale IRQ status bits (outside `irq[0].en`)
   accumulate in the Denali controller and block `DMA_DONE` from
   asserting.  Fixed by clearing only the stale/disabled bits before
   enabling DMA, so the kernel's live interrupts are not stolen.

2. **Post-DMA SYSENTER crash.**  The 2 KB DMA overwrites `sysenter_return`
   in `thread_info`.  Any libc function that returns from a system call
   via SYSENTER jumps to the corrupted address.  Fixed by using `int
   $0x80` for all post-DMA system calls (via `fake_sys`), which was
   already in the original code for `getprivs` but not for output or
   `execve`.

3. **Demand-paging crash.**  The statically linked binary is ~1 MB, but
   Android's `RLIMIT_MEMLOCK` is ~64 KB, so `mlockall` fails.  Code
   pages are demand-faulted from NAND, and a page fault during the
   exploit races with the NAND controller access.  Fixed by reading the
   binary via `/proc/self/exe` before the exploit to warm the page
   cache, and re-warming after the settle delay.

4. **Multiple DMA operations crash the box.**  Each DMA access to the NAND
   controller contends with the kernel's NAND driver.  Three or more
   accesses reliably causes IRQ/DMA state corruption and a hard lockup.
   Fixed by targeting a single known-good erased page (all `0xFF`,
   confirmed by `scan-test`) instead of a random page, so only one DMA
   is needed.

5. **`/proc/self/maps` parsing crash.**  The original `fgets` loop to find
   the vdso base pulled in musl library code pages via demand-paging
   during boot NAND activity.  Fixed by reading the vdso address from
   `/proc/self/auxv` (`AT_SYSINFO_EHDR`), which uses only `open`/`read`/
   `close`.

## Configuration

The `TARGET_PAGE` define in `nandpwn.c` must name a NAND page whose
first 4 bytes are `>= 0x80000000`.  An erased page (all `0xFF`) is
ideal.  Use `scan-test` to find one:

```
adb push scan-test /data/local/tmp/
adb shell chmod 755 /data/local/tmp/scan-test
adb shell /data/local/tmp/scan-test
```

Pages marked `GOOD` are candidates.  Erased pages are stable across
reboots.

## Building

Requires [Zig](https://ziglang.org/) (for its bundled musl cross-compiler):

```
make
adb push nandpwn /data/local/tmp/
adb shell chmod 755 /data/local/tmp/nandpwn
adb shell /data/local/tmp/nandpwn
```

Or with any i686-linux-musl cross toolchain:

```
make CC="i686-linux-musl-gcc" CFLAGS="-static -O2"
```

## Expected output

```
[*] Waiting for NAND settle...
[+] commit_creds resolved to 0x80146560
[+] prepare_kernel_cred resolved to 0x801467c0
[*] Resolved vdso to 777ac000
[*] Kernel stack found at: 911ae000
[*] Clobbering physical address 111ae018
[+] Firing DMA: page 0x268c -> phys 0x111ae018
[+] DMA complete
[+] restart_block overwritten
[*] survived restart
[+] Got root!
#
```

## Notes

- The 20-second settle delay is needed for the NAND controller to
  quiesce after boot.  Skipping it causes demand-paging races.
- Only ONE DMA operation per boot is safe.  If the exploit fails, power
  cycle the box and try again -- do not retry in the same session.
- The exploit targets kernel 2.6.35.14 on the Logitech Revue
  (CE4100/Sodaville, 2G/2G user/kernel split).
