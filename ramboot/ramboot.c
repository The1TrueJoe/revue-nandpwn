/*
 * ramboot.c - freestanding x86-32 warm-jump module for the Logitech Revue
 *             (Intel Atom CE4100 "Sodaville"), stock Google TV Linux
 *             2.6.35.14-g701bc01 SMP.
 *
 * Boots a modern relocatable x86 bzImage + initramfs entirely from RAM, with
 * zero NAND writes: a power cycle always returns to the stock OS.
 *
 * Built freestanding (plain gcc -m32, no kernel source tree): it resolves a
 * handful of stock EXPORT_SYMBOL()s at insmod time and hand-crafts the ELF
 * sections the stock module loader checks (.gnu.linkonce.this_module with the
 * exact 2.6.35.14 struct layout, and a matching .modinfo vermagic). The warm
 * jump itself is the standard kexec-style relocate: dual-map, drop paging,
 * flat GDT, copy payload, enter the Linux 32-bit boot protocol.
 *
 * Staged by ramboot_boot.sh in /data/local/tmp/ramboot/:
 *   vmlinuz      modern relocatable x86 bzImage
 *   initrd       initramfs cpio.gz (optional)
 *   cmdline      kernel command line (optional)
 *   e820         "start_hex end_hex type_dec" per line, from /proc/iomem
 *   subarch      "4" for CE4100 (X86_SUBARCH_CE4100), else "0"
 *   ce4100.dtb   device tree blob passed as SETUP_DTB (optional)
 *   dryrun       if present: stage + validate, free, return without jumping
 *
 * SPDX-License-Identifier: GPL-2.0
 */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

/* Stock 2.6.35 exported symbols (kernel built -mregparm=3). */
extern int  printk(const char *fmt, ...);
extern int  snprintf(char *buf, unsigned long size, const char *fmt, ...);
extern void *filp_open(const char *name, int flags, int mode);
extern int  filp_close(void *filp, void *id);
/* kernel_read's second arg is loff_t (64-bit signed). Under -mregparm=3
 * that 64-bit value lands in edx:ecx (low:high), pushing `addr` and `count`
 * to the stack. Declaring it as `unsigned long` caused the kernel to see
 * offset = ((buf as u32) << 32) | off and rw_verify_area returned -EINVAL
 * on every call (bench 2026-12-24: "bad bzImage magic (rd=-22)"). */
extern int  kernel_read(void *file, long long offset, char *buf, unsigned long n);
extern int  vfs_write(void *file, const char *buf, unsigned long count, long long *pos);
extern unsigned long __get_free_pages(unsigned int gfp, unsigned int order);
extern void free_pages(unsigned long addr, unsigned int order);

/*
 * kernel_thread spawns a fresh kernel task with its own clean 4 KiB stack
 * page and a freshly-allocated thread_info (addr_limit inherited from the
 * caller, which under nandpwn is already KERNEL_DS -- exactly what we want
 * for filp_open on kernel .rodata paths and vfs_write on kernel buffers).
 *
 * Why this is the fix: nandpwn's DMA clobber writes ~2 KiB of 0xFF starting
 * at thread_info[24] of the caller's own thread, which corrupts
 *   addr_limit, restart_block, sysenter_return, previous_esp,
 *   and the bottom ~2 KiB of the current task's kernel stack.
 * sys_init_module -> load_module -> do_one_initcall -> our init_module runs
 * on that same corrupted stack. VFS operations inside init_module (e.g.
 * filp_open -> do_filp_open -> path_openat -> yaffs2 create) can drive the
 * stack pointer into the 0xFF bottom half, and anything that then reads
 * back a saved frame it did not itself push (for example, an interrupt
 * handler saving/restoring previous_esp on the 4 KiB-stack IRQ switch path)
 * reads 0xFF and faults.
 *
 * The fix: move all heavy lifting into a kernel_thread. kernel_thread
 * returns in the caller (parent) immediately with a child PID, and the
 * child runs on a *freshly allocated* thread_info + kernel-stack page,
 * untouched by the DMA. init_module itself does nothing stack-heavy -- it
 * just calls kernel_thread and returns 0 -- so the deep VFS path only ever
 * runs on the new clean stack.
 */
extern int  kernel_thread(int (*fn)(void *), void *arg, unsigned long flags);

/* ioremap for the UART0 beacon. On this kernel CONFIG_X86_PAE is on and
 * resource_size_t is u64, so the first arg lands in eax:edx under
 * -mregparm=3 and `size` goes in ecx. ioremap_nocache is the right flavour
 * for MMIO. */
extern void *ioremap_nocache(unsigned long long phys, unsigned long size);
extern void  iounmap(void *addr);

/*
 * UART0 beacon. Logitech Revue CE4100 debug UART at phys 0xdffe0200,
 * regs stride 4, 115200 8N1 already configured by stock (parent-session
 * bench, 2026-12-24). We just poll LSR (reg 5) THRE (bit 0x20) and write
 * THR (reg 0). All ck checkpoints call uart0_puts() alongside their
 * printk so an AD2 on the debug pad sees them even if netconsole is
 * dead -- which it will be after the warm jump. */
#define UART0_PHYS   0xdffe0200ULL
#define UART0_SIZE   0x20UL
#define UART0_THRE   0x20U         /* LSR bit */
static volatile u32 *ramboot_uart0 = 0;

static void uart0_init(void)
{
	void *p = ioremap_nocache(UART0_PHYS, UART0_SIZE);
	if (p)
		ramboot_uart0 = (volatile u32 *)p;
}

static void uart0_putc(char c)
{
	int spin;
	if (!ramboot_uart0)
		return;
	for (spin = 0; spin < 100000; spin++)
		if (ramboot_uart0[5] & UART0_THRE)
			break;
	ramboot_uart0[0] = (u32)(u8)c;
}

static void uart0_puts(const char *s)
{
	while (*s)
		uart0_putc(*s++);
}

/* Stock 2.6.35 module-param helpers for a hand-crafted __param entry. */
extern int  param_set_int(const char *val, void *kp);
extern int  param_get_int(char *buffer, void *kp);

/* 2.6.35 i386 struct kernel_param layout (20 bytes):
 *   +0  const char *name
 *   +4  u16 perm
 *   +6  u16 pad
 *   +8  int (*set)(const char *, void *)
 *  +12  int (*get)(char *, void *)
 *  +16  void *arg                 -- param_set_int reads this
 * The real struct uses `struct kernel_param *` in the function pointers;
 * our hand-rolled `void *` is wire-compatible because only kp->arg is
 * dereferenced by param_set_int/param_get_int. */
struct __attribute__((aligned(4))) ramboot_param {
	const char *name;
	u16 perm;
	u16 _pad;
	int (*set)(const char *, void *);
	int (*get)(char *, void *);
	void *arg;
};

/* linux/sched.h clone flags, replicated locally for the freestanding build. */
#define CLONE_FS       0x00000200
#define CLONE_FILES    0x00000400
#define CLONE_SIGHAND  0x00000800

#define PAGE_OFFSET  0x80000000UL          /* Revue stock kernel: 2G/2G split */
#define PAGE_SIZE    4096UL
#define GFP_KERNEL   0xD0U                 /* __GFP_WAIT|IO|FS on 2.6.35 i386 */
#define O_RDONLY     0
#define O_WRONLY     1
#define O_CREAT      0x40
#define O_TRUNC      0x200
#define O_APPEND     0x400
#define IS_ERR(p)    ((unsigned long)(p) >= (unsigned long)-4095L)

/*
 * Kernel-mode file-write primitive. vfs_write() expects a __user buffer, so
 * we flip the current task's addr_limit to KERNEL_DS (same mechanism
 * kernel_read uses internally) and restore it afterwards.
 *
 * On the Revue's 2.6.35 i386 kernel CONFIG_4KSTACKS=y, so THREAD_SIZE=4096
 * and thread_info sits at the 4 KiB-aligned base of the current thread's
 * stack. addr_limit lives at offset 24 in struct thread_info (same offset
 * the nandpwn exploit targets and the location the kstack leak math in
 * nandpwn/kstack.c assumes, via `test % 4096`).
 *
 * An 8 KiB mask here would silently select the wrong 4 KiB page half the
 * time -- "addr_limit" would land in random kernel memory 24 bytes past a
 * stale 8 KiB boundary, the thread's actual addr_limit would stay whatever
 * nandpwn left it, and vfs_write would reject every kernel-space buffer
 * with EFAULT. That is why earlier dump attempts left no file at all.
 */
#define THREAD_SIZE      4096UL
#define ADDR_LIMIT_OFF   24U
#define KERNEL_DS_SEG    0xFFFFFFFFUL

static inline unsigned long *ramboot_addr_limit(void)
{
	unsigned long esp;
	__asm__ __volatile__("movl %%esp, %0" : "=r"(esp));
	return (unsigned long *)((esp & ~(THREAD_SIZE - 1)) + ADDR_LIMIT_OFF);
}

static int k_write(void *f, const char *buf, unsigned long n, long long *pos)
{
	unsigned long *al = ramboot_addr_limit();
	unsigned long saved = *al;
	int r;
	*al = KERNEL_DS_SEG;
	r = vfs_write(f, buf, n, pos);
	*al = saved;
	return r;
}

/*
 * trace=1 module param. Default 0: ramboot_trace(), write_prejump_dump(),
 * and the dryrun sentinel check all become no-ops, so a stock -m insmod
 * does ZERO filp_open against /data/local/tmp between kthread entry and
 * the warm jump. Any NAND I/O there is fatal post-DMA (the NAND controller
 * state is undefined), so default off.
 *
 * To turn trace+dump back on for a debug run:
 *     revue-insmod ramboot.ko trace=1 kernel=... initrd=...
 * The trace file still uses O_APPEND (no O_SYNC) and the dump O_TRUNC
 * (no O_SYNC): fewer forced NAND transactions, same observable file.
 */
static int ramboot_trace_enabled = 0;
static const char __param_str_trace[] = "trace";
__attribute__((section("__param"), used, aligned(4)))
static const struct ramboot_param __param_trace = {
	.name = __param_str_trace,
	.perm = 0644,
	.set  = (int (*)(const char *, void *))param_set_int,
	.get  = (int (*)(char *, void *))param_get_int,
	.arg  = &ramboot_trace_enabled,
};

/*
 * dryrun=1: do the full staging (vmlinuz / initrd / cmdline / e820 /
 * subarch / dtb reads, page allocs, boot_params build, trampoline
 * setup), printk a KERN_ALERT summary of everything we'd hand to the
 * target kernel, then free and return WITHOUT jumping. No /data writes
 * on this path -- same hazard as the trace file.
 *
 * Load with:   revue-insmod ramboot.ko dryrun=1
 * Read result: dmesg (grep "^<1>ramboot:" or "^ramboot:")
 */
static int ramboot_dryrun = 0;
static const char __param_str_dryrun[] = "dryrun";
__attribute__((section("__param"), used, aligned(4)))
static const struct ramboot_param __param_dryrun = {
	.name = __param_str_dryrun,
	.perm = 0644,
	.set  = (int (*)(const char *, void *))param_set_int,
	.get  = (int (*)(char *, void *))param_get_int,
	.arg  = &ramboot_dryrun,
};

/*
 * Append-one-line heartbeat trace. Each milestone in init_module writes a
 * single line ("stage=<name>\n") to /data/local/tmp/ramboot_trace.log so a
 * post-mortem on a silent target tells us how far init_module got. O_APPEND
 * lets the stock kernel do the position bookkeeping; every call is
 * open+write+close, which is slow but robust: a crash mid-trace still
 * leaves a valid prefix on disk. Failures are deliberately silent.
 *
 * No-op unless trace=1 was passed to insmod.
 */
static void ramboot_trace(const char *stage)
{
	void *f;
	long long pos = 0;
	char buf[96];
	int n, i;

	if (!ramboot_trace_enabled)
		return;

	f = filp_open("/data/local/tmp/ramboot_trace.log",
		      O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (IS_ERR(f))
		return;

	/* Hand-rolled "stage=<stage>\n" so we don't depend on snprintf. */
	n = 0;
	buf[n++] = 's'; buf[n++] = 't'; buf[n++] = 'a'; buf[n++] = 'g';
	buf[n++] = 'e'; buf[n++] = '=';
	for (i = 0; stage[i] && n < (int)sizeof(buf) - 2; i++)
		buf[n++] = stage[i];
	buf[n++] = '\n';

	k_write(f, buf, n, &pos);
	filp_close(f, 0);
}

/*
 * Payload destinations (phys). The kernel region is wide enough to hold the
 * compressed bzImage *and* its init_size scratch, which for a modern x86_32
 * kernel is typically ~24-28 MiB. Keep initrd far enough away to avoid any
 * chance of collision with the kernel's self-relocation.
 */
#define KERNEL_DST   0x02000000U           /* 32 MiB */
#define KERNEL_END   0x06000000U           /* 96 MiB -> 64 MiB window */
#define INITRD_DST   0x08000000U           /* 128 MiB */
#define INITRD_END   0x0C000000U           /* 192 MiB -> 64 MiB window */

#define STAGE_ORDER  5                     /* 128 KiB contiguous staging */
#define MAX_K_PAGES  4096                  /* <= 16 MiB kernel bzImage source */
#define MAX_I_PAGES  4096                  /* <= 16 MiB initrd source */
/*
 * The kernel/initrd destination windows sum to 128 MiB (two 64-MiB holes).
 * On a box where the allocator's hot free pool overlaps those windows,
 * every "clean" page we need forces us to park a colliding page in
 * rejects[] for the duration of the stage; freeing it back would let the
 * allocator hand us the SAME physical page again. 65536 slots = 256 MiB
 * of parked collisions, which covers the whole combined window twice
 * and leaves headroom for fragmentation. The 4.14 probe bzImage
 * (init_size ~15.3 MiB) hit the old 16384 cap head-on.
 */
#define MAX_REJECTS  65536
#define MAX_E820     48
#define MAX_DTB      32768

static void k_memset(void *d, int c, u32 n) { u8 *p = d; while (n--) *p++ = (u8)c; }
static void k_memcpy(void *d, const void *s, u32 n)
{ u8 *dd = d; const u8 *ss = s; while (n--) *dd++ = *ss++; }

static inline u32 v2p(void *v) { return (u32)((unsigned long)v - PAGE_OFFSET); }

static int collides(u32 p, u32 sz)
{
	u32 e = p + sz;
	if (p < 0x00100000U)                 return 1;   /* BIOS/EBDA/VGA */
	if (e > KERNEL_DST && p < KERNEL_END) return 1;
	if (e > INITRD_DST && p < INITRD_END) return 1;
	return 0;
}

/* 20-byte packed e820 entry, lives in boot_params at 0x2d0. */
struct __attribute__((packed)) e820e { u64 addr; u64 size; u32 type; };

/* SETUP_DTB header for boot_params->hdr.setup_data. */
struct __attribute__((packed)) setup_data { u64 next; u32 type; u32 len; };

/* Contiguous staging block (collision-free, physically contiguous). */
struct __attribute__((aligned(4096))) stage {
	u8  boot_params[4096];
	char cmdline[4096];
	u64 pae_pd[512];                     /* PAE: 512 x 2 MiB */
	u32 pse_pd[1024];                    /* non-PAE: 1024 x 4 MiB */
	u64 pae_pdpt[4] __attribute__((aligned(32)));
	u64 gdt[4] __attribute__((aligned(8)));
	u16 gdt_limit;
	u32 gdt_base __attribute__((packed));
	u8  tramp[2048] __attribute__((aligned(64)));
	u8  tramp_stack[4096] __attribute__((aligned(16)));
	u32 k_pages[MAX_K_PAGES];
	u32 i_pages[MAX_I_PAGES];
	struct setup_data dtb_hdr __attribute__((aligned(16)));
	u8  dtb[MAX_DTB];
};

/* Args handed to the trampoline (packed: asm reads fixed byte offsets). */
struct __attribute__((packed)) targs {
	u32 pae_pdpt_phys;   /* +0x00 */
	u32 pse_pd_phys;     /* +0x04 */
	u32 gdt_desc_phys;   /* +0x08 -> 6-byte lgdt descriptor */
	u32 stack_phys;      /* +0x0c */
	u32 k_pages_phys;    /* +0x10 */
	u32 k_count;         /* +0x14 */
	u32 k_dst;           /* +0x18 */
	u32 i_pages_phys;    /* +0x1c */
	u32 i_count;         /* +0x20 */
	u32 i_dst;           /* +0x24 */
	u32 bp_phys;         /* +0x28 */
	u32 entry;           /* +0x2c */
	u32 tramp_phys;      /* +0x30 */
};

static u32 rejects[MAX_REJECTS];
static u32 reject_n;
static u32 alloc_tries;                   /* total __get_free_pages(order=0) calls */
static u32 alloc_recycled;                /* collided pages we had to free back
                                           * because rejects[] was full */

static unsigned long alloc_clean(void)
{
	/*
	 * No per-call cap. Keep asking the allocator until it tells us it's
	 * out of memory. Collided pages are parked in rejects[] until the
	 * jump; once rejects[] is full we have to give colliding pages back
	 * (and the allocator may re-hand us the same page), which tracks
	 * via alloc_recycled so the failure diag says WHY we gave up.
	 */
	for (;;) {
		unsigned long v = __get_free_pages(GFP_KERNEL, 0);
		alloc_tries++;
		if (!v)
			return 0;
		if (!collides(v2p((void *)v), PAGE_SIZE))
			return v;
		if (reject_n < MAX_REJECTS) {
			rejects[reject_n++] = (u32)v;
		} else {
			free_pages(v, 0);
			alloc_recycled++;
			/*
			 * If we've burned through more recycles than there
			 * are pages in the collision window (2 * 64 MiB /
			 * 4 KiB = 32768), the allocator is handing us only
			 * window pages and the pool won't drain -- bail out.
			 */
			if (alloc_recycled > 65536)
				return 0;
		}
	}
}

static void free_rejects(void)
{
	u32 i;
	for (i = 0; i < reject_n; i++)
		free_pages(rejects[i], 0);
	reject_n = 0;
}

static int parse_hex(const char **pp, u64 *out)
{
	const char *p = *pp;
	u64 v = 0;
	int any = 0;
	while (*p == ' ' || *p == '\t')
		p++;
	if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
		p += 2;
	for (;;) {
		char c = *p;
		if (c >= '0' && c <= '9')      v = (v << 4) | (u64)(c - '0');
		else if (c >= 'a' && c <= 'f') v = (v << 4) | (u64)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') v = (v << 4) | (u64)(c - 'A' + 10);
		else break;
		any = 1;
		p++;
	}
	*pp = p;
	*out = v;
	return any;
}

static int contains(const char *line, const char *sub)
{
	const char *l, *s;
	while (*line && *line != '\n') {
		for (l = line, s = sub; *s && *l == *s; l++, s++)
			;
		if (!*s)
			return 1;
		line++;
	}
	return 0;
}

/* One top-level /proc/iomem line: "start-end : Name" (hex digit at col 0). */
static int iomem_line(const char *p, u64 *s, u64 *e, u32 *t)
{
	const char *q = p;
	char c = *q;

	if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
		return 0;
	if (!parse_hex(&q, s) || *q != '-')
		return 0;
	q++;
	if (!parse_hex(&q, e))
		return 0;
	if (contains(p, ": System RAM"))              *t = 1;
	else if (contains(p, ": reserved"))           *t = 2;
	else if (contains(p, ": ACPI Tables"))        *t = 3;
	else if (contains(p, ": ACPI Non-volatile"))  *t = 4;
	else return 0;
	return 1;
}

/*
 * Build e820 from an explicit /data/local/tmp/ramboot/e820 ("start end type" per line),
 * else parse /proc/iomem directly. scratch is a 4 KiB page. Guarantees usable
 * RAM below 1 MiB for the modern kernel's realmode trampoline.
 */
static int load_e820(struct stage *st, char *scratch)
{
	struct e820e *map = (struct e820e *)(st->boot_params + 0x2d0);
	u8 *nr = st->boot_params + 0x1e8;
	int n = 0, have_low = 0, explicit_map = 1, rd;
	void *f = filp_open("/data/local/tmp/ramboot/e820", O_RDONLY, 0);

	if (IS_ERR(f)) {
		explicit_map = 0;
		f = filp_open("/proc/iomem", O_RDONLY, 0);
	}
	if (!IS_ERR(f)) {
		rd = kernel_read(f, 0LL, scratch, PAGE_SIZE - 1);
		filp_close(f, 0);
		if (rd > 0) {
			const char *p = scratch;
			scratch[rd] = 0;
			while (*p && n < MAX_E820) {
				u64 s = 0, e = 0, t = 0;
				u32 ty = 0;
				while (*p == '\n' || *p == '\r')
					p++;
				if (!*p)
					break;
				if (explicit_map) {
					if (parse_hex(&p, &s) && parse_hex(&p, &e) &&
					    parse_hex(&p, &t) && e >= s) {
						map[n].addr = s;
						map[n].size = (e - s) + 1ULL;
						map[n].type = (u32)t;
						if (t == 1 && s < 0x100000ULL)
							have_low = 1;
						n++;
					}
				} else if (iomem_line(p, &s, &e, &ty) && e >= s) {
					map[n].addr = s;
					map[n].size = (e - s) + 1ULL;
					map[n].type = ty;
					if (ty == 1 && s < 0x100000ULL)
						have_low = 1;
					n++;
				}
				while (*p && *p != '\n')
					p++;
			}
		}
	}
	if (n == 0) {                        /* conservative 512 MiB fallback */
		map[0].addr = 0;             map[0].size = 0x0009FC00ULL; map[0].type = 1;
		map[1].addr = 0x0009FC00ULL;  map[1].size = 0x00000400ULL; map[1].type = 2;
		map[2].addr = 0x000F0000ULL;  map[2].size = 0x00010000ULL; map[2].type = 2;
		map[3].addr = 0x00100000ULL;  map[3].size = 0x1FF00000ULL; map[3].type = 1;
		*nr = 4;
		return 4;
	}
	if (!have_low && n <= MAX_E820 - 2) {   /* prepend low RAM for realmode */
		int i;
		for (i = n - 1; i >= 0; i--)
			map[i + 2] = map[i];
		map[0].addr = 0;             map[0].size = 0x0009FC00ULL; map[0].type = 1;
		map[1].addr = 0x0009FC00ULL;  map[1].size = 0x00000400ULL; map[1].type = 2;
		n += 2;
	}
	*nr = (u8)n;
	return n;
}

extern void ramboot_tramp(void);
extern void ramboot_tramp_end(void);

/*
 * Position-independent trampoline. Entered with EBX = phys(targs),
 * EDI = virt(targs), IF=0, paging ON. Uses EBX/EDI-relative addressing so
 * it keeps working across the paging-off transition.
 */
__asm__(
".section .text\n"
".align 16\n"
"ramboot_tramp:\n"
"	cli\n"
"	movb $0xff, %al\n"            /* mask both 8259 PICs */
"	outb %al, $0x21\n"
"	outb %al, $0xa1\n"
"	movl %cr4, %eax\n"
"	testl $0x20, %eax\n"          /* CR4.PAE? */
"	jz 1f\n"
"	movl 0x00(%edi), %eax\n"      /* PAE: load dual-mapped PDPT */
"	movl %eax, %cr3\n"
"	jmp 2f\n"
"1:\n"
"	orl $0x10, %eax\n"            /* ensure CR4.PSE */
"	movl %eax, %cr4\n"
"	movl 0x04(%edi), %eax\n"
"	movl %eax, %cr3\n"
"2:\n"
"	movl 0x30(%edi), %eax\n"      /* eax = phys(label 3) */
"	addl $(3f - ramboot_tramp), %eax\n"
"	jmp *%eax\n"
"3:\n"                                /* now at identity-mapped phys EIP */
"	movl %cr0, %eax\n"
"	andl $0x7fffffff, %eax\n"     /* CR0.PG = 0 */
"	movl %eax, %cr0\n"
"	jmp 4f\n"
"4:\n"
"	xorl %eax, %eax\n"
"	movl %eax, %cr3\n"
"	movl %cr4, %eax\n"
"	andl $0xffffffdf, %eax\n"     /* CR4.PAE = 0 */
"	movl %eax, %cr4\n"
	/* BEACON 'T' -- paging is off, CS from the old kernel GDT is still
	 * flat limit-4GB, so this direct MMIO write to UART0 THR works. */
"	pushl %eax\n"
"	pushl %edx\n"
"	movl $0xdffe0214, %edx\n"     /* LSR phys */
"20:	movzbl (%edx), %eax\n"
"	testb $0x20, %al\n"
"	jz 20b\n"
"	movl $0xdffe0200, %edx\n"     /* THR phys */
"	movb $0x54, (%edx)\n"          /* 'T' */
"	popl %edx\n"
"	popl %eax\n"
"	movl 0x08(%ebx), %eax\n"      /* lgdt flat 4 GiB */
"	lgdt (%eax)\n"
"	movl 0x0c(%ebx), %esp\n"
"	movl 0x30(%ebx), %eax\n"
"	addl $(5f - ramboot_tramp), %eax\n"
"	pushl $0x10\n"                /* reload CS = flat code */
"	pushl %eax\n"
"	lret\n"
"5:\n"
"	movw $0x18, %ax\n"            /* flat data segs */
"	movw %ax, %ds\n"
"	movw %ax, %es\n"
"	movw %ax, %fs\n"
"	movw %ax, %gs\n"
"	movw %ax, %ss\n"
"	cld\n"
	/* BEACON 'P' -- flat GDT loaded, all segment regs are our flat
	 * 4 GiB data; paging stays off from here. */
"	pushl %eax\n"
"	pushl %edx\n"
"	movl $0xdffe0214, %edx\n"
"21:	movzbl (%edx), %eax\n"
"	testb $0x20, %al\n"
"	jz 21b\n"
"	movl $0xdffe0200, %edx\n"
"	movb $0x50, (%edx)\n"          /* 'P' */
"	popl %edx\n"
"	popl %eax\n"
"	movl $0x1b, %ecx\n"           /* quiesce LAPIC if enabled (IA32_APIC_BASE) */
"	rdmsr\n"
"	testl $0x800, %eax\n"
"	jz 6f\n"
"	andl $0xfffff000, %eax\n"
"	movl $0x00010000, 0x320(%eax)\n"
"	movl $0x00000000, 0x380(%eax)\n"
"	movl $0x00010000, 0x350(%eax)\n"
"	movl $0x00010000, 0x360(%eax)\n"
"	movl $0x00010000, 0x370(%eax)\n"
"	movl $0x00000000, 0x0b0(%eax)\n"
"	movl 0x0f0(%eax), %edx\n"
"	andl $0xfffffeff, %edx\n"     /* soft-disable via SVR */
"	movl %edx, 0x0f0(%eax)\n"
"6:\n"
"	movb $0x20, %al\n"            /* EOI both PICs */
"	outb %al, $0xa0\n"
"	outb %al, $0x20\n"
"	movb $0x34, %al\n"            /* PIT ch0 mode 2 ~1 kHz so new kernel sees IRQ0 */
"	outb %al, $0x43\n"
"	movb $0xa9, %al\n"
"	outb %al, $0x40\n"
"	movb $0x04, %al\n"
"	outb %al, $0x40\n"
"	movl 0x10(%ebx), %edx\n"      /* copy kernel pages -> k_dst */
"	movl 0x14(%ebx), %ebp\n"
"	movl 0x18(%ebx), %edi\n"
"7:\n"
"	testl %ebp, %ebp\n"
"	jz 8f\n"
"	movl (%edx), %esi\n"
"	movl $1024, %ecx\n"
"	rep movsl\n"
"	addl $4, %edx\n"
"	decl %ebp\n"
"	jmp 7b\n"
"8:\n"
	/* BEACON 'K' -- kernel pages copied to KERNEL_DST. */
"	pushl %eax\n"
"	pushl %edx\n"
"	movl $0xdffe0214, %edx\n"
"22:	movzbl (%edx), %eax\n"
"	testb $0x20, %al\n"
"	jz 22b\n"
"	movl $0xdffe0200, %edx\n"
"	movb $0x4b, (%edx)\n"          /* 'K' */
"	popl %edx\n"
"	popl %eax\n"
"	movl 0x1c(%ebx), %edx\n"      /* copy initrd pages -> i_dst */
"	movl 0x20(%ebx), %ebp\n"
"	movl 0x24(%ebx), %edi\n"
"9:\n"
"	testl %ebp, %ebp\n"
"	jz 10f\n"
"	movl (%edx), %esi\n"
"	movl $1024, %ecx\n"
"	rep movsl\n"
"	addl $4, %edx\n"
"	decl %ebp\n"
"	jmp 9b\n"
"10:\n"
	/* BEACON 'I' -- initrd pages copied to INITRD_DST (or 0 pages,
	 * which still runs through this block). */
"	pushl %eax\n"
"	pushl %edx\n"
"	movl $0xdffe0214, %edx\n"
"23:	movzbl (%edx), %eax\n"
"	testb $0x20, %al\n"
"	jz 23b\n"
"	movl $0xdffe0200, %edx\n"
"	movb $0x49, (%edx)\n"          /* 'I' */
"	popl %edx\n"
"	popl %eax\n"
"	movl 0x28(%ebx), %esi\n"      /* ESI = boot_params; EBP/EDI/EBX = 0 */
"	movl 0x2c(%ebx), %eax\n"
	/* BEACON 'J' -- last breath before entering 3.18's 32-bit entry. */
"	pushl %eax\n"
"	pushl %edx\n"
"	movl $0xdffe0214, %edx\n"
"24:	movzbl (%edx), %eax\n"
"	testb $0x20, %al\n"
"	jz 24b\n"
"	movl $0xdffe0200, %edx\n"
"	movb $0x4a, (%edx)\n"          /* 'J' */
"	popl %edx\n"
"	popl %eax\n"
"	xorl %ebp, %ebp\n"
"	xorl %edi, %edi\n"
"	xorl %ebx, %ebx\n"
"	jmp *%eax\n"
"ramboot_tramp_end:\n"
);

/*
 * Write a plain-text dump of the hand-crafted boot_params + the target
 * bzImage's first 512 bytes to /data/local/tmp/ramboot_dump.log, so a
 * post-mortem on a silent target is possible after a power cycle: /data is
 * on persistent storage (NAND), but this is a log file, not a boot-relevant
 * write -- the stock OS is untouched. Returns 0 on success, non-zero on any
 * failure (silently fatal: never block the jump on a dump failure).
 */
static int write_prejump_dump(struct stage *st, u32 e820_n)
{
	void *f, *vf;
	char *buf;
	long long pos = 0;
	u32 n, i, off, cnt;
	u8 *bp = st->boot_params;
	u8 *hdr;
	int hrd;
	u32 hdr_end;

	/* No-op unless trace=1 (same gate as ramboot_trace). */
	if (!ramboot_trace_enabled)
		return 0;

	f = filp_open("/data/local/tmp/ramboot_dump.log",
		      O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(f))
		return -1;

	buf = (char *)__get_free_pages(GFP_KERNEL, 1);  /* 8 KiB */
	if (!buf) {
		filp_close(f, 0);
		return -12;
	}
	hdr = (u8 *)buf + 4096;                         /* reuse 2nd page */

	/* Re-read the first 512 bytes of the target bzImage for the hex dump. */
	hrd = 0;
	vf = filp_open("/data/local/tmp/ramboot/vmlinuz", O_RDONLY, 0);
	if (!IS_ERR(vf)) {
		hrd = kernel_read(vf, 0LL, (char *)hdr, 512);
		filp_close(vf, 0);
	}
	hdr_end = (hrd >= 0x202) ? (0x202U + hdr[0x201]) : 0x1f1U;
	if (hdr_end < 0x202U || hdr_end > 0x270U)
		hdr_end = 0x270U;

	n = snprintf(buf, 4096,
	    "=== ramboot pre-jump diagnostic ===\n"
	    "bzImage: proto=0x%04x setup_hdr_len=%u init_size=%u "
	    "pref_address=0x%llx relocatable=%u kernel_align=0x%x\n"
	    "boot_params:\n"
	    "  type_of_loader=0x%02x loadflags=0x%02x\n"
	    "  code32_start=0x%08x ramdisk_image=0x%08x ramdisk_size=0x%08x\n"
	    "  cmd_line_ptr=0x%08x hardware_subarch=%u\n"
	    "  boot_flag=0x%04x header=0x%08x version=0x%04x\n"
	    "  setup_data=0x%llx e820_entries=%u heap_end_ptr=0x%04x "
	    "vid_mode=0x%04x\n"
	    "cmdline='%s'\n",
	    (hrd >= 0x208) ? *(u16 *)(hdr + 0x206) : 0U,
	    hdr_end - 0x1f1,
	    (hrd >= 0x264) ? *(u32 *)(hdr + 0x260) : 0U,
	    (hrd >= 0x260) ? (unsigned long long)*(u64 *)(hdr + 0x258) : 0ULL,
	    (hrd >= 0x235) ? hdr[0x234] : 0U,
	    (hrd >= 0x234) ? *(u32 *)(hdr + 0x230) : 0U,
	    bp[0x210], bp[0x211],
	    *(u32 *)(bp + 0x214), *(u32 *)(bp + 0x218), *(u32 *)(bp + 0x21c),
	    *(u32 *)(bp + 0x228), *(u32 *)(bp + 0x23c),
	    *(u16 *)(bp + 0x1fe), *(u32 *)(bp + 0x202), *(u16 *)(bp + 0x206),
	    (unsigned long long)*(u64 *)(bp + 0x250), (unsigned)bp[0x1e8],
	    *(u16 *)(bp + 0x224), *(u16 *)(bp + 0x1fa),
	    st->cmdline);
	if (n > 0)
		k_write(f, buf, n, &pos);

	/* e820 table */
	n = snprintf(buf, 4096, "e820:\n");
	if (n > 0)
		k_write(f, buf, n, &pos);
	for (i = 0; i < e820_n && i < MAX_E820; i++) {
		struct e820e *m = (struct e820e *)(bp + 0x2d0) + i;
		n = snprintf(buf, 4096,
		    "  [%u] 0x%016llx..0x%016llx type=%u\n",
		    i, (unsigned long long)m->addr,
		    (unsigned long long)(m->addr + m->size),
		    m->type);
		if (n > 0)
			k_write(f, buf, n, &pos);
	}

	/*
	 * First 512 bytes of the bzImage. The modern setup_header lives at
	 * 0x1F1; the legacy bootsect is at 0x000..0x1F1 and ends at the
	 * 0xAA55 marker at 0x1FE. Dumping the whole 512 B makes it easy to
	 * eyeball the setup_sects byte at 0x1F1, the HdrS magic at 0x202,
	 * and the setup_header_end_delta byte at 0x201.
	 */
	n = snprintf(buf, 4096,
	    "bzImage[0x000..0x200] raw (hrd=%d):\n", hrd);
	if (n > 0)
		k_write(f, buf, n, &pos);
	for (off = 0; off < 512 && off < (u32)hrd; off += 16) {
		char *p = buf;
		cnt = ((u32)hrd - off < 16) ? ((u32)hrd - off) : 16;
		p += snprintf(p, 32, "  %04x: ", off);
		for (i = 0; i < cnt; i++)
			p += snprintf(p, 4, "%02x ", hdr[off + i]);
		*p++ = '\n';
		k_write(f, buf, p - buf, &pos);
	}

	/*
	 * boot_params bytes 0x1E0..0x2A0 -- the window that holds e820_entries,
	 * setup_header, and setup_data pointer -- so the on-disk record shows
	 * what the target will actually read from %esi on entry.
	 */
	n = snprintf(buf, 4096, "boot_params[0x1E0..0x2A0] raw:\n");
	if (n > 0)
		k_write(f, buf, n, &pos);
	for (off = 0x1E0; off < 0x2A0; off += 16) {
		char *p = buf;
		p += snprintf(p, 32, "  %04x: ", off);
		for (i = 0; i < 16; i++)
			p += snprintf(p, 4, "%02x ", bp[off + i]);
		*p++ = '\n';
		k_write(f, buf, p - buf, &pos);
	}

	filp_close(f, 0);
	free_pages((unsigned long)buf, 1);
	return 0;
}

static int read_to_pages(const char *path, u32 skip, u32 *pages, u32 maxp,
			 u32 *count, u32 *bytes)
{
	void *f = filp_open(path, O_RDONLY, 0);
	long long off = skip;                /* loff_t, matches kernel_read */
	u32 c = 0, tot = 0;

	if (IS_ERR(f))
		return -2;
	while (c < maxp) {
		unsigned long pg = alloc_clean();
		int rd;
		if (!pg) {
			char buf[160];
			snprintf(buf, sizeof(buf),
				 "ramboot: alloc_clean OOM path=%s read_pages=%u/%u reject_n=%u tries=%u recycled=%u\r\n",
				 path, c, maxp, reject_n, alloc_tries, alloc_recycled);
			uart0_puts(buf);
			printk("<3>ramboot: alloc_clean OOM path=%s read_pages=%u/%u reject_n=%u tries=%u recycled=%u\n",
			       path, c, maxp, reject_n, alloc_tries, alloc_recycled);
			filp_close(f, 0);
			return -12;
		}
		k_memset((void *)pg, 0, PAGE_SIZE);
		rd = kernel_read(f, off, (char *)pg, PAGE_SIZE);
		if (rd <= 0) {
			free_pages(pg, 0);
			break;
		}
		pages[c++] = v2p((void *)pg);
		off += (long long)rd;
		tot += (u32)rd;
		if (rd < (int)PAGE_SIZE)
			break;
	}
	filp_close(f, 0);
	*count = c;
	*bytes = tot;
	return 0;
}

static u32 read_u32_file(const char *path, u32 dflt)
{
	void *f = filp_open(path, O_RDONLY, 0);
	char b[16];
	int rd;
	if (IS_ERR(f))
		return dflt;
	rd = kernel_read(f, 0LL, b, sizeof(b) - 1);
	filp_close(f, 0);
	if (rd > 0 && b[0] >= '0' && b[0] <= '9')
		return (u32)(b[0] - '0');
	return dflt;
}

#ifdef RAMBOOT_TRACE_ONLY
/*
 * Trace-only debug build. All the VFS work (filp_open / vfs_write /
 * filp_close) runs in a kernel_thread, so it uses a freshly allocated
 * kernel-stack page -- NOT the nandpwn-corrupted one the module-loader
 * call chain is running on. init_module itself just spawns the worker
 * and returns success.
 *
 * O_SYNC (0x1000 on 2.6.35 i386) forces vfs_write to flush the data to
 * the backing filesystem before the worker exits, so by the time the
 * worker's final printk hits dmesg the trace file is already on disk.
 *
 * init_module returns 0 (module stays resident) because returning -1
 * would tear down the module's .text immediately, and the kthread's
 * instruction pointer is in that .text -- unloading mid-flight would
 * crash the kernel on the very next scheduler tick. Harmless: rmmod
 * ramboot_trace_only once the trace file is captured.
 */
static int ramboot_trace_worker(void *arg)
{
	void *f;
	long long pos = 0;
	static const char msg[] = "enter\n";
	int r;

	printk("<6>ramboot-trace-only kthread: start, esp=%p\n",
	       __builtin_frame_address(0));

	/* O_SYNC (0x1000) dropped: forcing NAND flushes between every write
	 * destabilises the box post-DMA. The trace-only build's final printk
	 * already tells us the worker reached the write. */
	f = filp_open("/data/local/tmp/ramboot_trace.log",
		      O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(f)) {
		printk("<3>ramboot-trace-only kthread: filp_open err=%ld\n",
		       -(long)(unsigned long)f);
		return 0;
	}

	r = k_write(f, msg, sizeof(msg) - 1, &pos);
	printk("<6>ramboot-trace-only kthread: k_write=%d pos=%lld\n",
	       r, (long long)pos);

	filp_close(f, 0);
	printk("<6>ramboot-trace-only kthread: done\n");
	return 0;
}

int init_module(void)
{
	int pid;

	printk("<6>ramboot-trace-only: insmod ok, spawning worker kthread\n");
	pid = kernel_thread(ramboot_trace_worker, 0,
			    CLONE_FS | CLONE_FILES | CLONE_SIGHAND);
	printk("<6>ramboot-trace-only: kernel_thread = %d\n", pid);
	if (pid < 0)
		return pid;
	return 0;
}

void cleanup_module(void) { }

#else /* !RAMBOOT_TRACE_ONLY -- full warm-jump build */

/*
 * The full warm-jump worker. Runs in a kernel_thread spawned by
 * init_module so every deep VFS call and every page-alloc executes on a
 * fresh kernel-stack page, not the nandpwn-corrupted one the module
 * loader's call chain is running on. See the kernel_thread comment at
 * the top of this file for why.
 *
 * The worker never returns via its normal exit path: on success it
 * executes the kexec-style trampoline which replaces the kernel entirely.
 * On any failure we fall through to `return err;` which calls do_exit --
 * the module stays resident so a later rmmod can tear it down cleanly.
 */
static int ramboot_worker(void *arg)
{
	struct stage *st = 0;
	unsigned long sv = 0;
	char *scratch;
	u8 *hdr;
	void *f;
	u32 k_bytes = 0, i_bytes = 0, k_cnt = 0, i_cnt = 0, setup, poff, sub, j;
	u32 e820_n = 0;
	int hrd;
	struct targs *ti;

	uart0_init();
	uart0_puts("ramboot: ck00 kthread entry\r\n");
	printk("<1>ramboot: ck00 kthread entry, esp=%p dryrun=%d\n",
	       __builtin_frame_address(0), ramboot_dryrun);
	ramboot_trace("enter");

	/*
	 * Contiguous, collision-free staging (128 KiB). Order-5 allocs are
	 * best-effort; on a fragmented kernel pool we may need many tries
	 * before one lands outside the kernel/initrd windows. Burn thousands
	 * if needed. We also keep each colliding block parked (not freed
	 * back) so the allocator can't re-hand us the same chunk right
	 * away; a scratch rejects pool, freed on success or failure. The
	 * park array is static (.bss) because kthread stacks are 4 KiB
	 * (CONFIG_4KSTACKS).
	 */
	{
		static unsigned long stage_park[2048];
		int parked = 0;
		int t;
		for (t = 0; t < 2048; t++) {
			unsigned long v = __get_free_pages(GFP_KERNEL, STAGE_ORDER);
			if (!v)
				break;
			if (!collides(v2p((void *)v), PAGE_SIZE << STAGE_ORDER)) {
				sv = v;
				break;
			}
			stage_park[parked++] = v;
		}
		{
			int i;
			for (i = 0; i < parked; i++)
				free_pages(stage_park[i], STAGE_ORDER);
		}
		if (!sv) {
			char buf[128];
			snprintf(buf, sizeof(buf),
				 "ramboot: no 128 KiB staging block tries=%d parked=%d\r\n",
				 t, parked);
			uart0_puts(buf);
			printk("<3>ramboot: no 128 KiB staging block tries=%d parked=%d\n",
			       t, parked);
			return -12;
		}
	}
	st = (struct stage *)sv;
	k_memset(st, 0, sizeof(*st));
	uart0_puts("ramboot: ck01 staging ok\r\n");
	printk("<1>ramboot: ck01 staging ok sv=0x%08lx st_phys=0x%08x\n",
	       sv, v2p(st));

	/* 4 KiB scratch page for header + e820 parsing (freed before the jump) */
	scratch = (char *)__get_free_pages(GFP_KERNEL, 0);
	if (!scratch) {
		printk("<3>ramboot: no scratch page\n");
		free_pages(sv, STAGE_ORDER);
		return -12;
	}
	hdr = (u8 *)scratch;

	/* bzImage header */
	f = filp_open("/data/local/tmp/ramboot/vmlinuz", O_RDONLY, 0);
	if (IS_ERR(f)) {
		printk("<3>ramboot: no /data/local/tmp/ramboot/vmlinuz\n");
		free_pages((unsigned long)scratch, 0);
		free_pages(sv, STAGE_ORDER);
		return -2;
	}
	hrd = kernel_read(f, 0LL, (char *)hdr, PAGE_SIZE);
	filp_close(f, 0);
	uart0_puts("ramboot: ck02 vmlinuz hdr\r\n");
	printk("<1>ramboot: ck02 vmlinuz hdr read=%d\n", hrd);
	if (hrd < 1024 || hdr[0x202] != 'H' || hdr[0x203] != 'd' ||
	    hdr[0x204] != 'r' || hdr[0x205] != 'S') {
		printk("<1>ramboot: bad bzImage magic (rd=%d)\n", hrd);
		free_pages((unsigned long)scratch, 0);
		free_pages(sv, STAGE_ORDER);
		return -22;
	}
	setup = hdr[0x1f1] ? hdr[0x1f1] : 4;
	poff = (setup + 1) * 512;

	/*
	 * Copy only the setup_header, not the whole 0x1f1..0x290 range. Per the
	 * 32-bit boot protocol the setup_header extends from offset 0x1f1 to
	 * (0x202 + hdr[0x201]) in the bzImage. Overcopying smears bzImage setup
	 * code into boot_params padding (edd_mbr_sig_buffer starts at 0x290) and,
	 * for protocols that leave some setup_header bytes undefined, into fields
	 * a modern kernel reads as zero-page metadata. Clamp to the current
	 * struct setup_header max (ends at 0x270 for protocol 2.15).
	 */
	{
		u32 hdr_end = 0x202U + hdr[0x201];
		u32 max_end = 0x270U;              /* protocol 2.15 upper bound */
		if (hdr_end < 0x202U || hdr_end > max_end)
			hdr_end = max_end;
		k_memcpy(st->boot_params + 0x1f1, hdr + 0x1f1, hdr_end - 0x1f1);
		printk("<6>ramboot: bzImage proto=0x%04x setup_hdr=%u B init_size=%u pref=0x%llx\n",
		       *(u16 *)(hdr + 0x206), hdr_end - 0x1f1,
		       *(u32 *)(hdr + 0x260),
		       (unsigned long long)*(u64 *)(hdr + 0x258));
	}

	{
		int rtp = read_to_pages("/data/local/tmp/ramboot/vmlinuz", poff,
					st->k_pages, MAX_K_PAGES,
					&k_cnt, &k_bytes);
		if (rtp) {
			char ebuf[160];
			snprintf(ebuf, sizeof(ebuf),
				 "ramboot: kernel payload read failed rtp=%d read_pages=%u read_bytes=%u reject_n=%u tries=%u recycled=%u\r\n",
				 rtp, k_cnt, k_bytes, reject_n, alloc_tries, alloc_recycled);
			uart0_puts(ebuf);
			printk("<3>ramboot: kernel payload read failed rtp=%d read_pages=%u read_bytes=%u reject_n=%u tries=%u recycled=%u\n",
			       rtp, k_cnt, k_bytes, reject_n, alloc_tries, alloc_recycled);
			free_rejects();
			free_pages((unsigned long)scratch, 0);
			free_pages(sv, STAGE_ORDER);
			return -5;
		}
	}
	uart0_puts("ramboot: ck03 kernel loaded\r\n");
	printk("<1>ramboot: ck03 kernel %u B (%u pages)\n", k_bytes, k_cnt);
	ramboot_trace("kernel_read");

	if (read_to_pages("/data/local/tmp/ramboot/initrd", 0, st->i_pages, MAX_I_PAGES,
			  &i_cnt, &i_bytes)) {
		i_cnt = 0;
		i_bytes = 0;
		uart0_puts("ramboot: ck04 no initrd\r\n");
		printk("<1>ramboot: ck04 no initrd\n");
	} else {
		uart0_puts("ramboot: ck04 initrd loaded\r\n");
		printk("<1>ramboot: ck04 initrd %u B (%u pages)\n", i_bytes, i_cnt);
	}
	free_rejects();
	ramboot_trace("initrd_read");

	/* cmdline */
	k_memcpy(st->cmdline, "console=ttyS0,115200 no_timer_check nokaslr reboot=k", 53);
	f = filp_open("/data/local/tmp/ramboot/cmdline", O_RDONLY, 0);
	if (!IS_ERR(f)) {
		int rd = kernel_read(f, 0LL, st->cmdline, sizeof(st->cmdline) - 1);
		filp_close(f, 0);
		if (rd > 0) {
			st->cmdline[rd] = 0;
			while (rd > 0 && (st->cmdline[rd - 1] == '\n' || st->cmdline[rd - 1] == '\r'))
				st->cmdline[--rd] = 0;
		}
	}

	/*
	 * boot_params (the zero page). stage is zero-initialised so every field
	 * we don't touch reads back as zero; we only need to set the ones the
	 * 32-bit boot protocol requires the loader to write, plus the fields
	 * the modern CE4100-aware kernel pulls from the zero page.
	 */
	st->boot_params[0x210] = 0xFF;               /* type_of_loader */
	st->boot_params[0x211] |= 0x81;              /* LOADED_HIGH | CAN_USE_HEAP */
	*(u16 *)(st->boot_params + 0x1fa) = 0xFFFF;             /* vid_mode = VIDEO_CURRENT */
	*(u32 *)(st->boot_params + 0x214) = KERNEL_DST;          /* code32_start */
	*(u32 *)(st->boot_params + 0x218) = i_bytes ? INITRD_DST : 0; /* ramdisk_image */
	*(u32 *)(st->boot_params + 0x21c) = i_bytes;            /* ramdisk_size */
	*(u16 *)(st->boot_params + 0x224) = 0xDE00;             /* heap_end_ptr */
	*(u32 *)(st->boot_params + 0x228) = v2p(st->cmdline);   /* cmd_line_ptr */

	/*
	 * ext_* fields. On a 32-bit kernel they are only checked on >4 GiB
	 * payloads, which we never produce; zero them defensively in case the
	 * bzImage setup_header copy left stale bits there.
	 */
	st->boot_params[0x1ea] = 0;                             /* edd_mbr_sig_buf_entries */
	st->boot_params[0x226] = 0;                             /* ext_loader_ver */
	st->boot_params[0x227] = 0;                             /* ext_loader_type */
	*(u32 *)(st->boot_params + 0x0c0) = 0;                  /* ext_ramdisk_image */
	*(u32 *)(st->boot_params + 0x0c4) = 0;                  /* ext_ramdisk_size */
	*(u32 *)(st->boot_params + 0x0c8) = 0;                  /* ext_cmd_line_ptr */

	sub = read_u32_file("/data/local/tmp/ramboot/subarch", 4);         /* CE4100 default */
	*(u32 *)(st->boot_params + 0x23c) = sub;                /* hardware_subarch */

	/* optional device tree (SETUP_DTB = 2) */
	f = filp_open("/data/local/tmp/ramboot/ce4100.dtb", O_RDONLY, 0);
	if (!IS_ERR(f)) {
		int drd = kernel_read(f, 0LL, (char *)st->dtb, MAX_DTB);
		filp_close(f, 0);
		if (drd > 64) {
			st->dtb_hdr.next = 0;
			st->dtb_hdr.type = 2;
			st->dtb_hdr.len = (u32)drd;
			*(u64 *)(st->boot_params + 0x250) = (u64)v2p(&st->dtb_hdr);
			printk("<6>ramboot: DTB %d B\n", drd);
		}
	}

	ramboot_trace("boot_params_set");
	uart0_puts("ramboot: ck05 boot_params built\r\n");
	printk("<1>ramboot: ck05 boot_params built, loading e820\n");
	e820_n = (u32)load_e820(st, scratch);
	uart0_puts("ramboot: ck06 e820 loaded\r\n");
	printk("<1>ramboot: ck06 e820=%u subarch=%u cmdline='%s'\n",
	       e820_n, sub, st->cmdline);
	free_pages((unsigned long)scratch, 0);
	ramboot_trace("e820_loaded");

	/* dual-mapped PAE tables: identity va 0-1G + kernel va 0x80000000->pa 0-1G */
	for (j = 0; j < 512; j++)
		st->pae_pd[j] = ((u64)j << 21) | 0x83ULL;        /* P|RW|PS 2 MiB */
	st->pae_pdpt[0] = (u64)v2p(st->pae_pd) | 1ULL;           /* va 0-1G  -> pa 0-1G */
	st->pae_pdpt[1] = 0;
	st->pae_pdpt[2] = (u64)v2p(st->pae_pd) | 1ULL;           /* va 2-3G  -> pa 0-1G */
	st->pae_pdpt[3] = 0;
	/* dual-mapped non-PAE PSE directory (4 MiB pages), same 2G/2G split */
	for (j = 0; j < 512; j++)                                /* va 0-2G identity */
		st->pse_pd[j] = (j << 22) | 0x83U;
	for (j = 512; j < 1024; j++)                             /* va 2-4G -> pa 0-2G */
		st->pse_pd[j] = ((j - 512) << 22) | 0x83U;

	/* flat 4 GiB GDT: 0x10 code, 0x18 data */
	st->gdt[0] = 0;
	st->gdt[1] = 0;
	st->gdt[2] = 0x00CF9A000000FFFFULL;
	st->gdt[3] = 0x00CF92000000FFFFULL;
	st->gdt_limit = sizeof(st->gdt) - 1;
	st->gdt_base = v2p(st->gdt);

	/* copy trampoline into staging, fill its args right after it */
	{
		u32 len = (u32)((unsigned long)ramboot_tramp_end - (unsigned long)ramboot_tramp);
		k_memcpy(st->tramp, (const void *)ramboot_tramp, len);
	}
	ti = (struct targs *)(st->tramp + 1536);
	ti->pae_pdpt_phys = v2p(st->pae_pdpt);
	ti->pse_pd_phys   = v2p(st->pse_pd);
	ti->gdt_desc_phys = v2p(&st->gdt_limit);
	ti->stack_phys    = v2p(st->tramp_stack + sizeof(st->tramp_stack) - 16);
	ti->k_pages_phys  = v2p(st->k_pages);
	ti->k_count       = k_cnt;
	ti->k_dst         = KERNEL_DST;
	ti->i_pages_phys  = v2p(st->i_pages);
	ti->i_count       = i_cnt;
	ti->i_dst         = INITRD_DST;
	ti->bp_phys       = v2p(st->boot_params);
	ti->entry         = KERNEL_DST;
	ti->tramp_phys    = v2p(st->tramp);

	uart0_puts("ramboot: ck07 trampoline ready\r\n");
	printk("<1>ramboot: ck07 stage=0x%08x tramp=0x%08x entry=0x%08x initrd=0x%08x\n",
	       v2p(st), ti->tramp_phys, KERNEL_DST, INITRD_DST);
	ramboot_trace("trampoline_ready");

	/*
	 * Final boot_params dump: last line we print before leaving the stock
	 * kernel. If the target kernel is silent on UART, these values are the
	 * authoritative record of what we handed it.
	 */
	{
		u8 *bp = st->boot_params;
		printk("<6>ramboot: bp: tol=0x%02x lf=0x%02x c32=0x%08x "
		       "rd=0x%08x rdsz=0x%08x cl=0x%08x sub=%u\n",
		       bp[0x210], bp[0x211],
		       *(u32 *)(bp + 0x214), *(u32 *)(bp + 0x218),
		       *(u32 *)(bp + 0x21c), *(u32 *)(bp + 0x228),
		       *(u32 *)(bp + 0x23c));
		printk("<6>ramboot: bp: boot_flag=0x%04x hdr=0x%08x ver=0x%04x "
		       "init_size=%u e820_n=%u setup_data=0x%llx\n",
		       *(u16 *)(bp + 0x1fe), *(u32 *)(bp + 0x202),
		       *(u16 *)(bp + 0x206), *(u32 *)(bp + 0x260),
		       (unsigned)bp[0x1e8],
		       (unsigned long long)*(u64 *)(bp + 0x250));
	}

	/*
	 * Mirror the printk dump to /data/local/tmp/ramboot_dump.log so a
	 * post-mortem on a silent target survives power-cycle. Failures here
	 * (file open, alloc, write) are logged and ignored -- the jump must
	 * not depend on dump success.
	 */
	ramboot_trace("before_dump");
	{
		int dr = write_prejump_dump(st, e820_n);
		if (dr)
			printk("<4>ramboot: dump write failed (%d)\n", dr);
		else
			printk("<6>ramboot: dump -> /data/local/tmp/ramboot_dump.log\n");
	}
	ramboot_trace("after_dump");

	/*
	 * Sanity-check that the target kernel's decompression window fits in the
	 * region we've carved out between KERNEL_DST and KERNEL_END. If
	 * init_size > (KERNEL_END - KERNEL_DST), the decompressor will overrun
	 * past KERNEL_END and silently clobber the initrd we staged just above,
	 * which produces exactly the "boots in QEMU, crashes on hardware"
	 * symptom. Refuse the jump rather than brick on a torn initrd.
	 */
	{
		u32 init_size = *(u32 *)(st->boot_params + 0x260);
		if (init_size && init_size > (KERNEL_END - KERNEL_DST)) {
			printk("<3>ramboot: init_size %u > window %u, refusing\n",
			       init_size, KERNEL_END - KERNEL_DST);
			for (j = 0; j < k_cnt; j++)
				free_pages(st->k_pages[j] + PAGE_OFFSET, 0);
			for (j = 0; j < i_cnt; j++)
				free_pages(st->i_pages[j] + PAGE_OFFSET, 0);
			free_pages(sv, STAGE_ORDER);
			return -22;
		}
	}

	/* Dry run via module param. No /data I/O on this path.
	 * Prints a concentrated KERN_ALERT (<1>) summary of everything
	 * we would hand the target kernel, frees the staged pages, and
	 * returns without jumping. */
	if (ramboot_dryrun) {
		u8 *bp = st->boot_params;
		printk("<1>ramboot: ======= DRYRUN SUMMARY =======\n");
		printk("<1>ramboot: dry kernel=%u B pages=%u -> KERNEL_DST=0x%08x\n",
		       k_bytes, k_cnt, KERNEL_DST);
		printk("<1>ramboot: dry initrd=%u B pages=%u -> INITRD_DST=0x%08x%s\n",
		       i_bytes, i_cnt, INITRD_DST,
		       i_bytes ? "" : " (none)");
		printk("<1>ramboot: dry cmdline='%s'\n", st->cmdline);
		printk("<1>ramboot: dry bp proto=0x%04x setup_hdr=%u init_size=%u "
		       "pref=0x%llx\n",
		       (hrd >= 0x208) ? *(u16 *)(hdr + 0x206) : 0U,
		       (hrd >= 0x202) ? (0x202U + hdr[0x201] - 0x1f1U) : 0U,
		       *(u32 *)(bp + 0x260),
		       (unsigned long long)*(u64 *)(hdr + 0x258));
		printk("<1>ramboot: dry bp tol=0x%02x lf=0x%02x c32=0x%08x "
		       "entry=0x%08x rd=0x%08x rdsz=0x%08x\n",
		       bp[0x210], bp[0x211],
		       *(u32 *)(bp + 0x214), KERNEL_DST,
		       *(u32 *)(bp + 0x218), *(u32 *)(bp + 0x21c));
		printk("<1>ramboot: dry bp cl=0x%08x sub=%u boot_flag=0x%04x "
		       "hdr=0x%08x ver=0x%04x\n",
		       *(u32 *)(bp + 0x228), *(u32 *)(bp + 0x23c),
		       *(u16 *)(bp + 0x1fe), *(u32 *)(bp + 0x202),
		       *(u16 *)(bp + 0x206));
		printk("<1>ramboot: dry bp e820_n=%u setup_data=0x%llx "
		       "heap_end=0x%04x vid_mode=0x%04x\n",
		       (unsigned)bp[0x1e8],
		       (unsigned long long)*(u64 *)(bp + 0x250),
		       *(u16 *)(bp + 0x224), *(u16 *)(bp + 0x1fa));
		printk("<1>ramboot: dry stage=0x%08x tramp=0x%08x\n",
		       v2p(st), v2p(st->tramp));
		printk("<1>ramboot: ===== DRYRUN END (no jump) =====\n");
		for (j = 0; j < k_cnt; j++)
			free_pages(st->k_pages[j] + PAGE_OFFSET, 0);
		for (j = 0; j < i_cnt; j++)
			free_pages(st->i_pages[j] + PAGE_OFFSET, 0);
		free_pages(sv, STAGE_ORDER);
		return 0;
	}

	/* clear NX on the trampoline's PAE PDE/PTE so we can execute it */
	{
		u32 cr3, cr4, va = (u32)(unsigned long)st->tramp;
		__asm__ __volatile__("movl %%cr3,%0; movl %%cr4,%1" : "=r"(cr3), "=r"(cr4));
		if (cr4 & 0x20U) {
			u64 *pdpt = (u64 *)(unsigned long)((cr3 & ~0x1FU) + PAGE_OFFSET);
			u64 e = pdpt[va >> 30];
			if (e & 1ULL) {
				u64 *pd = (u64 *)(unsigned long)((u32)(e & 0xFFFFF000U) + PAGE_OFFSET);
				u32 pdi = (va >> 21) & 0x1FFU;
				if (pd[pdi] & 0x80ULL)
					pd[pdi] &= ~(1ULL << 63);
				else if (pd[pdi] & 1ULL) {
					u64 *pt = (u64 *)(unsigned long)((u32)(pd[pdi] & 0xFFFFF000U) + PAGE_OFFSET);
					pt[(va >> 12) & 0x1FFU] &= ~(1ULL << 63);
				}
				__asm__ __volatile__("invlpg (%0)" :: "r"(va) : "memory");
			}
		}
	}

	uart0_puts("ramboot: ck08 NX cleared, entering trampoline\r\n");
	printk("<1>ramboot: ck08 NX cleared on trampoline, about to JUMP\n");
	uart0_puts("ramboot: JUMPING (T is the first in-tramp beacon)\r\n");
	printk("<1>ramboot: JUMPING\n");
	ramboot_trace("jumping");
	__asm__ __volatile__(
		"jmp *%%eax\n"
		: : "b"(v2p(ti)), "D"(ti), "a"(st->tramp)
		: "memory");
	return 0;
}

int init_module(void)
{
	int pid;

	printk("<6>ramboot: insmod ok, spawning worker kthread\n");
	pid = kernel_thread(ramboot_worker, 0,
			    CLONE_FS | CLONE_FILES | CLONE_SIGHAND);
	printk("<6>ramboot: kernel_thread = %d\n", pid);
	if (pid < 0)
		return pid;
	/*
	 * Return 0 so the module stays resident while the worker runs on a
	 * clean stack. On success the worker kexecs to a new kernel and the
	 * old module context is thrown away wholesale -- cleanup_module is
	 * never reached. On failure the worker returns via do_exit and the
	 * stale module can be torn down with rmmod ramboot.
	 */
	return 0;
}

void cleanup_module(void) { }

#endif /* RAMBOOT_TRACE_ONLY */

/* Exact stock 2.6.35.14 SMP struct module: size 0x13c, name 0x0c, init 0xbc, exit 0x12c. */
struct __attribute__((aligned(4))) revue_module {
	u8   pad0[0x0c];
	char name[0xbc - 0x0c];
	int  (*init)(void);
	u8   pad1[0x12c - 0xc0];
	void (*exit)(void);
	u8   pad2[0x13c - 0x130];
};

__attribute__((section(".gnu.linkonce.this_module"), used))
struct revue_module __this_module = {
	.name = "ramboot",
	.init = init_module,
	.exit = cleanup_module,
};

/* Stock Revue vermagic; override with -DRAMBOOT_VERMAGIC="..." for a QEMU
 * stand-in kernel (must match that kernel's vermagic exactly, trailing space
 * included). */
#ifndef RAMBOOT_VERMAGIC
#define RAMBOOT_VERMAGIC "2.6.35.14-g701bc01 SMP preempt mod_unload ATOM "
#endif

__attribute__((section(".modinfo"), used))
static const char _mi_license[]  = "license=GPL";
__attribute__((section(".modinfo"), used))
static const char _mi_vermagic[] = "vermagic=" RAMBOOT_VERMAGIC;
__attribute__((section(".modinfo"), used))
static const char _mi_depends[]  = "depends=";
