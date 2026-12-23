/*
 * revue-insmod — load a kernel module via raw init_module(2) syscall.
 *
 * Android's toolbox insmod does userspace capability checks that fail
 * after nandpwn root (despite full kernel caps). This binary calls
 * init_module directly via int 0x80, bypassing toolbox entirely.
 *
 * Usage: revue-insmod /path/to/module.ko [params]
 *
 * Build: zig cc -target x86-linux-musl -static -O2 revue-insmod.c -o revue-insmod
 */

#define __NR_open    5
#define __NR_close   6
#define __NR_read    3
#define __NR_write   4
#define __NR_exit    1
#define __NR_init_module 128

static inline int raw_syscall3(int nr, int a, int b, int c)
{
	int ret;
	__asm__ volatile (
		"int $0x80"
		: "=a"(ret)
		: "a"(nr), "b"(a), "c"(b), "d"(c)
		: "memory"
	);
	return ret;
}

static void raw_write(const char *s, int len)
{
	raw_syscall3(__NR_write, 1, (int)s, len);
}

static int slen(const char *s)
{
	int n = 0;
	while (s[n]) n++;
	return n;
}

static void print_num(int v)
{
	char buf[16];
	int i = 0;
	if (v < 0) { raw_write("-", 1); v = -v; }
	if (v == 0) { raw_write("0", 1); return; }
	char tmp[16]; int ti = 0;
	while (v > 0) { tmp[ti++] = '0' + v % 10; v /= 10; }
	while (ti > 0) buf[i++] = tmp[--ti];
	raw_write(buf, i);
}

static const char *errno_name(int e)
{
	if (e < 0) e = -e;
	switch (e) {
	case 1:  return "EPERM";
	case 2:  return "ENOENT";
	case 8:  return "ENOEXEC";
	case 12: return "ENOMEM";
	case 13: return "EACCES";
	case 14: return "EFAULT";
	case 16: return "EBUSY";
	case 17: return "EEXIST";
	case 22: return "EINVAL";
	default: return 0;
	}
}

static void dump_status(void)
{
	int fd = raw_syscall3(__NR_open, (int)"/proc/self/status", 0, 0);
	if (fd < 0) return;
	char sb[2048];
	int total = 0, n;
	do {
		n = raw_syscall3(__NR_read, fd, (int)(sb + total), 2047 - total);
		if (n > 0) total += n;
	} while (n > 0 && total < 2047);
	raw_syscall3(__NR_close, fd, 0, 0);
	if (total <= 0) return;
	sb[total] = 0;
	int i;
	for (i = 0; i < total; i++) {
		int match = 0;
		if (i + 3 < total) {
			if (sb[i] == 'C' && sb[i+1] == 'a' && sb[i+2] == 'p') match = 1;
			if (sb[i] == 'U' && sb[i+1] == 'i' && sb[i+2] == 'd') match = 1;
			if (sb[i] == 'G' && sb[i+1] == 'i' && sb[i+2] == 'd') match = 1;
		}
		if (match) {
			int end = i;
			while (end < total && sb[end] != '\n') end++;
			if (end < total) end++;
			raw_write(&sb[i], end - i);
		}
	}
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		raw_write("usage: revue-insmod module.ko [params]\n", 39);
		return 1;
	}

	char *ko_path = argv[1];
	char *params = (argc > 2) ? argv[2] : "";

	raw_write("[*] creds at exec time:\n", 24);
	dump_status();

	raw_write("[*] loading ", 12);
	raw_write(ko_path, slen(ko_path));
	raw_write("\n", 1);

	int fd = raw_syscall3(__NR_open, (int)ko_path, 0, 0);
	if (fd < 0) {
		raw_write("[-] open failed: ", 17);
		print_num(fd);
		const char *name = errno_name(fd);
		if (name) { raw_write(" (", 2); raw_write(name, slen(name)); raw_write(")", 1); }
		raw_write("\n", 1);
		return 1;
	}

	static char buf[262144];
	int total = 0, n;
	do {
		n = raw_syscall3(__NR_read, fd, (int)(buf + total), 262144 - total);
		if (n > 0) total += n;
	} while (n > 0 && total < 262144);
	raw_syscall3(__NR_close, fd, 0, 0);

	raw_write("[*] read ", 9);
	print_num(total);
	raw_write(" bytes\n", 7);

	int ret = raw_syscall3(__NR_init_module, (int)buf, total, (int)params);
	if (ret == 0) {
		raw_write("[+] module loaded\n", 18);
	} else {
		raw_write("[-] init_module = ", 18);
		print_num(ret);
		const char *name = errno_name(ret);
		if (name) { raw_write(" (", 2); raw_write(name, slen(name)); raw_write(")", 1); }
		raw_write("\n", 1);
	}

	raw_syscall3(__NR_exit, ret != 0 ? 1 : 0, 0, 0);
	return ret;
}
