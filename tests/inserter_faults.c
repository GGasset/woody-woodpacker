/* Test-only link wrappers: production objects are built without these hooks. */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int __real_main(int argc, char **argv);
int __real_open(const char *path, int flags, ...);
int __real_close(int fd);
ssize_t __real_read(int fd, void *buffer, size_t size);
ssize_t __real_write(int fd, const void *buffer, size_t size);
void *__real_malloc(size_t size);
long __real_syscall(long number, ...);

static const char *fault;
static size_t fail_at, allocations, calls;
static int input_fd = -1, random_fd = -1, output_fd = -1;

static int inject(const char *name)
{
	if (!fault || strcmp(fault, name)) return 0;
	if (++calls != fail_at) return 0;
	fprintf(stderr, "INJECTED: %s\n", name);
	errno = EIO;
	return 1;
}

int __wrap_main(int argc, char **argv)
{
	fault = getenv("FAULT");
	const char *at = getenv("FAIL_AT");
	fail_at = at ? strtoul(at, NULL, 10) : 1;
	int result = __real_main(argc, argv);
	if (getenv("PROBE")) fprintf(stderr, "ALLOCATIONS=%zu\n", allocations);
	return result;
}

void *__wrap_malloc(size_t size)
{
	allocations++;
	if (inject("malloc")) { errno = ENOMEM; return NULL; }
	return __real_malloc(size);
}

int __wrap_open(const char *path, int flags, ...)
{
	int random = !strcmp(path, "/dev/urandom");
	int output = (flags & O_CREAT) != 0;
	if (inject(output ? "output_open" : random ? "random_open" : "input_open"))
		return -1;
	int fd;
	if (output) {
		va_list args;
		va_start(args, flags);
		mode_t mode = va_arg(args, int);
		va_end(args);
		fd = __real_open(path, flags, mode);
	} else fd = __real_open(path, flags);
	if (fd >= 0) {
		if (output) output_fd = fd;
		else if (random) random_fd = fd;
		else input_fd = fd;
	}
	return fd;
}

ssize_t __wrap_read(int fd, void *buffer, size_t size)
{
	int random = fd == random_fd;
	if (fd == input_fd && inject("input_eof")) return 0;
	if (inject(random ? "random_read" : "input_read")) return -1;
	if (inject(random ? "random_eintr" : "input_eintr")) { errno = EINTR; return -1; }
	if (random && inject("random_eof")) return 0;
	if (fault && (!strcmp(fault, random ? "random_short" : "input_short") ||
		(random && (!strcmp(fault, "random_read") || !strcmp(fault, "random_eof")))) && size > 7)
		size = 7;
	return __real_read(fd, buffer, size);
}

ssize_t __wrap_write(int fd, const void *buffer, size_t size)
{
	if (fd == output_fd) {
		if (fault && !strcmp(fault, "cleanup_denied")) { errno = ENOSPC; return -1; }
		if (inject("output_write")) { errno = ENOSPC; return -1; }
		if (inject("output_eintr")) { errno = EINTR; return -1; }
		if (inject("output_zero")) return 0;
		if (fault && (!strcmp(fault, "output_short") || !strcmp(fault, "output_write")) && size > 7)
			size = 7;
	}
	return __real_write(fd, buffer, size);
}

int __wrap_close(int fd)
{
	const char *name = fd == output_fd ? "output_close" :
		fd == random_fd ? "random_close" : "input_close";
	/* Linux closes the descriptor even when close reports an I/O failure. */
	int result = __real_close(fd);
	if (fd == output_fd) output_fd = -1;
	if (fd == random_fd) random_fd = -1;
	if (fd == input_fd) input_fd = -1;
	if (inject(name)) return -1;
	if (!strcmp(name, "output_close") && inject("output_close_eintr"))
	{ errno = EINTR; return -1; }
	return result;
}

long __wrap_syscall(long number, ...)
{
	va_list args;
	va_start(args, number);
	if (number == SYS_fstat) {
		int fd = va_arg(args, int);
		struct stat *info = va_arg(args, struct stat *);
		va_end(args);
		if (inject("input_stat")) return -1;
		long result = __real_syscall(number, fd, info);
		if (!result && inject("input_growth")) info->st_size--;
		return result;
	}
	if (number != SYS_unlink) abort();
	const char *path = va_arg(args, const char *);
	va_end(args);
	if (fault && !strcmp(fault, "cleanup_denied")) { errno = EACCES; return -1; }
	return __real_syscall(number, path);
}
