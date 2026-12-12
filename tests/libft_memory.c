#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "libft.h"

static int sign(int value)
{
	return (value > 0) - (value < 0);
}

static int differential(void)
{
	unsigned char source[4112], actual[4112], expected[4112];
	const size_t sizes[] = {0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 4096};
	const int values[] = {-257, -1, 0, 1, 127, 128, 255, 256, 511};
	const char *strings[] = {"", "a", "ab", "abc", "abd", "\x7f", "\x80", "\xff", "ab\xff"};

	for (size_t i = 0; i < sizeof(source); i++) source[i] = (unsigned char)(i * 73 + 19);
	for (size_t s = 0; s < sizeof(sizes) / sizeof(*sizes); s++) {
		size_t n = sizes[s];
		for (size_t offset = 0; offset < 8; offset++) {
			memset(actual, 0xa5, sizeof(actual));
			memset(expected, 0xa5, sizeof(expected));
			if (ft_memcpy(actual + offset, source + 7 - offset, n) != actual + offset) return 1;
			memcpy(expected + offset, source + 7 - offset, n);
			if (memcmp(actual, expected, sizeof(actual))) return 2;
			for (size_t v = 0; v < sizeof(values) / sizeof(*values); v++) {
				if (ft_memset(actual + offset, values[v], n) != actual + offset) return 3;
				memset(expected + offset, values[v], n);
				if (memcmp(actual, expected, sizeof(actual))) return 4;
				if (ft_memchr(source + offset, values[v], n) != memchr(source + offset, values[v], n)) return 5;
			}
			memcpy(actual, source, sizeof(actual));
			if (ft_memcmp(actual + offset, source + offset, n)) return 6;
			for (size_t i = 0; i < n; i++) {
				actual[offset + i] ^= 0xff;
				if (sign(ft_memcmp(actual + offset, source + offset, n)) !=
					sign(memcmp(actual + offset, source + offset, n))) return 7;
				actual[offset + i] ^= 0xff;
			}
		}
	}
	for (size_t a = 0; a < sizeof(strings) / sizeof(*strings); a++)
		for (size_t b = 0; b < sizeof(strings) / sizeof(*strings); b++)
			if (sign(ft_strcmp(strings[a], strings[b])) != sign(strcmp(strings[a], strings[b]))) return 8;
	return 0;
}

static int boundaries(void)
{
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	unsigned char *a = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	unsigned char *b = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (a == MAP_FAILED || b == MAP_FAILED) return 9;
	if (mprotect(a + page, page, PROT_NONE) || mprotect(b + page, page, PROT_NONE)) return 10;
	memset(a, 0x80, page);
	for (size_t n = 0; n <= page; n++) {
		unsigned char *src = a + page - n, *dest = b + page - n;
		ft_memcpy(dest, src, n);
		if (ft_memcmp(src, dest, n) || ft_memchr(src, 0x7f, n)) return 11;
		ft_memset(dest, 0x80, n);
	}
	a[page - 1] = 0;
	b[page - 1] = 0;
	if (ft_strcmp((char *)a, (char *)b)) return 12;
	if (munmap(a, 2 * page) || munmap(b, 2 * page)) return 13;
	return 0;
}

int main(void)
{
	int result = differential();
	if (!result) result = boundaries();
	if (result) fprintf(stderr, "libft test failed: %d\n", result);
	return result;
}
