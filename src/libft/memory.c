#include "libft.h"

/* Byte-wise access also supports ELF metadata at unaligned file offsets.
 * memcpy requires non-overlapping ranges, as do all callers in the packer. */
void	*ft_memcpy(void *dest, const void *src, size_t n)
{
	unsigned char		*out = dest;
	const unsigned char	*in = src;

	for (size_t i = 0; i < n; i++)
		out[i] = in[i];
	return dest;
}

void	*ft_memset(void *dest, int value, size_t n)
{
	unsigned char	*out = dest;

	for (size_t i = 0; i < n; i++)
		out[i] = (unsigned char)value;
	return dest;
}

void	*ft_memchr(const void *src, int value, size_t n)
{
	const unsigned char	*in = src;

	for (size_t i = 0; i < n; i++)
		if (in[i] == (unsigned char)value)
			return (void *)(in + i);
	return NULL;
}

int	ft_memcmp(const void *left, const void *right, size_t n)
{
	const unsigned char	*a = left;
	const unsigned char	*b = right;

	for (size_t i = 0; i < n; i++)
		if (a[i] != b[i])
			return (int)a[i] - (int)b[i];
	return 0;
}

int	ft_strcmp(const char *left, const char *right)
{
	const unsigned char	*a = (const unsigned char *)left;
	const unsigned char	*b = (const unsigned char *)right;

	while (*a && *a == *b)
	{
		a++;
		b++;
	}
	return (int)*a - (int)*b;
}
