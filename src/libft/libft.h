#ifndef WOODY_LIBFT_H
# define WOODY_LIBFT_H

# include <stddef.h>

void	*ft_memcpy(void *dest, const void *src, size_t n);
void	*ft_memset(void *dest, int value, size_t n);
void	*ft_memchr(const void *src, int value, size_t n);
int		ft_memcmp(const void *left, const void *right, size_t n);
int		ft_strcmp(const char *left, const char *right);

#endif
