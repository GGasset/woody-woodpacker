
#include "unistd.h"
#include "stdlib.h"
#include "fcntl.h"
#include "elf.h"
#include "stdio.h"
#include "stdint.h"
#include "string.h"
#include "errno.h"

#include "stub_insertion.h"
#include "../stub/stub_generated.h"
#include "../encryption/btea.h"

#ifndef true
#define true 1
#define false 0
#endif

static size_t	min(size_t a, size_t b)
{
	return (a * (a <= b) + b * (b < a));
}

size_t ft_strlen(char *s)
{
	size_t i = 0;
	for (; s && s[i]; i++);
	return i;
}

void	*ft_realloc(void *old, size_t old_len, size_t new_len, int free_old)
{
	char	*out;

	out = malloc(new_len);
	if (!out) goto ret;
	for (size_t i = 0; i < new_len; i++) out[i] = 0;

	size_t i = 0;
	while (old && out && i < min(old_len, new_len))
	{
		out[i] = ((char *)old)[i];
		i++;
	}

ret:
	if (free_old) free(old);
	return (out);
}

char *insert_padding(char *s, size_t s_len, size_t offset, size_t n_zeroed_bytes, int free_s)
{
	if (!s) return 0;
	
	if (offset > s_len) { if (free_s) free(s); return 0;}

	size_t out_len = s_len + n_zeroed_bytes + 1;
	char *out = malloc(out_len);
	if (!out) { if (free_s) free(s); return 0;}

	for (size_t i = 0; i < offset; i++) out[i] = s[i];
	for (size_t i = 0; i < n_zeroed_bytes; i++) out[offset + i] = 0;
	for (size_t i = offset; i < s_len; i++) out[n_zeroed_bytes + i] = s[i];

	if (free_s) free(s);
	return out;
}

char *mem_insert(char *s, size_t s_len, char *to_insert, size_t to_insert_len, size_t insert_offset, int free_s, int free_to_insert)
{
	if (!s || !to_insert) return 0;
	
	char *out = 0;
	size_t out_len = s_len + to_insert_len;
	if (insert_offset > s_len) goto ret;

	out = ft_realloc(0, 0, out_len, 0);
	if (!out) goto ret;
	for (size_t i = 0; i < insert_offset; i++)
		out[i] = s[i];

	for (size_t i = 0; i < to_insert_len; i++)
		out[insert_offset + i] = to_insert[i];
	
	for (size_t i = 0; i < s_len - insert_offset; i++)
		out[insert_offset + to_insert_len + i] = s[insert_offset + i];
	
ret:
	if (free_s) free(s);
	if (free_to_insert) free(to_insert);

	return out;
}

char *mem_append_0s(char *s, size_t s_len, size_t n_zeros, int free_s)
{
	return insert_padding(s, s_len, s_len, n_zeros, free_s);
}

char *mem_append(char *s, size_t s_len, char *to_append, size_t to_append_len, int free_s, int free_to_append)
{
	return mem_insert(s, s_len, to_append, to_append_len, s_len, free_s, free_to_append);
}

// Inserts padding before and after the to_append blob to append the blob aligned and leave the string aligned
arr append_aligned_mem(arr s, char *to_append, size_t to_append_len, int free_s, int free_to_append, size_t alignment, size_t *out_content_offset)
{
	char *tmp = 0;
	arr out = {0, 0};

	if (!s.arr || !to_append)
	{
		goto fail;
	}

	size_t EOF_padding = (alignment - (s.len % alignment)) % alignment;

	tmp = mem_append_0s(s.arr, s.len, EOF_padding, free_s);
	s.arr = 0;
	size_t tmp_len = s.len + EOF_padding;
	if (!tmp) goto fail;

	tmp = mem_append(tmp, tmp_len, to_append, to_append_len, true, free_to_append);
	if (out_content_offset && tmp) *out_content_offset = tmp_len;
	to_append = 0;
	tmp_len += to_append_len;
	if (!tmp) goto fail;

	EOF_padding = (alignment - (tmp_len % alignment)) % alignment;
	out.arr = mem_append_0s(tmp, tmp_len, EOF_padding, true);
	tmp = 0;
	out.len = 0;

	if (!out.arr) goto fail;
	out.len = tmp_len + EOF_padding;

	return out;

fail:
	// Do the free thing if specified by the user
	free(tmp);
	if (free_s) free(s.arr);
	if (free_to_append) free(to_append);
	return out;
}

arr read_file(char *path)
{
	// Read 4KB per call
	const size_t read_size = 1024 * 4;

	arr out;
	out.arr = 0;
	out.len = 0;

	if (!path) return out;
	int fd = open(path, O_RDONLY);
	if (fd < 0) return out;

	ssize_t actual_read = 0;
	char buff[read_size];
	while ((actual_read = read(fd, buff, read_size)) != 0)
	{
		if (actual_read < 0 && errno == EINTR) continue;
		if (actual_read < 0 || (size_t)actual_read > SIZE_MAX - out.len)
		{ free(out.arr); out.arr = 0; out.len = 0; break; }
		size_t old_len = out.len;
		out.arr = ft_realloc(out.arr, old_len, old_len + (size_t)actual_read, 1);
		if (!out.arr) { out.len = 0; break; }
		out.len += (size_t)actual_read;
		memcpy((char *)out.arr + old_len, buff, (size_t)actual_read);
	}

	close(fd);
	return out;
}

/* Validate every range used by the prototype before following ELF offsets. */
static int valid_elf64(arr elf, size_t stub_size, size_t stub_entry_offset)
{
	Elf64_Ehdr h;
	Elf64_Phdr p;
	uint64_t max_end = 0;
	int loads = 0;

	if (!elf.arr || elf.len < sizeof(h) || !stub_size || stub_entry_offset >= stub_size)
		return 0;
	memcpy(&h, elf.arr, sizeof(h));
	if (memcmp(h.e_ident, ELFMAG, SELFMAG) || h.e_ident[EI_CLASS] != ELFCLASS64 ||
		h.e_ident[EI_DATA] != ELFDATA2LSB || h.e_ident[EI_VERSION] != EV_CURRENT ||
		h.e_machine != EM_X86_64 || h.e_version != EV_CURRENT || h.e_type != ET_EXEC ||
		h.e_ehsize != sizeof(h) || h.e_phentsize != sizeof(p) ||
		!h.e_phnum || h.e_phnum > 1024 || h.e_phoff % _Alignof(Elf64_Phdr) ||
		h.e_phoff > elf.len || h.e_phnum > (elf.len - h.e_phoff) / sizeof(p))
		return 0;
	for (size_t i = 0; i < h.e_phnum; i++)
	{
		memcpy(&p, (char *)elf.arr + h.e_phoff + i * sizeof(p), sizeof(p));
		if (p.p_offset > elf.len || p.p_filesz > elf.len - p.p_offset ||
			p.p_vaddr > UINT64_MAX - p.p_memsz) return 0;
		if (p.p_type == PT_LOAD)
		{
			if (p.p_filesz > p.p_memsz || (p.p_align > 1 &&
				((p.p_align & (p.p_align - 1)) ||
				 p.p_vaddr % p.p_align != p.p_offset % p.p_align))) return 0;
			loads++;
		}
		if (p.p_vaddr + p.p_memsz > max_end) max_end = p.p_vaddr + p.p_memsz;
	}
	size_t table_size = ((size_t)h.e_phnum + 1) * sizeof(p);
	if (!loads || max_end > UINT64_MAX - 0xfff || elf.len > SIZE_MAX - 0xfff ||
		stub_size > SIZE_MAX - table_size || table_size + stub_size > SIZE_MAX - 0xfff)
		return 0;
	size_t appended_size = table_size + stub_size;
	if (((elf.len + 0xfff) & ~(size_t)0xfff) > SIZE_MAX - appended_size - 0xfff ||
		((max_end + 0xfff) & ~(uint64_t)0xfff) > UINT64_MAX - appended_size)
		return 0;
	return 1;
}

// Creates a new program header table at the end
arr append_stub_elf64(arr elf, unsigned char *stub, size_t stub_size, size_t stub_entry_offset, int free_elf)
{
	arr ret = {0, 0};

	char *elf64 = elf.arr;

	if (!stub || !valid_elf64(elf, stub_size, stub_entry_offset))
	{ if (free_elf) free(elf.arr); return ret; }

	Elf64_Ehdr *hdr = (Elf64_Ehdr*)elf64;

	
	size_t prev_n_phdrs = hdr->e_phnum;
	size_t n_phdrs = prev_n_phdrs + 1;



	// Copy table to stack to modify it better
	Elf64_Phdr *old_phdr_table = (Elf64_Phdr*)((char*)elf.arr + hdr->e_phoff);
	Elf64_Phdr new_phdr_table[n_phdrs];
	size_t table_size = sizeof(Elf64_Phdr) * n_phdrs;

	for (size_t i = 0; i < prev_n_phdrs; i++)
		new_phdr_table[i] = old_phdr_table[i];
	memset(&new_phdr_table[prev_n_phdrs], 0, sizeof(Elf64_Phdr));

	// append stub to table
	char *to_append = mem_append((char*)new_phdr_table, table_size, (char*)stub, stub_size, false, false);
	size_t to_append_len = table_size + stub_size;

	// On modern, typical, computers almost all alignment is of 4096bytes
	size_t alignment = 0x1000;

	// Insert table and stub
	size_t phoff = 0;
	elf = append_aligned_mem(elf, to_append, to_append_len, free_elf, true, alignment, &phoff);
	if (!elf.arr) return elf;
	elf64 = elf.arr;
	hdr = (Elf64_Ehdr*)elf64;

	size_t max_vaddr_end = 0;
	for (size_t i = 0; i < hdr->e_phnum; i++)
	{
		// Get max virtual address
		size_t vaddr_end = new_phdr_table[i].p_vaddr + new_phdr_table[i].p_memsz;
		max_vaddr_end += (vaddr_end - max_vaddr_end) * (vaddr_end > max_vaddr_end);
	}

	// Get next aligned vaddr
	size_t new_vaddr = max_vaddr_end + (alignment - max_vaddr_end % alignment) % alignment;

	// Update elf header
	hdr->e_phoff = phoff;
	hdr->e_phnum = n_phdrs;
	hdr->e_entry = new_vaddr + table_size + stub_entry_offset;

	Elf64_Phdr new_phdr;
	new_phdr.p_align = alignment;
	new_phdr.p_offset = phoff;
	new_phdr.p_filesz = to_append_len;
	new_phdr.p_memsz = to_append_len;
	new_phdr.p_type = PT_LOAD;
	new_phdr.p_flags = PF_R | PF_X;
	new_phdr.p_vaddr = new_vaddr;
	new_phdr.p_paddr = new_vaddr;

	Elf64_Phdr *phdr_table = ((Elf64_Phdr*)((char*)elf.arr + phoff));
	Elf64_Phdr *appended_phdr = phdr_table + prev_n_phdrs;
	*appended_phdr = new_phdr;

	// Update program headers
	for (size_t i = 0; i < hdr->e_phnum; i++)
	{
		switch (phdr_table[i].p_type)
		{
		case PT_PHDR:
		{
			Elf64_Phdr *phdr = phdr_table + i;
			phdr->p_align = alignment;
			phdr->p_offset = phoff;
			phdr->p_filesz = table_size;
			phdr->p_memsz = table_size;
			phdr->p_type = PT_PHDR;
			phdr->p_flags = PF_R;
			phdr->p_vaddr = new_vaddr;
			phdr->p_paddr = new_vaddr;

			break;
		}
		
		default:
			break;
		}
	}

	return elf;
}

/* Initial integration accepts only a section-backed, static ET_EXEC. */
static int select_text(arr elf, Elf64_Shdr *text)
{
	Elf64_Ehdr h;
	Elf64_Shdr names, s;
	Elf64_Phdr p;
	int found = 0, mapped = 0;
	memcpy(&h, elf.arr, sizeof(h));
	if (!h.e_shnum || h.e_shstrndx >= h.e_shnum || h.e_shentsize != sizeof(s) ||
		h.e_shoff > elf.len || h.e_shnum > (elf.len - h.e_shoff) / sizeof(s)) return 0;
	memcpy(&names, (char *)elf.arr + h.e_shoff + h.e_shstrndx * sizeof(s), sizeof(names));
	if (names.sh_type != SHT_STRTAB || names.sh_offset > elf.len ||
		names.sh_size > elf.len - names.sh_offset) return 0;
	for (size_t i = 0; i < h.e_shnum; i++)
	{
		memcpy(&s, (char *)elf.arr + h.e_shoff + i * sizeof(s), sizeof(s));
		if (s.sh_name >= names.sh_size || !memchr((char *)elf.arr + names.sh_offset + s.sh_name, 0, names.sh_size - s.sh_name)) return 0;
		if (strcmp((char *)elf.arr + names.sh_offset + s.sh_name, ".text")) continue;
		if (found++ || s.sh_type != SHT_PROGBITS || (s.sh_flags & (SHF_ALLOC | SHF_EXECINSTR | SHF_WRITE)) != (SHF_ALLOC | SHF_EXECINSTR) ||
			s.sh_offset > elf.len || s.sh_size > elf.len - s.sh_offset || s.sh_addr > UINT64_MAX - s.sh_size ||
			(s.sh_size & ~(uint64_t)3) < 8 || (s.sh_size & ~(uint64_t)3) > 131068 ||
			h.e_entry < s.sh_addr || h.e_entry >= s.sh_addr + s.sh_size) return 0;
		*text = s;
	}
	if (!found || text->sh_addr + text->sh_size > UINT64_MAX - 0xfff) return 0;
	uint64_t start = text->sh_addr & ~(uint64_t)0xfff;
	uint64_t end = (text->sh_addr + text->sh_size + 0xfff) & ~(uint64_t)0xfff;
	for (size_t i = 0; i < h.e_phnum; i++)
	{
		memcpy(&p, (char *)elf.arr + h.e_phoff + i * sizeof(p), sizeof(p));
		if (p.p_type == PT_INTERP || p.p_type == PT_DYNAMIC) return 0;
		if (p.p_type != PT_LOAD) continue;
		if (p.p_vaddr > UINT64_MAX - p.p_memsz || p.p_vaddr + p.p_memsz > UINT64_MAX - 0xfff) return 0;
		uint64_t pstart = p.p_vaddr & ~(uint64_t)0xfff;
		uint64_t pend = (p.p_vaddr + p.p_memsz + 0xfff) & ~(uint64_t)0xfff;
		if (start >= pend || pstart >= end) continue;
		if (p.p_flags != (PF_R | PF_X) || text->sh_addr < p.p_vaddr ||
			text->sh_size > p.p_filesz || text->sh_addr - p.p_vaddr > p.p_filesz - text->sh_size ||
			text->sh_offset < p.p_offset || text->sh_offset - p.p_offset != text->sh_addr - p.p_vaddr || mapped++) return 0;
	}
	return mapped == 1;
}

static int random_key(uint32_t key[4])
{
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0) return 0;
	size_t offset = 0;
	while (offset < 16)
	{
		ssize_t n = read(fd, (char *)key + offset, 16 - offset);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) break;
		offset += (size_t)n;
	}
	if (close(fd) < 0) return 0;
	return offset == 16;
}

static int patch_and_encrypt(arr elf, Elf64_Shdr text, uint64_t original_entry, const uint32_t key[4])
{
	Elf64_Ehdr *h = elf.arr;
	Elf64_Phdr *p = (Elf64_Phdr *)((char *)elf.arr + h->e_phoff) + h->e_phnum - 1;
	uint64_t stub_vaddr = h->e_entry, length = text.sh_size & ~(uint64_t)3;
	if (stub_vaddr > INT64_MAX || text.sh_addr > INT64_MAX || original_entry > INT64_MAX) return 0;
	int64_t enc_delta = (int64_t)text.sh_addr - (int64_t)stub_vaddr;
	int64_t entry_delta = (int64_t)original_entry - (int64_t)stub_vaddr;
	unsigned char *stub = (unsigned char *)elf.arr + p->p_offset + h->e_phnum * sizeof(Elf64_Phdr);
	uint32_t *words = malloc(length);
	if (!words) return 0;
	memcpy(words, (char *)elf.arr + text.sh_offset, length);
	btea_encrypt(words, key, (short)(length / 4));
	memcpy((char *)elf.arr + text.sh_offset, words, length);
	free(words);
	memcpy(stub + STUB_KEY_OFFSET, key, 16);
	memcpy(stub + ENC_DELTA_OFFSET, &enc_delta, 8);
	memcpy(stub + ENC_LEN_OFFSET, &length, 8);
	memcpy(stub + ENTRY_DELTA_OFFSET, &entry_delta, 8);
	return 1;
}

int main(int argc, char **argv)
{
	uint32_t key[4];
	Elf64_Shdr text;

	if (argc < 2 || argc > 3) { fprintf(stderr, "Usage: ./woody_woodpacker <infile> [outfile]\n"); return 1;}

	arr elf = read_file(argv[1]);

	if (!elf.arr || !elf.len) {fprintf(stderr, "Error while reading file.\n"); free(elf.arr); return 1;}

	if (!valid_elf64(elf, sizeof(stub_blob), 0) || !select_text(elf, &text) || !random_key(key))
	{ fprintf(stderr, "Unsupported ELF, unsafe code region, or key generation failed.\n"); free(elf.arr); return 1; }
	uint64_t original_entry = ((Elf64_Ehdr *)elf.arr)->e_entry;
	elf = append_stub_elf64(elf, (unsigned char *)stub_blob, sizeof(stub_blob), 0, true);
	if (!elf.arr)
	{
		fprintf(stderr, "Invalid or unsupported ELF, or insertion failed.\n");
		return 1;
	}
	if (!patch_and_encrypt(elf, text, original_entry, key))
	{ fprintf(stderr, "Could not encrypt or patch stub.\n"); free(elf.arr); return 1; }
	
	char *outfile = 0;
	if (argc < 3)
	{
		char default_outfile[] = "woody";
		outfile = ft_realloc(default_outfile, sizeof(default_outfile), sizeof(default_outfile), 0);
	}
	else outfile = ft_realloc(argv[2], ft_strlen(argv[2]) + 1, ft_strlen(argv[2]) + 1, 0);
	if (!outfile) {fprintf(stderr, "Memory error while creating out file path\n"); free(elf.arr); return 1;}

	// Open file with correct permissions
	int outfd = open(outfile, O_CREAT | O_EXCL | O_WRONLY, S_IRUSR | S_IXUSR | S_IWUSR | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH);
	if (outfd < 0) {fprintf(stderr, "Error creating \"%s\": %s\n", outfile, strerror(errno)); free(outfile); free(elf.arr); return 1;}

	size_t offset = 0;
	while (offset < elf.len)
	{
		ssize_t written = write(outfd, (char *)elf.arr + offset, elf.len - offset);
		if (written < 0 && errno == EINTR) continue;
		if (written <= 0) break;
		offset += (size_t)written;
	}

	int close_error = close(outfd);
	free(outfile);
	if (offset != elf.len || close_error < 0) { fprintf(stderr, "Error writing output; output file may be incomplete.\n"); free(elf.arr); return 1; }
	free(elf.arr);
	printf("key_value: ");
	for (size_t i = 0; i < sizeof(key); i++) printf("%02X", ((unsigned char *)key)[i]);
	printf("\n");
	return 0;
}
