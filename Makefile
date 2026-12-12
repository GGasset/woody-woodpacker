CC = cc
CFLAGS = -Wall -Wextra -Werror
NASM = nasm
LD = ld
OBJCOPY = objcopy

.DEFAULT_GOAL := all

STUB_ASM = src/stub/stub.asm
STUB_OBJ = src/stub/stub.o
STUB_LINKED = src/stub/stub_linked
STUB_BIN = src/stub/stub.bin
STUB_HEADER = src/stub/stub_generated.h
PACKER = woody_woodpacker
PACKER_SRC = src/insertion/inserter.c src/encryption/btea.c src/libft/memory.c
PACKER_HEADERS = src/insertion/stub_insertion.h src/encryption/btea.h src/libft/libft.h $(STUB_HEADER)
# Keep printf-family calls from being rewritten into non-authorized libc calls.
PACKER_FLAGS = -fno-builtin -DBTEA_LIBRARY_ONLY

# The linked ELF only resolves internal relocations. It is not a runnable test
# binary because the final stub needs its placeholders patched by the packer.
$(STUB_OBJ): $(STUB_ASM)
	$(NASM) -f elf64 $< -o $@

$(STUB_LINKED): $(STUB_OBJ)
	$(LD) $< -o $@

$(STUB_BIN): $(STUB_LINKED)
	$(OBJCOPY) -O binary -j .text $< $@

$(STUB_HEADER): $(STUB_OBJ) src/stub/generate_header.py
	python3 src/stub/generate_header.py $(STUB_OBJ) $@

$(PACKER): $(PACKER_SRC) $(PACKER_HEADERS) Makefile
	$(CC) $(CFLAGS) $(PACKER_FLAGS) $(PACKER_SRC) -o $@

all: $(STUB_BIN) $(PACKER)

test-stub:
	CC="$(CC)" NASM="$(NASM)" python3 tests/test_stub_decryption.py

test-stub-entry:
	python3 tests/test_stub_entry.py

test-inserter: $(PACKER)
	CC="$(CC)" python3 tests/test_inserter.py
	CC="$(CC)" python3 tests/test_symsize.py
	CC="$(CC)" python3 tests/test_early_entries.py
	CC="$(CC)" python3 tests/test_external_preinit.py

test-errors: $(STUB_HEADER)
	CC="$(CC)" python3 tests/test_inserter_errors.py

test-libft:
	CC="$(CC)" CFLAGS="$(CFLAGS)" python3 tests/test_libft.py

test-symbols: $(PACKER)
	CC="$(CC)" CFLAGS="$(CFLAGS)" python3 tests/test_symbols.py

test: test-inserter test-stub test-stub-entry test-errors test-libft test-symbols

probe-compatibility: $(PACKER)
	CC="$(CC)" python3 tests/probe_compatibility.py

probe-early-calls: $(PACKER)
	CC="$(CC)" python3 tests/probe_early_calls.py

clean:
	rm -f $(STUB_OBJ) $(STUB_LINKED) $(STUB_HEADER)

fclean: clean
	rm -f $(STUB_BIN) woody_woodpacker

re:
	$(MAKE) fclean
	$(MAKE) all

.PHONY: all clean fclean re test test-stub test-stub-entry test-inserter test-errors test-libft test-symbols probe-compatibility probe-early-calls
