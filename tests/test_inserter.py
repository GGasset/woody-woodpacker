#!/usr/bin/env python3
"""Exercise static, dynamic ET_EXEC/PIE integration and rejection paths."""
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
PACKER = ROOT / "woody_woodpacker"


def run(args, cwd):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, timeout=10)


def reject(data, name, tmp):
    binary = tmp / name
    output = tmp / (name + ".out")
    binary.write_bytes(data)
    result = subprocess.run([str(PACKER), str(binary), str(output)], cwd=tmp,
                            capture_output=True, timeout=10)
    if (result.returncode <= 0 or output.exists() or binary.read_bytes() != data or
            b"runtime error:" in result.stderr or b"AddressSanitizer" in result.stderr):
        raise AssertionError(f"input not safely rejected: {name}: {result}")
    print(f"OK: rejected {name}")


def sections(data):
    offset = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    return [(offset + i * 64, struct.unpack_from("<IIQQQQIIQQ", data, offset + i * 64))
            for i in range(count)]


def program_headers(data):
    offset = struct.unpack_from("<Q", data, 32)[0]
    count = struct.unpack_from("<H", data, 56)[0]
    return [(offset + i * 56, struct.unpack_from("<IIQQQQQQ", data, offset + i * 56))
            for i in range(count)]


def main():
    with tempfile.TemporaryDirectory(prefix="woody-inserter-") as directory:
        tmp = Path(directory)
        source = tmp / "sample.s"
        source.write_text('''
.global _start
.text
_start:
    cmpq $2, (%rsp)
    jne failure
    mov $1, %rax
    mov $1, %rdi
    lea message(%rip), %rsi
    mov $9, %rdx
    syscall
    mov $60, %rax
    mov $42, %rdi
    syscall
failure:
    mov $60, %rax
    mov $99, %rdi
    syscall
message: .ascii "ORIGINAL\\n"
''')
        original = tmp / "sample"
        run([os.environ.get("CC", "cc"), "-nostdlib", "-no-pie", str(source), "-o", str(original)], tmp)
        original_bytes = original.read_bytes()

        for extra, output in [([], tmp / "woody"), (["custom-output"], tmp / "custom-output")]:
            packed = run([str(PACKER), str(original), *extra], tmp)
            if not re.fullmatch(rb"key_value: [0-9A-F]{32}\n", packed.stdout):
                raise AssertionError(f"invalid encryption key output: {packed.stdout!r}")
            result = subprocess.run([str(output), "argument"], cwd=tmp, capture_output=True, timeout=10)
            if result.returncode != 42 or result.stdout != b"....WOODY....\nORIGINAL\n" or result.stderr:
                raise AssertionError(f"unexpected packed output: {result}")
            if b"ORIGINAL\n" in output.read_bytes():
                raise AssertionError(".text was not encrypted")
            if original.read_bytes() != original_bytes:
                raise AssertionError("the input executable was modified")
            print(f"OK: encrypted static executable runs from {output.name}")
        if (tmp / "woody").read_bytes() == (tmp / "custom-output").read_bytes():
            raise AssertionError("independent packings unexpectedly identical")

        # Exercise the former signed-short boundary and multi-megabyte .text.
        entry = struct.unpack_from("<Q", original_bytes, 24)[0]
        base_text = next(s for _, s in sections(original_bytes)
                         if s[1] == 1 and s[3] <= entry < s[3] + s[5])
        for size in (131068, 131072, 131076, 4 * 1024 * 1024 + 3):
            large_source = tmp / f"text-{size}.s"
            large_source.write_text(source.read_text() + f"\n.space {size - base_text[5]}, 0x90\n")
            binary = tmp / f"text-{size}"
            run([os.environ.get("CC", "cc"), "-nostdlib", "-no-pie",
                 str(large_source), "-o", str(binary)], tmp)
            output = tmp / f"text-{size}.out"
            run([str(PACKER), str(binary), str(output)], tmp)
            data = binary.read_bytes()
            text = next(s for _, s in sections(data)
                        if s[1] == 1 and s[3] <= entry < s[3] + s[5])
            if text[5] != size:
                raise AssertionError("large fixture has unexpected .text size")
            tail = text[4] + (size & ~3)
            if output.read_bytes()[tail:text[4] + size] != data[tail:text[4] + size]:
                raise AssertionError("unencrypted .text tail was modified")
            result = subprocess.run([str(output), "argument"], cwd=tmp,
                                    capture_output=True, timeout=10)
            if result.returncode != 42 or result.stdout != b"....WOODY....\nORIGINAL\n" or result.stderr:
                raise AssertionError(f"large .text integration failed (size={size}): {result}")
            print(f"OK: encrypted .text of {size} bytes")

        # Never overwrite an existing output, including the input itself and aliases.
        alias = tmp / "alias"
        alias.symlink_to(original)
        for output in (original, alias, tmp / "woody"):
            before = output.read_bytes()
            result = subprocess.run([str(PACKER), str(original), str(output)], cwd=tmp,
                                    capture_output=True, timeout=10)
            if result.returncode == 0 or output.read_bytes() != before:
                raise AssertionError(f"existing output was not protected: {output}")
        print("OK: existing output, input and symlink are protected")

        cases = {"short": b"\x7fELF", "not-elf": b"not an ELF"}
        for name, offset, fmt, value in [
            ("class32", 4, "B", 1), ("wrong-machine", 18, "<H", 3),
            ("shared-or-invalid-type", 16, "<H", 1), ("bad-phoff", 32, "<Q", 2**64 - 1),
            ("bad-phentsize", 54, "<H", 1),
        ]:
            data = bytearray(original_bytes)
            struct.pack_into(fmt, data, offset, value)
            cases[name] = data
        phoff = struct.unpack_from("<Q", original_bytes, 32)[0]
        for name, offset, value in [
            ("segment-file-range", 32, 2**64 - 1),
            ("segment-address-overflow", 16, 2**64 - 1),
        ]:
            data = bytearray(original_bytes)
            struct.pack_into("<Q", data, phoff + offset, value)
            cases[name] = data
        for name, data in cases.items():
            reject(data, name, tmp)

        dynamic_source = tmp / "dynamic.c"
        dynamic_source.write_text('''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static __thread int tls = 40;
static void cleanup(void) { puts("CLEANUP"); }
__attribute__((constructor)) static void init(void) { tls += 2; puts("INIT"); }
__attribute__((destructor)) static void fini(void) { puts("FINI"); }
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "address")) {
        void *address = (void *)&main;
        write(1, &address, sizeof(address));
        return 0;
    }
    const char *env = getenv("WOODY_TEST");
    if (argc != 2 || strcmp(argv[1], "argument") || !env || strcmp(env, "environment")) return 99;
    if (atexit(cleanup)) return 98;
    puts("DYNAMIC ORIGINAL");
    return tls;
}
''')
        dynamic_binaries = {}
        for flags, name in [(["-no-pie"], "dynamic"), (["-fPIE", "-pie"], "dynamic-pie"),
                            (["-fPIE", "-pie", "-Wl,-z,now"], "dynamic-pie-now")]:
            binary = tmp / name
            run([os.environ.get("CC", "cc"), *flags, str(dynamic_source), "-o", str(binary)], tmp)
            dynamic_binaries[name] = binary
            before = binary.read_bytes()
            output = tmp / (name + ".out")
            packed = run([str(PACKER), str(binary), str(output)], tmp)
            if not re.fullmatch(rb"key_value: [0-9A-F]{32}\n", packed.stdout):
                raise AssertionError("invalid dynamic key output")
            env = dict(os.environ, WOODY_TEST="environment")
            baseline = subprocess.run([str(binary), "argument"], cwd=tmp, env=env,
                                      capture_output=True, timeout=10)
            if baseline.returncode != 42 or baseline.stdout != b"INIT\nDYNAMIC ORIGINAL\nCLEANUP\nFINI\n":
                raise AssertionError(f"invalid dynamic fixture: {baseline}")
            for binding in ("", "1"):
                for _ in range(3):
                    result = subprocess.run([str(output), "argument"], cwd=tmp,
                                            env=dict(env, LD_BIND_NOW=binding),
                                            capture_output=True, timeout=10)
                    if (result.returncode != baseline.returncode or
                            result.stdout != b"....WOODY....\n" + baseline.stdout or result.stderr != baseline.stderr):
                        raise AssertionError(f"unexpected {name} output: {result}")
            if binary.read_bytes() != before:
                raise AssertionError("dynamic input modified")
            if name.startswith("dynamic-pie"):
                addresses = set()
                for _ in range(5):
                    result = subprocess.run([str(output), "address"], cwd=tmp,
                                            capture_output=True, timeout=10)
                    prefix = b"....WOODY....\n"
                    if (result.returncode or not result.stdout.startswith(prefix) or
                            result.stdout[len(prefix) + 8:] != b"INIT\nFINI\n" or result.stderr):
                        raise AssertionError(f"PIE address probe failed: {result}")
                    addresses.add(struct.unpack_from("<Q", result.stdout, len(prefix))[0])
                # Some test environments disable ASLR; execution is still required.
                print(f"OK: {name} ran at {len(addresses)} distinct runtime bases")
            text = next(s for _, s in sections(before) if s[1] == 1 and
                        s[3] <= struct.unpack_from("<Q", before, 24)[0] < s[3] + s[5])
            start, length = text[4], text[5] & ~3
            if output.read_bytes()[start:start + length] == before[start:start + length]:
                raise AssertionError("dynamic .text not encrypted")
            print(f"OK: encrypted {name}: args, environment, TLS, init/fini, lazy/now")

        # A dependency's initializer runs before the injected entry; its finalizer
        # exercises the loader callback in rdx, not just executable-local fini.
        library_source = tmp / "library.c"
        library_source.write_text('''
#include <unistd.h>
__attribute__((constructor)) static void init(void) { write(1, "LIBINIT\\n", 8); }
__attribute__((destructor)) static void fini(void) { write(1, "LIBFINI\\n", 8); }
int library_global = 1;
__thread int library_tls = 40;
int library_value(void) { return library_tls; }
''')
        library = tmp / "libfixture.so"
        run([os.environ.get("CC", "cc"), "-fPIC", "-shared", str(library_source), "-o", str(library)], tmp)
        caller_source = tmp / "caller.c"
        caller_source.write_text('''
#include <unistd.h>
extern int library_value(void);
extern int library_global;
extern __thread int library_tls;
int main(void) {
    write(1, "MAIN\\n", 5);
    return library_value() + library_global + (library_tls == 40);
}
''')
        for flags, name in [(["-no-pie"], "dso-exec"), (["-fPIE", "-pie"], "dso-pie")]:
            binary = tmp / name
            run([os.environ.get("CC", "cc"), *flags, str(caller_source), str(library), "-o", str(binary)], tmp)
            output = tmp / (name + ".out")
            run([str(PACKER), str(binary), str(output)], tmp)
            result = subprocess.run([str(output)], cwd=tmp, capture_output=True, timeout=10)
            if result.returncode != 42 or result.stdout != b"LIBINIT\n....WOODY....\nMAIN\nLIBFINI\n" or result.stderr:
                raise AssertionError(f"DSO callbacks not preserved: {result}")
            print(f"OK: {name}: dependency init/fini and loader finalizer")

        # Corrupt loader-controlled pointers/sizes and destinations independently.
        dynamic_data = dynamic_binaries["dynamic-pie"].read_bytes()
        phdrs = program_headers(dynamic_data)
        dyn = next(p for _, p in phdrs if p[0] == 2)
        tags = {}
        for i in range(dyn[2], dyn[2] + dyn[5], 16):
            tag = struct.unpack_from("<q", dynamic_data, i)[0]
            if tag == 0:
                break
            tags[tag] = i
        for name, tag, value in [
            ("bad-rela-pointer", 7, 2**64 - 1),
            ("bad-rela-size", 8, 2**64 - 1),
            ("bad-rela-entry-size", 9, 8),
            ("bad-symtab-pointer", 6, 2**64 - 1),
            ("bad-string-size", 10, 2**64 - 1),
            ("bad-needed-string", 1, 2**64 - 1),
            ("bad-init-array-size", 27, 2**64 - 1),
            ("bad-fini-array-size", 28, 2**64 - 1),
            ("bad-relative-count", 0x6ffffff9, 2**64 - 1),
        ]:
            if tag not in tags:
                raise AssertionError(f"fixture missing dynamic tag {tag:#x}")
            data = bytearray(dynamic_data)
            struct.pack_into("<Q", data, tags[tag] + 8, value)
            reject(data, name, tmp)
        for name, tag in [("textrel-tag", 22), ("relr-unsupported", 36), ("unknown-dynamic-tag", 0x12345678)]:
            data = bytearray(dynamic_data)
            struct.pack_into("<q", data, tags[21], tag)  # replace DT_DEBUG
            reject(data, name, tmp)
        data = bytearray(dynamic_data)
        for i in range(dyn[2], dyn[2] + dyn[5], 16):
            struct.pack_into("<q", data, i, 1)  # no DT_NULL anywhere
        reject(data, "unterminated-dynamic", tmp)
        data = bytearray(dynamic_data)
        interp = next(p for _, p in phdrs if p[0] == 3)
        data[interp[2] + interp[5] - 1] = ord("x")
        reject(data, "unterminated-interpreter", tmp)
        data = bytearray(dynamic_data)
        phdr_offset = next(offset for offset, p in phdrs if p[0] == 6)
        struct.pack_into("<I", data, phdr_offset, 0)
        reject(data, "missing-pt-phdr", tmp)
        rx_offset, rx = next((offset, p) for offset, p in phdrs if p[0] == 1 and p[1] == 5)
        for name, field, value in [
            ("noncanonical-load-address", 16, 1 << 47),
            ("page-overlapping-loads", 16, next(p[3] for _, p in phdrs if p[0] == 1)),
            ("load-page-incongruence", 8, rx[2] + 1),
        ]:
            data = bytearray(dynamic_data)
            struct.pack_into("<Q", data, rx_offset + field, value)
            reject(data, name, tmp)
        rela_addr = struct.unpack_from("<Q", dynamic_data, tags[7] + 8)[0]
        rela_offset = next(p[2] + rela_addr - p[3] for _, p in phdrs
                           if p[0] == 1 and p[3] <= rela_addr < p[3] + p[5])
        entry = struct.unpack_from("<Q", dynamic_data, 24)[0]
        for name, field, value in [
            ("relocation-to-text", 0, entry),
            ("relocation-target-overflow", 0, 2**64 - 1),
            ("irelative-relocation", 8, 37),
            ("bad-relocation-symbol", 8, (0xffffffff << 32) | 6),
        ]:
            data = bytearray(dynamic_data)
            struct.pack_into("<Q", data, rela_offset + field, value)
            reject(data, name, tmp)
        data = bytearray(dynamic_data)
        symtab = next(s for _, s in sections(data) if s[1] == 11)
        data[symtab[4] + 24 + 4] = 0x1a  # STB_GLOBAL | STT_GNU_IFUNC
        struct.pack_into("<H", data, symtab[4] + 24 + 6, 1)  # defined
        reject(data, "defined-dynamic-ifunc", tmp)

        ifunc_source = tmp / "ifunc.c"
        ifunc_source.write_text('''
static int implementation(void) { return 42; }
static int (*resolve(void))(void) { return implementation; }
int selected(void) __attribute__((ifunc("resolve")));
int main(void) { return selected(); }
''')
        for flags, name in [(["-no-pie"], "ifunc-exec"), (["-fPIE", "-pie"], "ifunc-pie")]:
            binary = tmp / name
            run([os.environ.get("CC", "cc"), *flags, str(ifunc_source), "-o", str(binary)], tmp)
            baseline = subprocess.run([str(binary)], cwd=tmp, capture_output=True, timeout=10)
            if baseline.returncode != 42:
                raise AssertionError("IFUNC fixture did not execute")
            reject(binary.read_bytes(), name + "-rejected", tmp)

        # The dynamic loader may call executable code before e_entry.  These
        # inputs must remain rejected until that path is handled, not merely
        # until ordinary dynamically linked hello-world programs happen to work.
        early_source = tmp / "early.c"
        early_source.write_text('''
#include <unistd.h>
static void early(void) { write(1, "PREINIT\\n", 8); }
__attribute__((section(".preinit_array"), used))
static void (*const preinit)(void) = early;
int main(void) { write(1, "MAIN\\n", 5); return 0; }
''')
        for flags, name in [(["-no-pie"], "preinit-exec"),
                            (["-fPIE", "-pie"], "preinit-pie")]:
            binary = tmp / name
            run([os.environ.get("CC", "cc"), *flags, str(early_source), "-o", str(binary)], tmp)
            original_result = run([str(binary)], tmp)
            if original_result.stdout != b"PREINIT\nMAIN\n":
                raise AssertionError(f"preinit fixture did not run as expected: {name}")
            reject(binary.read_bytes(), name + "-rejected", tmp)

        # A minimal, relocation-free position-independent ET_DYN without a loader.
        # The fixture uses only RIP-relative addressing and syscalls.
        pie_data = bytearray(original_bytes)
        struct.pack_into("<H", pie_data, 16, 3)
        pie = tmp / "minimal-pie"
        pie.write_bytes(pie_data)
        pie_output = tmp / "minimal-pie.out"
        run([str(PACKER), str(pie), str(pie_output)], tmp)
        for _ in range(3):
            result = subprocess.run([str(pie_output), "argument"], cwd=tmp,
                                    capture_output=True, timeout=10)
            if result.returncode != 42 or result.stdout != b"....WOODY....\nORIGINAL\n" or result.stderr:
                raise AssertionError(f"unexpected minimal PIE output: {result}")
        print("OK: minimal relocation-free ET_DYN runs")

        # Reject relocation sections rather than assuming a static PIE has
        # already applied them before reaching the injected entry point.
        shoff = struct.unpack_from("<Q", pie_data, 40)[0]
        relocated = bytearray(pie_data)
        struct.pack_into("<I", relocated, shoff + 64 + 4, 4)  # SHT_RELA
        reject(relocated, "pie-relocations", tmp)


if __name__ == "__main__":
    main()
