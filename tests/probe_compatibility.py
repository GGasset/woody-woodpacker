#!/usr/bin/env python3
"""Report compatibility gaps using executables verified on the current host.

A rejected valid executable is a GAP, not an acceptance success. Crashes, unsafe
rejections and changed behavior in accepted outputs fail the probe.
"""
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
PACKER = ROOT / "woody_woodpacker"
SOURCE = r'''
#include <unistd.h>
static const char message[] = "COMPAT ORIGINAL\n";
static const char *volatile pointer = message;
#ifdef TEST_PREINIT
static volatile int initialized;
static void early(void) { initialized = 42; }
__attribute__((section(".preinit_array"), used))
static void (*const preinit)(void) = early;
#endif
#ifdef TEST_IFUNC
static int implementation(void) { return 42; }
static int (*resolve(void))(void) { return implementation; }
int selected(void) __attribute__((ifunc("resolve")));
#endif
int main(int argc, char **argv) {
    (void)argv;
    if (argc != 2) return 99;
#ifdef TEST_PREINIT
    if (initialized != 42) return 96;
#endif
#ifdef TEST_IFUNC
    if (selected() != 42) return 95;
#endif
    if (write(1, pointer, sizeof(message) - 1) != sizeof(message) - 1) return 98;
    if (write(2, "COMPAT STDERR\n", 14) != 14) return 97;
    return 42;
}
'''


def run(args, tmp):
    return subprocess.run(args, cwd=tmp, capture_output=True, timeout=20)


def headers(data):
    offset = struct.unpack_from("<Q", data, 32)[0]
    count = struct.unpack_from("<H", data, 56)[0]
    return [(offset + i * 56, struct.unpack_from("<IIQQQQQQ", data, offset + i * 56))
            for i in range(count)]


def main():
    supported, gaps = [], []
    with tempfile.TemporaryDirectory(prefix="woody-compat-") as directory:
        tmp = Path(directory)
        source = tmp / "sample.c"
        source.write_text(SOURCE)
        variants = [
            ("exec", ["-no-pie"], None),
            ("pie", ["-fPIE", "-pie"], None),
            ("exec-no-sections", ["-no-pie"], "no-sections"),
            ("pie-no-sections", ["-fPIE", "-pie"], "no-sections"),
            ("exec-no-pt-phdr", ["-no-pie"], "no-pt-phdr"),
            ("pie-relr", ["-fPIE", "-pie", "-Wl,-z,pack-relative-relocs"], "relr"),
            ("static-pie", ["-fPIE", "-static-pie"], "static-pie"),
            ("exec-preinit", ["-no-pie", "-DTEST_PREINIT"], None),
            ("pie-preinit", ["-fPIE", "-pie", "-DTEST_PREINIT"], None),
            ("exec-ifunc", ["-no-pie", "-DTEST_IFUNC"], None),
            ("pie-ifunc", ["-fPIE", "-pie", "-DTEST_IFUNC"], None),
            ("pie-preinit-ifunc-relr", ["-fPIE", "-pie", "-DTEST_PREINIT", "-DTEST_IFUNC",
                                        "-Wl,-z,pack-relative-relocs"], "relr"),
            ("exec-empty-gnu-hash-reordered-symtab", ["-no-pie", "-Wl,--hash-style=gnu"],
             "reordered-symtab"),
            ("exec-empty-gnu-hash-explicit-size", ["-no-pie", "-Wl,--hash-style=gnu"],
             "reordered-symtab-sized"),
        ]
        for name, flags, feature in variants:
            binary, output = tmp / name, tmp / (name + ".out")
            command = [*shlex.split(os.environ.get("CC", "cc")), *flags,
                       str(source), "-o", str(binary)]
            compiled = run(command, tmp)
            if compiled.returncode:
                raise AssertionError(f"cannot build {name}: {compiled.stderr!r}")
            data = bytearray(binary.read_bytes())
            phdrs = headers(data)
            if feature == "no-sections":
                # Section tables are not part of the executable load image.
                struct.pack_into("<Q", data, 40, 0)  # e_shoff
                struct.pack_into("<HHH", data, 58, 0, 0, 0)
            elif feature == "no-pt-phdr":
                offset = next(offset for offset, p in phdrs if p[0] == 6)
                struct.pack_into("<I", data, offset, 0)  # PT_NULL
            elif feature == "relr":
                dyn = next(p for _, p in phdrs if p[0] == 2)
                tags = dict(struct.unpack_from("<qQ", data, offset)
                            for offset in range(dyn[2], dyn[2] + dyn[5], 16))
                if not all(tag in tags for tag in (35, 36, 37)) or not tags[35]:
                    raise AssertionError("linker did not emit nonempty RELR metadata")
            elif feature == "static-pie":
                if (struct.unpack_from("<H", data, 16)[0] != 3 or
                        not any(p[0] == 2 for _, p in phdrs) or
                        any(p[0] == 3 for _, p in phdrs)):
                    raise AssertionError("fixture is not a static PIE with PT_DYNAMIC")
            elif feature in ("reordered-symtab", "reordered-symtab-sized"):
                # Move dynsym to unused space after the first read-only load's
                # original contents, and expose that space in the same load.
                # With no sections the loader follows DT_SYMTAB, not shdrs.
                dyn = next(p for _, p in phdrs if p[0] == 2)
                tags = {tag: (offset, val) for offset in range(dyn[2], dyn[2] + dyn[5], 16)
                        for tag, val in [struct.unpack_from("<qQ", data, offset)]}
                first_off, first = next((off, p) for off, p in phdrs if p[0] == 1 and p[2] == 0)
                if first[1] != 4 or 4 in tags:
                    raise AssertionError("fixture needs a read-only first load and GNU hash only")
                def file_offset(addr):
                    return first[2] + addr - first[3]
                hash_off = file_offset(tags[0x6ffffef5][1])
                buckets, symoffset, bloom, _ = struct.unpack_from("<IIII", data, hash_off)
                bucket_off = hash_off + 16 + 8 * bloom
                if not buckets or any(struct.unpack_from("<I", data, bucket_off + 4*i)[0]
                                      for i in range(buckets)):
                    raise AssertionError("fixture requires an empty GNU hash")
                sym, strings = tags[6][1], tags[5][1]
                size = strings - sym
                if size <= 0 or size % 24 or symoffset > size // 24:
                    raise AssertionError("fixture requires adjacent dynsym/dynstr")
                new_off = (first[5] + 7) & ~7
                next_load = min(p[2] for _, p in phdrs if p[0] == 1 and p[2] > 0)
                if first[6] != first[5] or new_off + size > next_load:
                    raise AssertionError("not enough unused space in first load page")
                table = bytes(data[file_offset(sym):file_offset(sym) + size])
                data[new_off:new_off + size] = table
                if data[new_off:new_off + size] != table:
                    raise AssertionError("copied dynamic symbol table changed")
                struct.pack_into("<QQ", data, first_off + 32, new_off + size, new_off + size)
                struct.pack_into("<Q", data, tags[6][0] + 8, first[3] + new_off)
                if feature == "reordered-symtab-sized":
                    null = next(offset for offset in range(dyn[2], dyn[2] + dyn[5], 16)
                                if struct.unpack_from("<q", data, offset)[0] == 0)
                    if null + 32 > dyn[2] + dyn[5] or struct.unpack_from("<q", data, null + 16)[0] != 0:
                        raise AssertionError("fixture needs two consecutive DT_NULL entries")
                    struct.pack_into("<qQ", data, null, 39, size)  # DT_SYMTABSZ
                struct.pack_into("<Q", data, 40, 0)
                struct.pack_into("<HHH", data, 58, 0, 0, 0)
            binary.write_bytes(data)
            baseline = run([str(binary), "argument"], tmp)
            if (baseline.returncode != 42 or baseline.stdout != b"COMPAT ORIGINAL\n" or
                    baseline.stderr != b"COMPAT STDERR\n"):
                raise AssertionError(f"invalid baseline {name}: {baseline}")
            packed = run([str(PACKER), str(binary), str(output)], tmp)
            if binary.read_bytes() != data:
                raise AssertionError(f"input changed: {name}")
            if (packed.returncode < 0 or b"Sanitizer" in packed.stderr or
                    b"runtime error:" in packed.stderr):
                raise AssertionError(f"packer crashed: {name}: {packed}")
            if packed.returncode:
                if output.exists() or packed.stdout or not packed.stderr:
                    raise AssertionError(f"unsafe rejection: {name}: {packed}")
                if feature is None or feature in ("static-pie", "reordered-symtab-sized"):
                    raise AssertionError(f"supported control rejected: {name}: {packed}")
                gaps.append(name)
                print(f"GAP: {name}: original runs; {packed.stderr.decode().strip()}")
                continue
            if (packed.stderr or
                    not re.fullmatch(rb"key_value: [0-9A-F]{32}\n", packed.stdout)):
                raise AssertionError(f"invalid packer report: {name}: {packed}")
            result = run([str(output), "argument"], tmp)
            if (result.returncode != baseline.returncode or
                    result.stdout != b"....WOODY....\n" + baseline.stdout or
                    result.stderr != baseline.stderr):
                raise AssertionError(f"accepted executable changed behavior: {name}: {result}")
            supported.append(name)
            print(f"SUPPORTED: {name}: original and packed behavior match")
    print(f"Compatibility report: {len(supported)} supported, {len(gaps)} gaps")
    print("GAP entries remain mandatory work; exit 0 only means the probe completed.")


if __name__ == "__main__":
    main()
