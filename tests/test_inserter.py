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
            result.stdout or not result.stderr or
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


def without_sections(data):
    result = bytearray(data)
    offset = struct.unpack_from("<Q", result, 40)[0]
    count = struct.unpack_from("<H", result, 60)[0]
    if offset and count:
        result[offset:offset + count * 64] = bytes(count * 64)
    struct.pack_into("<Q", result, 40, 0)
    struct.pack_into("<HHH", result, 58, 0, 0, 0)
    return result


def test_sectionless(tmp, binary, env=None, prefix=b""):
    data = without_sections(binary.read_bytes())
    fixture, output = tmp / (binary.name + "-sectionless"), tmp / (binary.name + "-sectionless.out")
    fixture.write_bytes(data)
    fixture.chmod(0o700)
    baseline = subprocess.run([str(fixture), "argument"], cwd=tmp, env=env,
                              capture_output=True, timeout=10)
    if baseline.returncode != 42:
        raise AssertionError(f"sectionless original failed: {fixture.name}: {baseline}")
    packed = run([str(PACKER), str(fixture), str(output)], tmp)
    if packed.stderr or not re.fullmatch(rb"key_value: [0-9A-F]{32}\n", packed.stdout):
        raise AssertionError("invalid sectionless key output")
    after = output.read_bytes()
    check_relocated_headers(data, after)
    entry = struct.unpack_from("<Q", data, 24)[0]
    load = next(p for _, p in program_headers(data)
                if p[0] == 1 and p[3] <= entry < p[3] + p[5])
    start, end = load[2] + entry - load[3], load[3] + load[5]
    for _, p in program_headers(data):
        if p[0] != 2:
            continue
        for offset in range(p[2], p[2] + p[5], 16):
            tag, value = struct.unpack_from("<qQ", data, offset)
            if tag == 0:
                break
            if tag in (12, 13) and entry <= value < end:
                end = value
    length = (end - entry) & ~3
    if length < 8 or after[start:start + length] == data[start:start + length]:
        raise AssertionError("sectionless entry region was not encrypted")
    expected = bytearray(data)
    expected[start:start + length] = after[start:start + length]
    for offset, size in ((24, 8), (32, 8), (56, 2)):
        expected[offset:offset + size] = after[offset:offset + size]
    if after[:len(data)] != expected:
        raise AssertionError("sectionless packing changed bytes outside header fields/ciphertext")
    for binding in ("", "1"):
        result = subprocess.run([str(output), "argument"], cwd=tmp,
                                env=dict(env if env is not None else os.environ, LD_BIND_NOW=binding),
                                capture_output=True, timeout=10)
        expected_stdout = prefix + b"....WOODY....\n" + baseline.stdout[len(prefix):]
        if (result.returncode != baseline.returncode or result.stdout != expected_stdout or
                result.stderr != baseline.stderr):
            raise AssertionError(f"sectionless behavior changed: {fixture.name}: {result}")
    if fixture.read_bytes() != data:
        raise AssertionError("sectionless input modified")
    print(f"OK: sectionless {binary.name}, erased section table, lazy/now and unchanged prefix/tail")


def check_relocated_headers(before, after):
    original = [p for _, p in program_headers(before)]
    output = [p for _, p in program_headers(after)]
    present = any(p[0] == 6 for p in original)
    if len(output) != len(original) + (1 if present else 2):
        raise AssertionError("incorrect relocated header count")
    phdrs = [(i, p) for i, p in enumerate(output) if p[0] == 6]
    if len(phdrs) != 1:
        raise AssertionError("output must contain exactly one PT_PHDR")
    index, phdr = phdrs[0]
    load = output[-1]
    phoff = struct.unpack_from("<Q", after, 32)[0]
    size = len(output) * 56
    entry = struct.unpack_from("<Q", after, 24)[0]
    if (any(p[0] == 1 for p in output[:index]) or phdr[1] != 4 or
            phdr[2] != phoff or phdr[5:7] != (size, size) or phdr[7] != 8 or
            load[0:2] != (1, 5) or load[2] != phoff or phdr[3] != load[3] or
            phdr[4] != phdr[3] or load[5] < size or load[6] != load[5] or
            entry != load[3] + size):
        raise AssertionError("incorrect PT_PHDR mapping, order or stub entry")
    if [p for p in output[:-1] if p[0] != 6] != [p for p in original if p[0] != 6]:
        raise AssertionError("an original program header was lost or modified")
    return not present


def test_missing_phdr(tmp, binary):
    original = binary.read_bytes()
    phoff = struct.unpack_from("<Q", original, 32)[0]
    headers = program_headers(original)
    offset, _ = next((offset, p) for offset, p in headers if p[0] == 6)
    for mode in ("null-slot", "removed-entry"):
        data = bytearray(original)
        if mode == "null-slot":
            struct.pack_into("<I", data, offset, 0)
        else:
            size = len(headers) * 56
            data[offset:phoff + size - 56] = data[offset + 56:phoff + size]
            struct.pack_into("<H", data, 56, len(headers) - 1)
        fixture, output = tmp / f"no-phdr-{mode}", tmp / f"no-phdr-{mode}.out"
        fixture.write_bytes(data)
        fixture.chmod(0o700)
        env = dict(os.environ, WOODY_TEST="environment")
        baseline = subprocess.run([str(fixture), "argument"], cwd=tmp, env=env,
                                  capture_output=True, timeout=10)
        if (baseline.returncode != 42 or
                baseline.stdout != b"INIT\nDYNAMIC ORIGINAL\nCLEANUP\nFINI\n" or
                baseline.stderr != b"DYNAMIC STDERR\n"):
            raise AssertionError(f"invalid no-PT_PHDR baseline: {mode}: {baseline}")
        packed = run([str(PACKER), str(fixture), str(output)], tmp)
        if packed.stderr or not re.fullmatch(rb"key_value: [0-9A-F]{32}\n", packed.stdout):
            raise AssertionError("invalid no-PT_PHDR packer report")
        if not check_relocated_headers(data, output.read_bytes()):
            raise AssertionError("fixture unexpectedly contained PT_PHDR")
        for binding in ("", "1"):
            result = subprocess.run([str(output), "argument"], cwd=tmp,
                                    env=dict(env, LD_BIND_NOW=binding),
                                    capture_output=True, timeout=10)
            if (result.returncode != baseline.returncode or
                    result.stdout != b"....WOODY....\n" + baseline.stdout or
                    result.stderr != baseline.stderr):
                raise AssertionError(f"missing PT_PHDR changed behavior: {mode}: {result}")
        if fixture.read_bytes() != data:
            raise AssertionError("no-PT_PHDR input modified")
        test_sectionless(tmp, fixture, env)
        print(f"OK: created PT_PHDR ({mode}), original entries preserved, lazy/now")


def test_sectionless_metadata(tmp, binary):
    original = binary.read_bytes()
    base = without_sections(original)
    phdrs = program_headers(base)
    dynamic = next(p for _, p in phdrs if p[0] == 2)
    tags = {}
    for offset in range(dynamic[2], dynamic[2] + dynamic[5], 16):
        tag, value = struct.unpack_from("<qQ", base, offset)
        if tag == 0:
            break
        tags[tag] = (offset, value)

    def file_offset(addr):
        return next(p[2] + addr - p[3] for _, p in phdrs
                    if p[0] == 1 and p[3] <= addr < p[3] + p[5])

    for name, tag, value in [
        ("symtab-pointer", 6, 2**64 - 24),
        ("syment", 11, 8),
        ("strtab-over-ciphertext", 5, struct.unpack_from("<Q", base, 24)[0]),
        ("version-count", 0x6fffffff, 2**64 - 1),
        ("version-pointer", 0x6ffffffe, 2**64 - 16),
        ("versym-pointer", 0x6ffffff0, 2**64 - 2),
    ]:
        data = bytearray(base)
        struct.pack_into("<Q", data, tags[tag][0] + 8, value)
        reject(data, "sectionless-" + binary.name + "-" + name, tmp)
    if 0x6ffffef5 in tags:
        off = file_offset(tags[0x6ffffef5][1])
        nbuckets, symoffset, bloom, _ = struct.unpack_from("<IIII", base, off)
        for name, field, value in [
            ("gnu-zero-buckets", 0, 0), ("gnu-large-buckets", 0, 0xffffffff),
            ("gnu-zero-symoffset", 4, 0), ("gnu-zero-bloom", 8, 0),
            ("gnu-large-symoffset", 4, 0xffffffff),
            ("gnu-nonpower-bloom", 8, 3), ("gnu-large-bloom", 8, 0x80000000),
            ("gnu-invalid-shift", 12, 32),
            ("gnu-bucket-below-offset", 16 + bloom * 8, symoffset - 1),
            ("gnu-bucket-overflow", 16 + bloom * 8, 0xffffffff),
        ]:
            # Zero is the valid empty-bucket sentinel, not an invalid low index.
            if name == "gnu-bucket-below-offset" and symoffset <= 1:
                continue
            data = bytearray(base)
            struct.pack_into("<I", data, off + field, value)
            reject(data, "sectionless-" + binary.name + "-" + name, tmp)
        buckets = struct.unpack_from("<" + "I" * nbuckets, base, off + 16 + bloom * 8)
        if any(buckets):
            data = bytearray(base)
            chain = off + 16 + bloom * 8 + nbuckets * 4
            load_end = next(p[2] + p[5] for _, p in phdrs if p[0] == 1 and p[2] <= off < p[2] + p[5])
            for pos in range(chain, load_end - 3, 4):
                value = struct.unpack_from("<I", data, pos)[0]
                struct.pack_into("<I", data, pos, value & ~1)
            reject(data, "sectionless-" + binary.name + "-gnu-unterminated-chain", tmp)
        else:
            data = bytearray(base)
            struct.pack_into("<Q", data, tags[5][0] + 8, tags[5][1] + 1)
            reject(data, "sectionless-" + binary.name + "-empty-hash-no-symbol-stride", tmp)
    if 4 in tags:
        off = file_offset(tags[4][1])
        nbuckets, nchain = struct.unpack_from("<II", base, off)
        for name, field, value in [("sysv-zero-buckets", 0, 0),
                                   ("sysv-large-chains", 4, 0xffffffff),
                                   ("sysv-bad-index", 8 + nbuckets * 4, nchain)]:
            data = bytearray(base)
            struct.pack_into("<I", data, off + field, value)
            reject(data, "sectionless-" + binary.name + "-" + name, tmp)
        data = bytearray(base)
        struct.pack_into("<I", data, off + 8, 1)
        struct.pack_into("<I", data, off + 8 + (nbuckets + 1) * 4, 1)
        reject(data, "sectionless-" + binary.name + "-sysv-cycle", tmp)
    data = bytearray(base)
    for tag in (4, 0x6ffffef5):
        if tag in tags:
            struct.pack_into("<qQ", data, tags[tag][0], 1, tags[1][1])
    reject(data, "sectionless-" + binary.name + "-no-symbol-bound", tmp)
    verneed = file_offset(tags[0x6ffffffe][1])
    aux = verneed + struct.unpack_from("<I", base, verneed + 8)[0]
    for name, off, fmt, value in [
        ("version-format", verneed, "<H", 0),
        ("version-file", verneed + 4, "<I", 0xffffffff),
        ("version-aux-offset", verneed + 8, "<I", 0xffffffff),
        ("version-aux-zero", verneed + 8, "<I", 0),
        ("version-aux-count", verneed + 2, "<H", 0xffff),
        ("version-aux-name", aux + 8, "<I", 0xffffffff),
        ("version-aux-step", aux + 12, "<I", 0xffffffff),
        ("version-next", verneed + 12, "<I", 0xffffffff),
        ("version-index", file_offset(tags[0x6ffffff0][1]), "<H", 0x7fff),
        ("defined-ifunc", file_offset(tags[6][1]) + 24 + 4, "<B", 0x1a),
        ("inconsistent-shoff", 40, "<Q", 64),
        ("inconsistent-shstrndx", 62, "<H", 1),
        ("invalid-shentsize", 58, "<H", 1),
    ]:
        data = bytearray(base)
        struct.pack_into(fmt, data, off, value)
        if name == "defined-ifunc":
            struct.pack_into("<H", data, file_offset(tags[6][1]) + 24 + 6, 1)
        reject(data, "sectionless-" + binary.name + "-" + name, tmp)
    if 0x6ffffffc in tags:
        verdef = file_offset(tags[0x6ffffffc][1])
        aux = verdef + struct.unpack_from("<I", base, verdef + 12)[0]
        for name, off, fmt, value in [
            ("verdef-version", verdef, "<H", 0),
            ("verdef-aux-zero", verdef + 12, "<I", 0),
            ("verdef-aux-overflow", verdef + 12, "<I", 0xffffffff),
            ("verdef-aux-count", verdef + 6, "<H", 0xffff),
            ("verdef-next", verdef + 16, "<I", 0xffffffff),
            ("verdef-aux-name", aux, "<I", 0xffffffff),
        ]:
            data = bytearray(base)
            struct.pack_into(fmt, data, off, value)
            reject(data, "sectionless-" + binary.name + "-" + name, tmp)


def test_relr(tmp):
    source = tmp / "relr.c"
    source.write_text('''
#include <unistd.h>
static int target(void) { return 42; }
static int (*volatile pointers[])(void) = {
''' + ",".join(["target"] * 200) + '''
};
int main(int argc, char **argv) {
    (void)argv;
    if (argc != 2) return 99;
    for (unsigned i = 0; i < sizeof(pointers) / sizeof(*pointers); i++)
        if (pointers[i] != target || pointers[i]() != 42) return 98;
    if (write(1, "RELR ORIGINAL\\n", 14) != 14) return 97;
    if (write(2, "RELR STDERR\\n", 12) != 12) return 96;
    return 42;
}
''')
    for extra, name in [([], "relr-pie"), (["-Wl,-z,now"], "relr-pie-now")]:
        binary, output = tmp / name, tmp / (name + ".out")
        run([os.environ.get("CC", "cc"), "-fPIE", "-pie", "-Wl,-z,pack-relative-relocs",
             *extra, str(source), "-o", str(binary)], tmp)
        before = binary.read_bytes()
        relr_offset, relr = next((offset, s) for offset, s in sections(before) if s[1] == 19)
        entries = struct.unpack_from("<" + "Q" * (relr[5] // 8), before, relr[4])
        if (len(entries) < 4 or entries[0] & 1 or
                not any(all(entry & 1 for entry in entries[i:i + 3])
                        for i in range(len(entries) - 2)) or
                not any(entry & 1 and entry & (1 << 63) for entry in entries)):
            raise AssertionError("RELR fixture lacks consecutive bitmaps or high-bit coverage")
        baseline = subprocess.run([str(binary), "argument"], cwd=tmp, capture_output=True, timeout=10)
        if (baseline.returncode != 42 or baseline.stdout != b"RELR ORIGINAL\n" or
                baseline.stderr != b"RELR STDERR\n"):
            raise AssertionError(f"invalid RELR baseline: {baseline}")
        packed = run([str(PACKER), str(binary), str(output)], tmp)
        if packed.stderr or not re.fullmatch(rb"key_value: [0-9A-F]{32}\n", packed.stdout):
            raise AssertionError("invalid RELR packer report")
        if output.read_bytes()[relr[4]:relr[4] + relr[5]] != before[relr[4]:relr[4] + relr[5]]:
            raise AssertionError("packer changed RELR table bytes")
        for binding in ("", "1"):
            for _ in range(3):
                result = subprocess.run([str(output), "argument"], cwd=tmp,
                                        env=dict(os.environ, LD_BIND_NOW=binding),
                                        capture_output=True, timeout=10)
                if (result.returncode != baseline.returncode or
                        result.stdout != b"....WOODY....\n" + baseline.stdout or
                        result.stderr != baseline.stderr):
                    raise AssertionError(f"RELR changed behavior: {name}: {result}")
        if binary.read_bytes() != before:
            raise AssertionError("RELR input modified")
        test_sectionless(tmp, binary)
        print(f"OK: {name}: direct entries, consecutive bitmaps, bit 63 and relocated calls")

    # Mutate the last fixture independently; every rejection must leave no output.
    phdrs = program_headers(before)
    dyn = next(p for _, p in phdrs if p[0] == 2)
    tags = {}
    for i in range(dyn[2], dyn[2] + dyn[5], 16):
        tag = struct.unpack_from("<q", before, i)[0]
        if tag == 0:
            break
        tags[tag] = i
    for name, tag, value in [
        ("relr-pointer-overflow", 36, 2**64 - 8),
        ("relr-pointer-unaligned", 36, relr[3] + 1),
        ("relr-pointer-to-text", 36, struct.unpack_from("<Q", before, 24)[0]),
        ("relr-size-unaligned", 35, relr[5] - 1),
        ("relr-size-overflow", 35, 2**64 - 8),
        ("relr-size-section-mismatch", 35, relr[5] - 8),
        ("relr-zero-size-with-address", 35, 0),
        ("relr-bad-entry-size", 37, 16),
    ]:
        data = bytearray(before)
        struct.pack_into("<Q", data, tags[tag] + 8, value)
        reject(data, name, tmp)
        if name != "relr-size-section-mismatch":
            reject(without_sections(data), "sectionless-" + name, tmp)
    for tag in (35, 36, 37):
        data = bytearray(before)
        # DT_NEEDED may repeat: isolate the missing-tag check, not duplicate rejection.
        needed = struct.unpack_from("<Q", before, tags[1] + 8)[0]
        struct.pack_into("<qQ", data, tags[tag], 1, needed)
        reject(data, f"relr-missing-tag-{tag}", tmp)
        reject(without_sections(data), f"sectionless-relr-missing-tag-{tag}", tmp)
        data = bytearray(before)
        struct.pack_into("<qQ", data, tags[21], tag, 0)
        reject(data, f"relr-duplicate-tag-{tag}", tmp)
        reject(without_sections(data), f"sectionless-relr-duplicate-tag-{tag}", tmp)
    for name, field, fmt, value in [
        ("relr-section-writable", 8, "<Q", relr[2] | 1),
        ("relr-section-entry-size", 56, "<Q", 16),
        ("relr-section-missing", 4, "<I", 1),
    ]:
        data = bytearray(before)
        struct.pack_into(fmt, data, relr_offset + field, value)
        reject(data, name, tmp)
    rw = next(p for _, p in phdrs if p[0] == 1 and p[1] & 2)
    end = rw[3] + rw[6]
    text = struct.unpack_from("<Q", before, 24)[0] & ~1
    for name, values in [
        ("relr-bitmap-first", [3]),
        ("relr-empty-bitmap-first", [1]),
        ("relr-direct-text", [text]),
        ("relr-direct-readonly", [relr[3]]),
        ("relr-direct-unmapped", [0]),
        ("relr-direct-overflow", [2**64 - 2]),
        ("relr-direct-crosses-load", [(end - 4) & ~1]),
        ("relr-bitmap-outside-load", [(end - 8) & ~1, 3]),
        ("relr-bitmap-high-outside-load", [(end - 8) & ~1, (1 << 63) | 1]),
    ]:
        data = bytearray(before)
        struct.pack_into("<" + "Q" * len(values), data, relr[4], *values)
        reject(data, name, tmp)
        reject(without_sections(data), "sectionless-" + name, tmp)
    data = bytearray(before)
    offset, p = next((offset, p) for offset, p in phdrs
                     if p[0] == 1 and p[3] <= relr[3] < p[3] + p[5])
    struct.pack_into("<I", data, offset + 4, p[1] | 2)
    reject(data, "relr-table-writable-load", tmp)
    reject(without_sections(data), "sectionless-relr-table-writable-load", tmp)
    data = bytearray(before)
    struct.pack_into("<I", data, offset + 4, p[1] & ~4)
    reject(data, "relr-table-unreadable-load", tmp)
    reject(without_sections(data), "sectionless-relr-table-unreadable-load", tmp)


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

        # Bad invocations must diagnose the error without creating a default output.
        for name, arguments in [
            ("missing-argument", []),
            ("too-many-arguments", [str(original), "unused-output", "extra"]),
            ("missing-input", [str(tmp / "missing")]),
            ("directory-input", [str(tmp)]),
        ]:
            result = subprocess.run([str(PACKER), *arguments], cwd=tmp,
                                    capture_output=True, timeout=10)
            if (result.returncode != 1 or result.stdout or not result.stderr or
                    (tmp / "woody").exists() or (tmp / "unused-output").exists() or
                    original.read_bytes() != original_bytes):
                raise AssertionError(f"incorrect usage not safely rejected: {name}: {result}")
            print(f"OK: rejected {name} with diagnostic and no output")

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
            check_relocated_headers(original_bytes, output.read_bytes())
            print(f"OK: encrypted static executable runs from {output.name}")
        if (tmp / "woody").read_bytes() == (tmp / "custom-output").read_bytes():
            raise AssertionError("independent packings unexpectedly identical")
        test_sectionless(tmp, original)

        # Exercise the input-header limit when both PT_PHDR and PT_LOAD are added.
        data = bytearray(original_bytes)
        table = b"".join(struct.pack("<IIQQQQQQ", *p) for _, p in program_headers(data))
        count = len(table) // 56
        data.extend(b"\0" * (-len(data) % 8))
        table_offset = len(data)
        data.extend(table + bytes((1024 - count) * 56))
        struct.pack_into("<Q", data, 32, table_offset)
        struct.pack_into("<H", data, 56, 1024)
        many, many_output = tmp / "many-headers", tmp / "many-headers.out"
        many.write_bytes(data)
        many.chmod(0o700)
        baseline = subprocess.run([str(many), "argument"], cwd=tmp, capture_output=True, timeout=10)
        if baseline.returncode != 42 or baseline.stdout != b"ORIGINAL\n" or baseline.stderr:
            raise AssertionError(f"invalid many-header baseline: {baseline}")
        run([str(PACKER), str(many), str(many_output)], tmp)
        check_relocated_headers(data, many_output.read_bytes())
        result = subprocess.run([str(many_output), "argument"], cwd=tmp, capture_output=True, timeout=10)
        if result.returncode != 42 or result.stdout != b"....WOODY....\nORIGINAL\n" or result.stderr:
            raise AssertionError(f"many-header integration failed: {result}")
        if many.read_bytes() != data:
            raise AssertionError("many-header input modified")
        print("OK: 1024 input headers, 1026 output headers, no entries overwritten")
        data.extend(bytes(56))
        struct.pack_into("<H", data, 56, 1025)
        reject(data, "too-many-program-headers", tmp)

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
            if len(data) >= 64:
                reject(without_sections(data), "sectionless-" + name, tmp)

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
    if (write(2, "DYNAMIC STDERR\\n", 15) != 15) return 97;
    return tls;
}
''')
        dynamic_binaries = {}
        version_script = tmp / "versions.map"
        version_script.write_text("VERSION_1 { global: main; }; VERSION_2 { global: *; } VERSION_1;\n")
        for flags, name in [(["-no-pie"], "dynamic"), (["-fPIE", "-pie"], "dynamic-pie"),
                            (["-fPIE", "-pie", "-Wl,-z,now"], "dynamic-pie-now"),
                            (["-fPIE", "-pie", "-Wl,-z,pack-relative-relocs"], "dynamic-pie-relr"),
                            (["-fPIE", "-pie", "-Wl,-z,pack-relative-relocs", "-Wl,-z,now"],
                             "dynamic-pie-relr-now"),
                            (["-no-pie", "-Wl,--hash-style=sysv"], "dynamic-sysv"),
                            (["-fPIE", "-pie", "-Wl,--hash-style=both"], "dynamic-pie-both"),
                            (["-fPIE", "-pie", "-Wl,--export-dynamic",
                              "-Wl,--version-script=" + str(version_script)], "dynamic-pie-versions")]:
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
            if (baseline.returncode != 42 or
                    baseline.stdout != b"INIT\nDYNAMIC ORIGINAL\nCLEANUP\nFINI\n" or
                    baseline.stderr != b"DYNAMIC STDERR\n"):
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
            check_relocated_headers(before, output.read_bytes())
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
            test_sectionless(tmp, binary, env)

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
            test_sectionless(tmp, binary, prefix=b"LIBINIT\n")
            print(f"OK: {name}: dependency init/fini and loader finalizer")

        # Corrupt loader-controlled pointers/sizes and destinations independently.
        dynamic_data = dynamic_binaries["dynamic-pie"].read_bytes()
        test_sectionless_metadata(tmp, dynamic_binaries["dynamic-pie"])
        test_sectionless_metadata(tmp, dynamic_binaries["dynamic"])
        test_sectionless_metadata(tmp, dynamic_binaries["dynamic-sysv"])
        test_sectionless_metadata(tmp, dynamic_binaries["dynamic-pie-versions"])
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
            reject(without_sections(data), "sectionless-" + name, tmp)
        for name, tag in [("textrel-tag", 22), ("relr-incomplete", 36), ("unknown-dynamic-tag", 0x12345678)]:
            data = bytearray(dynamic_data)
            struct.pack_into("<q", data, tags[21], tag)  # replace DT_DEBUG
            reject(data, name, tmp)
            reject(without_sections(data), "sectionless-" + name, tmp)
        data = bytearray(dynamic_data)
        for i in range(dyn[2], dyn[2] + dyn[5], 16):
            struct.pack_into("<q", data, i, 1)  # no DT_NULL anywhere
        reject(data, "unterminated-dynamic", tmp)
        data = bytearray(dynamic_data)
        interp = next(p for _, p in phdrs if p[0] == 3)
        data[interp[2] + interp[5] - 1] = ord("x")
        reject(data, "unterminated-interpreter", tmp)
        phdr_offset = next(offset for offset, p in phdrs if p[0] == 6)
        for name, field, value in [
            ("phdr-wrong-offset", 8, 0),
            ("phdr-wrong-address", 16, 0x1000),
            ("phdr-wrong-file-size", 32, 56),
            ("phdr-wrong-memory-size", 40, 56),
        ]:
            data = bytearray(dynamic_data)
            struct.pack_into("<Q", data, phdr_offset + field, value)
            reject(data, name, tmp)
        data = bytearray(dynamic_data)
        interp_offset = next(offset for offset, p in phdrs if p[0] == 3)
        data[interp_offset:interp_offset + 56] = data[phdr_offset:phdr_offset + 56]
        reject(data, "duplicate-pt-phdr", tmp)
        data = bytearray(dynamic_data)
        note_offset = next(offset for offset, p in phdrs if p[0] == 4)
        data[phdr_offset:phdr_offset + 56], data[note_offset:note_offset + 56] = (
            data[note_offset:note_offset + 56], data[phdr_offset:phdr_offset + 56])
        reject(data, "pt-phdr-after-load", tmp)
        test_missing_phdr(tmp, dynamic_binaries["dynamic"])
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
            reject(without_sections(binary.read_bytes()), "sectionless-" + name + "-rejected", tmp)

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
            reject(without_sections(binary.read_bytes()), "sectionless-" + name + "-rejected", tmp)

        # A minimal, relocation-free position-independent ET_DYN without a loader.
        # The fixture uses only RIP-relative addressing and syscalls.
        pie_data = bytearray(original_bytes)
        struct.pack_into("<H", pie_data, 16, 3)
        pie = tmp / "minimal-pie"
        pie.write_bytes(pie_data)
        pie.chmod(0o700)
        baseline = subprocess.run([str(pie), "argument"], cwd=tmp, capture_output=True, timeout=10)
        if baseline.returncode != 42 or baseline.stdout != b"ORIGINAL\n" or baseline.stderr:
            raise AssertionError(f"invalid minimal PIE baseline: {baseline}")
        pie_output = tmp / "minimal-pie.out"
        run([str(PACKER), str(pie), str(pie_output)], tmp)
        if not check_relocated_headers(pie_data, pie_output.read_bytes()):
            raise AssertionError("minimal PIE unexpectedly contained PT_PHDR")
        for _ in range(3):
            result = subprocess.run([str(pie_output), "argument"], cwd=tmp,
                                    capture_output=True, timeout=10)
            if result.returncode != 42 or result.stdout != b"....WOODY....\nORIGINAL\n" or result.stderr:
                raise AssertionError(f"unexpected minimal PIE output: {result}")
        print("OK: minimal relocation-free ET_DYN runs")
        test_sectionless(tmp, pie)

        # Reject relocation sections rather than assuming a static PIE has
        # already applied them before reaching the injected entry point.
        shoff = struct.unpack_from("<Q", pie_data, 40)[0]
        relocated = bytearray(pie_data)
        struct.pack_into("<I", relocated, shoff + 64 + 4, 4)  # SHT_RELA
        reject(relocated, "pie-relocations", tmp)

        test_relr(tmp)


if __name__ == "__main__":
    main()
