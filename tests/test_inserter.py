#!/usr/bin/env python3
"""Exercise the first static-ELF integration and rejection paths."""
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
            ("pie", 16, "<H", 3), ("bad-phoff", 32, "<Q", 2**64 - 1),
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
            bad = tmp / name
            bad.write_bytes(data)
            output = tmp / (name + ".out")
            result = subprocess.run([str(PACKER), str(bad), str(output)], cwd=tmp,
                                    capture_output=True, timeout=10)
            if result.returncode == 0 or output.exists() or bad.read_bytes() != data:
                raise AssertionError(f"invalid ELF was not safely rejected: {name}")
            print(f"OK: rejected {name}")

        dynamic_source = tmp / "dynamic.c"
        dynamic_source.write_text('int main(void) { return 0; }\n')
        dynamic = tmp / "dynamic"
        run([os.environ.get("CC", "cc"), "-no-pie", str(dynamic_source), "-o", str(dynamic)], tmp)
        result = subprocess.run([str(PACKER), str(dynamic), "dynamic.out"], cwd=tmp,
                                capture_output=True, timeout=10)
        if result.returncode == 0 or (tmp / "dynamic.out").exists():
            raise AssertionError("dynamic ELF must be rejected for now")
        print("OK: rejected dynamic ELF")


if __name__ == "__main__":
    main()
