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
int main(int argc, char **argv) {
    (void)argv;
    if (argc != 2) return 99;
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
                if feature is None:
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
