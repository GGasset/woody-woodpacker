#!/usr/bin/env python3
"""Exercise explicit DT_SYMTABSZ, including original loader execution."""
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

from test_inserter import check_early_binary, program_headers, reject, sections, without_sections
from probe_compatibility import main as probe_compatibility

SOURCE = r'''
#include <unistd.h>
static int impl(void) { return 42; }
static int (*resolve(void))(void) { return impl; }
int chosen(void) __attribute__((ifunc("resolve")));
static void early(void) { write(1, "EARLY\n", 6); }
__attribute__((section(".preinit_array"), used)) static void (*const p)(void) = early;
int main(void) { write(1, "MAIN\n", 5); return chosen(); }
'''


def main():
    with tempfile.TemporaryDirectory(prefix="woody-symsize-") as directory:
        tmp = Path(directory)
        source = tmp / "fixture.c"
        source.write_text(SOURCE)
        for mode, flags in (("exec", ["-no-pie"]), ("pie", ["-fPIE", "-pie"]),
                            ("static-pie", ["-fPIE", "-static-pie"])):
            for style in ("gnu", "sysv", "both"):
                name = mode + "-" + style
                binary = tmp / name
                subprocess.run([*shlex.split(os.environ.get("CC", "cc")), str(source), *flags,
                                "-rdynamic", "-Wl,--hash-style=" + style, "-o", str(binary)],
                               cwd=tmp, check=True, capture_output=True, timeout=20)
                data = bytearray(binary.read_bytes())
                sym = next(s for _, s in sections(data) if s[1] == 11)
                dyn = next(p for _, p in program_headers(data) if p[0] == 2)
                null = next(i for i in range(dyn[2], dyn[2] + dyn[5], 16)
                            if struct.unpack_from("<q", data, i)[0] == 0)
                if null + 48 > dyn[2] + dyn[5] or any(
                        struct.unpack_from("<q", data, i)[0] for i in (null + 16, null + 32)):
                    raise AssertionError("fixture requires three DT_NULL slots")
                struct.pack_into("<qQ", data, null, 39, sym[5])
                binary.write_bytes(data)
                check_early_binary(tmp, binary)

                mutations = (("zero", 0), ("unaligned", sym[5] - 1),
                             ("smaller", sym[5] - 24), ("larger", sym[5] + 24),
                             ("overflow", 2**64 - 8))
                for label, size in mutations:
                    damaged = bytearray(data)
                    struct.pack_into("<Q", damaged, null + 8, size)
                    reject(damaged, f"{name}-{label}", tmp)
                    reject(without_sections(damaged), f"{name}-{label}-sectionless", tmp)
                duplicate = bytearray(data)
                struct.pack_into("<qQ", duplicate, null + 16, 39, sym[5])
                reject(duplicate, name + "-duplicate", tmp)
                reject(without_sections(duplicate), name + "-duplicate-sectionless", tmp)
    print("OK: DT_SYMTABSZ originals and negative cases")
    # Also require support when the explicitly sized table is after dynstr.
    probe_compatibility()


if __name__ == "__main__":
    main()
