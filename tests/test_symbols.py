#!/usr/bin/env python3
"""Audit production references, separately from test hooks and ELF startup code."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ("src/insertion/inserter.c", "src/encryption/btea.c", "src/libft/memory.c")

# Subject 2.1, chapter IV. List functions explicitly, never accept an arbitrary prefix.
FUNCTIONS = set("""
open close exit fflush lseek mmap munmap mprotect perror strerror syscall
printf fprintf sprintf snprintf dprintf vprintf vfprintf vsprintf vsnprintf vdprintf
read write malloc free
""".split())
DATA = {"stdout", "stderr"}
# Compiler support, not calls to additional application/library helpers.
OBJECT_SUPPORT = {"__errno_location", "__stack_chk_fail", "_GLOBAL_OFFSET_TABLE_"}
# glibc's fortified implementations of explicitly permitted source-level calls.
# No wildcard: e.g. __memcpy_chk remains forbidden, just like memcpy.
FORTIFIED = {"__printf_chk", "__fprintf_chk", "__read_chk"}
STARTUP_SUPPORT = {"__libc_start_main", "__cxa_finalize", "__gmon_start__",
                   "_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable"}


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"command failed: {shlex.join(args)}\n{result.stderr}")
    return result.stdout


def symbols(path, *options):
    result = set()
    for line in run(["nm", *options, str(path)]).splitlines():
        parts = line.split()
        if parts:
            result.add(parts[-1].split("@", 1)[0])
    return result


def audit(references, allowed, label):
    unexpected = references - allowed
    if unexpected:
        raise AssertionError(f"{label}: unauthorized external symbols: {', '.join(sorted(unexpected))}")


def audit_binary(binary):
    audit(symbols(binary, "-D", "-u"), FUNCTIONS | DATA | OBJECT_SUPPORT | FORTIFIED | STARTUP_SUPPORT,
          str(binary))


def main():
    cc = shlex.split(os.environ.get("CC", "cc"))
    flags = shlex.split(os.environ.get("CFLAGS", "-Wall -Wextra -Werror"))
    audit_binary(ROOT / "woody_woodpacker")
    with tempfile.TemporaryDirectory(prefix="woody-symbols-") as directory:
        tmp = Path(directory)
        for optimization in ("-O0", "-O2", "-O3"):
            objects = []
            for i, source in enumerate(SOURCES):
                obj = tmp / f"{i}.o"
                run([*cc, *flags, optimization, "-fno-builtin", "-DBTEA_LIBRARY_ONLY",
                     "-c", str(ROOT / source), "-o", str(obj)])
                objects.append(obj)
            defined, references = set(), set()
            for obj in objects:
                defined |= symbols(obj, "-g", "--defined-only")
                references |= symbols(obj, "-u")
            audit(references - defined, FUNCTIONS | DATA | OBJECT_SUPPORT | FORTIFIED, optimization)
            binary = tmp / "packer"
            run([*cc, *flags, optimization, *(str(obj) for obj in objects), "-o", str(binary)])
            audit_binary(binary)
            print(f"OK: production objects and executable use authorized symbols ({optimization})")

        # Ensure the checker really rejects forbidden calls, including weak references.
        for forbidden in ("strcmp", "memchr", "memcmp", "memcpy", "memset",
                          "fwrite", "putchar", "puts", "unlink", "realloc", "getenv", "__memcpy_chk"):
            for weak in (False, True):
                source = tmp / "forbidden.c"
                attribute = " __attribute__((weak))" if weak else ""
                call = f"if ({forbidden}) {forbidden}();" if weak else f"{forbidden}();"
                source.write_text(f"extern void {forbidden}(void){attribute};\nvoid probe(void) {{ {call} }}\n")
                obj = tmp / "forbidden.o"
                run([*cc, "-fno-builtin", "-c", str(source), "-o", str(obj)])
                try:
                    audit(symbols(obj, "-u"), FUNCTIONS | DATA | OBJECT_SUPPORT | FORTIFIED, forbidden)
                except AssertionError:
                    pass
                else:
                    raise AssertionError(f"checker accepted forbidden reference: {forbidden}, weak={weak}")
        print("OK: symbol audit rejects forbidden libc references")


if __name__ == "__main__":
    main()
