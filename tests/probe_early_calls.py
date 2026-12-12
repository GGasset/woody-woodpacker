#!/usr/bin/env python3
"""Reproduce loader-time calls using verified originals; gaps are not support."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
CC = shlex.split(os.environ.get("CC", "cc"))
MAIN = r'''
#include <unistd.h>
void exported(void) { write(1, "CALL\n", 5); }
#ifdef EXTERNAL_PREINIT
extern void external(void);
__attribute__((section(".preinit_array"), used))
static void (*const early)(void) = external;
#endif
int main(void) { write(1, "MAIN\n", 5); return 42; }
'''
LIB = r'''
#include <unistd.h>
extern void exported(void);
void external(void) {
    write(1, "EXTERNAL\n", 9);
#ifdef EXTERNAL_CALLS_MAIN
    exported();
#endif
}
#ifndef NO_CONSTRUCTOR
__attribute__((constructor)) static void early(void) { exported(); }
#endif
'''
AUDIT = r'''
#define _GNU_SOURCE
#include <link.h>
#include <string.h>
unsigned int la_version(unsigned int version) { return version; }
unsigned int la_objopen(struct link_map *map, Lmid_t id, uintptr_t *cookie) {
    (void)map; (void)id; (void)cookie;
    return LA_FLG_BINDTO | LA_FLG_BINDFROM;
}
uintptr_t la_symbind64(Elf64_Sym *sym, unsigned int ndx, uintptr_t *ref,
                       uintptr_t *def, unsigned int *flags, const char *name) {
    (void)ndx; (void)ref; (void)def; (void)flags;
    if (!strcmp(name, "exported")) ((void (*)(void))sym->st_value)();
    return sym->st_value;
}
'''


def run(args, cwd, env=None):
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, timeout=20)


def build(args, cwd):
    result = run(CC + args, cwd)
    if result.returncode:
        raise AssertionError(f"compile failed: {args}: {result.stderr!r}")


def main(require_supported=False):
    with tempfile.TemporaryDirectory(prefix="woody-early-") as directory:
        tmp = Path(directory)
        (tmp / "main.c").write_text(MAIN)
        (tmp / "lib.c").write_text(LIB)
        (tmp / "audit.c").write_text(AUDIT)
        build(["-shared", "-fPIC", "audit.c", "-o", "audit.so"], tmp)
        for name, flags in [("normal", []), ("initfirst", ["-Wl,-z,initfirst"]),
                            ("external", ["-DNO_CONSTRUCTOR"]),
                            ("external_calls", ["-DNO_CONSTRUCTOR", "-DEXTERNAL_CALLS_MAIN"])]:
            build(["-shared", "-fPIC", *flags, "lib.c", "-o", f"lib{name}.so"], tmp)
        for kind in ("exec", "pie"):
            mode = ["-no-pie"] if kind == "exec" else ["-fPIE", "-pie"]
            for case in ("dependency", "initfirst", "preload", "audit", "external-preinit",
                         "external-preinit-calls-main"):
                name = f"{kind}-{case}"
                flags = ["-rdynamic", *mode]
                env = os.environ.copy()
                env.pop("LD_PRELOAD", None)
                env.pop("LD_AUDIT", None)
                if case == "preload":
                    env["LD_PRELOAD"] = str(tmp / "libnormal.so")
                elif case.startswith("external-preinit"):
                    library = "external_calls" if case.endswith("calls-main") else "external"
                    flags += ["-DEXTERNAL_PREINIT", "-L.", f"-l{library}", "-Wl,-rpath,$ORIGIN"]
                else:
                    library = "normal" if case == "dependency" else "initfirst"
                    if case == "audit":
                        library = "normal"
                        env["LD_AUDIT"] = str(tmp / "audit.so")
                    flags += ["-L.", "-Wl,--no-as-needed", f"-l{library}", "-Wl,-rpath,$ORIGIN"]
                build(["main.c", *flags, "-o", name], tmp)
                binary, output = tmp / name, tmp / (name + ".packed")
                original = binary.read_bytes()
                baseline = run([str(binary)], tmp, env)
                expected = b"EXTERNAL\nMAIN\n" if case == "external-preinit" else b"CALL\nMAIN\n"
                if case == "external-preinit-calls-main":
                    expected = b"EXTERNAL\nCALL\nMAIN\n"
                if case == "audit":
                    expected = b"CALL\nCALL\nMAIN\n"
                if (baseline.returncode, baseline.stdout, baseline.stderr) != (42, expected, b""):
                    raise AssertionError(f"invalid original {name}: {baseline}")
                packed = run([str(ROOT / "woody_woodpacker"), str(binary), str(output)], tmp)
                if (binary.read_bytes() != original or packed.returncode < 0 or
                        b"Sanitizer" in packed.stderr or b"runtime error:" in packed.stderr):
                    raise AssertionError(f"unsafe packer result {name}: {packed}")
                if packed.returncode:
                    if output.exists() or packed.stdout or not packed.stderr:
                        raise AssertionError(f"unsafe rejection {name}: {packed}")
                    print(f"GAP {name}: rejected: {packed.stderr.decode().strip()}")
                    if require_supported:
                        raise AssertionError(f"early call regression: {name}")
                    continue
                result = run([str(output)], tmp, env)
                if (result.returncode == baseline.returncode and result.stderr == baseline.stderr
                        and result.stdout.replace(b"....WOODY....\n", b"", 1) == baseline.stdout
                        and result.stdout.count(b"....WOODY....\n") == 1):
                    print(f"SUPPORTED {name}: output and return preserved")
                else:
                    print(f"GAP {name}: packed return={result.returncode}, stdout={result.stdout!r}, stderr={result.stderr!r}")
                    if require_supported:
                        raise AssertionError(f"early call regression: {name}")


if __name__ == "__main__":
    main()
