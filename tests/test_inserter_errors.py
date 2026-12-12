#!/usr/bin/env python3
"""Inject failures into the real packer at link time, not into libc internals."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, timeout=20, **kwargs)


def main():
    cc = shlex.split(os.environ.get("CC", "cc"))
    flags = shlex.split(os.environ.get("FAULT_CFLAGS", ""))
    base_env = {key: value for key, value in os.environ.items()
                if key not in ("FAULT", "FAIL_AT", "PROBE")}
    with tempfile.TemporaryDirectory(prefix="woody-errors-") as directory:
        tmp = Path(directory)
        source = tmp / "sample.s"
        source.write_text('''.global _start
.text
_start:
    mov $60, %eax
    mov $42, %edi
    syscall
    .space 32768, 0x90
''')
        original = tmp / "sample"
        run([*cc, "-nostdlib", "-no-pie", str(source), "-o", str(original)])
        before = original.read_bytes()
        packer = tmp / "packer"
        wrappers = ("main", "malloc", "open", "read", "write", "close", "syscall")
        run([*cc, "-Wall", "-Wextra", "-Werror", *flags, "-fno-builtin", "-DBTEA_LIBRARY_ONLY",
             str(ROOT / "src/insertion/inserter.c"),
             str(ROOT / "src/encryption/btea.c"), str(ROOT / "src/libft/memory.c"),
             str(ROOT / "tests/inserter_faults.c"),
             *(f"-Wl,--wrap={name}" for name in wrappers), "-o", str(packer)])

        def pack(output, **env):
            result = subprocess.run([str(packer), str(original), str(output)], cwd=tmp,
                                    env={**base_env, **env}, capture_output=True, timeout=20)
            if original.read_bytes() != before:
                raise AssertionError("input was modified")
            if (result.returncode < 0 or b"runtime error:" in result.stderr or
                    b"Sanitizer" in result.stderr):
                raise AssertionError(f"crash or sanitizer error: {result}")
            return result

        output = tmp / "baseline"
        baseline = pack(output, PROBE="1")
        if baseline.returncode:
            raise AssertionError(baseline)
        allocations = int(re.search(rb"ALLOCATIONS=(\d+)", baseline.stderr)[1])
        cases = [("malloc", i) for i in range(1, allocations + 1)]
        cases += [(name, 1) for name in ("input_open", "input_read", "input_close",
                  "random_open", "random_read", "random_eof", "random_close",
                  "output_open", "output_write", "output_zero", "output_close", "output_close_eintr")]
        cases += [("input_read", 2), ("random_read", 2), ("random_eof", 2), ("output_write", 2)]
        for fault, at in cases:
            output = tmp / f"{fault}-{at}"
            result = pack(output, FAULT=fault, FAIL_AT=str(at))
            if (result.returncode != 1 or output.exists() or result.stdout or
                    f"INJECTED: {fault}".encode() not in result.stderr):
                raise AssertionError(f"unsafe failure {fault}/{at}: {result}")
            print(f"OK: {fault}/{at}, no output and input intact")

        output = tmp / "cleanup-denied"
        result = pack(output, FAULT="cleanup_denied")
        if (result.returncode != 1 or result.stdout or not output.exists() or
                b"Could not remove incomplete output" not in result.stderr):
            raise AssertionError(f"cleanup failure not reported: {result}")
        output.unlink()
        print("OK: cleanup failure explicitly reports the incomplete output")

        for fault in ("input_eintr", "random_eintr", "output_eintr",
                      "input_short", "random_short", "output_short"):
            output = tmp / fault
            result = pack(output, FAULT=fault)
            if result.returncode or not re.fullmatch(rb"key_value: [0-9A-F]{32}\n", result.stdout):
                raise AssertionError(f"recovery failed {fault}: {result}")
            executed = subprocess.run([str(output)], capture_output=True, timeout=10)
            if executed.returncode != 42 or executed.stdout != b"....WOODY....\n" or executed.stderr:
                raise AssertionError(f"recovered output does not run: {fault}: {executed}")
            print(f"OK: recovered {fault}, packed executable runs")

        # An output-creation failure must never delete existing files or aliases.
        existing = tmp / "existing"
        existing.write_bytes(b"KEEP")
        alias = tmp / "alias"
        alias.symlink_to(original)
        hardlink = tmp / "hardlink"
        hardlink.hardlink_to(original)
        for output in (existing, original, alias, hardlink):
            saved = output.read_bytes()
            result = pack(output)
            if result.returncode != 1 or result.stdout or output.read_bytes() != saved:
                raise AssertionError(f"existing path not protected: {output}: {result}")
        print("OK: existing output, input, symlink and hardlink preserved")

        output = tmp / "stdout-full"
        with open("/dev/full", "wb") as full:
            result = subprocess.run([str(packer), str(original), str(output)], cwd=tmp,
                                    env=base_env, stdout=full, stderr=subprocess.PIPE, timeout=20)
        if (result.returncode != 1 or b"Could not display encryption key" not in result.stderr or
                b"Sanitizer" in result.stderr or b"runtime error:" in result.stderr):
            raise AssertionError(f"stdout failure ignored: {result}")
        executed = subprocess.run([str(output)], capture_output=True, timeout=10)
        if executed.returncode != 42 or executed.stdout != b"....WOODY....\n" or executed.stderr:
            raise AssertionError(f"valid output lost on stdout error: {executed}")
        print("OK: stdout failure reported, complete executable preserved")

        # Exercise the callback-plan growth and extended-blob allocations too,
        # not only the old relocation-free input's allocation paths.
        callback_source = tmp / "callbacks.c"
        callback_source.write_text('''
static void early(void) {}
__attribute__((section(".preinit_array"), used))
static void (*const callbacks[])(void) = {
''' + ",".join(["early"] * 40) + '''
};
static int implementation(void) { return 42; }
static int (*resolve(void))(void) { return implementation; }
int selected(void) __attribute__((ifunc("resolve")));
int main(void) { return selected(); }
''')
        original = tmp / "callbacks"
        run([*cc, "-fPIE", "-pie", "-Wl,--export-dynamic", str(callback_source), "-o", str(original)])
        before = original.read_bytes()
        executed = subprocess.run([str(original)], capture_output=True, timeout=10)
        if executed.returncode != 42 or executed.stdout or executed.stderr:
            raise AssertionError(f"invalid callback fault fixture: {executed}")
        output = tmp / "callbacks-baseline"
        baseline = pack(output, PROBE="1")
        if baseline.returncode:
            raise AssertionError(baseline)
        executed = subprocess.run([str(output)], capture_output=True, timeout=10)
        if executed.returncode != 42 or executed.stdout != b"....WOODY....\n" or executed.stderr:
            raise AssertionError(f"callback fault baseline failed: {executed}")
        allocations = int(re.search(rb"ALLOCATIONS=(\d+)", baseline.stderr)[1])
        for at in range(1, allocations + 1):
            output = tmp / f"callbacks-malloc-{at}"
            result = pack(output, FAULT="malloc", FAIL_AT=str(at))
            if (result.returncode != 1 or output.exists() or result.stdout or
                    b"INJECTED: malloc" not in result.stderr):
                raise AssertionError(f"unsafe callback allocation failure {at}: {result}")
        print(f"OK: callback fixture, all {allocations} allocation failures, no output and input intact")


if __name__ == "__main__":
    main()
