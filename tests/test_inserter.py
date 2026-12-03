#!/usr/bin/env python3
"""Smoke-test the prototype inserter, not the real encryption flow."""
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
PACKER = ROOT / "woody_woodpacker"


def run(args, cwd):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, timeout=10)


def main():
    with tempfile.TemporaryDirectory(prefix="woody-inserter-") as directory:
        tmp = Path(directory)
        source = tmp / "sample.c"
        source.write_text('int main(void) { return 42; }\n')
        original = tmp / "sample"
        run([os.environ.get("CC", "cc"), "-no-pie", str(source), "-o", str(original)], tmp)
        original_bytes = original.read_bytes()

        for extra, output in [([], tmp / "woody"), (["custom-output"], tmp / "custom-output")]:
            run([str(PACKER), str(original), *extra], tmp)
            result = run([str(output)], tmp)
            if result.stdout != b"....WOODY....\n" or result.stderr:
                raise AssertionError(f"unexpected prototype output: {result}")
            if original.read_bytes() != original_bytes:
                raise AssertionError("the input executable was modified")
            print(f"OK: prototype stub executes from {output.name}")


if __name__ == "__main__":
    main()
