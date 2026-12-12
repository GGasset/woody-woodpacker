#!/usr/bin/env python3
"""Compare local helpers with libc, including unaligned and guarded ranges."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    cc = shlex.split(os.environ.get("CC", "cc"))
    flags = shlex.split(os.environ.get("CFLAGS", "-Wall -Wextra -Werror"))
    with tempfile.TemporaryDirectory(prefix="woody-libft-") as directory:
        binary = Path(directory) / "test"
        subprocess.run([*cc, *flags, "-fno-builtin", "-I", str(ROOT / "src/libft"),
                        str(ROOT / "tests/libft_memory.c"), str(ROOT / "src/libft/memory.c"),
                        "-o", str(binary)], check=True, timeout=30)
        subprocess.run([str(binary)], check=True, timeout=30)
    print("OK: local helpers match libc; unsigned bytes, unaligned ranges and guard pages")


if __name__ == "__main__":
    main()
