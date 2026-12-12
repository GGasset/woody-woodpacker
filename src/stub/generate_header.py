#!/usr/bin/env python3
"""Generate blob and patch offsets together from one relocation-free object."""
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    obj, output = map(Path, sys.argv[1:])
    relocations = subprocess.check_output(["readelf", "-rW", str(obj)], text=True, env={"LC_ALL": "C"})
    if "There are no relocations" not in relocations:
        raise ValueError("stub must not contain relocations")
    symbols = {}
    for line in subprocess.check_output(["nm", "-an", str(obj)], text=True).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[fields[2]] = int(fields[0], 16)
    names = ("stub_key", "enc_delta", "enc_len", "entry_delta")
    with tempfile.TemporaryDirectory(prefix="woody-blob-") as tmp:
        blobfile = Path(tmp) / "stub.bin"
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(obj), str(blobfile)], check=True)
        blob = blobfile.read_bytes()
    if symbols["_start"] != 0:
        raise ValueError("stub entry must start at the beginning of .text")
    fields = [(symbols[name] - symbols["_start"], size) for name, size in zip(names, (16, 8, 8, 8))]
    if any(start < 0 or start + size > len(blob) for start, size in fields):
        raise ValueError("stub field outside blob")
    if any(a < b + bs and b < a + size for i, (a, size) in enumerate(fields)
           for b, bs in fields[i + 1:]):
        raise ValueError("overlapping stub fields")
    lines = ["/* Generated from stub.o; do not edit. */", "static const unsigned char stub_blob[] = {"]
    lines += ["    " + ", ".join(f"0x{x:02x}" for x in blob[i:i + 12]) + "," for i in range(0, len(blob), 12)]
    lines.append("};")
    lines += [f"#define {name.upper()}_OFFSET {start}" for name, (start, _) in zip(names, fields)]
    output.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
