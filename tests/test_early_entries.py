#!/usr/bin/env python3
"""In-place export gates: real loader calls, identity, aliases and rejections."""
import os
from pathlib import Path
import struct
import tempfile

import probe_early_calls as probe
from test_inserter import sections, program_headers, without_sections, reject


def dynsymbols(data):
    section_list = sections(data)
    table = next(s for _, s in section_list if s[1] == 11)
    strings = section_list[table[6]][1]
    names = data[strings[4]:strings[4] + strings[5]]
    result = {}
    for offset in range(table[4], table[4] + table[5], 24):
        name, _, _, _, value, size = struct.unpack_from("<IBBHQQ", data, offset)
        result[names[name:].split(b"\0", 1)[0].decode()] = (offset, value, size)
    return result


def main():
    probe.main(require_supported=True)
    with tempfile.TemporaryDirectory(prefix="woody-entry-tests-") as directory:
        tmp = Path(directory)
        source = r'''
#include <unistd.h>
__asm__(".text\n"
        ".globl five_a\n.type five_a,@function\nfive_a: ret\n.fill 4,1,0x90\n.size five_a,.-five_a\n"
        ".globl five_b\n.type five_b,@function\nfive_b: ret\n.fill 4,1,0x90\n.size five_b,.-five_b\n"
        ".globl nine\n.type nine,@function\nnine: .byte 0xf3,0x0f,0x1e,0xfa\n"
        "ret\n.fill 4,1,0x90\n.size nine,.-nine\n");
void exported(void) { write(1, "CALL\n", 5); }
extern void alias(void) __attribute__((alias("exported")));
extern void (*get_exported(void))(void);
extern void (*get_alias(void))(void);
int main(void) {
    if (get_exported() != exported || get_alias() != exported || alias != exported)
        return 43;
    exported(); alias();
    write(1, "MAIN\n", 5);
    return 42;
}
'''
        # Exercise plan growth, many restoration records and multiple pages.
        source += "\n".join(f"int extra_{i}(int x) {{ return x + {i}; }}" for i in range(150))
        (tmp / "main.c").write_text(source)
        (tmp / "lib.c").write_text(r'''
extern void exported(void), alias(void);
extern void five_a(void), five_b(void), nine(void);
void (*get_exported(void))(void) { return exported; }
void (*get_alias(void))(void) { return alias; }
__attribute__((constructor)) static void early(void) {
    five_a(); five_b(); nine(); exported(); alias();
}
''')
        env = os.environ.copy()
        env.pop("LD_PRELOAD", None)
        env.pop("LD_AUDIT", None)
        probe.build(["-shared", "-fPIC", "lib.c", "-o", "libcalls.so"], tmp)
        for kind, mode in (("exec", ["-no-pie"]), ("pie", ["-fPIE", "-pie"])):
            for cet in ("none", "branch"):
                name = f"{kind}-{cet}"
                probe.build(["main.c", *mode, "-rdynamic", f"-fcf-protection={cet}",
                             "-L.", "-lcalls", "-Wl,-rpath,$ORIGIN", "-o", name], tmp)
                data = (tmp / name).read_bytes()
                symbols = dynsymbols(data)
                for sectionless in (False, True):
                    for binding in ("", "1"):
                        tag = f"{name}-{sectionless}-{bool(binding)}"
                        binary, output = tmp / tag, tmp / (tag + ".packed")
                        original = bytes(without_sections(data)) if sectionless else data
                        binary.write_bytes(original)
                        binary.chmod(0o700)
                        current_env = dict(env, LD_BIND_NOW=binding)
                        baseline = probe.run([str(binary)], tmp, current_env)
                        assert (baseline.returncode, baseline.stdout, baseline.stderr) == (
                            42, b"CALL\nCALL\nCALL\nCALL\nMAIN\n", b""), baseline
                        packed = probe.run([str(probe.ROOT / "woody_woodpacker"),
                                            str(binary), str(output)], tmp)
                        assert packed.returncode == 0 and not packed.stderr, packed
                        after = output.read_bytes()
                        for offset, _, _ in symbols.values():
                            assert after[offset:offset + 24] == original[offset:offset + 24]
                        for _ in range(3):
                            result = probe.run([str(output)], tmp, current_env)
                            assert (result.returncode, result.stdout, result.stderr) == (
                                42, b"....WOODY....\n" + baseline.stdout, b""), result
                        assert binary.read_bytes() == original
                # Mutated metadata still has to fail without producing output.
                for label, size in (("zero", 0), ("short", 4), ("endbr-short", 8)):
                    if label == "endbr-short" and cet != "branch":
                        continue
                    bad = bytearray(data)
                    struct.pack_into("<Q", bad, symbols["exported"][0] + 16, size)
                    for no_sections in (False, True):
                        reject(without_sections(bad) if no_sections else bad,
                               f"{name}-{label}-{no_sections}", tmp)
                bad = bytearray(data)
                alias_offset = symbols["alias"][0]
                struct.pack_into("<Q", bad, alias_offset + 8, symbols["exported"][1] + 1)
                for no_sections in (False, True):
                    reject(without_sections(bad) if no_sections else bad,
                           f"{name}-overlap-{no_sections}", tmp)
                # ENDBR gates occupy nine bytes: distance eight must also fail.
                if cet == "branch":
                    bad = bytearray(data)
                    struct.pack_into("<Q", bad, alias_offset + 8, symbols["exported"][1] + 8)
                    for no_sections in (False, True):
                        reject(without_sections(bad) if no_sections else bad,
                               f"{name}-overlap-eight-{no_sections}", tmp)
                # Keep the original functional while pushing the appended stub
                # beyond rel32 reach via a large, unused zero-fill load tail.
                bad = bytearray(data)
                header_offset, load = [item for item in program_headers(data)
                                       if item[1][0] == 1][-1]
                assert load[1] & 2 and not load[1] & 1
                struct.pack_into("<Q", bad, header_offset + 40, load[6] + 0x80000000)
                for no_sections in (False, True):
                    variant = without_sections(bad) if no_sections else bad
                    fixture = tmp / f"{name}-far-original-{no_sections}"
                    fixture.write_bytes(variant)
                    fixture.chmod(0o700)
                    baseline = probe.run([str(fixture)], tmp, env)
                    assert (baseline.returncode, baseline.stdout, baseline.stderr) == (
                        42, b"CALL\nCALL\nCALL\nCALL\nMAIN\n", b""), baseline
                    reject(variant, f"{name}-far-{no_sections}", tmp)
                print(f"OK: {name}: early calls, pointer identity, aliases, many gates, lazy/now, sectionless")


if __name__ == "__main__":
    main()
