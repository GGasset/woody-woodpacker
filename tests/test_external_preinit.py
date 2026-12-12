#!/usr/bin/env python3
"""Keep symbolic preinit loader-owned; protect calls back through main entries."""
import os
from pathlib import Path
import struct
import tempfile

import probe_early_calls as probe
from test_early_entries import dynsymbols
from test_inserter import sections, program_headers, without_sections, reject


COMMON = r'''
#include <unistd.h>
#include <string.h>
typedef void (*callback)(int, char **, char **);
extern void chosen(int, char **, char **);
__asm__(".symver chosen,external@EXT_1");
extern callback preinit_slots[3], main_pointer;
extern int progress;
extern void exported(int, char **, char **);
extern void ping(void);
static void check(int argc, char **argv, char **env) {
    int found = 0;
    if (argc != 3 || strcmp(argv[1], "alpha") || strcmp(argv[2], "beta")) _exit(80);
    for (; *env; env++) if (!strcmp(*env, "WOODY_PREINIT=present")) found = 1;
    if (!found || preinit_slots[0] != chosen || preinit_slots[2] != chosen ||
        main_pointer != exported) _exit(81);
}
'''
MAIN = COMMON + r'''
int progress;
callback main_pointer = exported;
void ping(void) { __asm__ volatile ("nop; nop; nop; nop; nop;"); }
void exported(int argc, char **argv, char **env) {
    check(argc, argv, env);
    write(1, "CALL\n", 5);
}
static void own(int argc, char **argv, char **env) {
    check(argc, argv, env);
    if (progress++ != 1) _exit(82);
    write(1, "OWN\n", 4);
}
#ifdef FAKE_WRAPPER
static void proxy(int argc, char **argv, char **env) { chosen(argc, argv, env); }
#define FIRST proxy
#else
#define FIRST chosen
#endif
__attribute__((section(".preinit_array"), used))
callback preinit_slots[3] = { FIRST, own, chosen };
int main(int argc, char **argv, char **env) {
    check(argc, argv, env);
    if (progress != 3) return 83;
    write(1, "MAIN\n", 5);
    write(2, "STDERR\n", 7);
    return 42;
}
'''
LIB = COMMON + r'''
void implementation_v1(int argc, char **argv, char **env) {
    check(argc, argv, env);
    if (progress != 0 && progress != 2) _exit(84);
    progress++;
#ifdef PRELOAD
    write(1, "PRELOAD\n", 8);
#else
    write(1, "V1\n", 3);
#endif
    exported(argc, argv, env);
    ping();
}
void implementation_v2(int argc, char **argv, char **env) {
    (void)argc; (void)argv; (void)env;
    _exit(85); /* A lost version must not silently call the default definition. */
}
__asm__(".symver implementation_v1,external@EXT_1");
__asm__(".symver implementation_v2,external@@EXT_2");
#ifndef PRELOAD
__attribute__((constructor)) static void ctor(void) { write(1, "CTOR\n", 5); }
__attribute__((destructor)) static void fini(void) { write(1, "FINI\n", 5); }
#endif
'''
OBSERVER = COMMON + r'''
__attribute__((constructor)) static void first(void) {
    if (preinit_slots[0] != chosen || preinit_slots[2] != chosen || main_pointer != exported) {
        write(2, "IDENTITY\n", 9);
        _exit(91);
    }
    write(1, "FIRST\n", 6);
}
'''
AUDIT = probe.AUDIT.replace(
    'if (!strcmp(name, "exported")) ((void (*)(void))sym->st_value)();',
    '''if (!strcmp(name, "ping")) {
        write(1, "BIND\\n", 5);
        real_ping = (void (*)(void))sym->st_value;
        return (uintptr_t)audited_ping;
    }'''
).replace('#include <link.h>', '#include <link.h>\n#include <unistd.h>').replace(
    'unsigned int la_version',
    '''static void (*real_ping)(void);
static void audited_ping(void) { write(1, "AUDITCALL\\n", 10); real_ping(); }
unsigned int la_version''')


def address_offset(data, address):
    load = next(p for _, p in program_headers(data)
                if p[0] == 1 and p[3] <= address < p[3] + p[5])
    return load[2] + address - load[3]


def layout(data):
    table = next(s for _, s in sections(data) if s[1] == 6)
    tags = dict(struct.unpack_from('<qQ', data, i)
                for i in range(table[4], table[4] + table[5], 16))
    start = address_offset(data, tags[7])
    writers = [i for i in range(start, start + tags[8], 24)
               if tags[32] <= struct.unpack_from('<Q', data, i)[0] < tags[32] + tags[33]]
    symbolic = [i for i in writers if struct.unpack_from('<Q', data, i + 8)[0] & 0xffffffff == 1]
    assert len(symbolic) == 2, writers
    assert all(struct.unpack_from('<q', data, i + 16)[0] == 0 for i in symbolic)
    return tags, symbolic


def main():
    with tempfile.TemporaryDirectory(prefix="woody-external-preinit-") as directory:
        tmp = Path(directory)
        for name, source in [('main.c', MAIN), ('lib.c', LIB), ('observer.c', OBSERVER), ('audit.c', AUDIT)]:
            (tmp / name).write_text(source)
        (tmp / 'versions.map').write_text('EXT_1 {}; EXT_2 {} EXT_1;\n')
        for name, flags in [('libcallbacks.so', []), ('preload.so', ['-DPRELOAD'])]:
            probe.build(['-shared', '-fPIC', 'lib.c', *flags, '-Wl,--version-script=versions.map',
                         '-o', name], tmp)
        probe.build(['-shared', '-fPIC', 'observer.c', '-L.', '-lcallbacks', '-Wl,-rpath,$ORIGIN',
                     '-Wl,-z,initfirst', '-o', 'libobserver.so'], tmp)
        probe.build(['-shared', '-fPIC', 'audit.c', '-o', 'audit.so'], tmp)
        env = os.environ.copy()
        env.pop('LD_PRELOAD', None)
        env.pop('LD_AUDIT', None)
        env['WOODY_PREINIT'] = 'present'
        for kind, mode in [('exec', ['-no-pie']), ('pie', ['-fPIE', '-pie'])]:
            link = [*mode, '-rdynamic', '-L.', '-Wl,--no-as-needed', '-lobserver', '-lcallbacks',
                    '-Wl,-rpath,$ORIGIN', '-Wl,-z,relro']
            # A pointer-to-wrapper design is already observable before the
            # wrapper can restore anything, even with no encrypted text.
            probe.build(['main.c', *link, '-DFAKE_WRAPPER', '-o', 'counterexample'], tmp)
            result = probe.run([str(tmp / 'counterexample'), 'alpha', 'beta'], tmp, env)
            assert (result.returncode, result.stdout, result.stderr) == (91, b'', b'IDENTITY\n'), result
            for relr in (False, True):
                name = f'{kind}-{relr}'
                probe.build(['main.c', *link, *(['-Wl,-z,pack-relative-relocs'] if relr else []),
                             '-o', name], tmp)
                data = (tmp / name).read_bytes()
                tags, symbolic = layout(data)
                if relr and kind == 'pie':
                    assert tags.get(35, 0) > 0 and 36 in tags
                symbols = dynsymbols(data)
                for sectionless in (False, True):
                    original = bytes(without_sections(data)) if sectionless else data
                    tag = f'{name}-{sectionless}'
                    binary, output = tmp / tag, tmp / (tag + '.packed')
                    binary.write_bytes(original)
                    binary.chmod(0o700)
                    for preload in (False, True):
                        for audit in (False, True):
                            for now in ('', '1'):
                                current = dict(env, LD_BIND_NOW=now)
                                if preload:
                                    current['LD_PRELOAD'] = str(tmp / 'preload.so')
                                if audit:
                                    current['LD_AUDIT'] = str(tmp / 'audit.so')
                                args = ['alpha', 'beta']
                                baseline = probe.run([str(binary), *args], tmp, current)
                                marker = b'PRELOAD\n' if preload else b'V1\n'
                                expected = b'FIRST\n' + marker + b'CALL\nOWN\n' + marker + b'CALL\nCTOR\nMAIN\nFINI\n'
                                observed = baseline.stdout.replace(b'BIND\n', b'').replace(b'AUDITCALL\n', b'')
                                assert (baseline.returncode, observed,
                                        baseline.stderr) == (42, expected, b'STDERR\n'), baseline
                                if audit:
                                    assert b'BIND\n' in baseline.stdout and baseline.stdout.count(b'AUDITCALL\n') == 2, baseline
                                if not output.exists():
                                    packed = probe.run([str(probe.ROOT / 'woody_woodpacker'),
                                                        str(binary), str(output)], tmp)
                                    assert packed.returncode == 0 and not packed.stderr, packed
                                    after = output.read_bytes()
                                    # External slots, RELA, symbol/version/hash metadata
                                    # and RELRO header remain byte-identical.
                                    for offset in symbolic:
                                        assert after[offset:offset + 24] == original[offset:offset + 24]
                                        slot = address_offset(data, struct.unpack_from('<Q', data, offset)[0])
                                        assert after[slot:slot + 8] == original[slot:slot + 8]
                                    for _, s in sections(data):
                                        if s[1] in (5, 6, 11, 0x6ffffff6, 0x6ffffffe, 0x6fffffff) or s[3] == tags[5]:
                                            assert after[s[4]:s[4] + s[5]] == original[s[4]:s[4] + s[5]]
                                    relro = [p for _, p in program_headers(data) if p[0] == 0x6474e552]
                                    assert relro and relro == [p for _, p in program_headers(after)
                                                              if p[0] == 0x6474e552]
                                for _ in range(2):
                                    result = probe.run([str(output), *args], tmp, current)
                                    assert result.stdout.count(b'....WOODY....\n') == 1, result
                                    assert result.stdout.index(marker) < result.stdout.index(b'....WOODY....\n'), result
                                    assert (result.returncode, result.stdout.replace(b'....WOODY....\n', b''),
                                            result.stderr) == (42, baseline.stdout, baseline.stderr), result
                                assert binary.read_bytes() == original
                # Only an exact, single R64 writer of an imported global FUNC
                # with zero addend is supported; never infer code from a name.
                first, second = symbolic
                index = struct.unpack_from('<Q', data, first + 8)[0] >> 32
                symtab = next(s for _, s in sections(data) if s[1] == 11)
                symoff = symtab[4] + index * 24
                mutations = [('addend', first + 16, '<q', 1), ('negative-addend', first + 16, '<q', -1),
                             ('no-symbol', first + 8, '<Q', 1),
                             ('duplicate', second, '<Q', tags[32]),
                             ('partial', second, '<Q', tags[32] + 1),
                             ('partial-seven', second, '<Q', tags[32] + 7),
                             ('notype', symoff + 4, '<B', 0x10), ('object', symoff + 4, '<B', 0x11),
                             ('ifunc', symoff + 4, '<B', 0x1a), ('weak', symoff + 4, '<B', 0x22),
                             ('local', symoff + 4, '<B', 2), ('hidden', symoff + 5, '<B', 2),
                             ('protected', symoff + 5, '<B', 3), ('absolute', symoff + 6, '<H', 0xfff1),
                             ('callback-short', symbols['exported'][0] + 16, '<Q', 4)]
                mutations += [(f'type-{t}', first + 8, '<Q', (index << 32) | t) for t in (5, 6, 7, 16, 36, 37)]
                for label, offset, fmt, value in mutations:
                    bad = bytearray(data)
                    struct.pack_into(fmt, bad, offset, value)
                    for sectionless in (False, True):
                        reject(without_sections(bad) if sectionless else bad,
                               f'{name}-{label}-{sectionless}', tmp)
                if 36 in tags:
                    bad = bytearray(data)
                    struct.pack_into('<Q', bad, address_offset(data, tags[36]), tags[32])
                    for sectionless in (False, True):
                        reject(without_sections(bad) if sectionless else bad,
                               f'{name}-relr-conflict-{sectionless}', tmp)
                print(f'OK: {name}: external preinit identity, versions, INITFIRST, arguments, preload/audit, negatives')


if __name__ == '__main__':
    main()
