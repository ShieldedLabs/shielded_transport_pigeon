#!/usr/bin/env python3
"""Run a whole static linux:arm64 8 test program (e.g. crypto_vectors) under the
Unicorn emulator with a minimal Linux syscall layer, so the arm64 code paths
(NEON ChaCha20 at 256-byte chunks, arm64 field/Poly1305 assembly and the 8
wrappers around them) run end to end on an x64 host.

    8.exe stp_eight/tests/crypto_vectors.8 -target linux:arm64 -out build/tests/cv_arm64
    build/venv/bin/python stp_eight/tests/crypto_arm64_linux_emulate.py build/tests/cv_arm64 [args...]
"""
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR, UcError
from unicorn.arm64_const import *

STACK_TOP = 0x7ff000000
STACK_SIZE = 0x4000000
MMAP_BASE = 0x500000000


def main():
    path = sys.argv[1]
    args = [path] + sys.argv[2:]
    f = ELFFile(open(path, 'rb'))
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)
    brk = 0
    for seg in f.iter_segments():
        if seg['p_type'] != 'PT_LOAD':
            continue
        lo = seg['p_vaddr'] & ~0xfff
        hi = (seg['p_vaddr'] + seg['p_memsz'] + 0xfff) & ~0xfff
        uc.mem_map(lo, hi - lo)
        uc.mem_write(seg['p_vaddr'], seg.data())
        brk = max(brk, hi)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    # Initial stack: argc, argv[], NULL, envp NULL, auxv (AT_PAGESZ, AT_RANDOM, AT_NULL).
    sp = STACK_TOP - 0x10000
    strs = []
    p = STACK_TOP - 0x8000
    for a in args:
        b = a.encode() + b'\0'
        uc.mem_write(p, b)
        strs.append(p)
        p += len(b)
    rnd = p
    uc.mem_write(rnd, bytes(range(16)))
    words = [len(args)] + strs + [0, 0, 6, 4096, 25, rnd, 0, 0]
    uc.mem_write(sp, b''.join(struct.pack('<Q', w) for w in words))
    uc.reg_write(UC_ARM64_REG_SP, sp)
    state = {'mmap': MMAP_BASE, 'brk': brk, 'exit': None}
    out = sys.stdout.buffer

    def hook(uc, intno, user):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        a = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(6)]
        ret = 0
        if nr == 64:  # write
            data = bytes(uc.mem_read(a[1], a[2]))
            (out if a[0] == 1 else sys.stderr.buffer).write(data)
            out.flush()
            ret = a[2]
        elif nr == 66:  # writev
            ret = 0
            for i in range(a[2]):
                base, ln = struct.unpack('<QQ', uc.mem_read(a[1] + 16 * i, 16))
                out.write(bytes(uc.mem_read(base, ln)))
                ret += ln
            out.flush()
        elif nr in (93, 94):  # exit, exit_group
            state['exit'] = a[0]
            uc.emu_stop()
            return
        elif nr == 222:  # mmap
            ln = (a[1] + 0xfff) & ~0xfff
            addr = state['mmap']
            uc.mem_map(addr, ln)
            state['mmap'] += ln + 0x1000
            ret = addr
        elif nr == 215:  # munmap
            ret = 0
        elif nr == 214:  # brk
            ret = state['brk'] if a[0] == 0 else a[0]
            if a[0] > state['brk']:
                uc.mem_map(state['brk'], (a[0] - state['brk'] + 0xfff) & ~0xfff)
                state['brk'] = (a[0] + 0xfff) & ~0xfff
                ret = a[0]
        elif nr == 113:  # clock_gettime
            uc.mem_write(a[1], struct.pack('<QQ', 1, 0))
        elif nr == 278:  # getrandom
            uc.mem_write(a[0], bytes(a[1]))
            ret = a[1]
        elif nr in (29, 134, 135, 96, 99, 261, 226, 178, 172, 174, 175, 176, 177, 160, 56, 57, 80, 62, 63, 79):
            ret = 0 if nr not in (178, 172) else 1000
        else:
            sys.stderr.write('[emu] unhandled syscall %d\n' % nr)
            ret = (-38) & 0xffffffffffffffff
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xffffffffffffffff)

    uc.hook_add(UC_HOOK_INTR, hook)
    try:
        uc.emu_start(f['e_entry'], 0)
    except UcError as e:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        sys.stderr.write('[emu] %s at pc 0x%x\n' % (e, pc))
        sys.exit(3)
    sys.exit(state['exit'] if state['exit'] is not None else 4)


main()
