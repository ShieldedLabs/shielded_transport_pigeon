#!/usr/bin/env python3
"""Run the generated STP crypto assembly of a cross-compiled 8 binary under the
Unicorn CPU emulator and check it against Python references. This is how the
arm64 (NEON) and Windows x64 variants get tested on an x64 Linux host.

    python3 -m venv build/venv && build/venv/bin/pip install unicorn pefile pyelftools lief
    8.exe stp_eight/tests/crypto_vectors.8 -target linux:arm64 -out build/tests/cv_arm64
    8.exe stp_eight/tests/crypto_vectors.8 -target windows:x64 -out build/tests/cv_win.exe
    build/venv/bin/python stp_eight/tests/crypto_asm_emulate.py build/tests/cv_arm64 [N]
    build/venv/bin/python stp_eight/tests/crypto_asm_emulate.py build/tests/cv_win.exe [N]

ELF (Linux) and Mach-O (macOS) functions are located by symbol; the Windows PE has no
symbols, so candidate entry points (push rdi; push rsi; ...) are identified by
behaviour. Checks: field mul/sq/mul121665 (value mod p, output limb bounds),
Poly1305 blocks (h mod p after many random blocks), ChaCha20 chunks (bytes vs
an RFC 8439 Python reference, counter advance incl. 2^32 wrap), callee-saved
registers preserved, and that the code leaves no keystream in the stack frame.
"""
import os
import random
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_ARCH_X86, UC_MODE_ARM, UC_MODE_64, UcError
from unicorn.arm64_const import *
from unicorn.x86_const import *

P = 2**255 - 19
P130 = 2**130 - 5
M51 = 2**51 - 1

# ------------------------------------------------------------- reference --


def rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xffffffff


def chacha_block(st):
    x = list(st)

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xffffffff; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xffffffff; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xffffffff; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xffffffff; x[b] = rotl(x[b] ^ x[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return b''.join(struct.pack('<I', (x[i] + st[i]) & 0xffffffff) for i in range(16))


def chacha_ref(st, data):
    st = list(st)
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = chacha_block(st)
        out += bytes(a ^ b for a, b in zip(data[off:off + 64], ks))
        st[12] = (st[12] + 1) & 0xffffffff
    return bytes(out), st[12]


def limbs(v):
    return [(v >> (51 * i)) & M51 for i in range(5)]


def value(ls):
    return sum(l << (51 * i) for i, l in enumerate(ls))

# ------------------------------------------------------------ emulators --

STACK = 0x7000000
STACK_SIZE = 0x100000
DATA = 0x9000000
STOP = 0x6000000


class Machine:
    def __init__(self, path):
        raw = open(path, 'rb').read()
        self.win = raw[:2] == b'MZ'
        if self.win:
            self.load_pe(path)
        elif raw[:4] in (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe'):
            self.load_macho(path)
        else:
            self.load_elf(path)
        self.uc.mem_map(STACK, STACK_SIZE)
        self.uc.mem_map(DATA, 0x200000)
        self.uc.mem_map(STOP, 0x1000)
        if self.arm:
            self.uc.mem_write(STOP, b'\x1f\x20\x03\xd5' * 4)  # nop
        else:
            self.uc.mem_write(STOP, b'\x90' * 16)

    def load_elf(self, path):
        from elftools.elf.elffile import ELFFile
        f = ELFFile(open(path, 'rb'))
        self.arm = f['e_machine'] == 'EM_AARCH64'
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM) if self.arm else Uc(UC_ARCH_X86, UC_MODE_64)
        if self.arm:
            # FPEN: allow NEON/FP at EL0/EL1.
            self.uc.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)
        for seg in f.iter_segments():
            if seg['p_type'] != 'PT_LOAD':
                continue
            lo = seg['p_vaddr'] & ~0xfff
            hi = (seg['p_vaddr'] + seg['p_memsz'] + 0xfff) & ~0xfff
            try:
                self.uc.mem_map(lo, hi - lo)
            except UcError:
                pass
            self.uc.mem_write(seg['p_vaddr'], seg.data())
        self.syms = {}
        for sec in f.iter_sections():
            if sec.name == '.symtab':
                for s in sec.iter_symbols():
                    self.syms[s.name.split('.')[-1]] = s['st_value']

    def load_macho(self, path):
        import lief
        b = lief.parse(path)
        self.arm = b.header.cpu_type == lief.MachO.Header.CPU_TYPE.ARM64
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM) if self.arm else Uc(UC_ARCH_X86, UC_MODE_64)
        if self.arm:
            self.uc.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)
        for seg in b.segments:
            if seg.name == '__PAGEZERO' or seg.virtual_size == 0:
                continue
            lo = seg.virtual_address & ~0x3fff
            hi = (seg.virtual_address + seg.virtual_size + 0x3fff) & ~0x3fff
            try:
                self.uc.mem_map(lo, hi - lo)
            except UcError:
                pass
            data = bytes(seg.content)
            self.uc.mem_write(seg.virtual_address, data[:seg.virtual_size])
        self.syms = {}
        for s in b.symbols:
            if s.value:
                self.syms[s.name.split('.')[-1]] = s.value

    def load_pe(self, path):
        import pefile
        pe = pefile.PE(path)
        self.arm = False
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        base = pe.OPTIONAL_HEADER.ImageBase
        size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xfff) & ~0xfff
        self.uc.mem_map(base, size)
        self.uc.mem_write(base, pe.header)
        self.text = None
        for s in pe.sections:
            self.uc.mem_write(base + s.VirtualAddress, s.get_data())
            if s.Characteristics & 0x20000000:
                self.text = (base + s.VirtualAddress, s.get_data())
        self.syms = {}

    # Call fn(args...) with integer args; returns rax/x0. Checks callee-saved regs.
    def call(self, addr, args):
        uc = self.uc
        sentinels = {}
        if self.arm:
            regs = [UC_ARM64_REG_X0 + i for i in range(8)]
            for i, a in enumerate(args):
                uc.reg_write(regs[i], a)
            saved = [getattr(sys.modules['unicorn.arm64_const'], 'UC_ARM64_REG_X%d' % i) for i in range(19, 29)]
            saved += [getattr(sys.modules['unicorn.arm64_const'], 'UC_ARM64_REG_D%d' % i) for i in range(8, 16)]
            for k, r in enumerate(saved):
                sentinels[r] = 0x1111111111111111 * ((k % 15) + 1)
                uc.reg_write(r, sentinels[r])
            sp = STACK + STACK_SIZE - 0x1000
            uc.reg_write(UC_ARM64_REG_SP, sp)
            uc.reg_write(UC_ARM64_REG_X30, STOP)
            uc.emu_start(addr, STOP, count=50_000_000)
            assert uc.reg_read(UC_ARM64_REG_SP) == sp, 'sp not restored'
            ret = uc.reg_read(UC_ARM64_REG_X0)
        else:
            if self.win:
                regs = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
                saved = [UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RSI,
                         UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15]
                xsaved = [getattr(sys.modules['unicorn.x86_const'], 'UC_X86_REG_XMM%d' % i) for i in range(6, 16)]
            else:
                regs = [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9]
                saved = [UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15]
                xsaved = []
            for i, a in enumerate(args):
                uc.reg_write(regs[i], a)
            for k, r in enumerate(saved):
                sentinels[r] = 0x0101010101010101 * (k + 3)
                uc.reg_write(r, sentinels[r])
            for k, r in enumerate(xsaved):
                sentinels[r] = 0x0123456789abcdef0011223344556677 * (k + 1) & (2**128 - 1)
                uc.reg_write(r, sentinels[r])
            sp = STACK + STACK_SIZE - 0x1000 - 8   # = 8 mod 16 after the call
            uc.mem_write(sp, struct.pack('<Q', STOP))
            uc.reg_write(UC_X86_REG_RSP, sp)
            uc.emu_start(addr, STOP, count=50_000_000)
            assert uc.reg_read(UC_X86_REG_RSP) == sp + 8, 'rsp not restored'
            ret = uc.reg_read(UC_X86_REG_RAX)
        for r, v in sentinels.items():
            got = uc.reg_read(r)
            if self.arm and r >= UC_ARM64_REG_D0 and r <= UC_ARM64_REG_D31:
                got &= 2**64 - 1
                v &= 2**64 - 1
            assert got == v, 'callee-saved register %d clobbered' % r
        return ret

    def wr(self, addr, b):
        self.uc.mem_write(addr, bytes(b))

    def rd(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))

# ------------------------------------------------------------------ tests --

A, B, O, IN, OUT = DATA, DATA + 0x100, DATA + 0x200, DATA + 0x10000, DATA + 0x80000


def put_fe(m, addr, ls):
    m.wr(addr, b''.join(struct.pack('<Q', l) for l in ls))


def get_fe(m, addr):
    return list(struct.unpack('<5Q', m.rd(addr, 40)))


def rand_fe(rng, bits):
    return [rng.getrandbits(bits) for _ in range(5)]


def check_out(ls):
    assert all(l < 2**51 for i, l in enumerate(ls) if i != 1), ls
    assert ls[1] < 2**51 + 2**13, ls


def t_mul(m, addr, rng, n):
    for _ in range(n):
        a = rand_fe(rng, rng.choice([51, 52, 53, 54]))
        b = rand_fe(rng, rng.choice([51, 52, 53, 54]))
        if rng.random() < 0.1:
            a = [2**54 - 1] * 5
            b = [2**54 - 1] * 5
        put_fe(m, A, a); put_fe(m, B, b)
        m.call(addr, [O, A, B])
        o = get_fe(m, O)
        check_out(o)
        if value(o) % P != value(a) * value(b) % P:
            return False
        # aliasing: out == a
        m.call(addr, [A, A, B])
        if get_fe(m, A) != o:
            return False
    return True


def t_sq(m, addr, rng, n):
    for _ in range(n):
        a = rand_fe(rng, rng.choice([51, 53, 54]))
        if rng.random() < 0.1:
            a = [2**54 - 1] * 5
        put_fe(m, A, a)
        m.call(addr, [O, A])
        o = get_fe(m, O)
        check_out(o)
        if value(o) % P != value(a) ** 2 % P:
            return False
    return True


def t_m121(m, addr, rng, n):
    for _ in range(n):
        a = rand_fe(rng, rng.choice([51, 53, 54]))
        put_fe(m, A, a)
        m.call(addr, [O, A])
        o = get_fe(m, O)
        check_out(o)
        if value(o) % P != value(a) * 121665 % P:
            return False
    return True


def t_poly(m, addr, rng, n):
    for _ in range(n):
        r = rng.getrandbits(128) & 0x0ffffffc0ffffffc0ffffffc0fffffff
        nb = rng.randint(0, 40)
        msg = bytes(rng.getrandbits(8) for _ in range(16 * nb))
        pad = rng.randint(0, 1)
        h0 = rng.getrandbits(130) % P130
        st = [h0 & (2**64 - 1), (h0 >> 64) & (2**64 - 1), h0 >> 128, r & (2**64 - 1), r >> 64]
        m.wr(A, b''.join(struct.pack('<Q', x) for x in st))
        m.wr(IN + 3, msg)        # unaligned
        m.call(addr, [A, IN + 3, nb, pad])
        g = struct.unpack('<5Q', m.rd(A, 40))
        h = h0
        for i in range(nb):
            h = (h + int.from_bytes(msg[16 * i:16 * i + 16], 'little') + (pad << 128)) * r % P130
        got = g[0] + (g[1] << 64) + (g[2] << 128)
        if got % P130 != h or g[2] > 7 or g[3:] != tuple(st[3:]):
            return False
    return True


def t_chacha(m, addr, rng, n, chunk):
    for it in range(n):
        st = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574] + [rng.getrandbits(32) for _ in range(12)]
        if it % 3 == 0:
            st[12] = 0xffffffff - rng.randint(0, 9)
        chunks = rng.randint(1, 3)
        data = bytes(rng.getrandbits(8) for _ in range(chunk * chunks))
        m.wr(A, b''.join(struct.pack('<I', w) for w in st))
        m.wr(IN + 5, data)
        same = it % 4 == 0
        dst = IN + 5 if same else OUT + 1
        m.call(addr, [A, IN + 5, dst, chunks])
        want, ctr = chacha_ref(st, data)
        if m.rd(dst, len(data)) != want:
            return False
        if struct.unpack('<16I', m.rd(A, 64))[12] != ctr:
            return False
    # The frame below the entry stack pointer must not hold keystream.
    ks = want[:64]
    frame = m.rd(STACK + STACK_SIZE - 0x1000 - 0x2000, 0x2000)
    for off in range(0, len(ks) - 16, 16):
        if ks[off:off + 16] in frame:
            print('  keystream left in the stack frame')
            return False
    return True


def main():
    path = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    rng = random.Random(1)
    m = Machine(path)
    chunk = 256 if m.arm else 512
    tests = [('stp_fe51_mul', lambda a: t_mul(m, a, rng, n)),
             ('stp_fe51_sq', lambda a: t_sq(m, a, rng, n)),
             ('stp_fe51_mul121665', lambda a: t_m121(m, a, rng, n)),
             ('stp_poly1305_blocks', lambda a: t_poly(m, a, rng, max(n // 5, 20))),
             ('stp_chacha20_%s_xor' % ('neon' if m.arm else 'avx2'), lambda a: t_chacha(m, a, rng, max(n // 10, 12), chunk))]
    if m.syms:
        cands = None
    else:
        # Windows: every "push %rdi; push %rsi" (57 56) in .text is a candidate.
        base, text = m.text
        cands = [base + i for i in range(len(text) - 1) if text[i:i + 2] == b'\x57\x56']
    failed = 0
    for name, test in tests:
        if cands is None:
            addrs = [m.syms[name]]
        else:
            addrs = cands
        ok_at = None
        for a in addrs:
            try:
                if test(a):
                    ok_at = a
                    break
            except (UcError, AssertionError, struct.error) as e:
                if cands is None:
                    print('  %s: %s' % (name, e))
        if ok_at is None:
            print('FAIL %s' % name)
            failed += 1
        else:
            print('ok   %s at 0x%x' % (name, ok_at))
            if cands is not None:
                cands.remove(ok_at)
    print('FAILED %d' % failed if failed else 'PASS')
    sys.exit(1 if failed else 0)


main()
