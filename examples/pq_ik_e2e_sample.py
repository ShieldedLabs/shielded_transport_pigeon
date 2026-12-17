#!/usr/bin/env python3
"""Summarise macOS `sample` output from `pq_ik_e2e --profile DIR`: self time per function and per category,
for the STP threads only (the `pump` thread and FEC decode workers; the harness main/stdin threads are left out).

    python3 examples/pq_ik_e2e_sample.py DIR/pq_16MiB_tx.txt [more files] [--top 25]

Needs `rustfilt` (cargo install rustfilt) to demangle Rust v0 symbols.
"""
import re
import subprocess
import sys
from collections import Counter

LINE = re.compile(r'^(\s*[+!:| ]*)(\d+) (.+?)  \(in ([^)]*)\)')
THREAD = re.compile(r'^    (\d+) Thread_\d+(.*)$')
# Order matters: first match wins.
CATS = [
    ('idle wait (kevent/sleep/cv)', r'^(kevent|__semwait_signal|nanosleep|__psynch_cvwait|__psynch_mutexwait|__workq_kernreturn|mach_msg2_trap|semaphore_wait_trap|semaphore_timedwait_trap|swtch_pri|thread_switch|__ulock_wait2?)$'),
    ('socket send syscalls', r'^(__sendmsg|__sendmsg_x|sendmsg|sendto|__sendto|sendmsg_x)'),
    ('socket recv syscalls', r'^(__recvmsg|__recvmsg_x|recvmsg|recvfrom|__recvfrom|recvmsg_x)'),
    ('other syscalls', r'^(setsockopt|getsockopt|__getrusage|getrusage|read|write|__open|close|madvise|__munmap|mmap|__mmap)$'),
    ('FEC wirehair3 (PQ)', r'wirehair3|fec_pq'),
    ('FEC wirehair V1 (IK)', r'wirehair|fec::'),
    ('crypto ChaCha20', r'chacha20|ChaCha'),
    ('crypto Poly1305', r'poly1305|Poly1305'),
    ('crypto BLAKE2/other', r'blake2|Blake2|x25519|curve25519|ml_kem|kyber|sha'),
    ('copies (memmove/memset)', r'^(_platform_memmove|_platform_memset|memcpy|memset|_platform_bzero|bzero|__bzero)'),
    ('alloc/free', r'^(malloc|free|_free|_malloc|_xzm|xzm_|_nanov2|nanov2|_szone|szone|tiny_|small_|mvm_|realloc|calloc|<alloc::|alloc::raw_vec|__rust_alloc|__rust_dealloc|_?malloc_)'),
    ('clock/pacing', r'mach_absolute_time|clock_gettime|monotonic_clock|pacing|pacer|Pacer'),
]

def demangle(names):
    try:
        out = subprocess.run(['rustfilt'], input='\n'.join(names), capture_output=True, text=True, check=True).stdout
        return dict(zip(names, out.split('\n')))
    except Exception:
        return {n: n for n in names}

def short(name):
    name = re.sub(r'::h[0-9a-f]{16}$', '', name)
    name = re.sub(r'\[[0-9a-f]+\]', '', name)
    return name[:150]

def parse(path):
    """Self samples per function in STP threads, and samples per thread."""
    selfs, threads = Counter(), Counter()
    cur, stack = None, []
    in_graph = False
    for raw in open(path, errors='replace'):
        if raw.startswith('Call graph:'):
            in_graph = True
            continue
        if not in_graph:
            continue
        if raw.startswith('Total number in stack') or raw.startswith('Sort by top of stack') or raw.startswith('Binary Images'):
            break
        m = THREAD.match(raw)
        if m:
            label = m.group(2)
            cur = 'pump' if 'pump' in label else ('main' if 'main-thread' in label or 'stdin' in label else 'worker')
            if 'stdin' in label:
                cur = 'stdin'
            threads[cur] += int(m.group(1))
            stack = []
            continue
        m = LINE.match(raw)
        if not m or cur is None:
            continue
        depth, count, name = len(m.group(1)), int(m.group(2)), m.group(3)
        while stack and stack[-1][0] >= depth:
            d, n, c, kids = stack.pop()
            if cur in ('pump', 'worker'):
                selfs[n] += c - kids
        if stack:
            stack[-1][3] += count
        stack.append([depth, name, count, 0])
    while stack:
        d, n, c, kids = stack.pop()
        if cur in ('pump', 'worker'):
            selfs[n] += c - kids
    return selfs, threads

def main():
    args = sys.argv[1:]
    top = 25
    if '--top' in args:
        i = args.index('--top')
        top = int(args[i + 1])
        del args[i:i + 2]
    for path in args:
        selfs, threads = parse(path)
        names = demangle(list(selfs))
        total = sum(selfs.values()) or 1
        cats = Counter()
        for n, c in selfs.items():
            d = names.get(n, n)
            for cat, rx in CATS:
                if re.search(rx, d):
                    cats[cat] += c
                    break
            else:
                cats['other STP / std'] += c
        busy = total - cats['idle wait (kevent/sleep/cv)']
        print(f'== {path}')
        print(f'threads (samples): {dict(threads)}; STP-thread samples {total}, busy (not idle wait) {busy}')
        print('category                         samples  %all  %busy')
        for cat, c in cats.most_common():
            print(f'  {cat:30s} {c:7d} {100*c/total:5.1f} {100*c/max(busy,1) if not cat.startswith("idle") else 0:6.1f}')
        print(f'top {top} functions by self samples (STP threads):')
        for n, c in selfs.most_common(top):
            print(f'  {c:7d} {100*c/total:5.1f}%  {short(names.get(n, n))}')
        print()

if __name__ == '__main__':
    main()
