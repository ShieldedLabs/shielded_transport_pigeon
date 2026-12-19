# UDP relay on ::1 for pq_rust_interop.sh, modelling loss the way networks lose
# packets (skill network-loss-testing: never i.i.d. per-datagram loss):
#   udp_loss_relay.py LISTEN_PORT TARGET_PORT SECONDS [options]
#     --outage START_MS:DUR_MS[:up|down]  drop everything for DUR_MS, starting START_MS
#                                after the first datagram; both directions unless one
#                                is named (repeatable). START_MS may be "@N": the outage
#                                begins when the N-th client->server datagram passes
#     --burst EVERY_MS:LEN       a burst of LEN consecutive datagrams is dropped every
#                                EVERY_MS (per direction)
#     --rate BPS --queue BYTES   bottleneck: serialise at BPS bits/s through a BYTES
#                                tail-drop queue (both directions share it)
#     --loss P[:SEED]            also drop each datagram with probability P (seeded random,
#                                independent: the "5% loss" the other STP interop runs use)
#     --delay MS                 hold every datagram MS (constant, so order is kept), each
#                                direction: a path with a fixed RTT of 2*MS and no loss
#     --drop-len LEN             drop the first client->server datagram of exactly LEN bytes
#                                (a single targeted drop, e.g. a TU trial)
#     -v                         log every datagram
# One client. Prints counts at exit (also on SIGTERM); `up_data` / `up_large` count the
# client->server datagrams of at least 440 / 1204 bytes (DATA and handshake, not ACK-only).
import socket, sys, time, select, collections, random
lp, tp, secs = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
outages = []; burst = None; rate = 0; qcap = 0; verbose = False; delay = 0.0; drop_len = 0; loss = 0.0; rng = random.Random(1)
a = sys.argv[4:]; i = 0
while i < len(a):
    if a[i] == '--outage':
        f = a[i + 1].split(':'); outages.append((f[0] if f[0][0] == '@' else float(f[0]) / 1e3, float(f[1]) / 1e3, f[2] if len(f) > 2 else 'both')); i += 2
    elif a[i] == '--burst': e, l = a[i + 1].split(':'); burst = (float(e) / 1e3, int(l)); i += 2
    elif a[i] == '--rate': rate = float(a[i + 1]); i += 2
    elif a[i] == '--queue': qcap = int(a[i + 1]); i += 2
    elif a[i] == '--loss': f = a[i + 1].split(':'); loss = float(f[0]); rng = random.Random(int(f[1]) if len(f) > 1 else 1); i += 2
    elif a[i] == '--delay': delay = float(a[i + 1]) / 1e3; i += 2
    elif a[i] == '--drop-len': drop_len = int(a[i + 1]); i += 2
    elif a[i] == '-v': verbose = True; i += 1
    else: raise SystemExit('unknown option ' + a[i])
end = time.time() + secs
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(('::1', lp))
u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); u.bind(('::1', 0))
client = None; first = None; n = collections.Counter()
import signal; signal.signal(signal.SIGTERM, lambda *_: (print('relay', dict(n), flush=True), sys.exit(0)))  # counts on kill too
next_burst = {True: None, False: None}; burst_left = {True: 0, False: 0}; burst_at = {True: 0.0, False: 0.0}
queue = collections.deque(); qbytes = 0; free_at = 0.0; held = collections.deque()
def deliver(up, d):
    if delay: held.append((time.time() + delay, up, d))
    else: forward(up, d)
def forward(up, d):
    if up: u.sendto(d, ('::1', tp)); n['up'] += 1
    elif client: s.sendto(d, client); n['down'] += 1
while time.time() < end:
    timeout = 0.05
    if queue: timeout = max(0.0, min(timeout, free_at - time.time()))
    if held: timeout = max(0.0, min(timeout, held[0][0] - time.time()))
    r, _, _ = select.select([s, u], [], [], timeout)
    now = time.time()
    while held and held[0][0] <= now: _, hu, hd = held.popleft(); forward(hu, hd)
    while queue and free_at <= now:
        up, d = queue.popleft(); qbytes -= len(d); deliver(up, d)
        if queue: free_at += len(queue[0][1]) * 8 / rate
    for sock in r:
        d, addr = sock.recvfrom(65536); up = sock is s
        if up: client = addr
        if first is None: first = now
        if up: n['up_seen'] += 1
        if up and len(d) >= 440: n['up_data'] += 1; n['up_large'] += len(d) >= 1204; n['up_max'] = max(n['up_max'], len(d))
        if up and drop_len and len(d) == drop_len and not n['dropped_len']: n['dropped_len'] += 1; n['dropped'] += 1; continue
        for k, o in enumerate(outages):
            if isinstance(o[0], str) and up and n['up_seen'] == int(o[0][1:]): outages[k] = (now - first, o[1], o[2])
        t = now - first; drop = any(not isinstance(st, str) and st <= t < st + du and w in ('both', 'up' if up else 'down') for st, du, w in outages)
        if burst and not drop:
            if next_burst[up] is None: next_burst[up] = now + burst[0]
            # Time-based bursts: one starts every N ms on a fixed schedule. A burst that finds the
            # link idle for 5 ms is spent. Arming it lazily on the next datagram dropped the first
            # M datagrams after every idle gap, which is 100% loss for any flow below M per N ms.
            while now >= next_burst[up]: burst_left[up] = burst[1]; burst_at[up] = next_burst[up]; next_burst[up] += burst[0]
            if burst_left[up] > 0 and now - burst_at[up] > 0.005: burst_left[up] = 0
            if burst_left[up] > 0: burst_left[up] -= 1; drop = True
        if loss and not drop and rng.random() < loss: drop = True
        if verbose: print('up' if up else 'down', len(d), d[:6].hex(), 'drop' if drop else '', flush=True)
        if drop: n['dropped'] += 1; continue
        if rate:
            if qbytes + len(d) > qcap: n['taildrop'] += 1; continue
            if not queue: free_at = max(now, free_at) + len(d) * 8 / rate
            queue.append((up, d)); qbytes += len(d)
        else: deliver(up, d)
print('relay', dict(n), flush=True)
