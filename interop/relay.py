#!/usr/bin/env python3
"""lossy_relay.py FRONT CLIENT BACK SERVER [opts]: UDP relay on ::1 for STP interop (learns the client address from what it sends).
Client talks to [::1]:FRONT (relay forwards to SERVER from BACK); the server talks to
[::1]:BACK (relay forwards to CLIENT from FRONT).
--loss P        drop fraction P of non-handshake datagrams (seeded)
--delay MS      one-way delay
--rate BPS      bytes/s bottleneck per direction (queue up to --queue bytes, tail drop)
--stall A:D[:hold|drop]  from A s after the first data datagram, for D s: hold (queue and
                release at the end, like a stalled uplink) or drop everything. Repeatable.
--dir both|c2s|s2c   which direction loss/stall apply to (default both)
--drop-size B[:N]  drop the first N (default 1) datagrams of exactly B bytes per applying
                direction, e.g. --drop-size 1204 loses the first startup TU trial
--drop-nth DIR:FIRST:COUNT[:EVERY]  targeted drop in DIR (c2s|s2c) of data datagrams (>= 1000 B),
                counted from 1: of those numbered FIRST, FIRST+EVERY, ... (EVERY default 1), drop
                COUNT. E.g. s2c:24300:200:2 drops every other one of 400 near a 34 MB tail.
                Repeatable; independent of --dir
--drop-above B  drop every data datagram of B bytes or more in the applying directions (a
                size black hole, e.g. --drop-above 1204)
--log FILE      one line per datagram: seconds since the first data datagram, direction, bytes, verdict
Prints a summary on SIGTERM or after --seconds."""
import argparse, heapq, random, select, signal, socket, sys, time
ap = argparse.ArgumentParser()
for n in ("front", "client", "back", "server"): ap.add_argument(n, type=int)
ap.add_argument("--loss", type=float, default=0.0)
ap.add_argument("--delay", type=float, default=0.0)
ap.add_argument("--rate", type=float, default=0.0)
ap.add_argument("--queue", type=int, default=262144)
ap.add_argument("--stall", action="append", default=[])
ap.add_argument("--dir", default="both")
ap.add_argument("--seed", type=int, default=7)
ap.add_argument("--seconds", type=float, default=300)
ap.add_argument("--log", default="")
ap.add_argument("--drop-size", action="append", default=[])
ap.add_argument("--drop-nth", action="append", default=[])
ap.add_argument("--drop-above", type=int, default=0)
a = ap.parse_args()
rng = random.Random(a.seed)
log = open(a.log, "w") if a.log else None
dropsize = {}
for spec in a.drop_size:
    b, _, cnt = spec.partition(":")
    for d in ("c2s", "s2c"):
        if a.dir in ("both", d): dropsize[(d, int(b))] = int(cnt or 1)
dropnth = []
for spec in a.drop_nth:
    p = spec.split(":"); dropnth.append((p[0], int(p[1]), int(p[2]), int(p[3]) if len(p) > 3 else 1))
bigcount = {"c2s": 0, "s2c": 0}
caddr = ("::1", a.client)
front = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); front.bind(("::1", a.front))
back = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); back.bind(("::1", a.back))
# Large kernel buffers, as the peers set: a burst must not overflow the relay's own socket, which
# would be loss nobody configured (and that the relay cannot count).
for sk in (front, back):
    for force, plain in ((33, socket.SO_RCVBUF), (32, socket.SO_SNDBUF)):
        try: sk.setsockopt(socket.SOL_SOCKET, force, 16 << 20)
        except OSError: sk.setsockopt(socket.SOL_SOCKET, plain, 16 << 20)
stalls = []
for s in a.stall:
    p = s.split(":"); stalls.append((float(p[0]), float(p[1]), p[2] if len(p) > 2 else "hold"))
HANDSHAKE = (257, 359)
stat = {"c2s": [0, 0, 0], "s2c": [0, 0, 0]}  # passed, dropped, held
t0 = None; heap = []; seq = 0; busy = {"c2s": 0.0, "s2c": 0.0}; qbytes = {"c2s": 0, "s2c": 0}
def report(*_):
    if log: log.close()
    print("RELAY", stat, flush=True); sys.exit(0)
signal.signal(signal.SIGTERM, report); signal.signal(signal.SIGINT, report)
end = time.time() + a.seconds
while time.time() < end:
    now = time.time()
    while heap and heap[0][0] <= now:
        _, _, d, data = heapq.heappop(heap); qbytes[d] -= len(data)
        try:
            if d == "c2s": back.sendto(data, ("::1", a.server))
            else: front.sendto(data, caddr)
        except OSError: pass        # EPERM/ECONNREFUSED on loopback: a lost datagram
    to = 0.2 if not heap else max(0.0, min(0.2, heap[0][0] - now))
    r, _, _ = select.select([front, back], [], [], to)
    now = time.time()
    for s in r:
        try: data, src = s.recvfrom(65535)
        except OSError: continue
        if s is front: caddr = src[:2]
        d = "c2s" if s is front else "s2c"
        n = len(data); hs = n in HANDSHAKE
        applies = a.dir in ("both", d)
        if not hs and t0 is None: t0 = now
        at = now + a.delay / 1000.0
        if log: log.write("%.6f %s %d " % (now - (t0 or now), d, n))
        if not hs and n >= 1000:
            bigcount[d] += 1; k = bigcount[d]; hit = False
            for (dd, first, count, every) in dropnth:
                if dd == d and k >= first and (k - first) % every == 0 and (k - first) // every < count: hit = True
            if hit:
                stat[d][1] += 1
                if log: log.write("drop\n")
                continue
        if not hs and applies:
            if a.drop_above and n >= a.drop_above:
                stat[d][1] += 1
                if log: log.write("drop\n")
                continue
            if dropsize.get((d, n), 0) > 0:
                dropsize[(d, n)] -= 1; stat[d][1] += 1
                if log: log.write("drop\n")
                continue
            if a.loss > 0 and rng.random() < a.loss:
                stat[d][1] += 1
                if log: log.write("drop\n")
                continue
            el = now - t0; drop = False
            for (sa, sd, mode) in stalls:
                if sa <= el < sa + sd:
                    if mode == "drop": drop = True
                    else: at = max(at, t0 + sa + sd); stat[d][2] += 1
            if drop:
                stat[d][1] += 1
                if log: log.write("drop\n")
                continue
        if a.rate > 0 and not hs:
            if qbytes[d] + n > a.queue:
                stat[d][1] += 1
                if log: log.write("drop\n")
                continue
            busy[d] = max(busy[d], at) + n / a.rate; at = busy[d]
        if log: log.write("pass\n")
        stat[d][0] += 1; seq += 1; qbytes[d] += n
        heapq.heappush(heap, (at, seq, d, data))
report()
