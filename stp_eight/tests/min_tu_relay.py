#!/usr/bin/env python3
"""UDP relay for STP min-TU checks: client -> [::1]:LISTEN -> relay -> [--host]:SERVER
(--host defaults to ::1; give a remote IPv6 address to front a remote server).

After the handshake (datagrams of the handshake sizes 257 and 359 always pass) it
forwards only datagrams of at most --max bytes (default 175, the minimum TU) and
drops a seeded --loss fraction of those. Prints "RELAY port" at start and a size
histogram per direction on SIGTERM/SIGINT or after --seconds.
"""
import argparse, random, select, signal, socket, sys, time
from collections import Counter

ap = argparse.ArgumentParser()
ap.add_argument("server", type=int)
ap.add_argument("--host", default="::1")
ap.add_argument("--s2c-max", type=int, default=0, help="size limit server -> client (default: --max)")
ap.add_argument("--max", type=int, default=175)
ap.add_argument("--loss", type=float, default=0.0)
ap.add_argument("--seed", type=int, default=175)
ap.add_argument("--seconds", type=float, default=120)
a = ap.parse_args()
rng = random.Random(a.seed)
front = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); front.bind(("::1", 0))
back = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); back.bind(("::1" if a.host == "::1" else "::", 0))
print("RELAY", front.getsockname()[1], flush=True)
client = None
seen = {"c2s": Counter(), "s2c": Counter()}
dropped = {"c2s": Counter(), "s2c": Counter()}
HANDSHAKE = (257, 359)

def report(*_):
    for d in ("c2s", "s2c"):
        print(d, "passed", dict(sorted(seen[d].items())), "dropped", dict(sorted(dropped[d].items())), flush=True)
    sys.exit(0)

signal.signal(signal.SIGTERM, report); signal.signal(signal.SIGINT, report)
end = time.time() + a.seconds
while time.time() < end:
    r, _, _ = select.select([front, back], [], [], 0.2)
    for s in r:
        data, addr = s.recvfrom(65535)
        d = "c2s" if s is front else "s2c"
        if s is front: client = addr
        n = len(data)
        ok = n in HANDSHAKE or n <= (a.s2c_max if (a.s2c_max and s is back) else a.max)
        if ok and n not in HANDSHAKE and a.loss > 0 and rng.random() < a.loss: ok = False
        if not ok: dropped[d][n] += 1; continue
        seen[d][n] += 1
        if s is front: back.sendto(data, (a.host, a.server))
        elif client: front.sendto(data, client)
report()
