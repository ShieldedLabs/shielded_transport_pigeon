#!/usr/bin/env python3
"""UDP relay with random loss for the pqIK3 interop runs (interop.sh).

    loss_relay.py LISTEN_PORT TARGET_PORT LOSS [SECONDS [MAXLEN]]

Listens on [::1]:LISTEN_PORT, forwards to [::1]:TARGET_PORT, one upstream
socket per client address, and drops each datagram in either direction with
probability LOSS (0.05 = 5 %). Random independent loss, labelled as such.
With MAXLEN, datagrams longer than MAXLEN bytes are dropped too (a path MTU).
Prints the counts when it exits.
"""
import random
import selectors
import socket
import sys
import time


def main():
    lport, tport, loss = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
    secs = float(sys.argv[4]) if len(sys.argv) > 4 else 120.0
    maxlen = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    big = 0
    target = ("::1", tport)
    front = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    front.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    front.bind(("::1", lport))
    sel = selectors.DefaultSelector()
    sel.register(front, selectors.EVENT_READ, None)
    up = {}
    fwd = drop = 0
    end = time.time() + secs
    print(f"RELAY [::1]:{lport} -> [::1]:{tport} loss {loss}", flush=True)
    while time.time() < end:
        for key, _ in sel.select(0.2):
            s = key.fileobj
            try:
                data, src = s.recvfrom(65536)
            except OSError:
                continue
            if key.data is None:
                u = up.get(src[:2])
                if u is None:
                    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
                    u.bind(("::1", 0))
                    up[src[:2]] = u
                    sel.register(u, selectors.EVENT_READ, src[:2])
                dst, out = target, u
            else:
                dst, out = key.data, front
            if maxlen and len(data) > maxlen:
                big += 1
                continue
            if random.random() < loss:
                drop += 1
                continue
            fwd += 1
            try:
                out.sendto(data, dst)
            except OSError:
                pass
    print(f"RELAY DONE forwarded {fwd} dropped {drop} too long {big}", flush=True)


if __name__ == "__main__":
    main()
