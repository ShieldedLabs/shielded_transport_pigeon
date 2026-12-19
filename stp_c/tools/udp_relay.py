#!/usr/bin/env python3
"""Host-side UDP relay: listen on an IPv4 port, forward datagrams to an
IPv6 (or IPv4) host:port and send replies back to the right client.

Each client source address gets its own upstream socket, so the server sees
distinct flows. Idle mappings expire after --idle seconds.

The emulator reaches the host's 127.0.0.1 as 10.0.2.2, so:
    tools/udp_relay.py --listen 127.0.0.1:7443 \
        --target '[2a0a:3840:8078:140:0:2d8e:8cd1:1337]:7443'
and the app connects to 10.0.2.2:7443.
"""
import argparse
import selectors
import socket
import sys
import time


def parse_hostport(s):
    if s.startswith('['):
        host, _, port = s[1:].partition(']:')
    else:
        host, _, port = s.rpartition(':')
    if not host or not port:
        raise argparse.ArgumentTypeError('expected HOST:PORT or [V6]:PORT')
    return host, int(port)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--listen', type=parse_hostport, default=('127.0.0.1', 7443),
                    help='IPv4 HOST:PORT to listen on (default 127.0.0.1:7443)')
    ap.add_argument('--target', type=parse_hostport, required=True,
                    help='upstream HOST:PORT, IPv6 as [addr]:port')
    ap.add_argument('--idle', type=float, default=120.0,
                    help='seconds before an idle client mapping is dropped')
    ap.add_argument('-v', '--verbose', action='store_true')
    a = ap.parse_args()

    ai = socket.getaddrinfo(a.target[0], a.target[1], 0, socket.SOCK_DGRAM)[0]
    up_family, up_addr = ai[0], ai[4]

    lsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    lsock.bind(a.listen)
    lsock.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(lsock, selectors.EVENT_READ, None)
    clients = {}  # client addr -> [upstream socket, last activity]
    print(f'udp_relay: {lsock.getsockname()[0]}:{lsock.getsockname()[1]} -> {up_addr}',
          flush=True)

    while True:
        for key, _ in sel.select(timeout=5.0):
            if key.data is None:
                while True:
                    try:
                        data, src = lsock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    ent = clients.get(src)
                    if ent is None:
                        us = socket.socket(up_family, socket.SOCK_DGRAM)
                        us.connect(up_addr)
                        us.setblocking(False)
                        sel.register(us, selectors.EVENT_READ, src)
                        ent = clients[src] = [us, 0.0]
                        if a.verbose:
                            print(f'new client {src} via {us.getsockname()}', flush=True)
                    ent[1] = time.monotonic()
                    try:
                        ent[0].send(data)
                    except OSError as e:
                        print(f'send upstream for {src}: {e}', file=sys.stderr, flush=True)
            else:
                src = key.data
                ent = clients.get(src)
                while ent is not None:
                    try:
                        data = ent[0].recv(65535)
                    except BlockingIOError:
                        break
                    except OSError as e:  # e.g. ICMP port unreachable
                        if a.verbose:
                            print(f'upstream for {src}: {e}', flush=True)
                        break
                    ent[1] = time.monotonic()
                    lsock.sendto(data, src)
        now = time.monotonic()
        for src, (us, last) in list(clients.items()):
            if now - last > a.idle:
                sel.unregister(us)
                us.close()
                del clients[src]
                if a.verbose:
                    print(f'expired client {src}', flush=True)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass
