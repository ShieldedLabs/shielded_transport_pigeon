#!/usr/bin/env python3
"""blast_client.py ADDR_HEX32 PORT COUNT SIZE: ask udp_echo to blast COUNT datagrams of SIZE back; measure receive rate."""
import socket, struct, sys, time, select
hx, port, count, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
addr = ':'.join(hx[i:i + 4] for i in range(0, 32, 4))
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
s.connect((addr, port))
s.send(b'B' + b'\0' * 7 + struct.pack('<QQ', count, size) + b'\0' * 8)
got = 0; t_first = t_last = None; seen = set(); t0 = time.monotonic()
while True:
    r, _, _ = select.select([s], [], [], 2.0 if got else 10.0)
    if not r: break
    d = s.recv(65536); now = time.monotonic()
    if d[:1] != b'D': continue
    got += 1; seen.add(struct.unpack_from('<Q', d, 8)[0])
    t_first = t_first or now; t_last = now
dur = (t_last - t_first) if got > 1 else 0
print(f"BLASTRX count={count} size={size} got={got} uniq={len(seen)} dur_s={dur:.3f} pps={got/dur if dur else 0:.0f} Mbps={got*size*8/dur/1e6 if dur else 0:.2f}")
