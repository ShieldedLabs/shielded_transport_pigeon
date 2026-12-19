#!/usr/bin/env python3
"""Linux peer for udp_echo.lbc (night-appport).
udp_echo_client.py ADDR_HEX32 PORT COUNT INTERVAL_MS [BURST] [SIZE]
Sends COUNT probes (in bursts of BURST, bursts INTERVAL_MS apart), prints RTT percentiles and
the board-side RX hand-off latency the echo program wrote into each reply."""
import socket, struct, sys, time, select

def pct(v, p):
    if not v: return float('nan')
    v = sorted(v); return v[min(len(v) - 1, int(p * len(v)))]

def main():
    hx, port, count, interval = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
    burst = int(sys.argv[5]) if len(sys.argv) > 5 else 1
    size = int(sys.argv[6]) if len(sys.argv) > 6 else 64
    addr = ':'.join(hx[i:i + 4] for i in range(0, 32, 4))
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.connect((addr, port))
    inb = []; outb = []; sent = {}; rtt = []; blat = []; bat = []; seq = 0; lost = 0
    pad = b'\0' * max(0, size - 48)
    def drain(until):
        while True:
            t = until - time.monotonic()
            if t <= 0: return
            r, _, _ = select.select([s], [], [], t)
            if not r: return
            d = s.recv(65536); now = time.monotonic_ns()
            if len(d) < 40 or d[0:1] != b'T': continue
            us, b, sq, t0, bt = struct.unpack_from('<QQQQQ', d, 8)
            if sq in sent:
                del sent[sq]; rtt.append((now - t0) / 1e6); blat.append(us / 1000.0); bat.append(b)
                inb.append(bt / 1000.0 - t0 / 1e6); outb.append(now / 1e6 - bt / 1000.0)
    nxt = time.monotonic()
    while seq < count:
        for _ in range(burst):
            if seq >= count: break
            s.send(b'T' + b'\0' * 7 + struct.pack('<QQQQQ', 0, 0, seq, time.monotonic_ns(), 0) + pad)
            sent[seq] = 1; seq += 1
        nxt += interval / 1000.0
        drain(nxt)
    drain(time.monotonic() + 1.0)
    lost = len(sent)
    print(f"N={count} burst={burst} size={size} recv={len(rtt)} lost={lost}")
    for name, v in (('rtt_ms', rtt), ('board_rxlat_ms', blat)):
        if v:
            print(f"{name} min={min(v):.3f} p50={pct(v,.5):.3f} p90={pct(v,.9):.3f} p99={pct(v,.99):.3f} max={max(v):.3f} mean={sum(v)/len(v):.3f}")
    if inb:
        mi = min(inb); mo = min(outb)
        inb2 = [x - mi for x in inb]; outb2 = [x - mo for x in outb]
        for name, v in (('inbound_rel_ms', inb2), ('outbound_rel_ms', outb2)):
            print(f"{name} p50={pct(v,.5):.3f} p90={pct(v,.9):.3f} p99={pct(v,.99):.3f} max={max(v):.3f} mean={sum(v)/len(v):.3f}")
    if bat: print(f"board_batch mean={sum(bat)/len(bat):.2f} max={max(bat)}")

main()
