#!/usr/bin/env python3
"""Correlate a concurrent `ping -D -i 0.05` with fan-out pulses.

Usage: fanout_ping_analyze.py RUN_DIR... (each has run.log with a START line and ping.txt)
       fanout_ping_analyze.py --baseline FILE.ping...
Per run: ping RTT p50/p90/max over the measured windows, ping loss, and the RTT/loss
profile by phase within the pulse window (10 buckets; bucket 0 = first 10% after the pulse).
"""
import re, sys, statistics as st

PING = re.compile(r"^\[(\d+\.\d+)\].*icmp_seq=(\d+).*time=([\d.]+) ms")


def read_ping(path):
    rows = []
    for line in open(path, errors="replace"):
        m = PING.match(line)
        if m:
            t, seq, rtt = float(m.group(1)), int(m.group(2)), float(m.group(3))
            rows.append((t - rtt / 1000.0, seq, rtt))  # send time
    return rows


def pctl(v, p):
    if not v:
        return float("nan")
    v = sorted(v)
    return v[min(len(v) - 1, int(round((len(v) - 1) * p)))]


def baseline(path):
    r = read_ping(path)
    if not r:
        print(f"{path}: no replies")
        return
    seqs = [s for _, s, _ in r]
    sent = max(seqs) - min(seqs) + 1
    rt = [x for _, _, x in r]
    print(f"BASELINE {path}: n={len(r)} loss%={100*(1-len(r)/sent):.1f} p50={pctl(rt,.5):.1f} p90={pctl(rt,.9):.1f} max={max(rt):.1f}")


def run(d, table=False):
    start = None
    for line in open(f"{d}/run.log", errors="replace"):
        if line.startswith("START"):
            f = dict(kv.split("=", 1) for kv in line.split() if "=" in kv)
            start = (int(f["unix_ms"]) / 1000.0, int(f["window_ms"]) / 1000.0, int(f["windows"]))
    if not start:
        print(f"{d}: no START")
        return
    t0, win, nwin = start
    warm = round(5.0 / win)
    r = read_ping(f"{d}/ping.txt")
    if not r:
        print(f"{d}: no ping")
        return
    # Expected send times from seq (0.05 s interval) to find losses by phase.
    first_t, first_seq = r[0][0], r[0][1]
    got = {s: (t, x) for t, s, x in r}
    rtts, lost, total = [], 0, 0
    prof = [[] for _ in range(10)]
    plost = [0] * 10
    ptot = [0] * 10
    for s in range(first_seq, r[-1][1] + 1):
        t = got[s][0] if s in got else first_t + (s - first_seq) * 0.05
        rel = t - t0
        w = int(rel // win)
        if rel < 0 or w < warm or w >= nwin:
            continue
        b = int((rel % win) / win * 10)
        total += 1
        ptot[b] += 1
        if s in got:
            rtts.append(got[s][1])
            prof[b].append(got[s][1])
        else:
            lost += 1
            plost[b] += 1
    med = [pctl(p, .5) for p in prof]
    if table:
        summ = {}
        for line in open(f"{d}/run.log", errors="replace"):
            if line.startswith("SUMMARY"):
                summ = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)
        g = lambda k: summ.get(k, "-")
        print(f"| {'/'.join(d.rstrip('/').split('/')[-2:])} | {pctl(rtts,.5):.0f} | {med[0]:.0f} / {min(med):.0f} | {100*lost/max(1,total):.1f} | "
              f"{g('msg_loss%')} | {float(g('echo_p50_ms')):.0f}/{float(g('echo_p99_ms')):.0f}/{float(g('echo_max_ms')):.0f} | "
              f"{g('conns_event/win')} ({g('conns_event_max')}) | {g('lost_pkts')} | {g('spurious')} | {g('dup')} | {g('local_send_drops')} |")
        return
    p90 = [pctl(p, .9) for p in prof]
    lossb = [100.0 * plost[i] / max(1, ptot[i]) for i in range(10)]
    print(f"PING {d}: n={total} loss%={100*lost/max(1,total):.1f} p50={pctl(rtts,.5):.1f} p90={pctl(rtts,.9):.1f} max={max(rtts) if rtts else 0:.1f} ms")
    print("   phase median ms: " + " ".join(f"{x:6.1f}" for x in med))
    print("   phase p90 ms:    " + " ".join(f"{x:6.1f}" for x in p90))
    print("   phase loss %:    " + " ".join(f"{x:6.1f}" for x in lossb))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "--table":
        print("| run | ping p50 ms | ping median phase0 / quietest phase ms | ping loss % | msg loss % | echo p50/p99/max ms | conns w/ cc event per win (max) | lost pkts | spurious | dup | local drops |")
        print("|---|---|---|---|---|---|---|---|---|---|---|")
        for d in a[1:]:
            run(d, True)
    elif a and a[0] == "--baseline":
        for p in a[1:]:
            baseline(p)
    else:
        for d in a:
            run(d)
