# Cross-implementation interop matrix

`matrix.sh` builds one echo peer per STP implementation (Rust `stp_rust`, C `stp_c`,
Brevis `stp_brevis`, Eight `stp_eight`) and runs all 16 client → server pairings for
Noise IK and pqIK3 (WHV3K001), over four paths, sending one message of every size
(default 100 B, 10 kB, 1 MB, 10 MB, 34 MB) per run. The client compares every echo
byte for byte and prints its FNV-1a 64 hash; the script checks each hash against the
Rust reference. It ends with a PASS/FAIL grid (rows client, columns server, seconds per
run) and exits 1 on any FAIL.

    EIGHT=/path/to/8_compiler/8.exe interop/matrix.sh

Requirements: cargo, gcc, clb (every compile passes `--ai`), the Eight compiler,
python3, `ss`. UDP ports 63000-63999. A full run is 128 runs; `PAR` runs go at once
(default 2). Select a subset with `IMPLS`, `PROTOS`, `PATHS`, `SIZES`; `BUILD=0` reuses
the peers in `$OUT/bin`. Logs: `$OUT/runs/<proto>_<path>_<client>_to_<server>/`
(`client.log`, `server.log`, `relay.log`, `result`). See the header of `matrix.sh`.

## Paths

| path       | relay.py options                 |
|------------|----------------------------------|
| `direct`   | none: client → server on `::1`   |
| `delay`    | `--delay 10` (20 ms RTT)         |
| `drop1204` | `--drop-size 1204`: the first 1204-byte datagram in each direction (the first startup TU trial) |
| `blackout` | `--delay 10 --stall 1:1.5:drop`: 1.5 s of total loss both ways, 1 s into the data |

No random independent loss: PROTOCOL.md forbids it in tests. `relay.py` is a copy of
`stp_eight/tests/lossy_relay.py`.

## Common peer interface

    PEER s MYPORT PEERPORT COUNT [DRAIN_MS]      listen on MYPORT, echo COUNT messages,
                                                 linger DRAIN_MS (matrix.sh: until stopped), print PASS
    PEER c MYPORT PEERPORT SIZE[,SIZE...] [DELAY_MS]
                                                 connect to [::1]:PEERPORT, send each
                                                 message, wait for its echo, print
                                                 "ok message I bytes N round trip T ms fnv H"
                                                 per message, then PASS

- `STP_PQ=1` selects pqIK3; the Brevis peer has no environment and takes modes `sp` / `cp`.
- Server address other than `::1` (as under `stp_sim`): Rust and C clients read `$PEER_IP`;
  the Brevis client takes it as a 6th argument after DELAY_MS; the Eight peer takes bind and
  server addresses as its 6th and 7th arguments.
- Keys: a 32-byte secret, byte i = i + base (server 101, client 1). Noise IK uses it as
  the X25519 private key. pqIK3 expands it with ChaCha20 (key = secret, nonce 0,
  blocks 0 and 1) to the 128-byte identity seed, as Rust
  `new_keypair_from_connect_magic1_with_seed` and Brevis `stp_pq_identity_init` do; the
  address key is the identity id.
- Application id: Cursus `0xD6647F915C394A7C` only.
- Message i of n bytes: byte j = (j·31 + i·7 + (j >> 11)) & 255.
- Clients do no application-level resend, except that the C client resends a message the
  C core reports dropped (`CX_STP_EV_SENT` with `delivered=false`, the C API's contract).
  pqIK3 clients retry a connect that failed (a lost KeyFetch is the application's to retry).

| peer | source | built with |
|------|--------|------------|
| Rust   | `rust_peer/` (from `stp_eight/tests/rust_peer`) | cargo |
| C      | `c_echo_peer.c` | gcc, against `stp_c/core` |
| Brevis | `brevis_echo_peer.lbc` | `clb ... -r --ai --target_linux_nolibc` |
| Eight  | `eight_echo_peer.8` (from `stp_eight/tests/stp_echo_peer.8`) | `sh 8.exe` |

`rust_peer h SIZES` prints the reference hashes.

## Performance gate: `perf.sh`

The matrix above checks correctness at small bandwidth-delay products, so a port that
caps its send window far below Rust's still passes it. `perf.sh` measures throughput and
fails any pairing that is slower than Rust -> Rust on the same path.

```sh
EIGHT=/path/to/8.exe CARGO_TARGET_DIR=/tmp/stp-rt interop/perf.sh       # as root
PROTOS=ik PATHS="rtt200" RUNS=3 SLOWER_PCT=15 interop/perf.sh           # a subset
OUT=/tmp/stp_perf SUMMARY_ONLY=1 interop/perf.sh                        # re-print the grid
```

- **Paths.** tc in a private network namespace: both peers run on that namespace's
  loopback (`::1`, MTU 1500) whose root qdisc is `netem`, so every datagram is delayed in
  the kernel, with no userspace relay. `rtt100`, `rtt200` and `rtt400` add 50, 100 and
  200 ms each way and no bottleneck: the window binds. `bottleneck` is 40 ms RTT into a
  200 Mbit/s `tbf` with a 1 MB tail-drop queue (one BDP). `startup` is 20 ms RTT.
  Namespaces are named `stpperf_<pid>_<path>` and removed on exit. Needs root, `ip`, `tc`
  and the `sch_netem` and `sch_tbf` modules.
- **Load.** Each run sends `SIZES` as consecutive echoed messages: by default 4 x 32 MiB
  (128 MiB each way; 2 x 32 MiB on `bottleneck`). Brevis's peer accepts at most 40 MB a
  message. Ports `PORT_BASE` and `PORT_BASE+1` (default 64000), inside the namespace.
- **Metrics.** Total = the sum of the client's per-message round trips (startup
  included); steady = the same without message 0. Mbit/s = echoed payload both ways over
  total. `inf` = the most packets ever held in the netem delay line (sampled every 20
  ms): packets in flight on the path, both directions, data and ACKs, so it works for
  every peer without instrumentation.
- **Gate.** `RUNS` (3) runs per cell, interleaved so host drift hits every pairing alike;
  medians are compared with Rust -> Rust on the same protocol and path. A pairing FAILs
  when its median total or steady time is more than `SLOWER_PCT` (15) percent above
  Rust's, or when any of its runs fails functionally. The script then prints a `PERF GATE
  FAILED` banner listing every failure and exits 1. Logs:
  `$OUT/runs/<proto>_<path>_<client>_to_<server>/<run>/`.
- **Why not `relay.py`.** Measured Rust -> Rust through `relay.py` with no delay, Rust's
  congestion control settled at about 57k datagrams/s, the relay's own ceiling: below
  what a high-BDP path needs (Rust alone reaches about 46k packets/s of 1452-byte
  datagrams at 100 ms RTT here, and must be able to go faster without the relay being the
  limit). The relay is also on the host loopback (MTU 65536), where STP uses larger
  datagrams, so packet-count windows bind later than on a real 1500-byte path.
- **Limits of the measurement.** Rust's own window is only filled once it leaves startup;
  at 128 MiB per run Rust -> Rust holds a few thousand packets in flight, so a cap well
  above that (C's 8192-entry sent ring) is not yet visible in time, only in `inf`. Raise
  `SIZES` or use `rtt400` to probe larger windows; `capacity_check` covers them statically.

## Capacity check: `capacity_check`

`interop/capacity_check` lists every fixed-size ring, window, table and default in Rust
that bounds data in flight, receive tracking, ACK ranges, id windows, message slots or
queue depths, extracts the equivalent value from C, Brevis and Eight, and exits 1 when
any is smaller than Rust's (or when a mapping no longer matches its source, so a moved
limit cannot silently drop out). The mapping is hand-maintained in
`interop/capacity_map.txt` (one regex per side, format in the file's header);
`interop/capacity_check --write` regenerates the table with file:line on all four sides
in [`CAPACITY.md`](CAPACITY.md). Fixed limits where Rust has none are listed for review
but do not fail. Add a row whenever a port gains a fixed-size structure on the data path.

```sh
interop/capacity_check            # table and verdict; exit 1 on SMALLER or STALE
interop/capacity_check --write    # also rewrite interop/CAPACITY.md
```
