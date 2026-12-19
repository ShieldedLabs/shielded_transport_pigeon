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
