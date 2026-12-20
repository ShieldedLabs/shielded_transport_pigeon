# stp_eight

> **Post-quantum (PQ) is NOT ready for production use.** The PQ handshake and
> PQ data path (Wirehair V3 profile WHV3K001) are still changing, including on the
> wire, and implementations may stop interoperating between versions. Use Noise IK
> for production.

Shielded Transport Pigeon in the Eight language: a native port (no Rust or C
runtime) of the protocol whose reference implementation is `../stp_rust`.
Noise IK (X25519, ChaCha20-Poly1305, BLAKE2b) and the post-quantum pqIK3
handshake (ML-KEM-768, HQC-128, SHA-3/SHAKE, BLAKE3), Wirehair FEC, the pump,
congestion control and the endpoint/association API.

Its history is in the_browser (`vendor/stp8`), where it was developed; this
directory is now its canonical home. See `UPSTREAM` for what it was ported from,
`NOTICE.md` for attribution, `PARITY.md` for the rule-by-rule state against
`stp_rust`.

## Layout

- `stp/package.8`: the public API (`stp_context_init`, `stp_try_listen`,
  `stp_try_connect`, `stp_send_message`, `stp_next_event`, the pump calls).
- `stp/crypto`, `stp/fec`, `stp/wirehair`, `stp/send`, `stp/receive`,
  `stp/pump`, `stp/platform`, `stp/linux`: the implementation.
- `stp/j4t6`: the J4T6 relay client (`j4t6.8`), its token file
  (`settings.8`) and STP's relay path choice (`path.8`); see J4T6 below.
- `tests/`: unit tests, test peers and interop scripts; `tests/vectors` and
  `reference/` hold fixtures generated from the Rust reference.

## Toolchain

The Eight compiler is not included here. The supported compiler is
`8_compiler` release 2026.12.16.d, from the `code/8_compiler` page of Judah's
wiki: `8_compiler/8.exe` with its `base/` standard library beside it. This
tree is built and tested with that release. (It also builds with 8c
`4e4b5ca9`, the_browser `670d29d:toolchain`; the older 8c `0d0db49f`, `8.com`,
does not compile it.) The code imports only the
standard library packages `format`, `os` and (tests) `process`.

Build any test or peer from the repository root:

    8.exe stp_eight/tests/stp_echo_peer.8 -out stp_eight/build/stp_echo_peer

`8.exe` is an actually portable executable: run it as `sh 8.exe ...` where the
kernel does not exec it directly. `tests/build.sh` builds every test and peer
into `stp_eight/build/` (set `EIGHT` to the compiler).

## Tests

    EIGHT=/path/to/8.exe sh stp_eight/tests/build.sh
    sh stp_eight/tests/run_unit.sh

Unit tests (`run_unit.sh`) cover the crypto and pqIK3 vectors, Wirehair,
ACK capacity, the pool window, minimum TU, retire-for-room, rescue fairness,
the association race, the transfer tail and the J4T6 relay client and policy. They print `ok`/`PASS` and exit 0.

`stp_eight/build/socket_nofrag_test` (Linux, not in `run_unit.sh` because it
needs a real route) checks that both UDP socket paths set
IP/IPV6_MTU_DISCOVER = PROBE, and that a 9216-byte datagram on the real route
fails with EMSGSIZE instead of leaving as IP fragments (sendto, the cmsg sendmsg
paths, IPv6 and IPv4-mapped). It sends two 64-byte datagrams per family to
2001:db8::1 / 192.0.2.1 port 9 and reports SKIP for a family without a route.

Interop with Rust: `tests/rust_peer` is a small Rust program built against
`../stp_rust` with the same command line as `tests/stp_echo_peer.8`.

    CARGO_TARGET_DIR=stp_eight/build/rust_peer cargo build --release \
        --manifest-path stp_eight/tests/rust_peer/Cargo.toml
    sh stp_eight/tests/interop.sh SERVER CLIENT 100,100000,34000000 [LOSS]

SERVER and CLIENT are either `stp_eight/build/stp_echo_peer` or
`stp_eight/build/rust_peer/release/stp_eight_rust_peer`; `STP_PQ=1` selects
pqIK3, a LOSS fraction routes through `tests/lossy_relay.py`. Ports default to
43000-43999. `tests/interop_matrix.sh` runs the whole matrix of
`PARITY.md`.

Other peers: `stp_peer.8` (Rust v7 `stp175_peer` command line, pq and
migration options), `stp_srvbench.8`, `stp_many.8`, `stp_fan_peer.8`,
`stp_listen.8`.

## J4T6 relay

J4T6 (spec: lingua_brevis `cōdex_infra/j4t6_protocol.txt`, revision 1)
gives a host without native IPv6 a global IPv6 address at a relay: whole
IPv6/UDP packets travel inside UDP over IPv4 between the host and the relay,
keyed by a 16-byte token. One token gets one address per relay; the relay keeps
the binding 300 s after the last packet, so the client re-BINDs every 20-30 s.
Published relays: infra-hel2 `5.222.88.36:27311` and infra-hil2
`5.78.196.253:24619` (also `[2a01:4f9:c012:91d7::1]:27311`,
`[2a01:4ff:1f0:a2df::1]:24619`).

STP uses it natively on the coarse tier (`stp_context_init` with its own
socket), with stp_c's policy (`cx_stp.h` `j4t6_mode`):

- `j4t6_mode`: `STP_J4T6_OFF` (0), `STP_J4T6_AUTO` (1, set by
  `stp_context_config_default`): a peer is relayed when the host has no route
  to it or only a non-global source; `STP_J4T6_ALWAYS` (2). Only global IPv6
  peers (2000::/3) are ever relayed, never loopback, ULA, link-local or IPv4.
- The relay opens lazily at the first relayed datagram (held briefly until the
  BIND answer). An association that arrived through the relay keeps the relay
  address as its local address, so it answers through the relay in any mode.
- Over the relay the TU ceiling is 1232 (`STP_J4T6_TU`): the frame pump's
  `route_ceiling` hook caps the connection (`stp_connection_route_ceiling`).
- `j4t6_relays`/`j4t6_nrelays`: the relay list (0 = the published two; the
  client picks by PONG RTT, fails over after 7 s of silence, FULL or LOOP).
  `j4t6_pin` (or `stp_j4t6_config_pin_published(c, 0|1)`): exactly one relay,
  no failover, for a server whose address must not change (each relay gives a
  different address).
- `j4t6_token`: a persistent token (keep it with `stp_j4t6_token_open`, a
  locked 0600 file, default `$HOME/.stp-j4t6.token`); zero = random each time.
  `j4t6_listen`: bind at the relay at init and keep the binding, so the server
  is reachable at `[stp_j4t6_address]:stp_local_port`.
- Plain UDP without STP: `stp_j4t6_udp_open/bind/send_to/recv_from/service/
  deadline/socket/address/close_port/close` on a `Stp_J4t6_Client`.

The fine tier (`stp_context_init_datagrams`) does not relay: the application
owns the datagrams (it can carry them through a `Stp_J4t6_Client` itself).
Tests: `j4t6_test` (packets, checksums, queues, BOUND/REFUSED, token file),
`j4t6_path_test` (policy, configuration, routing); live: `stp_j4t6_peer.8`
and `tests/j4t6_live.sh`.

## Platforms

The library runs on Linux (`stp/linux`, raw syscalls and its own UDP socket
code). `stp/platform` is the OS boundary. The browser's glue
(`src/net/stp.8` in the_browser, not part of this repository) drives stp_eight
through its own OS UDP layer on Linux, macOS and Windows. Cross builds for those
targets: see `PARITY.md`.

## License

MIT, see `LICENSE`; Wirehair is BSD-3-Clause (`stp/wirehair/license`).
