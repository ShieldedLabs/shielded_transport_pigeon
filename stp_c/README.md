# stp_c — STP in C

> **Post-quantum (PQ) is NOT ready for production use.** The PQ handshake and
> PQ data path (Wirehair V3 profile WHV3K001) are still changing, including on the
> wire, and implementations may stop interoperating between versions. Use Noise IK
> for production.

A C11 implementation of the Shielded Transport Pigeon protocol
(`../PROTOCOL.md`), wire-compatible with the Rust reference in `../stp_rust`:
Noise IK and pqIK3 handshakes, the encrypted datagram format, receipts and
congestion control, Wirehair FEC (the Wirehair V3 codec, profiles WHV3K001
and the PQ profile), segmented messages, the responder endpoint
(`cx_stp_server.h`), roaming with OS network watching and per-association
source pinning, and the J4T6 relay for networks without IPv6.

It is the transport library the Cursus Android and iOS apps link; it builds
as a standalone static library for Linux, macOS and Windows too.

## Layout

    build_stp.sh            builds build/stp-<os>/libcx_stp.a and its headers
    core/include/           public headers: cx_stp.h (client API), cx_stp_server.h
                            (responder), cx_platform.h, cx_base.h, cx_addr.h,
                            cx_netwatch.h, cx_j4t6.h, cx_crypto.h, cx_pq3.h, cx_wirehair.h
    core/stp/               the protocol: handshakes, frames, receipts, congestion,
                            FEC planning, Wirehair (wirehair*.c, wh3*.c), pump, server
    core/crypto/            X25519, Ed25519, ChaCha20-Poly1305, BLAKE2b, BLAKE3,
                            ML-KEM-768, HQC-128, Noise, pqIK3
    core/net/               J4T6 relay client, network watcher
    core/base/, core/platform/  small runtime: threads, channels, clocks, sockets
                            (posix.c for Linux/macOS/Android/iOS, win32.c for Windows)
    core/vendor/            BLAKE3, mlkem-native, HQC reference sources (PROVENANCE)
    tests/                  host test suites, each with a run.sh
    tools/                  standalone test programs and a lossy UDP relay
    PARITY.md               parity record against stp_rust

## Build

    ./build_stp.sh                  # host OS, host cc
    ./build_stp.sh linux test       # also builds and runs the platform tests
    ./build_stp.sh macos            # cross: zig cc -target aarch64-macos
    ./build_stp.sh windows          # cross: x86_64-w64-mingw32-gcc, else zig cc

The compiler is `$CC`, else the host `cc` for the host OS, else `zig cc` with
the matching `-target` (`ZIG=/path/to/zig`); zig ships the mingw-w64 and macOS
libc headers. `MACOS_TARGET=x86_64-macos` selects Intel Macs. Output goes to
`build/stp-<os>/`. Link with:

    Linux:   -lcx_stp -lm -pthread
    macOS:   -lcx_stp
    Windows: -lcx_stp -lws2_32 -liphlpapi -lbcrypt

Android and iOS builds compile the same sources into the app (the Cursus
build scripts); the app shell supplies network-change events there.

## Test

Each suite builds the library sources itself and runs twice: `-O1 -g` with
ASan+UBSan, then `-O2`. Use `CC=gcc` where clang lacks the sanitizer runtimes.

    for t in tests/stp_*/run.sh; do CC=gcc sh "$t" || echo "FAIL $t"; done

Suites that open sockets bind loopback UDP ports from `STP_TEST_PORT`
(defaults in the 41000-41999 range). `tools/build_tools.sh` builds the
standalone test programs (vectors, identity, retirement, rescue fairness,
pqIK3 handshake vectors).

Cross-implementation checks against `../stp_rust` (they need cargo).
`tests/rust_peers.sh` builds the Rust peers in a scratch copy of
`../stp_rust`; `tests/rust_peers.sh dumps` also regenerates the Rust
reference dumps the suites compare against:

- `tests/stp_pq_plan`: the PQ repair-planning grid, bit-identical to a dump
  produced by the Rust test in `rust_pq_dump.rs`;
- `tests/stp_wh3`, `tests/stp_wh3_leaf`: Wirehair V3 against
  `../stp_rust/tests/data/wirehair3` and Rust oracle dumps;
- `tests/stp_pq/interop.sh`: C <-> Rust transfers, both directions, direct
  and through a lossy relay (`RUST_PEER=/tmp/stp_c_rust/target/release/examples/pq_peer`);
- `tests/stp_retire_interop/run.sh` (about 3 minutes): receiver retirement
  against a Rust sender; `tests/stp_server/rust`: responder interop.

`tests/stp_platform/netns_live.sh` (root, network namespaces) exercises the
live network watcher. `tests/stp_j4t6/live.sh` (IPv4 plus native IPv6, no
root) runs STP through the published J4T6 relays.

## J4T6 relay

J4T6 carries IPv6 UDP inside UDP through a relay, so a host without native
IPv6 still reaches IPv6 peers and can be reached at an IPv6 address. Protocol
(revision 1): `lingua_brevis/cōdex_infra/j4t6_protocol.txt`; client:
`core/net/j4t6.c`, `cx_j4t6.h`; STP glue: `core/stp/relay.c`.

- Policy, `cx_stp_config.j4t6_mode`: 0 off, 1 auto (default), 2 always. In
  auto an association to a global IPv6 peer (2000::/3) goes through the relay
  when `cx_route_source` finds no route or only a non-global (ULA,
  link-local) source; loopback, ULA, link-local and IPv4 peers never do. Over
  the relay the TU ceiling is 1232. If the relay is not BOUND within the 30 s
  attempt the connect fails with `CX_STP_R_RELAY_FAILED`.
- Config, `cx_stp_config.j4t6` (NULL = defaults): relay list (default the
  published relays infra-hel2 5.222.88.36:27311 and infra-hil2
  5.78.196.253:24619; IPv6 endpoints [2a01:4f9:c012:91d7::1]:27311 and
  [2a01:4ff:1f0:a2df::1]:24619 may be listed too), `pin` (exactly one relay,
  no failover), token (default 16 fresh random bytes per relay open), per-port
  queue size (default 1024 datagrams).
- Relay choice: PING every relay, bind the first to answer; fail over on 7 s
  of BIND silence (30 s for a keepalive), REFUSED FULL or LOOP; REFUSED
  RESERVED takes a new token. Keepalive BIND every 20-30 s while any port is
  bound. An address change restarts connected relayed associations
  (NETWORK_CHANGED).
- Inbound: one bounded queue per inner UDP port; datagrams for unbound ports
  are dropped at once, a full queue drops only its own.
- Servers: `cx_stp_listen_config.relay` listens on an inner port of the relay
  address (`cx_stp_relay_address`). Each relay gives a token a different
  address, so a server wanting a stable address pins one relay and keeps its
  token with `cx_j4t6_token_load` (wrapped by the platform vault).
- Plain UDP over the relay: `cx_j4t6_open` / `cx_j4t6_bind` /
  `cx_j4t6_send_to` / `cx_j4t6_recv_from` / `cx_j4t6_unbind` /
  `cx_j4t6_close`, serviced from the caller's poll loop (`cx_j4t6_fd`,
  `cx_j4t6_service`, `cx_j4t6_next_deadline`).

## Platforms

Linux, Android (posix.c + app events), macOS and iOS (posix.c, PF_ROUTE
watcher), Windows (win32.c, iphlpapi watcher). x86-64 and AArch64; the
Wirehair kernels and HQC multiply use PCLMUL/PMULL/NEON when present and
portable code otherwise.

## License

MIT, as the rest of this repository. Vendored third-party sources keep their
own licenses (see `core/vendor/PROVENANCE`).
