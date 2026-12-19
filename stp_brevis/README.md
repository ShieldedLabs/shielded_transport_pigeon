# stp_brevis — Shielded Transport Pigeon in Lingua Brevis

> **Post-quantum (PQ) is NOT ready for production use.** The PQ handshake and
> PQ data path (Wirehair V3 profile WHV3K001) are still changing, including on the
> wire, and implementations may stop interoperating between versions. Use Noise IK
> for production.

A Lingua Brevis implementation of STP (Noise IK and pqIK3), wire-compatible with
the Rust reference in [`../stp_rust`](../stp_rust). It is Brevis source, not a
wrapper around the Rust library. It runs on Linux (its own UDP socket, or
socketless) and on Serenum (socketless; the application moves datagrams through
its own NET V2 UDP port). Parity status against stp_rust is in
[`PARITY.md`](PARITY.md); the design notes are in
[`transport_stp/readme.md`](transport_stp/readme.md).

## Layout

- `transport_stp/` — the implementation. `transport_stp.lbc` is the public API
  (usage at the top of that file); `fec/`, `pump/`, `send/`, `receive/`,
  `linux/`, `serenum/` and `wirehair/` (the Wirehair FEC port; BSD-3-Clause,
  see `wirehair/license` and `notice.md`) are its parts; `bench/` holds the
  tests, interop drivers and benchmarks.
- `fulcra/` — the library files the implementation includes through
  `#invocā "../fulcra/X.lbc"`, and only those (the include closure). They are
  copied from the Lingua Brevis tree so this directory builds on its own:
  - general Brevis libraries (not STP code): `blake2b`, `blake3`,
    `chacha20_poly1305`, `x25519`, `x25519_incremental`, `keccak`, `sha2_family`,
    `ml_kem`, `hqc`, `clear_convert`, `cli_fs`, `print`, `strings`, `time`,
    `trap_report`, `unix_platform`, `ip_info`, and the Serenum platform layer
    `serenum_platform`, `serenum_port_v2`, `serenum_syscalls`, `serenum_udp`,
    `serenum_udp_frame`;
  - STP-specific (written for this transport): `stp_atomic`, `stp_wait`,
    `stp_ring_native`, `stp_linux_native`, `stp_udp_packet`, and the amd64
    kernels `stp_chacha20_amd64`, `stp_poly1305_amd64`, `stp_gf256_amd64`,
    `stp_siphash24_amd64`.

No toolchain is included. You need the Brevis compiler `clb`.

## Building

`clb` takes the source root (this directory, with a trailing slash), the entry
file and the output. Always pass `--ai` (the cost-policy checks):

    cd stp_brevis
    clb "$PWD/" "$PWD/transport_stp/bench/api_datagram_test.lbc" /tmp/api_datagram_test -r --ai --target_linux_nolibc

or use the wrapper, which always passes `--ai` and checks that the build really
wrote the output:

    ./build.sh transport_stp/bench/api_datagram_test.lbc /tmp/api_datagram_test           # Linux
    ./build.sh transport_stp/bench/api_serenum_example.lbc /tmp/api_serenum_example serenum # Serenum ISA2
    ./build.sh ENTRY OUT serenum_isa1                                                      # Serenum D1 userspace

Targets: `--target_linux_nolibc` (Linux x86-64, no libc) and
`--target_serenum_isa2` / `--target_serenum_isa1` (Serenum). A Linux program
selects the Linux backend with
`#invocā "transport_stp.lbc" optiōnibus { TARGET_OS_LINUX_INSTEAD_OF_SERENUM_DEFAULT; }`;
without that option the API is the socketless Serenum one.

## Tests

    ./run_tests.sh [OUTDIR] [TEST...]

builds and runs the socketless and Linux tests in `transport_stp/bench`
(`api_datagram_test`, `api_listen_test`, `pq_api_test`, `pool_window_test`,
`pq3_vectors_test`, `retire_room_test`, …; each file's header says what it
checks). The Linux tests use loopback UDP ports 42100–42499.
`api_two_identities_test` is a record of behaviour that fails by design (see its
header) and is not in the default list.

Interop with the Rust reference (both directions):

    (cd transport_stp/bench/rust_peer && cargo build --release)       # brevis_peer, depends on ../stp_rust
    ./build.sh transport_stp/bench/api_rust_interop.lbc /tmp/api_rust_interop
    rust_peer/target/release/brevis_peer s 42601 6 &                  # Rust server
    /tmp/api_rust_interop c 42602 42601 6 - 100,1000000,34000000      # Brevis client, sizes list
    # and the reverse: /tmp/api_rust_interop s PORT N; brevis_peer c MYPORT PORT SIZES

    (cd ../stp_rust && cargo build --release --example hs_interop)
    ./build.sh transport_stp/bench/pq_rust_interop.lbc /tmp/pq_rust_interop
    transport_stp/bench/pq_rust_interop.sh ../stp_rust/target/release/examples/hs_interop /tmp/pq_rust_interop
    transport_stp/bench/pq_geometry.sh /tmp/pq_rust_interop          # PQ startup geometry hold, Brevis-Brevis

`transport_stp/bench/udp_loss_relay.py` puts outages, loss pockets, bursts or a
bottleneck between the peers.

## License

MIT (see `transport_stp/license`); the Wirehair port keeps its BSD-3-Clause
license (`transport_stp/wirehair/license`).
