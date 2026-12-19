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
the association race and the transfer tail. They print `ok`/`PASS` and exit 0.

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

## Platforms

The library runs on Linux (`stp/linux`, raw syscalls and its own UDP socket
code). `stp/platform` is the OS boundary. The browser's glue
(`src/net/stp.8` in the_browser, not part of this repository) drives stp_eight
through its own OS UDP layer on Linux, macOS and Windows. Cross builds for those
targets: see `PARITY.md`.

## License

MIT, see `LICENSE`; Wirehair is BSD-3-Clause (`stp/wirehair/license`).
