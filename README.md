# Shielded Transport Pigeon (STP)

> **Post-quantum (PQ) is NOT ready for production use.** The PQ handshake and
> PQ data path (Wirehair V3 profile WHV3K001) are still changing, including on the
> wire, and implementations may stop interoperating between versions. Use Noise IK
> for production.

Encrypted, caller-driven UDP message transport with forward error correction. One
protocol, four implementations, all kept at wire and behaviour parity. This
repository is the canonical home of every implementation; other trees
(lingua_brevis, the_browser) take their copy from here.

| Directory | Language | Notes |
|---|---|---|
| [`stp_rust/`](stp_rust/) | Rust | Reference implementation, the crate `shielded_transport_pigeon`. `cd stp_rust && cargo test --release`. |
| [`stp_c/`](stp_c/) | C11 | The library the mobile apps (Cursus Android / iOS) link. `cd stp_c && ./build_stp.sh linux test`. |
| [`stp_brevis/`](stp_brevis/) | Lingua Brevis | Built with the Brevis compiler `clb` (always with `--ai`). |
| [`stp_eight/`](stp_eight/) | Eight | Built with the Eight toolchain (`8.com`). |

No toolchain is vendored here: each directory holds only its sources, tests and
notes, and its README says which compiler builds it.

- [PROTOCOL.md](PROTOCOL.md): the wire protocol and the behaviour every
  implementation must match.
- [docs/PQ_HANDSHAKE.md](docs/PQ_HANDSHAKE.md): the pqIK3 post-quantum handshake.

When Rust changes the protocol or its behaviour, the change is ported to the other
three, and each directory's parity notes say what matches and what does not yet.

STP is MIT licensed ([LICENSE](LICENSE)). Wirehair FEC was created by
Christopher A. Taylor; each implementation's port keeps its BSD-3-Clause license
next to the code.
