# Source and attribution

- STP reference: Shielded Labs, `shielded_transport_pigeon`, commit
  `fc4d161c1123190860c39ca8a218e9a2d59f9d10`, MIT. The original notice is retained
  in `license`. Protocol/state-machine ports and extracted test-oracle fragments
  identify this reference; oracle fragments are not runtime dependencies.
- [Wirehair forward error correction (FEC)](https://wirehairfec.com) was created
  by **Christopher A. Taylor**. This package contains a pure Brevis compatibility
  implementation of Wirehair's constants and identity/matrix algorithms, ported
  through the STP reference above; no native Wirehair/C wrapper is loaded.
  Wirehair's BSD-3-Clause copyright, license and separate GF256 notice are
  retained in [`wirehair/license`](wirehair/license).
- Shared general Brevis helpers (`../fulcra/cli_fs.lbc`, `unix_platform.lbc`,
  `print.lbc`, `time.lbc`, `clear_convert.lbc`, `ip_info.lbc`, `trap_report.lbc`,
  conversion tables and `chacha20_poly1305.lbc`) were copied/adapted from the
  existing Lingua Brevis repository's reusable platform/cryptography helpers.
  They remain local to this package so STP does not depend on another package's
  runtime directory. Existing source comments are retained.
- Newly implemented BLAKE2b/X25519 primitives use the published algorithm/RFC
  definitions and deterministic public fixtures. Rust Snow, curve25519-dalek,
  upstream STP and Wirehair libraries are linked only into test-oracle binaries
  in private artifact directories, not into the Brevis transport.

The pinned Snow resolver's acceptance of an all-zero DH result is deliberately
not reproduced: the Brevis X25519/Noise path rejects it. See `readme.md` for the
supported profile, API/lifetime requirements and qualification boundary.
