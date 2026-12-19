# stp_eight parity with stp_rust

## Progress log

- Import: the_browser origin/master 74e0abe `vendor/stp8` copied as `stp_eight/`
  (same layout). `vendor/stp8/` paths in comments and test file paths became
  `stp_eight/` (run tests from the repository root).
- Compiler: 8c `4e4b5ca9` (`8.exe`, sha256 74be9967...a3f9). The older `8.com`
  (8c 0d0db49f) rejects package.8 (alias overriding a receiver procedure).
- association_race now uses UDP 43411/43412 (shared test machine port range).
- stp_echo_peer.8: `STP_PQ=1` selects pqIK3 (seed byte i = (i + base) & 255).
- tests/rust_peer: Rust peer with the same command line, built against ../stp_rust.
