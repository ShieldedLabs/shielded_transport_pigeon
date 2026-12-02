# Optional STP erasure patch to shielded_labs_snow 0.10.0

This directory is an **optional private vendor patch**, not an upstream release
or a claim that every supported Noise profile is now securely erased.

## Provenance and review

Source: crates.io `shielded_labs_snow` 0.10.0, archive checksum
`012d3f50cecf2aa8a551da08a08d65b04d63483c91684093070018d866916a51`.
The packaged `.cargo_vcs_info.json` reports commit
`54369eb3829d6563ef7e5d5f17c09b08a77bca6e` **with dirty=true**, so the registry
archive, not that Git commit alone, is the authoritative source.

`src/`, build.rs, README and both licenses are copied from that package. Runtime
source edits are confined to four files:

* `src/symmetricstate.rs`: guarded chaining key/checkpoint clones (no Copy),
  HKDF and split-key scratch.
* `src/handshakestate.rs`: guard DH outputs and fill them by reference rather
  than returning a raw Copy array.
* `src/resolvers/default.rs`: guard X25519 private fields, private-generation
  scratch and DH results, and every cloned ChaChaPoly key. Borrow the AEAD key
  rather than constructing an extra raw array conversion. Wipe returned
  BLAKE2 digest scratch after copying it to the caller.
* `src/types.rs`: guard HMAC pads/digest, all HKDF intermediate arrays (including
  early-return paths) and rekey scratch.

`Zeroizing` performs compiler-resistant erasure on drop, including errors,
checkpoint disposal, conversion to transport mode, cancellation and unwind.
No serialization, cipher/DH/hash calculation, protocol or retry policy changed.

The manifest adds the already-used `zeroize` 1.9.1 dependency. Upstream external
examples/benchmarks/integration-test targets and their unused dev dependencies
are not shipped; `hex` is retained for upstream in-source unit tests. The
optional crypto features remain in the manifest but are **not qualified** by
this patch. Standalone build output and Cargo.lock are ignored; STP's root
Cargo.lock pins the production dependency graph.

## Reproduce the tests

From the STP root:

```sh
cargo test --manifest-path vendor/snow/Cargo.toml --lib --no-default-features \
  --features use-curve25519,use-chacha20poly1305,use-blake2,use-getrandom
unshare -rn sh -c 'ip link set lo up; cargo test'
cargo clippy --all-targets
```

The added tests check that private/cipher/checkpoint storage has destruction
work (these tests fail against the original package), assert the actual field
types implement `ZeroizeOnDrop`, check their zeroization in place including
independent clones, and exercise an RNG that partially fills its output before
failing. In-place inspection is before deallocation; tests do not read freed
storage. STP's negotiation tests drive terminal authenticated bad payloads and
unsupported protocols, rejection followed by a fresh handshake, retry after a
bad authentication tag, successful negotiation, and replacement.

## Boundaries still requiring work

Qualified profile: STP's default resolver with
`Noise_IK_25519_ChaChaPoly_BLAKE2b`, no PSK/HFS or raw split feature.

* This is not a full memory-erasure audit of the cryptographic dependencies.
  BLAKE2's opaque compression/hash state and finalize/reset copies have no
  zeroize API; curve25519-dalek's by-value clamped scalar routines can introduce
  internal scalar/point temporaries. Fixing those requires dependency-specific
  changes/review. This patch does not use layout-dependent unsafe overwrites or
  implement new cryptography to bypass that boundary.
* Unused PSK/HFS/key-generation APIs and alternative AES/P256/XChaCha/ring
  resolvers have not been hardened or tested by this patch. Enabling them is
  not covered by the qualification above.
* Rust moves, caller-held raw key copies, compiler-introduced register/spill
  copies and process abort are outside a Zeroizing guard's guarantee. The
  tests establish owned-storage policy and behavior, not a whole-process
  forensic-erasure guarantee.

STP-only commit A deliberately continues using the registry dependency. Users
can reject this vendor branch, carry it, or upstream the small four-file source
diff separately; nothing was pushed.
