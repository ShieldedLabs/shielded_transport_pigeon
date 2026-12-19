# STP Wirehair — pure Lingua Brevis

[Wirehair forward error correction (FEC)](https://wirehairfec.com) was created
by **Christopher A. Taylor**. This pure Lingua Brevis encoder and decoder is
ported from STP package 2 / wire profile 6, pinned to
`ShieldedLabs/shielded_transport_pigeon` commit
`fc4d161c1123190860c39ca8a218e9a2d59f9d10`, `src/wirehair/`.
Legacy Wirehair profile identifier: `0x4d241359db07bb07`.
Wirehair's BSD-3-Clause copyright, license and separate GF256 notice are retained
in [`license`](license).

## Component boundary

This component lives in `cōdex/transport_stp/wirehair/`, not shared `fulcra/`.
Import `codec.lbc`. Public struct: `Stp_Wh_Codec`. All public arithmetic arguments
are `n64`; buffers are caller pointers plus lengths. There is no allocator, C,
Rust, FFI, platform or external-package dependency in the production component.
One codec is single-owner and not concurrently callable.

- `stp_wh_parameters(message_bytes, block_bytes)`: dimension validation.
- `stp_wh_workspace_bound(message_bytes, block_bytes)`: guaranteed conservative
  workspace bound, including pessimistic all-inactive elimination; zero for
  invalid dimensions. This is not a typical allocation size.
- `stp_wh_create(codec, mode, message_bytes, block_bytes, workspace, workspace_bytes)`:
  mode 1 encoder, mode 2 decoder. Initializes caller-owned codec and workspace.
- `stp_wh_encoder_feed(codec, message, length)`: copies the entire message once,
  computes recovery symbols and makes the encoder ready.
- `stp_wh_encode(codec, symbol_id, output, output_capacity, written)`:
  systematic or repair symbol; writes its exact extent through `@n64 written`.
- `stp_wh_decode(codec, symbol_id, data, length)`: copies/adopts an equation;
  returns NeedMore until recoverable, then Success. Exact duplicate IDs are
  idempotent; conflicting duplicate content is InvalidInput, including after
  completion. Identity checks use the pinned pair of SipHash-2-4 fingerprints,
  not an independently chosen hash or a cryptographic integrity guarantee.
- `stp_wh_recover(codec, output, exact_message_length)`: recovers a completed
  decoder into the caller's buffer; NeedMore before completion.
- `stp_wh_clear(codec)`: forgets all codec references. Does not free or securely
  erase the caller's workspace. The caller owns its lifetime and erasure.

Return values match pinned `WirehairResult`: Success 0, NeedMore 1,
InvalidInput 2, BadDenseSeed 3, BadPeelSeed 4, SmallN 5, LargeN 6,
ExtraInsufficient 7, Error 8, OutOfMemory 9.

Requirements: 2..64000 source symbols; block bytes 1..2147483647; symbol IDs
0..4294967295; nonzero message size. The final systematic symbol may be shorter
than the block extent. A decoder accepts extra trailing bytes only for that
final systematic ID, and fingerprints only its meaningful prefix, matching Rust.

The codec object, 8-byte-aligned workspace, input buffers, output buffers and
`written` storage must be valid and mutually non-overlapping. Keep codec and
workspace live until clear/recreate. Inputs are copied and need not remain live
after feed/decode returns. Outputs must not alias workspace or codec storage.
Nulls, modes, dimensions, extents, ID range, workspace alignment and arithmetic
bounds are checked; validity of a nonnull pointer's allocation is the caller's
responsibility. A fatal solver/OOM result requires clear/recreate before reuse.

## Solver and accounting

Deterministic PCG32, degree sampling, seed/fixup tables, prime-column walking,
dense shuffled rows, invertible matrix augmentation and six fixed GF256 heavy
rows retain the pinned equations. The implementation uses sparse incidence lists,
peeling with degree-two-weighted inactivation, packed GF2 expressions and a
compressed residual GF256 solve, rather than a full N-by-N cubic solver.
Systematic-only reception takes a direct-copy completion path. Portable n64
zero/copy/XOR and GF256 word kernels handle arbitrary buffer byte alignment.
AMD64 selects two in-language assembly helpers from the repository's shared `../../fulcra/`:
`stp_gf256_amd64.lbc` and `stp_siphash24_amd64.lbc`. Other architectures retain
portable implementations; explicit portable entry points also support regression
comparison on AMD64. There is no C/Rust FFI, intrinsic library or mutable CPU cache.

The XOR helper uses only baseline SSE2, and only for naturally 16-byte-aligned
references. Unaligned data uses aligned integer-word funnel loads with an explicit
in-range lead and tail; no wide load reaches before or after the source extent.
It never changes EFLAGS.AC. The integer SipHash-2-4 helper saves flags, temporarily
clears AC for its exact-extent unaligned 8-byte loads and restores the original
flags on its sole return path. Both AC-on and AC-off callers are tested.

AMD64 muladd for disjoint buffers and in-place scale, on buffers of at least
512 bytes, check CPUID leaf 1, ECX bit 9 on each eligible call, then use SSSE3
split-nibble shuffles derived from the existing 0x14d multiplication table.
Shorter calls and CPUs without SSSE3 retain the portable kernels. Each 16-byte
high-nibble table is stack-local; there is no shared initialization or feature
cache. The helpers save flags before arithmetic, temporarily clear AC for
exact-extent unaligned loads, and restore the original flags, including AC and
DF, on their sole exit. Scale 1 and empty scale calls return without touching
the buffer. `stp_wh_scale_portable` and `stp_wh_scale_dispatch` provide explicit
portable and feature-masked comparisons. No AVX2 or OSXSAVE dependency is introduced.

A baseline Linux `perf` run on 200 repair-only N=4713 decodes attributed 34.83%
of sampled cycles to XOR, 32.05% to SipHash, and only 0.56% to GF256 multiply/scale.
That evidence prioritized XOR and SipHash over adding optional-ISA GF lookup code.
The portable baseline remains available at commit
`cc6d85dd14dfc7a18151391355b77bfb18fefc7a`.

Admission retains Rust's 32 references per source column, 32 extra equation rows
and N+1024 distinct-ID identity limit. Failed admission is not remembered. A
rank-dependent extra row is replaced when the decoder needs another equation.

All persistent and temporary storage comes from a checked monotonic arena inside
the supplied workspace. `used`, `base_used`, `peak_used`, `deferred`, `peeled`
provide observable accounting. Temporary solve regions are recycled, and checked
allocation failure returns OutOfMemory instead of allocating elsewhere. Decoder
extra-equation RHS blocks are allocated lazily rather than reserving all 32 at
create. The residual matrix stores coefficients separately; its RHS rows reuse
otherwise-unused inactive-original and mixing-variable recovery blocks. Dense RHS
rows accumulate directly into that shared storage. Back-substitution retains the
pivot permutation as a logical recovery map, avoiding a scatter that could
overwrite an unsolved RHS. `extra_input` and `matrix_values` are private arena
views in the public struct: rebuild callers when its layout changes.

**Intentional API/accounting differences:** Rust owns Vec/HashMap allocations and
uses its own logical memory-budget estimator; this component owns no allocation
and enforces an actual caller-workspace limit. The byte count is not Rust's
`memory_used()` value, and identical numeric limits need not fail at the same
point. Supplying the conservative bound avoids arena exhaustion for any admitted
equations at valid dimensions; a smaller application cap safely fails closed but
is not a guarantee of successful decoding on adversarial equation orders.
For representative STP 2 MiB / 445-byte-symbol input (N=4713), the tested profile
cap `2*message_bytes + 256*N + 1048576` is 6,449,408 bytes and observed decoder
high-water usage was 6,010,149 bytes after RHS sharing. The live-integration
regression (1,973,794 bytes / 8,133-byte symbols, N=243) now passes the same
5,058,372-byte cap as Rust: every single-source erasure and contiguous erasures
of 1/24/32/64/all sources. Five-profile peak for that regression was 4,457,541
bytes. Additional same-cap tests cover N=255/256/257/258/234/175 with symbol
widths through 12,000 bytes. These observations are not worst-case bounds.

## Files and tests

- `codec.lbc`: public lifecycle/API, checked workspace, row admission and peeling.
- `solver.lbc`: incorporated private sparse-expression and GF256 residual solver.
- `tools.lbc`: PCG32, planners, prime and column walking, retained `*.table` data.
- `gf256.lbc`: GF256 tables and portable buffer kernels.
- `identity.lbc`: exact pinned duplicate fingerprints.
- `../../fulcra/stp_gf256_amd64.lbc`: reusable baseline-AMD64 XOR helper.
- `../../fulcra/stp_siphash24_amd64.lbc`: reusable baseline-AMD64 SipHash-2-4 helper.

Qualification is Linux x86-64 only. Full transport/encryption/socket integration,
other operating systems, exhaustive message/erasure spaces and adversarial
worst-case latency are not claimed by this component's tests.
