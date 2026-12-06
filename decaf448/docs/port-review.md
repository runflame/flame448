# Decaf448 port review

The comparison baseline is the original Flame workspace's locked
`curve25519-dalek` 4.1.3, commit
`5312a0311ec40df95be953eacfa8a11b9a34bc54`. The port started this review
at `7d610eeb7048b4ba8f6a627cea8a4762a8eb2b33`. The results below include
the changes accompanying this report.

**Assessment.** Confidence is high in the behavior covered by the RFC vectors
and the public API comparisons. Confidence in the full implementation is
moderate. The port has its own field arithmetic, scalar reduction, group
encoding and SIMD code. These account for much of the code on which security
depends. The strongest remaining assurance gaps are native AVX2 execution,
side-channel evaluation and independent review of the subgroup and limb
invariants. [Upstream source](https://github.com/dalek-cryptography/curve25519-dalek/tree/5312a0311ec40df95be953eacfa8a11b9a34bc54/curve25519-dalek)
and [RFC 9496 §5](https://www.rfc-editor.org/rfc/rfc9496#section-5).

## Follow-up review of `fe41f4d`

The six consumer tests in [dalek_contract.rs](../tests/dalek_contract.rs)
each run against both published Dalek 4.1.3 and this port. They cover
canonical wire formats and rejection, fixed- and variable-base products,
multiscalar multiplication, batch operations, table construction,
incremental hashes, RNG trait objects and serde. The shared code uses each
group's types, widths and hash function. Dalek is a test dependency only.

| Finding | Change and verification |
|---|---|
| Scalar batch inversion allocated two limb arrays per input | The port now follows Dalek's in-place Montgomery algorithm. An allocator test checks one 64-byte prefix per scalar and zero bytes for an empty batch. Debug builds check for zero before modifying the input. Release builds retain the documented all-zero result for a batch containing zero. |
| Constant-time Straus erased recoded scalars only on normal return | Both backends allocate the digit buffer to the actual point count and guard it before calling the scalar iterator. A release-mode allocator probe inspected the first digit of a synthetic scalar immediately before freeing the allocation, on success and after the iterator unwound. With `zeroize` it read zero in both cases. With the feature disabled it read the original digit in both cases. |
| An erroneous iterator count could silently truncate a multiscalar sum | The serial and AVX2 backends verify the actual number of terms before returning a sum. The exact-size-hint requirement remains compatible with Dalek. Regression tests exercise missing scalars and missing points in both Straus and Pippenger. |
| Debug formatting exposed the internal point representative | `DecafPoint` now formats its canonical encoding. A basepoint table formats its canonical basepoint. This deliberately differs from Dalek's diagnostic output. Tests check equal output for different representatives of the same element. |

All 44 Decaf448 vectors in draft-05 Appendix B matched the checked-in
fixtures byte for byte. They comprise 16 generator multiples, 21 rejected
encodings and seven derivations from 112-byte inputs to 56-byte outputs. The Rust suites
exercise these vectors. The Noble implementation independently matched the
entire 1,000-case Rust conformance corpus, including all 370 invalid
encodings and 146 element derivations. The full Python model self-test
passed all 14 groups of checks, including 3,000 random generator products.
[Draft-05 Appendix B](https://www.ietf.org/archive/id/draft-irtf-cfrg-ristretto255-decaf448-05.html#name-test-vectors-for-decaf448)
· [Independent check](../tools/noble/check.cjs).

The all-feature workspace suite passed on ARM64. The Decaf448 suite
passed in release on ARM64 and in debug and release with AVX2 under
Rosetta. Minimal and allocation-only feature suites passed, as did the
minimal wasm32 build. The workflow now includes release builds, the
allocation-only suite and the Noble cross-check. A native x86_64 run of
this revision, physical leakage measurements and independent review of
the arithmetic invariants remain outstanding.

## Initial review

| Area | Finding and disposition |
|---|---|
| Public prime-order API | Compared the point, compressed point, scalar, table, precomputation, arithmetic operators and MSM traits. The port lacked the inherent table methods `create` and `basepoint` and the allocating point method `double_and_compress_batch`. All three now accept the corresponding Dalek call forms. Existing trait-based callers retain their methods. |
| Batch encoding | The Decaf formula selects between two quartic coordinates for the doubled point. It uses one field inversion per nonempty batch. The derivation covers both identity representatives. Rust regression tests compare both representatives of 32 input points to expected bytes computed on edwards448 and exercise empty and singleton batches. [Derivation](decaf448-twisted.md#62-encode) |
| Point erasure | `EdwardsPoint::zeroize` assigned one to Y and Z with ordinary writes. A compiler could omit those writes after the point's last use. All four coordinates now receive explicit erasures before the point returns to the identity. The inspected ARM64 release function writes all 32 limbs. Caller copies and compiler temporaries can outlive an explicit wipe. |
| Arithmetic structure | Both ports wrap extended Edwards coordinates and use cached points, signed radix-16 multiplication, Straus, and variable-time Pippenger. Decaf448 uses 8 × 56-bit serial limbs, 16 × 28-bit SIMD field limbs, 112 radix-16 digits and a 446-bit scalar order. Its twisted curve formulas rely on the subgroup of doubles. Both representatives of an element must compare and encode identically. The subgroup argument and limb bounds require review in their own right. [Group invariant](decaf448-twisted.md#4-the-invariant) · [AVX2 bounds](avx2-notes.md) |
| Wire and hashing | Points and canonical scalars take 56 bytes. Group derivation consumes 112 bytes. The crate also uses 112-byte XOF output for its scalar hash. RFC 9496 §5.4 permits reducing a 64-byte scalar input, which callers can zero-extend. The port keeps scalar construction canonical, including serde. |
| Compatibility limits | Generic consumers of the optional upstream `group`, `group-bits` and `ff` interfaces still require adaptation. The port omits raw Edwards/Montgomery types, clamping and legacy unreduced scalars. Its order constant contains bytes. It has no Fiat, 32-bit limb, or AVX-512 backend. A portable build on a 32-bit target uses the 64-bit implementation. |
| Attribution | Checked all 30 corresponding source modules with named upstream authors, including `ristretto.rs` → `decaf.rs`. Each identifies the upstream source and says “based on work by” with its named authors. The upstream license and Go notices match the packaged Dalek file byte for byte. Cargo packages both license texts. The four protocol crates credit their original authors in prose and omit the inherited package-author lists. |
| Continuous testing | The workspace template assumes a parent repository and is inactive here. A crate-specific workflow in this checkout exercises x86_64 runtime dispatch, forced AVX2 and forced serial, checks the selected backend and regenerates fixtures. A successful hosted run remains outstanding. |

### Initial verification

The local runs used Rust 1.90.0 on Apple Silicon. The workspace suite with
all features passed, as did the crate suite with default features disabled
and the wasm32 build without default features. Under Rosetta 2 the forced
AVX2 suite passed with bounds assertions and in release mode. The suite
explicitly checked which backend it used. Clippy and rustdoc ran with
warnings treated as errors for the crate.

* The constants, both generated basepoint tables and their vector files
  reproduced. The local RFC text matched the extracted constants and Appendix B
  fixture. A separate Python model written directly against edwards448
  reproduced the 1,000-case conformance corpus.
* OpenSSL 3.6.2 independently computed 16 Ed448 public keys. The fixture
  generator converts those keys to Decaf encodings using the RFC model.
  Since the Decaf generator corresponds to twice the Ed448 basepoint, a
  public key with pruned scalar s supplies a known answer for Decaf
  generator multiplication by s/2. Both fixed-base and variable-base
  multiplication matched. The conversion still depends on the RFC encoder
  in this repository. [Fixture generator](../tools/gen_openssl_vectors.py)
* In optimized ARM64 assembly, both serial fixed-window lookup functions
  visited all eight table entries at fixed offsets. Their conditional
  assignments contained no conditional branch. In the inspected x86_64
  AVX2 build, packed field selection loaded both inputs at fixed offsets
  and combined them with vector masks. These spot checks cover particular
  routines and compiler settings. Whole-program constant-time behavior and
  leakage on physical processors remain unverified.

The [crate README](../README.md#tests-and-benchmarks) gives the local Cargo
commands. The [generator guide](../tools/README.md) gives the fixture checks.
