# decaf448

A pure-Rust implementation of decaf448, the prime-order group that
[RFC 9496] builds from Mike Hamburg's Ed448-Goldilocks curve.

This port is based on work by isis agora lovecruft and Henry de Valence on
[curve25519-dalek 4.1.3](https://github.com/dalek-cryptography/curve25519-dalek/tree/5312a0311ec40df95be953eacfa8a11b9a34bc54/curve25519-dalek).
Dalek credits Andrew Moon for scalar arithmetic, Brian Smith for its scalar
inversion chain, Sean Bowe and Daira Hopwood for batch inversion, Tony
Arcieri for `no_std` and `zeroize` support, and Oleg Andreev for Pippenger
multiplication. The [upstream notices](LICENSE-curve25519-dalek) preserve
the attribution to Adam Langley's earlier Go implementation. Port-specific code is covered by
[Apache-2.0](LICENSE-APACHE).

edwards448 has 4ℓ points for a 446-bit prime ℓ. Decaf is Hamburg's technique
for taking the cofactor 4 out of the picture: the encoding and the equality
test are defined so that what a caller holds is an element of a group of
order exactly ℓ, in which every element has exactly one 56-byte encoding and
nothing but those encodings decodes. There are no points of small order to
check for and no cofactor to clear.

Flame's cryptography (Bulletproofs, Schnorr signatures, MuSig, the Cloak
protocol) is written against an abstract prime-order group. The crates in the
repository root instantiate it with ristretto255 from `curve25519-dalek`.
This crate provides the same abstraction over a 448-bit curve, at a security
level of about 224 bits, with the API of `curve25519-dalek`'s Ristretto half,
so that the crates above it in the `flame448` workspace are the same
protocols with the group swapped.

| ristretto255 in `curve25519-dalek` | decaf448 in this crate |
|------------------------------------|------------------------|
| `RistrettoPoint`, `CompressedRistretto` (32 bytes) | `DecafPoint`, `CompressedDecaf` (56 bytes) |
| `Scalar` (32 bytes, 253-bit order) | `Scalar` (56 bytes, 446-bit order) |
| `RistrettoPoint::from_uniform_bytes(&[u8; 64])` | `DecafPoint::from_uniform_bytes(&[u8; 112])` |
| `Scalar::from_bytes_mod_order_wide(&[u8; 64])` | `Scalar::from_bytes_mod_order_wide(&[u8; 112])` |
| hashing with a 64-byte `Digest` | hashing with an extendable-output function |
| `RISTRETTO_BASEPOINT_POINT`, `RISTRETTO_BASEPOINT_TABLE` | `DECAF_BASEPOINT_POINT`, `DECAF_BASEPOINT_TABLE` |
| `RistrettoBasepointTable`, `VartimeRistrettoPrecomputation` | `DecafBasepointTable`, `VartimeDecafPrecomputation` |
| the traits of `curve25519_dalek::traits` | the same names in `decaf448::traits` |

## Usage

The example hashes a label to a group element, which takes the `digest`
feature of this crate and an extendable-output function, here SHAKE256 from
the `sha3` crate.

```rust
use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::traits::{IsIdentity, MultiscalarMul, VartimeMultiscalarMul};
use decaf448::{CompressedDecaf, DecafPoint, Scalar};
use sha3::Shake256;

// A key pair: a scalar, and the multiple of the generator it selects.
let secret = Scalar::from_bytes_mod_order_wide(&[0x42; 112]);
let public = DecafPoint::mul_base(&secret);
assert_eq!(public, DECAF_BASEPOINT_POINT * secret);

// An element travels as 56 bytes, and decoding checks what arrives.
let bytes: [u8; 56] = public.compress().to_bytes();
let decoded = CompressedDecaf(bytes).decompress();
assert_eq!(decoded, Some(public));
assert!(CompressedDecaf([0xff; 56]).decompress().is_none());

// A Pedersen commitment v·B + r·H, as one constant-time sum of products.
// H is a second generator, whose logarithm to the base B nobody knows: the
// hash of a label.
let h = DecafPoint::hash_from_bytes::<Shake256>(b"decaf448 README: generator H");
let value = Scalar::from(1000u64);
let blinding = Scalar::from_bytes_mod_order_wide(&[0x07; 112]);
let commitment = DecafPoint::multiscalar_mul([value, blinding], [DECAF_BASEPOINT_POINT, h]);
assert_eq!(commitment, value * DECAF_BASEPOINT_POINT + blinding * h);

// A Schnorr signature (R, s) on a challenge c.  A protocol takes c from a
// hash of R, the public key and the message.
let nonce = Scalar::from_bytes_mod_order_wide(&[0x99; 112]);
let r = DecafPoint::mul_base(&nonce);
let c = Scalar::from(0xdecafu32);
let s = nonce + c * secret;

// Verification handles public data only, so it may run in variable time:
// s·B - c·X = R.
let expected = DecafPoint::vartime_double_scalar_mul_basepoint(&-c, &public, &s);
assert_eq!(expected, r);

// The same equation as a sum that must vanish, the form that batches.
let check = DecafPoint::vartime_multiscalar_mul(
    [s, -c, -Scalar::ONE],
    [DECAF_BASEPOINT_POINT, public, r],
);
assert!(check.is_identity());
```

The crate is a member of the `flame448` workspace and is used by path:

```toml
[dependencies]
decaf448 = { path = "../decaf448" }
```

## What is in the crate

* `decaf448::decaf`: `DecafPoint` and `CompressedDecaf`; addition,
  subtraction, negation, constant-time equality and selection, scalar
  multiplication, the element derivation function of RFC 9496 behind
  `from_uniform_bytes`, and with it `hash_from_bytes`, `from_hash` and
  `random`.
* `decaf448::scalar`: `Scalar`, an integer modulo ℓ in its canonical 56-byte
  form, with the arithmetic, reduction of 56 and 112 bytes, inversion and
  batch inversion.
* `decaf448::traits`: `Identity`, `IsIdentity`, `BasepointTable`,
  `MultiscalarMul`, `VartimeMultiscalarMul` and
  `VartimePrecomputedMultiscalarMul`.
* `decaf448::constants`: the generator as a point, as bytes and as a
  precomputed table, and the group order.

Scalar multiplication comes in these forms:

| Operation | Entry point | Time |
|-----------|-------------|------|
| `s·P` | `point * scalar`, `scalar * point` | constant |
| `s·B` for the generator `B` | `DecafPoint::mul_base`, `DECAF_BASEPOINT_TABLE * &scalar` | constant |
| `s·P` for one `P` and many `s` | `DecafBasepointTable::create`, then `mul_base` | constant |
| `s_1·P_1 + … + s_n·P_n` | `MultiscalarMul::multiscalar_mul` | constant |
| the same, on public data | `VartimeMultiscalarMul::vartime_multiscalar_mul`, `optional_multiscalar_mul` | variable |
| the same, with some `P_i` known in advance | `VartimeDecafPrecomputation` | variable |
| `a·A + b·B` | `DecafPoint::vartime_double_scalar_mul_basepoint` | variable |

The sums take iterators of scalars and of points. The two must have the same
length, and for `DecafPoint` both must report it exactly through
`size_hint`, as slices, arrays, `Vec`s and maps over them do; anything else is
a panic, not a wrong answer. The `optional_` variants take
`Option<DecafPoint>`s and return `None` if any is `None`, so that a
verifier can decompress the points of a proof inside the iterator and fail
in one place.

## Differences from `curve25519-dalek`

A port from the Ristretto API renames the types and widens the arrays as in
the table at the top. What else it meets:

* **Every `Scalar` is canonical.** There is no `Scalar::from_bits`, which in
  `curve25519-dalek` is a deprecated constructor behind the
  `legacy_compatibility` feature, and no other way to hold unreduced bytes:
  a constructor either reduces (`from_bytes_mod_order`,
  `from_bytes_mod_order_wide`) or checks (`from_canonical_bytes`). Code that
  reduced a scalar defensively because it might have come from `from_bits`
  has nothing left to do. In this repository the only use is one test of
  flamevm, `legacy_dalek_input_is_canonicalized`, which a port drops or
  rewrites with `from_bytes_mod_order`.
* **Hashing takes an extendable-output function.** `hash_from_bytes` and
  `from_hash`, for scalars and for points, are generic over
  `digest::ExtendableOutput` and read 112 bytes of output, so
  `RistrettoPoint::hash_from_bytes::<Sha3_512>` becomes
  `DecafPoint::hash_from_bytes::<Shake256>`. RFC 9496 requires 112 bytes for group derivation. Section 5.4 also
  describes a 64-byte scalar reduction. To reproduce that reduction,
  zero-extend the little-endian input to 112 bytes.
* **`constants::BASEPOINT_ORDER` is `[u8; 56]`**, the little-endian bytes of
  ℓ, because ℓ is not a canonical scalar. The constant of `curve25519-dalek`
  is a `Scalar`, and deprecated.
* **`CompressedDecaf` compares in constant time**, where
  `CompressedRistretto` derives its equality.
* **Only the group is public.** There are no Edwards or Montgomery points,
  no X448 and no Ed448, hence no clamping (`mul_base_clamped`,
  `clamp_integer`) and no `VartimeEdwardsPrecomputation`. The optional
  `group` and `ff` trait implementations are absent.

`serde` behaves as in `curve25519-dalek`: scalars and points are validated
when read, compressed points are not.

## Features

| Feature | Default | What it adds |
|---------|---------|--------------|
| `alloc` | yes | The multiscalar traits for `DecafPoint`, `VartimeDecafPrecomputation`, `Scalar::batch_invert`, `DecafPoint::double_and_compress_batch`. |
| `precomputed-tables` | yes | `DECAF_BASEPOINT_TABLE`, `DecafBasepointTable`, and the constant tables that `mul_base` and `vartime_double_scalar_mul_basepoint` read. About 98 kB of read-only data, and about 115 kB on x86_64, where the AVX2 backend has a table of 16 kB of its own. |
| `zeroize` | yes | `Zeroize` for scalars and points, and wiping of the scalar recodings inside the constant-time multiplications. |
| `rand_core` | no | `Scalar::random` and `DecafPoint::random`. |
| `digest` | no | `hash_from_bytes` and `from_hash` for scalars and points, with an extendable-output function such as SHAKE256. |
| `serde` | no | Serialization of `Scalar`, `DecafPoint` and `CompressedDecaf` as 56 bytes. Reading a `Scalar` fails unless the bytes are canonical, and reading a `DecafPoint` unless they are the encoding of an element. A `CompressedDecaf` holds any 56 bytes, read or not, and is validated by `decompress`. |

The crate is `no_std`, and no feature needs `std`. Without
`precomputed-tables` every function is still there and gives the same
results; `mul_base` falls back to the generic multiplication and takes
between three and four times as long.

## Backends

There are two backends. The crate chooses between them by itself, and they
give the same results.

* `serial` is portable 64-bit code with field elements and scalars in eight
  limbs of 56 bits and products in `u128`. It exists on every target.
* `avx2` exists on x86_64. It holds four field elements side by side in
  256-bit vectors, sixteen limbs of 28 bits each, and computes a doubling
  or an addition of points as two rounds of four field multiplications,
  each round being one multiplication of vectors.

**What the vector backend runs.** The scalar multiplications that do not
read a basepoint table: `point * scalar`, the sums of `MultiscalarMul` and
`VartimeMultiscalarMul`, `VartimeDecafPrecomputation` and
`vartime_double_scalar_mul_basepoint`. Everything else is the serial code
whichever backend is selected: scalars, encoding and decoding, the map from
bytes, single additions, and multiplication through a `DecafBasepointTable`,
which is what `mul_base` uses with the `precomputed-tables` feature.
(Without that feature `mul_base` is `point * scalar`.)

**How a backend is selected.**

* On x86_64 the processor is asked whether it has AVX2, once, with the
  `cpufeatures` crate. One binary serves machines with and without it. The
  answer is yes only if the operating system has enabled the 256-bit
  registers as well, which `cpufeatures` checks from 0.2.8 on; the manifest
  requires at least that version.
* A build that enables AVX2 for everything, with
  `-C target-feature=+avx2` or a `target-cpu` that has it, does not ask:
  the vector backend is the only one it calls, and the binary needs AVX2.
* On every other architecture only the serial backend is compiled.

**Forcing a backend.** Both ways are compiler flags, not Cargo features, so
that no dependency can change the choice of the final binary:

```sh
# the vector backend, without the run-time check
RUSTFLAGS="-C target-feature=+avx2" cargo build --release

# the serial backend, on x86_64 too: the vector code is left out
RUSTFLAGS='--cfg decaf448_backend="serial"' cargo build --release
```

**Testing a backend.** The test suite runs on whichever backend the build
selects, so each configuration is a separate run; see
[Tests and benchmarks](#tests-and-benchmarks).

All scalar multiplication goes through the dispatch functions of
`src/backend/mod.rs` (`variable_base_mul`, `vartime_double_base_mul`,
`straus_multiscalar_mul`, `straus_optional_multiscalar_mul`,
`pippenger_optional_multiscalar_mul` and the precomputed-Straus wrapper),
which switch on a `BackendKind`. That module is the only caller of the
vector code, and the place that checks for AVX2 first. Nothing outside
`src/backend` knows which backend runs.

The algorithms are those of `curve25519-dalek`, with their parameters
derived again for 446-bit scalars:

* variable base: a fixed window of four bits over signed radix-16 digits;
* fixed base: a radix-16 table of 56 × 8 affine points, read in two passes;
* constant-time sums: Straus with fixed windows of four bits;
* variable-time sums: Straus with width-5 non-adjacent forms below 350
  terms, Pippenger's bucket method with digits of 6 to 8 bits from there on;
* sums with precomputation: Straus with width-8 non-adjacent forms and
  affine tables for the static points, width 5 for the dynamic ones;
* `a·A + b·B`: Straus with width 5 for `A` and width 8 for `B`.

The vector backend has its own copy of each but the fixed-base one, with the
same recodings, windows and order of operations. It differs where the point
arithmetic does. A vector point is either extended or *cached*, the form
`(Y − X, Y + X, 2Z, −2d̂T)` of the right operand of an addition, and there is
no affine variant: the four products of an addition are made at once
whatever `Z` is. Its tables are therefore projective, a static table of
`VartimeDecafPrecomputation` takes 16 kB for each point where the serial one
takes 12 kB, and its odd multiples of the generator for `a·A + b·B` are a
second generated constant, of 16 kB, beside the 12 kB one of the serial
backend. Both are compiled wherever the vector backend is, which is why the
`precomputed-tables` feature comes to about 115 kB of constants there and to
about 98 kB elsewhere. (A binary built for AVX2 alone never reads the serial
12 kB, and the linker can leave them out.) The constant-time discipline is
the same: the tables of the constant-time algorithms are read whole and
combined with masks, and no branch or index depends on a scalar.
[`docs/parallel-formulas.md`](docs/parallel-formulas.md) derives the point
formulas and their layout in the lanes of a vector, and
[`docs/avx2-notes.md`](docs/avx2-notes.md) accounts for the limbs.

The switch from Straus to Pippenger and the widths of Pippenger's digits were
chosen by timing both methods on the serial backend (64-bit ARM, Rust 1.90).
The two curves cross between 300 and 400 terms and are flat there, so the
threshold is not delicate. The vector backend uses the same numbers, and
they have not been measured for it: so far its code has run only under
Rosetta 2, which executes AVX2 instructions but whose timings say nothing
about a processor that has them. A backend with a different ratio of
doubling to addition cost should measure again, and no performance figure
is claimed for this one.

## Internal representation

RFC 9496 describes decaf448 with points of edwards448. This crate holds a
`DecafPoint` as a point of another curve, the twisted Edwards curve
`-x² + y² = 1 - 39082·x²·y²`, in extended coordinates `(X : Y : Z : T)`.
Both curves are images of one Jacobi quartic under a 2-isogeny, an encoding
is a point of that quartic, and the two images give the same group with the
same encodings. The twisted curve is preferred because it has `a = -1`,
the shape that `curve25519-dalek`'s point arithmetic and its four-way
parallel form are written for.

One thing differs from edwards25519: in this field `-1` is not a square, and
the addition formulas are complete only on the subgroup of doubles, which has
2ℓ points. Every point the crate holds lies in that subgroup. Decoding, the
map from field elements and the arithmetic all preserve it, and there is no
way to build a point from raw coordinates. A group element is a pair of such
points that differ by the point of order two; equality and encoding are
defined on the pair, which is why the internal point type is not public.
[`docs/decaf448-twisted.md`](docs/decaf448-twisted.md) is the specification
of the representation, with the formulas and the argument for each of these
statements.

## Constants, tables and test vectors

No constant in the sources was typed by hand. The scripts in
[`tools/`](tools/README.md) use Python 3. The independent Ed448 product
check also invokes OpenSSL:

* `decaf448_ref.py` is a reference model of the group in both
  representations, checked against every vector of RFC 9496 and against
  itself.
* `gen_field_constants.py`, `gen_scalar_vectors.py` and
  `gen_curve_constants.py` derive the constants of the field, of the scalar
  arithmetic and of the curve, and the tables of `tests/rfc9496.rs`.
* `gen_vectors.py` and `gen_scalar_vectors.py` write the files of
  `tests/vectors/`, which the integration tests replay.
* `gen_openssl_vectors.py` uses OpenSSL to derive Ed448 public keys and
  converts them to decaf448 encodings to check generator multiplication.
* `gen_tables.py` writes `src/backend/serial/u64/basepoint_tables.rs`, one
  of the two generated Rust files: the radix-16 table of the generator and
  its 64 odd multiples. A unit test builds both tables again at run time
  and compares.
* `gen_avx2_tables.py` writes the other,
  `src/backend/vector/avx2/basepoint_tables.rs`: the 64 odd multiples of
  the generator in the cached form of the vector backend, computed by a
  Python model of the parallel formulas. A unit test of the forced-AVX2
  configuration compares it with the table built at run time.

Each generator has a `--check` mode that fails when what is on disk differs
from what it would write:

```sh
python3 tools/gen_tables.py --check
python3 tools/gen_avx2_tables.py --check
python3 tools/gen_vectors.py --check
python3 tools/gen_scalar_vectors.py --check
python3 tools/gen_field_constants.py --check
python3 tools/gen_curve_constants.py --check
```

## Tests and benchmarks

Run from the `flame448` workspace:

```sh
cargo test -p decaf448 --all-features
cargo test -p decaf448 --no-default-features
cargo bench -p decaf448
cargo bench -p decaf448 -- multiscalar
RUSTDOCFLAGS="-D warnings" cargo doc -p decaf448 --no-deps --document-private-items
```

The last command builds the documentation of the internals as well, and is
meant to pass in every feature set: links to items that exist under a feature
only are written as plain code for that reason. The documentation of the
vector backend exists for x86_64 targets only (`--target x86_64-…`).

These commands test the backend that the build selects, which on anything
but x86_64 is the serial one. An x86_64 target has three configurations,
here for a Mac; elsewhere the target triple differs:

```sh
# backend chosen at run time
cargo test -p decaf448 --all-features --target x86_64-apple-darwin

# AVX2 enabled at compile time: the vector backend, unconditionally
CARGO_TARGET_DIR=target/x86-avx2 RUSTFLAGS="-C target-feature=+avx2" \
    cargo test -p decaf448 --all-features --target x86_64-apple-darwin

# the serial backend forced on x86_64
CARGO_TARGET_DIR=target/x86-serial RUSTFLAGS='--cfg decaf448_backend="serial"' \
    cargo test -p decaf448 --all-features --target x86_64-apple-darwin
```

The second is the one that tests the vector code. The unit tests of that
code are compiled only there, since they call it without a run-time check,
and the whole suite then goes through it. Because both backends give the
same answers, a run that fell back to the serial code would look the same,
so the suite asserts which backend it is on: `tests/backend_selection.rs`
requires `avx2` in a build for AVX2, and the tests of `src/backend/mod.rs`
check that each kind of scalar multiplication really ran on the selected
backend. `cargo bench` prints the name of the backend before its figures.

The first configuration follows the processor, and passes on the serial code
where there is no AVX2 to find. A run that is meant for one backend names it
in its environment: with `DECAF448_EXPECT_BACKEND=avx2`, or `=serial`,
`tests/backend_selection.rs` fails on any other. The [decaf448 workflow](../.github/workflows/decaf448.yml) sets the variable
in each of the three configurations.

On Apple Silicon the x86_64 binaries run under Rosetta 2, which executes
AVX2 instructions and does not report AVX2 to the run-time check: the first
configuration exercises the serial path there, and only the second the
vector code. The second compiles everything for AVX2. What an ordinary
x86_64 build does on a processor with AVX2, calling vector functions that
are compiled for AVX2 one by one from code that is not, is a combination
that no run of these commands reaches on such a machine. The README of the
workspace says [how far it has been tested](../README.md#what-has-not-been-verified).

The unit tests sit beside the code. The integration tests in `tests/` replay
the vectors of RFC 9496 and of the Python model through the public API;
`tests/multiscalar.rs` does so for every sum of products, with expected
values that the model computed by plain additions.
`tests/precomputation_memory.rs` measures the heap that a
`VartimeDecafPrecomputation` takes for each static element, on whichever
backend runs, against the figure documented for it.

Three test files (`field_vectors`, `arithmetic_field_limbs` and
`decaf_vectors`) and one benchmark need what the public API does not offer:
field elements, the map of a single field element, and the doubling
formulas. They get them from a hidden module, `decaf448::__internals`, which
is compiled under the feature `__internals` only. The crate turns that
feature on for its own tests and benchmarks, in every feature set, through a
dev-dependency on itself; an ordinary build, and so every crate that depends
on this one, does not contain the module. It is not part of the API, and the
functions in it that return group elements accept any input.

The Criterion benchmarks cover field and scalar arithmetic, group operations
and sums of products from 1 to 1024 terms. The following Apple M-series
measurements predate the Apple ARM64 carry optimization below.

| Operation | Time |
|-----------|------|
| scalar multiplication mod ℓ | 0.14 µs |
| scalar inversion | 22 µs |
| point addition, doubling | 0.17 µs, 0.13 µs |
| compression, decompression | 8.6 µs, 8.7 µs |
| `from_uniform_bytes` | 18 µs |
| `mul_base` with the table | 20 µs |
| `point * scalar` | 74 µs |
| `vartime_double_scalar_mul_basepoint` | 72 µs |
| constant-time sum of 16, 256, 1024 products | 0.47 ms, 7.5 ms, 27 ms |
| variable-time sum of 16, 256, 1024 products | 0.28 ms, 3.8 ms, 12 ms |
| precomputed sum of 16, 256, 1024 static products | 0.17 ms, 2.0 ms, 7.8 ms |
| `DecafBasepointTable::create` | 3.9 ms |

### Apple Silicon

On Apple ARM64, field multiplication and squaring carry the low and high
224-bit halves independently and fold the two outgoing carries using
2⁴⁴⁸ ≡ 2²²⁴ + 1 modulo p. The compiler selects this code for the ordinary
release build. The `field/` benchmark group measures each kernel on a chain
of dependent results.

The table gives medians from 12 interleaved release runs on an Apple M3
with Rust 1.90.0 and default features.

| Operation | Single carry chain | Two carry chains |
|---|---:|---:|
| Field multiplication | 23.2 ns | 18.2 ns |
| Field squaring | 18.8 ns | 14.7 ns |
| Point compression | 8.98 µs | 7.10 µs |
| Point decompression | 9.12 µs | 7.21 µs |
| Fixed-base multiplication with the table | 21.0 µs | 20.4 µs |
| Variable-base multiplication | 74.6 µs | 70.8 µs |
| Variable-time sum of 64 products | 938 µs | 873 µs |

Inputs were generated before timing. These are single-threaded measurements
on one M3. To measure the kernels on another machine, run
`cargo bench -p decaf448 --bench decaf448_benchmarks -- 'field/'`.

In a separate M3 comparison with the two-chain implementation, compiling
with `-C target-cpu=native` lowered median fixed-base multiplication time
from 20.42 µs to 19.07 µs. Median field multiplication and squaring times
changed by less than 1%.

A two-lane NEON experiment using 28-bit limbs and widening multiply-adds
took 26.9 ns per pair of independent field products on the same M3. Two
products using the optimized serial kernel took 33.2 ns in that harness.
Both inputs were already in the kernel's representation. Point addition
and doubling are the next benchmarks for evaluating the cost of packing,
lane shuffles and squaring in a NEON backend.

## Security level

The group has a prime order of 446 bits, which gives about 224 bits of
security against attacks on the discrete logarithm. That figure is for the
group alone. The protocols built on this crate in the `flame448` workspace
take their challenges from Merlin transcripts, and Merlin is built on
STROBE-128, so the Fiat-Shamir transform caps that stack at roughly the
128-bit level. Nothing in this crate depends on Merlin.

## Security notes

**Constant time by default.** Arithmetic on scalars and field elements,
point addition, equality, compression, decompression, the map from bytes to
elements, `point * scalar`, `mul_base` and `MultiscalarMul` run a sequence
of operations and of memory accesses that does not depend on the values
involved. Secret-dependent choices go through the `subtle` crate, and table
lookups scan the whole table. Decompression reveals only whether it
succeeded. The number of terms of a sum is not hidden.

**Variable time is spelled out.** A function whose running time depends on
its inputs has `vartime` in its name or belongs to a trait or a type that
does: `VartimeMultiscalarMul`, `VartimePrecomputedMultiscalarMul`,
`VartimeDecafPrecomputation`, `vartime_double_scalar_mul_basepoint`. They
are for public scalars and points, such as those of a verification
equation, and must not be given secrets.

**Validation is not optional.** The only ways to obtain a `DecafPoint` are
decompression, the map from uniform bytes and arithmetic on other
`DecafPoint`s. Decompression accepts canonical encodings of group elements
and nothing else, and deserializing a `DecafPoint` with `serde` goes through
it. `Scalar::from_canonical_bytes` likewise accepts reduced values only, and
so does deserializing a `Scalar`. A `CompressedDecaf` is the opposite case by
design: 56 bytes that nobody has checked yet, whether they were typed, read
from a slice or deserialized, until `decompress` is called on them.

**A constant is not uniform bytes.** `from_uniform_bytes` is the element
derivation function of the RFC and does what the RFC says for every input,
which includes sending a few inputs to the identity: the string of 112 zero
bytes is one, and so is every input whose halves are each 0, 1 or −1 modulo
p. Uniformly random or hashed bytes land there with negligible probability; a
constant picked by hand can. Take fixed generators from `hash_from_bytes` on
a label.

**Secrets are wiped where the crate owns them.** With `zeroize`, the
constant-time multiplications clear the digit recodings of their scalars
before returning, and `Scalar` and `DecafPoint` implement `Zeroize`. Values
the caller holds are the caller's to wipe.

**Limits.** Constant-time behaviour is a property of the source and of the
compiler's translation. The [port review](docs/port-review.md) records the
release-code spot checks and their scope. The
vector backend has been tested under Rosetta 2 only, not on a processor with
AVX2. The crate has not been audited.

[RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496
