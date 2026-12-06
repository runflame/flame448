# decaf448 tools

The Python scripts define the reference arithmetic and generate the constants
and test vectors. They need Python 3.9 or later and the standard library.
The OpenSSL cross-check uses an OpenSSL executable with Ed448 support.
The Noble cross-check uses Node.js and npm. Paths resolve relative to the script.

## `decaf448_ref.py`: the reference model

Two implementations of the decaf448 group of RFC 9496 in one importable module:
the RFC's own, with points on edwards448 (`rfc_decode`, `rfc_encode`,
`rfc_add`, ...), and the one the crate uses, with points on the twisted curve
(`decode_tw`, `encode_tw`, `eq_tw`, `add_tw`, `double_tw`, `map_tw`,
`from_uniform_bytes_tw`, ...). `docs/decaf448-twisted.md` is the prose
companion.

    python3 tools/decaf448_ref.py               # self-test, about a minute and a half
    python3 tools/decaf448_ref.py --cases 300   # a quicker self-test
    python3 tools/decaf448_ref.py --constants   # every constant, with 56-bit limbs

The self-test checks both models against every decaf448 vector of RFC 9496
Appendix B, then checks that the twisted model's output is byte-identical to
the RFC model's on 3000 random cases per property, that every twisted point
stays in the subgroup the formulas are complete on, and that no addition meets
a zero denominator there. It prints one `ok` line per group of checks and
fails with a traceback on the first violation.

For other scripts: `limbs56(x)` gives an integer as eight 56-bit little-endian
limbs, `to_limbs(x, bits, count)` any other radix, `named_constants()` the list
that `--constants` prints, and `Stream(label)` a reproducible source of test
inputs.

## `gen_vectors.py`: field and group test vectors

Writes `tests/vectors/field_*.txt` and `tests/vectors/decaf_*.txt`. Expected
values come from the RFC model; every group vector is recomputed with the
twisted model and must agree.

    python3 tools/gen_vectors.py           # write the files, about 15 seconds
    python3 tools/gen_vectors.py --check   # fail if the files on disk are stale

Inputs are SHAKE256 output under fixed labels, so the files are reproducible
byte for byte. The format is one case per line, fields separated by single
spaces, each field a short ASCII tag or lowercase hex of little-endian bytes;
`#` starts a comment line. Field elements, scalars and element encodings are 56
bytes.

| File | Fields | Contents |
|------|--------|----------|
| `field_add.txt`, `field_sub.txt`, `field_mul.txt` | `a b result` | `a ∘ b mod p` |
| `field_neg.txt`, `field_square.txt`, `field_invert.txt` | `a result` | `-a`, `a²`, `a^(p-2)` (0 for `a = 0`) |
| `field_sqrt_ratio.txt` | `u v was_square r` | `SQRT_RATIO_M1(u, v)`; `was_square` is `true` or `false` |
| `field_is_negative.txt` | `bytes is_negative` | parity of `bytes mod p`, `true` or `false`; some inputs are `>= p` |
| `field_from_bytes.txt` | `bytes canonical` | inputs `>= p` up to `2^448 - 1` and their canonical form |
| `decaf_basepoint_multiples.txt` | `scalar encoding` | `k·G` for `k = 0..15`, RFC 9496 Appendix B.1 |
| `decaf_basepoint_mul.txt` | `scalar encoding` | `k·G` for edge and random `k < l` |
| `decaf_scalar_mul.txt` | `scalar point product` | `k·P` for random elements `P` |
| `decaf_add.txt`, `decaf_sub.txt` | `a b result` | `a + b`, `a - b` |
| `decaf_double.txt`, `decaf_neg.txt` | `a result` | `2a`, `-a` |
| `decaf_map.txt` | `input encoding` | MAP of a 56-byte string |
| `decaf_from_uniform_bytes.txt` | `input encoding` | element derivation from 112 bytes; Appendix B.3 first |
| `decaf_invalid_encodings.txt` | `reason encoding` | strings Decode rejects; `reason` is `noncanonical`, `negative` or `nonsquare`; Appendix B.2 first |
| `decaf_random_encodings.txt` | `verdict encoding` | random strings; `verdict` is `valid` or `invalid` |

Operands of the field files are canonical unless the table says otherwise.
They cover 0, 1, 2, `p - 1`, `p - 2`, `(p - 1)/2`, `2^224` and its neighbours,
patterns that sit on 56-bit limb boundaries, and random values.

## Independent generator products

`gen_openssl_vectors.py --check` derives 16 Ed448 public keys with OpenSSL
and uses the RFC model only for encoding. Each Rust test run reads the frozen
products. To verify them with a particular OpenSSL installation, run

    python3 tools/gen_openssl_vectors.py --check --openssl /path/to/openssl

## Independent Decaf448 implementation

`tools/noble/check.cjs` checks all 1,000 cases in the Rust conformance
corpus against `@noble/curves` 1.2.0. It checks point arithmetic,
decoding and rejection, scalar products, and the map from 112 uniform
bytes. The lockfile pins both JavaScript packages and their archive
integrity hashes. Run from the crate directory with Node.js and npm.

    npm ci --prefix tools/noble --ignore-scripts --no-audit --no-fund
    node tools/noble/check.cjs

## Experimental IFMA field multiplication

[Design and bounds](../docs/ifma.md). From the crate directory, run the
arithmetic model on any host. On an x86_64 machine with AVX-512IFMA and
AVX-512VL, the second command pair also compares every output limb from the
four-lane Rust kernel against the model. The probe uses stable Rust 1.89 or
later and checks CPU and OS support at runtime.

    python3 tools/ifma_model.py

    rustc -O tools/ifma_probe.rs -o /tmp/decaf448-ifma-probe
    python3 tools/ifma_model.py --probe /tmp/decaf448-ifma-probe

## `check_spec.py`: the specification, executed

Lifts the pseudo-code of sections 5 and 6 out of `docs/decaf448-twisted.md`,
runs it as written and compares it with `decaf448_ref.py`. Run it after any
edit to the formulas in that document.

    python3 tools/check_spec.py

## `rfc9496_extract.py` and `rfc9496_vectors.py`: numbers from the RFC

`rfc9496_vectors.py` holds the constants of RFC 9496 sections 5 and 5.1 and
the test vectors of Appendix B as Python literals. It is generated, and the
other scripts import it. `rfc9496_extract.py` produces it from the plain text
of the RFC (https://www.rfc-editor.org/rfc/rfc9496.txt), so no digit of it was
typed:

    python3 tools/rfc9496_extract.py rfc9496.txt           # regenerate
    python3 tools/rfc9496_extract.py --check rfc9496.txt   # verify

Without an argument both look for the text in `$RFC9496_TXT`, then in
`target/ref/rfc9496.txt` of the workspace. The self-test of `decaf448_ref.py`
repeats the `--check` when it finds the text, and says so when it does not.

## `gen_scalar_vectors.py`: scalar constants and vectors

The counterpart of `gen_vectors.py` for arithmetic modulo the group order:
writes `tests/vectors/scalar_*.txt`, and prints the Montgomery constants and
the inversion chain of the scalar backend.

    python3 tools/gen_scalar_vectors.py               # write the files
    python3 tools/gen_scalar_vectors.py --check       # fail if they are stale
    python3 tools/gen_scalar_vectors.py --constants   # constants for the Rust backend
    python3 tools/gen_scalar_vectors.py --chain       # the addition chain for l - 2

## `gen_field_constants.py`: field constants, the square-root chain, limb bounds

The counterpart for the arithmetic modulo `p = 2^448 - 2^224 - 1` in
`src/backend/serial/u64/field.rs` and `src/field.rs`. It imports the constants
of `decaf448_ref.py`, checks each against its definition and against the
numbers RFC 9496 prints, and formats them as Rust.

    python3 tools/gen_field_constants.py            # the Rust constants
    python3 tools/gen_field_constants.py --check    # fail if the sources differ
    python3 tools/gen_field_constants.py --chain    # the addition chain for (p - 3)/4
    python3 tools/gen_field_constants.py --bounds   # worst-case sizes of the limb arithmetic

The plain output is grouped by the file each constant belongs in: the curve
constants `D`, `DHAT`, `TWO_DHAT`, `MINUS_TWO_DHAT`, `MINUS_FOUR_DHAT`,
`ONE_MINUS_TWO_D` and `SQRT_MINUS_D` in 56-bit limbs, the decimal numerals the
tests compare them with, `MINUS_ONE` and the multiple of `p` that subtraction
adds, and the fixed element of the unit tests with its square, inverse and
power. `--check` compares code only, ignoring comments and layout, so it
survives rustfmt and edits to the prose.

`--chain` prints the steps of `FieldElement::pow_p34`, after replaying them on
exponents and on a field element.

`--bounds` runs a model of the limb arithmetic (carry, subtraction, Karatsuba
multiplication and squaring, multiplication by a word, canonical encoding) on
exact integers. It asserts that every intermediate fits the type the Rust code
gives it and that every result is correct and within its documented bound,
then prints the largest value each intermediate reached. The operand with
every limb at the bound is the worst case, because each intermediate grows
with each input limb.

## `gen_curve_constants.py`: the generator, the order and the RFC vectors

The counterpart for the group itself: `src/backend/serial/u64/constants.rs`
(the generator as a point of the twisted curve, in 56-bit limbs),
`src/constants.rs` (the encoding of the generator and the group order, as
bytes) and `tests/rfc9496.rs` (Appendix B of RFC 9496 as Rust tables).

    python3 tools/gen_curve_constants.py            # the Rust constants and tables
    python3 tools/gen_curve_constants.py --check    # fail if the sources differ

Before printing anything it checks the generator against its definition: a
point of the twisted curve in the subgroup the formulas are complete on, of
order exactly `l`, with the coordinates of `docs/decaf448-twisted.md` section
7, and with the encoding RFC 9496 gives in its section 5.

The tables for `tests/rfc9496.rs` keep the spacing and line breaks of the RFC.
When the text of the RFC is found (in `$RFC9496_TXT`, then in
`target/ref/rfc9496.txt` of the workspace) each of their lines is looked up in
it. `--check` compares code as `gen_field_constants.py --check` does, ignoring
comments and layout, and compares string literals character for character.

## `gen_tables.py`: the precomputed tables of the generator

Writes `src/backend/serial/u64/basepoint_tables.rs`, one of the two Rust
source files of the crate that are generated and not written. Do not edit it;
edit the script and run it again.

    python3 tools/gen_tables.py            # write the file, a few seconds
    python3 tools/gen_tables.py --check    # fail if the file on disk is stale
    python3 tools/gen_tables.py --stdout   # print it instead

The file holds two constants, compiled with the `precomputed-tables` feature:

| Constant | Contents | Used by |
|----------|----------|---------|
| `DECAF_BASEPOINT_TABLE_INNER` | 56 parts of 8 points: part `i` is `j·256^i·B` for `j = 1..8` | `DecafPoint::mul_base`, `constants::DECAF_BASEPOINT_TABLE` |
| `AFFINE_ODD_MULTIPLES_OF_BASEPOINT` | `B, 3B, 5B, ..., 127B` | `DecafPoint::vartime_double_scalar_mul_basepoint` |

`B` is the generator on the twisted curve. Every point is in affine Niels
form, `(y + x, y - x, 2·DHAT·x·y)`, each coordinate fully reduced and written
as eight 56-bit limbs: 448 points and 86,016 bytes in the first table, 64
points and 12,288 bytes in the second.

The points are computed with the additions and doublings of
`decaf448_ref.py`. Before writing, the script checks every entry against an
independent scalar multiplication and against the invariant of
`docs/decaf448-twisted.md` section 4, then runs Python models of the two
algorithms that read the tables (the radix-16 fixed-base multiplication and
the width-8 non-adjacent form) on edge and random scalars. On the Rust side,
the unit tests of `src/constants.rs` build both tables again with the
run-time constructors and require them to equal the constants limb for limb.
The output is laid out as rustfmt leaves it, so `--check` compares bytes.

## `gen_avx2_tables.py`: the table of the generator for the AVX2 backend

Writes `src/backend/vector/avx2/basepoint_tables.rs`, the other generated
Rust source file. Do not edit it; edit the script and run it again.

    python3 tools/gen_avx2_tables.py            # write the file
    python3 tools/gen_avx2_tables.py --check    # fail if the file on disk is stale
    python3 tools/gen_avx2_tables.py --stdout   # print it instead

The file holds one constant, compiled for x86_64 with the
`precomputed-tables` feature:

| Constant | Contents | Used by |
|----------|----------|---------|
| `BASEPOINT_ODD_LOOKUP_TABLE` | `B, 3B, 5B, ..., 127B` | `DecafPoint::vartime_double_scalar_mul_basepoint` on the vector backend |

The points are in the cached form of the vector backend,
`(Y - X, Y + X, 2·Z, -2·DHAT·T)`, laid out as the vectors hold them: eight
vectors to a point, each with limbs `i` and `i + 8` of the four coordinates
in radix 2^28. That is 64 points and 16,384 bytes.

Unlike the serial tables, these points are projective, and the table is
defined as the one that the Rust constructor
`NafLookupTable8::<CachedPoint>::from` builds from the generator. The script
therefore contains a model of the vector point arithmetic on field elements:
the doubling, the caching, the negation and the addition of
`docs/parallel-formulas.md`, with the same intermediate values. It builds the
table by the constructor's additions in the constructor's order and writes
every coordinate fully reduced.

Before writing, the script checks every entry against an independent scalar
multiplication with the serial formulas of `decaf448_ref.py`, against the
list of odd multiples of `gen_tables.py`, and against the invariant of
`docs/decaf448-twisted.md` section 4. It then runs a Python model of the
algorithm that reads the table, the width-8 non-adjacent form with
subtractions through the negated cached point, on the edge and random scalars
of `gen_tables.py`. On the Rust side, a unit test of
`src/backend/vector/avx2/edwards.rs` builds the table at run time and
requires the same four field elements in every entry, and canonical limbs in
the constant. That test exists in the forced-AVX2 configuration only (see the
README of the crate). The table is marked `#[rustfmt::skip]`, and `--check`
compares bytes.
