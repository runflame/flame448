# decaf448 on the twisted curve

RFC 9496 describes decaf448 with internal points on edwards448. This crate
keeps its points on a different curve, the twisted Edwards curve

    Ê :  -x² + y² = 1 + DHAT·x²·y²,    DHAT = -39082,

because Ê has `a = -1`, the shape curve25519-dalek's point arithmetic (and its
4-way parallel form) is written for. This note is the specification of that
representation: what a stored point means, how it is decoded, encoded, compared
and derived, and why none of this is visible from outside. Encodings,
rejections and the result of every operation are byte for byte those of
RFC 9496.

The note is written from `tools/decaf448_ref.py`, which implements both the
RFC's representation and this one and compares them. Statements marked
*(tested)* are asserted by its self-test, and the pseudo-code of sections 5 and
6 is executed against it by `tools/check_spec.py`. Section 9 says how to run
both.

## 1. Notation

`p = 2^448 - 2^224 - 1` is the field prime and `l` the group order. Field
elements, `IS_NEGATIVE`, `CT_ABS`, `CT_EQ`, `CT_SELECT` and `SQRT_RATIO_M1` are
those of RFC 9496, sections 2 and 5.2. In particular `SQRT_RATIO_M1(1, 0)`
returns `(FALSE, 0)`.

A point is held in extended coordinates `(X : Y : Z : T)` with `x = X/Z`,
`y = Y/Z` and `X·Y = Z·T`. On Ê that means `-X² + Y² = Z² + DHAT·T²`.

`E` is edwards448, `x² + y² = 1 + D·x²·y²` with `D = -39081`.

## 2. Constants

| Name | Value | Definition | Used by |
|------|-------|------------|---------|
| `P` | `2^448 - 2^224 - 1` | field prime, `p ≡ 3 (mod 4)` | everything |
| `L` | `2^446 - 13818066809895115352007386748515426880336692474882178609894547503885` | group order, RFC 9496 section 5 | scalars |
| `D` | `-39081` | the `d` of edwards448 | MAP |
| `DHAT` | `-39082` | `D - 1`, the `d` of Ê | curve equation |
| `TWO_DHAT` | `-78164` | `2·DHAT` | addition |
| `MINUS_FOUR_DHAT` | `156328` | `-4·DHAT` | Decode |
| `ONE_MINUS_TWO_D` | `78163` | `1 - 2·D` | MAP |
| `SQRT_MINUS_D` | below | the non-negative square root of `-D = 39081` | Decode, Encode |

`SQRT_MINUS_D` is the only constant that is not a small integer:

    SQRT_MINUS_D
      = 98944233647732219769177004876929019128417576295529901074099889598043702116001257856802131563896515373927712232092845883226922417596214
      = 0x22d962fbeb24f7683bf68d722fa26aa0a1f1a7b8a5b8d54b64a2d780968c14ba839a66f4fd6eded260337bf6aa20ce529642ef0f45572736

It is `39081^((p + 1) / 4) mod p`, negated if that is odd. Negative constants
stand for their residues: `DHAT = p - 39082`, and so on. The RFC's
`ONE_MINUS_D = 39082` and `INVSQRT_MINUS_D` are not needed on Ê.

To recompute everything, including the 56-bit limbs of each value:

    python3 tools/decaf448_ref.py --constants

The script computes `D`, `ONE_MINUS_TWO_D` and `SQRT_MINUS_D` from the
definitions in the table and asserts that they equal the numbers printed in
section 5.1 of the RFC, which `tools/rfc9496_extract.py` reads from the RFC's
text. `L` can only be taken from the RFC; the script checks that it is prime
and that it annihilates the generator.

## 3. The facts relied on

**Squares.** `-1`, `D` and `1 - D = 39082` are not squares modulo `p`; `-D` and
`DHAT` are. *(tested)*

**Orders.** `E` and Ê each have `4·l` points. Any elliptic curve over `F_p`
with a point of order `l` does, because Hasse's interval for the number of
points is shorter than `l` and contains `4·l`. *(tested: `l` is prime, the
interval, and a point of order `l` on each curve.)*

**One quartic, two curves.** Let `J` be the Jacobi quartic

    J :  t² = s⁴ + 2·(1 - 2·D)·s² + 1  =  (1 + s²)² - 4·D·s²  =  (1 - s²)² - 4·DHAT·s².

It maps to both curves by a 2-isogeny:

    φ (s, t) = ( 2s / (1 + s²),  (1 - s²) / t )    on E,
    φ̂ (s, t) = ( 2s / (1 - s²),  (1 + s²) / t )    on Ê.

These are the two cases `a = 1` and `a = -1` of one map,
`(2s / (1 + a·s²), (1 - a·s²) / t)`, onto `a·x² + y² = 1 + d·x²·y²` with
`a - 2d = 1 - 2·D`.

**An encoding is a point of `J`.** RFC 9496 Decode accepts `s` exactly when
`s < p`, `s` is non-negative and the right-hand side of `J` at `s` is a square.
The element it returns is represented by `φ(s, t)`, where `t` is the root for
which `2·s·SQRT_MINUS_D / t` is non-negative. *(tested)* The twisted Decode
returns the point `φ̂(s, t)` for the same `(s, t)`. *(tested)*

**Why the group is the same.** `φ` and `φ̂` are homomorphisms with kernels of
order 2, so their images are subgroups of order `2·l`: call them `2E` and `H`.
Both send `(0, -1)` to `(0, -1)`. On either curve, the points of `J` that land
in one pair `{P, P + (0, -1)}` are one coset of the 2-torsion of `J`, namely
`(s, t)`, `(-s, -t)`, `(1/s, -t/s²)`, `(-1/s, t/s²)`. Hence

    { φ(j), φ(j) + (0, -1) }   <->   { φ̂(j), φ̂(j) + (0, -1) }

is an isomorphism between the RFC's group `2E / {(0, 1), (0, -1)}` and
`H / {(0, 1), (0, -1)}`. The crate computes in the second group. Addition,
negation and scalar multiplication commute with the isomorphism, so results
encode identically. *(tested)*

**The shape of Ê.** Because `DHAT` is a square and `-DHAT` is not, Ê has
exactly two rational points at infinity. They have order 4 and double to
`(0, -1)`, which is the only rational point of order 2. *(tested for one of
them.)* So the rational points of Ê form a cyclic group of order `4·l`, and `H`
is its subgroup of doubles.

**Not relied on.** The 4-isogeny from `E` to Ê,
`(x, y) -> (2xy / (y² - x²), (y² + x²) / (2 - y² - x²))`, is *not* the
correspondence above: it carries a representative of `P` to a representative of
`2·P`. *(tested)* Do not use it, or conversion factors borrowed from Ed448
code, to move points between the two models.

## 4. The invariant

> Every point the crate holds is an affine point of Ê (so `Z ≠ 0`,
> `X·Y = Z·T`, `-X² + Y² = Z² + DHAT·T²`) that lies in `H`.

`H` has three equivalent descriptions *(tested against each other)*:

* the image of `φ̂`;
* the points `P` with `[l]P = (0, 1)` or `[l]P = (0, -1)`: the `l`-torsion and
  its translate by `(0, -1)`, `2·l` points in all;
* the affine points with `x = 0` or `1 - y²` a nonzero square.

Each group element has exactly two representatives, `P` and
`P + (0, -1) = (-X : -Y : Z : T)`. They encode to the same bytes and compare
equal. *(tested)* The identity is `(0, 1)` or `(0, -1)`.

The invariant holds by construction. Decode and MAP return values of `φ̂`,
possibly shifted by `(0, -1)`; the identity and the generator are in `H`; and
`H` is closed under addition, doubling and negation, hence under everything
built from them. It would break only if a point were built from coordinates
that did not come from Decode, MAP or arithmetic. The crate therefore exposes
no such constructor, and deserialisation always goes through Decode. The
hidden module `__internals`, which exists under the feature of that name for
the crate's own tests, is no exception: the one function in it that makes a
point from a field element is MAP, and it carries the limbs of its argument
before computing, so that any input is a field element.

**Why addition never fails.** The unified formulas compute

    x3 = (x1·y2 + y1·x2) / (1 + DHAT·x1·x2·y1·y2),
    y3 = (y1·y2 + x1·x2) / (1 - DHAT·x1·x2·y1·y2).

A denominator vanishes exactly when `P1 + P2` or `P1 - P2` is a point at
infinity. (For fixed `P1` the condition `DHAT·x1·x2·y1·y2 = ±1` cuts out at
most eight points `P2`, and the eight points `±P1 + T`, with `T` at infinity
over the algebraic closure, satisfy it.) The doubling formulas are the case
`P2 = P1`. `H` is a group, and its elements have order dividing `2·l` while the
rational points at infinity have order 4, so sums and differences of points of
`H` are never at infinity. In particular `P + P`, `P + (-P)`, `P + (0, 1)`,
`P + (0, -1)` and `P + (P + (0, -1))` all go through the one formula.
*(tested, and every addition and doubling the self-test performs checks its
denominators: about two million in a full run.)*

The invariant is load-bearing. For `P` in `H` and `c² = DHAT`, the point
`(1/(c·y), 1/(c·x))` is on Ê but outside `H`; adding it to `P` hits a zero
denominator, and Equals wrongly reports it equal to `P`. *(tested)*

This is the one way Ê differs from edwards25519 as curve25519-dalek uses it.
There `a = -1` is a square and the formulas are complete on the whole curve.
Here they are complete on `H` only, which is all the crate can hold. With that
understood, dalek's curve models and scalar multiplication algorithms carry
over with `d` replaced by `DHAT`.

## 5. Point arithmetic

The models are curve25519-dalek's. Extended `(X : Y : Z : T)`; projective
`(X : Y : Z)`; completed `((X : Z), (Y : T))`; cached
`(Y + X, Y - X, Z, 2·DHAT·T)`; affine cached `(y + x, y - x, 2·DHAT·x·y)`.

Addition of an extended point and a cached point, giving a completed point:

    PP   = (Y1 + X1) * (Y2 + X2)
    MM   = (Y1 - X1) * (Y2 - X2)
    TT2d = T1 * (2 * DHAT * T2)
    ZZ2  = 2 * Z1 * Z2          // 2 * Z1 for an affine cached point
    X3 = PP - MM
    Y3 = PP + MM
    Z3 = ZZ2 + TT2d
    T3 = ZZ2 - TT2d

Subtraction exchanges the first two entries of the cached point and negates
`TT2d`:

    PM   = (Y1 + X1) * (Y2 - X2)
    MP   = (Y1 - X1) * (Y2 + X2)
    TT2d = T1 * (2 * DHAT * T2)
    ZZ2  = 2 * Z1 * Z2
    X3 = PM - MP
    Y3 = PM + MP
    Z3 = ZZ2 - TT2d
    T3 = ZZ2 + TT2d

Doubling of a projective point, giving a completed point:

    XX  = X1^2
    YY  = Y1^2
    ZZ2 = 2 * Z1^2
    X3 = (X1 + Y1)^2 - (YY + XX)
    Y3 = YY + XX
    Z3 = YY - XX
    T3 = ZZ2 - (YY - XX)

A completed point becomes extended as `(X3·T3 : Y3·Z3 : Z3·T3 : X3·Y3)` and
projective by dropping the last entry. `Z3` and `T3` are the two denominators
of section 4, nonzero in `H`. Negation is `(-X : Y : Z : -T)`. The identity is
`(0 : 1 : 1 : 0)`, cached `(1, 1, 1, 0)`, affine cached `(1, 1, 0)`.

## 6. Encodings

### 6.1 Decode

1. Interpret the string as an unsigned integer `s` in little-endian
   representation. If the length of the string is not 56 bytes or if the
   resulting value is `>= p`, decoding fails.
2. If `IS_NEGATIVE(s)` returns `TRUE`, decoding fails.
3. Process `s` as follows:

       ss = s^2
       u1 = 1 - ss
       u2 = u1^2 - 4 * DHAT * ss

       (was_square, invsqrt) = SQRT_RATIO_M1(1, u2 * u1^2)

       u3 = invsqrt * u1
       u4 = 2 * s * u3

       x = u4 * invsqrt * u2
       y = (1 + ss) * u3
       y = CT_SELECT(-y IF IS_NEGATIVE(u4 * SQRT_MINUS_D) ELSE y)
       t = x * y

4. If `was_square` is `FALSE`, decoding fails. Otherwise return `(x, y, 1, t)`.

Here `u2` is the right-hand side of `J`, `u3 = ±1/t`, `x = 2s / (1 - s²)`
whatever the sign of the root, and the last selection makes `y = (1 + s²) / t`
for the `t` of section 3.

The accepted strings are exactly the RFC's. *(tested)* The one `s` that is
even and has `u1 = 0` is `s = p - 1`; there `SQRT_RATIO_M1(1, 0)` returns
`FALSE`, in agreement with the RFC, which rejects `p - 1` as a non-square. No
special case is needed, but the case must be tested.

### 6.2 Encode

A group element with internal representation `(x0, y0, z0, t0)` is encoded as
follows:

    u1 = (x0 + t0) * (x0 - t0)

    // Ignore was_square since this is always square.
    (_, invsqrt) = SQRT_RATIO_M1(1, u1 * x0^2)

    ratio = CT_ABS(invsqrt * u1)
    u2 = ratio * z0 - SQRT_MINUS_D * t0
    s = CT_ABS(invsqrt * x0 * u2)

Return the 56-byte little-endian encoding of the canonical representative of
`s`.

`u1 · x0² = x0⁴ · (1 - y²)`, a square on `H` by section 4. When `x0 = 0` the
function returns `invsqrt = 0` and `s = 0`: both representatives of the
identity encode as 56 zero bytes with no special case.

**Encoding a batch of doubles.** For an affine representative `(x, y)`, put
`h = 2 - y² + x²`. Section 5 gives the double as
`(2xy/(y²-x²), (y²+x²)/h)`. For `x ≠ 0`, its quartic lift under φ̂ in
section 3 has `s = x/y` and `t = h/y²`, by substitution in the isogeny.
Here `y ≠ 0` since −1 is nonsquare, and the doubling denominators are
nonzero on H. The decoder selects the lift with non-negative
`2s·SQRT_MINUS_D/t = 2xy·SQRT_MINUS_D/h`. If this is negative, the lift
`(1/s, -t/s²)` in the same coset reverses its sign. Taking the
non-negative representative of the selected s gives the encoding.

In projective coordinates put `H₂ = 2Z² - Y² + X²` and batch-invert
`XY·H₂`. With inverse `v`, the sign test uses
`2·SQRT_MINUS_D·(XY)²·v`, and the two candidate encodings before taking
the absolute value are `X²·H₂·v` and `Y²·H₂·v`. The zero-preserving
batch inversion gives `v = 0` for either identity representative, so the
same operations return the identity encoding.

### 6.3 Equals

Two internal representations `(x1, y1, z1, t1)` and `(x2, y2, z2, t2)` are
equal as group elements exactly when

    CT_EQ(x1 * y2, y1 * x2)

is `TRUE`. The identity is recognised by `x1 = 0`.

### 6.4 MAP and element derivation

MAP is defined on 56-byte strings:

1. Interpret the string as an unsigned integer in little-endian
   representation and reduce it modulo `p` to obtain a field element `t`.
   Values of `p` or more are accepted.
2. Process `t` as follows:

       r = -t^2
       u0 = D * (r - 1)
       u1 = (u0 + 1) * (u0 - r)

       (was_square, v) = SQRT_RATIO_M1(ONE_MINUS_TWO_D, (r + 1) * u1)
       v_prime = CT_SELECT(v IF was_square ELSE t * v)
       sgn     = CT_SELECT(1 IF was_square ELSE -1)
       s = v_prime * (r + 1)

       w0 = 2 * CT_ABS(s)
       w1 = s^2 + 1
       w2 = s^2 - 1
       w3 = v_prime * s * (r - 1) * ONE_MINUS_TWO_D + sgn

3. Return `(w0*w3, w2*w1, w2*w3, w0*w1)`.

Step 2 is the RFC's, word for word, and uses `D`, not `DHAT`. It computes the
point `(|s|, -w3)` of `J`. *(tested)* Step 3 carries that point to Ê where the
RFC carries it to `E`: the RFC returns `(w0*w3, w2*w1, w1*w3, w0*w2)`, which is
`φ(|s|, -w3)`, and the result above is `φ̂(|s|, -w3) + (0, -1)`. Only `Z` and
`T` differ. `Z = w2·w3` is never zero, because `J` has no point with `s = ±1`
(39082 is not a square) and none with `t = 0` (`D·DHAT` is not a square).

MAP returns the identity exactly when step 2 ends with `s = 0`, which happens
for seven field elements `t`:

* `t = 0`. Then `r = 0` and the ratio handed to `SQRT_RATIO_M1` is
  `ONE_MINUS_TWO_D / (D·DHAT)`, which is not a square, so `v_prime = t·v = 0`.
* `t = ±1`. Then `r + 1 = 0`.
* The four roots of `u1 = 0`: the square roots of `(1 - D) / D`, where
  `u0 + 1 = 0`, and of `D / (1 - D)`, where `u0 = r`.

In the last two cases `SQRT_RATIO_M1` is given a zero denominator and returns
`(FALSE, 0)`. None of the seven needs a special case, and the RFC's MAP sends
the same seven to the identity. *(tested)*

The element derivation function on a 112-byte string `b` computes
`P1 = MAP(b[0:56])` and `P2 = MAP(b[56:112])` and returns `P1 + P2`, by the
unified addition of section 5. `P1 = P2` is possible (`MAP(t) = MAP(-t)`) and
needs no special case.

It follows that the string of 112 zero bytes derives the identity, and so does
every string whose halves are both among the seven inputs above modulo `p`.
*(tested)* Uniform bytes hit such a string with negligible probability; a
constant chosen by hand can, so a fixed string is not a way to obtain a
generator.

### 6.5 Relation to the RFC's formulas

Decode above is the RFC's Decode with `1 + ss` and `1 - ss` exchanged, and
Encode is the RFC's Encode with `ONE_MINUS_D` (that is `a - d` for `a = 1`)
replaced by `-D` (that is `a - d` for `a = -1`), then simplified: `-D` is a
square, which lets `SQRT_MINUS_D` be pulled out of the inverse square root, and
Decode fixes the sign on `y` instead of on `x`. The unsimplified forms give the
same results. *(tested)*

## 7. The generator

The canonical generator is the element with encoding

    66666666 66666666 66666666 66666666 66666666 66666666 66666666
    33333333 33333333 33333333 33333333 33333333 33333333 33333333

Of its two representatives on Ê, the one of order exactly `l` is the natural
value for `DECAF_BASEPOINT_POINT`, since its multiples stay in the
`l`-torsion:

    x = 2^447 - 2^224 - 2^223
      = 0x7ffffffffffffffffffffffffffffffffffffffffffffffffffffffe80000000000000000000000000000000000000000000000000000000
    y = 0x8508de14f04286d48d06c13078ca240805264370504c74c393d5242c5045271414181844d73f48e5199b0c1e3ab470a1c86079b4dfdd4a64
      = 377713777653347146236792104846100366848996148111932555478444627119325414592190554491942001387217559549253112485759360936941341741238884

with `Z = 1` and `T = x·y`. Both coordinates are the non-negative roots of
`x² = 5/4` and `y² = 9/195414`. *(tested)*

Decode of the generator's encoding returns the *other* representative,
`(-x, -y)`. Compare decoded points with Equals, never by coordinates.

## 8. Constant-time notes

The Python model branches freely; an implementation must not, wherever the
data may be secret.

* **`SQRT_RATIO_M1`**: one fixed exponentiation, `was_square` by `CT_EQ`, the
  final sign by a conditional negation.
* **`IS_NEGATIVE`** is the low bit of the fully reduced value: serialise, then
  read bit 0 of the first byte. A value that is not fully reduced gives the
  wrong answer: `p + 1` is even, its residue 1 is odd.
* **Decode**: run step 3 unconditionally, replace the `IF` on `y` by a
  conditional negation, and reject at the end on the conjunction of three
  flags: the string equals the canonical encoding of `s` (compare the bytes
  after a round trip through the field element), `s` is non-negative, and
  `was_square`.
* **Encode**: two `CT_ABS`, each a conditional negation. No branch on
  `x0 = 0`.
* **MAP**: `v_prime` and `sgn` by conditional select on `was_square`, `w0` by
  conditional negation. No branch on the degenerate inputs of section 6.4
  (`t = 0`, `t = ±1`, `u1 = 0`); they produce `s = 0` and the identity by
  themselves.
* **Equals**: `CT_EQ` of the two products, on canonical bytes.
* **Addition**: the formulas are unified and exception-free on `H`, so table
  lookups by conditional select followed by one addition are safe for every
  operand pair. No doubling or identity special case is needed or allowed.

## 9. Checking an implementation

    python3 tools/decaf448_ref.py     # both models against RFC 9496 and each other
    python3 tools/check_spec.py       # the pseudo-code of this note against the model
    python3 tools/gen_vectors.py      # rewrite tests/vectors/field_*.txt and decaf_*.txt

`tools/README.md` describes the scripts and the vector files. The cases an
implementation is most likely to get wrong, all present in the vectors:

* `s = p - 1` in Decode (`decaf_invalid_encodings.txt`, tag `nonsquare`);
* `p + s` for a valid `s`, which a decoder that reduces first would accept
  (`noncanonical`), and `p - s`, which one that skips the sign check would
  accept (`negative`);
* inputs of `p` or more to MAP and to the element derivation function, which
  are reduced, not rejected (`decaf_map.txt`, `decaf_from_uniform_bytes.txt`);
* `t = 0` and the other inputs that MAP sends to the identity, and with them
  the all-zero input of the element derivation function (the same two files);
* equal and opposite halves in the element derivation function;
* sums that are the identity, and doubling by the addition formula
  (`decaf_add.txt`, `decaf_sub.txt`).

## 10. Where the crate implements this

| Section | Rust |
|---------|------|
| 2, constants | `src/backend/serial/u64/constants.rs`, under the names of the table |
| 4, the invariant | `ValidityCheck for EdwardsPoint` in `src/edwards.rs`; used by tests only |
| 5, point arithmetic | `src/backend/serial/curve_models/mod.rs` and `src/edwards.rs` |
| 6.1, Decode | `decode` in `src/decaf.rs`, behind `CompressedDecaf::decompress` |
| 6.2, Encode | `DecafPoint::compress` |
| 6.3, Equals | `ConstantTimeEq for DecafPoint`; the identity through `IsIdentity` |
| 6.4, MAP | `DecafPoint::elligator_decaf_flavor`, called twice by `DecafPoint::from_uniform_bytes` |
| 7, the generator | `TWISTED_BASEPOINT_POINT` in the backend constants, wrapped as `constants::DECAF_BASEPOINT_POINT`; its encoding is `constants::DECAF_BASEPOINT_COMPRESSED` |

The cached form multiplies `T` by `TWO_DHAT` as
`-(T.mul_small(MINUS_TWO_DHAT))`, a multiplication by the word 78164 and a
negation. `tools/gen_curve_constants.py` prints the generator and the tables
of `tests/rfc9496.rs`, and `tests/decaf_vectors.rs` runs every
`tests/vectors/decaf_*.txt` file.

The table names the serial code. On x86_64 the vector backend has the point
arithmetic of section 5 a second time, four field elements to a vector, in
`src/backend/vector/avx2/edwards.rs`; `docs/parallel-formulas.md` derives
that form from the formulas above. The scalar multiplications are built on
section 5 and add nothing to this specification: they are in
`src/backend/serial/scalar_mul/` and `src/backend/vector/scalar_mul/`, behind
the dispatch functions of `src/backend/mod.rs`. The multiples of the generator
that some of them read are points of this representation, generated in the
layout of each backend: `src/backend/serial/u64/basepoint_tables.rs` by
`tools/gen_tables.py`, and `src/backend/vector/avx2/basepoint_tables.rs` by
`tools/gen_avx2_tables.py`.
