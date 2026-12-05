Field arithmetic on AVX2: four elements of GF(2^448 − 2^224 − 1) side by side.

These notes describe the type `FieldElement28x4` of the `field` module: how
it lays four field elements out in 256-bit vectors, how it multiplies and
reduces them, and why no lane of a vector can overflow as long as the type is
used within the bounds stated here.  The point arithmetic of the vector
backend is written in terms of this type alone, and the last sections say
what it has to respect and how the whole is built and tested.

# Representation

The field is the integers modulo p = 2^448 − 2^224 − 1.  With φ = 2^224 the
modulus is p = φ² − φ − 1, so that

```text
φ² ≡ φ + 1   (mod p),          2^448 ≡ 2^224 + 1   (mod p).
```

An element is written with sixteen limbs in radix 2^28,

```text
x = x_0 + x_1·2^28 + x_2·2^56 + … + x_15·2^420,
```

each limb in a 32-bit lane.  The serial backend uses eight limbs in radix
2^56, so its limb j is x_2j + 2^28·x_(2j+1): passing between the two
representations only regroups digits.

The radix is chosen for the instruction `vpmuludq`, which multiplies the low
32 bits of each 64-bit lane of its operands into four 64-bit products.  A
28-bit limb leaves four bits of a 32-bit lane free, and the product of two
limbs leaves eight bits of a 64-bit lane free.  That room is what lets
additions go without carries and lets the columns of a product be summed
before anything is reduced.  It is also all the room there is, and the
section on bounds below accounts for every bit of it.

The limbs of an element are in general *not* below 2^28.  Any sixteen 32-bit
values are a valid element, standing for the sum above modulo p, and one
field element has many representations.

# Layout of the lanes

Four elements a, b, c, d are held in eight vectors of eight 32-bit lanes.
Vector i carries limb i of the four elements in its even lanes and limb
i + 8 in its odd lanes:

```text
 lane       0     1      2     3      4     5      6     7
vector 0   a_0   a_8    b_0   b_8    c_0   c_8    d_0   d_8
vector 1   a_1   a_9    b_1   b_9    c_1   c_9    d_1   d_9
   ⋮
vector 7   a_7   a_15   b_7   b_15   c_7   c_15   d_7   d_15
```

Seen as four 64-bit lanes, a vector gives one lane to each element, with
limb i in the low half of the lane and limb i + 8 in the high half.

This is the layout that the multiplication wants:

* The two halves of an element split at φ = 2^(28·8), x = x_lo + φ·x_hi, are
  the two parities of the lanes.  `vpmuludq` reads the even lanes and
  ignores the odd ones, so the low half is in place as it is; one 64-bit
  shift right by 32 (`vpsrlq`) brings the high half there; one 32-bit
  addition of the two makes x_lo + x_hi for the middle product of
  Karatsuba's method.
* A product comes out as 64-bit lanes, one column of the result per vector
  and element.  Once carried, column i + 8 goes back beside column i with
  one shift (`vpsllq`) and one addition.
* A carry from limb i to limb i + 1 goes from vector i to vector i + 1 in the
  same lane, for both halves at once.  Lanes are crossed in one place only,
  on leaving vector 7: the carry of limb 7 goes to limb 8, and the carry of
  limb 15 wraps around to limbs 8 and 0.
* An element is the same 64-bit lane of every vector, so rearranging the
  four elements is one `vpermq` per vector, replacing some of them one
  `vpblendd`, and selecting between two vectors an `and` and two `xor`.

The layout of the AVX2 backend of `curve25519-dalek` pairs neighbouring
limbs, 2i and 2i + 1, in a vector.  That makes packing and unpacking the
simplest, since a pair is one limb of the serial backend, but every
multiplication must then spread both operands out into 64-bit lanes first.
Pairing limbs i and i + 8 moves that work out of the multiplication into
`new` and `split`, which run once per conversion and not once per field
operation, and puts the two halves of the split at φ where the instructions
find them.  A layout with one 64-bit lane per limb (sixteen vectors) would
need no unpacking at all but would double the cost of every addition,
negation, shuffle and blend.

# Multiplication

Write the operands as x = x_lo + x_hi·φ and y = y_lo + y_hi·φ, eight limbs
to a half, and let

```text
low = x_lo·y_lo,      high = x_hi·y_hi,      mid = (x_lo + x_hi)·(y_lo + y_hi).
```

Then, since φ² ≡ φ + 1,

```text
x·y = low + (mid − low − high)·φ + high·φ²
    ≡ (low + high) + (mid − low)·φ.
```

This is Karatsuba's method with the reduction folded in.  With this modulus
the high·φ that high·φ² turns into cancels the −high·φ of the method, so the
folded product has one subtraction where the method in general has two.
Each of the three products is of eight limbs by eight, computed by the
schoolbook method as fifteen columns, column k being the sum of the products
of limbs whose indices add up to k.  That takes 3·64 = 192 `vpmuludq` in
place of the 256 of a plain sixteen by sixteen product.

The columns of low + high land on limbs 0 to 14.  Those of mid − low start
at limb 8; its columns 8 to 14 stand at φ² and above and are counted twice,
once at φ and once at 1.  With column 15 of a product read as zero, the
sixteen columns of the result are, for k = 0, …, 7,

```text
z[k]     = low[k] + high[k] + (mid[k + 8] − low[k + 8])
z[8 + k] = (mid[k] − low[k]) + mid[k + 8] + high[k + 8]
```

Nothing here needs signed numbers.  A term of mid is
(x_i + x_(i+8))·(y_j + y_(j+8)), which is the term x_i·y_j of low in the same
column plus three more products, so each difference `mid[k] − low[k]` is a
sum of products and is formed first; everything else is added.

Squaring uses the same recombination with three squares of eight limbs, in
which a product of two different limbs is computed once from a doubled limb:
3·36 = 108 multiplications.  Multiplying the four elements by four small
constants needs no recombination at all: column i is limb i times the
constant, sixteen multiplications.

# Reduction

Two routines carry.

`reduce64` finishes every multiplication.  It takes sixteen 64-bit columns
and moves what each has above 28 bits to the next, in four chains of four
columns that run side by side (0 → 1 → 2 → 3, 4 → 5 → 6 → 7, and so on).  The
last column of each chain then hands over to the first column of the next,
and column 15 to columns 8 and 0, because its carry counts multiples of
2^448 ≡ 2^224 + 1.  One more carry out of columns 0, 4, 8 and 12 leaves
everything within 32 bits.

`reduce` works on the 32-bit limbs of an element as it is.  It takes the
carries of all sixteen limbs at once, each below 2^4, and adds each to the
limb above, the carry of limb 15 again going to limbs 8 and 0.  It is a
single step, not a chain: a limb keeps its low 28 bits and receives one
small carry, limb 8 two.

Neither produces a canonical result.  The canonical encoding is the business
of the serial field, after `split`.

# Bounds

A vector is *bounded with b* when every limb of its four elements is below
2^(28 + b), and *reduced* when every limb is below 2^28 + 2^10.  A reduced
vector is bounded with b < 0.00001.  The largest limb of a reduced vector,
U = 2^28 + 2^10 − 1, is the *unit* in which the room is counted below.

| routine                | accepts                            | returns                              |
|------------------------|------------------------------------|--------------------------------------|
| `new`, `splat`         | loose serial elements              | reduced (limbs below 2^28 + 2^5)     |
| `split`                | any limbs                          | tight if b < 0.99, loose if b < 3.99 |
| `shuffle`, `blend`, `conditional_select` | any limbs        | the same limbs, moved                |
| `a + b`                | sums of limbs below 2^32           | the sums of the limbs                |
| `negate_lazy`          | limbs up to 2^29 − 4 (b < 0.999)   | limbs up to 2^29 − 2 (b < 1)         |
| `diff_sum`             | limbs up to 2^29 − 4 (b < 0.999)   | b < 1.59 if the operand is reduced   |
| `-a`                   | limbs up to 2^32 − 32 (b < 3.999)  | reduced (limbs below 2^28 + 2^5)     |
| `reduce`               | any limbs                          | reduced (limbs below 2^28 + 2^5)     |
| `a * b`                | 38·X·Y ≤ 2^64 − 2^37 (b_a + b_b ≤ 2.75) | reduced                         |
| `square`               | 38·X² ≤ 2^64 − 2^37 (b ≤ 1.375)    | reduced                              |
| `square_and_negate_D`  | as `square`                        | A, B, C reduced; D with b < 1        |
| `a * (c_0, c_1, c_2, c_3)` | any limbs, constants below 2^31 | reduced                             |

X and Y are the largest limbs of the two elements that meet in a product,
and both must be below 2^31.  "Tight" and "loose" are the bounds of the
serial field: limbs below 2^57 and below 2^60.

Nothing reduces unless the table says so, and in a release build nothing
checks.  The rest of this section shows that within these bounds no lane
wraps around.

## Additions and negations

An addition adds lane to lane, so it is exact as long as the sums fit 32
bits.  Fifteen reduced values can be summed, since 15·U < 2^32 < 16·U.

Negation subtracts from a multiple of p written with all sixteen limbs
scaled alike.  In radix 2^28 every limb of p is 2^28 − 1 except limb 8,
which is 2^28 − 2; so the limbs of 2p are 2^29 − 2 with 2^29 − 4 for limb 8,
and those of 16p are 2^32 − 16 with 2^32 − 32 for limb 8.  A subtraction of
lanes is exact when no limb of the operand exceeds the limb it is subtracted
from, hence the two preconditions: `negate_lazy` computes 2p − x from limbs
up to 2^29 − 4 and leaves limbs up to 2^29 − 2, and the reducing negation
computes 16p − x from limbs up to 2^32 − 32 and carries.  16p is the largest
multiple of p that can be written this way in 32-bit lanes.

`diff_sum` turns (A, B, C, D) into (B − A, B + A, D − C, D + C) with one
lazy negation.  From a reduced operand the differences have limbs below
2^29 + U, less than three units, and the sums at most two units.

A lazy negation of a reduced value therefore counts as two units, and a
difference of two reduced values as three.

## The columns of a product

Let X and Y be the largest limbs of the two operands, both below 2^31.

The sums of the halves, x_i + x_(i+8), are below 2^32 and fit their lanes.
Every `vpmuludq` multiplies two 32-bit lanes into a 64-bit lane, which is
exact.  A term of low or high is at most X·Y.  A term of mid is at most
4·X·Y, and exceeds the term of low it is paired with by a sum of three
products, at most 3·X·Y.  Column j of an eight by eight product has n(j)
terms, where n(j) = j + 1 up to j = 7 and n(j) = 15 − j from there.  So in
the recombination of the previous section, for k = 0, …, 6,

```text
z[k]     ≤ (2·n(k) + 3·n(k + 8))·X·Y = (23 − k)·X·Y
z[7]     ≤  2·n(7)·X·Y               = 16·X·Y
z[8 + k] ≤ (3·n(k) + 5·n(k + 8))·X·Y = (38 − 2k)·X·Y
z[15]    ≤  3·n(7)·X·Y               = 24·X·Y
```

and the columns of mid themselves are at most 32·X·Y.  These are the
weights of the plain product folded with 2^448 ≡ 2^224 + 1: Karatsuba's
method costs nothing in the bounds.  The heaviest column is `z[8]`, with
38·X·Y.  Every lane of the computation holds a sum of non-negative terms
that is part of one of these totals, so if 38·X·Y fits 64 bits nothing wraps
on the way.

The precondition of the multiplication is

```text
X, Y < 2^31      and      38·X·Y ≤ 2^64 − 2^37,
```

the second part being what the carry chain asks for.  Since
38·2^58.75 < 2^63.999, operands bounded with b_a and b_b satisfy it whenever
b_a + b_b ≤ 2.75, whichever of the two has the larger limbs.  For a square,
b ≤ 1.375.  In units: the sum of m reduced values can be multiplied by the
sum of n reduced values exactly when m·n ≤ 6, because
38·6·U² < 2^64 − 2^37 < 38·7·U²; and a sum of two can be squared, a sum of
three cannot.

In the multiplication by small constants a column is one limb, below 2^32,
times a constant below 2^31: below 2^63 whatever the limbs are.

## The carry chain

Let every column be at most 2^64 − 2^37 on entry to `reduce64`.

* In the three rounds of the four chains a carry is below 2^36, and each
  column receives one carry before its own is taken:
  2^64 − 2^37 + 2^36 does not wrap.  After them columns 0 to 2, 4 to 6,
  8 to 10 and 12 to 14 are below 2^28.
* Columns 3, 7 and 11 then carry into columns 4, 8 and 12, which were cut to
  28 bits in the first round, and column 15 into columns 0 and 8.  Columns
  0, 4 and 12 are now below 2^28 + 2^36, and column 8, which received two
  carries, below 2^28 + 2^37.
* The last carries, out of columns 0, 4, 8 and 12, are at most 2^8, and 2^9
  for column 8.  They land on columns 1, 5, 9 and 13, which were below 2^28.

The result has limbs 1, 5, 9 and 13 below 2^28 + 2^10 and all others below
2^28: it is reduced.

In `reduce` a limb is any 32-bit value, a carry is below 2^4, and a limb
ends below 2^28 + 2^4, limb 8 below 2^28 + 2^5.

## Checking

Under debug assertions every routine checks the limbs it is given against
its precondition, element by element, and panics outside it.  Vector
arithmetic wraps without a trace, so this is what catches a formula that
outgrows its budget on ordinary inputs, and not only on the rare inputs that
happen to overflow.

# The point formulas within the bounds

The point arithmetic of the `edwards` module uses the parallel formulas for
a twisted Edwards curve with a = −1, which the documentation of the `vector`
module derives.  The vector backend of `curve25519-dalek` has room for
b < 2.5 in one operand of a multiplication and b < 1.75 in the other, and
its formulas need no reduction between their multiplications.  Here the two
operands share 2.75 bits, six units, and the formulas are arranged to live
within that: the addition by the choice of what a cached point holds, the
doubling with one call of `reduce`.

The points themselves are kept reduced: every coordinate of an extended
point comes out of a multiplication or of `new`.  Units are in the
right-hand column.

**Doubling.**  From (X, Y, Z, T):

```text
(X, Y, Z, X + Y)                                     1, 1, 1, 2
(S1, S2, S3, −S4) = square_and_negate_D              1, 1, 1, 2
S5 = S1 + S2                                         2
S6 = S1 − S2        = S1 + (2p − S2)                 3
S8 = S1 − S2 + 2·S3 = S6 + S3 + S3                   5
S9 = S1 + S2 − S4   = S5 + (−S4)                     4
(S5, S6, S8, S9) = reduce                            1, 1, 1, 1
(X', Y', Z', T') = (S8·S9, S5·S6, S8·S6, S5·S9)
```

The squares are of sums of at most two units.  The fourth square is negated
lazily after its reduction, because a column of a square may fill its 64
bits and leave no multiple of p to subtract it from.  Unreduced, the last
products would be of 5 by 4 units.  The result is the point that the serial
doubling computes with all four coordinates negated, which is the same
point of the curve.

**Caching.**  The second operand of an addition is prepared as
(Y − X, Y + X, 2·Z, −2·d̂·T), with −2·d̂ = 78164:

```text
(Y − X, Y + X, Z, T) by diff_sum                     3, 2, 1, 1
… * (1, 1, 2, 78164)                                 reduced
```

The multiplication by small constants accepts any limbs.  A cached point is
negated by exchanging its first two elements and negating the fourth
lazily, which leaves units 1, 1, 1, 2.  It must not be negated twice: the
lazy negation does not accept its own result.  A subtraction and a table
lookup each negate a stored point once and use the result in one addition.

**Addition** of an extended point and a cached point (Q0, Q1, Q2, Q3):

```text
(Y − X, Y + X, Z, T) by diff_sum                     3, 2, 1, 1
(S8, S9, S10, S11) = … * (Q0, Q1, Q2, Q3)            3·1, 2·1, 1·1, 1·2 ≤ 6
(S8, S9, S11, S10) by a shuffle                      1, 1, 1, 1
(S12, S13, S15, S14)
    = (S9 − S8, S9 + S8, S10 − S11, S10 + S11)       3, 2, 3, 2
(S12, S15, S15, S12) and (S14, S13, S14, S13) by shuffles
(X', Y', Z', T') = (S12·S14, S15·S13, S15·S14, S12·S13)
                                                     3·2, 3·2, 3·2, 3·2 ≤ 6
```

Every one of the last four products is of a difference by a sum, so the
addition has no reduction between its two multiplications.  This is what the
sign of the fourth element of a cached point is chosen for.  With 2·d̂·T
there, S10 − S11 and S10 + S11 would change places, S12·S14 would be a
product of two differences, 3 by 3 units, and `reduce` would have to come
first.

The unit tests of the `field` module run these three computations at the
edges of their bounds against the serial field, and those of the `edwards`
module run them on points of the curve against the serial point arithmetic.

# Safety and the choice of backend

The vector backend exists on x86_64 only.  Its functions are compiled for
AVX2 one by one, whatever the build as a whole targets, through the
attributes `unsafe_target_feature` and `unsafe_target_feature_specialize`
of the `curve25519-dalek-derive` crate.  The attributes leave a function
safe to call, and that is the one promise the compiler does not check: no
function of this backend may run on a processor without AVX2.

The `backend` module keeps that promise.  All scalar multiplication of the
crate passes through its dispatch functions, each of which asks
`get_selected_backend` and calls the vector code only if the answer is
`BackendKind::Avx2`.  The answer is found as follows.

* On x86_64, the processor is asked whether it has AVX2, once, with the
  `cpufeatures` crate, and the answer is kept.
* A build that enables AVX2 for the whole crate (`-C target-feature=+avx2`,
  or a `target-cpu` that has it) knows the answer when compiling: the query
  is the constant `true`, and the serial arm of each dispatch is dead code.
* On any other architecture the vector backend is not compiled, and the
  only answer is `BackendKind::Serial`.
* The same holds on x86_64 in a build with the compiler flag
  `--cfg decaf448_backend="serial"`, which is how the serial backend is
  forced there.

The vector backend runs the scalar multiplications that do not read a
basepoint table: `point * scalar`, the constant-time and the variable-time
sums of products, the sums with precomputed tables, and a·A + b·B.  Scalars,
single field elements, encoding and decoding, the addition of two points,
and the multiplication through a `DecafBasepointTable`, which is what
`mul_base` uses with the `precomputed-tables` feature, are those of the
serial backend whichever is selected.

Both backends compute, for the same scalars and points, the same point of
the curve.

# Building and testing

There are three configurations, and a change to this backend should pass in
all of them.  From the root of the workspace:

```text
# native, or any non-x86_64 target: the vector code is compiled out
cargo test -p decaf448 --all-features

# x86_64, backend chosen at run time
cargo test -p decaf448 --all-features --target x86_64-apple-darwin

# x86_64, AVX2 enabled at compile time
CARGO_TARGET_DIR=target/x86-avx2 RUSTFLAGS="-C target-feature=+avx2" \
    cargo test -p decaf448 --all-features --target x86_64-apple-darwin
```

A fourth is the second with the serial backend forced, which checks that
the override builds and that the suite passes on the serial code of an
x86_64 build:

```text
CARGO_TARGET_DIR=target/x86-serial RUSTFLAGS='--cfg decaf448_backend="serial"' \
    cargo test -p decaf448 --all-features --target x86_64-apple-darwin
```

The unit tests of the vector code call its functions directly, with no
run-time check to hide behind, so they exist only in the third configuration
(`cfg(target_feature = "avx2")`).  Those of the field arithmetic compare
every operation with the serial field, on random values, on the edges of the
field and of the representation, at the largest limbs each routine accepts
and one step beyond.  Those of the point arithmetic and of the scalar
multiplications compare with the serial backend, called by name, and with
sums taken bit by bit.  Run them in the dev profile, where the debug
assertions on the bounds are on, and with `--release`, where they are off.

In that configuration the rest of the suite, which goes through the public
API, runs on the vector backend as well.  Since the two backends give the
same results, a suite that silently ran on the serial one would pass just
the same, and three things guard against that.  The tests of the `backend`
module assert that a build for AVX2 selects the vector backend.  They also
check each dispatch function for where its computation ran, by a count that
the vector code keeps in test builds.  And `tests/backend_selection.rs`
asserts the name of the selected backend from outside the crate.

In both x86_64 configurations one more test compares the run-time query with
that of the standard library.  The standard library says yes only if the
processor has AVX2 and the operating system has enabled the 256-bit
registers, and the query of the crate has to mean the same, or a machine
with the first and not the second would fault on its first vector
instruction.  `cpufeatures` checks both from its version 0.2.8 on, and a test
of `tests/backend_selection.rs` keeps the manifest from admitting an older
one.

The tables of the two backends differ in size, and the documentation quotes
the figures: 12 kB and 16 kB of heap for a static point of a precomputation,
98 kB and 115 kB of constants.  The tests of the `backend` module hold the
types and the constants to them, and `tests/precomputation_memory.rs`
measures what a precomputation allocates on the backend in use.

On an Apple Silicon machine the x86_64 test binaries run under Rosetta 2.
Rosetta executes AVX2 instructions but does not report AVX2 in the way the
run-time detection expects, so the second configuration takes the serial
path there, and only the third exercises the vector code.  The separate
target directories keep the x86_64 configurations from rebuilding each
other.  Timings taken under Rosetta say nothing about real hardware.

The second configuration thus means something only on a processor with
AVX2, and a run on one says so: with `DECAF448_EXPECT_BACKEND=avx2` in the
environment of the tests, `tests/backend_selection.rs` fails if the serial
backend was selected.  What that configuration has and the third lacks is
the boundary between the two kinds of code.  Each vector function is
compiled for AVX2 by its own attribute, and its callers, the dispatch
functions and the generic table lookups among them, are compiled without.
In the third everything is compiled for AVX2 and there is no such boundary.
The README of the workspace says how far the second has been tested on the
vector backend.
