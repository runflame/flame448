Vectorized point arithmetic: four field operations at a time.

This module is the vector backend of the crate.  It computes the same points
as the serial backend, by the same scalar multiplication algorithms, with
the arithmetic of the curve arranged differently: a doubling and an addition
are each two rounds of four independent field multiplications, and a round
is one multiplication of vectors that hold four field elements side by side.

* [`avx2`] has the field arithmetic on such vectors, the two point types
  built on it, and their constants.  Its own documentation is about limbs:
  their layout, the multiplication, the reduction, and the bounds.
* [`scalar_mul`] has the scalar multiplication algorithms of the serial
  backend, written for those point types.
* [`packed_simd`] has the wrappers of the vector registers.

This page derives the formulas and the order in which they occupy the four
lanes of a vector.  The idea is that of Hisil, Wong, Carter and Dawson, who
gave formulas for four processors in *Twisted Edwards Curves Revisited*
(2008), and of the vector backend of `curve25519-dalek`, which reads "four
processors" as "four lanes".  The schedule below is worked out anew for this
curve, whose constant and whose field leave different choices open.

# The curve and its addition law

The crate holds its points on the twisted Edwards curve

```text
Ê :  −x² + y² = 1 + d̂·x²·y²,        d̂ = −39082,
```

in extended coordinates (X : Y : Z : T), where x = X/Z, y = Y/Z and
X·Y = Z·T.  The sum of (x1, y1) and (x2, y2) is

```text
     x1·y2 + y1·x2                     y1·y2 + x1·x2
x3 = ─────────────────────,       y3 = ─────────────────────.
     1 + d̂·x1·x2·y1·y2                 1 − d̂·x1·x2·y1·y2
```

This one formula serves every pair of operands: equal points, opposite
points and the identity need no cases of their own.  On Ê it is not valid
for every pair of points of the curve, since a denominator vanishes when the
sum or the difference of the operands is a point at infinity.  The crate
holds points of one subgroup only, of order 2ℓ, in which that cannot happen;
`docs/decaf448-twisted.md` has the argument.  The vector backend is given
points of that subgroup and computes sums and doubles of them, so it never
leaves it, and nothing below has an exceptional case.

# Addition

Put the coordinates in.  With x_i = X_i/Z_i, y_i = Y_i/Z_i and
x_i·y_i = T_i/Z_i, all four parts of the law have the denominator Z1·Z2:

```text
x1·y2 + y1·x2 = (X1·Y2 + Y1·X2) / (Z1·Z2)
y1·y2 + x1·x2 = (Y1·Y2 + X1·X2) / (Z1·Z2)
1 ± d̂·x1·x2·y1·y2 = (Z1·Z2 ± d̂·T1·T2) / (Z1·Z2)
```

The two numerators come out of two products, by the sum and the difference
of

```text
S8 = (Y1 − X1)·(Y2 − X2) = Y1·Y2 + X1·X2 − (X1·Y2 + Y1·X2)
S9 = (Y1 + X1)·(Y2 + X2) = Y1·Y2 + X1·X2 + (X1·Y2 + Y1·X2)
```

and the two denominators out of two more:

```text
S10 = Z1·(2·Z2)
S11 = T1·(−2d̂·T2)
```

Then

```text
S12 = S9 − S8   = 2·(X1·Y2 + Y1·X2)
S13 = S9 + S8   = 2·(Y1·Y2 + X1·X2)
S14 = S10 + S11 = 2·(Z1·Z2 − d̂·T1·T2)
S15 = S10 − S11 = 2·(Z1·Z2 + d̂·T1·T2)
```

so that x3 = S12/S15 and y3 = S13/S14, and the sum in extended coordinates
is

```text
(X3 : Y3 : Z3 : T3) = (S12·S14 : S15·S13 : S15·S14 : S12·S13).
```

Indeed X3/Z3 = S12/S15, Y3/Z3 = S13/S14, and X3·Y3 = Z3·T3.  That is four
products, then sums and differences, then four products again.  In the
letters of the paper, S8, S9 and S10 are A, B and D, S11 is −C, and S12 to
S15 are E, H, F and G.

## The right operand is prepared

The first round multiplies (Y1 − X1, Y1 + X1, Z1, T1) by
(Y2 − X2, Y2 + X2, 2·Z2, −2d̂·T2).  The second quadruple depends on the
second point only.  It is the *cached* form of that point: computed once,
by one multiplication of (Y2 − X2, Y2 + X2, Z2, T2) by the small constants
(1, 1, 2, 78164), and used for every addition of the point.  The tables of
the scalar multiplications hold cached points.

The negation of (X : Y : Z : T) is (−X : Y : Z : −T).  In cached form this
exchanges the first two elements and changes the sign of the last, which
costs no multiplication.  A subtraction is the addition of the negated
cached point.

## The sign of the constant

The constant enters as −2d̂ = 78164 and not, as the law suggests and as the
serial backend has it, as 2d̂.  Two things are gained.

The first is that the cached form is made without a negation.  d̂ is a small
negative integer, so −2d̂ is a positive machine word, and the multiplication
by (1, 1, 2, 78164) is all there is to do.  (On edwards25519 the constant is
a fraction, −121665/121666, and the cached form of `curve25519-dalek` scales
the whole point by the denominator to keep the multipliers small.  Here
there is no denominator.)

The second is in the last round.  With S11 = T1·(−2d̂·T2), the sum
S10 + S11 and the difference S10 − S11 stand in places such that each of the
four final products has one sum and one difference for its factors:

```text
X3 = S12·S14        (S9 − S8)·(S10 + S11)
Y3 = S15·S13        (S10 − S11)·(S9 + S8)
Z3 = S15·S14        (S10 − S11)·(S10 + S11)
T3 = S12·S13        (S9 − S8)·(S9 + S8)
```

With the opposite sign, X3 would be the product of two differences.  This
matters because sums and differences are not reduced before they are
multiplied.  The vectors have four spare bits in a limb, and the
multiplication accepts factors whose sizes multiply to at most six times the
size of a reduced value (the notes of the [`avx2`] module prove this).  A
sum of two reduced values counts as two.  A difference counts as three,
because a − b is computed as a + (2p − b), without borrows.  A sum times a
difference is exactly what fits; two differences would not, and a reduction
would have to come between the two rounds.

So an addition is two vector multiplications and nothing else that touches
more than one limb at a time.

# Doubling

For P2 = P1 the law has x3 = 2xy / (1 + d̂·x²·y²) and
y3 = (y² + x²) / (1 − d̂·x²·y²).  The equation of the curve says that
1 + d̂·x²·y² = y² − x², which takes the constant out:

```text
     2·x·y                    y² + x²
x3 = ───────,           y3 = ─────────────.
     y² − x²                  2 − y² + x²
```

Everything here is made of the four squares

```text
S1 = X²,      S2 = Y²,      S3 = Z²,      S4 = (X + Y)²,
```

2·X·Y being S4 − S1 − S2.  Let

```text
S5 = S1 + S2             =   X² + Y²
S6 = S1 − S2             = −(Y² − X²)
S8 = S1 − S2 + 2·S3      =   2·Z² − Y² + X²
S9 = S1 + S2 − S4        = −2·X·Y
```

Then x3 = S9/S6 and y3 = S5/S8, and the double is

```text
(X3 : Y3 : Z3 : T3) = (S8·S9 : S5·S6 : S8·S6 : S5·S9).
```

Four squares, sums and differences, four products.  The coordinate T of the
operand is not used: its lane computes (X + Y)².

The serial backend arrives at the same point with the signs of S6 and S9
turned, that is, with all four coordinates negated.  The two results are the
same point of the curve.

Here the linear step does need a reduction.  S8 is a sum of five terms and
S9 of four, and their product alone would be more than three times what the
multiplication accepts.  The four sums are reduced once, by a step that
moves one carry out of each limb and involves no multiplication, and then
multiplied.

# The lanes

A vector has lanes A, B, C and D, one for each of its four field elements.
Every round does the same thing in all four lanes: this is what makes a
round one vector operation.  The steps between the rounds, which add in one
lane and subtract in another, are done on whole vectors too: by shuffling
the lanes, by blending two vectors lane by lane, and by an operation that
turns (a, b, c, d) into (b − a, b + a, d − c, d + c).

The addition of the extended point (X1 : Y1 : Z1 : T1) and the cached point
(Q0, Q1, Q2, Q3):

```text
                          A           B           C           D
the point                 X1          Y1          Z1          T1
differences and sums      Y1 − X1     Y1 + X1     T1 − Z1     T1 + Z1
A, B of that; C, D kept   Y1 − X1     Y1 + X1     Z1          T1
× the cached point        Q0          Q1          Q2          Q3
                        = S8          S9          S10         S11
C and D exchanged         S8          S9          S11         S10
differences and sums      S9 − S8     S9 + S8     S10 − S11   S10 + S11
                        = S12         S13         S15         S14
left factors              S12         S15         S15         S12
× right factors           S14         S13         S14         S13
                        = X3          Y3          Z3          T3
```

The doubling of (X : Y : Z : T):

```text
                          A           B           C           D
operands                  X           Y           Z           X + Y
squares, D negated        S1          S2          S3          −S4
+ S1 everywhere, and      S1 + S2     S1 − S2     S1 − S2     S1 + S2
  ± S2, 2·S3, −S4                                 + 2·S3      − S4
                        = S5          S6          S8          S9
reduced
left factors              S8          S5          S8          S5
× right factors           S9          S6          S6          S9
                        = X3          Y3          Z3          T3
```

The fourth square is negated inside the squaring, where it costs one
subtraction of limbs, so that S9 is a sum.  Of the terms of the four sums
only −S2 is then left to negate.

The preparation of a cached point:

```text
                          A           B           C           D
the point                 X           Y           Z           T
differences and sums      Y − X       Y + X       T − Z       T + Z
A, B of that; C, D kept   Y − X       Y + X       Z           T
× small constants         1           1           2           78164
                        = Q0          Q1          Q2          Q3
```

# What an operation costs

Counted in field operations, the serial backend spends four squarings and
three or four multiplications on a doubling, and seven or eight
multiplications on an addition, the smaller numbers being for results whose
T is not needed.  It keeps separate types for the intermediate forms in
order to skip that one multiplication, and a table form with Z = 1 that
saves another.

Here a doubling is one vector squaring and one vector multiplication, and an
addition is two vector multiplications.  Nothing is gained by leaving a lane
idle, so the backend has two point types and no others: the result of every
operation is a full extended point, and a cached point is always projective.
The scalar multiplication loops are correspondingly plainer than their
serial counterparts.

How the time of a vector multiplication compares with that of four serial
ones depends on the processor, and has to be measured there.

# Where things are

| what                                         | where                         |
|----------------------------------------------|-------------------------------|
| four field elements in vectors               | [`avx2::field`]               |
| `ExtendedPoint`, `CachedPoint`, their tables | [`avx2::edwards`]             |
| the identity, the multiples of p, the table of the generator | [`avx2::constants`] |
| the scalar multiplications                   | [`scalar_mul`]                |
| the choice between this backend and the serial one | [`backend`](crate::backend) |

The lookup tables are the generic ones of the crate, instantiated with
`CachedPoint`.  With the `precomputed-tables` feature, the odd multiples of
the generator for the double-base multiplication are a constant.  The file
that holds it is written by `tools/gen_avx2_tables.py`, which evaluates the
formulas of this page in Python, and a test compares it with the table that
the constructor builds.

# Safety

The functions of this module are compiled for AVX2 whatever the rest of the
build targets, and they are safe functions as far as the compiler is
concerned.  Running one on a processor without AVX2 is undefined behaviour
all the same.  They are called from one place, the dispatch of
[`backend`](crate::backend), and only after the processor has been asked.
