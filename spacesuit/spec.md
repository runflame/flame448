# Cloak

_Cloak_ is a protocol for confidential assets based on the [Bulletproofs](https://crypto.stanford.edu/bulletproofs/) zero-knowledge proof system. _Cloaked transactions_ exchange values of different “asset types” (which we call [flavors](#flavor)).

This document specifies Cloak over the `decaf448` group of [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496), as the `spacesuit` crate in this directory implements it. Group elements and [scalars](#scalar) take 56 bytes each.

* [Requirements](#requirements)
* [Future directions](#future-directions)
* [Definitions](#definitions)
    * [Scalar](#scalar)
    * [Signed integer](#signed-integer)
    * [Value](#value)
    * [Quantity](#quantity)
    * [Flavor](#flavor)
    * [Commitment](#commitment)
    * [Challenge](#challenge)
    * [Gadget](#gadget)
    * [Transaction](#transaction)
    * [K-scalar shuffle](#k-scalar-shuffle)
    * [K-value shuffle](#k-value-shuffle)
    * [Pad](#pad)
    * [Mix](#mix)
    * [K-mix](#k-mix)
    * [K-merge](#k-merge)
    * [K-split](#k-split)
    * [Range proof](#range-proof)
* [Converting boolean expressions](#converting-boolean-expressions)
* [Computing assignments](#computing-assignments)


## Requirements

#### Soundness

A verifier who accepts the proof of a transaction knows that the transaction is balanced _per flavor_.

Assumptions:
1. The [quantities](#quantity) of the inputs are [scalars](#scalar) in the range of a [signed integer](#signed-integer).
2. A transaction has fewer than 2^64 inputs and outputs, so that sums of quantities cannot wrap around the group order. (A sum of fewer than 2^64 quantities is below 2^128 in absolute value, and the group order is above 2^445; the bound leaves a wide margin.)

Guarantees:
1. No non-zero output quantity is created from nothing, and no non-zero input quantity is dropped.
2. No non-zero quantity is transmuted from one [flavor](#flavor) to another.
3. For each [flavor](#flavor), the sum of the input quantities equals the sum of the output quantities.
4. Each output [quantity](#quantity) lies in the non-negative range `[0, 2^64-1]`.

#### Secrecy

The protocol keeps the values secret, and it keeps secret how the flavors are distributed among them.
Any two transfers with `M` inputs and `N` outputs look the same to the verifier.

Note: hiding the metadata (for example, which outputs of one transaction are spent by which other transaction)
is outside the scope of the protocol. A system that solves that problem at a higher level can use Cloak as a building block.

## Definitions

### Scalar

An integer mod `l`, where `l` is the order of the `decaf448` group:

    l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885

A scalar is written as 56 bytes, the little-endian encoding of its representative in `[0, l)`.

### Signed integer

An integer in the range `[-2^64+1, 2^64-1]`.

As a [scalar](#scalar), a non-negative integer `x` is `x` itself and a negative integer `-x` is `l - x`.
The range is so much smaller than `l` that the two signs never meet: the scalars of the negative integers
start above `2^445`, far from the 64-bit integers.

### Value

A _value_ `v` is a tuple `(q, f)` of an untyped [quantity](#quantity) `q` and of the type information `f`,
which we call the [flavor](#flavor).

Throughout this specification the word _value_ means the typed quantity `(q, f)`,
and the word _quantity_ means the untyped quantity `q`.

A value is encrypted with two Pedersen [commitments](#commitment), one for each component.

### Quantity

A [signed integer](#signed-integer) `q`: the numeric amount of a [value](#value).

Note: the quantity of an input may be negative. All the outputs of a transaction are proven to be non-negative.

### Flavor

A [scalar](#scalar) `f` that identifies the asset type of a [value](#value).

[Values](#value) of different flavors cannot be merged, and a value of one flavor cannot be turned into a value of another.

### Commitment

A Pedersen commitment to a [scalar](#scalar) `v` with a blinding factor `r`, itself a random scalar:

    V = v·B + r·B_blinding

`B` is the `decaf448` base point. `B_blinding` is the group element derived from 112 bytes of SHAKE256 output
on the 56-byte encoding of `B`.

A commitment is transmitted as the 56-byte encoding of the group element `V`.
A committed [value](#value) is 112 bytes: the commitment to the quantity and the commitment to the flavor.

### Challenge

A [scalar](#scalar) that the prover cannot predict when it commits to its secrets.

Challenges come out of the [Merlin](https://merlin.cool) transcript of the proof, after the commitments
to the values and to the variables allocated before the challenge have gone into it.
For one challenge, 112 bytes are read from the transcript under a label, taken as a little-endian integer
and reduced mod `l`. The gadgets of this protocol use three labels:

    "mix challenge"                 [mix]
    "k-value shuffle challenge"     [K-value shuffle]
    "shuffle challenge"             [K-scalar shuffle]

Merlin is built on STROBE-128. Challenges therefore give the protocol about 128 bits of security,
although the group alone would give about 224.

### Gadget

A gadget is a set of constraints on a number of variables.
A gadget can be built out of other gadgets.

The variables are those of the Bulletproofs constraint system: the external variables behind the
[commitments](#commitment), and the two inputs and the output of each _multiplier_ that a gadget allocates.
A multiplier that is allocated after a [challenge](#challenge) may use the challenge in its inputs.

### Transaction

A transaction is the [gadget](#gadget) for a transfer of `M` input [values](#value) into `N` output [values](#value), with `M > 0` and `N > 0`.

A transaction consists of:

1. An [M-value shuffle](#k-value-shuffle), which proves that the input [values](#value) are regrouped by [flavor](#flavor), ready for the merge.
2. An [M-merge](#k-merge), which proves that all the [values](#value) of one [flavor](#flavor) are merged into one.
3. A [K-value shuffle](#k-value-shuffle) with [padding](#pad), where `K = max(M,N)`, which proves that the merged [values](#value) are carried over to the split as they are, whatever their order. The shorter side of this gadget is filled up with zero values.
4. An [N-split](#k-split), which proves that the [value](#value) of each [flavor](#flavor) is split into the required number of smaller values.
5. An [N-value shuffle](#k-value-shuffle), which proves that the [values](#value) reach the outputs unchanged, in an arbitrary order.
6. `N` [range proofs](#range-proof), which prove that each output [quantity](#quantity) lies in the range `[0, 2^64)`. Without them the prover could create “negative” quantities to offset inflated “positive” ones.

The transaction is the outermost gadget of the protocol.

```ascii

       M inputs
          |
    [ M-value shuffle ]     (1) groups the inputs by flavor
          |
    [     M-merge     ]     adds up the quantities of each flavor
          |
          |<------------------- 0, ..., 0     N - M zero values, if M < N
          |
    [ K-value shuffle ]     (2) K = max(M,N)
          |
          |-------------------> 0, ..., 0     M - N zero values, if M > N
          |
    [     N-split     ]     divides the quantity of each flavor
          |
    [ N-value shuffle ]     (3) puts the outputs in their final order
          |
    [ N range proofs  ]     one for each output
          |
       N outputs
```

The prover provides `M` input commitments, `N` output commitments, commitments to the intermediate variables,
and a proof that inputs and outputs are in the relation above.

The verifier builds the same relation from the commitments and from the numbers `M` and `N`, and verifies the proof.
A verifier who accepts the proof is convinced of the [soundness](#soundness) of the transfer.

The gadgets are added to the constraint system in this order: the merge, the split, the three shuffles from the
inputs towards the outputs, and the range proofs in the order of the outputs. Before any challenge, the merge and the
split allocate their values (`3K-2` multipliers for `K > 1` values, see [K-mix](#k-mix)), the middle shuffle allocates
its [padding](#pad), and each range proof allocates 64 multipliers. Everything else waits for the challenges, which are
drawn in this order: one for each [mix](#mix) of the merge, one for each mix of the split, and then two for each of
the three shuffles that has more than one value.

For `M = N = K > 1` this comes to `81·K - 12` multipliers: 150 for two inputs and two outputs, 312 for four of each.
A transaction with one input and one output takes the 64 multipliers of its range proof and no challenge.
The proof of a transaction with `n` multipliers is `1 + 56·(16 + 2·⌈log2(n)⌉)` bytes long, and `1 + 56·(13 + 2·⌈log2(n)⌉)`
bytes if the transaction uses no challenge: 1401 bytes for one input and one output, 1793 bytes for two or three of each,
1905 bytes for four of each.

### K-scalar shuffle

A permutation of a list of `k` [scalars](#scalar) `{x_i}`
into a list of `k` [scalars](#scalar) `{y_i}`.

In algebraic terms: two polynomials in a free variable `z` have the same roots, up to their order.

    ∏(x_i - z) == ∏(y_i - z)

The prover commits to the scalars `x_i` and `y_i`, receives `z` as a [challenge](#challenge) under the label
`"shuffle challenge"`, and proves that the two products are equal at that point.

A K-scalar shuffle takes `2·(K-1)` multipliers.

For K > 1, each side is multiplied out by a chain of `K-1` multipliers that starts with the last two scalars
and takes in one more scalar at each step. The whole chain of the `x` side is allocated before the chain of the `y` side.

```ascii
    x_{k-1} - z ----+                                  +---- y_{k-1} - z
                   (*) mulx_1                  muly_1 (*)
    x_{k-2} - z ----+ |                              | +---- y_{k-2} - z
                      |                              |
    x_{k-3} - z -----(*) mulx_2              muly_2 (*)----- y_{k-3} - z
                      |                              |
                     ...                            ...
                      |                              |
        x_0 - z -----(*) mulx_{k-1}      muly_{k-1} (*)----- y_0 - z
                      |                              |
                      +----------- equal ------------+

    // The first multiplier of each side takes the two last scalars
    mulx_left[1]  = x_{k-1} - z
    mulx_right[1] = x_{k-2} - z
    muly_left[1]  = y_{k-1} - z
    muly_right[1] = y_{k-2} - z

    // For j in [2, k-1]: the product so far and the next scalar
    mulx_left[j]  = mulx_out[j-1]
    mulx_right[j] = x_{k-1-j} - z
    muly_left[j]  = muly_out[j-1]
    muly_right[j] = y_{k-1-j} - z

    // The two sides of the shuffle statement are equal
    mulx_out[k-1] = muly_out[k-1]
```

For K = 1:

```ascii
    x_0 - z  ---------------  y_0 - z

    // The challenge cancels out and is not drawn at all:
    // x is tied to y directly
    x_0 = y_0
```


### K-value shuffle

A permutation of tuples ([quantity](#quantity), [flavor](#flavor)).

Each tuple of [scalars](#scalar) `(q, f)` is folded into a single scalar with the help of a free variable `w`:

    x = q + w·f

The folded scalars are then permuted by a [K-scalar shuffle](#k-scalar-shuffle).

If the prover cannot predict `w`, a scalar `x` equals a scalar `y` that was folded in the same way
only if the [quantities](#quantity) `q` and the [flavors](#flavor) `f` behind them are equal.

The variable `w` is a [challenge](#challenge) under the label `"k-value shuffle challenge"`.
To obtain variables that hold the folded scalars, the gadget allocates `K` multipliers:
the left input of the `i`-th one is constrained to the folded `i`-th input value and its right input
to the folded `i`-th output value. Their outputs are not used. The left inputs are the list `{x_i}` and
the right inputs the list `{y_i}` of the K-scalar shuffle that follows. With that shuffle, a K-value shuffle
takes `3·K - 2` multipliers.

Note: for K = 1 nothing is folded and no challenge is drawn. The two variables of the output value are
constrained to be equal to the two variables of the input value (which may even be the same variables,
when two adjacent gadgets share them).


### Pad

An all-zero [value](#value) `(q, f) = (0, 0)`.
It is implemented as the allocation of two variables (the two inputs of one multiplier)
and two constraints, each of which forces one of the variables to zero.

If `M == N`, no padding is needed: all the shuffles have as many inputs as outputs.

If `M > N` (more inputs than outputs), the padding is applied to the _outputs_ of the middle [shuffle](#k-value-shuffle):
the prover moves the surplus zero [values](#value) that come out of the [M-merge](#k-merge) to the end of the list of outputs,
and the verifier constrains them to be all-zero tuples.

If `M < N` (fewer inputs than outputs), the padding is applied to the _inputs_ of the middle [shuffle](#k-value-shuffle):
the required zero [values](#value) are added to the end of the list of inputs in the clear,
and the prover secretly moves them into the positions where the [N-split](#k-split) needs them.

Note: only the all-zero value is padding. A prover that [computes its assignments](#computing-assignments) as this
specification describes treats a value with a zero quantity and a non-zero flavor as a value like any other, and can
prove a transaction only if every flavor on one of its sides is on the other side too, even a flavor whose quantities are all zero.
The verifier is not promised this: the [soundness](#soundness) guarantees are about non-zero quantities, and a [mix](#mix)
that redistributes leaves the flavor of its zero output free, so another prover can make a zero quantity of any flavor appear or vanish.

### Mix

A _mix_ gadget proves that two [values](#value) are either _unchanged_,
or _redistributed_ so that all of the quantity is in the second one and the first one is zero.

    Mix(A,B,C,D):
    (a) unchanged:     A = C, B = D
    (b) redistributed: C = 0, D = A+B

The _mix_ is the building block of the [K-mix](#k-mix) gadget, which in turn is the building block of the [K-merge](#k-merge) and [K-split](#k-split) gadgets.

When the values are redistributed, the verifier lets the flavor of `C` be anything.
The prover, however, must set the whole tuple `C = (q, f)` to zeroes,
so that it matches the [padding](#pad) that may be needed in the middle of a [transaction](#transaction).

As a boolean expression:

    Mix(A,B,C,D) = OR(
        AND( // unchanged
            A.q == C.q,
            A.f == C.f,
            B.q == D.q,
            B.f == D.f,
        ),
        AND( // redistributed
            C.q == 0,
            A.f == B.f,
            D.q == A.q + B.q,
            D.f == A.f,
        )
    )

A mix takes one [challenge](#challenge) `w`, drawn under the label `"mix challenge"`, to combine the 4 statements
of each branch into one, and one multiplier for the `OR`.

    mul_left  = (A.q - C.q) +
                (A.f - C.f) * w^1 +
                (B.q - D.q) * w^2 +
                (B.f - D.f) * w^3
    mul_right = (C.q - 0) +
                (A.f - B.f) * w^1 +
                (D.q - A.q - B.q) * w^2 +
                (D.f - A.f) * w^3
    mul_out   = 0
    --------------------------------------
    1 multiplier, 3 constraints

To compute the proof, the assignments of all four values must be known.


### K-mix

A _K-mix_ is a chain of `K-1` [mix gadgets](#mix).

For two consecutive [mixes](#mix) M1 and M2 of the chain:
* The first output of M1 is an output of the K-mix.
* The second output of M1 is the first input of M2.
* The second input of M2 is the next input of the K-mix.

The first mix takes the first two inputs of the K-mix, and the second output of the last mix is the last output of the K-mix.

```ascii

      a 3-mix made of 2 mixes:

      in_0 ---[A        C]----------------------- out_0
              [    M1    ]
      in_1 ---[B        D]---[A        C]-------- out_1
                             [    M2    ]
      in_2 ------------------[B        D]-------- out_2
```

A K-mix has `K` input values, `K` output values and `K-2` values in between, which pass from one mix to the next.
In a [transaction](#transaction) all three groups are new variables: one multiplier is allocated for each value,
with the quantity as its left input and the flavor as its right input, `3·K - 2` multipliers in all,
in the order inputs, values in between, outputs. The `K-1` mixes add one multiplier each.

When K = 1, no K-mix gadget is needed: the output value is the input value,
and the same two variables stand for both.

### K-merge

A _K-merge_ is a [K-mix](#k-mix) with its variables in the same order:

    K-Merge(input_{0..k-1}, output_{0..k-1})
    =
    K-Mix(input_{0..k-1}, output_{0..k-1})


### K-split

A _K-split_ is a [K-mix](#k-mix) read backwards: its inputs and its outputs are both reversed,
and the inputs take the place of the outputs and vice versa:

    K-Split(input_{0..k-1}, output_{0..k-1})
    =
    K-Mix(output_{k-1..0}, input_{k-1..0})

Note: the reversal leaves no trace in the constraints. In a [transaction](#transaction) the K-mix of the split
allocates new variables for all its values, like the K-mix of the merge, and the two shuffles next to it take its lists
in the order of the K-mix: the outputs of the K-mix are the second list of the middle shuffle, and the inputs of the K-mix
are the first list of the last shuffle. Only the prover's assignment shows the reversal: the K-mix receives the values
of the outputs from the last one to the first, and [groups them by flavor](#computing-assignments) in that order.


### Range proof

Proves that a [quantity](#quantity) lies in a valid range, by way of its binary representation:
the quantity is the sum of its bits, each multiplied by its power of two, and each bit is either 0 or 1.

`n` multipliers `a_i*b_i = c_i` and `1 + 2*n` constraints:

    c_i == 0           for i in [0,n)  // n constraints on the outputs of the multipliers
    a_i == (1 - b_i)   for i in [0,n)  // n constraints on the inputs of the multipliers
    q = Sum(b_i * 2^i, i = 0..n-1)     // 1 constraint between the quantity and the inputs of the multipliers

where:

* `b_i` is a bit, and the right input of the `i`-th multiplier.
* `a_i` is the left input of the `i`-th multiplier, set to `1 - b_i`.
* `c_i` is the product of `a_i` and `b_i`.
* `q` is a [quantity](#quantity).

The width `n` is at most 64. In a [transaction](#transaction) it is 64.

Computing the proof:

1. The [quantity](#quantity) is assumed to be known and to lie in the range `[0, 2^n)`.
2. Create `n` multipliers.
3. Assign the inputs and the outputs of the multipliers as specified above.

A negative quantity has no such bits. As a [scalar](#scalar) it is `l` minus a small number,
which is not a sum of 64 powers of two with coefficients 0 and 1.


## Converting boolean expressions

A gadget that states a boolean function of some statements has to bring it into the form of a
_Rank-1 Constraint System_ (R1CS): linear constraints between the external commitments and the multipliers.

#### 1. Normalize statements

Each statement of the form `a = b` is rewritten as `c = 0`, where `c = a - b`.

    a = b    ->    a - b = 0

#### 2. Convert a disjunction of statements into a multiplication

Each statement of the form `or(a = 0, b = 0)` becomes a statement about a product: `a*b = 0`.

    a = 0 or b = 0    ->    a*b = 0

So each `OR` takes a multiplier.

#### 3. Convert a conjunction of statements into a polynomial

Each statement of the form `and(a = 0, b = 0)` becomes a polynomial of degree 1 in a free variable `x`
that is used for nothing else:

    a + x*b = 0

As an optimization, a conjunction of `n+1` statements can use a polynomial of degree `n` in the free variable `x`:

    a = 0 and b = 0 and c = 0   ->   a + x*b + x*x*c = 0

Note: an `AND` takes no multiplier, because the secrets are multiplied by `x`, which is not a secret but a _constant_.
The free variable is a [challenge](#challenge).


## Computing assignments

The prover has to compute the exact [scalar](#scalar) assignment of every variable of every gadget.
This is normally done by the gadget concerned: some variables come from the gadgets before it,
and the others are allocated and assigned inside it.

#### [Transaction](#transaction) assignments

The `M` input and the `N` output [values](#value) are assumed to be assigned already, in an arbitrary order.
What remains is to assign all the intermediate variables that connect the
[shuffle](#k-value-shuffle), [merge](#k-merge) and [split](#k-split) gadgets.

The examples below follow a transaction that turns four values of the flavors `P` and `Q` into six:

```
    inputs          outputs

                       Q
      P                P
      Q                Q
      Q    -- ? -->    Q
      P                P
                       P
```


For the first [M-value shuffle](#k-value-shuffle), the `M` [values](#value) are grouped by [flavor](#flavor):

```
      P           P
      Q           P
      Q    -->    Q
      P           Q
```

For the outputs of the [M-merge](#k-merge), the quantities of each [flavor](#flavor) group are added up.
The sum is assigned to the _last_ variable of the group, and all the variables before it are set to zero:

```
      P           0
      P           P_sum
      Q    -->    0
      Q           Q_sum
```

If `N` is greater than `M`, the list is [padded](#pad) with `N - M` all-zero values:

```
      0           0
      P_sum       P_sum
      0     -->   0
      Q_sum       Q_sum
                  0
                  0
```

The second half of the transaction is assigned in the opposite direction, from the outputs towards the middle.
Its lists are drawn in the order of the [K-mix](#k-mix) behind the [N-split](#k-split), which is the order
in which the implementation keeps them.

For the inputs of the last [N-value shuffle](#k-value-shuffle), the outputs are grouped
by flavor, beginning with the flavor of the last output:

```
      P           Q
      P           P
      P           Q
      Q    <--    Q
      Q           P
      Q           P
```

For the outputs of the middle [K-value shuffle](#k-value-shuffle) (`K = max(N,M)`), which are the inputs of the [N-split](#k-split),
the quantities of each [flavor](#flavor) group are added up. Seen from the split, which reads its K-mix backwards,
the sum is assigned to the _first_ variable of the group, and all the variables after it in the group are set to zero.
In the order of the K-mix the sum is the last one of its group, as in the merge:

```
      0           P
      0           P
      P_sum       P
      0     <--   Q
      0           Q
      Q_sum       Q
```

If `N` is less than `M`, it is this list that is [padded](#pad), with `M - N` all-zero values.
Had the example only the two outputs `Q` and `P`, its four merged values would meet a padded list of four:

```
      P_sum       P_sum
      Q_sum       Q_sum
      0     <--
      0
```

In the end, the lists on the two sides of the middle [K-value shuffle](#k-value-shuffle)
have `K = max(N,M)` values each: one value for each flavor, and the same number of zero values.
They satisfy the constraint of a permutation: the outputs are a reordering of the inputs.

```
                +-----------+
      0     ----|           |---- 0
      P_sum ----|           |---- 0
      0     ----|  K-value  |---- P_sum
      Q_sum ----|  shuffle  |---- 0
      0     ----|           |---- 0
      0     ----|           |---- Q_sum
                +-----------+

      (Since N = M + 2, the inputs are padded with two all-zero values.)
```

Note: the order of the flavors relative to each other does not matter, and it may differ
between the left half and the right half of the transaction. It only has to be the same within each half.

#### [K-mix](#k-mix) assignments

All the input values are assumed to be known.

The variables between the [mix gadgets](#mix) and the output variables are assigned one mix after another.
For each [mix](#mix) gadget, the [values](#value) A and B are known, and C and D are to be determined.

1. If A and B have the same [flavor](#flavor), the values are redistributed:
   - D gets the quantity `A.quantity + B.quantity` and the flavor that `A` and `B` share.
   - C gets a [quantity](#quantity) of zero and a [flavor](#flavor) of zero.
2. If A and B have different [flavors](#flavor), the values are unchanged:
   - C is set equal to A.
   - D is set equal to B.

Note: the implementation in this crate keeps quantities as [signed integers](#signed-integer) while it computes assignments,
and reports an error when a sum `A.quantity + B.quantity` leaves that range. It computes the sum before it compares
the flavors, so two adjacent values of different flavors whose quantities do not add up within the range are an error as well.
It computes the assignments of a K-mix whenever all the inputs of that K-mix carry assignments, whoever the caller is:
a verifier that passes the assignments of all the inputs or of all the outputs of a transaction gets the same error,
for a transaction that a verifier without assignments accepts if the proof was made without these sums.

## Future directions

A step towards hiding the metadata is to let several parties carry out their
transactions in a single circuit, so that the result cannot be told from the transaction of a single party
of the same size. This calls for a multi-party computation protocol
in which several parties compute a joint proof for the combined circuit, while each keeps its
values private from the others.
