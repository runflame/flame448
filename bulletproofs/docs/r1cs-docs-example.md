The rank-1 constraint system API for programmatically defining constraint systems.

A statement is written as code that adds variables and constraints to a
[`ConstraintSystem`]. The prover runs that code on a [`Prover`], which
knows the secret values, and gets an [`R1CSProof`]. The verifier runs the
same code on a [`Verifier`], which knows only commitments, and checks the
proof. The example below goes through all of it for one statement.

## Building a proof-of-shuffle constraint system

A shuffle takes a list of \\(k\\) scalars \\(x\_i\\) and returns the same
scalars in some other order, as a list \\(y\_i\\). A proof of shuffle
shows that two committed lists are related in this way and does not show
the order.

In algebra the statement is about two polynomials in a variable \\(z\\).
The lists are equal up to their order exactly when the polynomials that
have their entries as roots are equal:

\\[
\prod\_i (x\_i - z) = \prod\_i (y\_i - z)
\\]

Two different polynomials of degree \\(k\\) agree in at most \\(k\\)
points. So the prover commits to the \\(x\_i\\) and \\(y\_i\\), is then
given a random challenge \\(z\\), and proves that the equation holds at
this one point.

Each product takes \\(k-1\\) multiplications, so a shuffle of \\(k\\)
values needs \\(2 \cdot (k-1)\\) multipliers.

For `k > 1` the two products are computed by two chains of gates, and the
outputs of the last gates are required to be equal:

```text
    (x_{k-1} - z) ──⊗── (x_{k-2} - z)      (y_{k-1} - z) ──⊗── (y_{k-2} - z)      mulx[0], muly[0]
                    │                                      │
                    ⊗── (x_{k-3} - z)                      ⊗── (y_{k-3} - z)      mulx[1], muly[1]
                    │                                      │
                   ...                                    ...
                    │                                      │
                    ⊗── (x_0 - z)                          ⊗── (y_0 - z)          mulx[k-2], muly[k-2]
                    │                                      │
                    └─────────────── equal ────────────────┘
```

The first multipliers take the last two factors of each list:
```text
    mulx_left[0]  = x_{k-1} - z
    mulx_right[0] = x_{k-2} - z
    muly_left[0]  = y_{k-1} - z
    muly_right[0] = y_{k-2} - z
```
For `j` in `[1, k-2]`, a multiplier takes the output of the one before it
and the next factor:
```text
    mulx_left[j]  = mulx_out[j-1]
    mulx_right[j] = x_{k-2-j} - z
    muly_left[j]  = muly_out[j-1]
    muly_right[j] = y_{k-2-j} - z
```
The last outputs connect the two sides of the statement:
```text
    mulx_out[k-2] = muly_out[k-2]
```
For `k = 1` there is nothing to multiply. A list of one element has one
permutation, the challenge cancels, and `x_0` is connected to `y_0`
directly:
```text
    x_0 = y_0
```
The code that creates these constraints:

```rust
use bulletproofs::r1cs::*;
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;

/// A proof-of-shuffle.
struct ShuffleProof(R1CSProof);

impl ShuffleProof {
    /// Multiplies out `(v[0] - z) * (v[1] - z) * ... * (v[k-1] - z)` with
    /// `k - 1` gates and returns the output of the last gate.
    fn product_of_roots<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable], z: Scalar) -> Variable {
        let k = v.len();

        // The first gate multiplies the last two factors ...
        let (_, _, mut product) = cs.multiply(v[k - 1] - z, v[k - 2] - z);

        // ... and every further gate multiplies the product so far by the
        // factor before it.
        for i in (0..k - 2).rev() {
            let (_, _, out) = cs.multiply(product.into(), v[i] - z);
            product = out;
        }

        product
    }

    /// Constrains `y` to be a permutation of `x`.
    fn gadget<CS: RandomizableConstraintSystem>(
        cs: &mut CS,
        x: Vec<Variable>,
        y: Vec<Variable>,
    ) -> Result<(), R1CSError> {
        assert_eq!(x.len(), y.len());
        let k = x.len();

        if k == 1 {
            cs.constrain(y[0] - x[0]);
            return Ok(());
        }

        cs.specify_randomized_constraints(move |cs| {
            let z = cs.challenge_scalar(b"shuffle challenge");

            let x_product = Self::product_of_roots(cs, &x, z);
            let y_product = Self::product_of_roots(cs, &y, z);

            // The two polynomials have the same value at z.
            cs.constrain(x_product - y_product);

            Ok(())
        })
    }
}
```

`ShuffleProof::gadget()` is a private function. Given the variables of the
inputs \\(x\\) and of the outputs \\(y\\), it adds the constraints that
hold exactly when \\(y\\) is a reordering of \\(x\\). It is written for
any [`RandomizableConstraintSystem`], so the prover and the verifier can
both run it.

After comparing the lengths of the lists, and dealing with the case of a
single element, the function registers a callback for the randomization
phase. Everything else happens inside the callback, when the proof is
made or checked.

The callback first asks for the challenge \\(z\\) with
[`RandomizedConstraintSystem::challenge_scalar`]. The challenge depends on
the commitments to all high-level variables, and on the low-level
variables that were allocated before the randomization phase. Whether a
gadget that uses a challenge is sound has to be argued for each gadget.
Here the argument is short: the inputs and outputs of the shuffle are
high-level variables, so both polynomials were fixed before \\(z\\) was
drawn.

`product_of_roots` then multiplies out one side of the equation. Its first
multiplier computes `(v_{k-1} - z) * (v_{k-2} - z)`, and each further
multiplier takes the output of the previous one and the next factor, down
to `v_0 - z`. The output of the last multiplier is the value of the
polynomial at \\(z\\). The gadget does this for \\(x\\) and for \\(y\\) and
constrains the two results to be equal.

## Constructing a proof

The prover has the two lists of scalars. It needs the generators, for the
commitments and for the proof, and a transcript, from which the challenges
are drawn. The `prove` function commits to every input and output, runs
the gadget and creates the proof that the committed outputs are a
reordering of the committed inputs.

To keep the example short, `prove` chooses the blinding factors itself and
throws them away. A real application would differ in two ways. It would
take the blinding factors as arguments, so that the proof can be about
commitments that exist already. And it would keep them, because without
them the prover cannot open or spend the commitments later.

```rust
# use bulletproofs::r1cs::*;
# use bulletproofs::{BulletproofGens, PedersenGens};
# use decaf448::decaf::CompressedDecaf;
# use decaf448::scalar::Scalar;
# use merlin::Transcript;
#
# /// A proof-of-shuffle.
# struct ShuffleProof(R1CSProof);
#
# impl ShuffleProof {
#     /// Multiplies out `(v[0] - z) * (v[1] - z) * ... * (v[k-1] - z)` with
#     /// `k - 1` gates and returns the output of the last gate.
#     fn product_of_roots<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable], z: Scalar) -> Variable {
#         let k = v.len();
#
#         // The first gate multiplies the last two factors ...
#         let (_, _, mut product) = cs.multiply(v[k - 1] - z, v[k - 2] - z);
#
#         // ... and every further gate multiplies the product so far by the
#         // factor before it.
#         for i in (0..k - 2).rev() {
#             let (_, _, out) = cs.multiply(product.into(), v[i] - z);
#             product = out;
#         }
#
#         product
#     }
#
#     /// Constrains `y` to be a permutation of `x`.
#     fn gadget<CS: RandomizableConstraintSystem>(
#         cs: &mut CS,
#         x: Vec<Variable>,
#         y: Vec<Variable>,
#     ) -> Result<(), R1CSError> {
#         assert_eq!(x.len(), y.len());
#         let k = x.len();
#
#         if k == 1 {
#             cs.constrain(y[0] - x[0]);
#             return Ok(());
#         }
#
#         cs.specify_randomized_constraints(move |cs| {
#             let z = cs.challenge_scalar(b"shuffle challenge");
#
#             let x_product = Self::product_of_roots(cs, &x, z);
#             let y_product = Self::product_of_roots(cs, &y, z);
#
#             // The two polynomials have the same value at z.
#             cs.constrain(x_product - y_product);
#
#             Ok(())
#         })
#     }
# }
impl ShuffleProof {
    /// Commits to the values of `input` and `output` and proves that the
    /// second list is a permutation of the first.
    ///
    /// Returns the proof, the commitments to the inputs and the
    /// commitments to the outputs.
    pub fn prove(
        pc_gens: &PedersenGens,
        bp_gens: &BulletproofGens,
        transcript: &mut Transcript,
        input: &[Scalar],
        output: &[Scalar],
    ) -> Result<(ShuffleProof, Vec<CompressedDecaf>, Vec<CompressedDecaf>), R1CSError> {
        // What is being proved, and for how many values, goes into the
        // transcript before the constraint system does.
        let k = input.len();
        transcript.append_message(b"dom-sep", b"ShuffleProof");
        transcript.append_u64(b"k", k as u64);

        let mut prover = Prover::new(pc_gens, transcript);

        // The example makes up the blinding factors.  An application
        // would prove a shuffle of commitments that exist already.
        let mut blinding_rng = rand::thread_rng();

        let (input_commitments, input_vars): (Vec<_>, Vec<_>) = input
            .iter()
            .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
            .unzip();

        let (output_commitments, output_vars): (Vec<_>, Vec<_>) = output
            .iter()
            .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
            .unzip();

        ShuffleProof::gadget(&mut prover, input_vars, output_vars)?;

        let proof = prover.prove(bp_gens)?;

        Ok((ShuffleProof(proof), input_commitments, output_commitments))
    }
}
```

## Verifying a proof

The verifier receives the proof and the commitments to the inputs and
outputs. The `verify` function gives the commitments to a [`Verifier`],
runs the same gadget and checks the proof. The result is `Ok(())` if the
committed outputs are a reordering of the committed inputs and an
[`R1CSError`] otherwise.

```rust
# use bulletproofs::r1cs::*;
# use bulletproofs::{BulletproofGens, PedersenGens};
# use decaf448::decaf::CompressedDecaf;
# use decaf448::scalar::Scalar;
# use merlin::Transcript;
#
# /// A proof-of-shuffle.
# struct ShuffleProof(R1CSProof);
#
# impl ShuffleProof {
#     /// Multiplies out `(v[0] - z) * (v[1] - z) * ... * (v[k-1] - z)` with
#     /// `k - 1` gates and returns the output of the last gate.
#     fn product_of_roots<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable], z: Scalar) -> Variable {
#         let k = v.len();
#
#         // The first gate multiplies the last two factors ...
#         let (_, _, mut product) = cs.multiply(v[k - 1] - z, v[k - 2] - z);
#
#         // ... and every further gate multiplies the product so far by the
#         // factor before it.
#         for i in (0..k - 2).rev() {
#             let (_, _, out) = cs.multiply(product.into(), v[i] - z);
#             product = out;
#         }
#
#         product
#     }
#
#     /// Constrains `y` to be a permutation of `x`.
#     fn gadget<CS: RandomizableConstraintSystem>(
#         cs: &mut CS,
#         x: Vec<Variable>,
#         y: Vec<Variable>,
#     ) -> Result<(), R1CSError> {
#         assert_eq!(x.len(), y.len());
#         let k = x.len();
#
#         if k == 1 {
#             cs.constrain(y[0] - x[0]);
#             return Ok(());
#         }
#
#         cs.specify_randomized_constraints(move |cs| {
#             let z = cs.challenge_scalar(b"shuffle challenge");
#
#             let x_product = Self::product_of_roots(cs, &x, z);
#             let y_product = Self::product_of_roots(cs, &y, z);
#
#             // The two polynomials have the same value at z.
#             cs.constrain(x_product - y_product);
#
#             Ok(())
#         })
#     }
# }
#
# impl ShuffleProof {
#     /// Commits to the values of `input` and `output` and proves that the
#     /// second list is a permutation of the first.
#     ///
#     /// Returns the proof, the commitments to the inputs and the
#     /// commitments to the outputs.
#     pub fn prove(
#         pc_gens: &PedersenGens,
#         bp_gens: &BulletproofGens,
#         transcript: &mut Transcript,
#         input: &[Scalar],
#         output: &[Scalar],
#     ) -> Result<(ShuffleProof, Vec<CompressedDecaf>, Vec<CompressedDecaf>), R1CSError> {
#         // What is being proved, and for how many values, goes into the
#         // transcript before the constraint system does.
#         let k = input.len();
#         transcript.append_message(b"dom-sep", b"ShuffleProof");
#         transcript.append_u64(b"k", k as u64);
#
#         let mut prover = Prover::new(pc_gens, transcript);
#
#         // The example makes up the blinding factors.  An application
#         // would prove a shuffle of commitments that exist already.
#         let mut blinding_rng = rand::thread_rng();
#
#         let (input_commitments, input_vars): (Vec<_>, Vec<_>) = input
#             .iter()
#             .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
#             .unzip();
#
#         let (output_commitments, output_vars): (Vec<_>, Vec<_>) = output
#             .iter()
#             .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
#             .unzip();
#
#         ShuffleProof::gadget(&mut prover, input_vars, output_vars)?;
#
#         let proof = prover.prove(bp_gens)?;
#
#         Ok((ShuffleProof(proof), input_commitments, output_commitments))
#     }
# }
impl ShuffleProof {
    /// Checks the proof that the values behind `output_commitments` are a
    /// permutation of the values behind `input_commitments`.
    pub fn verify(
        &self,
        pc_gens: &PedersenGens,
        bp_gens: &BulletproofGens,
        transcript: &mut Transcript,
        input_commitments: &[CompressedDecaf],
        output_commitments: &[CompressedDecaf],
    ) -> Result<(), R1CSError> {
        // The same preamble as the prover's.
        let k = input_commitments.len();
        transcript.append_message(b"dom-sep", b"ShuffleProof");
        transcript.append_u64(b"k", k as u64);

        let mut verifier = Verifier::new(transcript);

        let input_vars: Vec<_> = input_commitments
            .iter()
            .map(|commitment| verifier.commit(*commitment))
            .collect();

        let output_vars: Vec<_> = output_commitments
            .iter()
            .map(|commitment| verifier.commit(*commitment))
            .collect();

        ShuffleProof::gadget(&mut verifier, input_vars, output_vars)?;

        verifier.verify(&self.0, pc_gens, bp_gens)
    }
}
```

## Using the `ShuffleProof`

Both sides start from the same public data: the Pedersen generators and
the Bulletproofs generators. The prover adds its two lists of scalars and
a transcript, calls `prove`, and gets the proof with the commitments to
the inputs and outputs.

The proof and the commitments go to the verifier, which makes a transcript
of its own and calls `verify`. The two transcripts must start in the same
state. The label they are created with separates this application from
others; with different labels the two sides would derive different
challenges and the proof would be refused.

The verifier sees commitments and never the scalars behind them. All it
learns is whether the committed outputs are a shuffle of the committed
inputs, and that is what makes the proof zero-knowledge.

```rust
# use bulletproofs::r1cs::*;
# use bulletproofs::{BulletproofGens, PedersenGens};
# use decaf448::decaf::CompressedDecaf;
# use decaf448::scalar::Scalar;
# use merlin::Transcript;
#
# /// A proof-of-shuffle.
# struct ShuffleProof(R1CSProof);
#
# impl ShuffleProof {
#     /// Multiplies out `(v[0] - z) * (v[1] - z) * ... * (v[k-1] - z)` with
#     /// `k - 1` gates and returns the output of the last gate.
#     fn product_of_roots<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable], z: Scalar) -> Variable {
#         let k = v.len();
#
#         // The first gate multiplies the last two factors ...
#         let (_, _, mut product) = cs.multiply(v[k - 1] - z, v[k - 2] - z);
#
#         // ... and every further gate multiplies the product so far by the
#         // factor before it.
#         for i in (0..k - 2).rev() {
#             let (_, _, out) = cs.multiply(product.into(), v[i] - z);
#             product = out;
#         }
#
#         product
#     }
#
#     /// Constrains `y` to be a permutation of `x`.
#     fn gadget<CS: RandomizableConstraintSystem>(
#         cs: &mut CS,
#         x: Vec<Variable>,
#         y: Vec<Variable>,
#     ) -> Result<(), R1CSError> {
#         assert_eq!(x.len(), y.len());
#         let k = x.len();
#
#         if k == 1 {
#             cs.constrain(y[0] - x[0]);
#             return Ok(());
#         }
#
#         cs.specify_randomized_constraints(move |cs| {
#             let z = cs.challenge_scalar(b"shuffle challenge");
#
#             let x_product = Self::product_of_roots(cs, &x, z);
#             let y_product = Self::product_of_roots(cs, &y, z);
#
#             // The two polynomials have the same value at z.
#             cs.constrain(x_product - y_product);
#
#             Ok(())
#         })
#     }
# }
#
# impl ShuffleProof {
#     /// Commits to the values of `input` and `output` and proves that the
#     /// second list is a permutation of the first.
#     ///
#     /// Returns the proof, the commitments to the inputs and the
#     /// commitments to the outputs.
#     pub fn prove(
#         pc_gens: &PedersenGens,
#         bp_gens: &BulletproofGens,
#         transcript: &mut Transcript,
#         input: &[Scalar],
#         output: &[Scalar],
#     ) -> Result<(ShuffleProof, Vec<CompressedDecaf>, Vec<CompressedDecaf>), R1CSError> {
#         // What is being proved, and for how many values, goes into the
#         // transcript before the constraint system does.
#         let k = input.len();
#         transcript.append_message(b"dom-sep", b"ShuffleProof");
#         transcript.append_u64(b"k", k as u64);
#
#         let mut prover = Prover::new(pc_gens, transcript);
#
#         // The example makes up the blinding factors.  An application
#         // would prove a shuffle of commitments that exist already.
#         let mut blinding_rng = rand::thread_rng();
#
#         let (input_commitments, input_vars): (Vec<_>, Vec<_>) = input
#             .iter()
#             .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
#             .unzip();
#
#         let (output_commitments, output_vars): (Vec<_>, Vec<_>) = output
#             .iter()
#             .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
#             .unzip();
#
#         ShuffleProof::gadget(&mut prover, input_vars, output_vars)?;
#
#         let proof = prover.prove(bp_gens)?;
#
#         Ok((ShuffleProof(proof), input_commitments, output_commitments))
#     }
# }
#
# impl ShuffleProof {
#     /// Checks the proof that the values behind `output_commitments` are a
#     /// permutation of the values behind `input_commitments`.
#     pub fn verify(
#         &self,
#         pc_gens: &PedersenGens,
#         bp_gens: &BulletproofGens,
#         transcript: &mut Transcript,
#         input_commitments: &[CompressedDecaf],
#         output_commitments: &[CompressedDecaf],
#     ) -> Result<(), R1CSError> {
#         // The same preamble as the prover's.
#         let k = input_commitments.len();
#         transcript.append_message(b"dom-sep", b"ShuffleProof");
#         transcript.append_u64(b"k", k as u64);
#
#         let mut verifier = Verifier::new(transcript);
#
#         let input_vars: Vec<_> = input_commitments
#             .iter()
#             .map(|commitment| verifier.commit(*commitment))
#             .collect();
#
#         let output_vars: Vec<_> = output_commitments
#             .iter()
#             .map(|commitment| verifier.commit(*commitment))
#             .collect();
#
#         ShuffleProof::gadget(&mut verifier, input_vars, output_vars)?;
#
#         verifier.verify(&self.0, pc_gens, bp_gens)
#     }
# }
# fn main() {
// Generators.  A shuffle of k values has 2 (k - 1) gates, so 1024
// Bulletproofs generators are enough for shuffles of up to 513 values.
let pc_gens = PedersenGens::default();
let bp_gens = BulletproofGens::new(1024, 1);

// The prover's code is in a block of its own: nothing but the proof and
// the commitments gets out of it.
let (proof, in_commitments, out_commitments) = {
    let inputs = [
        Scalar::from(0u64),
        Scalar::from(1u64),
        Scalar::from(2u64),
        Scalar::from(3u64),
    ];
    let outputs = [
        Scalar::from(2u64),
        Scalar::from(3u64),
        Scalar::from(0u64),
        Scalar::from(1u64),
    ];

    let mut prover_transcript = Transcript::new(b"ShuffleProofTest");
    ShuffleProof::prove(
        &pc_gens,
        &bp_gens,
        &mut prover_transcript,
        &inputs,
        &outputs,
    )
    .expect("error during proving")
};

let mut verifier_transcript = Transcript::new(b"ShuffleProofTest");
let verification_result = proof.verify(
    &pc_gens,
    &bp_gens,
    &mut verifier_transcript,
    &in_commitments,
    &out_commitments,
);
assert!(verification_result.is_ok(), "{:?}", verification_result);
# }
```
