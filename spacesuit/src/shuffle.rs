use crate::value::{AllocatedValue, Value};
use bulletproofs::r1cs::{
    ConstraintSystem, R1CSError, RandomizableConstraintSystem, RandomizedConstraintSystem, Variable,
};
use core::cmp::{max, min};
use decaf448::scalar::Scalar;

/// Enforces that the output variables `y` are a valid reordering of the
/// input variables `x`.
///
/// The two lists must have the same length, which must not be zero.  For
/// `k` variables on each side the gadget takes `2 * (k - 1)` multipliers.
pub fn scalar_shuffle<CS: RandomizedConstraintSystem>(
    cs: &mut CS,
    x: Vec<Variable>,
    y: Vec<Variable>,
) -> Result<(), R1CSError> {
    if x.len() != y.len() {
        return Err(R1CSError::GadgetError {
            description: "x and y vector lengths do not match in scalar shuffle".to_string(),
        });
    }

    let k = x.len();
    if k == 1 {
        // The challenge would cancel out: x_0 - z = y_0 - z.
        cs.constrain(y[0] - x[0]);
        return Ok(());
    }

    let z = cs.challenge_scalar(b"shuffle challenge");

    // The two lists are permutations of each other if the polynomials
    // with the roots x_i and with the roots y_i are equal, and the
    // polynomials are equal if they agree at the random point z.
    let x_product = product_of_roots(cs, &x, z);
    let y_product = product_of_roots(cs, &y, z);
    cs.constrain(x_product - y_product);

    Ok(())
}

// Multiplies out `(v[0] - z) * (v[1] - z) * ... * (v[k-1] - z)` for
// `k >= 2`, with `k - 1` multipliers, and returns the variable that holds
// the product.
//
// The chain starts at the far end: the first multiplier takes the last
// two factors, and each further one takes the product so far and the
// factor before it.
fn product_of_roots<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable], z: Scalar) -> Variable {
    let k = v.len();
    let (_, _, last_out) = cs.multiply(v[k - 1] - z, v[k - 2] - z);

    (0..k - 2).rev().fold(last_out, |prev_out, i| {
        let (_, _, out) = cs.multiply(prev_out.into(), v[i] - z);
        out
    })
}

/// Enforces that the output values `y` are a valid reordering of the
/// input values `x`.
///
/// Each value is a pair of a quantity and a flavor, and is moved as a
/// whole.  Works for `k` inputs and `k` outputs, `k > 0`.  For `k > 1`
/// the gadget takes `k` multipliers on top of those of the scalar
/// shuffle, all of them in the randomization phase.
pub fn value_shuffle<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    x: Vec<AllocatedValue>,
    y: Vec<AllocatedValue>,
) -> Result<(), R1CSError> {
    if x.len() != y.len() {
        return Err(R1CSError::GadgetError {
            description: "x and y vector lengths do not match in value shuffle".to_string(),
        });
    }
    let k = x.len();
    if k == 1 {
        // A single value does not move: it is the same on both sides.
        cs.constrain(y[0].q - x[0].q);
        cs.constrain(y[0].f - x[0].f);
        return Ok(());
    }

    cs.specify_randomized_constraints(move |cs| {
        let w = cs.challenge_scalar(b"k-value shuffle challenge");
        let mut x_scalars = Vec::with_capacity(k);
        let mut y_scalars = Vec::with_capacity(k);

        // A value (q, f) is folded into the single scalar q + f * w.  A
        // multiplier turns two such combinations, one from each side,
        // into two variables; its output is not used.
        for i in 0..k {
            let (x_i_var, y_i_var, _) = cs.multiply(x[i].q + x[i].f * w, y[i].q + y[i].f * w);
            x_scalars.push(x_i_var);
            y_scalars.push(y_i_var);
        }

        scalar_shuffle(cs, x_scalars, y_scalars)
    })
}

/// Enforces that the values in `y` are a valid reordering of the values
/// in `x`, where the shorter of the two lists is first made as long as
/// the other with zero values.
///
/// This lets zero values on one side have no counterpart on the other.
pub fn padded_shuffle<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    mut x: Vec<AllocatedValue>,
    mut y: Vec<AllocatedValue>,
) -> Result<(), R1CSError> {
    let m = x.len();
    let n = y.len();

    // How many values the shorter side lacks.
    let pad_count = max(m, n) - min(m, n);
    let mut padding = Vec::with_capacity(pad_count);

    for _ in 0..pad_count {
        // The value is known to both parties, but the variables it gets
        // are as free as any other: two constraints pin them to zero.
        let zero_val = Value::zero().allocate(cs)?;
        cs.constrain(zero_val.q.into());
        cs.constrain(zero_val.f.into());
        padding.push(zero_val);
    }

    if m > n {
        y.append(&mut padding);
    } else if m < n {
        x.append(&mut padding);
    }

    value_shuffle(cs, x, y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::{ProverCommittable, VerifierCommittable};
    use bulletproofs::r1cs::{LinearCombination, Prover, Verifier};
    use bulletproofs::{BulletproofGens, PedersenGens};
    use decaf448::decaf::CompressedDecaf;
    use merlin::Transcript;

    const INVALID: Result<(), R1CSError> = Err(R1CSError::VerificationError);

    #[test]
    fn test_scalar_shuffle() {
        // k=1
        assert_eq!(scalar_shuffle_helper(vec![3], vec![3]), Ok(()));
        assert_eq!(scalar_shuffle_helper(vec![6], vec![6]), Ok(()));
        assert_eq!(scalar_shuffle_helper(vec![3], vec![6]), INVALID);
        // k=2
        assert_eq!(scalar_shuffle_helper(vec![3, 6], vec![3, 6]), Ok(()));
        assert_eq!(scalar_shuffle_helper(vec![3, 6], vec![6, 3]), Ok(()));
        assert_eq!(scalar_shuffle_helper(vec![6, 6], vec![6, 6]), Ok(()));
        assert_eq!(scalar_shuffle_helper(vec![3, 3], vec![6, 3]), INVALID);
        // k=3
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![3, 6, 10]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![3, 10, 6]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![6, 3, 10]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![6, 10, 3]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![10, 3, 6]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![10, 6, 3]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![30, 6, 10]),
            INVALID
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![3, 60, 10]),
            INVALID
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10], vec![3, 6, 100]),
            INVALID
        );
        // The same sum and the same product do not make a permutation.
        assert_eq!(scalar_shuffle_helper(vec![1, 6, 6], vec![2, 2, 9]), INVALID);
        assert_eq!(scalar_shuffle_helper(vec![2, 6, 6], vec![3, 3, 8]), INVALID);
        // k=4
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10, 15], vec![3, 6, 10, 15]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10, 15], vec![15, 6, 10, 3]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10, 15], vec![3, 6, 10, 3]),
            INVALID
        );
        // Multiplicities count.
        assert_eq!(
            scalar_shuffle_helper(vec![3, 3, 6, 6], vec![6, 3, 6, 3]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 3, 6, 6], vec![3, 6, 6, 6]),
            INVALID
        );
        // k=5
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10, 15, 17], vec![3, 6, 10, 15, 17]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10, 15, 17], vec![10, 17, 3, 15, 6]),
            Ok(())
        );
        assert_eq!(
            scalar_shuffle_helper(vec![3, 6, 10, 15, 17], vec![3, 6, 10, 15, 3]),
            INVALID
        );
    }

    // Commits to the scalars as high-level variables and shuffles those,
    // so the test covers committed inputs of the gadget as well.
    fn scalar_shuffle_helper(input: Vec<u64>, output: Vec<u64>) -> Result<(), R1CSError> {
        // Common
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        // Prover's scope
        let (proof, input_com, output_com) = {
            let mut prover_transcript = Transcript::new(b"ShuffleTest");
            let mut rng = rand::thread_rng();

            let mut prover = Prover::new(&pc_gens, &mut prover_transcript);

            let (input_com, input_vars): (Vec<CompressedDecaf>, Vec<Variable>) = input
                .iter()
                .map(|v| prover.commit(Scalar::from(*v), Scalar::random(&mut rng)))
                .unzip();
            let (output_com, output_vars): (Vec<CompressedDecaf>, Vec<Variable>) = output
                .iter()
                .map(|v| prover.commit(Scalar::from(*v), Scalar::random(&mut rng)))
                .unzip();

            prover.specify_randomized_constraints(move |cs| {
                scalar_shuffle(cs, input_vars, output_vars)
            })?;
            let proof = prover.prove(&bp_gens)?;

            (proof, input_com, output_com)
        };

        // Verifier's scope: the same gadget over the commitments.
        let mut verifier_transcript = Transcript::new(b"ShuffleTest");
        let mut verifier = Verifier::new(&mut verifier_transcript);

        let input_vars: Vec<Variable> = input_com.iter().map(|com| verifier.commit(*com)).collect();
        let output_vars: Vec<Variable> =
            output_com.iter().map(|com| verifier.commit(*com)).collect();

        verifier.specify_randomized_constraints(move |cs| {
            scalar_shuffle(cs, input_vars, output_vars)
        })?;

        verifier.verify(&proof, &pc_gens, &bp_gens)
    }

    // For one scalar the gadget is the single constraint y_0 - x_0 = 0,
    // without a challenge.  A proof made with that constraint written out
    // verifies against the gadget.  A proof made with the opposite sign
    // is a proof for another constraint system, and does not.
    #[test]
    fn scalar_shuffle_of_one_scalar_is_one_constraint() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        let run = |negated: bool| -> Result<(), R1CSError> {
            let mut rng = rand::thread_rng();
            let mut prover = Prover::new(&pc_gens, Transcript::new(b"ShuffleTest"));
            let (x_com, x) = prover.commit(Scalar::from(7u64), Scalar::random(&mut rng));
            let (y_com, y) = prover.commit(Scalar::from(7u64), Scalar::random(&mut rng));
            prover.specify_randomized_constraints(move |cs| {
                cs.constrain(if negated { x - y } else { y - x });
                Ok(())
            })?;
            let proof = prover.prove(&bp_gens)?;

            let mut verifier = Verifier::new(Transcript::new(b"ShuffleTest"));
            let x = verifier.commit(x_com);
            let y = verifier.commit(y_com);
            verifier
                .specify_randomized_constraints(move |cs| scalar_shuffle(cs, vec![x], vec![y]))?;
            verifier.verify(&proof, &pc_gens, &bp_gens)
        };

        assert_eq!(run(false), Ok(()));
        assert_eq!(run(true), INVALID);
    }

    #[test]
    fn scalar_shuffle_rejects_lists_of_different_lengths() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);
        let mut rng = rand::thread_rng();

        let mut prover = Prover::new(&pc_gens, Transcript::new(b"ShuffleTest"));
        let vars: Vec<Variable> = (0..3u64)
            .map(|v| prover.commit(Scalar::from(v), Scalar::random(&mut rng)).1)
            .collect();

        let (x, y) = (vars[..2].to_vec(), vars.clone());
        prover
            .specify_randomized_constraints(move |cs| scalar_shuffle(cs, x, y))
            .expect("the callback runs later");

        // The error of the gadget comes out of the randomization phase.
        assert_eq!(
            prover.prove(&bp_gens).err(),
            Some(R1CSError::GadgetError {
                description: "x and y vector lengths do not match in scalar shuffle".to_string(),
            })
        );
    }

    // Values of three flavors, to keep the cases below readable.
    fn yuan(q: u64) -> Value {
        Value {
            q: q.into(),
            f: 888u64.into(),
        }
    }
    fn peso(q: u64) -> Value {
        Value {
            q: q.into(),
            f: 666u64.into(),
        }
    }
    fn euro(q: u64) -> Value {
        Value {
            q: q.into(),
            f: 444u64.into(),
        }
    }
    fn wrong() -> Value {
        Value {
            q: 999u64.into(),
            f: 222u64.into(),
        }
    }
    fn zero() -> Value {
        Value::zero()
    }

    #[test]
    fn test_value_shuffle() {
        // k=1
        assert_eq!(value_shuffle_helper(vec![peso(1)], vec![peso(1)]), Ok(()));
        assert_eq!(value_shuffle_helper(vec![yuan(4)], vec![yuan(4)]), Ok(()));
        assert_eq!(value_shuffle_helper(vec![peso(1)], vec![yuan(4)]), INVALID);
        // Each field is tied on its own.
        assert_eq!(value_shuffle_helper(vec![peso(1)], vec![peso(4)]), INVALID);
        assert_eq!(value_shuffle_helper(vec![peso(1)], vec![yuan(1)]), INVALID);
        // k=2
        assert_eq!(
            value_shuffle_helper(vec![peso(1), yuan(4)], vec![peso(1), yuan(4)]),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(vec![peso(1), yuan(4)], vec![yuan(4), peso(1)]),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(vec![yuan(4), yuan(4)], vec![yuan(4), yuan(4)]),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(vec![peso(1), peso(1)], vec![yuan(4), peso(1)]),
            INVALID
        );
        // Quantities and flavors move together: exchanging the
        // quantities of two values is not a shuffle of the values.
        assert_eq!(
            value_shuffle_helper(vec![peso(1), yuan(4)], vec![peso(4), yuan(1)]),
            INVALID
        );
        // k=3
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![peso(1), yuan(4), euro(8)]
            ),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![peso(1), euro(8), yuan(4)]
            ),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![yuan(4), peso(1), euro(8)]
            ),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![yuan(4), euro(8), peso(1)]
            ),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![euro(8), peso(1), yuan(4)]
            ),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![euro(8), yuan(4), peso(1)]
            ),
            Ok(())
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![wrong(), yuan(4), euro(8)]
            ),
            INVALID
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![peso(1), wrong(), euro(8)]
            ),
            INVALID
        );
        assert_eq!(
            value_shuffle_helper(
                vec![peso(1), yuan(4), euro(8)],
                vec![peso(1), yuan(4), wrong()]
            ),
            INVALID
        );
    }

    fn value_shuffle_helper(input: Vec<Value>, output: Vec<Value>) -> Result<(), R1CSError> {
        // Common
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        // Prover's scope
        let (proof, input_com, output_com) = {
            let mut prover_transcript = Transcript::new(b"ValueShuffleTest");
            let mut rng = rand::thread_rng();

            let mut prover = Prover::new(&pc_gens, &mut prover_transcript);
            let (input_com, input_vars) = input.commit(&mut prover, &mut rng);
            let (output_com, output_vars) = output.commit(&mut prover, &mut rng);

            assert!(value_shuffle(&mut prover, input_vars, output_vars).is_ok());

            let proof = prover.prove(&bp_gens)?;
            (proof, input_com, output_com)
        };

        // Verifier's scope: the same gadget over the commitments.
        let mut verifier_transcript = Transcript::new(b"ValueShuffleTest");
        let mut verifier = Verifier::new(&mut verifier_transcript);

        let input_vars = input_com.commit(&mut verifier);
        let output_vars = output_com.commit(&mut verifier);

        assert!(value_shuffle(&mut verifier, input_vars, output_vars).is_ok());

        verifier.verify(&proof, &pc_gens, &bp_gens)
    }

    // For one value the gadget is two constraints, on the quantity and
    // then on the flavor, without a challenge.  A proof made with the two
    // written out verifies against the gadget; with one of them negated,
    // or with the two in the other order, it does not.
    #[test]
    fn value_shuffle_of_one_value_is_two_constraints() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        type Written = fn(&AllocatedValue, &AllocatedValue) -> [LinearCombination; 2];
        let run = |written: Written| -> Result<(), R1CSError> {
            let mut rng = rand::thread_rng();
            let mut prover = Prover::new(&pc_gens, Transcript::new(b"ValueShuffleTest"));
            let (x_com, x) = yuan(4).commit(&mut prover, &mut rng);
            let (y_com, y) = yuan(4).commit(&mut prover, &mut rng);
            for constraint in written(&x, &y) {
                prover.constrain(constraint);
            }
            let proof = prover.prove(&bp_gens)?;

            let mut verifier = Verifier::new(Transcript::new(b"ValueShuffleTest"));
            let x = x_com.commit(&mut verifier);
            let y = y_com.commit(&mut verifier);
            value_shuffle(&mut verifier, vec![x], vec![y])?;
            verifier.verify(&proof, &pc_gens, &bp_gens)
        };

        assert_eq!(run(|x, y| [y.q - x.q, y.f - x.f]), Ok(()));
        assert_eq!(run(|x, y| [x.q - y.q, y.f - x.f]), INVALID);
        assert_eq!(run(|x, y| [y.q - x.q, x.f - y.f]), INVALID);
        assert_eq!(run(|x, y| [y.f - x.f, y.q - x.q]), INVALID);
    }

    #[test]
    fn value_shuffle_rejects_lists_of_different_lengths() {
        let pc_gens = PedersenGens::default();
        let mut rng = rand::thread_rng();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"ValueShuffleTest"));
        let (_, vars) = vec![peso(1), yuan(4), euro(8)].commit(&mut prover, &mut rng);

        let error = R1CSError::GadgetError {
            description: "x and y vector lengths do not match in value shuffle".to_string(),
        };
        assert_eq!(
            value_shuffle(&mut prover, vars[..2].to_vec(), vars.clone()),
            Err(error.clone())
        );
        assert_eq!(
            value_shuffle(&mut prover, vars.clone(), vars[..1].to_vec()),
            Err(error.clone())
        );
        assert_eq!(value_shuffle(&mut prover, vec![], vars), Err(error));

        // Nothing was added to the constraint system.
        let metrics = prover.metrics();
        assert_eq!((metrics.multipliers, metrics.constraints), (0, 0));
    }

    // What the gadgets add to a constraint system before the
    // randomization phase.
    #[test]
    fn shuffles_defer_their_multipliers() {
        let pc_gens = PedersenGens::default();
        let mut rng = rand::thread_rng();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"ValueShuffleTest"));
        let (_, vars) = vec![peso(1), yuan(4), euro(8)].commit(&mut prover, &mut rng);

        // One value: two constraints, at once.
        value_shuffle(&mut prover, vars[..1].to_vec(), vars[1..2].to_vec()).expect("equal lengths");
        let metrics = prover.metrics();
        assert_eq!(metrics.multipliers, 0);
        assert_eq!(metrics.phase_one_constraints, 2);
        assert_eq!(metrics.phase_two_constraints, 0);

        // More values: everything waits for the challenges.
        value_shuffle(&mut prover, vars.clone(), vars.clone()).expect("equal lengths");
        let metrics = prover.metrics();
        assert_eq!(metrics.multipliers, 0);
        assert_eq!(metrics.phase_one_constraints, 2);
        assert_eq!(metrics.phase_two_constraints, 1);

        // Padding: a multiplier and two constraints for each missing
        // value, at once, and the shuffle itself deferred.
        padded_shuffle(&mut prover, vars[..1].to_vec(), vars.clone()).expect("any lengths");
        let metrics = prover.metrics();
        assert_eq!(metrics.multipliers, 2);
        assert_eq!(metrics.phase_one_constraints, 6);
        assert_eq!(metrics.phase_two_constraints, 2);

        // No padding for lists of one length.
        padded_shuffle(&mut prover, vars.clone(), vars).expect("any lengths");
        let metrics = prover.metrics();
        assert_eq!(metrics.multipliers, 2);
        assert_eq!(metrics.phase_one_constraints, 6);
        assert_eq!(metrics.phase_two_constraints, 3);
    }

    #[test]
    fn test_padded_shuffle() {
        // k=2, with interspersed empty values
        assert_eq!(
            padded_shuffle_helper(vec![peso(1), zero(), yuan(4)], vec![peso(1), yuan(4)]),
            Ok(())
        );
        assert_eq!(
            padded_shuffle_helper(
                vec![peso(1), yuan(4)],
                vec![zero(), yuan(4), zero(), peso(1)]
            ),
            Ok(())
        );
        assert_eq!(
            padded_shuffle_helper(
                vec![yuan(4), zero(), zero(), yuan(4)],
                vec![zero(), yuan(4), yuan(4)]
            ),
            Ok(())
        );

        // k=3, with interspersed empty values
        assert_eq!(
            padded_shuffle_helper(
                vec![yuan(1), yuan(4), zero(), peso(8)],
                vec![yuan(1), yuan(4), peso(8)]
            ),
            Ok(())
        );
        assert_eq!(
            padded_shuffle_helper(
                vec![yuan(1), yuan(4), peso(8)],
                vec![yuan(1), zero(), peso(8), zero(), yuan(4)]
            ),
            Ok(())
        );
        assert_eq!(
            padded_shuffle_helper(
                vec![yuan(1), yuan(4), zero(), peso(8)],
                vec![zero(), zero(), yuan(4), yuan(1), peso(8)]
            ),
            Ok(())
        );
        assert_eq!(
            padded_shuffle_helper(vec![peso(1), yuan(4)], vec![yuan(4), peso(2)]),
            INVALID
        );
        // A value with a quantity is not padding, even with the zero
        // flavor.
        assert_eq!(
            padded_shuffle_helper(
                vec![yuan(1), yuan(4), peso(8)],
                vec![
                    zero(),
                    Value {
                        q: 1u64.into(),
                        f: 0u64.into(),
                    },
                    yuan(4),
                    yuan(1),
                    peso(8)
                ]
            ),
            INVALID
        );
        // Neither is a value with a flavor and no quantity.
        assert_eq!(
            padded_shuffle_helper(vec![yuan(1)], vec![yuan(1), yuan(0)]),
            INVALID
        );
        // A value cannot be dropped as if it were padding ...
        assert_eq!(
            padded_shuffle_helper(vec![yuan(1), peso(8)], vec![yuan(1)]),
            INVALID
        );
        // ... nor appear from nowhere.
        assert_eq!(
            padded_shuffle_helper(vec![yuan(1)], vec![yuan(1), peso(8)]),
            INVALID
        );
        // Lists of one length are shuffled as they are.
        assert_eq!(
            padded_shuffle_helper(vec![yuan(1), zero()], vec![zero(), yuan(1)]),
            Ok(())
        );
        assert_eq!(padded_shuffle_helper(vec![yuan(1)], vec![yuan(1)]), Ok(()));
        assert_eq!(padded_shuffle_helper(vec![yuan(1)], vec![zero()]), INVALID);
    }

    fn padded_shuffle_helper(input: Vec<Value>, output: Vec<Value>) -> Result<(), R1CSError> {
        // Common
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        // Prover's scope
        let (proof, input_com, output_com) = {
            let mut prover_transcript = Transcript::new(b"PaddedShuffleTest");
            let mut rng = rand::thread_rng();

            let mut prover = Prover::new(&pc_gens, &mut prover_transcript);
            let (input_com, input_vars) = input.commit(&mut prover, &mut rng);
            let (output_com, output_vars) = output.commit(&mut prover, &mut rng);

            assert!(padded_shuffle(&mut prover, input_vars, output_vars).is_ok());

            let proof = prover.prove(&bp_gens)?;
            (proof, input_com, output_com)
        };

        // Verifier's scope: the same gadget over the commitments.
        let mut verifier_transcript = Transcript::new(b"PaddedShuffleTest");
        let mut verifier = Verifier::new(&mut verifier_transcript);

        let input_vars = input_com.commit(&mut verifier);
        let output_vars = output_com.commit(&mut verifier);

        assert!(padded_shuffle(&mut verifier, input_vars, output_vars).is_ok());

        verifier.verify(&proof, &pc_gens, &bp_gens)
    }
}
