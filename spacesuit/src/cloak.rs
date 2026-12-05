use crate::bit_range::BitRange;
use crate::shuffle::{padded_shuffle, value_shuffle};
use crate::value::AllocatedValue;
use crate::{mix::k_mix, range_proof};
use bulletproofs::r1cs::{R1CSError, RandomizableConstraintSystem};

/// Enforces that the outputs are a valid rearrangement of the inputs,
/// following the soundness and secrecy requirements of the Cloak
/// specification (`spec.md` in the directory of this crate):
///
/// * for each flavor, the quantities of the inputs and the quantities of
///   the outputs have the same sum;
/// * the quantity of each output lies in the range `[0, 2^64)`.
///
/// The gadget is a merge of the inputs, a split of the outputs, three
/// shuffles that connect inputs, merge, split and outputs, and a range
/// proof for each output.
///
/// The prover passes values with assignments.  A verifier needs none and
/// usually passes values without them, but it may pass the assignments of
/// values that it knows, as a caller whose values are public does.  A
/// proof made from quantities that do not balance does not verify.
///
/// # Errors
///
/// * [`R1CSError::GadgetError`] with the description "Overflow adding
///   quantities", if two quantities that the merge or the split adds up
///   have a sum outside the range of a signed integer.  The merge computes
///   its sums whenever every input carries an assignment, and the split
///   whenever every output does.  This is always so for a prover, and it
///   is so for a verifier that was given these assignments.
/// * [`R1CSError::MissingAssignment`], for a prover only, if the quantity
///   of an output is negative, or if a value whose assignment the prover
///   needs has none.
///
/// A verifier whose values have no assignments gets no error from the
/// gadget: it learns whether the transaction is valid when it verifies the
/// proof.  A verifier that passes the assignments of all the inputs, or of
/// all the outputs, gets the first error for the same quantities as a
/// prover, before it has looked at the proof.  A verifier without
/// assignments can accept a transaction with such quantities, because a
/// prover other than the one of this crate can make a valid proof for it.
/// The verifiers that have to agree with each other must therefore pass
/// assignments for the same values.
///
/// # Panics
///
/// Panics if `inputs` or `outputs` is empty.
pub fn cloak<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    inputs: Vec<AllocatedValue>,
    outputs: Vec<AllocatedValue>,
) -> Result<(), R1CSError> {
    // Merge
    let (merge_in, merge_out) = merge(cs, inputs.clone())?;

    // Split
    let (split_in, split_out) = split(cs, outputs.clone())?;

    // Shuffle 1
    // `merge_in` is a reordering of `inputs`: the inputs grouped by
    // flavor.
    value_shuffle(cs, inputs, merge_in)?;

    // Shuffle 2
    // `split_in` is a reordering of `merge_out`, in which zero values may
    // be added on the shorter side when the numbers of inputs and outputs
    // differ.
    padded_shuffle(cs, merge_out, split_in)?;

    // Shuffle 3
    // `outputs` is a reordering of `split_out`: the outputs grouped by
    // flavor.
    value_shuffle(cs, split_out, outputs.clone())?;

    // Range proofs
    // The quantity of each output lies in [0, 2^64).
    for output in outputs {
        range_proof(
            cs,
            output.q.into(),
            output.assignment.map(|v| v.q),
            BitRange::max(),
        )?;
    }

    Ok(())
}

/// Enforces that `k` values are merged: the values of each flavor are
/// replaced by one value with the sum of their quantities, and by zero
/// values in the places of the others.
///
/// Returns the inputs and the outputs of the underlying k-mix.
fn merge<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    inputs: Vec<AllocatedValue>,
) -> Result<(Vec<AllocatedValue>, Vec<AllocatedValue>), R1CSError> {
    k_mix(cs, inputs)
}

/// Enforces that `k` values are split: the mirror image of a merge.
///
/// Takes the values that the split produces, and returns the values that
/// the split starts from and the values that it produces.
///
/// A split read backwards is a merge.  The gadget therefore merges the
/// results of the split, taken in reverse order, and what the merge
/// produces is what the split starts from.  The two lists are returned
/// in the order in which the merge has them, without reversing them
/// again: the shuffles on both sides do not depend on the order.
fn split<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    mut inputs: Vec<AllocatedValue>,
) -> Result<(Vec<AllocatedValue>, Vec<AllocatedValue>), R1CSError> {
    inputs.reverse();
    k_mix(cs, inputs).map(|(outs, ins)| (ins, outs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mix::mix;
    use crate::value::{ProverCommittable, Value, VerifierCommittable};
    use bulletproofs::r1cs::{Prover, Verifier};
    use bulletproofs::{BulletproofGens, PedersenGens};
    use decaf448::scalar::Scalar;
    use merlin::Transcript;

    // The example of the specification, with quantities that tell the
    // values apart: four values of the flavors P and Q become six.
    #[test]
    fn merge_and_split_assign_the_example_of_the_specification() {
        let p = |quantity: u64| Value {
            q: quantity.into(),
            f: Scalar::from(1u64),
        };
        let q = |quantity: u64| Value {
            q: quantity.into(),
            f: Scalar::from(2u64),
        };
        let zero = Value::zero();

        let inputs = vec![p(10), q(20), q(30), p(40)];
        let outputs = vec![q(5), p(8), q(15), q(30), p(12), p(30)];

        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"CloakTest"));
        let mut rng = rand::thread_rng();
        let (_, in_vars) = inputs.commit(&mut prover, &mut rng);
        let (_, out_vars) = outputs.commit(&mut prover, &mut rng);

        let assigned = |values: Vec<AllocatedValue>| -> Vec<Value> {
            values
                .into_iter()
                .map(|value| *value.assignment.expect("the prover assigns every value"))
                .collect()
        };

        // The merge groups the inputs and leaves each sum in the last
        // value of its group.
        let (merge_in, merge_out) = merge(&mut prover, in_vars).expect("a valid merge");
        assert_eq!(assigned(merge_in), [p(10), p(40), q(30), q(20)]);
        assert_eq!(assigned(merge_out), [zero, p(50), zero, q(50)]);

        // The split groups the outputs beginning with the last one, and
        // returns its lists in the order of its K-mix.
        let (split_in, split_out) = split(&mut prover, out_vars).expect("a valid split");
        assert_eq!(
            assigned(split_out),
            [p(30), p(8), p(12), q(15), q(5), q(30)]
        );
        assert_eq!(assigned(split_in), [zero, zero, p(50), zero, zero, q(50)]);
    }

    // The cloak gadget for three inputs and three outputs, with the values
    // of the two K-mixes given by the caller: what a prover that assigns
    // them in its own way could run.  Each list of seven is the three
    // inputs of a K-mix, its middle value and its three outputs.  The
    // variables and the constraints are those of `cloak`.
    fn cloak_3_3_with_values<CS: RandomizableConstraintSystem>(
        cs: &mut CS,
        inputs: Vec<AllocatedValue>,
        outputs: Vec<AllocatedValue>,
        merge: [Value; 7],
        split: [Value; 7],
    ) -> Result<(), R1CSError> {
        fn k_mix_3<CS: RandomizableConstraintSystem>(
            cs: &mut CS,
            values: [Value; 7],
        ) -> Result<(Vec<AllocatedValue>, Vec<AllocatedValue>), R1CSError> {
            let v = values
                .iter()
                .map(|value| value.allocate(cs))
                .collect::<Result<Vec<AllocatedValue>, _>>()?;
            mix(cs, &v[0], &v[1], &v[4], &v[3])?;
            mix(cs, &v[3], &v[2], &v[5], &v[6])?;
            Ok((v[..3].to_vec(), v[4..].to_vec()))
        }

        let (merge_in, merge_out) = k_mix_3(cs, merge)?;
        let (split_out, split_in) = k_mix_3(cs, split)?;

        value_shuffle(cs, inputs, merge_in)?;
        padded_shuffle(cs, merge_out, split_in)?;
        value_shuffle(cs, split_out, outputs.clone())?;

        for output in outputs {
            range_proof(
                cs,
                output.q.into(),
                output.assignment.map(|v| v.q),
                BitRange::max(),
            )?;
        }

        Ok(())
    }

    // The guarantees of the protocol are about non-zero quantities.  A mix
    // that redistributes leaves the flavor of its zero output free, and the
    // prover of this crate always assigns the zero flavor to it.  A prover
    // that assigns another flavor can make a zero quantity of that flavor
    // vanish from a transaction, and the verifier of this crate accepts
    // the proof.
    #[test]
    fn zero_quantity_of_a_flavor_is_not_protected() {
        let p = |quantity: u64| Value {
            q: quantity.into(),
            f: Scalar::from(1u64),
        };
        let q = |quantity: u64| Value {
            q: quantity.into(),
            f: Scalar::from(2u64),
        };
        let zero = Value::zero();

        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(256, 1);

        // Proves with the given values of the K-mixes, and verifies with
        // the gadget as it is.
        let run = |inputs: Vec<Value>,
                   outputs: Vec<Value>,
                   merge: [Value; 7],
                   split: [Value; 7]|
         -> Result<(), R1CSError> {
            let mut rng = rand::thread_rng();
            let mut prover = Prover::new(&pc_gens, Transcript::new(b"CloakTest"));
            let (in_com, in_vars) = inputs.commit(&mut prover, &mut rng);
            let (out_com, out_vars) = outputs.commit(&mut prover, &mut rng);
            cloak_3_3_with_values(&mut prover, in_vars, out_vars, merge, split)?;
            let proof = prover.prove(&bp_gens)?;

            let mut verifier = Verifier::new(Transcript::new(b"CloakTest"));
            let in_vars = in_com.commit(&mut verifier);
            let out_vars = out_com.commit(&mut verifier);
            cloak(&mut verifier, in_vars, out_vars)?;
            verifier.verify(&proof, &pc_gens, &bp_gens)
        };

        // A balanced transaction with the values that `cloak` itself
        // assigns: the helper states the same relation as the gadget.
        assert_eq!(
            run(
                vec![p(5), p(3), q(2)],
                vec![p(4), p(4), q(2)],
                [p(5), p(3), q(2), p(8), zero, p(8), q(2)],
                [q(2), p(4), p(4), p(4), q(2), zero, p(8)],
            ),
            Ok(())
        );

        // A zero quantity of the flavor Q among the inputs and none among
        // the outputs.  With the values that `cloak` assigns, the merged
        // inputs keep (0, Q) and the outputs have no match for it.
        let inputs = vec![p(5), p(3), q(0)];
        let outputs = vec![p(4), p(4), zero];
        let merge = [p(5), p(3), q(0), p(8), zero, p(8), q(0)];
        assert_eq!(
            run(
                inputs.clone(),
                outputs.clone(),
                merge,
                [zero, p(4), p(4), p(4), zero, zero, p(8)],
            ),
            Err(R1CSError::VerificationError)
        );

        // The same transaction, with the outputs of flavor P merged first
        // and the flavor Q given to the zero value that the merge leaves.
        assert_eq!(
            run(
                inputs,
                outputs,
                merge,
                [p(4), p(4), zero, p(8), q(0), p(8), zero],
            ),
            Ok(())
        );
    }
}
