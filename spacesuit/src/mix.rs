#![allow(non_snake_case)]

use crate::signed_integer::SignedInteger;
use crate::value::{AllocatedValue, Value};
use bulletproofs::r1cs::{
    ConstraintSystem, R1CSError, RandomizableConstraintSystem, RandomizedConstraintSystem,
};
use decaf448::scalar::Scalar;
use std::iter;
use subtle::{ConditionallySelectable, ConstantTimeEq};

/// Enforces that the values `C`, `D` are either the values `A`, `B`
/// unchanged (`C = A && D = B`), or their merge into one
/// (`C.q = 0 && D = A + B`, which requires `A` and `B` to be of one
/// flavor).  See the specification for details.
///
/// Works for 2 inputs and 2 outputs, and takes one multiplier, allocated
/// in the randomization phase.
pub fn mix<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    A: &AllocatedValue,
    B: &AllocatedValue,
    C: &AllocatedValue,
    D: &AllocatedValue,
) -> Result<(), R1CSError> {
    let (Aq, Af) = (A.q, A.f);
    let (Bq, Bf) = (B.q, B.f);
    let (Cq, Cf) = (C.q, C.f);
    let (Dq, Df) = (D.q, D.f);
    cs.specify_randomized_constraints(move |cs| {
        let w = cs.challenge_scalar(b"mix challenge");
        let w2 = w * w;
        let w3 = w2 * w;

        // Each factor folds the four equations of one case into a
        // polynomial in `w`: the left one is zero if the values are
        // unchanged, the right one is zero if they are merged.
        let (_, _, mul_out) = cs.multiply(
            (Aq - Cq) + (Af - Cf) * w + (Bq - Dq) * w2 + (Bf - Df) * w3,
            Cq + (Af - Bf) * w + (Dq - Aq - Bq) * w2 + (Df - Af) * w3,
        );

        // One of the two cases holds: the product is zero.
        cs.constrain(mul_out.into());

        Ok(())
    })
}

/// Chains `k - 1` mix gadgets over `k` values.
///
/// Takes:
/// * a vector of `k` input `AllocatedValue`s, in any order.
///
/// Returns:
/// * a vector of `k` `AllocatedValue`s that enter the chain of mix
///   gadgets: the inputs reordered so that values of one flavor are next
///   to each other;
/// * a vector of `k` `AllocatedValue`s that leave the chain: for each
///   flavor, one value with the sum of all quantities of that flavor, and
///   a zero value in place of each of the others.
///
/// Nothing ties the first vector to `inputs`: the caller does that with a
/// shuffle.
///
/// # Panics
///
/// Panics if `inputs` is empty.
pub fn k_mix<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    inputs: Vec<AllocatedValue>,
) -> Result<(Vec<AllocatedValue>, Vec<AllocatedValue>), R1CSError> {
    assert!(!inputs.is_empty(), "k_mix needs at least one value");

    // A single value has nothing to be merged with: its wires are both
    // the input and the output.
    if inputs.len() == 1 {
        return Ok((inputs.clone(), inputs));
    }

    let (mix_in, mix_mid, mix_out) = make_intermediate_values(&inputs, cs)?;
    call_mix_gadget(cs, &mix_in, &mix_mid, &mix_out)?;
    Ok((mix_in, mix_out))
}

// Adds the `k - 1` mix gadgets of a k-mix over `k` inputs `mix_in`, `k - 2`
// middle values `mix_mid` and `k` outputs `mix_out`.
fn call_mix_gadget<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    mix_in: &[AllocatedValue],
    mix_mid: &[AllocatedValue],
    mix_out: &[AllocatedValue],
) -> Result<(), R1CSError> {
    let k = mix_out.len();
    if mix_in.len() != k || mix_mid.len() + 2 != k {
        return Err(R1CSError::GadgetError {
            description: "Lengths of inputs are incorrect for call_mix_gadget in k_mix".to_string(),
        });
    }

    // The first gadget takes its `A` from the inputs, every other one from
    // the middle value before it.
    let first_in = &mix_in[0];
    // The last gadget gives its `D` to the outputs, every other one to the
    // middle value after it.
    let last_out = &mix_out[k - 1];

    // Gadget number `i`, for `i` in `0..k-1`, works on
    //   A = (first_in || mix_mid)[i]
    //   B = mix_in[i+1]
    //   C = mix_out[i]
    //   D = (mix_mid || last_out)[i]
    let As = iter::once(first_in).chain(mix_mid.iter());
    let Bs = mix_in.iter().skip(1);
    let Cs = mix_out.iter().take(k - 1);
    let Ds = mix_mid.iter().chain(iter::once(last_out));

    for (((A, B), C), D) in As.zip(Bs).zip(Cs).zip(Ds) {
        mix(cs, A, B, C, D)?;
    }

    Ok(())
}

// The values of a k-mix, in the order in which they are allocated:
// * the `k` inputs of the chain of mix gadgets,
// * the `k - 2` values that pass from one mix gadget to the next,
// * the `k` outputs of the chain.
type MixIntermediateValues = (
    Vec<AllocatedValue>,
    Vec<AllocatedValue>,
    Vec<AllocatedValue>,
);

// Allocates the values of a k-mix for the given `k >= 2` inputs.
//
// If every input has an assignment, the new values are computed from them
// and allocated with assignments.  That is the case of the prover, and of
// a verifier that was given the assignments of all the inputs: it runs
// the same computation and can get the same error from it.  If any input
// lacks an assignment, the new values are allocated without assignments,
// which only a verifier can do.
fn make_intermediate_values<CS: RandomizableConstraintSystem>(
    inputs: &[AllocatedValue],
    cs: &mut CS,
) -> Result<MixIntermediateValues, R1CSError> {
    let assignments: Option<Vec<Value>> = inputs
        .iter()
        .map(|input| input.assignment.as_deref().copied())
        .collect();

    match assignments {
        Some(input_values) => {
            let (mix_in, mix_in_values) = order_by_flavor(&input_values, cs)?;
            let (mix_mid, mix_out) = combine_by_flavor(&mix_in_values, cs)?;
            Ok((mix_in, mix_mid, mix_out))
        }
        None => {
            let k = inputs.len();
            let mix_in = AllocatedValue::unassigned_vec(cs, k)?;
            let mix_mid = AllocatedValue::unassigned_vec(cs, k - 2)?;
            let mix_out = AllocatedValue::unassigned_vec(cs, k)?;
            Ok((mix_in, mix_mid, mix_out))
        }
    }
}

// Reorders the values so that values of one flavor are next to each
// other, and allocates the result.  There must be at least one value.
//
// Returns the allocated values and the reordered values themselves.
//
// The comparisons of flavors do not branch: a value is exchanged with
// another through conditional swaps.
fn order_by_flavor<CS: RandomizableConstraintSystem>(
    inputs: &[Value],
    cs: &mut CS,
) -> Result<(Vec<AllocatedValue>, Vec<Value>), R1CSError> {
    let k = inputs.len();
    let mut grouped = inputs.to_vec();

    for i in 0..k - 1 {
        // This pass gathers the flavor of the value at `i`.  The values
        // before `i` are in their final places.
        let flavor = grouped[i].f;

        for j in i + 2..k {
            // If the value at `j` has that flavor, it trades places with
            // the value at `i + 1`.
            let mut next = grouped[i + 1];
            let mut other = grouped[j];
            let same_flavor = flavor.ct_eq(&other.f);

            SignedInteger::conditional_swap(&mut next.q, &mut other.q, same_flavor);
            Scalar::conditional_swap(&mut next.f, &mut other.f, same_flavor);
            grouped[i + 1] = next;
            grouped[j] = other;
        }
    }

    let allocated = grouped
        .iter()
        .map(|value| value.allocate(cs))
        .collect::<Result<Vec<AllocatedValue>, _>>()?;

    Ok((allocated, grouped))
}

// Runs the chain of mix gadgets on plain values, which must be grouped by
// flavor, and allocates the results.  There must be at least two values;
// a single one is reported as an error.
//
// Returns:
// * the `k - 2` values that pass from one mix gadget to the next,
// * the `k` outputs of the chain.
//
// Each step looks at the running value `A` and the next input `B`.  If
// they are of one flavor, `A` is merged into `B` and leaves a zero value
// behind.  Otherwise `A` leaves the chain as it is, and `B` runs on.
fn combine_by_flavor<CS: RandomizableConstraintSystem>(
    inputs: &[Value],
    cs: &mut CS,
) -> Result<(Vec<AllocatedValue>, Vec<AllocatedValue>), R1CSError> {
    let mut mid = Vec::with_capacity(inputs.len() - 1);
    let mut outputs = Vec::with_capacity(inputs.len());

    let mut A = inputs[0];
    for B in inputs.iter().skip(1) {
        let same_flavor = A.f.ct_eq(&B.f);

        // Merge: C = (0, 0).  Move: C = A.
        let mut C = A;
        C.q.conditional_assign(&0u64.into(), same_flavor);
        C.f.conditional_assign(&Scalar::ZERO, same_flavor);
        outputs.push(C);

        // Merge: D = (A.q + B.q, A.f).  Move: D = B.
        //
        // The sum is computed in both cases, so quantities that do not
        // add up within the range of a signed integer are an error even
        // when the flavors differ.
        let mut D = *B;
        match A.q + B.q {
            Some(sum) => D.q.conditional_assign(&sum, same_flavor),
            None => {
                return Err(R1CSError::GadgetError {
                    description: "Overflow adding quantities".to_string(),
                });
            }
        };
        D.f.conditional_assign(&A.f, same_flavor);
        mid.push(D);

        A = D;
    }

    // The `D` of the last mix gadget is not a middle value: it is the last
    // output of the chain.
    match mid.pop() {
        Some(last) => outputs.push(last),
        None => {
            return Err(R1CSError::GadgetError {
                description: "Last merge_mid was not popped successfully in combine_by_flavor"
                    .to_string(),
            });
        }
    }

    let allocated_mid = mid
        .iter()
        .map(|value| value.allocate(cs))
        .collect::<Result<Vec<AllocatedValue>, _>>()?;
    let allocated_outputs = outputs
        .iter()
        .map(|value| value.allocate(cs))
        .collect::<Result<Vec<AllocatedValue>, _>>()?;

    Ok((allocated_mid, allocated_outputs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::{ProverCommittable, Value, VerifierCommittable};
    use bulletproofs::r1cs::{Prover, Variable, Verifier};
    use bulletproofs::{BulletproofGens, PedersenGens};
    use merlin::Transcript;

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
    fn zero() -> Value {
        Value::zero()
    }

    // The assignments of allocated values.
    fn assignments(allocated: &[AllocatedValue]) -> Vec<Value> {
        allocated
            .iter()
            .map(|a| *a.assignment.as_deref().expect("should be a value"))
            .collect()
    }

    fn gadget_error(description: &str) -> R1CSError {
        R1CSError::GadgetError {
            description: description.to_string(),
        }
    }

    const INVALID: Result<(), R1CSError> = Err(R1CSError::VerificationError);

    #[test]
    fn test_2x2_mix() {
        let peso = 66;
        let yuan = 88;

        // no merge, same asset types
        assert_eq!(
            mix_helper((6, peso), (6, peso), (6, peso), (6, peso)),
            Ok(())
        );
        // no merge, different asset types
        assert_eq!(
            mix_helper((3, peso), (6, yuan), (3, peso), (6, yuan)),
            Ok(())
        );
        // merge, same asset types
        assert_eq!(
            mix_helper((3, peso), (6, peso), (0, peso), (9, peso)),
            Ok(())
        );
        // merge, zero value is different asset type
        assert_eq!(
            mix_helper((3, peso), (6, peso), (0, yuan), (9, peso)),
            Ok(())
        );
        // merge, zero value has the zero flavor, as the prover assigns it
        assert_eq!(mix_helper((3, peso), (6, peso), (0, 0), (9, peso)), Ok(()));
        // error when merging different asset types
        assert_eq!(
            mix_helper((3, peso), (3, yuan), (0, peso), (6, yuan)),
            INVALID
        );
        // error when not merging, but asset type changes
        assert_eq!(
            mix_helper((3, peso), (3, yuan), (3, peso), (3, peso)),
            INVALID
        );
        // error when creating more value (same asset types)
        assert_eq!(
            mix_helper((3, peso), (3, peso), (3, peso), (6, peso)),
            INVALID
        );
        // error when creating more value (different asset types)
        assert_eq!(
            mix_helper((3, peso), (3, yuan), (3, peso), (6, yuan)),
            INVALID
        );
        // error when the values trade places
        assert_eq!(
            mix_helper((3, peso), (6, yuan), (6, yuan), (3, peso)),
            INVALID
        );
        // error when merging into the first output
        assert_eq!(
            mix_helper((3, peso), (6, peso), (9, peso), (0, peso)),
            INVALID
        );
        // error when the merged value takes another asset type
        assert_eq!(
            mix_helper((3, peso), (6, peso), (0, peso), (9, yuan)),
            INVALID
        );
        // error when the merge loses value
        assert_eq!(
            mix_helper((3, peso), (6, peso), (0, peso), (8, peso)),
            INVALID
        );
    }

    fn mix_helper(
        A: (u64, u64),
        B: (u64, u64),
        C: (u64, u64),
        D: (u64, u64),
    ) -> Result<(), R1CSError> {
        // Common
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        let value = |(q, f): (u64, u64)| Value {
            q: q.into(),
            f: f.into(),
        };
        let (A, B, C, D) = (value(A), value(B), value(C), value(D));

        // Prover's scope
        let (proof, A_com, B_com, C_com, D_com) = {
            let mut prover_transcript = Transcript::new(b"MixTest");
            let mut rng = rand::thread_rng();

            let mut prover = Prover::new(&pc_gens, &mut prover_transcript);
            let (A_com, A_var) = A.commit(&mut prover, &mut rng);
            let (B_com, B_var) = B.commit(&mut prover, &mut rng);
            let (C_com, C_var) = C.commit(&mut prover, &mut rng);
            let (D_com, D_var) = D.commit(&mut prover, &mut rng);

            mix(&mut prover, &A_var, &B_var, &C_var, &D_var)?;

            let proof = prover.prove(&bp_gens)?;
            (proof, A_com, B_com, C_com, D_com)
        };

        // Verifier's scope: the same gadget over the commitments.
        let mut verifier_transcript = Transcript::new(b"MixTest");
        let mut verifier = Verifier::new(&mut verifier_transcript);

        let A_var = A_com.commit(&mut verifier);
        let B_var = B_com.commit(&mut verifier);
        let C_var = C_com.commit(&mut verifier);
        let D_var = D_com.commit(&mut verifier);

        mix(&mut verifier, &A_var, &B_var, &C_var, &D_var)?;

        verifier.verify(&proof, &pc_gens, &bp_gens)
    }

    #[test]
    fn test_k_mix() {
        // k=2. More extensive k=2 tests are in the mix gadget tests
        // no merge, different asset types
        assert_eq!(
            k_mix_helper(vec![peso(3), yuan(6)], vec![], vec![peso(3), yuan(6)]),
            Ok(())
        );
        // merge, same asset types
        assert_eq!(
            k_mix_helper(vec![peso(3), peso(6)], vec![], vec![peso(0), peso(9)]),
            Ok(())
        );
        // error when merging different asset types
        assert_eq!(
            k_mix_helper(vec![peso(3), yuan(3)], vec![], vec![peso(0), yuan(6)]),
            INVALID
        );

        // k=3
        // no merge, same asset types
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(6), peso(6)],
                vec![peso(6)],
                vec![peso(3), peso(6), peso(6)],
            ),
            Ok(())
        );
        // no merge, different asset types
        assert_eq!(
            k_mix_helper(
                vec![peso(3), yuan(6), peso(6)],
                vec![yuan(6)],
                vec![peso(3), yuan(6), peso(6)],
            ),
            Ok(())
        );
        // merge first two
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(6), yuan(1)],
                vec![peso(9)],
                vec![peso(0), peso(9), yuan(1)],
            ),
            Ok(())
        );
        // merge last two
        assert_eq!(
            k_mix_helper(
                vec![yuan(1), peso(3), peso(6)],
                vec![peso(3)],
                vec![yuan(1), peso(0), peso(9)],
            ),
            Ok(())
        );
        // merge all, same asset types, zero value is different asset type
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(6), peso(1)],
                vec![peso(9)],
                vec![zero(), zero(), peso(10)],
            ),
            Ok(())
        );
        // incomplete merge, input sum does not equal output sum
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(6), peso(1)],
                vec![peso(9)],
                vec![zero(), zero(), peso(9)],
            ),
            INVALID
        );
        // error when merging with different asset types
        assert_eq!(
            k_mix_helper(
                vec![peso(3), yuan(6), peso(1)],
                vec![peso(9)],
                vec![zero(), zero(), peso(10)],
            ),
            INVALID
        );
        // error when the middle value is not what the first mix produced
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(6), peso(1)],
                vec![peso(8)],
                vec![zero(), zero(), peso(10)],
            ),
            INVALID
        );

        // k=4
        // merge each of 2 asset types
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(6), yuan(1), yuan(2)],
                vec![peso(9), yuan(1)],
                vec![zero(), peso(9), zero(), yuan(3)],
            ),
            Ok(())
        );
        // merge all, same asset
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(2), peso(2), peso(1)],
                vec![peso(5), peso(7)],
                vec![zero(), zero(), zero(), peso(8)],
            ),
            Ok(())
        );
        // no merge, different assets
        assert_eq!(
            k_mix_helper(
                vec![peso(3), yuan(2), peso(2), yuan(1)],
                vec![yuan(2), peso(2)],
                vec![peso(3), yuan(2), peso(2), yuan(1)],
            ),
            Ok(())
        );
        // error when merging, output sum not equal to input sum
        assert_eq!(
            k_mix_helper(
                vec![peso(3), peso(2), peso(2), peso(1)],
                vec![peso(5), peso(7)],
                vec![zero(), zero(), zero(), peso(9)],
            ),
            INVALID
        );
    }

    // Commits to the inputs, middle values and outputs of a k-mix as they
    // are given, and proves and verifies the chain of mix gadgets on them.
    fn k_mix_helper(
        inputs: Vec<Value>,
        mid: Vec<Value>,
        outputs: Vec<Value>,
    ) -> Result<(), R1CSError> {
        // Common
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        // Prover's scope
        let (proof, input_com, mid_com, output_com) = {
            let mut prover_transcript = Transcript::new(b"KMixTest");
            let mut rng = rand::thread_rng();

            let mut prover = Prover::new(&pc_gens, &mut prover_transcript);
            let (input_com, input_vars) = inputs.commit(&mut prover, &mut rng);
            let (mid_com, mid_vars) = mid.commit(&mut prover, &mut rng);
            let (output_com, output_vars) = outputs.commit(&mut prover, &mut rng);

            call_mix_gadget(&mut prover, &input_vars, &mid_vars, &output_vars)?;

            let proof = prover.prove(&bp_gens)?;
            (proof, input_com, mid_com, output_com)
        };

        // Verifier's scope: the same gadgets over the commitments.
        let mut verifier_transcript = Transcript::new(b"KMixTest");
        let mut verifier = Verifier::new(&mut verifier_transcript);

        let input_vars = input_com.commit(&mut verifier);
        let mid_vars = mid_com.commit(&mut verifier);
        let output_vars = output_com.commit(&mut verifier);

        assert!(call_mix_gadget(&mut verifier, &input_vars, &mid_vars, &output_vars).is_ok());

        verifier.verify(&proof, &pc_gens, &bp_gens)
    }

    #[test]
    fn call_mix_gadget_checks_lengths() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"KMixTest"));
        let mut rng = rand::thread_rng();
        let (_, vars) = vec![peso(1), peso(2), peso(3), peso(4)].commit(&mut prover, &mut rng);

        let error = gadget_error("Lengths of inputs are incorrect for call_mix_gadget in k_mix");

        // (inputs, middle values, outputs)
        let wrong_lengths = [
            (3, 1, 4),
            (4, 1, 3),
            (3, 0, 3),
            (3, 2, 3),
            (2, 1, 2),
            (1, 0, 1),
            (0, 0, 0),
            (0, 0, 1),
        ];
        for (k_in, k_mid, k_out) in wrong_lengths {
            assert_eq!(
                call_mix_gadget(&mut prover, &vars[..k_in], &vars[..k_mid], &vars[..k_out]),
                Err(error.clone())
            );
        }
        assert_eq!(prover.metrics().phase_two_constraints, 0);

        // The right lengths register one mix gadget for each pair.
        assert_eq!(
            call_mix_gadget(&mut prover, &vars[..3], &vars[..1], &vars[..3]),
            Ok(())
        );
        assert_eq!(prover.metrics().phase_two_constraints, 2);
    }

    // Note: order_by_flavor only has to group the values by flavor; the
    // order of the groups and the order inside a group are not part of the
    // protocol.  The exact orders below are those of the algorithm at
    // hand, so a valid change to it may break this test.
    #[test]
    fn order_by_flavor_test() {
        let pc_gens = PedersenGens::default();
        let mut transcript = Transcript::new(b"OrderByFlavorTest");
        let mut prover_cs = Prover::new(&pc_gens, &mut transcript);
        let mut order = |values: &[Value]| {
            let (allocated, grouped) =
                order_by_flavor(values, &mut prover_cs).expect("the prover has the values");
            // The allocated values carry the same assignments.
            assert_eq!(assignments(&allocated), grouped);
            grouped
        };

        // k = 1
        assert_eq!(order(&[yuan(1)]), vec![yuan(1)]);
        // k = 2
        assert_eq!(order(&[yuan(1), yuan(2)]), vec![yuan(1), yuan(2)]);
        assert_eq!(order(&[yuan(1), peso(2)]), vec![yuan(1), peso(2)]);
        // k = 3
        assert_eq!(
            order(&[yuan(1), peso(3), yuan(2)]),
            vec![yuan(1), yuan(2), peso(3)]
        );
        // k = 4
        assert_eq!(
            order(&[yuan(1), peso(3), yuan(2), peso(4)]),
            vec![yuan(1), yuan(2), peso(3), peso(4)]
        );
        assert_eq!(
            order(&[yuan(1), peso(3), peso(4), yuan(2)]),
            vec![yuan(1), yuan(2), peso(4), peso(3)]
        );
        assert_eq!(
            order(&[yuan(1), peso(3), zero(), yuan(2)]),
            vec![yuan(1), yuan(2), zero(), peso(3)]
        );
        assert_eq!(
            order(&[yuan(1), yuan(2), yuan(3), yuan(4)]),
            vec![yuan(1), yuan(4), yuan(3), yuan(2)]
        );
        // k = 5
        assert_eq!(
            order(&[yuan(1), yuan(2), yuan(3), yuan(4), yuan(5)]),
            vec![yuan(1), yuan(5), yuan(4), yuan(3), yuan(2)]
        );
        assert_eq!(
            order(&[yuan(1), peso(2), yuan(3), peso(4), yuan(5)]),
            vec![yuan(1), yuan(5), yuan(3), peso(4), peso(2)]
        );
        assert_eq!(
            order(&[yuan(1), peso(2), zero(), peso(4), yuan(5)]),
            vec![yuan(1), yuan(5), zero(), peso(4), peso(2)]
        );
    }

    // What the protocol does require of order_by_flavor: the result is a
    // permutation of the input in which each flavor forms one run.
    #[test]
    fn order_by_flavor_groups_every_arrangement() {
        let pc_gens = PedersenGens::default();
        let mut prover_cs = Prover::new(&pc_gens, Transcript::new(b"OrderByFlavorTest"));

        // Every list of length up to 6 over three flavors, with distinct
        // quantities so that the values can be told apart.
        let flavors = [0u64, 666, 888];
        for k in 1..=6u32 {
            for code in 0..3usize.pow(k) {
                let values: Vec<Value> = (0..k)
                    .map(|i| Value {
                        q: u64::from(i + 1).into(),
                        f: flavors[code / 3usize.pow(i) % 3].into(),
                    })
                    .collect();

                let (_, grouped) =
                    order_by_flavor(&values, &mut prover_cs).expect("the prover has the values");

                // A permutation of the input ...
                let quantity = |v: &Value| v.q.to_u64().expect("non-negative");
                let mut sorted = grouped.clone();
                sorted.sort_by_key(quantity);
                assert_eq!(sorted, values);

                // ... in which no flavor comes back after another one
                // has started.
                let mut finished: Vec<Scalar> = Vec::new();
                for pair in grouped.windows(2) {
                    if pair[0].f != pair[1].f {
                        finished.push(pair[0].f);
                        assert!(!finished.contains(&pair[1].f), "{:?}", grouped);
                    }
                }
            }
        }
    }

    #[test]
    fn combine_by_flavor_test() {
        // k = 2
        assert_eq!(
            combine_by_flavor_helper(&[yuan(1), peso(4)]),
            (vec![], vec![yuan(1), peso(4)])
        );
        assert_eq!(
            combine_by_flavor_helper(&[yuan(1), yuan(3)]),
            (vec![], vec![zero(), yuan(4)])
        );
        // k = 3
        assert_eq!(
            combine_by_flavor_helper(&[yuan(1), peso(4), zero()]),
            (vec![peso(4)], vec![yuan(1), peso(4), zero()])
        );
        assert_eq!(
            combine_by_flavor_helper(&[yuan(1), yuan(3), peso(2)]),
            (vec![yuan(4)], vec![zero(), yuan(4), peso(2)])
        );
        assert_eq!(
            combine_by_flavor_helper(&[peso(2), yuan(1), yuan(3)]),
            (vec![yuan(1)], vec![peso(2), zero(), yuan(4)])
        );
        // k = 4
        assert_eq!(
            combine_by_flavor_helper(&[yuan(1), yuan(1), peso(4), peso(4)]),
            (
                vec![yuan(2), peso(4)],
                vec![zero(), yuan(2), zero(), peso(8)]
            )
        );
        assert_eq!(
            combine_by_flavor_helper(&[yuan(1), yuan(2), yuan(3), yuan(4)]),
            (
                vec![yuan(3), yuan(6)],
                vec![zero(), zero(), zero(), yuan(10)]
            )
        );
    }

    #[test]
    fn combine_by_flavor_with_negative_quantities() {
        let debt = |q: u64| Value {
            q: -SignedInteger::from(q),
            f: 888u64.into(),
        };

        // A quantity and its opposite cancel; the flavor stays.
        assert_eq!(
            combine_by_flavor_helper(&[yuan(5), debt(5)]),
            (vec![], vec![zero(), yuan(0)])
        );
        assert_eq!(
            combine_by_flavor_helper(&[yuan(2), debt(5), yuan(4)]),
            (vec![debt(3)], vec![zero(), zero(), yuan(1)])
        );
        // The whole range of a quantity is usable.
        assert_eq!(
            combine_by_flavor_helper(&[yuan(u64::MAX), debt(u64::MAX), debt(u64::MAX)]),
            (vec![yuan(0)], vec![zero(), zero(), debt(u64::MAX)])
        );
    }

    fn combine_by_flavor_helper(inputs: &[Value]) -> (Vec<Value>, Vec<Value>) {
        let pc_gens = PedersenGens::default();
        let mut transcript = Transcript::new(b"CombineByFlavorTest");
        let mut prover_cs = Prover::new(&pc_gens, &mut transcript);

        let (allocated_mid, allocated_output) = combine_by_flavor(inputs, &mut prover_cs).unwrap();

        // The middle values are allocated before the outputs, one
        // multiplier each.
        let k = inputs.len();
        assert_eq!(allocated_mid.len(), k - 2);
        assert_eq!(allocated_output.len(), k);
        for (i, allocated) in allocated_mid.iter().chain(&allocated_output).enumerate() {
            assert_eq!(allocated.q, Variable::MultiplierLeft(i));
            assert_eq!(allocated.f, Variable::MultiplierRight(i));
        }

        (assignments(&allocated_mid), assignments(&allocated_output))
    }

    #[test]
    fn combine_by_flavor_reports_overflow() {
        let pc_gens = PedersenGens::default();
        let mut prover_cs = Prover::new(&pc_gens, Transcript::new(b"CombineByFlavorTest"));
        let overflow = gadget_error("Overflow adding quantities");
        let debt = |q: u64| Value {
            q: -SignedInteger::from(q),
            f: 888u64.into(),
        };

        // The sum of one flavor leaves the range of a signed integer.
        assert_eq!(
            combine_by_flavor(&[yuan(u64::MAX), yuan(1)], &mut prover_cs).err(),
            Some(overflow.clone())
        );
        assert_eq!(
            combine_by_flavor(&[debt(u64::MAX), debt(1)], &mut prover_cs).err(),
            Some(overflow.clone())
        );
        assert_eq!(
            combine_by_flavor(
                &[yuan(1 << 63), yuan(1 << 62), yuan(1 << 62)],
                &mut prover_cs
            )
            .err(),
            Some(overflow.clone())
        );
        // Nothing was allocated on the way to the error.
        assert_eq!(prover_cs.metrics().multipliers, 0);

        // The largest sum that fits.
        let (_, outputs) = combine_by_flavor(&[yuan(u64::MAX - 1), yuan(1)], &mut prover_cs)
            .expect("the sum is in range");
        assert_eq!(assignments(&outputs), vec![zero(), yuan(u64::MAX)]);
    }

    // Behavior inherited from the Ristretto implementation: the running
    // quantity and the next one are added before the flavors are looked
    // at, so two neighbours of different flavors whose quantities do not
    // add up within the range are rejected as well, although nothing
    // would be merged.
    #[test]
    fn combine_by_flavor_reports_overflow_across_flavors() {
        let pc_gens = PedersenGens::default();
        let mut prover_cs = Prover::new(&pc_gens, Transcript::new(b"CombineByFlavorTest"));

        assert_eq!(
            combine_by_flavor(&[yuan(u64::MAX), peso(1)], &mut prover_cs).err(),
            Some(gadget_error("Overflow adding quantities"))
        );
        assert_eq!(
            combine_by_flavor(&[yuan(1 << 63), peso(1 << 63)], &mut prover_cs).err(),
            Some(gadget_error("Overflow adding quantities"))
        );

        // One less, and the two values pass through unchanged.
        let (_, outputs) = combine_by_flavor(&[yuan(1 << 63), peso((1 << 63) - 1)], &mut prover_cs)
            .expect("the sum is in range");
        assert_eq!(
            assignments(&outputs),
            vec![yuan(1 << 63), peso((1 << 63) - 1)]
        );
    }

    #[test]
    fn combine_by_flavor_needs_two_values() {
        let pc_gens = PedersenGens::default();
        let mut prover_cs = Prover::new(&pc_gens, Transcript::new(b"CombineByFlavorTest"));

        assert_eq!(
            combine_by_flavor(&[yuan(1)], &mut prover_cs).err(),
            Some(gadget_error(
                "Last merge_mid was not popped successfully in combine_by_flavor"
            ))
        );
    }

    #[test]
    fn k_mix_of_one_value_reuses_its_wires() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"KMixTest"));
        let mut rng = rand::thread_rng();
        let (_, vars) = vec![yuan(7)].commit(&mut prover, &mut rng);

        let (mix_in, mix_out) = k_mix(&mut prover, vars.clone()).expect("a single value");

        for list in [&mix_in, &mix_out] {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].q, vars[0].q);
            assert_eq!(list[0].f, vars[0].f);
            assert_eq!(assignments(list), vec![yuan(7)]);
        }
        let metrics = prover.metrics();
        assert_eq!((metrics.multipliers, metrics.constraints), (0, 0));
    }

    #[test]
    #[should_panic(expected = "k_mix needs at least one value")]
    fn k_mix_of_no_values_panics() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"KMixTest"));
        let _ = k_mix(&mut prover, vec![]);
    }

    // The prover computes the values of the chain, the verifier allocates
    // them blindly, and both end up with the same layout of variables.
    #[test]
    fn k_mix_allocates_inputs_then_middle_values_then_outputs() {
        let pc_gens = PedersenGens::default();
        let mut rng = rand::thread_rng();

        for k in 2..=6usize {
            let values: Vec<Value> = (0..k as u64)
                .map(|i| if i % 2 == 0 { peso(i + 1) } else { yuan(i + 1) })
                .collect();

            let mut prover = Prover::new(&pc_gens, Transcript::new(b"KMixTest"));
            let (commitments, vars) = values.commit(&mut prover, &mut rng);
            let (prover_in, prover_out) = k_mix(&mut prover, vars).expect("valid inputs");

            let mut verifier = Verifier::new(Transcript::new(b"KMixTest"));
            let vars = commitments.commit(&mut verifier);
            let (verifier_in, verifier_out) = k_mix(&mut verifier, vars).expect("valid inputs");

            for (mix_in, mix_out) in [(&prover_in, &prover_out), (&verifier_in, &verifier_out)] {
                assert_eq!(mix_in.len(), k);
                assert_eq!(mix_out.len(), k);
                for i in 0..k {
                    // k inputs first, k - 2 middle values after them,
                    // and the k outputs last.
                    assert_eq!(mix_in[i].q, Variable::MultiplierLeft(i));
                    assert_eq!(mix_in[i].f, Variable::MultiplierRight(i));
                    assert_eq!(mix_out[i].q, Variable::MultiplierLeft(2 * k - 2 + i));
                    assert_eq!(mix_out[i].f, Variable::MultiplierRight(2 * k - 2 + i));
                }
            }
            assert!(verifier_in.iter().all(|v| v.assignment.is_none()));
            assert!(verifier_out.iter().all(|v| v.assignment.is_none()));

            for metrics in [prover.metrics(), verifier.metrics()] {
                assert_eq!(metrics.multipliers, 3 * k - 2);
                assert_eq!(metrics.phase_one_constraints, 0);
                // One deferred mix gadget for each pair of neighbours.
                assert_eq!(metrics.phase_two_constraints, k - 1);
            }
        }
    }

    #[test]
    fn k_mix_assigns_grouped_inputs_and_merged_outputs() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"KMixTest"));
        let mut rng = rand::thread_rng();

        let values = vec![peso(3), yuan(6), peso(1), yuan(2), peso(5)];
        let (_, vars) = values.commit(&mut prover, &mut rng);
        let (mix_in, mix_out) = k_mix(&mut prover, vars).expect("valid inputs");

        assert_eq!(
            assignments(&mix_in),
            vec![peso(3), peso(5), peso(1), yuan(2), yuan(6)]
        );
        assert_eq!(
            assignments(&mix_out),
            vec![zero(), zero(), peso(9), zero(), yuan(8)]
        );

        // The variables hold the scalars of their assignments.
        for allocated in mix_in.iter().chain(&mix_out) {
            let value = allocated.assignment.as_deref().expect("should be a value");
            assert_eq!(prover.eval(&allocated.q.into()), value.q.to_scalar());
            assert_eq!(prover.eval(&allocated.f.into()), value.f);
        }
    }

    // A value without an assignment among the inputs makes the prover's
    // constraint system fail, since it cannot allocate blindly.
    #[test]
    fn k_mix_with_a_missing_assignment() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"KMixTest"));
        let mut rng = rand::thread_rng();

        let (_, mut vars) = vec![peso(3), yuan(6), peso(1)].commit(&mut prover, &mut rng);
        vars[1].assignment = None;

        assert_eq!(
            k_mix(&mut prover, vars).err(),
            Some(R1CSError::MissingAssignment)
        );
    }

    // k_mix on both sides, with a shuffle-free statement: the caller's
    // inputs are already grouped, so the chain's inputs can be tied to
    // them one by one.
    #[test]
    fn k_mix_proves_and_verifies() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);

        fn gadget<CS: RandomizableConstraintSystem>(
            cs: &mut CS,
            inputs: Vec<AllocatedValue>,
            outputs: Vec<AllocatedValue>,
        ) -> Result<(), R1CSError> {
            let (mix_in, mix_out) = k_mix(cs, inputs.clone())?;
            for (a, b) in inputs
                .iter()
                .zip(&mix_in)
                .chain(outputs.iter().zip(&mix_out))
            {
                cs.constrain(a.q - b.q);
                cs.constrain(a.f - b.f);
            }
            Ok(())
        }

        let run = |inputs: Vec<Value>, outputs: Vec<Value>| -> Result<(), R1CSError> {
            let (proof, input_com, output_com) = {
                let mut rng = rand::thread_rng();
                let mut prover = Prover::new(&pc_gens, Transcript::new(b"KMixTest"));
                let (input_com, input_vars) = inputs.commit(&mut prover, &mut rng);
                let (output_com, output_vars) = outputs.commit(&mut prover, &mut rng);
                gadget(&mut prover, input_vars, output_vars)?;
                (prover.prove(&bp_gens)?, input_com, output_com)
            };

            let mut verifier = Verifier::new(Transcript::new(b"KMixTest"));
            let input_vars = input_com.commit(&mut verifier);
            let output_vars = output_com.commit(&mut verifier);
            gadget(&mut verifier, input_vars, output_vars)?;
            verifier.verify(&proof, &pc_gens, &bp_gens)
        };

        assert_eq!(
            run(
                vec![peso(3), peso(6), yuan(1), yuan(2)],
                vec![zero(), peso(9), zero(), yuan(3)]
            ),
            Ok(())
        );
        assert_eq!(
            run(
                vec![peso(3), yuan(1), yuan(2)],
                vec![peso(3), zero(), yuan(3)]
            ),
            Ok(())
        );
        // The prover always merges what can be merged, so outputs that
        // differ from the result of that are not the outputs of its chain.
        assert_eq!(
            run(
                vec![peso(3), peso(6), yuan(1), yuan(2)],
                vec![zero(), peso(9), zero(), yuan(4)]
            ),
            INVALID
        );
        assert_eq!(
            run(
                vec![peso(3), peso(6), yuan(1), yuan(2)],
                vec![peso(3), peso(6), yuan(1), yuan(2)]
            ),
            INVALID
        );
    }
}
