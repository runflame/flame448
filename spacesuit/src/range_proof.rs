use crate::bit_range::BitRange;
use bulletproofs::r1cs::{ConstraintSystem, LinearCombination, R1CSError};
use decaf448::scalar::Scalar;

use crate::signed_integer::SignedInteger;

/// Enforces that the quantity of `v` is in the range `[0, 2^n)`.
///
/// The prover passes the quantity as `v_assignment`; the verifier passes
/// `None`.  A prover whose quantity is negative has no bits to assign and
/// gets [`R1CSError::MissingAssignment`].
///
/// The gadget takes `n` multipliers and adds `2n + 1` constraints.
pub fn range_proof<CS: ConstraintSystem>(
    cs: &mut CS,
    mut v: LinearCombination,
    v_assignment: Option<SignedInteger>,
    n: BitRange,
) -> Result<(), R1CSError> {
    let mut exp_2 = Scalar::ONE;
    let n_usize: usize = n.into();
    for i in 0..n_usize {
        // One multiplier for each bit: its right input `b` is the bit and
        // its left input `a` is the complement of the bit.
        let (a, b, o) = cs.allocate_multiplier(v_assignment.and_then(|q| {
            q.to_u64().map(|q| {
                let bit: u64 = (q >> i) & 1;
                ((1 - bit).into(), bit.into())
            })
        }))?;

        // a * b = 0: at least one of the two is zero.
        cs.constrain(o.into());

        // a = 1 - b: with the constraint above, b is either 0 or 1.
        cs.constrain(a + (b - 1u64));

        // Take the bit, weighted with its power of two, off the value.
        v = v - b * exp_2;

        exp_2 += exp_2;
    }

    // Nothing is left of the value: v = Sum(b_i * 2^i, i = 0..n-1).
    cs.constrain(v);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulletproofs::r1cs::{Prover, Verifier};
    use bulletproofs::{BulletproofGens, PedersenGens};
    use merlin::Transcript;

    const INVALID: Result<(), R1CSError> = Err(R1CSError::VerificationError);

    #[test]
    fn range_proof_gadget() {
        use rand::thread_rng;
        use rand::Rng;

        let mut rng = thread_rng();
        let m = 3; // number of random values to test per `n`

        for n in [2usize, 10, 32, 63] {
            let (min, max) = (0u64, ((1u128 << n) - 1) as u64);
            let values: Vec<u64> = (0..m).map(|_| rng.gen_range(min..max)).collect();
            for v in values {
                assert_eq!(range_proof_helper(v.into(), n), Ok(()));
            }
            // Both ends of the range, and the first value beyond it.
            assert_eq!(range_proof_helper(min.into(), n), Ok(()));
            assert_eq!(range_proof_helper(max.into(), n), Ok(()));
            assert_eq!(range_proof_helper((max + 1).into(), n), INVALID);
        }
    }

    #[test]
    fn range_proof_gadget_for_the_full_width() {
        assert_eq!(range_proof_helper(0u64.into(), 64), Ok(()));
        assert_eq!(range_proof_helper(1u64.into(), 64), Ok(()));
        assert_eq!(range_proof_helper((1u64 << 63).into(), 64), Ok(()));
        assert_eq!(range_proof_helper(u64::MAX.into(), 64), Ok(()));

        // The widest value does not fit in any narrower range.
        assert_eq!(range_proof_helper(u64::MAX.into(), 63), INVALID);
        assert_eq!(range_proof_helper(u64::MAX.into(), 8), INVALID);
        assert_eq!(range_proof_helper((1u64 << 63).into(), 63), INVALID);
    }

    #[test]
    fn range_proof_gadget_for_narrow_ranges() {
        // No bits: the value must be zero.
        assert_eq!(range_proof_helper(0u64.into(), 0), Ok(()));
        assert_eq!(range_proof_helper(1u64.into(), 0), INVALID);

        // One bit.
        assert_eq!(range_proof_helper(0u64.into(), 1), Ok(()));
        assert_eq!(range_proof_helper(1u64.into(), 1), Ok(()));
        assert_eq!(range_proof_helper(2u64.into(), 1), INVALID);
        assert_eq!(range_proof_helper(3u64.into(), 1), INVALID);

        // A byte.
        assert_eq!(range_proof_helper(255u64.into(), 8), Ok(()));
        assert_eq!(range_proof_helper(256u64.into(), 8), INVALID);
        assert_eq!(range_proof_helper(511u64.into(), 8), INVALID);
    }

    #[test]
    fn range_proof_gadget_rejects_widths_above_64() {
        for n in [65, 100, 256] {
            assert_eq!(
                range_proof_helper(1u64.into(), n),
                Err(R1CSError::GadgetError {
                    description: "Invalid Bitrange; Bitrange must be between 0 and 64".to_string(),
                })
            );
        }
    }

    // A negative quantity is a scalar close to the order of the group.
    // The prover has no bits for it.
    #[test]
    fn range_proof_gadget_has_no_assignment_for_negative_values() {
        let pc_gens = PedersenGens::default();
        let mut rng = rand::thread_rng();

        for q in [1u64, 2, 1 << 32, u64::MAX] {
            let negative = -SignedInteger::from(q);
            let mut prover = Prover::new(&pc_gens, Transcript::new(b"RangeProofTest"));
            let (_, var) = prover.commit(negative.into(), Scalar::random(&mut rng));

            for n in [1, 8, 64] {
                let bit_width = BitRange::new(n).expect("a valid width");
                assert_eq!(
                    range_proof(&mut prover, var.into(), Some(negative), bit_width),
                    Err(R1CSError::MissingAssignment)
                );
            }
            // With no bits to allocate the prover gets as far as the
            // proof, which then does not verify: the value is not zero.
            assert_eq!(range_proof_helper(negative, 0), INVALID);
        }
    }

    // A prover that lies about its value: the commitment is to one scalar
    // and the bits are those of another.
    #[test]
    fn range_proof_gadget_rejects_bits_of_another_value() {
        let two_to_64 = Scalar::from(1u128 << 64);
        let cases: Vec<(Scalar, u64, usize)> = vec![
            // (committed scalar, value whose bits are assigned, width)
            (Scalar::from(256u64), 0, 8),
            (Scalar::from(256u64), 255, 8),
            (Scalar::from(5u64), 4, 8),
            // 2^64 with the bits of its reduction modulo 2^64.
            (two_to_64, 0, 64),
            (two_to_64 + Scalar::from(7u64), 7, 64),
            // -1 and -2^63 with the bits of the 64-bit two's complement.
            (-Scalar::ONE, u64::MAX, 64),
            (-Scalar::from(1u64 << 63), 1 << 63, 64),
            // -1 with the bits of its magnitude.
            (-Scalar::ONE, 1, 64),
        ];

        for (committed, claimed, n) in cases {
            assert_eq!(
                range_proof_helper_with_commitment(committed, Some(claimed.into()), n),
                INVALID,
                "claimed {} in {} bits",
                claimed,
                n
            );
        }

        // The helper itself is sound: the honest case passes.
        assert_eq!(
            range_proof_helper_with_commitment(Scalar::from(255u64), Some(255u64.into()), 8),
            Ok(())
        );
    }

    #[test]
    fn range_proof_gadget_size() {
        let pc_gens = PedersenGens::default();
        let mut rng = rand::thread_rng();

        for n in [0usize, 1, 8, 63, 64] {
            let bit_width = BitRange::new(n).expect("a valid width");

            let mut prover = Prover::new(&pc_gens, Transcript::new(b"RangeProofTest"));
            let (commitment, var) = prover.commit(Scalar::ZERO, Scalar::random(&mut rng));
            range_proof(&mut prover, var.into(), Some(0u64.into()), bit_width)
                .expect("the value is in range");

            let mut verifier = Verifier::new(Transcript::new(b"RangeProofTest"));
            let var = verifier.commit(commitment);
            range_proof(&mut verifier, var.into(), None, bit_width)
                .expect("the verifier needs no value");

            for metrics in [prover.metrics(), verifier.metrics()] {
                assert_eq!(metrics.multipliers, n);
                assert_eq!(metrics.phase_one_constraints, 2 * n + 1);
                assert_eq!(metrics.phase_two_constraints, 0);
            }
        }
    }

    // The bits are the right inputs of the multipliers, lowest bit first,
    // and the left inputs are their complements.
    #[test]
    fn range_proof_gadget_assigns_bits() {
        use bulletproofs::r1cs::Variable;

        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"RangeProofTest"));
        let value = 0b1011_0010u64;
        let (_, var) = prover.commit(value.into(), Scalar::from(1u64));

        range_proof(
            &mut prover,
            var.into(),
            Some(value.into()),
            BitRange::new(10).expect("a valid width"),
        )
        .expect("the value is in range");

        for i in 0..10 {
            let bit = (value >> i) & 1;
            assert_eq!(
                prover.eval(&Variable::MultiplierRight(i).into()),
                Scalar::from(bit)
            );
            assert_eq!(
                prover.eval(&Variable::MultiplierLeft(i).into()),
                Scalar::from(1 - bit)
            );
            assert_eq!(
                prover.eval(&Variable::MultiplierOutput(i).into()),
                Scalar::ZERO
            );
        }
    }

    fn range_proof_helper(v_val: SignedInteger, n: usize) -> Result<(), R1CSError> {
        range_proof_helper_with_commitment(v_val.into(), Some(v_val), n)
    }

    // Commits to `committed`, runs the gadget with the bits of `claimed`,
    // and verifies the proof.
    fn range_proof_helper_with_commitment(
        committed: Scalar,
        claimed: Option<SignedInteger>,
        n: usize,
    ) -> Result<(), R1CSError> {
        // Common
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(128, 1);
        let bit_width = BitRange::new(n).ok_or(R1CSError::GadgetError {
            description: "Invalid Bitrange; Bitrange must be between 0 and 64".to_string(),
        })?;

        // Prover's scope
        let (proof, commitment) = {
            let mut prover_transcript = Transcript::new(b"RangeProofTest");
            let mut rng = rand::thread_rng();

            let mut prover = Prover::new(&pc_gens, &mut prover_transcript);

            let (com, var) = prover.commit(committed, Scalar::random(&mut rng));
            assert!(range_proof(&mut prover, var.into(), claimed, bit_width).is_ok());

            let proof = prover.prove(&bp_gens)?;

            (proof, com)
        };

        // Verifier's scope: the same gadget over the commitment.
        let mut verifier_transcript = Transcript::new(b"RangeProofTest");
        let mut verifier = Verifier::new(&mut verifier_transcript);

        let var = verifier.commit(commitment);

        assert!(range_proof(&mut verifier, var.into(), None, bit_width).is_ok());

        verifier.verify(&proof, &pc_gens, &bp_gens)
    }
}
