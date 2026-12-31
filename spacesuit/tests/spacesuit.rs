//! Cloaked transactions, proved and verified through the public API.

use bulletproofs::r1cs::{
    ConstraintSystem, LinearCombination, Metrics, Prover, R1CSError, R1CSProof,
    RandomizableConstraintSystem, RandomizedConstraintSystem, Variable, Verifier,
};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::{CryptoRng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;

use spacesuit::{
    cloak, CommittedValue, ProverCommittable, SignedInteger, Value, VerifierCommittable,
};

/// What verification returns for a transaction that is not balanced.
const INVALID: Result<(), R1CSError> = Err(R1CSError::VerificationError);

fn spacesuit_helper(
    bp_gens: &BulletproofGens,
    inputs: Vec<Value>,
    outputs: Vec<Value>,
) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let mut rng = rand::rng();

    let (proof, in_com, out_com) = prove(bp_gens, &pc_gens, &inputs, &outputs, &mut rng)?;

    verify(bp_gens, &pc_gens, &proof, &in_com, &out_com)
}

fn prove<R>(
    bp_gens: &BulletproofGens,
    pc_gens: &PedersenGens,
    inputs: &Vec<Value>,
    outputs: &Vec<Value>,
    rng: &mut R,
) -> Result<(R1CSProof, Vec<CommittedValue>, Vec<CommittedValue>), R1CSError>
where
    R: CryptoRng,
{
    let mut prover_transcript = Transcript::new(b"TransactionTest");
    let mut prover = Prover::new(pc_gens, &mut prover_transcript);

    let (in_com, in_vars) = inputs.commit(&mut prover, rng);
    let (out_com, out_vars) = outputs.commit(&mut prover, rng);

    cloak(&mut prover, in_vars, out_vars)?;
    let proof = prover.prove(bp_gens)?;

    Ok((proof, in_com, out_com))
}

fn verify(
    bp_gens: &BulletproofGens,
    pc_gens: &PedersenGens,
    proof: &R1CSProof,
    in_com: &Vec<CommittedValue>,
    out_com: &Vec<CommittedValue>,
) -> Result<(), R1CSError> {
    // The verifier states the same relation over the commitments.
    let mut verifier_transcript = Transcript::new(b"TransactionTest");
    let mut verifier = Verifier::new(&mut verifier_transcript);

    let in_vars = in_com.commit(&mut verifier);
    let out_vars = out_com.commit(&mut verifier);

    assert!(cloak(&mut verifier, in_vars, out_vars).is_ok());

    verifier.verify(proof, pc_gens, bp_gens)
}

// Values of three flavors, to keep the transactions below readable.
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
fn zero() -> Value {
    Value::zero()
}

/// The same value with the opposite quantity.
fn owed(value: Value) -> Value {
    Value {
        q: -value.q,
        f: value.f,
    }
}

fn gadget_error(description: &str) -> R1CSError {
    R1CSError::GadgetError {
        description: description.to_string(),
    }
}

// m=1, n=1
#[test]
fn spacesuit_1_1() {
    let bp_gens = BulletproofGens::new(1000, 1);
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1)], vec![yuan(1)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![peso(4)], vec![peso(4)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1)], vec![peso(4)]),
        INVALID
    );
    // Each of the two fields on its own.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1)], vec![yuan(4)]),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1)], vec![peso(1)]),
        INVALID
    );
}

// max(m, n) = 2
#[test]
fn spacesuit_uneven_2() {
    let bp_gens = BulletproofGens::new(1000, 1);
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(3)], vec![yuan(1), yuan(2)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1), yuan(2)], vec![yuan(3)]),
        Ok(())
    );
    // The parts do not add up to the whole.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(3)], vec![yuan(1), yuan(1)]),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1), yuan(2)], vec![yuan(4)]),
        INVALID
    );
    // Values of two flavors do not merge, nor does one value split into
    // two flavors.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1), peso(2)], vec![yuan(3)]),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(3)], vec![yuan(1), peso(2)]),
        INVALID
    );
}

// m=2, n=2
#[test]
fn spacesuit_2_2() {
    let bp_gens = BulletproofGens::new(1000, 1);
    // Only shuffle (all different flavors)
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1), peso(4)], vec![yuan(1), peso(4)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1), peso(4)], vec![peso(4), yuan(1)]),
        Ok(())
    );

    // Middle shuffle & merge & split (has multiple inputs or outputs of same flavor)
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![peso(4), peso(4)], vec![peso(4), peso(4)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![peso(5), peso(3)], vec![peso(5), peso(3)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![peso(5), peso(3)], vec![peso(1), peso(7)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![peso(1), peso(8)], vec![peso(0), peso(9)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1), yuan(1)], vec![peso(4), yuan(1)]),
        INVALID
    );
    // The quantities of two flavors trade places.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1), peso(4)], vec![yuan(4), peso(1)]),
        INVALID
    );
}

// m=3, n=3
#[test]
fn spacesuit_3_3() {
    let bp_gens = BulletproofGens::new(1000, 1);
    // Only shuffle
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![yuan(1), peso(4), euro(8)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![yuan(1), euro(8), peso(4)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![peso(4), yuan(1), euro(8)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![peso(4), euro(8), yuan(1)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![euro(8), yuan(1), peso(4)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![euro(8), peso(4), yuan(1)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![yuan(2), peso(4), euro(8)]
        ),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![yuan(1), euro(4), euro(8)]
        ),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(8)],
            vec![yuan(1), peso(4), euro(9)]
        ),
        INVALID
    );

    // Middle shuffle & merge & split
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), yuan(1), peso(4)],
            vec![yuan(1), yuan(1), peso(4)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), yuan(3), peso(4)],
            vec![yuan(2), yuan(5), peso(4)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), yuan(3), peso(4)],
            vec![peso(4), yuan(2), yuan(5)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), yuan(2), yuan(5)],
            vec![yuan(4), yuan(3), yuan(1)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), yuan(2), yuan(5)],
            vec![yuan(4), yuan(3), yuan(10)]
        ),
        INVALID
    );

    // End shuffles & merge & split & middle shuffle
    // (multiple asset types that need to be grouped and merged or split)
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), yuan(1)],
            vec![yuan(1), yuan(1), peso(4)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), peso(4), yuan(3)],
            vec![peso(3), yuan(7), peso(1)]
        ),
        Ok(())
    );
}

// max(m, n) = 3
#[test]
fn spacesuit_uneven_3() {
    let bp_gens = BulletproofGens::new(1000, 1);
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(4), yuan(4), yuan(3)], vec![yuan(11)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(11)], vec![yuan(4), yuan(4), yuan(3)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(11), peso(4)],
            vec![yuan(4), yuan(7), peso(4)],
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), yuan(7), peso(4)],
            vec![yuan(11), peso(4)],
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(5), yuan(6)],
            vec![yuan(4), yuan(4), yuan(3)],
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), yuan(4), yuan(3)],
            vec![yuan(5), yuan(6)],
        ),
        Ok(())
    );
    // One unit short on one side.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(4), yuan(4), yuan(3)], vec![yuan(10)]),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(11), peso(4)],
            vec![yuan(4), yuan(7), peso(5)],
        ),
        INVALID
    );
}

// m=4, n=4
#[test]
fn spacesuit_4_4() {
    let bp_gens = BulletproofGens::new(1000, 1);
    // Only shuffle
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(7), euro(10)],
            vec![yuan(1), peso(4), euro(7), euro(10)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), euro(7), euro(10)],
            vec![euro(7), yuan(1), euro(10), peso(4),]
        ),
        Ok(())
    );

    // Middle shuffle & merge & split
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), yuan(1), peso(4), peso(4)],
            vec![yuan(1), yuan(1), peso(4), peso(4)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), yuan(3), peso(4), peso(4)],
            vec![yuan(2), yuan(5), peso(1), peso(7)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), yuan(3), peso(4), peso(4)],
            vec![peso(1), peso(7), yuan(2), yuan(5)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), yuan(1), yuan(5), yuan(2)],
            vec![yuan(1), yuan(1), yuan(5), yuan(2)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), yuan(2), yuan(5), yuan(2)],
            vec![yuan(4), yuan(3), yuan(3), zero()]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), yuan(2), yuan(5), yuan(2)],
            vec![yuan(4), yuan(3), yuan(3), yuan(20)]
        ),
        INVALID
    );

    // End shuffles & merge & split & middle shuffle
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(4), yuan(1), peso(4)],
            vec![peso(4), yuan(1), yuan(1), peso(4)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(4), peso(4), peso(4), yuan(3)],
            vec![peso(1), yuan(2), yuan(5), peso(7)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(10), peso(1), peso(2), peso(3)],
            vec![yuan(5), yuan(4), yuan(1), peso(6)]
        ),
        Ok(())
    );
    // A unit moves from one flavor to another.
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(10), peso(1), peso(2), peso(3)],
            vec![yuan(5), yuan(4), yuan(2), peso(5)]
        ),
        INVALID
    );
}

// Numbers of inputs and outputs that are further apart.
#[test]
fn spacesuit_uneven_5() {
    let bp_gens = BulletproofGens::new(1000, 1);
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(15)],
            vec![yuan(1), yuan(2), yuan(3), yuan(4), yuan(5)],
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(2), yuan(3), peso(4), yuan(5)],
            vec![peso(6), yuan(9)],
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![peso(6), yuan(9)],
            vec![yuan(1), peso(2), yuan(3), peso(4), yuan(5)],
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1), peso(2), yuan(3), peso(4), yuan(5)],
            vec![peso(9), yuan(6)],
        ),
        INVALID
    );
}

// Zero values of the zero flavor are padding.  The prover of this crate
// treats a zero quantity of another flavor as a value like any other: it
// cannot prove a transaction in which such a value is on one side only.
// (The protocol does not promise that to the verifier: see the note on
// padding in the specification.)
#[test]
fn spacesuit_zero_values() {
    let bp_gens = BulletproofGens::new(1000, 1);

    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5), zero()], vec![yuan(5)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5)], vec![zero(), yuan(5), zero()]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![zero()], vec![zero(), zero()]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(0), peso(5)], vec![peso(5), yuan(0)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(0), yuan(0)], vec![yuan(0)]),
        Ok(())
    );

    // The flavor of a zero quantity does not vanish ...
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5), peso(0)], vec![yuan(5)]),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(0)], vec![zero()]),
        INVALID
    );
    // ... and does not appear from nowhere.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5)], vec![yuan(5), peso(0)]),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(0)], vec![peso(0)]),
        INVALID
    );
}

// Inputs may have negative quantities.  Outputs may not.
#[test]
fn spacesuit_negative_quantities() {
    let bp_gens = BulletproofGens::new(1000, 1);

    // A negative input offsets a positive one of the same flavor.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5), owed(yuan(2))], vec![yuan(3)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![owed(yuan(2)), peso(7), yuan(5)],
            vec![yuan(1), peso(7), yuan(2)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(2), owed(yuan(2))], vec![yuan(0)]),
        Ok(())
    );
    // It does not offset another flavor.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5), owed(peso(2))], vec![yuan(3)]),
        INVALID
    );
    // The outputs still have to add up.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5), owed(yuan(2))], vec![yuan(7)]),
        INVALID
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(5), owed(yuan(2))], vec![yuan(5)]),
        INVALID
    );

    // An input that stays negative has no output to go to.  The prover
    // cannot assign the bits of a negative output: the gadget fails
    // before there is a proof.
    for (inputs, outputs) in [
        (vec![owed(yuan(1))], vec![owed(yuan(1))]),
        (vec![yuan(1)], vec![yuan(2), owed(yuan(1))]),
        (
            vec![yuan(1), peso(1)],
            vec![owed(yuan(1)), yuan(2), peso(1)],
        ),
        (
            vec![owed(yuan(u64::MAX))],
            vec![owed(yuan(u64::MAX - 1)), owed(yuan(1))],
        ),
    ] {
        assert_eq!(
            spacesuit_helper(&bp_gens, inputs, outputs),
            Err(R1CSError::MissingAssignment)
        );
    }
}

// The whole 64-bit range of a quantity.
#[test]
fn spacesuit_large_quantities() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let max = u64::MAX;

    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(max)], vec![yuan(max)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(max)], vec![yuan(max - 1), yuan(1)]),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(1 << 63), yuan((1 << 63) - 1)],
            vec![yuan(max)]
        ),
        Ok(())
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(max)], vec![yuan(max - 1)]),
        INVALID
    );
    // 2^64 - 1 and -1 differ by 2^64, which is not zero in the scalar
    // field.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![owed(yuan(1))], vec![yuan(max)]),
        Err(R1CSError::VerificationError)
    );

    // The prover works with signed integers of 64-bit magnitude, and
    // refuses to add quantities beyond that.
    let overflow = Err(gadget_error("Overflow adding quantities"));
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(max), yuan(1)], vec![yuan(max), yuan(1)]),
        overflow
    );
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(1)], vec![yuan(max), yuan(2)]),
        overflow
    );
    // Inherited from the Ristretto implementation: neighbours of
    // different flavors are added as well before their flavors are
    // compared, so this balanced transaction is refused too.
    assert_eq!(
        spacesuit_helper(&bp_gens, vec![yuan(max), peso(1)], vec![yuan(max), peso(1)]),
        overflow
    );
    // One unit less, and it goes through.
    assert_eq!(
        spacesuit_helper(
            &bp_gens,
            vec![yuan(max - 1), peso(1)],
            vec![peso(1), yuan(max - 1)]
        ),
        Ok(())
    );
}

// The gadget needs at least one value on each side.
#[test]
#[should_panic(expected = "k_mix needs at least one value")]
fn spacesuit_without_inputs_panics() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let _ = spacesuit_helper(&bp_gens, vec![], vec![yuan(1)]);
}

#[test]
#[should_panic(expected = "k_mix needs at least one value")]
fn spacesuit_without_outputs_panics() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let _ = spacesuit_helper(&bp_gens, vec![yuan(1)], vec![]);
}

#[test]
#[should_panic(expected = "k_mix needs at least one value")]
fn spacesuit_verifier_without_outputs_panics() {
    let mut verifier = Verifier::new(Transcript::new(b"TransactionTest"));
    let in_vars = vec![CommittedValue {
        q: CompressedDecaf::default(),
        f: CompressedDecaf::default(),
    }]
    .commit(&mut verifier);
    let _ = cloak(&mut verifier, in_vars, vec![]);
}

/// Copies commitments; `CommittedValue` is not `Clone`.
fn copy(commitments: &[CommittedValue]) -> Vec<CommittedValue> {
    commitments
        .iter()
        .map(|c| CommittedValue { q: c.q, f: c.f })
        .collect()
}

// A proof is good for the commitments it was made with and for nothing
// else: not for another transaction of the same shape, not for the same
// values committed again, and not for a transaction of another shape.
#[test]
fn proof_does_not_verify_against_another_transaction() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);

    let transactions: Vec<(Vec<Value>, Vec<Value>)> = vec![
        (vec![yuan(1), peso(4)], vec![yuan(1), peso(4)]),
        // The same values with the outputs in another order.
        (vec![yuan(1), peso(4)], vec![peso(4), yuan(1)]),
        // Another quantity.
        (vec![yuan(2), peso(4)], vec![yuan(2), peso(4)]),
        // Another flavor.
        (vec![yuan(1), euro(4)], vec![yuan(1), euro(4)]),
        // One flavor, redistributed.
        (vec![peso(5), peso(3)], vec![peso(1), peso(7)]),
        // The first transaction again, under new commitments.
        (vec![yuan(1), peso(4)], vec![yuan(1), peso(4)]),
        // Other numbers of inputs and outputs.
        (vec![yuan(1)], vec![yuan(1)]),
        (vec![yuan(3)], vec![yuan(1), yuan(2)]),
        (vec![yuan(1), yuan(2)], vec![yuan(3)]),
        (
            vec![yuan(1), peso(4), euro(8)],
            vec![euro(8), yuan(1), peso(4)],
        ),
        (
            vec![yuan(4), yuan(3), peso(4), peso(4)],
            vec![peso(1), peso(7), yuan(2), yuan(5)],
        ),
    ];

    let proved: Vec<_> = transactions
        .iter()
        .map(|(inputs, outputs)| {
            prove(&bp_gens, &pc_gens, inputs, outputs, &mut rng).expect("a valid transaction")
        })
        .collect();

    for (i, (proof, _, _)) in proved.iter().enumerate() {
        for (j, (_, in_com, out_com)) in proved.iter().enumerate() {
            let result = verify(&bp_gens, &pc_gens, proof, in_com, out_com);
            if i == j {
                assert_eq!(result, Ok(()), "transaction {}", i);
            } else {
                assert_eq!(
                    result, INVALID,
                    "proof {} against the commitments of transaction {}",
                    i, j
                );
            }
        }
    }
}

// The proof is bound to the commitments as they are given: in their
// order, and each in its role.
#[test]
fn proof_does_not_verify_against_rearranged_commitments() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([2u8; 32]);

    // A transaction that would be just as valid with its inputs or its
    // outputs in another order, or with the two sides exchanged.
    let inputs = vec![yuan(1), peso(4), yuan(6)];
    let outputs = vec![peso(4), yuan(2), yuan(5)];
    let (proof, in_com, out_com) =
        prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");

    assert_eq!(
        verify(&bp_gens, &pc_gens, &proof, &in_com, &out_com),
        Ok(())
    );

    let check = |in_com: Vec<CommittedValue>, out_com: Vec<CommittedValue>| {
        verify(&bp_gens, &pc_gens, &proof, &in_com, &out_com)
    };

    // Inputs in another order.
    let mut rearranged = copy(&in_com);
    rearranged.swap(0, 2);
    assert_eq!(check(rearranged, copy(&out_com)), INVALID);

    // Outputs in another order.
    let mut rearranged = copy(&out_com);
    rearranged.swap(1, 2);
    assert_eq!(check(copy(&in_com), rearranged), INVALID);

    // Inputs and outputs exchanged.
    assert_eq!(check(copy(&out_com), copy(&in_com)), INVALID);

    // The quantity and the flavor of one value exchanged.
    let mut rearranged = copy(&in_com);
    rearranged[1] = CommittedValue {
        q: in_com[1].f,
        f: in_com[1].q,
    };
    assert_eq!(check(rearranged, copy(&out_com)), INVALID);

    // An output dropped, an output repeated, an input passed off as an
    // output.
    assert_eq!(check(copy(&in_com), copy(&out_com[..2])), INVALID);
    let mut longer = copy(&out_com);
    longer.extend(copy(&out_com[..1]));
    assert_eq!(check(copy(&in_com), longer), INVALID);
    let mut replaced = copy(&out_com);
    replaced[0] = CommittedValue {
        q: in_com[1].q,
        f: in_com[1].f,
    };
    assert_eq!(check(copy(&in_com), replaced), INVALID);
}

// Commitments are 56 bytes that the verifier takes as they come.  Bytes
// that do not encode a group element, and the encoding of the identity
// where the proof has another element, are answered with an error.
#[test]
fn proof_does_not_verify_against_malformed_commitments() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([3u8; 32]);

    let inputs = vec![yuan(1), peso(4)];
    let outputs = vec![peso(4), yuan(1)];
    let (proof, in_com, out_com) =
        prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");

    // All ones: not a canonical field element, so not an encoding.
    let not_a_point = CompressedDecaf([0xff; 56]);
    assert!(not_a_point.decompress().is_none());
    // All zeros: the identity.
    let identity = CompressedDecaf::default();
    assert!(identity.decompress().is_some());

    for replacement in [not_a_point, identity] {
        for position in 0..8 {
            let mut in_com = copy(&in_com);
            let mut out_com = copy(&out_com);
            let value = if position < 4 {
                &mut in_com[position / 2]
            } else {
                &mut out_com[position / 2 - 2]
            };
            if position % 2 == 0 {
                value.q = replacement;
            } else {
                value.f = replacement;
            }

            assert_eq!(
                verify(&bp_gens, &pc_gens, &proof, &in_com, &out_com),
                INVALID,
                "position {}",
                position
            );
        }
    }

    // One bit of one commitment.
    let mut flipped = copy(&out_com);
    flipped[1].q.0[17] ^= 0x04;
    assert_eq!(
        verify(&bp_gens, &pc_gens, &proof, &in_com, &flipped),
        INVALID
    );
}

// The proof is bound to its own bytes and to the transcript it was made
// on.
#[test]
fn proof_does_not_verify_when_altered() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([4u8; 32]);

    let inputs = vec![yuan(3), peso(4)];
    let outputs = vec![yuan(1), peso(4), yuan(2)];
    let (proof, in_com, out_com) =
        prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");

    // The proof survives serialization.
    let bytes = proof.to_bytes();
    let parsed = R1CSProof::from_bytes(&bytes).expect("a well-formed proof");
    assert_eq!(
        verify(&bp_gens, &pc_gens, &parsed, &in_com, &out_com),
        Ok(())
    );

    // One bit flipped in each of the elements of the proof.
    for element in 0..(bytes.len() - 1) / 56 {
        let mut altered = bytes.clone();
        altered[1 + 56 * element + 5] ^= 0x10;
        // The altered bytes either fail to parse or fail to verify.
        if let Ok(altered) = R1CSProof::from_bytes(&altered) {
            assert_eq!(
                verify(&bp_gens, &pc_gens, &altered, &in_com, &out_com),
                INVALID,
                "element {}",
                element
            );
        }
    }

    // Another transcript.
    let mut verifier = Verifier::new(Transcript::new(b"AnotherTransactionTest"));
    let in_vars = in_com.commit(&mut verifier);
    let out_vars = out_com.commit(&mut verifier);
    cloak(&mut verifier, in_vars, out_vars).expect("the verifier needs no values");
    assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), INVALID);

    // Another relation over the same commitments: the cloak gadget and
    // one constraint more.
    let mut verifier = Verifier::new(Transcript::new(b"TransactionTest"));
    let in_vars = in_com.commit(&mut verifier);
    let out_vars = out_com.commit(&mut verifier);
    cloak(&mut verifier, in_vars.clone(), out_vars).expect("the verifier needs no values");
    verifier.constrain(in_vars[0].q - in_vars[1].q);
    assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), INVALID);
}

// A prover that commits to one set of values and runs the gadget on the
// assignments of another does not get a valid proof.
#[test]
fn proof_does_not_verify_when_assignments_differ_from_commitments() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([5u8; 32]);

    // Committed: 1 yuan in, 100 yuan out.  Claimed inside the gadget: a
    // balanced transaction.
    let committed_inputs = vec![yuan(1), peso(4)];
    let committed_outputs = vec![yuan(100), peso(4)];
    let claimed_outputs = [yuan(1), peso(4)];

    let mut prover_transcript = Transcript::new(b"TransactionTest");
    let mut prover = Prover::new(&pc_gens, &mut prover_transcript);
    let (in_com, in_vars) = committed_inputs.commit(&mut prover, &mut rng);
    let (out_com, mut out_vars) = committed_outputs.commit(&mut prover, &mut rng);
    for (var, claimed) in out_vars.iter_mut().zip(claimed_outputs) {
        var.assignment = Some(Box::new(claimed));
    }
    cloak(&mut prover, in_vars, out_vars).expect("the assignments are balanced");
    let proof = prover.prove(&bp_gens).expect("enough generators");

    assert_eq!(
        verify(&bp_gens, &pc_gens, &proof, &in_com, &out_com),
        INVALID
    );
}

/// Multipliers that a k-mix allocates up front: the values that enter the
/// chain of mix gadgets, pass along it and leave it.
fn k_mix_values(k: usize) -> usize {
    if k == 1 {
        0
    } else {
        3 * k - 2
    }
}

/// Multipliers of a k-value shuffle, all in the randomization phase: `k`
/// to fold the values into scalars and `2 (k - 1)` for the two products.
fn shuffle_multipliers(k: usize) -> usize {
    if k == 1 {
        0
    } else {
        3 * k - 2
    }
}

/// Multipliers of a transaction with `m` inputs and `n` outputs: those
/// allocated before the randomization phase, and those allocated in it.
fn cloak_multipliers(m: usize, n: usize) -> (usize, usize) {
    let k = m.max(n);
    let phase_one = k_mix_values(m) + k_mix_values(n) + (k - m.min(n)) + 64 * n;
    let phase_two = (m - 1)
        + (n - 1)
        + shuffle_multipliers(m)
        + shuffle_multipliers(k)
        + shuffle_multipliers(n);
    (phase_one, phase_two)
}

/// Constraints of a transaction with `m` inputs and `n` outputs: those
/// added before the randomization phase, and those added in it.
fn cloak_constraints(m: usize, n: usize) -> (usize, usize) {
    let k = m.max(n);
    // Before: a shuffle of one value is two constraints, each padding
    // value is pinned by two, each range proof takes 2 * 64 + 1.
    let direct = |k: usize| if k == 1 { 2 } else { 0 };
    let phase_one = direct(m) + direct(k) + direct(n) + 2 * (k - m.min(n)) + 129 * n;
    // After: a mix is a multiplier (two constraints) and one constraint;
    // a shuffle of k > 1 values is 3k - 2 multipliers and one constraint.
    let deferred = |k: usize| {
        if k == 1 {
            0
        } else {
            2 * shuffle_multipliers(k) + 1
        }
    };
    let phase_two = 3 * (m - 1) + 3 * (n - 1) + deferred(m) + deferred(k) + deferred(n);
    (phase_one, phase_two)
}

/// Callbacks that a transaction leaves for the randomization phase.
fn cloak_callbacks(m: usize, n: usize) -> usize {
    let shuffle = |k: usize| usize::from(k > 1);
    (m - 1) + (n - 1) + shuffle(m) + shuffle(m.max(n)) + shuffle(n)
}

/// Some balanced transaction with `m` inputs and `n` outputs.
fn balanced(m: usize, n: usize) -> (Vec<Value>, Vec<Value>) {
    // One flavor: the first value on each side carries what the others,
    // of one unit each, leave of the total.
    let side = |k: usize| {
        let mut values = vec![yuan(1); k];
        values[0] = yuan(100 - (k as u64 - 1));
        values
    };
    (side(m), side(n))
}

// The prover and the verifier build constraint systems of the same,
// expected size.
#[test]
fn cloak_gadget_size() {
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([6u8; 32]);

    for m in 1..=6 {
        for n in 1..=6 {
            let (inputs, outputs) = balanced(m, n);

            let mut prover = Prover::new(&pc_gens, Transcript::new(b"TransactionTest"));
            let (in_com, in_vars) = inputs.commit(&mut prover, &mut rng);
            let (out_com, out_vars) = outputs.commit(&mut prover, &mut rng);
            cloak(&mut prover, in_vars, out_vars).expect("a valid transaction");

            let mut verifier = Verifier::new(Transcript::new(b"TransactionTest"));
            let in_vars = in_com.commit(&mut verifier);
            let out_vars = out_com.commit(&mut verifier);
            cloak(&mut verifier, in_vars, out_vars).expect("the verifier needs no values");

            for metrics in [prover.metrics(), verifier.metrics()] {
                let Metrics {
                    multipliers,
                    constraints,
                    phase_one_constraints,
                    phase_two_constraints,
                } = metrics;
                assert_eq!(multipliers, cloak_multipliers(m, n).0, "{}x{}", m, n);
                assert_eq!(
                    phase_one_constraints,
                    cloak_constraints(m, n).0,
                    "{}x{}",
                    m,
                    n
                );
                // Before the randomization phase each callback counts
                // as one.
                assert_eq!(phase_two_constraints, cloak_callbacks(m, n), "{}x{}", m, n);
                assert_eq!(constraints, phase_one_constraints + phase_two_constraints);
            }
        }
    }
}

// The size of a proof follows from the number of multipliers.
#[test]
fn cloak_proof_size() {
    let bp_gens = BulletproofGens::new(1000, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([7u8; 32]);

    // (inputs, outputs, bytes)
    let sizes = [
        // 64 multipliers and no randomization phase.
        (1, 1, 1401),
        // 142, 150 and 231 multipliers: padded to 256.
        (1, 2, 1793),
        (2, 2, 1793),
        (3, 3, 1793),
        // 312 multipliers: padded to 512.
        (4, 4, 1905),
    ];

    for (m, n, bytes) in sizes {
        let (phase_one, phase_two) = cloak_multipliers(m, n);
        let rounds = (phase_one + phase_two).next_power_of_two().trailing_zeros() as usize;
        // A version byte, 13 elements (3 more with a randomization
        // phase), and two elements for each round.
        let elements = (if phase_two == 0 { 13 } else { 16 }) + 2 * rounds;
        assert_eq!(bytes, 1 + 56 * elements, "{}x{}", m, n);

        let (inputs, outputs) = balanced(m, n);
        let (proof, in_com, out_com) =
            prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");
        assert_eq!(proof.to_bytes().len(), bytes, "{}x{}", m, n);
        assert_eq!(proof.serialized_size(), bytes, "{}x{}", m, n);
        assert_eq!(
            verify(&bp_gens, &pc_gens, &proof, &in_com, &out_com),
            Ok(())
        );
    }
}

// The generators have to cover the multipliers, rounded up to a power of
// two.
#[test]
fn cloak_needs_enough_generators() {
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([8u8; 32]);
    let (inputs, outputs) = balanced(2, 2);

    // 150 multipliers.
    assert_eq!(cloak_multipliers(2, 2), (136, 14));

    let too_few = BulletproofGens::new(255, 1);
    assert_eq!(
        prove(&too_few, &pc_gens, &inputs, &outputs, &mut rng).err(),
        Some(R1CSError::InvalidGeneratorsLength)
    );

    let enough = BulletproofGens::new(256, 1);
    let (proof, in_com, out_com) =
        prove(&enough, &pc_gens, &inputs, &outputs, &mut rng).expect("enough generators");
    assert_eq!(verify(&enough, &pc_gens, &proof, &in_com, &out_com), Ok(()));
    assert_eq!(
        verify(&too_few, &pc_gens, &proof, &in_com, &out_com),
        Err(R1CSError::InvalidGeneratorsLength)
    );
}

/// A constraint system that runs gadgets on a prover's assignments without
/// making a proof.
///
/// It keeps the books of a [`Prover`], takes the challenges from a random
/// number generator, runs the randomization phase itself, and notes what
/// a proof would hide: the labels under which challenges are drawn, the
/// value that the assignments give to each constraint of the gadgets, and
/// the number of constraints that they do not satisfy.
struct Bookkeeper<'g> {
    prover: Prover<'g, Transcript>,
    callbacks: Vec<Callback<'g>>,
    challenges: ChaCha20Rng,
    labels: Vec<&'static [u8]>,
    constraints: Vec<Scalar>,
    unsatisfied: usize,
}

type Callback<'g> = Box<dyn FnOnce(&mut Bookkeeper<'g>) -> Result<(), R1CSError>>;

impl<'g> Bookkeeper<'g> {
    fn new(pc_gens: &'g PedersenGens, seed: u8) -> Self {
        Bookkeeper {
            prover: Prover::new(pc_gens, Transcript::new(b"TransactionTest")),
            callbacks: Vec::new(),
            challenges: ChaCha20Rng::from_seed([seed; 32]),
            labels: Vec::new(),
            constraints: Vec::new(),
            unsatisfied: 0,
        }
    }

    /// Commits to a transaction, runs the cloak gadget on it and then the
    /// randomization phase.
    fn cloak(&mut self, inputs: &Vec<Value>, outputs: &Vec<Value>) -> Result<(), R1CSError> {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let (_, in_vars) = inputs.commit(&mut self.prover, &mut rng);
        let (_, out_vars) = outputs.commit(&mut self.prover, &mut rng);
        cloak(self, in_vars, out_vars)?;

        for callback in std::mem::take(&mut self.callbacks) {
            callback(self)?;
        }
        Ok(())
    }
}

impl ConstraintSystem for Bookkeeper<'_> {
    fn transcript(&mut self) -> &mut Transcript {
        self.prover.transcript()
    }

    fn multiply(
        &mut self,
        left: LinearCombination,
        right: LinearCombination,
    ) -> (Variable, Variable, Variable) {
        // The prover assigns the wires of the gate from the two linear
        // combinations, which satisfies the two constraints it adds.
        self.prover.multiply(left, right)
    }

    fn allocate(&mut self, assignment: Option<Scalar>) -> Result<Variable, R1CSError> {
        self.prover.allocate(assignment)
    }

    fn allocate_multiplier(
        &mut self,
        input_assignments: Option<(Scalar, Scalar)>,
    ) -> Result<(Variable, Variable, Variable), R1CSError> {
        self.prover.allocate_multiplier(input_assignments)
    }

    fn metrics(&self) -> Metrics {
        self.prover.metrics()
    }

    fn constrain(&mut self, lc: LinearCombination) {
        let value = self.prover.eval(&lc);
        if value != Scalar::ZERO {
            self.unsatisfied += 1;
        }
        self.constraints.push(value);
        self.prover.constrain(lc);
    }
}

impl<'g> RandomizableConstraintSystem for Bookkeeper<'g> {
    type RandomizedCS = Bookkeeper<'g>;

    fn specify_randomized_constraints<F>(&mut self, callback: F) -> Result<(), R1CSError>
    where
        F: 'static + FnOnce(&mut Self::RandomizedCS) -> Result<(), R1CSError>,
    {
        self.callbacks.push(Box::new(callback));
        Ok(())
    }
}

impl RandomizedConstraintSystem for Bookkeeper<'_> {
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar {
        self.labels.push(label);
        Scalar::random(&mut self.challenges)
    }
}

// The challenges of the gadget, in the order in which they are drawn from
// the transcript.  The labels are part of the protocol: a prover and a
// verifier that share one implementation would agree on any labels, so
// only a test against the literal strings can tell a changed label.
#[test]
fn cloak_challenge_labels() {
    let pc_gens = PedersenGens::default();

    let mix: &[u8] = b"mix challenge";
    let value_shuffle: &[u8] = b"k-value shuffle challenge";
    let scalar_shuffle: &[u8] = b"shuffle challenge";

    for m in 1..=5usize {
        for n in 1..=5usize {
            let (inputs, outputs) = balanced(m, n);
            let mut bookkeeper = Bookkeeper::new(&pc_gens, 1);
            bookkeeper
                .cloak(&inputs, &outputs)
                .expect("a valid transaction");

            // The mix gadgets of the merge, those of the split, and then
            // the three shuffles: of the inputs, the middle one, and of
            // the outputs.  A shuffle of a single value needs no
            // challenge.
            let mut expected = vec![mix; m - 1 + n - 1];
            for k in [m, m.max(n), n] {
                if k > 1 {
                    expected.push(value_shuffle);
                    expected.push(scalar_shuffle);
                }
            }
            assert_eq!(bookkeeper.labels, expected, "{}x{}", m, n);
        }
    }
}

// With the randomization phase played out, the constraint system has the
// expected numbers of multipliers and constraints, and the prover's
// assignments satisfy every constraint of a balanced transaction.
#[test]
fn cloak_gadget_size_after_randomization() {
    let pc_gens = PedersenGens::default();

    for m in 1..=6 {
        for n in 1..=6 {
            let (inputs, outputs) = balanced(m, n);
            let mut bookkeeper = Bookkeeper::new(&pc_gens, 2);
            bookkeeper
                .cloak(&inputs, &outputs)
                .expect("a valid transaction");

            let (multipliers_one, multipliers_two) = cloak_multipliers(m, n);
            let (constraints_one, constraints_two) = cloak_constraints(m, n);
            let metrics = bookkeeper.metrics();
            assert_eq!(
                metrics.multipliers,
                multipliers_one + multipliers_two,
                "{}x{}",
                m,
                n
            );
            assert_eq!(
                metrics.constraints,
                constraints_one + constraints_two,
                "{}x{}",
                m,
                n
            );
            assert_eq!(bookkeeper.unsatisfied, 0, "{}x{}", m, n);
        }
    }
}

/// The two scalars of a value: its quantity and its flavor.
type Pair = (Scalar, Scalar);

/// The inputs of the multipliers of a K-mix, one for each mix of the chain,
/// by the formulas of the specification.
fn mix_wires(ins: &[Pair], mid: &[Pair], outs: &[Pair], challenges: &mut ChaCha20Rng) -> Vec<Pair> {
    let k = ins.len();
    (0..k - 1)
        .map(|i| {
            let a = if i == 0 { ins[0] } else { mid[i - 1] };
            let b = ins[i + 1];
            let c = outs[i];
            let d = if i == k - 2 { outs[k - 1] } else { mid[i] };
            let w = Scalar::random(challenges);
            let (w2, w3) = (w * w, w * w * w);
            (
                (a.0 - c.0) + (a.1 - c.1) * w + (b.0 - d.0) * w2 + (b.1 - d.1) * w3,
                c.0 + (a.1 - b.1) * w + (d.0 - a.0 - b.0) * w2 + (d.1 - a.1) * w3,
            )
        })
        .collect()
}

/// The inputs of the multipliers of a K-value shuffle of `x` into `y`, for
/// K > 1, and the value of its constraint, by the formulas of the
/// specification.
fn shuffle_wires(x: &[Pair], y: &[Pair], challenges: &mut ChaCha20Rng) -> (Vec<Pair>, Scalar) {
    let k = x.len();
    assert_eq!(y.len(), k);

    // Each value is folded into one scalar; a multiplier holds a folded
    // value of each list.
    let w = Scalar::random(challenges);
    let fold = |value: &Pair| value.0 + value.1 * w;
    let xs: Vec<Scalar> = x.iter().map(fold).collect();
    let ys: Vec<Scalar> = y.iter().map(fold).collect();
    let mut wires: Vec<Pair> = xs.iter().copied().zip(ys.iter().copied()).collect();

    // Each list is multiplied out from its last scalar to its first.
    let z = Scalar::random(challenges);
    let mut products = Vec::new();
    for side in [&xs, &ys] {
        let mut product = side[k - 1] - z;
        for i in (0..k - 1).rev() {
            wires.push((product, side[i] - z));
            product *= side[i] - z;
        }
        products.push(product);
    }

    (wires, products[0] - products[1])
}

// The wiring of the gadget, computed a second time from the formulas of
// the specification: the inputs of every multiplier of the randomization
// phase, and the value of every constraint that the gadget adds.  The
// values of the K-mixes are read back from the prover, and the challenges
// are replayed from the seed of the bookkeeper.  Every other transaction
// is out of balance, which leaves the constraint of its middle shuffle
// unsatisfied and so shows the sign of that constraint.
#[test]
fn cloak_wiring_follows_the_specification() {
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([11u8; 32]);

    // (inputs, outputs, balanced or not)
    let mut transactions = vec![
        // One value on each side: its shuffles are constraints without
        // multipliers.  The second transaction leaves the two constraints
        // of the middle shuffle unsatisfied by different amounts, which
        // shows their signs and their order.
        (vec![yuan(5)], vec![yuan(5)], true),
        (vec![yuan(5)], vec![peso(7)], false),
        (vec![yuan(5)], vec![yuan(2), yuan(4)], false),
        (vec![yuan(2), yuan(4)], vec![yuan(5)], false),
    ];
    for i in 0..60 {
        let (inputs, mut outputs) = random_balanced(&mut rng);
        let is_balanced = i % 2 == 0;
        if !is_balanced {
            outputs[0].q = (outputs[0].q + 1u64.into()).expect("far from the limit");
        }
        transactions.push((inputs, outputs, is_balanced));
    }

    for (round, (inputs, outputs, is_balanced)) in transactions.into_iter().enumerate() {
        let round = round as u8;
        let (m, n) = (inputs.len(), outputs.len());

        let mut bookkeeper = Bookkeeper::new(&pc_gens, round);
        bookkeeper
            .cloak(&inputs, &outputs)
            .expect("the prover does not check the balance");
        let mut challenges = ChaCha20Rng::from_seed([round; 32]);
        assert_eq!(bookkeeper.unsatisfied == 0, is_balanced);

        let prover = &bookkeeper.prover;
        let wires = |multipliers: std::ops::Range<usize>| -> Vec<Pair> {
            multipliers
                .map(|i| {
                    (
                        prover.eval(&Variable::MultiplierLeft(i).into()),
                        prover.eval(&Variable::MultiplierRight(i).into()),
                    )
                })
                .collect()
        };
        let pairs = |values: &[Value]| -> Vec<Pair> {
            values.iter().map(|v| (v.q.to_scalar(), v.f)).collect()
        };
        let (ins, outs) = (pairs(&inputs), pairs(&outputs));

        // Before the challenges: a multiplier for each value of the two
        // K-mixes (inputs, values in between, outputs; a K-mix of one
        // value has none of its own), one for each padding value, and
        // the bits of the range proofs.
        let mut next = 0;
        let mut k_mix = |k: usize, own: &[Pair]| {
            if k == 1 {
                return (own.to_vec(), Vec::new(), own.to_vec());
            }
            let start = next;
            next += 3 * k - 2;
            (
                wires(start..start + k),
                wires(start + k..start + 2 * k - 2),
                wires(start + 2 * k - 2..next),
            )
        };
        let (merge_in, merge_mid, mut merge_out) = k_mix(m, &ins);
        let (split_out, split_mid, mut split_in) = k_mix(n, &outs);
        let padding = wires(next..next + m.abs_diff(n));
        assert!(padding
            .iter()
            .all(|value| *value == (Scalar::ZERO, Scalar::ZERO)));
        let phase_one = next + padding.len() + 64 * n;
        assert_eq!(phase_one, cloak_multipliers(m, n).0);

        // After the challenges: the mixes of the merge, the mixes of the
        // split, which is a K-mix from its outputs to its inputs, and the
        // three shuffles.  The padding fills the shorter list of the
        // middle one.
        let mut multipliers = mix_wires(&merge_in, &merge_mid, &merge_out, &mut challenges);
        multipliers.extend(mix_wires(
            &split_out,
            &split_mid,
            &split_in,
            &mut challenges,
        ));
        let padding_constraints = vec![Scalar::ZERO; 2 * padding.len()];
        if m < n {
            merge_out.extend(padding);
        } else {
            split_in.extend(padding);
        }

        // A shuffle of one value is two constraints and no multiplier.
        let mut direct_constraints = Vec::new();
        let mut shuffle_constraints = Vec::new();
        for (x, y) in [
            (&ins, &merge_in),
            (&merge_out, &split_in),
            (&split_out, &outs),
        ] {
            if x.len() == 1 {
                direct_constraints.push(vec![y[0].0 - x[0].0, y[0].1 - x[0].1]);
            } else {
                direct_constraints.push(Vec::new());
                let (wires, constraint) = shuffle_wires(x, y, &mut challenges);
                multipliers.extend(wires);
                shuffle_constraints.push(constraint);
            }
        }

        assert_eq!(
            wires(phase_one..bookkeeper.metrics().multipliers),
            multipliers,
            "{:?} -> {:?}",
            inputs,
            outputs
        );

        // The constraints, in the order in which the gadget adds them:
        // the first shuffle if it has one value, the padding, the other
        // two shuffles if they have one value, the range proofs, and
        // after the challenges the outputs of the mixes and the shuffles.
        let [first, middle, last] = direct_constraints
            .try_into()
            .expect("there are three shuffles");
        let mut constraints = first;
        constraints.extend(padding_constraints);
        constraints.extend(middle);
        constraints.extend(last);
        constraints.extend(vec![Scalar::ZERO; 129 * n + (m - 1) + (n - 1)]);
        constraints.extend(shuffle_constraints);
        assert_eq!(
            bookkeeper.constraints, constraints,
            "{:?} -> {:?}",
            inputs, outputs
        );
    }
}

/// A random transaction with up to 7 inputs and outputs and up to 3
/// flavors, balanced in each flavor.  Inputs may be negative.
fn random_balanced<R: RngExt>(rng: &mut R) -> (Vec<Value>, Vec<Value>) {
    let flavors = [444u64, 666, 888];
    let m = rng.random_range(1..=7usize);
    let n = rng.random_range(1..=7usize);
    // Every flavor in use has a value on each side.
    let flavor_count = rng.random_range(1..=m.min(n).min(3));

    // The flavors of the values of one side: each flavor once, the rest
    // at random, some of them padding.
    let assign_flavors = |k: usize, rng: &mut R| -> Vec<Option<u64>> {
        let mut assigned: Vec<Option<u64>> = (0..k)
            .map(|i| {
                if i < flavor_count {
                    Some(flavors[i])
                } else if rng.random_bool(0.2) {
                    None
                } else {
                    Some(flavors[rng.random_range(0..flavor_count)])
                }
            })
            .collect();
        // Any order.
        for i in (1..k).rev() {
            assigned.swap(i, rng.random_range(0..=i));
        }
        assigned
    };
    let input_flavors = assign_flavors(m, rng);
    let output_flavors = assign_flavors(n, rng);

    let mut inputs = vec![zero(); m];
    let mut outputs = vec![zero(); n];
    for flavor in &flavors[..flavor_count] {
        let of_flavor = |assigned: &[Option<u64>]| -> Vec<usize> {
            (0..assigned.len())
                .filter(|i| assigned[*i] == Some(*flavor))
                .collect()
        };

        // The outputs are free, within 32 bits.
        let mut total = 0i128;
        for i in of_flavor(&output_flavors) {
            let q = rng.random_range(0..1u64 << 32);
            total += q as i128;
            outputs[i] = Value {
                q: q.into(),
                f: (*flavor).into(),
            };
        }

        // The inputs but the last are free, of either sign; the last one
        // makes up the total.
        let places = of_flavor(&input_flavors);
        for (count, i) in places.iter().enumerate() {
            let q = if count + 1 < places.len() {
                rng.random_range(-(1i128 << 32)..1i128 << 32)
            } else {
                total
            };
            total -= q;
            let magnitude = SignedInteger::from(q.unsigned_abs() as u64);
            inputs[*i] = Value {
                q: if q < 0 { -magnitude } else { magnitude },
                f: (*flavor).into(),
            };
        }
        assert_eq!(total, 0);
    }

    (inputs, outputs)
}

// Random balanced transactions satisfy every constraint of the gadget,
// and the same transactions with one quantity or one flavor changed do
// not.
#[test]
fn random_transactions_satisfy_the_constraints_only_when_balanced() {
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([9u8; 32]);

    for round in 0..300u32 {
        let (inputs, outputs) = random_balanced(&mut rng);
        let seed = round as u8;

        let mut bookkeeper = Bookkeeper::new(&pc_gens, seed);
        bookkeeper
            .cloak(&inputs, &outputs)
            .expect("a valid transaction");
        assert_eq!(bookkeeper.unsatisfied, 0, "{:?} -> {:?}", inputs, outputs);

        // One more unit in one output.
        let mut inflated = outputs.clone();
        let i = rng.random_range(0..inflated.len());
        inflated[i].q = (inflated[i].q + 1u64.into()).expect("far from the limit");
        let mut bookkeeper = Bookkeeper::new(&pc_gens, seed);
        bookkeeper
            .cloak(&inputs, &inflated)
            .expect("the prover does not check the balance");
        assert_ne!(bookkeeper.unsatisfied, 0, "{:?} -> {:?}", inputs, inflated);

        // One more unit in one input.
        let mut deflated = inputs.clone();
        let i = rng.random_range(0..deflated.len());
        deflated[i].q = (deflated[i].q + 1u64.into()).expect("far from the limit");
        let mut bookkeeper = Bookkeeper::new(&pc_gens, seed);
        bookkeeper
            .cloak(&deflated, &outputs)
            .expect("the prover does not check the balance");
        assert_ne!(bookkeeper.unsatisfied, 0, "{:?} -> {:?}", deflated, outputs);

        // An output with a quantity moved to a flavor of its own.
        if let Some(i) = outputs.iter().position(|v| v.q != 0u64.into()) {
            let mut transmuted = outputs.clone();
            transmuted[i].f = 222u64.into();
            let mut bookkeeper = Bookkeeper::new(&pc_gens, seed);
            bookkeeper
                .cloak(&inputs, &transmuted)
                .expect("the prover does not check the balance");
            assert_ne!(
                bookkeeper.unsatisfied, 0,
                "{:?} -> {:?}",
                inputs, transmuted
            );
        }
    }
}

// The same through real proofs, for fewer transactions.
#[test]
fn random_transactions_verify_only_when_balanced() {
    let bp_gens = BulletproofGens::new(1024, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed([10u8; 32]);

    for _ in 0..12 {
        let (inputs, outputs) = random_balanced(&mut rng);
        assert_eq!(
            spacesuit_helper(&bp_gens, inputs.clone(), outputs.clone()),
            Ok(()),
            "{:?} -> {:?}",
            inputs,
            outputs
        );

        let mut inflated = outputs.clone();
        let i = rng.random_range(0..inflated.len());
        inflated[i].q = (inflated[i].q + 1u64.into()).expect("far from the limit");
        assert_eq!(
            spacesuit_helper(&bp_gens, inputs.clone(), inflated.clone()),
            INVALID,
            "{:?} -> {:?}",
            inputs,
            inflated
        );
    }

    // The proofs of the test above are made by an honest prover from
    // honest commitments; here only the commitments are replaced.
    let (inputs, outputs) = random_balanced(&mut rng);
    let (proof, in_com, out_com) =
        prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");
    assert_eq!(
        verify(&bp_gens, &pc_gens, &proof, &in_com, &out_com),
        Ok(())
    );
    let (_, other_in_com, _) =
        prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");
    assert_eq!(
        verify(&bp_gens, &pc_gens, &proof, &other_in_com, &out_com),
        INVALID
    );
}

/// The transaction behind the frozen proof: three inputs of two flavors
/// and two outputs, so that it has a merge, a split and a padding value.
fn frozen_transaction() -> (Vec<Value>, Vec<Value>) {
    (vec![yuan(4), peso(9), yuan(3)], vec![yuan(7), peso(9)])
}

/// The seed of the blinding factors of the frozen commitments.
const FROZEN_SEED: [u8; 32] = [42u8; 32];

/// Commitments as pairs of hex strings: the quantity, then the flavor.
fn to_hex(commitments: &[CommittedValue]) -> Vec<(String, String)> {
    commitments
        .iter()
        .map(|c| (hex::encode(c.q.as_bytes()), hex::encode(c.f.as_bytes())))
        .collect()
}

fn from_hex(commitments: &[(&str, &str)]) -> Vec<CommittedValue> {
    let point = |s: &str| {
        CompressedDecaf::from_slice(&hex::decode(s).expect("hex digits")).expect("56 bytes")
    };
    commitments
        .iter()
        .map(|(q, f)| CommittedValue {
            q: point(q),
            f: point(f),
        })
        .collect()
}

// Prints the three constants below, as Rust source.  Run it with
//
//     cargo test -p spacesuit --test spacesuit print_frozen_proof -- --ignored --nocapture
//
// and put its output between the two marker lines.  The commitments come
// from a seeded generator and are the same on every run.  The proof is
// not: the prover also draws blinding factors from the generator of the
// thread.  Any proof that this test prints is a valid replacement.
#[test]
#[ignore]
fn print_frozen_proof() {
    let bp_gens = BulletproofGens::new(256, 1);
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::from_seed(FROZEN_SEED);
    let (inputs, outputs) = frozen_transaction();
    let (proof, in_com, out_com) =
        prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");

    // The test harness leaves its own text on the first line.
    println!();
    for (name, commitments) in [("FROZEN_INPUTS", &in_com), ("FROZEN_OUTPUTS", &out_com)] {
        println!("const {}: [(&str, &str); {}] = [", name, commitments.len());
        for (q, f) in to_hex(commitments) {
            println!("    (\n        \"{}\",\n        \"{}\",\n    ),", q, f);
        }
        println!("];");
    }

    // The version byte on a line of its own, then one element on each line.
    let bytes = proof.to_bytes();
    println!("const FROZEN_PROOF: &str = \"\\");
    println!("    {}\\", hex::encode(&bytes[..1]));
    for element in bytes[1..].chunks(56) {
        println!("    {}\\", hex::encode(element));
    }
    println!("    \";");
}

// BEGIN FROZEN PROOF (the output of print_frozen_proof)
const FROZEN_INPUTS: [(&str, &str); 3] = [
    (
        "96a4e87b7059f8c98fb5a7552570db66f61d578c17ada921c2846c9db32fedbc04f5b0e2cba8525db5e92b6d21921888f68b8b4d13f702e0",
        "d84370c164cff12bbee3437259083caff81cb7abef664a758ba15f4c0e347d4e1bf5b819aa3ee714e76c8918f4cf4d07c29c05fe0a24e493",
    ),
    (
        "84a9d64f2afacbd7031a905478f89f7c2a9a631c81a0cb4baadf99cfc7f295c8d790cd671d5f44c23da917dc3f47dcad2f55d975c77aa4bc",
        "dad788e2cdbc303b9a4da858073163c843c432d86fa949f3a8f77ae744bb42feccd5002db8a2f7b487687d9d0c9ed1825fc6eb1ddc1b7d48",
    ),
    (
        "8e529afbfaf409025f60dcbfda16d4930d2572e9760c0ec7fc894c626bc2748cdbd1d21b330f738f8666cd79793c92c74684aa535dd30727",
        "bc40622a891e8b69081185caa6d12be23ae3b7ee1859dd6e4e0ba4c089c1f8ea0d264857e8392b7f2075e117c73903ee01d56411491228b2",
    ),
];
const FROZEN_OUTPUTS: [(&str, &str); 2] = [
    (
        "02502127b0b3b701c83422d84a7b5aeae2068014fd68f455ec08ee5b6e292f931b324146d856916ebea840f83eb9b97da77ca4e570f01cb9",
        "b022d8440b257d40ef8f0856427be683577e225b6bec423b2ccd3ddec0aa37b2e725c3d1273e6ad106a640be4f06c5016f3caf001880a06c",
    ),
    (
        "f0ed95943ac125d8a710489236df4d33066197a5466dc5d2a1f594aec344e2b335367f4003f782c58d64d309c8b0a3b67ea350ce66b0bd5e",
        "a2141acc56a5dca7476aaee572a4b2e0e26ed88fa7fdb55951af7fbcc7dec5c30c179a294f64e723b00c080150d2b4b98239cfe7bd17a62e",
    ),
];
const FROZEN_PROOF: &str = "\
    01\
    4a90ae82c587e6056ce1946d295ef8e517c2dbcf2852946a373a2e411d79fa9a246d9cd6b70ed7862301f8255ce7ce70a49aad3def1b565c\
    3e589346eb96bb01c9ffff5d41222048896c63b5efedecbc410eb816e98bd8681d7b73e546370519f3a5e0d5ec000142dee433af2c866b6e\
    529dcb80c02bcde295164a866c1e3fac5c75e6b32235fbbf77a9a6d21a3b49a6a4978b9a778af191b098dac034d15d7f207fae29bf5d73ca\
    b697d8f0842b5796e01df44c8622105648fb3204cecb6d22c0534e5336bb88f57239b7b15172905a57980644bbad0436eba33610ed2f75c3\
    48750c6e5f812d0504e1cedc6f7bde7dff474dff1764c1a59628dcc784116fe8c3ef8dcdb20355ef4b3ab814c69b2f395d4c1cf58ed6d485\
    4cce43ebdad4deb853d202ce78554e2cc90e928f904ae6e64244aee502c523e14bef7452b58e8f43754b423f8165becb42ae12e1507fc6d1\
    e4c91d4d141c493a59ffb4af98d88d604a3e6f8dba909f12f25c8e62ded2281531aff1ebd48c39fd5a741d4344b3a000d9e397b8060f8685\
    a281e7d6d6ae34e85d7e965fe7a45fc0538f86079a3882e1cbb2f58bc24fcc09b7eb5c54842e42540149a82c01a6a293ceb16982cd209392\
    2a159546aea47c88a4df96f2648ce2ec0e8939f2d95f32544e369de274f40392617c8725fbcba7500080402734437f5eec8e6889dc4098b6\
    b04ed1e815a1e08b287b6b1baec71ca5578177518256e341a1e4e902922e14787869549c9e31b769bfffb8fce69980e012b644f489f23752\
    f6512e2a60a407ba5c246839c7231bd3fa8f0e643d8b73799ea81c263c237abce647d640ee11de696def9f7f3a1dfd57fdb077b3ecf7829d\
    be252683b880f10f81510a59fb9b0b44570158373783d1af1e96fe2928b845090c14cb3b689461ecb6603c01bd2aba74d7dd43eb58349007\
    8245a832ee73bd501b24bfb66a8db6a0ed2a1eff594bfe50d67e6f7e6ae14b49622dc283af76d0372253ff75fe408923067ac2b9c2e3c90f\
    d25d71b120ed943129895005fa32d31416f2bcfe234f5d4a77d69a9d6091e685fab31e7ea0a1406eb6969d48a51ac1d56de2b94655600416\
    2e56bfbc961afe8807d724c976227465863f5c2f5c64f7b84f6f022449a25067a3c47a7618722362eb477ce875c5fc908ddb04083d1c33d3\
    923b8ef89a4f58d025df1ea538c188f9dbacc59a931550ec61e2a5cace6b0cf8f27aa26e61d51df7940d9c0613fcddda02617ce2b262d666\
    2a63f061cbe146140c06e7d23137641567a07fa125c81e7cfcb26ae72073d9bc2e8cc8fd2f26c26b204add57c0976b6702ca720998551d91\
    323ec3d135cd5629a102b208aa19bf52c8bb4e0ab35d39cb88aee9587da0430032b837b77c66703b857cec0609c37df894ccd69aaa6cfc41\
    789048368f4b7f5c6c446516f3e18a187c8af2859073cf39ef1f00433f79366da37345c6be64e30f5662065e218d0830d8b8c35b0ca65aa2\
    904efb4f8fc5c9e248746a9c5f47b72b6d394495d0f16779f7988d28e5962d5ac386a2a9353195157a9566c1354d6a65d237670a6dbc866f\
    b6fd314f35024f2fa37eba4feffdb0230ccc9d9ce04a1a4e3e44888aa25ef94da96bb3888d8f2a387c7596cde588c63fd4de5d232d6a159d\
    766150e6b362c9d6946452343cd1e9a1d18e9e1a498710429d52a56277cc301d24ac7bf95daecb6d3e168ba1e8268b5223528e6132f33dbc\
    26dc25ecd0dcde7fd7cdf4adba970781c4fa4e9c21191e9601a7461d7bd7d555f55e083a1063b2435eed90700f301ca567a80ad5260ac25b\
    c210a3846a33e828350bc62f2ae07ef522a3e3f2b2c449a41d3462e208c686c9debd6b0bcfce030d3ed7bcb39b9410abe601244dcdab950f\
    9a5a30d1cdfd2d994a0763581bbdd1e54b9b6a9b20a209af40c1d83b72d2b4eccdb5292adfa7148c4ccd22b019029ca274b9118be9493a8b\
    0801b13c5d87ded9cf7d6474f01191eef1fcc1ce85fb3ac9ecf41bf075f1f010a899c36d63318616dab4619ee705fec31beb2a45bfa640ea\
    6ed4978013618166e08512be9eefb99f5291732538db83c11a94b07b8da045f6fdb5d0175e7d5a3a72e6da1c038c5e88aa880178d06a630a\
    f2922392bc6b3b7361d5cb18bf21f9f283ad4042af2ebf4eb581d6cf61dc5f7a65d1499f89b36390ca91c2525cafed7d040994a4964bb981\
    fc254da4781e225679a77884a8d08def196b214898913be9b9cc42b2d38595b2367948d30217f2d78300e6da8b15dcec21b988d565a899f2\
    0c6f8730f6cde4c9e8207e03a0917f587e16482a59d1fe1408e07fbb90e692713f59b28855fe87addf1836862d28a46fbddee50ce21be35e\
    c476754cd1ad7e406ad149169ee0da8c46d03ec12a8cd1325883064063d8edba87007103aa4bb025852754abd24fff5568a63e8e0a1b061e\
    064447ee4819ce6ebc99f4205cc93ba986295362457b08a4078623936f6031e61e815c6677bd2218f2c1b93c1c0a7f030c9da27b48ec0012\
    ";
// END FROZEN PROOF

// A proof made once and kept: the verifier of today accepts what the
// prover of an earlier day made.  The test fails when anything that the
// two sides have to agree on changes: the gadgets and their order, the
// labels of the challenges, the proof system below, its generators, or
// the encodings of the group.
#[test]
fn frozen_proof_verifies() {
    let bp_gens = BulletproofGens::new(256, 1);
    let pc_gens = PedersenGens::default();
    let (inputs, outputs) = frozen_transaction();

    // The commitments are those of the seeded generator.
    let mut rng = ChaCha20Rng::from_seed(FROZEN_SEED);
    let (fresh_proof, in_com, out_com) =
        prove(&bp_gens, &pc_gens, &inputs, &outputs, &mut rng).expect("a valid transaction");
    let frozen = |commitments: &[(&str, &str)]| -> Vec<(String, String)> {
        commitments
            .iter()
            .map(|(q, f)| (q.to_string(), f.to_string()))
            .collect()
    };
    assert_eq!(to_hex(&in_com), frozen(&FROZEN_INPUTS));
    assert_eq!(to_hex(&out_com), frozen(&FROZEN_OUTPUTS));

    // The frozen proof is as long as a fresh one, and verifies.
    let bytes = hex::decode(FROZEN_PROOF).expect("hex digits");
    assert_eq!(bytes.len(), 1793);
    assert_eq!(bytes.len(), fresh_proof.to_bytes().len());
    let proof = R1CSProof::from_bytes(&bytes).expect("a well-formed proof");
    assert_eq!(proof.to_bytes(), bytes);

    let in_com = from_hex(&FROZEN_INPUTS);
    let out_com = from_hex(&FROZEN_OUTPUTS);
    assert_eq!(
        verify(&bp_gens, &pc_gens, &proof, &in_com, &out_com),
        Ok(())
    );

    // It is the proof of this transaction and of no other arrangement of
    // the same commitments.
    assert_eq!(
        verify(&bp_gens, &pc_gens, &proof, &out_com, &in_com),
        INVALID
    );
}

// The specification states the order of the group as a decimal number.
#[test]
fn specification_states_the_order_of_the_group() {
    let spec = include_str!("../spec.md");
    let marker = "l = 2^446 - ";
    let start = spec.find(marker).expect("the order is stated") + marker.len();
    let digits: Vec<u8> = spec[start..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .collect();
    assert!(digits.len() > 60);

    // The decimal number, as little-endian bytes.
    let mut subtrahend = [0u8; 56];
    for digit in digits {
        let mut carry = u16::from(digit - b'0');
        for byte in subtrahend.iter_mut() {
            let x = u16::from(*byte) * 10 + carry;
            *byte = x as u8;
            carry = x >> 8;
        }
        assert_eq!(carry, 0);
    }

    // The order and that number add up to 2^446.
    let mut sum = [0u8; 56];
    let mut carry = 0u16;
    for i in 0..56 {
        let x =
            u16::from(decaf448::constants::BASEPOINT_ORDER[i]) + u16::from(subtrahend[i]) + carry;
        sum[i] = x as u8;
        carry = x >> 8;
    }
    assert_eq!(carry, 0);

    let mut two_to_446 = [0u8; 56];
    two_to_446[55] = 1 << (446 - 8 * 55);
    assert_eq!(sum, two_to_446);
}
