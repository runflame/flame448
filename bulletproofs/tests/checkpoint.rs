//! Checkpoints of a constraint system: what a rollback takes back, on the
//! prover's side and on the verifier's, and that a proof does not show
//! whether anything was ever rolled back.

#![allow(non_snake_case)]

use std::cell::RefCell;
use std::rc::Rc;

use bulletproofs::r1cs::{
    Checkpoint, CheckpointableConstraintSystem, ConstraintSystem, LinearCombination, Prover,
    R1CSError, R1CSProof, RandomizableConstraintSystem, RandomizedConstraintSystem, Variable,
    Verifier,
};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;

fn s(x: u64) -> Scalar {
    Scalar::from(x)
}

// After a rollback the constraint system has the gates it had when the
// checkpoint was taken, and no more.
#[test]
fn rollback_restores_multipliers() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"checkpoint test");
    let mut prover = Prover::new(&pc_gens, &mut t);

    let cp = prover.checkpoint();
    assert_eq!(prover.metrics().multipliers, 0);

    prover.allocate_multiplier(Some((s(2), s(3)))).unwrap();
    prover.allocate_multiplier(Some((s(4), s(5)))).unwrap();
    assert_eq!(prover.metrics().multipliers, 2);

    prover.rollback(cp);
    assert_eq!(prover.metrics().multipliers, 0);
}

// A checkpoint that is committed leaves the later work in place.
#[test]
fn commit_keeps_changes() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"checkpoint test");
    let mut prover = Prover::new(&pc_gens, &mut t);

    let cp = prover.checkpoint();
    prover.allocate_multiplier(Some((s(2), s(3)))).unwrap();
    prover.commit_checkpoint(cp);
    assert_eq!(prover.metrics().multipliers, 1);

    // So does a checkpoint that is simply dropped.
    let cp = prover.checkpoint();
    prover.allocate_multiplier(Some((s(4), s(5)))).unwrap();
    drop(cp);
    assert_eq!(prover.metrics().multipliers, 2);
}

// A block that succeeds keeps what it did.
#[test]
fn try_block_ok_keeps_changes() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"checkpoint test");
    let mut prover = Prover::new(&pc_gens, &mut t);

    let res: Result<Variable, R1CSError> = prover.try_block(|cs| {
        let (_, _, out) = cs.allocate_multiplier(Some((s(2), s(3))))?;
        Ok(out)
    });
    // The value of the closure is passed on.
    assert_eq!(res, Ok(Variable::MultiplierOutput(0)));
    assert_eq!(prover.metrics().multipliers, 1);
}

// A block that fails leaves the constraint system as it found it.
#[test]
fn try_block_err_rolls_back() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"checkpoint test");
    let mut prover = Prover::new(&pc_gens, &mut t);

    // The error type is the closure's own.
    let res: Result<(), &'static str> = prover.try_block(|cs| {
        cs.allocate_multiplier(Some((s(2), s(3))))
            .map_err(|_| "alloc failed")?;
        Err("intentional")
    });
    assert_eq!(res, Err("intentional"));
    assert_eq!(prover.metrics().multipliers, 0);
}

// A gate that was half used at the checkpoint and completed afterwards is
// half used again after the rollback.
#[test]
fn rollback_restores_pending_multiplier() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"pending test");
    let mut prover = Prover::new(&pc_gens, &mut t);

    let left = prover.allocate(Some(s(7))).unwrap();
    assert_eq!(left, Variable::MultiplierLeft(0));
    // Gate 0 is half used here.

    let cp = prover.checkpoint();

    // The second variable completes the gate.
    let right = prover.allocate(Some(s(9))).unwrap();
    assert_eq!(right, Variable::MultiplierRight(0));
    assert_eq!(prover.eval(&right.into()), s(9));
    assert_eq!(prover.eval(&Variable::MultiplierOutput(0).into()), s(63));

    prover.rollback(cp);

    // The gate is half used again: its left wire keeps its value, the
    // other two are back to zero ...
    assert_eq!(prover.eval(&left.into()), s(7));
    assert_eq!(prover.eval(&right.into()), s(0));
    assert_eq!(prover.eval(&Variable::MultiplierOutput(0).into()), s(0));

    // ... and the next variable is its right wire once more.
    let right_again = prover.allocate(Some(s(6))).unwrap();
    assert_eq!(right_again, Variable::MultiplierRight(0));
    assert_eq!(prover.metrics().multipliers, 1);
    assert_eq!(prover.eval(&right_again.into()), s(6));
    assert_eq!(prover.eval(&Variable::MultiplierOutput(0).into()), s(42));
}

// A gate that was begun after the checkpoint is forgotten with the rest.
#[test]
fn rollback_forgets_a_gate_begun_after_the_checkpoint() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"pending test");
    let mut prover = Prover::new(&pc_gens, &mut t);
    let mut vt = Transcript::new(b"pending test");
    let mut verifier = Verifier::new(&mut vt);

    let cp = prover.checkpoint();
    assert_eq!(
        prover.allocate(Some(s(7))).unwrap(),
        Variable::MultiplierLeft(0)
    );
    prover.rollback(cp);
    assert_eq!(prover.metrics().multipliers, 0);
    // Not the right wire of a gate that is no longer there.
    assert_eq!(
        prover.allocate(Some(s(8))).unwrap(),
        Variable::MultiplierLeft(0)
    );
    assert_eq!(prover.eval(&Variable::MultiplierLeft(0).into()), s(8));

    // The verifier counts in the same way.
    let cp = verifier.checkpoint();
    assert_eq!(
        verifier.allocate(None).unwrap(),
        Variable::MultiplierLeft(0)
    );
    verifier.rollback(cp);
    assert_eq!(verifier.metrics().multipliers, 0);
    assert_eq!(
        verifier.allocate(None).unwrap(),
        Variable::MultiplierLeft(0)
    );

    // And with a gate that was half used at the checkpoint.
    let cp = verifier.checkpoint();
    assert_eq!(
        verifier.allocate(None).unwrap(),
        Variable::MultiplierRight(0)
    );
    assert_eq!(
        verifier.allocate(None).unwrap(),
        Variable::MultiplierLeft(1)
    );
    verifier.rollback(cp);
    assert_eq!(verifier.metrics().multipliers, 1);
    assert_eq!(
        verifier.allocate(None).unwrap(),
        Variable::MultiplierRight(0)
    );
}

// Checkpoints nest: rolling back to an inner one leaves the work between
// the outer and the inner one in place.
#[test]
fn nested_checkpoints() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"nested");
    let mut prover = Prover::new(&pc_gens, &mut t);

    let outer = prover.checkpoint();
    prover.allocate_multiplier(Some((s(1), s(1)))).unwrap();

    let inner = prover.checkpoint();
    prover.allocate_multiplier(Some((s(2), s(2)))).unwrap();
    prover.allocate_multiplier(Some((s(3), s(3)))).unwrap();
    assert_eq!(prover.metrics().multipliers, 3);

    prover.rollback(inner);
    assert_eq!(prover.metrics().multipliers, 1);

    prover.allocate_multiplier(Some((s(4), s(4)))).unwrap();
    assert_eq!(prover.metrics().multipliers, 2);
    // The gate that took the place of a removed one has its own values.
    assert_eq!(prover.eval(&Variable::MultiplierOutput(1).into()), s(16));

    prover.rollback(outer);
    assert_eq!(prover.metrics().multipliers, 0);
}

// Nested try_blocks: an inner failure does not undo the outer block, an
// outer failure undoes the inner block as well.
#[test]
fn nested_try_blocks() {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"nested");
    let mut prover = Prover::new(&pc_gens, &mut t);

    let res: Result<(), R1CSError> = prover.try_block(|cs| {
        cs.allocate_multiplier(Some((s(1), s(1))))?;
        let inner: Result<(), R1CSError> = cs.try_block(|cs| {
            cs.allocate_multiplier(Some((s(2), s(2))))?;
            // The prover has to be given assignments.
            cs.allocate_multiplier(None)?;
            unreachable!()
        });
        assert_eq!(inner, Err(R1CSError::MissingAssignment));
        assert_eq!(cs.metrics().multipliers, 1);
        Ok(())
    });
    assert_eq!(res, Ok(()));
    assert_eq!(prover.metrics().multipliers, 1);

    let res: Result<(), R1CSError> = prover.try_block(|cs| {
        cs.try_block(|cs| cs.allocate_multiplier(Some((s(3), s(3)))).map(|_| ()))?;
        assert_eq!(cs.metrics().multipliers, 2);
        Err(R1CSError::GadgetError {
            description: "the outer block fails".into(),
        })
    });
    assert!(matches!(res, Err(R1CSError::GadgetError { .. })));
    assert_eq!(prover.metrics().multipliers, 1);
}

// A rollback takes back constraints and deferred callbacks, and the
// metrics show it.
#[test]
fn rollback_restores_constraints_and_callbacks() {
    fn noise<CS: RandomizableConstraintSystem>(cs: &mut CS) -> Result<(), R1CSError> {
        cs.constrain(LinearCombination::from(Variable::One()));
        // A product adds a gate and two constraints.
        cs.multiply(s(2).into(), s(3).into());
        cs.specify_randomized_constraints(|_| Ok(()))?;
        cs.specify_randomized_constraints(|_| Ok(()))
    }

    fn check<CS: RandomizableConstraintSystem + CheckpointableConstraintSystem>(cs: &mut CS) {
        cs.constrain(LinearCombination::default());
        cs.specify_randomized_constraints(|_| Ok(())).unwrap();
        let before = cs.metrics();
        assert_eq!(before.multipliers, 0);
        assert_eq!(before.phase_one_constraints, 1);
        assert_eq!(before.phase_two_constraints, 1);
        assert_eq!(before.constraints, 2);

        let cp = cs.checkpoint();
        noise(cs).unwrap();
        let during = cs.metrics();
        assert_eq!(during.multipliers, 1);
        assert_eq!(during.phase_one_constraints, 4);
        assert_eq!(during.phase_two_constraints, 3);
        assert_eq!(during.constraints, 7);

        cs.rollback(cp);
        let after = cs.metrics();
        assert_eq!(after.multipliers, before.multipliers);
        assert_eq!(after.phase_one_constraints, before.phase_one_constraints);
        assert_eq!(after.phase_two_constraints, before.phase_two_constraints);
        assert_eq!(after.constraints, before.constraints);
    }

    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"metrics");
    check(&mut Prover::new(&pc_gens, &mut t));
    let mut t = Transcript::new(b"metrics");
    check(&mut Verifier::new(&mut t));
}

/// The statement of the round trips below: the committed variable `var`,
/// multiplied by itself, gives 49.
fn square_is_49<CS: ConstraintSystem>(
    cs: &mut CS,
    var: Variable,
    assignment: Option<(Scalar, Scalar)>,
) {
    let (l, r, o) = cs.allocate_multiplier(assignment).unwrap();
    cs.constrain(LinearCombination::from(l) - var);
    cs.constrain(LinearCombination::from(r) - var);
    cs.constrain(LinearCombination::from(o) - s(49));
}

/// A proof of `square_is_49` by a prover that does nothing else.
fn clean_proof(
    label: &'static [u8],
    pc_gens: &PedersenGens,
    bp_gens: &BulletproofGens,
) -> (R1CSProof, CompressedDecaf) {
    let mut t = Transcript::new(label);
    let mut prover = Prover::new(pc_gens, &mut t);
    let (commitment, var) = prover.commit(s(7), s(11));
    square_is_49(&mut prover, var, Some((s(7), s(7))));
    (prover.prove(bp_gens).unwrap(), commitment)
}

/// Checks a proof of `square_is_49` with a verifier that does nothing
/// else.
fn clean_verify(
    label: &'static [u8],
    pc_gens: &PedersenGens,
    bp_gens: &BulletproofGens,
    proof: &R1CSProof,
    commitment: CompressedDecaf,
) -> Result<(), R1CSError> {
    let mut t = Transcript::new(label);
    let mut verifier = Verifier::new(&mut t);
    let var = verifier.commit(commitment);
    square_is_49(&mut verifier, var, None);
    verifier.verify(proof, pc_gens, bp_gens)
}

// A prover that built and rolled back unrelated gates and constraints
// on the way makes a proof that a verifier without that detour accepts.
#[test]
fn proof_round_trip_with_prover_side_rollback() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(32, 1);

    let (proof, commitment) = {
        let mut t = Transcript::new(b"round trip");
        let mut prover = Prover::new(&pc_gens, &mut t);
        let (commitment, var) = prover.commit(s(7), s(11));

        // Work that the proof must not show: a gate, and a constraint
        // that no assignment satisfies.
        let res: Result<(), R1CSError> = prover.try_block(|cs| {
            cs.allocate_multiplier(Some((s(99), s(99))))?;
            cs.constrain(LinearCombination::from(Variable::One()) * s(123));
            Err(R1CSError::MissingAssignment) // force rollback
        });
        assert_eq!(res, Err(R1CSError::MissingAssignment));

        square_is_49(&mut prover, var, Some((s(7), s(7))));

        (prover.prove(&bp_gens).unwrap(), commitment)
    };

    assert_eq!(
        clean_verify(b"round trip", &pc_gens, &bp_gens, &proof, commitment),
        Ok(())
    );
}

// The same noise without the rollback: the constraint that cannot hold
// stays, and the proof is rejected.  This is what the rollback above
// prevents.
#[test]
fn committed_noise_stays_in_the_proof() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(32, 1);

    let noise = |cs: &mut Prover<'_, &mut Transcript>| -> Result<(), R1CSError> {
        cs.allocate_multiplier(Some((s(99), s(99))))?;
        cs.constrain(LinearCombination::from(Variable::One()) * s(123));
        Ok(())
    };

    let mut t = Transcript::new(b"round trip");
    let mut prover = Prover::new(&pc_gens, &mut t);
    let (commitment, var) = prover.commit(s(7), s(11));
    assert_eq!(prover.try_block(noise), Ok(()));
    square_is_49(&mut prover, var, Some((s(7), s(7))));
    let proof = prover.prove(&bp_gens).unwrap();

    assert_eq!(
        clean_verify(b"round trip", &pc_gens, &bp_gens, &proof, commitment),
        Err(R1CSError::VerificationError)
    );
}

// The other way round: the detour is the verifier's, the prover went
// straight.
#[test]
fn proof_round_trip_with_verifier_side_rollback() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(32, 1);

    let (proof, commitment) = clean_proof(b"round trip 2", &pc_gens, &bp_gens);

    let mut t = Transcript::new(b"round trip 2");
    let mut verifier = Verifier::new(&mut t);
    let var = verifier.commit(commitment);

    let res: Result<(), R1CSError> = verifier.try_block(|cs| {
        cs.allocate_multiplier(None)?;
        cs.constrain(LinearCombination::from(Variable::One()) * s(99));
        cs.specify_randomized_constraints(|cs| {
            cs.challenge_scalar(b"never asked for");
            Ok(())
        })?;
        Err(R1CSError::MissingAssignment)
    });
    assert_eq!(res, Err(R1CSError::MissingAssignment));

    square_is_49(&mut verifier, var, None);

    assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), Ok(()));
}

// A rollback restores the transcript as well: a message appended inside
// the block is gone with the block.
#[test]
fn rolled_back_transcript_mutation_does_not_leak() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(32, 1);

    let (proof, commitment) = {
        let mut t = Transcript::new(b"transcript");
        let mut prover = Prover::new(&pc_gens, &mut t);
        let (commitment, var) = prover.commit(s(7), s(11));

        let res: Result<(), R1CSError> = prover.try_block(|cs| {
            // A message that the verifier will never append.
            cs.transcript().append_message(b"junk", b"will be reverted");
            Err(R1CSError::MissingAssignment)
        });
        assert_eq!(res, Err(R1CSError::MissingAssignment));

        square_is_49(&mut prover, var, Some((s(7), s(7))));

        (prover.prove(&bp_gens).unwrap(), commitment)
    };

    assert_eq!(
        clean_verify(b"transcript", &pc_gens, &bp_gens, &proof, commitment),
        Ok(())
    );

    // Without the rollback the message stays, and the proof is bound to
    // it.
    let mut t = Transcript::new(b"transcript");
    let mut prover = Prover::new(&pc_gens, &mut t);
    let (commitment, var) = prover.commit(s(7), s(11));
    let res: Result<(), R1CSError> = prover.try_block(|cs| {
        cs.transcript().append_message(b"junk", b"will stay");
        Ok(())
    });
    assert_eq!(res, Ok(()));
    square_is_49(&mut prover, var, Some((s(7), s(7))));
    let proof = prover.prove(&bp_gens).unwrap();

    assert_eq!(
        clean_verify(b"transcript", &pc_gens, &bp_gens, &proof, commitment),
        Err(R1CSError::VerificationError)
    );
}

// A commitment made inside a rolled-back scope is taken back: its
// variable, its secret and its message in the transcript.
#[test]
fn rollback_takes_back_committed_variables() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(32, 1);

    let (proof, commitment) = {
        let mut t = Transcript::new(b"commitments");
        let mut prover = Prover::new(&pc_gens, &mut t);

        let cp = prover.checkpoint();
        let (_, dropped) = prover.commit(s(1234), s(5678));
        assert_eq!(dropped, Variable::Committed(0));
        assert_eq!(prover.eval(&dropped.into()), s(1234));
        prover.rollback(cp);

        // The next commitment takes the index of the one that is gone.
        let (commitment, var) = prover.commit(s(7), s(11));
        assert_eq!(var, Variable::Committed(0));
        assert_eq!(prover.eval(&var.into()), s(7));
        assert_eq!(commitment, pc_gens.commit(s(7), s(11)).compress());

        square_is_49(&mut prover, var, Some((s(7), s(7))));
        (prover.prove(&bp_gens).unwrap(), commitment)
    };

    assert_eq!(
        clean_verify(b"commitments", &pc_gens, &bp_gens, &proof, commitment),
        Ok(())
    );

    // The verifier's side of the same.
    let mut t = Transcript::new(b"commitments");
    let mut verifier = Verifier::new(&mut t);
    let cp = verifier.checkpoint();
    let other = pc_gens.commit(s(1234), s(5678)).compress();
    assert_eq!(verifier.commit(other), Variable::Committed(0));
    verifier.rollback(cp);
    let var = verifier.commit(commitment);
    assert_eq!(var, Variable::Committed(0));
    square_is_49(&mut verifier, var, None);
    assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), Ok(()));
}

// A gate whose second wire was assigned and rolled back can be assigned
// again, and the proof is about the last assignment.
#[test]
fn proof_round_trip_with_a_reassigned_wire() {
    /// `left * right = 42` for two variables that are not committed one
    /// by one, with `left = 7` known to the verifier.
    fn statement<CS: ConstraintSystem>(cs: &mut CS, left: Variable, right: Variable) {
        cs.constrain(left - s(7));
        // Both wires belong to gate 0.
        assert_eq!(left, Variable::MultiplierLeft(0));
        assert_eq!(right, Variable::MultiplierRight(0));
        cs.constrain(Variable::MultiplierOutput(0) - s(42));
    }

    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(32, 1);

    let prove = |first_attempt: Option<u64>, right: u64| -> R1CSProof {
        let mut t = Transcript::new(b"reassigned");
        let mut prover = Prover::new(&pc_gens, &mut t);
        let left = prover.allocate(Some(s(7))).unwrap();

        if let Some(attempt) = first_attempt {
            let res: Result<(), R1CSError> = prover.try_block(|cs| {
                cs.allocate(Some(s(attempt)))?;
                Err(R1CSError::MissingAssignment)
            });
            assert_eq!(res, Err(R1CSError::MissingAssignment));
        }

        let right = prover.allocate(Some(s(right))).unwrap();
        statement(&mut prover, left, right);
        prover.prove(&bp_gens).unwrap()
    };

    let verify = |proof: &R1CSProof| -> Result<(), R1CSError> {
        let mut t = Transcript::new(b"reassigned");
        let mut verifier = Verifier::new(&mut t);
        let left = verifier.allocate(None).unwrap();
        let right = verifier.allocate(None).unwrap();
        statement(&mut verifier, left, right);
        verifier.verify(proof, &pc_gens, &bp_gens)
    };

    assert_eq!(verify(&prove(None, 6)), Ok(()));
    assert_eq!(verify(&prove(Some(9), 6)), Ok(()));
    // The value that was rolled back does not come back.
    assert_eq!(
        verify(&prove(Some(6), 9)),
        Err(R1CSError::VerificationError)
    );
    assert_eq!(verify(&prove(None, 9)), Err(R1CSError::VerificationError));
}

// Checkpoints work in the randomization phase too: what a callback rolls
// back, challenges included, leaves no trace.
#[test]
fn proof_round_trip_with_rollback_in_the_randomization_phase() {
    /// `x * y = z` for committed variables, checked at a challenge point:
    /// `(x + c) * y = z + c * y`.
    fn statement<CS>(cs: &mut CS, vars: [Variable; 3], noisy: bool) -> Result<(), R1CSError>
    where
        CS: RandomizableConstraintSystem,
        CS::RandomizedCS: CheckpointableConstraintSystem,
    {
        let [x, y, z] = vars;
        cs.specify_randomized_constraints(move |cs| {
            if noisy {
                let res: Result<(), R1CSError> = cs.try_block(|cs| {
                    // A challenge, a gate and a constraint that nobody
                    // could satisfy.
                    let junk = cs.challenge_scalar(b"junk challenge");
                    let (_, _, out) = cs.multiply(x + junk, y.into());
                    cs.constrain(out + 1u64);
                    Err(R1CSError::GadgetError {
                        description: "give up".into(),
                    })
                });
                assert!(matches!(res, Err(R1CSError::GadgetError { .. })));
                assert_eq!(cs.metrics().multipliers, 0);
            }

            let c = cs.challenge_scalar(b"challenge");
            let (_, _, out) = cs.multiply(x + c, y.into());
            cs.constrain(out - z - y * c);
            Ok(())
        })
    }

    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(32, 1);

    let prove = |noisy: bool| -> (R1CSProof, Vec<CompressedDecaf>) {
        let mut t = Transcript::new(b"phase two");
        let mut prover = Prover::new(&pc_gens, &mut t);
        let (commitments, vars): (Vec<_>, Vec<_>) = [(3, 100), (5, 200), (15, 300)]
            .iter()
            .map(|(v, blinding)| prover.commit(s(*v), s(*blinding)))
            .unzip();
        statement(&mut prover, [vars[0], vars[1], vars[2]], noisy).unwrap();
        (prover.prove(&bp_gens).unwrap(), commitments)
    };

    let verify = |proof: &R1CSProof,
                  commitments: &[CompressedDecaf],
                  noisy: bool|
     -> Result<(), R1CSError> {
        let mut t = Transcript::new(b"phase two");
        let mut verifier = Verifier::new(&mut t);
        let vars: Vec<_> = commitments.iter().map(|V| verifier.commit(*V)).collect();
        statement(&mut verifier, [vars[0], vars[1], vars[2]], noisy).unwrap();
        verifier.verify(proof, &pc_gens, &bp_gens)
    };

    // Every pairing of a prover and a verifier, with and without the
    // rolled-back work.
    for prover_is_noisy in [false, true] {
        let (proof, commitments) = prove(prover_is_noisy);
        for verifier_is_noisy in [false, true] {
            assert_eq!(
                verify(&proof, &commitments, verifier_is_noisy),
                Ok(()),
                "prover {}, verifier {}",
                prover_is_noisy,
                verifier_is_noisy
            );
        }
    }
}

// ---------------------------------------------------------------------
// The boundary between the two phases
// ---------------------------------------------------------------------

/// The checkpoint that the callback of `product_with_detour` returns to.
#[derive(Clone, Copy, Debug, PartialEq)]
enum ReturnTo {
    /// None: the callback does nothing at all.
    Nothing,
    /// A checkpoint that the callback takes itself, in the randomization
    /// phase.
    CallbackStart,
    /// A checkpoint of the first phase, taken after its gate.
    FirstPhaseAfterTheGate,
    /// A checkpoint of the first phase, taken before its gate.
    FirstPhaseBeforeTheGate,
}

/// `x * y = z` for committed variables, with a gate of the first phase.
///
/// On the way a block of the first phase is rolled back.  Then a callback
/// asks for a challenge, adds a gate and a constraint that cannot hold,
/// and rolls back to the checkpoint that `return_to` names.
fn product_with_detour<CS>(
    cs: &mut CS,
    vars: [Variable; 3],
    return_to: ReturnTo,
) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem + CheckpointableConstraintSystem,
    CS::RandomizedCS: CheckpointableConstraintSystem,
{
    let [x, y, z] = vars;

    // A rollback inside the first phase.
    let cp = cs.checkpoint();
    cs.transcript()
        .append_message(b"junk", b"of the first phase");
    let (_, _, out) = cs.multiply(x.into(), x.into());
    cs.constrain(out + 1u64);
    cs.specify_randomized_constraints(|_| unreachable!("the callback was rolled back"))?;
    cs.rollback(cp);

    let before_the_gate = cs.checkpoint();
    let (_, _, out) = cs.multiply(x.into(), y.into());
    cs.constrain(out - z);
    let after_the_gate = cs.checkpoint();

    cs.specify_randomized_constraints(move |cs| {
        let cp = match return_to {
            ReturnTo::Nothing => return Ok(()),
            ReturnTo::CallbackStart => cs.checkpoint(),
            ReturnTo::FirstPhaseAfterTheGate => after_the_gate,
            ReturnTo::FirstPhaseBeforeTheGate => before_the_gate,
        };
        let junk = cs.challenge_scalar(b"junk challenge");
        let (_, _, out) = cs.multiply(x + junk, y.into());
        cs.constrain(out + 1u64);
        cs.rollback(cp);
        Ok(())
    })
}

/// Proves `product_with_detour` for the values given.
fn prove_product(
    values: [u64; 3],
    return_to: ReturnTo,
) -> Result<(R1CSProof, Vec<CompressedDecaf>), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(2, 1);
    let mut t = Transcript::new(b"phase boundary");
    let mut prover = Prover::new(&pc_gens, &mut t);
    let (commitments, vars): (Vec<_>, Vec<_>) = values
        .iter()
        .zip([100u64, 200, 300])
        .map(|(v, blinding)| prover.commit(s(*v), s(blinding)))
        .unzip();
    product_with_detour(&mut prover, [vars[0], vars[1], vars[2]], return_to)?;
    Ok((prover.prove(&bp_gens)?, commitments))
}

/// Verifies a proof of `product_with_detour`.
fn verify_product(
    proof: &R1CSProof,
    commitments: &[CompressedDecaf],
    return_to: ReturnTo,
) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(2, 1);
    let mut t = Transcript::new(b"phase boundary");
    let mut verifier = Verifier::new(&mut t);
    let vars: Vec<_> = commitments.iter().map(|V| verifier.commit(*V)).collect();
    product_with_detour(&mut verifier, [vars[0], vars[1], vars[2]], return_to)?;
    verifier.verify(proof, &pc_gens, &bp_gens)
}

// A rollback inside the first phase and a rollback inside the
// randomization phase both leave a constraint system that proves and
// verifies, and that still says what it said.
#[test]
fn rollbacks_inside_each_phase_still_prove_and_verify() {
    let inside = [ReturnTo::Nothing, ReturnTo::CallbackStart];

    for prover_side in inside {
        let (proof, commitments) = prove_product([3, 5, 15], prover_side).unwrap();
        for verifier_side in inside {
            assert_eq!(
                verify_product(&proof, &commitments, verifier_side),
                Ok(()),
                "prover {:?}, verifier {:?}",
                prover_side,
                verifier_side
            );
        }

        // The statement is still checked: 3 * 5 is not 16.
        let (proof, commitments) = prove_product([3, 5, 16], prover_side).unwrap();
        for verifier_side in inside {
            assert_eq!(
                verify_product(&proof, &commitments, verifier_side),
                Err(R1CSError::VerificationError),
                "prover {:?}, verifier {:?}",
                prover_side,
                verifier_side
            );
        }
    }
}

// A callback must not return to a checkpoint of the first phase: the
// transcript of that checkpoint has not seen the commitments A_I1, A_O1
// and S1, and the challenges would no longer depend on them.  The prover
// refuses.
#[test]
#[should_panic(expected = "checkpoint taken before the randomization phase")]
fn prover_refuses_a_rollback_across_the_phase_boundary() {
    let _ = prove_product([3, 5, 15], ReturnTo::FirstPhaseAfterTheGate);
}

// The same with a checkpoint that would also take away a gate that the
// first phase has committed to.
#[test]
#[should_panic(expected = "checkpoint taken before the randomization phase")]
fn prover_refuses_a_rollback_across_the_phase_boundary_and_a_gate() {
    let _ = prove_product([3, 5, 15], ReturnTo::FirstPhaseBeforeTheGate);
}

// The verifier refuses as well, whatever the proof.
#[test]
#[should_panic(expected = "checkpoint taken before the randomization phase")]
fn verifier_refuses_a_rollback_across_the_phase_boundary() {
    let (proof, commitments) = prove_product([3, 5, 15], ReturnTo::Nothing).unwrap();
    let _ = verify_product(&proof, &commitments, ReturnTo::FirstPhaseAfterTheGate);
}

#[test]
#[should_panic(expected = "checkpoint taken before the randomization phase")]
fn verifier_refuses_a_rollback_across_the_phase_boundary_and_a_gate() {
    let (proof, commitments) = prove_product([3, 5, 15], ReturnTo::Nothing).unwrap();
    let _ = verify_product(&proof, &commitments, ReturnTo::FirstPhaseBeforeTheGate);
}

// ---------------------------------------------------------------------
// A checkpoint and the constraint system it was taken from
// ---------------------------------------------------------------------

/// Where the callback of one constraint system leaves a checkpoint for
/// the callback of another.
type Slot = Rc<RefCell<Option<Checkpoint>>>;

/// A constraint system with one gate of the first phase whose callback
/// leaves a checkpoint of the randomization phase in `slot`.
fn lender<CS>(
    cs: &mut CS,
    assignment: Option<(Scalar, Scalar)>,
    slot: Slot,
) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem,
    CS::RandomizedCS: CheckpointableConstraintSystem,
{
    cs.allocate_multiplier(assignment)?;
    cs.specify_randomized_constraints(move |cs| {
        *slot.borrow_mut() = Some(cs.checkpoint());
        Ok(())
    })
}

/// The same constraint system, whose callback rolls back to the
/// checkpoint that it finds in `slot`.
fn borrower<CS>(
    cs: &mut CS,
    assignment: Option<(Scalar, Scalar)>,
    slot: Slot,
) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem,
    CS::RandomizedCS: CheckpointableConstraintSystem,
{
    cs.allocate_multiplier(assignment)?;
    cs.specify_randomized_constraints(move |cs| {
        let cp = slot.borrow_mut().take().expect("a checkpoint");
        cs.rollback(cp);
        Ok(())
    })
}

/// Proves `lender` and returns the proof with the checkpoint that the
/// callback of the prover has left.
fn lend_as_prover() -> (R1CSProof, Slot) {
    let pc_gens = PedersenGens::default();
    let slot = Slot::default();
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"lender"));
    lender(&mut prover, Some((s(2), s(3))), slot.clone()).unwrap();
    let proof = prover.prove(&BulletproofGens::new(1, 1)).unwrap();
    assert!(slot.borrow().is_some());
    (proof, slot)
}

/// Verifies a proof of `lender` and returns the checkpoint that the
/// callback of the verifier has left.
fn lend_as_verifier(proof: &R1CSProof) -> Slot {
    let pc_gens = PedersenGens::default();
    let slot = Slot::default();
    let mut verifier = Verifier::new(Transcript::new(b"lender"));
    lender(&mut verifier, None, slot.clone()).unwrap();
    assert_eq!(
        verifier.verify(proof, &pc_gens, &BulletproofGens::new(1, 1)),
        Ok(())
    );
    assert!(slot.borrow().is_some());
    slot
}

// The lender and the borrower are the same statement over the same
// label, and their checkpoints are of the same phase and of the same
// size.  If the rollback were carried out, the borrower would go on
// with the transcript of the lender: with the commitments of another
// proof in it and with none of its own.  A prover refuses.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn prover_refuses_a_checkpoint_of_another_prover_in_the_randomization_phase() {
    let (_, slot) = lend_as_prover();

    let pc_gens = PedersenGens::default();
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"lender"));
    borrower(&mut prover, Some((s(2), s(3))), slot).unwrap();
    let _ = prover.prove(&BulletproofGens::new(1, 1));
}

// The verifier refuses as well, whatever the proof.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn verifier_refuses_a_checkpoint_of_another_verifier_in_the_randomization_phase() {
    let (proof, _) = lend_as_prover();
    let slot = lend_as_verifier(&proof);

    let pc_gens = PedersenGens::default();
    let mut verifier = Verifier::new(Transcript::new(b"lender"));
    borrower(&mut verifier, None, slot).unwrap();
    let _ = verifier.verify(&proof, &pc_gens, &BulletproofGens::new(1, 1));
}

// `Checkpoint` is one type for both sides, but a checkpoint of a prover
// is no checkpoint of a verifier.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn verifier_refuses_a_checkpoint_of_a_prover() {
    let (proof, slot) = lend_as_prover();

    let pc_gens = PedersenGens::default();
    let mut verifier = Verifier::new(Transcript::new(b"lender"));
    borrower(&mut verifier, None, slot).unwrap();
    let _ = verifier.verify(&proof, &pc_gens, &BulletproofGens::new(1, 1));
}

#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn prover_refuses_a_checkpoint_of_a_verifier() {
    let (proof, _) = lend_as_prover();
    let slot = lend_as_verifier(&proof);

    let pc_gens = PedersenGens::default();
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"lender"));
    borrower(&mut prover, Some((s(2), s(3))), slot).unwrap();
    let _ = prover.prove(&BulletproofGens::new(1, 1));
}

// The first phase is no different: two constraint systems that were
// created alike and have done nothing yet do not take each other's
// checkpoints.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn prover_refuses_a_checkpoint_of_another_prover_in_the_first_phase() {
    let pc_gens = PedersenGens::default();
    let other = Prover::new(&pc_gens, Transcript::new(b"twins"));
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"twins"));
    prover.rollback(other.checkpoint());
}

#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn verifier_refuses_a_checkpoint_of_another_verifier_in_the_first_phase() {
    let other = Verifier::new(Transcript::new(b"twins"));
    let mut verifier = Verifier::new(Transcript::new(b"twins"));
    verifier.rollback(other.checkpoint());
}

// A checkpoint of a constraint system with more gates used to make the
// prover's rollback fail on the bounds of a slice, and the verifier's
// rollback raise its count of gates.  Both are refused before anything
// is touched.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn prover_refuses_a_checkpoint_with_more_gates_than_it_has() {
    let pc_gens = PedersenGens::default();
    let mut other = Prover::new(&pc_gens, Transcript::new(b"twins"));
    other.allocate_multiplier(Some((s(2), s(3)))).unwrap();
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"twins"));
    prover.rollback(other.checkpoint());
}

#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn verifier_refuses_a_checkpoint_with_more_gates_than_it_has() {
    let mut other = Verifier::new(Transcript::new(b"twins"));
    other.allocate_multiplier(None).unwrap();
    let mut verifier = Verifier::new(Transcript::new(b"twins"));
    verifier.rollback(other.checkpoint());
}

// Dropping a constraint system does not free its checkpoints for the
// next one that is created.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn a_checkpoint_does_not_pass_to_the_next_constraint_system() {
    let cp = Verifier::new(Transcript::new(b"twins")).checkpoint();
    let mut verifier = Verifier::new(Transcript::new(b"twins"));
    verifier.rollback(cp);
}

// What makes a checkpoint fit is the constraint system and not the
// callback: a later callback of the same constraint system may return
// to a checkpoint of an earlier one.  The gates, the constraints and the
// challenges in between are gone on both sides, and the proof verifies.
#[test]
fn a_checkpoint_of_one_callback_is_good_in_the_next() {
    fn statement<CS>(cs: &mut CS, vars: [Variable; 3], detour: bool) -> Result<(), R1CSError>
    where
        CS: RandomizableConstraintSystem,
        CS::RandomizedCS: CheckpointableConstraintSystem,
    {
        let [x, y, z] = vars;
        let slot = Slot::default();

        if detour {
            let kept = slot.clone();
            cs.specify_randomized_constraints(move |cs| {
                *kept.borrow_mut() = Some(cs.checkpoint());
                // A challenge, a gate and a constraint that nobody could
                // satisfy.
                let junk = cs.challenge_scalar(b"junk challenge");
                let (_, _, out) = cs.multiply(x + junk, y.into());
                cs.constrain(out + 1u64);
                Ok(())
            })?;
        }

        cs.specify_randomized_constraints(move |cs| {
            if let Some(cp) = slot.borrow_mut().take() {
                cs.rollback(cp);
                assert_eq!(cs.metrics().multipliers, 0);
            }
            let c = cs.challenge_scalar(b"challenge");
            let (_, _, out) = cs.multiply(x + c, y.into());
            cs.constrain(out - z - y * c);
            Ok(())
        })
    }

    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(2, 1);

    let prove = |values: [u64; 3], detour: bool| -> (R1CSProof, Vec<CompressedDecaf>) {
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"two callbacks"));
        let (commitments, vars): (Vec<_>, Vec<_>) = values
            .iter()
            .zip([100u64, 200, 300])
            .map(|(v, blinding)| prover.commit(s(*v), s(blinding)))
            .unzip();
        statement(&mut prover, [vars[0], vars[1], vars[2]], detour).unwrap();
        (prover.prove(&bp_gens).unwrap(), commitments)
    };

    let verify = |proof: &R1CSProof, commitments: &[CompressedDecaf], detour: bool| {
        let mut verifier = Verifier::new(Transcript::new(b"two callbacks"));
        let vars: Vec<_> = commitments.iter().map(|V| verifier.commit(*V)).collect();
        statement(&mut verifier, [vars[0], vars[1], vars[2]], detour).unwrap();
        verifier.verify(proof, &pc_gens, &bp_gens)
    };

    for prover_detours in [false, true] {
        let (proof, commitments) = prove([3, 5, 15], prover_detours);
        let (false_proof, false_commitments) = prove([3, 5, 16], prover_detours);
        for verifier_detours in [false, true] {
            assert_eq!(
                verify(&proof, &commitments, verifier_detours),
                Ok(()),
                "prover {prover_detours}, verifier {verifier_detours}"
            );
            // The statement is still checked: 3 * 5 is not 16.
            assert_eq!(
                verify(&false_proof, &false_commitments, verifier_detours),
                Err(R1CSError::VerificationError),
                "prover {prover_detours}, verifier {verifier_detours}"
            );
        }
    }
}
