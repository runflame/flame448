//! What a checkpoint does that is used out of order.
//!
//! A checkpoint is refused by `rollback` if it comes from another
//! constraint system, and in a callback if it was taken before the
//! randomization phase.  A third condition is named in the documentation
//! of `Checkpoint` and is not checked: the constraint system must not
//! have been rolled back, in the meantime, to a state from before the
//! checkpoint was taken.  This file pins what happens when it has been.
//! None of it is a feature.
//!
//! A checkpoint of the first phase holds a transcript with the
//! commitments `V` that had been made when it was taken.  If the
//! constraint system returns to an earlier state, makes other commitments
//! and then goes "back" to that checkpoint, the list of commitments is
//! the new one and the transcript is the old one: the commitments that
//! the proof is about are in no message.  A prover can then choose them
//! after the challenges, and a verifier whose circuit makes these calls
//! accepts a statement that is false.  This is the harm that the two
//! refusals of `rollback` are there to prevent, reached by a checkpoint
//! of the same constraint system and of the same phase.
//!
//! The forgery is weaker than the ones of `soundness_r1cs.rs` in one
//! respect: the forger does not get a proof for commitments that were
//! fixed beforehand.  It chooses one of the committed values after it has
//! seen the challenge `z`, and knows the openings of all of them.
//!
//! If the order of checkpoints is checked one day, the tests that assert
//! `Ok(())` for the forged proof have to turn into tests of the refusal.

#![cfg(feature = "yoloproofs")]
#![allow(non_snake_case)]

mod soundness_support;

use std::panic::{catch_unwind, AssertUnwindSafe};

use bulletproofs::r1cs::{
    CheckpointableConstraintSystem, ConstraintSystem, Prover, R1CSError, R1CSProof, Variable,
    Verifier,
};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use soundness_support::*;

const LABEL: &[u8] = b"stale checkpoint";

fn s(x: u64) -> Scalar {
    Scalar::from(x)
}

/// `v0 * v1 = v2` with one gate of the first phase and no callback.
fn product<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable]) {
    let (_, _, out) = cs.multiply(v[0].into(), v[1].into());
    cs.constrain(out - v[2]);
}

/// How a verifier comes to hold the three commitments of the statement.
#[derive(Clone, Copy, Debug)]
enum Route {
    /// It commits to them and does nothing else.
    Straight,
    /// It takes a checkpoint, commits to three others, rolls back, and
    /// commits to the three of the statement.  This is the use that
    /// checkpoints are made for.
    InOrder,
    /// It takes a checkpoint, commits to three others, takes a second
    /// checkpoint, rolls back to the first, commits to the three of the
    /// statement, and rolls back to the second.
    Stale,
    /// The same with `try_block` in the place of the second checkpoint:
    /// the block rolls back to the first checkpoint, commits to the
    /// three of the statement and fails.
    StaleInATryBlock,
}

/// Brings a verifier to the statement by the given route and verifies.
fn verify(
    route: Route,
    others: &[CompressedDecaf],
    V: &[CompressedDecaf],
    proof: &R1CSProof,
) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(1, 1);
    let mut verifier = Verifier::new(Transcript::new(LABEL));

    let vars: Vec<Variable> = match route {
        Route::Straight => V.iter().map(|V| verifier.commit(*V)).collect(),
        Route::InOrder => {
            let first = verifier.checkpoint();
            for X in others {
                verifier.commit(*X);
            }
            verifier.rollback(first);
            V.iter().map(|V| verifier.commit(*V)).collect()
        }
        Route::Stale => {
            let first = verifier.checkpoint();
            for X in others {
                verifier.commit(*X);
            }
            let second = verifier.checkpoint();
            verifier.rollback(first);
            let vars = V.iter().map(|V| verifier.commit(*V)).collect();
            verifier.rollback(second);
            vars
        }
        Route::StaleInATryBlock => {
            let first = verifier.checkpoint();
            for X in others {
                verifier.commit(*X);
            }
            let mut vars = Vec::new();
            let res: Result<(), ()> = verifier.try_block(|cs| {
                cs.rollback(first);
                vars = V.iter().map(|V| cs.commit(*V)).collect();
                Err(())
            });
            assert_eq!(res, Err(()));
            vars
        }
    };

    product(&mut verifier, &vars);
    verifier.verify(proof, &pc_gens, &bp_gens)
}

/// A forged proof of `v0 * v1 = v2`.
struct Forgery {
    /// The commitments of the attempt that was given up.  They are in
    /// the transcript of the stale checkpoint.
    others: Vec<CompressedDecaf>,
    /// The commitments of the statement.  They are in no message.
    V: Vec<CompressedDecaf>,
    /// What the commitments of the statement open to.
    v: [Scalar; 3],
    proof: R1CSProof,
}

/// The forger replays the transcript that the stale checkpoint brings
/// back: the label, the separator and the commitments of the attempt
/// that was given up.  It commits to honest wires `3 * 5 = 15`, reads
/// `z`, and only then chooses the statement: `v0 = 3`, `v2 = 16` and the
/// `v1` for which the one weighted sum of the three constraints holds.
/// From there on the proof is made as an honest prover makes it.
fn forge() -> Forgery {
    let mut rng = ChaCha20Rng::seed_from_u64(20261205);
    let mut random = || Scalar::random(&mut rng);
    let (B, B_blinding) = pedersen_bases();
    let commit = |value: Scalar, blinding: Scalar| (B * value + B_blinding * blinding).compress();
    let G = chain(b'G', 0, 1)[0];
    let H = chain(b'H', 0, 1)[0];

    let others: Vec<CompressedDecaf> = (0..3).map(|_| commit(random(), random())).collect();

    // The gate, and the commitments of the first phase to it.
    let (a_L, a_R, a_O) = (s(3), s(5), s(15));
    let (i_blinding, o_blinding, s_blinding) = (random(), random(), random());
    let (s_L, s_R) = (random(), random());
    let A_I1 = (G * a_L + H * a_R + B_blinding * i_blinding).compress();
    let A_O1 = (G * a_O + B_blinding * o_blinding).compress();
    let S1 = (G * s_L + H * s_R + B_blinding * s_blinding).compress();

    let mut t = Transcript::new(LABEL);
    t.append_message(b"dom-sep", b"r1cs v1");
    for X in &others {
        t.append_message(b"V", X.as_bytes());
    }
    t.append_u64(b"m", 3);
    t.append_message(b"A_I1", A_I1.as_bytes());
    t.append_message(b"A_O1", A_O1.as_bytes());
    t.append_message(b"S1", S1.as_bytes());
    t.append_message(b"dom-sep", b"r1cs-1phase");
    t.append_message(b"A_I2", &[0u8; ELEMENT]);
    t.append_message(b"A_O2", &[0u8; ELEMENT]);
    t.append_message(b"S2", &[0u8; ELEMENT]);
    let _y = challenge(&mut t, b"y");
    let z = challenge(&mut t, b"z");

    // The three constraints, weighted with z, z^2 and z^3:
    //   v0 - a_L = 0,  v1 - a_R = 0,  a_O - v2 = 0.
    // With a_L = v0 = 3, a_R = 5, a_O = 15 and v2 = 16 their sum is
    //   z^2 (v1 - 5) - z^3 = 0.
    let v = [s(3), s(5) + z, s(16)];
    let v_blinding = [random(), random(), random()];
    let V: Vec<CompressedDecaf> = (0..3).map(|i| commit(v[i], v_blinding[i])).collect();

    let (w_L, w_R, w_O) = (-z, -(z * z), z * z * z);
    let w_V = [-z, -(z * z), z * z * z];
    // One gate: y^0 = 1.
    let delta = w_R * w_L;

    // l(X) = l1 X + l2 X^2 + l3 X^3 and r(X) = r0 + r1 X + r3 X^3.
    let (l1, l2, l3) = (a_L + w_R, a_O, s_L);
    let (r0, r1, r3) = (w_O - Scalar::ONE, a_R + w_L, s_R);
    let t2 = l1 * r1 + l2 * r0;
    assert_eq!(
        t2,
        dot(&w_V, &v) + delta,
        "the weighted sum of the constraints holds"
    );
    let t_coeff = [
        l1 * r0,
        l2 * r1 + l3 * r0,
        l1 * r3 + l3 * r1,
        l2 * r3,
        l3 * r3,
    ];
    let t_blinding = [random(), random(), random(), random(), random()];
    let T: Vec<CompressedDecaf> = (0..5).map(|i| commit(t_coeff[i], t_blinding[i])).collect();
    for (label, T_i) in [b"T_1", b"T_3", b"T_4", b"T_5", b"T_6"].iter().zip(&T) {
        t.append_message(*label, T_i.as_bytes());
    }
    let _u = challenge(&mut t, b"u");
    let x = challenge(&mut t, b"x");
    let x_pow = powers(&x, 7);

    let mut t_x = x_pow[2] * t2;
    let mut t_x_blinding = x_pow[2] * dot(&w_V, &v_blinding);
    for (i, degree) in [1usize, 3, 4, 5, 6].into_iter().enumerate() {
        t_x += x_pow[degree] * t_coeff[i];
        t_x_blinding += x_pow[degree] * t_blinding[i];
    }
    let e_blinding = x * i_blinding + x_pow[2] * o_blinding + x_pow[3] * s_blinding;

    // With one gate the inner product argument has no rounds: its two
    // scalars are l(x) and r(x).
    let a = l1 * x + l2 * x_pow[2] + l3 * x_pow[3];
    let b = r0 + r1 * x + r3 * x_pow[3];
    assert_eq!(a * b, t_x);

    // The version byte of a proof without second-phase commitments.
    let mut bytes = vec![0u8];
    for point in [A_I1, A_O1, S1].iter().chain(T.iter()) {
        bytes.extend_from_slice(point.as_bytes());
    }
    for scalar in [t_x, t_x_blinding, e_blinding, a, b] {
        bytes.extend_from_slice(scalar.as_bytes());
    }
    let proof = R1CSProof::from_bytes(&bytes).expect("a well-formed proof");

    Forgery {
        others,
        V,
        v,
        proof,
    }
}

// The statement of the forged proof is false, and a verifier that keeps
// its checkpoints in order refuses the proof, with or without a
// rollback on the way.
#[test]
fn the_forged_proof_is_rejected_when_checkpoints_are_used_in_order() {
    let f = forge();
    assert_eq!(f.v[0], s(3));
    assert_eq!(f.v[2], s(16));
    assert_ne!(f.v[0] * f.v[1], f.v[2], "3 * v1 is not 16");

    for route in [Route::Straight, Route::InOrder] {
        assert_eq!(
            verify(route, &f.others, &f.V, &f.proof),
            Err(R1CSError::VerificationError),
            "{route:?}"
        );
    }
}

// OPEN DOOR.  The stale checkpoint is one of the same constraint system
// and of the same phase, so `rollback` carries it out, and the verifier
// accepts the false statement.
#[test]
fn a_stale_checkpoint_is_carried_out_and_the_forged_proof_is_accepted() {
    let f = forge();
    assert_ne!(f.v[0] * f.v[1], f.v[2]);
    assert_eq!(verify(Route::Stale, &f.others, &f.V, &f.proof), Ok(()));
}

// OPEN DOOR.  `try_block` takes and uses its checkpoint inside one call,
// but the block can make that checkpoint stale: it rolls back to an
// earlier one and fails.
#[test]
fn a_try_block_can_make_its_own_checkpoint_stale() {
    let f = forge();
    assert_eq!(
        verify(Route::StaleInATryBlock, &f.others, &f.V, &f.proof),
        Ok(())
    );
}

// Nothing draws attention to the mistake.  A prover whose circuit makes
// the same calls produces a proof, and the verifier with the same
// circuit accepts it.  Only a verifier that goes straight refuses: the
// two do not have the same transcript.
#[test]
fn an_honest_round_trip_does_not_notice_a_stale_checkpoint() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(1, 1);

    let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
    let first = prover.checkpoint();
    let others: Vec<CompressedDecaf> = (0..3)
        .map(|i| prover.commit(s(100 + i), s(200 + i)).0)
        .collect();
    let second = prover.checkpoint();
    prover.rollback(first);
    let (V, vars): (Vec<_>, Vec<_>) = [3u64, 5, 15]
        .iter()
        .map(|v| prover.commit(s(*v), s(300 + v)))
        .unzip();
    prover.rollback(second);
    product(&mut prover, &vars);
    let proof = prover.prove(&bp_gens).expect("enough generators");

    assert_eq!(verify(Route::Stale, &others, &V, &proof), Ok(()));
    assert_eq!(
        verify(Route::Straight, &others, &V, &proof),
        Err(R1CSError::VerificationError)
    );
}

// A stale checkpoint that recorded more gates than there are now: the
// verifier takes the count for its own, the prover fails on the bounds
// of its vectors.  The two sides of one circuit part ways.
#[test]
fn a_stale_checkpoint_with_more_gates_stops_the_prover_only() {
    let mut verifier = Verifier::new(Transcript::new(LABEL));
    let first = verifier.checkpoint();
    verifier.allocate_multiplier(None).unwrap();
    let second = verifier.checkpoint();
    verifier.rollback(first);
    assert_eq!(verifier.metrics().multipliers, 0);
    verifier.rollback(second);
    // A gate that no call has allocated since the rollback.
    assert_eq!(verifier.metrics().multipliers, 1);

    let pc_gens = PedersenGens::default();
    let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
    let first = prover.checkpoint();
    prover.allocate_multiplier(Some((s(2), s(3)))).unwrap();
    let second = prover.checkpoint();
    prover.rollback(first);
    let res = catch_unwind(AssertUnwindSafe(|| prover.rollback(second)));
    let message = res
        .expect_err("the prover panics")
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    // Not one of the two refusals of `rollback`: the panic comes from
    // a slice of the assignments.
    assert!(!message.is_empty());
    assert!(!message.contains("checkpoint"), "{message}");
}
