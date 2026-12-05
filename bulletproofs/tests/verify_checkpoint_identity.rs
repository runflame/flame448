//! A checkpoint and the constraint system it was taken from: cases that
//! `checkpoint.rs` and `soundness_r1cs.rs` leave out.
//!
//! - the traits of `Checkpoint` that a consumer relies on when it stores
//!   checkpoints (flamevm keeps one in every call frame);
//! - a checkpoint that travels through another thread;
//! - two constraint systems that are alive at once, one inside a
//!   callback of the other;
//! - a checkpoint that outlives its constraint system, against many
//!   constraint systems that are created after it;
//! - `commit_checkpoint`, which checks nothing.

#![cfg(feature = "yoloproofs")]

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

use bulletproofs::r1cs::{
    Checkpoint, CheckpointableConstraintSystem, ConstraintSystem, Prover, R1CSError, R1CSProof,
    RandomizableConstraintSystem, RandomizedConstraintSystem, Verifier,
};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::scalar::Scalar;
use merlin::Transcript;

const FOREIGN: &str = "rollback to a checkpoint of another constraint system";
const EARLIER_PHASE: &str = "rollback to a checkpoint taken before the randomization phase";

fn s(x: u64) -> Scalar {
    Scalar::from(x)
}

/// The message of the panic of `f`.  Fails if `f` returns.
fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(_) => panic!("no panic"),
        Err(payload) => payload,
    };
    if let Some(message) = payload.downcast_ref::<&str>() {
        message.to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        String::new()
    }
}

/// The verifier's side of a randomization phase.
type Callback<'a> = &'a mut <Verifier<Transcript> as RandomizableConstraintSystem>::RandomizedCS;

/// A proof for the constraint system of `verify_with`: one gate of the
/// first phase and a callback that adds nothing.
fn proof(label: &'static [u8]) -> R1CSProof {
    let pc_gens = PedersenGens::default();
    let mut prover = Prover::new(&pc_gens, Transcript::new(label));
    prover.allocate_multiplier(Some((s(2), s(3)))).unwrap();
    prover.specify_randomized_constraints(|_| Ok(())).unwrap();
    prover.prove(&BulletproofGens::new(1, 1)).unwrap()
}

/// Verifies `proof` with a verifier of one gate whose callback is
/// `callback`.
fn verify_with<F>(label: &'static [u8], proof: &R1CSProof, callback: F) -> Result<(), R1CSError>
where
    F: 'static + FnOnce(Callback<'_>) -> Result<(), R1CSError>,
{
    let pc_gens = PedersenGens::default();
    let mut verifier = Verifier::new(Transcript::new(label));
    verifier.allocate_multiplier(None).unwrap();
    verifier.specify_randomized_constraints(callback).unwrap();
    verifier.verify(proof, &pc_gens, &BulletproofGens::new(1, 1))
}

// `Checkpoint` is `Send` and `Sync`, as it is in the original, where it
// holds nothing but a transcript and numbers: the identity that it
// carries now must not take that away.  And it cannot be cloned, so a
// `rollback` uses its checkpoint up.
#[test]
fn checkpoint_is_send_and_sync_and_not_clone() {
    fn send_and_sync<T: Send + Sync + 'static>() {}
    send_and_sync::<Checkpoint>();

    // With an implementation of `Clone` the type parameter of `Probe`
    // could not be inferred and this would not compile.
    trait Probe<A> {
        fn probe() {}
    }
    impl<T> Probe<()> for T {}
    struct Cloned;
    impl<T: Clone> Probe<Cloned> for T {}
    <Checkpoint as Probe<_>>::probe();
}

// A checkpoint can leave its thread and come back: it is still a
// checkpoint of its constraint system.  One that was made elsewhere, of
// a constraint system that lived and died there, is one of another.
#[test]
fn a_checkpoint_travels_through_another_thread() {
    let pc_gens = PedersenGens::default();
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"threads"));
    let cp = prover.checkpoint();
    prover.allocate_multiplier(Some((s(2), s(3)))).unwrap();
    let cp = std::thread::spawn(move || cp).join().unwrap();
    prover.rollback(cp);
    assert_eq!(prover.metrics().multipliers, 0);

    let made_elsewhere =
        std::thread::spawn(|| Verifier::new(Transcript::new(b"threads")).checkpoint())
            .join()
            .unwrap();
    let mut verifier = Verifier::new(Transcript::new(b"threads"));
    assert_eq!(panic_message(|| verifier.rollback(made_elsewhere)), FOREIGN);
}

// A verification that runs inside the callback of another one is
// another constraint system, however alike the two are: same label,
// same gates, same proof.  Its checkpoints, of either phase, are
// refused by the outer one.
#[test]
fn a_verification_inside_a_callback_keeps_its_checkpoints_to_itself() {
    let proof = proof(b"nested");

    for which in 0..2 {
        let inner_proof = proof.clone();
        let message = panic_message(|| {
            verify_with(b"nested", &proof, move |outer| {
                // [0] is of the first phase of the inner verification,
                // [1] of its randomization phase.
                let taken: Rc<RefCell<Vec<Checkpoint>>> = Rc::default();
                let kept = taken.clone();

                let pc_gens = PedersenGens::default();
                let mut inner = Verifier::new(Transcript::new(b"nested"));
                inner.allocate_multiplier(None).unwrap();
                taken.borrow_mut().push(inner.checkpoint());
                inner
                    .specify_randomized_constraints(move |callback| {
                        kept.borrow_mut().push(callback.checkpoint());
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(
                    inner.verify(&inner_proof, &pc_gens, &BulletproofGens::new(1, 1)),
                    Ok(())
                );

                let cp = taken.borrow_mut().remove(which);
                outer.rollback(cp);
                Ok(())
            })
        });
        // The checkpoint of the first phase is wrong twice over, and
        // which of the two refusals speaks first is not promised.
        assert!(
            message == FOREIGN || (which == 0 && message == EARLIER_PHASE),
            "checkpoint {which}: {message}"
        );
    }
}

// The outer verification is not disturbed by the inner one: a
// checkpoint that its callback took before is good afterwards, and the
// proof verifies.
#[test]
fn a_verification_inside_a_callback_leaves_the_outer_checkpoints_alone() {
    let proof = proof(b"nested");
    let inner_proof = proof.clone();

    let res = verify_with(b"nested", &proof, move |outer| {
        let own = outer.checkpoint();
        let _ = outer.challenge_scalar(b"to be rolled back");
        outer.allocate_multiplier(None)?;

        assert_eq!(verify_with(b"nested", &inner_proof, |_| Ok(())), Ok(()));

        outer.rollback(own);
        Ok(())
    });
    assert_eq!(res, Ok(()));
}

// A checkpoint that is still held keeps its constraint system apart
// from every one that is created later, not only from the next: none of
// the later ones takes it.  The later ones are kept alive, so that each
// of them has an identity of its own while the checkpoint is tried.
#[test]
fn a_checkpoint_of_a_dead_system_fits_none_of_the_later_ones() {
    let mut later = Vec::new();
    for round in 0..64 {
        let cp = Verifier::new(Transcript::new(b"later")).checkpoint();
        for _ in 0..4 {
            later.push(Verifier::new(Transcript::new(b"later")));
        }
        let verifier = &mut later[round * 4];
        assert_eq!(
            panic_message(|| verifier.rollback(cp)),
            FOREIGN,
            "round {round}"
        );
    }

    // The same in the randomization phase: the checkpoint is one of the
    // callback of a verification that is over.
    let proof = proof(b"later");
    let slot: Rc<RefCell<Option<Checkpoint>>> = Rc::default();
    let kept = slot.clone();
    assert_eq!(
        verify_with(b"later", &proof, move |cs| {
            *kept.borrow_mut() = Some(cs.checkpoint());
            Ok(())
        }),
        Ok(())
    );
    for round in 0..8 {
        let found = slot.clone();
        let left = slot.clone();
        let message = panic_message(|| {
            verify_with(b"later", &proof, move |cs| {
                let cp = found.borrow_mut().take().expect("a checkpoint");
                // The next round needs a checkpoint of this verification.
                *left.borrow_mut() = Some(cs.checkpoint());
                cs.rollback(cp);
                Ok(())
            })
        });
        assert_eq!(message, FOREIGN, "round {round}");
    }
}

// `commit_checkpoint` drops its argument and looks at nothing: given a
// checkpoint of another constraint system it does not panic, and the
// constraint system is as it was.
#[test]
fn commit_checkpoint_does_not_look_at_the_checkpoint() {
    let mut other = Verifier::new(Transcript::new(b"commit"));
    other.allocate_multiplier(None).unwrap();
    other.allocate_multiplier(None).unwrap();

    let mut verifier = Verifier::new(Transcript::new(b"commit"));
    verifier.allocate_multiplier(None).unwrap();
    verifier.commit_checkpoint(other.checkpoint());
    assert_eq!(verifier.metrics().multipliers, 1);
}
