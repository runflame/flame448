//! Checkpoint / rollback support for R1CS constraint systems.
//!
//! A [`Checkpoint`] remembers the state of a constraint system at one
//! moment.  It is taken with
//! [`CheckpointableConstraintSystem::checkpoint`].  The constraint system
//! is then changed at will, and afterwards the checkpoint is either
//!
//! - dropped, or handed to
//!   [`commit_checkpoint`](CheckpointableConstraintSystem::commit_checkpoint),
//!   which keeps the changes, or
//! - handed to [`rollback`](CheckpointableConstraintSystem::rollback),
//!   which undoes them.
//!
//! Building a constraint system only ever appends: to the lists of gates,
//! of committed variables, of constraints and of deferred callbacks.  The
//! transcript and the marker of a half-used gate are the only things that
//! change in place.  A checkpoint is therefore small: four lengths, the
//! marker, the phase it was taken in, a reference to the identity of
//! its constraint system, and a copy of the Merlin transcript, which is
//! about 200 bytes.  A rollback cuts the lists back to the remembered
//! lengths without giving up their memory.
//!
//! A checkpoint is good for the constraint system it was taken from and
//! for no other, and it does not outlive the phase it was taken in.  A
//! transcript holds what the challenges of one proof depend on.  The
//! transcript of another constraint system holds the commitments of
//! another proof.  The transcript of a first-phase checkpoint holds no
//! commitments to the variables of the first phase at all, which the
//! challenges of the randomization phase must depend on.  Neither may
//! take the place of the transcript that a constraint system has built
//! up.  See [`CheckpointableConstraintSystem::rollback`].

use alloc::sync::Arc;

use merlin::Transcript;

use super::ConstraintSystem;

/// What tells one constraint system from every other.
///
/// A `Prover` or a `Verifier` makes one when it is created and keeps it
/// through both of its phases.  Each of its checkpoints holds a clone.
///
/// The identity is an allocation, and two identities are the same if
/// they are the same allocation: one is a clone of the other.  Nothing
/// is counted and nothing is shared between constraint systems.  An
/// allocation that a checkpoint still holds is not given out again, so a
/// checkpoint never fits a constraint system that was created later.
#[derive(Clone)]
pub(super) struct SystemId(Arc<()>);

impl SystemId {
    /// An identity that is different from every other one in existence.
    pub(super) fn new() -> Self {
        SystemId(Arc::new(()))
    }

    fn is(&self, other: &SystemId) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// The state of a constraint system at one moment, in a fixed and small
/// amount of memory.
///
/// The same type serves the `Prover` and the `Verifier`.  Where the
/// prover has vectors of assignments, the verifier has counters, and the
/// fields hold the lengths of the former or the values of the latter.
///
/// A checkpoint belongs to the constraint system it was taken from.  It
/// can be rolled back to by that constraint system only, only in the
/// phase in which it was taken, and only while the constraint system has
/// not been rolled back to an earlier state.  The first two conditions
/// are checked, and [`rollback`](CheckpointableConstraintSystem::rollback)
/// panics if one of them does not hold.
pub struct Checkpoint {
    /// The constraint system that the checkpoint was taken from.
    pub(super) system: SystemId,
    /// Whether the checkpoint was taken in the randomization phase, by a
    /// callback of `specify_randomized_constraints`.
    pub(super) randomized: bool,
    pub(super) transcript: Transcript,
    pub(super) pending_multiplier: Option<usize>,
    pub(super) n_constraints: usize,
    /// Number of multiplication gates: the length of `a_L` for the
    /// prover, `num_vars` for the verifier.
    pub(super) n_multipliers: usize,
    /// Number of committed variables: the length of `v` for the prover
    /// and of `V` for the verifier.
    pub(super) n_committed: usize,
    pub(super) n_deferred: usize,
}

impl Checkpoint {
    /// Lets through a checkpoint of the constraint system `system` and
    /// panics on a checkpoint of any other.  Every constraint system
    /// calls this with its own identity before it rolls back.
    pub(super) fn assert_taken_from(&self, system: &SystemId) {
        assert!(
            self.system.is(system),
            "rollback to a checkpoint of another constraint system"
        );
    }

    /// Lets through a checkpoint of the randomization phase and panics on
    /// one of the first phase.  The constraint systems of the
    /// randomization phase call this before they roll back.
    pub(super) fn assert_randomized(&self) {
        assert!(
            self.randomized,
            "rollback to a checkpoint taken before the randomization phase"
        );
    }
}

/// Constraint systems whose state can be saved and restored in constant
/// time and memory.
pub trait CheckpointableConstraintSystem: ConstraintSystem {
    /// Records the present state of the constraint system.  The
    /// transcript is copied; nothing else is allocated.
    fn checkpoint(&self) -> Checkpoint;

    /// Returns the constraint system to the state that `cp` recorded.
    /// The gates, committed variables, constraints and callbacks added
    /// since then are removed, and the transcript is the one of that
    /// moment again.  The vectors keep their capacity.
    ///
    /// # Panics
    ///
    /// A checkpoint is good for the constraint system it was taken from.
    /// A `Prover` and a `Verifier`, in either phase, panic if they are
    /// asked to roll back to a checkpoint of another constraint system:
    /// of another `Prover` or `Verifier`, however alike the two may be.
    ///
    /// A checkpoint is good for the phase in which it was taken.  The
    /// constraint system that a callback of
    /// [`specify_randomized_constraints`] receives panics if it is asked
    /// to roll back to a checkpoint that was taken before the
    /// randomization phase began.
    ///
    /// Both rules keep the transcript in place that the challenges of
    /// the proof have to depend on.  When the randomization phase
    /// begins, the prover has committed to the variables of the first
    /// phase, and the commitments `A_I1`, `A_O1` and `S1` have gone into
    /// the transcript.  The challenges of the randomization phase, and
    /// all the challenges of the proof after them, are sound only
    /// because they depend on these commitments.  The transcript of an
    /// earlier checkpoint does not contain them.  The transcript of a
    /// checkpoint of another constraint system contains the commitments
    /// of another proof, which a prover is free to have chosen long
    /// before.  A rollback to either would let a prover choose the
    /// commitments of its proof after the challenges, and prove false
    /// statements.  The refusal is a panic and not an error because the
    /// call is a mistake in the code of the circuit, which the prover and
    /// the verifier share, and not something a proof can cause.
    ///
    /// Inside one phase of one constraint system there is no
    /// restriction: a checkpoint of the first phase is rolled back to in
    /// the first phase, and a callback rolls back to checkpoints that the
    /// callbacks of the same constraint system have taken.
    ///
    /// What is not checked is the order.  A checkpoint that was taken
    /// after the state the constraint system has been rolled back to in
    /// the meantime must not be used any more.
    ///
    /// [`specify_randomized_constraints`]: super::RandomizableConstraintSystem::specify_randomized_constraints
    fn rollback(&mut self, cp: Checkpoint);

    /// Gives up a checkpoint and keeps everything that was done since it
    /// was taken.  Dropping the checkpoint has the same effect; the
    /// method exists as the counterpart of `rollback`.
    fn commit_checkpoint(&mut self, cp: Checkpoint) {
        drop(cp);
    }

    /// Runs `f` on the constraint system.  If `f` returns an error, the
    /// constraint system is rolled back to the state it had before the
    /// call.  The checkpoint is taken and used inside the call, in one
    /// phase, so the restriction of [`rollback`](Self::rollback) never
    /// applies to it.
    fn try_block<F, R, E>(&mut self, f: F) -> Result<R, E>
    where
        F: FnOnce(&mut Self) -> Result<R, E>,
        Self: Sized,
    {
        let cp = self.checkpoint();
        match f(self) {
            Ok(v) => {
                self.commit_checkpoint(cp);
                Ok(v)
            }
            Err(e) => {
                self.rollback(cp);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identity_is_the_same_as_its_clones_and_as_nothing_else() {
        let a = SystemId::new();
        let b = SystemId::new();

        assert!(a.is(&a));
        assert!(a.is(&a.clone()));
        assert!(a.clone().is(&a));
        assert!(!a.is(&b));
        assert!(!b.is(&a));
    }

    #[test]
    fn an_identity_that_is_still_held_is_not_given_out_again() {
        // The clone is what a checkpoint holds when its constraint
        // system is gone.
        let held = SystemId::new().clone();
        let later: Vec<SystemId> = (0..1000).map(|_| SystemId::new()).collect();
        assert!(later.iter().all(|id| !id.is(&held)));
    }
}
