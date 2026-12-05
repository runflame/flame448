//! Definition of the constraint system trait.

use super::{LinearCombination, R1CSError, Variable};
use decaf448::scalar::Scalar;
use merlin::Transcript;

/// What a prover and a verifier have in common when they build a
/// constraint system.
///
/// The statement that an [`R1CSProof`](crate::r1cs::R1CSProof) proves is
/// not written down anywhere as data.  It is the sequence of calls made
/// on a constraint system: which gates were allocated and which linear
/// combinations were constrained, in which order.  The prover and the
/// verifier each make these calls on a constraint system of their own,
/// and the proof verifies only if the two sequences are the same.
///
/// The way to keep them the same is to write the calls once.  A gadget
/// is a function that is generic over `CS: ConstraintSystem`; the
/// prover runs it on a [`Prover`](crate::r1cs::Prover) and the verifier
/// runs the same function on a [`Verifier`](crate::r1cs::Verifier).  The
/// only difference between the two runs is that the prover passes
/// `Some(assignment)` where the verifier passes `None`.
pub trait ConstraintSystem {
    /// Gives access to the transcript of the proof.
    ///
    /// Whatever is appended to it before the constraint system is proved
    /// or verified becomes part of what the proof is bound to.  This is
    /// the way to bind the proof to data that did not exist yet when the
    /// constraint system was created.
    ///
    /// The transcript is for appending to.  Code that overwrites it, with
    /// a fresh transcript, with an earlier copy or with the transcript of
    /// another constraint system, takes away what the challenges of the
    /// proof depend on, and with it the soundness of the proof; nothing
    /// checks for this.  To undo work on a constraint system, transcript
    /// included, use the checkpoints of
    /// [`CheckpointableConstraintSystem`](crate::r1cs::CheckpointableConstraintSystem),
    /// which refuse what would do the same harm.
    fn transcript(&mut self) -> &mut Transcript;

    /// Allocates a multiplication gate and ties its inputs to two linear
    /// combinations.
    ///
    /// The three new variables `left`, `right` and `out` satisfy
    /// ```text
    /// left * right = out
    /// ```
    /// by the definition of a gate, and two linear constraints are added:
    /// ```text
    /// left = left_constraint
    /// right = right_constraint
    /// ```
    ///
    /// The prover computes the three assignments itself, from the values
    /// of the two linear combinations.
    ///
    /// Returns `(left, right, out)`, to be used in further constraints.
    fn multiply(
        &mut self,
        left: LinearCombination,
        right: LinearCombination,
    ) -> (Variable, Variable, Variable);

    /// Allocates one variable that is not constrained in any way.
    ///
    /// Such variables come from multiplication gates, two from each.  A
    /// first call allocates a new gate and returns its `left` variable.
    /// The next call returns the `right` variable of the same gate, and
    /// with it the output of the gate gets its value.  The call after
    /// that allocates a new gate again.
    ///
    /// If the constraint system is committed while a gate is half used,
    /// which happens at the end of each of the two phases, the `right`
    /// variable of that gate stays zero and the next call starts a new
    /// gate.
    ///
    /// The prover must give an assignment and fails with
    /// [`R1CSError::MissingAssignment`] without one.  The verifier
    /// ignores the argument.
    fn allocate(&mut self, assignment: Option<Scalar>) -> Result<Variable, R1CSError>;

    /// Allocates a multiplication gate whose inputs are not constrained.
    ///
    /// The three new variables `left`, `right` and `out` satisfy
    /// ```text
    /// left * right = out
    /// ```
    /// and nothing else is known about them.  The prover must give the
    /// assignments of `left` and `right`, and fails with
    /// [`R1CSError::MissingAssignment`] without them.  The verifier
    /// ignores the argument.
    ///
    /// Returns `(left, right, out)`, to be used in further constraints.
    fn allocate_multiplier(
        &mut self,
        input_assignments: Option<(Scalar, Scalar)>,
    ) -> Result<(Variable, Variable, Variable), R1CSError>;

    /// Reports how many gates and constraints the constraint system
    /// holds at the moment.
    fn metrics(&self) -> crate::r1cs::Metrics;

    /// Adds the linear constraint
    /// ```text
    /// lc = 0
    /// ```
    ///
    /// Nothing is checked at the time of the call, not even by the
    /// prover, who could: a linear combination that is not zero under
    /// the prover's assignments gives a proof that does not verify.  A
    /// variable that the constraint system has not allocated makes
    /// proving or verification panic.
    fn constrain(&mut self, lc: LinearCombination);
}

/// A constraint system that can take constraints which depend on
/// challenges.
///
/// This is not a bound for gadgets.  A gadget that needs no challenge
/// asks for `CS: ConstraintSystem`, and a gadget that needs one asks for
/// `CS: RandomizedConstraintSystem`, which makes it usable only inside
/// the randomization phase.  The present trait is for the code that puts
/// the gadgets together: it opens the randomization phase for them.
pub trait RandomizableConstraintSystem: ConstraintSystem {
    /// The type of this constraint system while it is in the
    /// randomization phase.
    type RandomizedCS: RandomizedConstraintSystem;

    /// Registers a callback that adds variables and constraints with the
    /// help of challenges.
    ///
    /// The callback is stored and the call returns `Ok(())`.  The
    /// callbacks run later, in the order in which they were given, when
    /// the constraint system is proved or verified: after the variables
    /// of the first phase have been committed, so that the challenges
    /// depend on them.  An error that a callback returns is then the
    /// result of proving or verification.
    ///
    /// ### Usage
    ///
    /// The callback receives the constraint system in its randomization
    /// phase and asks it for as many challenges as it needs:
    ///
    /// ```text
    /// cs.specify_randomized_constraints(move |cs| {
    ///     let z = cs.challenge_scalar(b"some challenge");
    ///     // ...
    /// })
    /// ```
    fn specify_randomized_constraints<F>(&mut self, callback: F) -> Result<(), R1CSError>
    where
        F: 'static + FnOnce(&mut Self::RandomizedCS) -> Result<(), R1CSError>;
}

/// A constraint system in its second phase, in which challenges are
/// available.
///
/// It is a [`ConstraintSystem`] as well, so that gadgets compose: a
/// gadget written for `CS: ConstraintSystem` works in either phase.
pub trait RandomizedConstraintSystem: ConstraintSystem {
    /// Produces a challenge scalar.
    ///
    /// The challenge is read from the transcript: 112 bytes under
    /// `label`, reduced modulo the order of the group.  It depends on
    /// the commitments to all the high-level variables and to all the
    /// low-level variables of the first phase.
    ///
    /// ### Usage
    ///
    /// The method can only be called inside a callback given to
    /// `specify_randomized_constraints`, because nothing else ever holds
    /// a constraint system of this kind.  It can be called any number
    /// of times.
    ///
    /// ```text
    /// cs.specify_randomized_constraints(move |cs| {
    ///     let z = cs.challenge_scalar(b"some challenge");
    ///     // ...
    /// })
    /// ```
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar;
}
