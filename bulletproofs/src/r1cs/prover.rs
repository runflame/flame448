#![allow(non_snake_case)]

use core::borrow::{Borrow, BorrowMut};
use core::iter;
use core::mem;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::{Identity, MultiscalarMul};
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use super::checkpoint::SystemId;
use super::{
    Checkpoint, CheckpointableConstraintSystem, ConstraintSystem, LinearCombination, R1CSProof,
    RandomizableConstraintSystem, RandomizedConstraintSystem, Variable,
};

use crate::errors::R1CSError;
use crate::generators::{BulletproofGens, PedersenGens};
use crate::inner_product_proof::InnerProductProof;
use crate::r1cs::Metrics;
use crate::transcript::TranscriptProtocol;
use crate::util;

/// A callback that waits for the randomization phase.
type DeferredConstraint<'g, T> =
    Box<dyn FnOnce(&mut RandomizingProver<'g, T>) -> Result<(), R1CSError>>;

/// A [`ConstraintSystem`] implementation for use by the prover.
///
/// The prover first commits to its high-level variables, each given as a
/// value with a blinding factor `(v, v_blinding)`.  It then allocates
/// low-level variables, the wires of multiplication gates, and adds
/// constraints that relate the variables of both kinds.
///
/// When the constraint system is complete, `prove` consumes the
/// `Prover`: it runs the callbacks of the randomization phase with the
/// challenges they ask for, and creates the proof.
pub struct Prover<'g, T: BorrowMut<Transcript>> {
    /// What the checkpoints of this constraint system are known by.
    id: SystemId,
    transcript: T,
    pc_gens: &'g PedersenGens,
    /// The constraints accumulated so far.
    constraints: Vec<LinearCombination>,
    /// Secret data
    secrets: Secrets,

    /// The callbacks to run in the second phase of the protocol, once
    /// the variables of the first phase are committed.
    deferred_constraints: Vec<DeferredConstraint<'g, T>>,

    /// Index of a pending multiplier that's not fully assigned yet.
    pending_multiplier: Option<usize>,
}

/// The assignments of all the variables.
///
/// They are in a struct of their own so that it, and not `Prover`,
/// implements `Drop`: `prove` has to move the transcript out of the
/// `Prover`, which a type that implements `Drop` does not allow.
struct Secrets {
    /// Stores assignments to the "left" of multiplication gates
    a_L: Vec<Scalar>,
    /// Stores assignments to the "right" of multiplication gates
    a_R: Vec<Scalar>,
    /// Stores assignments to the "output" of multiplication gates
    a_O: Vec<Scalar>,
    /// High-level witness data (value openings to V commitments)
    v: Vec<Scalar>,
    /// High-level witness data (blinding openings to V commitments)
    v_blinding: Vec<Scalar>,
}

/// Prover in the randomizing phase.
///
/// The type is public only because it is the associated type
/// `RandomizedCS` of the public implementation of
/// `RandomizableConstraintSystem` for `Prover`, which lets the compiler
/// monomorphize the callbacks for the proving code.  It has no
/// constructor: the only values of it are the ones that the callbacks of
/// `specify_randomized_constraints` receive.
pub struct RandomizingProver<'g, T: BorrowMut<Transcript>> {
    prover: Prover<'g, T>,
}

/// Overwrite secrets with null bytes when they go out of scope.
impl Drop for Secrets {
    fn drop(&mut self) {
        // The scalars are overwritten one by one, in place.  The
        // vectors keep their lengths, which are not secret.
        let Secrets {
            a_L,
            a_R,
            a_O,
            v,
            v_blinding,
        } = self;
        for e in a_L
            .iter_mut()
            .chain(a_R.iter_mut())
            .chain(a_O.iter_mut())
            .chain(v.iter_mut())
            .chain(v_blinding.iter_mut())
        {
            e.zeroize();
        }
    }
}

impl<'g, T: BorrowMut<Transcript>> ConstraintSystem for Prover<'g, T> {
    fn transcript(&mut self) -> &mut Transcript {
        self.transcript.borrow_mut()
    }

    fn multiply(
        &mut self,
        mut left: LinearCombination,
        mut right: LinearCombination,
    ) -> (Variable, Variable, Variable) {
        // Synthesize the assignments for l,r,o
        let l = self.eval(&left);
        let r = self.eval(&right);
        let o = l * r;

        // Create variables for l,r,o ...
        let l_var = Variable::MultiplierLeft(self.secrets.a_L.len());
        let r_var = Variable::MultiplierRight(self.secrets.a_R.len());
        let o_var = Variable::MultiplierOutput(self.secrets.a_O.len());
        // ... and assign them
        self.secrets.a_L.push(l);
        self.secrets.a_R.push(r);
        self.secrets.a_O.push(o);

        // Constrain l,r,o:
        left.terms.push((l_var, -Scalar::ONE));
        right.terms.push((r_var, -Scalar::ONE));
        self.constrain(left);
        self.constrain(right);

        (l_var, r_var, o_var)
    }

    fn allocate(&mut self, assignment: Option<Scalar>) -> Result<Variable, R1CSError> {
        let scalar = assignment.ok_or(R1CSError::MissingAssignment)?;

        match self.pending_multiplier {
            None => {
                // A new gate: its left wire takes the value, the other
                // two are zero until the right wire is asked for.
                let i = self.secrets.a_L.len();
                self.pending_multiplier = Some(i);
                self.secrets.a_L.push(scalar);
                self.secrets.a_R.push(Scalar::ZERO);
                self.secrets.a_O.push(Scalar::ZERO);
                Ok(Variable::MultiplierLeft(i))
            }
            Some(i) => {
                self.pending_multiplier = None;
                self.secrets.a_R[i] = scalar;
                self.secrets.a_O[i] = self.secrets.a_L[i] * self.secrets.a_R[i];
                Ok(Variable::MultiplierRight(i))
            }
        }
    }

    fn allocate_multiplier(
        &mut self,
        input_assignments: Option<(Scalar, Scalar)>,
    ) -> Result<(Variable, Variable, Variable), R1CSError> {
        let (l, r) = input_assignments.ok_or(R1CSError::MissingAssignment)?;
        let o = l * r;

        // Create variables for l,r,o ...
        let l_var = Variable::MultiplierLeft(self.secrets.a_L.len());
        let r_var = Variable::MultiplierRight(self.secrets.a_R.len());
        let o_var = Variable::MultiplierOutput(self.secrets.a_O.len());
        // ... and assign them
        self.secrets.a_L.push(l);
        self.secrets.a_R.push(r);
        self.secrets.a_O.push(o);

        Ok((l_var, r_var, o_var))
    }

    fn metrics(&self) -> Metrics {
        Metrics {
            multipliers: self.secrets.a_L.len(),
            constraints: self.constraints.len() + self.deferred_constraints.len(),
            phase_one_constraints: self.constraints.len(),
            phase_two_constraints: self.deferred_constraints.len(),
        }
    }

    fn constrain(&mut self, lc: LinearCombination) {
        // The constraint is stored as it is.  Whether its variables
        // exist and whether it holds under the assignments is not
        // looked at.
        self.constraints.push(lc);
    }
}

impl<'g, T: BorrowMut<Transcript>> RandomizableConstraintSystem for Prover<'g, T> {
    type RandomizedCS = RandomizingProver<'g, T>;

    fn specify_randomized_constraints<F>(&mut self, callback: F) -> Result<(), R1CSError>
    where
        F: 'static + FnOnce(&mut Self::RandomizedCS) -> Result<(), R1CSError>,
    {
        self.deferred_constraints.push(Box::new(callback));
        Ok(())
    }
}

impl<'g, T: BorrowMut<Transcript>> ConstraintSystem for RandomizingProver<'g, T> {
    fn transcript(&mut self) -> &mut Transcript {
        self.prover.transcript.borrow_mut()
    }

    fn multiply(
        &mut self,
        left: LinearCombination,
        right: LinearCombination,
    ) -> (Variable, Variable, Variable) {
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
        self.prover.constrain(lc)
    }
}

impl<'g, T: BorrowMut<Transcript>> RandomizedConstraintSystem for RandomizingProver<'g, T> {
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar {
        self.prover.transcript.borrow_mut().challenge_scalar(label)
    }
}

impl<'g, T: BorrowMut<Transcript>> Prover<'g, T> {
    /// Creates a constraint system without variables or constraints.
    ///
    /// # Inputs
    ///
    /// The `pc_gens` are the generators of the Pedersen commitments to
    /// the high-level variables.  The generators for the low-level
    /// variables are given later, to [`Prover::prove`].
    ///
    /// The `transcript` is a Merlin transcript, owned or borrowed
    /// mutably.  The `Prover` appends the domain separator of the
    /// protocol to it right away and holds on to it until
    /// [`Prover::prove`] consumes the `Prover`.  In between, the
    /// transcript can be reached only through the `Prover`, with
    /// [`ConstraintSystem::transcript`].
    ///
    /// # Returns
    ///
    /// Returns a new `Prover` instance.
    pub fn new(pc_gens: &'g PedersenGens, mut transcript: T) -> Self {
        transcript.borrow_mut().r1cs_domain_sep();

        Prover {
            id: SystemId::new(),
            pc_gens,
            transcript,
            secrets: Secrets {
                v: Vec::new(),
                v_blinding: Vec::new(),
                a_L: Vec::new(),
                a_R: Vec::new(),
                a_O: Vec::new(),
            },
            constraints: Vec::new(),
            deferred_constraints: Vec::new(),
            pending_multiplier: None,
        }
    }

    /// Creates commitment to a high-level variable and adds it to the transcript.
    ///
    /// # Inputs
    ///
    /// The `v` and `v_blinding` are the value of the variable and the
    /// blinding factor of its commitment.  Because the prover gives the
    /// opening and not just the value, a constraint system can refer to
    /// a commitment that exists already, in a transaction for example.
    ///
    /// The commitments should all be made before the gadgets are run.
    /// A challenge of the randomization phase depends on every
    /// commitment that precedes [`Prover::prove`], and a gadget that
    /// uses challenges is sound only for variables that were fixed
    /// before the challenge.
    ///
    /// # Returns
    ///
    /// Returns a pair of a Pedersen commitment (as a compressed decaf448 point),
    /// and a [`Variable`] corresponding to it, which can be used to form constraints.
    pub fn commit(&mut self, v: Scalar, v_blinding: Scalar) -> (CompressedDecaf, Variable) {
        let i = self.secrets.v.len();
        self.secrets.v.push(v);
        self.secrets.v_blinding.push(v_blinding);

        // Add the commitment to the transcript.
        let V = self.pc_gens.commit(v, v_blinding).compress();
        self.transcript.borrow_mut().append_point(b"V", &V);

        (V, Variable::Committed(i))
    }

    /// Use a challenge, `z`, to flatten the constraints in the
    /// constraint system into vectors used for proving and
    /// verification.
    ///
    /// # Output
    ///
    /// Returns a tuple of
    /// ```text
    /// (wL, wR, wO, wV)
    /// ```
    /// where `w{L,R,O}` is \\( z \cdot z^Q \cdot W_{L,R,O} \\).
    fn flattened_constraints(
        &self,
        z: &Scalar,
    ) -> (Vec<Scalar>, Vec<Scalar>, Vec<Scalar>, Vec<Scalar>) {
        let n = self.secrets.a_L.len();
        let m = self.secrets.v.len();

        let mut wL = vec![Scalar::ZERO; n];
        let mut wR = vec![Scalar::ZERO; n];
        let mut wO = vec![Scalar::ZERO; n];
        let mut wV = vec![Scalar::ZERO; m];

        // Constraint number q is weighted with z^(q+1).
        let mut exp_z = *z;
        for lc in self.constraints.iter() {
            for (var, coeff) in &lc.terms {
                match var {
                    Variable::MultiplierLeft(i) => {
                        wL[*i] += exp_z * coeff;
                    }
                    Variable::MultiplierRight(i) => {
                        wR[*i] += exp_z * coeff;
                    }
                    Variable::MultiplierOutput(i) => {
                        wO[*i] += exp_z * coeff;
                    }
                    Variable::Committed(i) => {
                        // The high-level variables stand on the other
                        // side of the equation.
                        wV[*i] -= exp_z * coeff;
                    }
                    Variable::One() => {
                        // The prover doesn't need to handle constant terms
                    }
                }
            }
            exp_z *= z;
        }

        (wL, wR, wO, wV)
    }

    /// Returns the secret value of the linear combination.
    pub fn eval(&self, lc: &LinearCombination) -> Scalar {
        lc.terms
            .iter()
            .map(|(var, coeff)| {
                coeff
                    * match var {
                        Variable::MultiplierLeft(i) => self.secrets.a_L[*i],
                        Variable::MultiplierRight(i) => self.secrets.a_R[*i],
                        Variable::MultiplierOutput(i) => self.secrets.a_O[*i],
                        Variable::Committed(i) => self.secrets.v[*i],
                        Variable::One() => Scalar::ONE,
                    }
            })
            .sum()
    }

    /// Calls all remembered callbacks with an API that
    /// allows generating challenge scalars.
    fn create_randomized_constraints(mut self) -> Result<Self, R1CSError> {
        // Clear the pending multiplier (if any) because it was committed into A_L/A_R/S.
        self.pending_multiplier = None;

        if self.deferred_constraints.is_empty() {
            self.transcript.borrow_mut().r1cs_1phase_domain_sep();
            Ok(self)
        } else {
            self.transcript.borrow_mut().r1cs_2phase_domain_sep();
            // The callbacks take the wrapper by reference, but the
            // wrapper owns the prover: a wrapper around `&mut Prover`
            // would put a second lifetime into the type of the boxed
            // callbacks.  So the prover moves in and moves out again.
            let callbacks = mem::take(&mut self.deferred_constraints);
            let mut wrapped_self = RandomizingProver { prover: self };
            for callback in callbacks {
                callback(&mut wrapped_self)?;
            }
            Ok(wrapped_self.prover)
        }
    }

    /// Consume this `ConstraintSystem` to produce a proof.
    ///
    /// The `bp_gens` are the generators for the low-level variables.
    /// Their `gens_capacity` must be at least the number of
    /// multiplication gates rounded up to a power of two, or the result
    /// is [`R1CSError::InvalidGeneratorsLength`].  Only the generators
    /// of the first party are used, and there has to be one:
    /// `party_capacity` must not be zero.
    ///
    /// An error returned by a callback of the randomization phase is
    /// passed on.
    pub fn prove(self, bp_gens: &BulletproofGens) -> Result<R1CSProof, R1CSError> {
        self.prove_and_return_transcript(bp_gens)
            .map(|(proof, _transcript)| proof)
    }

    /// Consume this `ConstraintSystem` to produce a proof. Returns the proof and the transcript passed in `Prover::new`.
    ///
    /// The transcript comes back in the state in which the proof left
    /// it, which is the state a verifier's transcript has after it has
    /// accepted the proof.
    pub fn prove_and_return_transcript(
        self,
        bp_gens: &BulletproofGens,
    ) -> Result<(R1CSProof, T), R1CSError> {
        use rand::thread_rng;

        self.prove_with_rng(bp_gens, &mut thread_rng())
    }

    /// Produces the proof with `external_rng` as the source of fresh
    /// randomness for the blinding factors.  The tests call this with a
    /// seeded generator, which makes the proof a function of the inputs.
    pub(super) fn prove_with_rng<R: RngCore + CryptoRng>(
        mut self,
        bp_gens: &BulletproofGens,
        external_rng: &mut R,
    ) -> Result<(R1CSProof, T), R1CSError> {
        // The number of high-level variables is appended after them, as
        // a suffix: they are committed one at a time and their number is
        // not known before.  A suffix separates the cases just as well,
        // because each commitment went in under a label of its own.
        self.transcript
            .borrow_mut()
            .append_u64(b"m", self.secrets.v.len() as u64);

        // The blinding factors of the proof come from a generator that
        // is keyed with the transcript, with the prover's secrets and
        // with fresh randomness.
        //
        // The secrets that go in are the blinding factors of the
        // high-level variables.  The values `v` would add little: the
        // `v_blinding` have to be uniformly random anyway for the
        // commitments to hide.  The assignments of the gates would add
        // nothing: they are expected to be functions of the high-level
        // variables.
        let mut rng = {
            let mut builder = self.transcript.borrow_mut().build_rng();

            // Commit the blinding factors for the input wires
            for v_b in &self.secrets.v_blinding {
                builder = builder.rekey_with_witness_bytes(b"v_blinding", v_b.as_bytes());
            }

            builder.finalize(external_rng)
        };

        // Commit to the first-phase low-level witness variables.
        let n1 = self.secrets.a_L.len();

        if bp_gens.gens_capacity < n1 {
            return Err(R1CSError::InvalidGeneratorsLength);
        }

        // We are performing a single-party circuit proof, so party index is 0.
        let gens = bp_gens.share(0);

        let i_blinding1 = Scalar::random(&mut rng);
        let o_blinding1 = Scalar::random(&mut rng);
        let s_blinding1 = Scalar::random(&mut rng);

        let mut s_L1: Vec<Scalar> = (0..n1).map(|_| Scalar::random(&mut rng)).collect();
        let mut s_R1: Vec<Scalar> = (0..n1).map(|_| Scalar::random(&mut rng)).collect();

        // A_I = <a_L, G> + <a_R, H> + i_blinding * B_blinding
        let A_I1 = DecafPoint::multiscalar_mul(
            iter::once(&i_blinding1)
                .chain(self.secrets.a_L.iter())
                .chain(self.secrets.a_R.iter()),
            iter::once(&self.pc_gens.B_blinding)
                .chain(gens.G(n1))
                .chain(gens.H(n1)),
        )
        .compress();

        // A_O = <a_O, G> + o_blinding * B_blinding
        let A_O1 = DecafPoint::multiscalar_mul(
            iter::once(&o_blinding1).chain(self.secrets.a_O.iter()),
            iter::once(&self.pc_gens.B_blinding).chain(gens.G(n1)),
        )
        .compress();

        // S = <s_L, G> + <s_R, H> + s_blinding * B_blinding
        let S1 = DecafPoint::multiscalar_mul(
            iter::once(&s_blinding1)
                .chain(s_L1.iter())
                .chain(s_R1.iter()),
            iter::once(&self.pc_gens.B_blinding)
                .chain(gens.G(n1))
                .chain(gens.H(n1)),
        )
        .compress();

        let transcript = self.transcript.borrow_mut();
        transcript.append_point(b"A_I1", &A_I1);
        transcript.append_point(b"A_O1", &A_O1);
        transcript.append_point(b"S1", &S1);

        // Process the remaining constraints.
        self = self.create_randomized_constraints()?;

        // The gates allocated by the callbacks are the second phase.
        // The inner product argument needs vectors whose length is a
        // power of two; the vectors of the proof are padded to it below,
        // the constraint system itself is not.
        //
        // A callback cannot go back behind the first phase: `rollback`
        // takes only the checkpoints that the callbacks of this
        // constraint system have taken.  The subtraction is checked all
        // the same.
        let n = self.secrets.a_L.len();
        let n2 = n.checked_sub(n1).ok_or_else(|| R1CSError::GadgetError {
            description: "the randomization phase removed gates of the first phase".into(),
        })?;
        let padded_n = self.secrets.a_L.len().next_power_of_two();
        let pad = padded_n - n;

        if bp_gens.gens_capacity < padded_n {
            return Err(R1CSError::InvalidGeneratorsLength);
        }

        // Commit to the second-phase low-level witness variables

        let has_2nd_phase_commitments = n2 > 0;

        let (i_blinding2, o_blinding2, s_blinding2) = if has_2nd_phase_commitments {
            (
                Scalar::random(&mut rng),
                Scalar::random(&mut rng),
                Scalar::random(&mut rng),
            )
        } else {
            (Scalar::ZERO, Scalar::ZERO, Scalar::ZERO)
        };

        let mut s_L2: Vec<Scalar> = (0..n2).map(|_| Scalar::random(&mut rng)).collect();
        let mut s_R2: Vec<Scalar> = (0..n2).map(|_| Scalar::random(&mut rng)).collect();

        let (A_I2, A_O2, S2) = if has_2nd_phase_commitments {
            (
                // A_I = <a_L, G> + <a_R, H> + i_blinding * B_blinding
                DecafPoint::multiscalar_mul(
                    iter::once(&i_blinding2)
                        .chain(self.secrets.a_L.iter().skip(n1))
                        .chain(self.secrets.a_R.iter().skip(n1)),
                    iter::once(&self.pc_gens.B_blinding)
                        .chain(gens.G(n).skip(n1))
                        .chain(gens.H(n).skip(n1)),
                )
                .compress(),
                // A_O = <a_O, G> + o_blinding * B_blinding
                DecafPoint::multiscalar_mul(
                    iter::once(&o_blinding2).chain(self.secrets.a_O.iter().skip(n1)),
                    iter::once(&self.pc_gens.B_blinding).chain(gens.G(n).skip(n1)),
                )
                .compress(),
                // S = <s_L, G> + <s_R, H> + s_blinding * B_blinding
                DecafPoint::multiscalar_mul(
                    iter::once(&s_blinding2)
                        .chain(s_L2.iter())
                        .chain(s_R2.iter()),
                    iter::once(&self.pc_gens.B_blinding)
                        .chain(gens.G(n).skip(n1))
                        .chain(gens.H(n).skip(n1)),
                )
                .compress(),
            )
        } else {
            // Nothing to commit to and zero blinding factors: the three
            // commitments are the identity, and there is no need to
            // compute them.
            (
                CompressedDecaf::identity(),
                CompressedDecaf::identity(),
                CompressedDecaf::identity(),
            )
        };

        let transcript = self.transcript.borrow_mut();
        transcript.append_point(b"A_I2", &A_I2);
        transcript.append_point(b"A_O2", &A_O2);
        transcript.append_point(b"S2", &S2);

        // 4. Compute blinded vector polynomials l(x) and r(x)

        let y = transcript.challenge_scalar(b"y");
        let z = transcript.challenge_scalar(b"z");

        let (wL, wR, wO, wV) = self.flattened_constraints(&z);

        let mut l_poly = util::VecPoly3::zero(n);
        let mut r_poly = util::VecPoly3::zero(n);

        let mut exp_y = Scalar::ONE; // y^n starting at n=0
        let y_inv = y.invert();
        let exp_y_inv = util::exp_iter(y_inv).take(padded_n).collect::<Vec<_>>();

        let sLsR = s_L1
            .iter()
            .chain(s_L2.iter())
            .zip(s_R1.iter().chain(s_R2.iter()));
        for (i, (sl, sr)) in sLsR.enumerate() {
            // l_poly.0 = 0
            // l_poly.1 = a_L + y^-n * (z * z^Q * W_R)
            l_poly.1[i] = self.secrets.a_L[i] + exp_y_inv[i] * wR[i];
            // l_poly.2 = a_O
            l_poly.2[i] = self.secrets.a_O[i];
            // l_poly.3 = s_L
            l_poly.3[i] = *sl;
            // r_poly.0 = (z * z^Q * W_O) - y^n
            r_poly.0[i] = wO[i] - exp_y;
            // r_poly.1 = y^n * a_R + (z * z^Q * W_L)
            r_poly.1[i] = exp_y * self.secrets.a_R[i] + wL[i];
            // r_poly.2 = 0
            // r_poly.3 = y^n * s_R
            r_poly.3[i] = exp_y * sr;

            exp_y *= y; // y^i -> y^(i+1)
        }

        let t_poly = util::VecPoly3::special_inner_product(&l_poly, &r_poly);

        let t_1_blinding = Scalar::random(&mut rng);
        let t_3_blinding = Scalar::random(&mut rng);
        let t_4_blinding = Scalar::random(&mut rng);
        let t_5_blinding = Scalar::random(&mut rng);
        let t_6_blinding = Scalar::random(&mut rng);

        let T_1 = self.pc_gens.commit(t_poly.t1, t_1_blinding).compress();
        let T_3 = self.pc_gens.commit(t_poly.t3, t_3_blinding).compress();
        let T_4 = self.pc_gens.commit(t_poly.t4, t_4_blinding).compress();
        let T_5 = self.pc_gens.commit(t_poly.t5, t_5_blinding).compress();
        let T_6 = self.pc_gens.commit(t_poly.t6, t_6_blinding).compress();

        let transcript = self.transcript.borrow_mut();
        transcript.append_point(b"T_1", &T_1);
        transcript.append_point(b"T_3", &T_3);
        transcript.append_point(b"T_4", &T_4);
        transcript.append_point(b"T_5", &T_5);
        transcript.append_point(b"T_6", &T_6);

        let u = transcript.challenge_scalar(b"u");
        let x = transcript.challenge_scalar(b"x");

        // t_2 is not committed to: the verifier computes a commitment to
        // it from the commitments V, and the blinding factor of that
        // commitment is
        // t_2_blinding = <z*z^Q, W_V * v_blinding>
        let t_2_blinding = wV
            .iter()
            .zip(self.secrets.v_blinding.iter())
            .map(|(c, v_blinding)| c * v_blinding)
            .sum();

        let t_blinding_poly = util::Poly6 {
            t1: t_1_blinding,
            t2: t_2_blinding,
            t3: t_3_blinding,
            t4: t_4_blinding,
            t5: t_5_blinding,
            t6: t_6_blinding,
        };

        let t_x = t_poly.eval(x);
        let t_x_blinding = t_blinding_poly.eval(x);

        // Pad l(x) and r(x).  A padding gate has zero wires, zero
        // blinding factors and zero weights, which leaves 0 in l(x) and
        // the constant term -y^i in r(x).
        let mut l_vec = l_poly.eval(x);
        l_vec.extend(iter::repeat_n(Scalar::ZERO, pad));

        let mut r_vec = r_poly.eval(x);
        for _ in n..padded_n {
            r_vec.push(-exp_y);
            exp_y *= y; // y^i -> y^(i+1)
        }

        let i_blinding = i_blinding1 + u * i_blinding2;
        let o_blinding = o_blinding1 + u * o_blinding2;
        let s_blinding = s_blinding1 + u * s_blinding2;

        let e_blinding = x * (i_blinding + x * (o_blinding + x * s_blinding));

        transcript.append_scalar(b"t_x", &t_x);
        transcript.append_scalar(b"t_x_blinding", &t_x_blinding);
        transcript.append_scalar(b"e_blinding", &e_blinding);

        // Get a challenge value to combine statements for the IPP
        let w = transcript.challenge_scalar(b"w");
        let Q = w * self.pc_gens.B;

        // The generators of the second phase, and those of the padding
        // with them, are scaled by u.
        let G_factors = iter::repeat_n(Scalar::ONE, n1)
            .chain(iter::repeat_n(u, n2 + pad))
            .collect::<Vec<_>>();
        let H_factors = exp_y_inv
            .into_iter()
            .zip(G_factors.iter())
            .map(|(y, u_or_1)| y * u_or_1)
            .collect::<Vec<_>>();

        let ipp_proof = InnerProductProof::create(
            transcript,
            &Q,
            &G_factors,
            &H_factors,
            gens.G(padded_n).cloned().collect(),
            gens.H(padded_n).cloned().collect(),
            l_vec,
            r_vec,
        );

        // The blinding vectors have done their work: wipe them.
        for scalar in s_L1
            .iter_mut()
            .chain(s_L2.iter_mut())
            .chain(s_R1.iter_mut())
            .chain(s_R2.iter_mut())
        {
            scalar.zeroize();
        }

        let proof = R1CSProof {
            A_I1,
            A_O1,
            S1,
            A_I2,
            A_O2,
            S2,
            T_1,
            T_3,
            T_4,
            T_5,
            T_6,
            t_x,
            t_x_blinding,
            e_blinding,
            ipp_proof,
        };
        Ok((proof, self.transcript))
    }
}

impl<'g, T: BorrowMut<Transcript>> CheckpointableConstraintSystem for Prover<'g, T> {
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            system: self.id.clone(),
            // A callback takes its checkpoints through `RandomizingProver`.
            randomized: false,
            transcript: Borrow::<Transcript>::borrow(&self.transcript).clone(),
            pending_multiplier: self.pending_multiplier,
            n_constraints: self.constraints.len(),
            n_multipliers: self.secrets.a_L.len(),
            n_committed: self.secrets.v.len(),
            n_deferred: self.deferred_constraints.len(),
        }
    }

    fn rollback(&mut self, cp: Checkpoint) {
        // The lengths and the transcript of a checkpoint mean something
        // for the constraint system they were taken from only.
        cp.assert_taken_from(&self.id);

        // The assignments that are cut off are secrets: wipe them
        // first, as `Drop for Secrets` would.
        for e in self.secrets.a_L[cp.n_multipliers..].iter_mut() {
            e.zeroize();
        }
        for e in self.secrets.a_R[cp.n_multipliers..].iter_mut() {
            e.zeroize();
        }
        for e in self.secrets.a_O[cp.n_multipliers..].iter_mut() {
            e.zeroize();
        }
        for e in self.secrets.v[cp.n_committed..].iter_mut() {
            e.zeroize();
        }
        for e in self.secrets.v_blinding[cp.n_committed..].iter_mut() {
            e.zeroize();
        }

        self.constraints.truncate(cp.n_constraints);
        self.secrets.a_L.truncate(cp.n_multipliers);
        self.secrets.a_R.truncate(cp.n_multipliers);
        self.secrets.a_O.truncate(cp.n_multipliers);
        self.secrets.v.truncate(cp.n_committed);
        self.secrets.v_blinding.truncate(cp.n_committed);
        self.deferred_constraints.truncate(cp.n_deferred);

        // A gate that was half used at the checkpoint may have had its
        // right wire assigned since.  That gate is kept, so its right
        // wire and its output go back to zero, the values they have
        // while the gate is pending.
        if let Some(i) = cp.pending_multiplier {
            if i < cp.n_multipliers {
                self.secrets.a_R[i].zeroize();
                self.secrets.a_O[i].zeroize();
            }
        }
        self.pending_multiplier = cp.pending_multiplier;

        *self.transcript.borrow_mut() = cp.transcript;
    }
}

impl<'g, T: BorrowMut<Transcript>> CheckpointableConstraintSystem for RandomizingProver<'g, T> {
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            randomized: true,
            ..self.prover.checkpoint()
        }
    }

    fn rollback(&mut self, cp: Checkpoint) {
        cp.assert_taken_from(&self.prover.id);
        // The transcript of a first-phase checkpoint has not absorbed
        // A_I1, A_O1 and S1: restoring it would unbind the challenges.
        cp.assert_randomized();
        self.prover.rollback(cp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: u64) -> Scalar {
        Scalar::from(x)
    }

    #[test]
    fn commit_returns_the_pedersen_commitment_and_numbers_the_variables() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"test"));

        for i in 0..3u64 {
            let (commitment, var) = prover.commit(s(10 + i), s(100 + i));
            assert_eq!(var, Variable::Committed(i as usize));
            assert_eq!(commitment, pc_gens.commit(s(10 + i), s(100 + i)).compress());
        }
    }

    #[test]
    fn eval_follows_the_assignments() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"test"));

        let (_, v) = prover.commit(s(4), s(1));
        assert_eq!(prover.eval(&v.into()), s(4));
        assert_eq!(prover.eval(&LinearCombination::default()), Scalar::ZERO);
        assert_eq!(prover.eval(&(v * s(3) + s(2))), s(14));
        assert_eq!(prover.eval(&(Variable::One() * s(5))), s(5));

        // multiply assigns the values of its arguments and their product.
        let (l, r, o) = prover.multiply(v + s(1), v - s(1));
        assert_eq!(
            (l, r, o),
            (
                Variable::MultiplierLeft(0),
                Variable::MultiplierRight(0),
                Variable::MultiplierOutput(0)
            )
        );
        assert_eq!(prover.eval(&l.into()), s(5));
        assert_eq!(prover.eval(&r.into()), s(3));
        assert_eq!(prover.eval(&o.into()), s(15));

        // allocate_multiplier assigns what it is given.
        let (l, r, o) = prover.allocate_multiplier(Some((s(6), s(7)))).unwrap();
        assert_eq!(l, Variable::MultiplierLeft(1));
        assert_eq!(prover.eval(&(l + r + o)), s(6 + 7 + 42));

        // allocate fills the left wire of a new gate, then its right
        // wire, and the output follows.
        let x = prover.allocate(Some(s(8))).unwrap();
        assert_eq!(x, Variable::MultiplierLeft(2));
        assert_eq!(prover.eval(&x.into()), s(8));
        assert_eq!(prover.eval(&Variable::MultiplierRight(2).into()), s(0));
        assert_eq!(prover.eval(&Variable::MultiplierOutput(2).into()), s(0));
        let y = prover.allocate(Some(s(9))).unwrap();
        assert_eq!(y, Variable::MultiplierRight(2));
        assert_eq!(prover.eval(&y.into()), s(9));
        assert_eq!(prover.eval(&Variable::MultiplierOutput(2).into()), s(72));

        // The next allocation starts another gate.
        assert_eq!(
            prover.allocate(Some(s(1))).unwrap(),
            Variable::MultiplierLeft(3)
        );
        assert_eq!(prover.metrics().multipliers, 4);
    }

    #[test]
    fn missing_assignment_is_an_error_and_allocates_nothing() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"test"));

        assert_eq!(
            prover.allocate(None).unwrap_err(),
            R1CSError::MissingAssignment
        );
        assert_eq!(
            prover.allocate_multiplier(None).unwrap_err(),
            R1CSError::MissingAssignment
        );
        assert_eq!(prover.metrics().multipliers, 0);

        // A missing right wire leaves the gate waiting for it.
        prover.allocate(Some(s(2))).unwrap();
        assert_eq!(
            prover.allocate(None).unwrap_err(),
            R1CSError::MissingAssignment
        );
        assert_eq!(
            prover.allocate(Some(s(3))).unwrap(),
            Variable::MultiplierRight(0)
        );
        assert_eq!(prover.metrics().multipliers, 1);
    }

    // `rollback` takes no checkpoint that would leave the randomization
    // phase with fewer gates than the first phase had: not one of the
    // first phase and not one of another constraint system.  The test
    // makes such a checkpoint by hand, which only code of this module
    // can do, to see that the number of gates of the second phase is not
    // the result of an unchecked subtraction.
    #[test]
    fn losing_first_phase_gates_in_the_randomization_phase_is_an_error() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"test"));
        prover.allocate_multiplier(Some((s(2), s(3)))).unwrap();
        prover
            .specify_randomized_constraints(|cs| {
                let mut cp = cs.checkpoint();
                cp.n_multipliers = 0;
                cs.rollback(cp);
                Ok(())
            })
            .unwrap();

        assert_eq!(
            prover.prove(&BulletproofGens::new(1, 1)).map(|_| ()),
            Err(R1CSError::GadgetError {
                description: "the randomization phase removed gates of the first phase".into()
            })
        );
    }

    #[test]
    fn proving_needs_enough_generators() {
        let pc_gens = PedersenGens::default();

        // `first` gates before the randomization phase, `second` in it.
        let prove = |first: usize, second: usize, capacity: usize| {
            let mut prover = Prover::new(&pc_gens, Transcript::new(b"test"));
            for _ in 0..first {
                prover.allocate_multiplier(Some((s(2), s(3))))?;
            }
            if second > 0 {
                prover.specify_randomized_constraints(move |cs| {
                    for _ in 0..second {
                        cs.allocate_multiplier(Some((s(2), s(3))))?;
                    }
                    Ok(())
                })?;
            }
            prover.prove(&BulletproofGens::new(capacity, 1)).map(|_| ())
        };
        let too_few = Err(R1CSError::InvalidGeneratorsLength);

        // Without gates one generator is needed, for the padding.
        assert_eq!(prove(0, 0, 1), Ok(()));
        assert_eq!(prove(0, 0, 0), too_few);

        // Fewer generators than gates of the first phase.
        assert_eq!(prove(3, 0, 2), too_few);
        // Enough for the gates, but not for the padding.
        assert_eq!(prove(3, 0, 3), too_few);
        assert_eq!(prove(3, 0, 4), Ok(()));

        // The gates of the randomization phase count as well.
        assert_eq!(prove(2, 0, 2), Ok(()));
        assert_eq!(prove(2, 1, 2), too_few);
        assert_eq!(prove(2, 2, 4), Ok(()));
        assert_eq!(prove(0, 5, 4), too_few);
        assert_eq!(prove(0, 5, 8), Ok(()));
    }
}
