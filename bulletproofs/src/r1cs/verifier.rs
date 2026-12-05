#![allow(non_snake_case)]

use core::borrow::{Borrow, BorrowMut};
use core::iter;
use core::mem;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::{IsIdentity, VartimeMultiscalarMul};
use merlin::Transcript;

use super::checkpoint::SystemId;
use super::{
    Checkpoint, CheckpointableConstraintSystem, ConstraintSystem, LinearCombination, R1CSProof,
    RandomizableConstraintSystem, RandomizedConstraintSystem, Variable,
};

use crate::errors::R1CSError;
use crate::generators::{BulletproofGens, PedersenGens};
use crate::inner_product_proof::inner_product;
use crate::r1cs::Metrics;
use crate::transcript::TranscriptProtocol;
use crate::util;

/// A callback that waits for the randomization phase.
type DeferredConstraint<T> = Box<dyn FnOnce(&mut RandomizingVerifier<T>) -> Result<(), R1CSError>>;

/// A [`ConstraintSystem`] implementation for use by the verifier.
///
/// The verifier is given the commitments to the high-level variables
/// and appends them to the transcript.  It then allocates the same
/// low-level variables and adds the same constraints as the prover did,
/// without knowing the value of any variable.
///
/// When the constraint system is complete, `verify` consumes the
/// `Verifier`: it runs the callbacks of the randomization phase with the
/// challenges they ask for, and checks the proof.
pub struct Verifier<T: BorrowMut<Transcript>> {
    /// What the checkpoints of this constraint system are known by.
    id: SystemId,
    transcript: T,
    constraints: Vec<LinearCombination>,

    /// The number of multiplication gates allocated so far.
    ///
    /// The prover has this number as the length of its vectors of
    /// assignments.  The verifier has no assignments and has to count.
    num_vars: usize,
    V: Vec<CompressedDecaf>,

    /// The callbacks to run in the second phase of the protocol, once
    /// the commitments to the variables of the first phase are in the
    /// transcript.
    deferred_constraints: Vec<DeferredConstraint<T>>,

    /// Index of a pending multiplier that's not fully assigned yet.
    pending_multiplier: Option<usize>,
}

/// Verifier in the randomizing phase.
///
/// The type is public only because it is the associated type
/// `RandomizedCS` of the public implementation of
/// `RandomizableConstraintSystem` for `Verifier`, which lets the
/// compiler monomorphize the callbacks for the verifying code.  It has no
/// constructor: the only values of it are the ones that the callbacks of
/// `specify_randomized_constraints` receive.
pub struct RandomizingVerifier<T: BorrowMut<Transcript>> {
    verifier: Verifier<T>,
}

impl<T: BorrowMut<Transcript>> ConstraintSystem for Verifier<T> {
    fn transcript(&mut self) -> &mut Transcript {
        self.transcript.borrow_mut()
    }

    fn multiply(
        &mut self,
        mut left: LinearCombination,
        mut right: LinearCombination,
    ) -> (Variable, Variable, Variable) {
        let var = self.num_vars;
        self.num_vars += 1;

        // Create variables for l,r,o
        let l_var = Variable::MultiplierLeft(var);
        let r_var = Variable::MultiplierRight(var);
        let o_var = Variable::MultiplierOutput(var);

        // Constrain l,r,o:
        left.terms.push((l_var, -Scalar::ONE));
        right.terms.push((r_var, -Scalar::ONE));
        self.constrain(left);
        self.constrain(right);

        (l_var, r_var, o_var)
    }

    fn allocate(&mut self, _: Option<Scalar>) -> Result<Variable, R1CSError> {
        match self.pending_multiplier {
            None => {
                let i = self.num_vars;
                self.num_vars += 1;
                self.pending_multiplier = Some(i);
                Ok(Variable::MultiplierLeft(i))
            }
            Some(i) => {
                self.pending_multiplier = None;
                Ok(Variable::MultiplierRight(i))
            }
        }
    }

    fn allocate_multiplier(
        &mut self,
        _: Option<(Scalar, Scalar)>,
    ) -> Result<(Variable, Variable, Variable), R1CSError> {
        let var = self.num_vars;
        self.num_vars += 1;

        // Create variables for l,r,o
        let l_var = Variable::MultiplierLeft(var);
        let r_var = Variable::MultiplierRight(var);
        let o_var = Variable::MultiplierOutput(var);

        Ok((l_var, r_var, o_var))
    }

    fn metrics(&self) -> Metrics {
        Metrics {
            multipliers: self.num_vars,
            constraints: self.constraints.len() + self.deferred_constraints.len(),
            phase_one_constraints: self.constraints.len(),
            phase_two_constraints: self.deferred_constraints.len(),
        }
    }

    fn constrain(&mut self, lc: LinearCombination) {
        // The constraint is stored as it is.  Whether its variables
        // exist is not looked at.
        self.constraints.push(lc);
    }
}

impl<T: BorrowMut<Transcript>> RandomizableConstraintSystem for Verifier<T> {
    type RandomizedCS = RandomizingVerifier<T>;

    fn specify_randomized_constraints<F>(&mut self, callback: F) -> Result<(), R1CSError>
    where
        F: 'static + FnOnce(&mut Self::RandomizedCS) -> Result<(), R1CSError>,
    {
        self.deferred_constraints.push(Box::new(callback));
        Ok(())
    }
}

impl<T: BorrowMut<Transcript>> ConstraintSystem for RandomizingVerifier<T> {
    fn transcript(&mut self) -> &mut Transcript {
        self.verifier.transcript.borrow_mut()
    }

    fn multiply(
        &mut self,
        left: LinearCombination,
        right: LinearCombination,
    ) -> (Variable, Variable, Variable) {
        self.verifier.multiply(left, right)
    }

    fn allocate(&mut self, assignment: Option<Scalar>) -> Result<Variable, R1CSError> {
        self.verifier.allocate(assignment)
    }

    fn allocate_multiplier(
        &mut self,
        input_assignments: Option<(Scalar, Scalar)>,
    ) -> Result<(Variable, Variable, Variable), R1CSError> {
        self.verifier.allocate_multiplier(input_assignments)
    }

    fn metrics(&self) -> Metrics {
        self.verifier.metrics()
    }

    fn constrain(&mut self, lc: LinearCombination) {
        self.verifier.constrain(lc)
    }
}

impl<T: BorrowMut<Transcript>> RandomizedConstraintSystem for RandomizingVerifier<T> {
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar {
        self.verifier
            .transcript
            .borrow_mut()
            .challenge_scalar(label)
    }
}

impl<T: BorrowMut<Transcript>> Verifier<T> {
    /// Creates a constraint system without variables or constraints.
    ///
    /// # Inputs
    ///
    /// The `transcript` is a Merlin transcript, owned or borrowed
    /// mutably.  It must be in the state in which the prover's
    /// transcript was when the prover's constraint system was created.
    /// The `Verifier` appends the domain separator of the protocol to it
    /// right away and holds on to it until [`Verifier::verify`] consumes
    /// the `Verifier`.  In between, the transcript can be reached only
    /// through the `Verifier`, with [`ConstraintSystem::transcript`].
    ///
    /// # Returns
    ///
    /// Returns a new `Verifier` instance.
    pub fn new(mut transcript: T) -> Self {
        transcript.borrow_mut().r1cs_domain_sep();

        Verifier {
            id: SystemId::new(),
            transcript,
            num_vars: 0,
            V: Vec::new(),
            constraints: Vec::new(),
            deferred_constraints: Vec::new(),
            pending_multiplier: None,
        }
    }

    /// Creates commitment to a high-level variable and adds it to the transcript.
    ///
    /// # Inputs
    ///
    /// The `commitment` is the Pedersen commitment to the variable, as
    /// the prover made it.  The bytes are taken as they are; whether
    /// they are the encoding of a group element is found out during
    /// verification, which fails if they are not.
    ///
    /// The commitments must be given in the order in which the prover
    /// made them, and at the same points between the other calls.
    ///
    /// # Returns
    ///
    /// Returns a [`Variable`] corresponding to the commitment, which can
    /// be used to form constraints.
    pub fn commit(&mut self, commitment: CompressedDecaf) -> Variable {
        let i = self.V.len();
        self.V.push(commitment);

        // Add the commitment to the transcript.
        self.transcript.borrow_mut().append_point(b"V", &commitment);

        Variable::Committed(i)
    }

    /// Use a challenge, `z`, to flatten the constraints in the
    /// constraint system into vectors used for proving and
    /// verification.
    ///
    /// # Output
    ///
    /// Returns a tuple of
    /// ```text
    /// (wL, wR, wO, wV, wc)
    /// ```
    /// where `w{L,R,O}` is \\( z \cdot z^Q \cdot W_{L,R,O} \\).
    ///
    /// This is what the prover's `flattened_constraints` computes, and
    /// the sum `wc` of the weighted constant terms in addition.  The
    /// prover has no use for the constants; the verifier needs them.
    fn flattened_constraints(
        &self,
        z: &Scalar,
    ) -> (Vec<Scalar>, Vec<Scalar>, Vec<Scalar>, Vec<Scalar>, Scalar) {
        let n = self.num_vars;
        let m = self.V.len();

        let mut wL = vec![Scalar::ZERO; n];
        let mut wR = vec![Scalar::ZERO; n];
        let mut wO = vec![Scalar::ZERO; n];
        let mut wV = vec![Scalar::ZERO; m];
        let mut wc = Scalar::ZERO;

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
                    // The high-level variables and the constants stand
                    // on the other side of the equation.
                    Variable::Committed(i) => {
                        wV[*i] -= exp_z * coeff;
                    }
                    Variable::One() => {
                        wc -= exp_z * coeff;
                    }
                }
            }
            exp_z *= z;
        }

        (wL, wR, wO, wV, wc)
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
            // wrapper owns the verifier: a wrapper around
            // `&mut Verifier` would put a lifetime into the type of the
            // boxed callbacks.  So the verifier moves in and moves out
            // again.
            let callbacks = mem::take(&mut self.deferred_constraints);
            let mut wrapped_self = RandomizingVerifier { verifier: self };
            for callback in callbacks {
                callback(&mut wrapped_self)?;
            }
            Ok(wrapped_self.verifier)
        }
    }

    /// Consume this `VerifierCS` and attempt to verify the supplied `proof`.
    ///
    /// The `pc_gens` and `bp_gens` are the generators of the Pedersen
    /// commitments and of the vector commitments, the same ones the
    /// prover used.  The `gens_capacity` of the `bp_gens` must be at
    /// least the number of multiplication gates rounded up to a power of
    /// two, or the result is [`R1CSError::InvalidGeneratorsLength`].
    /// Only the generators of the first party are used, and there has to
    /// be one: `party_capacity` must not be zero.
    ///
    /// A proof that does not fit the constraint system gives
    /// [`R1CSError::VerificationError`].  An error returned by a callback
    /// of the randomization phase is passed on.
    pub fn verify(
        self,
        proof: &R1CSProof,
        pc_gens: &PedersenGens,
        bp_gens: &BulletproofGens,
    ) -> Result<(), R1CSError> {
        self.verify_and_return_transcript(proof, pc_gens, bp_gens)
            .map(|_| ())
    }

    /// Same as `verify`, but also returns the transcript back to the user.
    ///
    /// The transcript comes back only if the proof is accepted.  It is
    /// then in the state in which the prover's transcript was left by
    /// the creation of the proof.
    pub fn verify_and_return_transcript(
        mut self,
        proof: &R1CSProof,
        pc_gens: &PedersenGens,
        bp_gens: &BulletproofGens,
    ) -> Result<T, R1CSError> {
        // The number of high-level variables is appended after them, as
        // a suffix: they are committed one at a time and their number is
        // not known before.  A suffix separates the cases just as well,
        // because each commitment went in under a label of its own.
        let transcript = self.transcript.borrow_mut();
        transcript.append_u64(b"m", self.V.len() as u64);

        let n1 = self.num_vars;
        transcript.validate_and_append_point(b"A_I1", &proof.A_I1)?;
        transcript.validate_and_append_point(b"A_O1", &proof.A_O1)?;
        transcript.validate_and_append_point(b"S1", &proof.S1)?;

        // Process the remaining constraints.
        self = self.create_randomized_constraints()?;

        let transcript = self.transcript.borrow_mut();

        // The gates allocated by the callbacks are the second phase.
        // The inner product argument needs vectors whose length is a
        // power of two; the vectors of the proof are padded to it, the
        // constraint system itself is not.
        //
        // A callback cannot go back behind the first phase: `rollback`
        // takes only the checkpoints that the callbacks of this
        // constraint system have taken.  The subtraction is checked all
        // the same.
        let n = self.num_vars;
        let n2 = n.checked_sub(n1).ok_or_else(|| R1CSError::GadgetError {
            description: "the randomization phase removed gates of the first phase".into(),
        })?;
        let padded_n = self.num_vars.next_power_of_two();
        let pad = padded_n - n;

        if bp_gens.gens_capacity < padded_n {
            return Err(R1CSError::InvalidGeneratorsLength);
        }
        // We are performing a single-party circuit proof, so party index is 0.
        let gens = bp_gens.share(0);

        // These points are the identity in the 1-phase unrandomized case.
        transcript.append_point(b"A_I2", &proof.A_I2);
        transcript.append_point(b"A_O2", &proof.A_O2);
        transcript.append_point(b"S2", &proof.S2);

        let y = transcript.challenge_scalar(b"y");
        let z = transcript.challenge_scalar(b"z");

        transcript.validate_and_append_point(b"T_1", &proof.T_1)?;
        transcript.validate_and_append_point(b"T_3", &proof.T_3)?;
        transcript.validate_and_append_point(b"T_4", &proof.T_4)?;
        transcript.validate_and_append_point(b"T_5", &proof.T_5)?;
        transcript.validate_and_append_point(b"T_6", &proof.T_6)?;

        let u = transcript.challenge_scalar(b"u");
        let x = transcript.challenge_scalar(b"x");

        transcript.append_scalar(b"t_x", &proof.t_x);
        transcript.append_scalar(b"t_x_blinding", &proof.t_x_blinding);
        transcript.append_scalar(b"e_blinding", &proof.e_blinding);

        let w = transcript.challenge_scalar(b"w");

        let (wL, wR, wO, wV, wc) = self.flattened_constraints(&z);

        // Get IPP variables
        let (u_sq, u_inv_sq, s) = proof
            .ipp_proof
            .verification_scalars(padded_n, self.transcript.borrow_mut())
            .map_err(|_| R1CSError::VerificationError)?;

        let a = proof.ipp_proof.a;
        let b = proof.ipp_proof.b;

        let y_inv = y.invert();
        let y_inv_vec = util::exp_iter(y_inv)
            .take(padded_n)
            .collect::<Vec<Scalar>>();
        // y^(-n) o w_R, padded with zeros
        let yneg_wR = wR
            .into_iter()
            .zip(y_inv_vec.iter())
            .map(|(wRi, exp_y_inv)| wRi * exp_y_inv)
            .chain(iter::repeat_n(Scalar::ZERO, pad))
            .collect::<Vec<Scalar>>();

        let delta = inner_product(&yneg_wR[0..n], &wL);

        // The generators of the second phase, and those of the padding
        // with them, are scaled by u.
        let u_for_g = iter::repeat_n(Scalar::ONE, n1).chain(iter::repeat_n(u, n2 + pad));
        let u_for_h = u_for_g.clone();

        // define parameters for P check
        let g_scalars = yneg_wR
            .iter()
            .zip(u_for_g)
            .zip(s.iter().take(padded_n))
            .map(|((yneg_wRi, u_or_1), s_i)| u_or_1 * (x * yneg_wRi - a * s_i));

        // 1/s[i] is s[!i], and !i runs from padded_n-1 to 0 as i runs
        // from 0 to padded_n-1
        let h_scalars = y_inv_vec
            .iter()
            .zip(u_for_h)
            .zip(s.iter().rev().take(padded_n))
            .zip(wL.into_iter().chain(iter::repeat_n(Scalar::ZERO, pad)))
            .zip(wO.into_iter().chain(iter::repeat_n(Scalar::ZERO, pad)))
            .map(|((((y_inv_i, u_or_1), s_i_inv), wLi), wOi)| {
                u_or_1 * (y_inv_i * (x * wLi + wOi - b * s_i_inv) - Scalar::ONE)
            });

        // The verifier has two equations to check and folds them into
        // one with a random factor r.  The generator behind r is keyed
        // with the transcript and with fresh randomness; there are no
        // secrets to add.
        use rand::thread_rng;
        let mut rng = self
            .transcript
            .borrow_mut()
            .build_rng()
            .finalize(&mut thread_rng());
        let r = Scalar::random(&mut rng);

        let xx = x * x;
        let rxx = r * xx;
        let xxx = x * xx;

        // group the T_scalars and T_points together
        let T_scalars = [r * x, rxx * x, rxx * xx, rxx * xxx, rxx * xx * xx];
        let T_points = [proof.T_1, proof.T_3, proof.T_4, proof.T_5, proof.T_6];

        let mega_check = DecafPoint::optional_multiscalar_mul(
            iter::once(x) // A_I1
                .chain(iter::once(xx)) // A_O1
                .chain(iter::once(xxx)) // S1
                .chain(iter::once(u * x)) // A_I2
                .chain(iter::once(u * xx)) // A_O2
                .chain(iter::once(u * xxx)) // S2
                .chain(wV.iter().map(|wVi| wVi * rxx)) // V
                .chain(T_scalars.iter().cloned()) // T_points
                .chain(iter::once(
                    w * (proof.t_x - a * b) + r * (xx * (wc + delta) - proof.t_x),
                )) // B
                .chain(iter::once(-proof.e_blinding - r * proof.t_x_blinding)) // B_blinding
                .chain(g_scalars) // G
                .chain(h_scalars) // H
                .chain(u_sq.iter().cloned()) // ipp_proof.L_vec
                .chain(u_inv_sq.iter().cloned()), // ipp_proof.R_vec
            iter::once(proof.A_I1.decompress())
                .chain(iter::once(proof.A_O1.decompress()))
                .chain(iter::once(proof.S1.decompress()))
                .chain(iter::once(proof.A_I2.decompress()))
                .chain(iter::once(proof.A_O2.decompress()))
                .chain(iter::once(proof.S2.decompress()))
                .chain(self.V.iter().map(|V_i| V_i.decompress()))
                .chain(T_points.iter().map(|T_i| T_i.decompress()))
                .chain(iter::once(Some(pc_gens.B)))
                .chain(iter::once(Some(pc_gens.B_blinding)))
                .chain(gens.G(padded_n).map(|&G_i| Some(G_i)))
                .chain(gens.H(padded_n).map(|&H_i| Some(H_i)))
                .chain(proof.ipp_proof.L_vec.iter().map(|L_i| L_i.decompress()))
                .chain(proof.ipp_proof.R_vec.iter().map(|R_i| R_i.decompress())),
        )
        .ok_or(R1CSError::VerificationError)?;

        if !mega_check.is_identity() {
            return Err(R1CSError::VerificationError);
        }

        Ok(self.transcript)
    }
}

impl<T: BorrowMut<Transcript>> CheckpointableConstraintSystem for Verifier<T> {
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            system: self.id.clone(),
            // A callback takes its checkpoints through
            // `RandomizingVerifier`.
            randomized: false,
            transcript: Borrow::<Transcript>::borrow(&self.transcript).clone(),
            pending_multiplier: self.pending_multiplier,
            n_constraints: self.constraints.len(),
            n_multipliers: self.num_vars,
            n_committed: self.V.len(),
            n_deferred: self.deferred_constraints.len(),
        }
    }

    fn rollback(&mut self, cp: Checkpoint) {
        // The counts and the transcript of a checkpoint mean something
        // for the constraint system they were taken from only.
        cp.assert_taken_from(&self.id);

        self.constraints.truncate(cp.n_constraints);
        self.num_vars = cp.n_multipliers;
        self.V.truncate(cp.n_committed);
        self.deferred_constraints.truncate(cp.n_deferred);
        self.pending_multiplier = cp.pending_multiplier;
        *self.transcript.borrow_mut() = cp.transcript;
    }
}

impl<T: BorrowMut<Transcript>> CheckpointableConstraintSystem for RandomizingVerifier<T> {
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            randomized: true,
            ..self.verifier.checkpoint()
        }
    }

    fn rollback(&mut self, cp: Checkpoint) {
        cp.assert_taken_from(&self.verifier.id);
        // The transcript of a first-phase checkpoint has not absorbed
        // A_I1, A_O1 and S1: restoring it would unbind the challenges.
        cp.assert_randomized();
        self.verifier.rollback(cp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::inner_product_proof::InnerProductProof;
    use crate::r1cs::Prover;

    use decaf448::traits::Identity;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    /// The transcript label of the application in these tests.
    const LABEL: &[u8] = b"r1cs unit test";

    /// The next 32 bytes a transcript would produce: two transcripts agree
    /// on them exactly when they absorbed the same messages.
    fn fingerprint(transcript: &mut Transcript) -> [u8; 32] {
        let mut buf = [0u8; 32];
        transcript.challenge_bytes(b"fingerprint", &mut buf);
        buf
    }

    /// The statements that the tests prove.  All of them are about four
    /// committed values `v0, v1, v2, v3` and all of them hold for
    /// [`WITNESS`].
    #[derive(Copy, Clone, Debug, PartialEq)]
    enum Circuit {
        /// `v0 + v1 + 7 = v3` and no gates at all.
        Linear,
        /// The same equation scaled by a challenge: a randomization
        /// phase that allocates no gates.
        ChallengeOnly,
        /// The linear equation and three gates of the first phase.
        OnePhase,
        /// The linear equation and two gates of the randomization phase.
        TwoPhase,
        /// Everything: three gates of the first phase and two of the
        /// second, five gates that are padded to eight.
        Both,
    }

    use Circuit::*;

    const CIRCUITS: [Circuit; 5] = [Linear, ChallengeOnly, OnePhase, TwoPhase, Both];

    /// Values that satisfy every circuit: `3 * 5 = 15` and `3 + 5 + 7 = 15`.
    const WITNESS: [u64; 4] = [3, 5, 15, 15];

    impl Circuit {
        /// The number of gates of the first phase and of the second.
        fn gates(self) -> (usize, usize) {
            match self {
                Linear | ChallengeOnly => (0, 0),
                OnePhase => (3, 0),
                TwoPhase => (0, 2),
                Both => (3, 2),
            }
        }

        fn padded_n(self) -> usize {
            let (n1, n2) = self.gates();
            (n1 + n2).next_power_of_two()
        }

        fn has_randomization_phase(self) -> bool {
            self != Linear && self != OnePhase
        }

        /// Whether the circuit says anything about `v2`.
        fn constrains_v2(self) -> bool {
            self.gates() != (0, 0)
        }

        /// Adds the constraints of the circuit.  The prover passes the
        /// values of the variables `v` as `w`, the verifier passes `None`.
        fn gadget<CS: RandomizableConstraintSystem>(
            self,
            cs: &mut CS,
            v: [Variable; 4],
            w: Option<[Scalar; 4]>,
        ) -> Result<(), R1CSError> {
            if self == ChallengeOnly {
                return cs.specify_randomized_constraints(move |cs| {
                    let z = cs.challenge_scalar(b"test challenge");
                    cs.constrain((v[0] + v[1] + Scalar::from(7u64) - v[3]) * z);
                    Ok(())
                });
            }

            cs.constrain(v[0] + v[1] + Scalar::from(7u64) - v[3]);

            if self == OnePhase || self == Both {
                // v0 * v1 = v2
                let (_, _, o) = cs.multiply(v[0].into(), v[1].into());
                cs.constrain(o - v[2]);

                // A gate whose wires are allocated one at a time.
                let x = cs.allocate(w.map(|w| w[3]))?;
                let y = cs.allocate(w.map(|w| w[2]))?;
                cs.constrain(x - v[3]);
                cs.constrain(y - v[2]);

                // v0 * v2 = 45
                let (l, r, o) = cs.allocate_multiplier(w.map(|w| (w[0], w[2])))?;
                cs.constrain(l - v[0]);
                cs.constrain(r - v[2]);
                cs.constrain(o - Scalar::from(45u64));
            }

            if self == TwoPhase || self == Both {
                cs.specify_randomized_constraints(move |cs| {
                    let z = cs.challenge_scalar(b"test challenge");

                    // (v0 + z) * (v1 + z) = v2 + z * (v0 + v1) + z^2
                    let (_, _, o) = cs.multiply(v[0] + z, v[1] + z);
                    cs.constrain(o - v[2] - (v[0] + v[1]) * z - z * z);

                    // v1 * v1 = 25
                    let (l, r, o) = cs.allocate_multiplier(w.map(|w| (w[1], w[1])))?;
                    cs.constrain(l - v[1]);
                    cs.constrain(r - v[1]);
                    cs.constrain(o - Scalar::from(25u64));
                    Ok(())
                })?;
            }

            Ok(())
        }
    }

    /// A proof with everything needed to check it.
    struct Instance {
        circuit: Circuit,
        pc_gens: PedersenGens,
        bp_gens: BulletproofGens,
        commitments: Vec<CompressedDecaf>,
        proof: R1CSProof,
        /// The prover's transcript as the proof left it.
        transcript: Transcript,
    }

    impl Instance {
        /// Commits to `witness` and proves `circuit` about it, whether it
        /// holds or not.  All randomness comes from `seed`.
        fn new(circuit: Circuit, witness: [u64; 4], seed: u8) -> Self {
            let pc_gens = PedersenGens::default();
            let bp_gens = BulletproofGens::new(8, 1);
            let mut rng = ChaCha20Rng::from_seed([seed; 32]);

            let w = witness.map(Scalar::from);
            let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
            let (commitments, vars): (Vec<_>, Vec<_>) = w
                .iter()
                .map(|v| prover.commit(*v, Scalar::random(&mut rng)))
                .unzip();
            circuit
                .gadget(&mut prover, vars.try_into().unwrap(), Some(w))
                .unwrap();
            let (proof, transcript) = prover.prove_with_rng(&bp_gens, &mut rng).unwrap();

            Instance {
                circuit,
                pc_gens,
                bp_gens,
                commitments,
                proof,
                transcript,
            }
        }

        /// The proof of `circuit` for [`WITNESS`], the same every time.
        fn deterministic(circuit: Circuit) -> Self {
            Self::new(circuit, WITNESS, 1)
        }

        /// Checks `proof` against `circuit` and `commitments`, with a
        /// transcript that starts from `label`.
        fn verify_statement(
            &self,
            label: &'static [u8],
            circuit: Circuit,
            commitments: &[CompressedDecaf],
            proof: &R1CSProof,
        ) -> Result<Transcript, R1CSError> {
            let mut verifier = Verifier::new(Transcript::new(label));
            let vars: Vec<_> = commitments.iter().map(|V| verifier.commit(*V)).collect();
            circuit.gadget(&mut verifier, vars[..4].try_into().unwrap(), None)?;
            verifier.verify_and_return_transcript(proof, &self.pc_gens, &self.bp_gens)
        }

        /// Checks `proof` against the statement of this instance.
        fn verify(&self, proof: &R1CSProof) -> Result<(), R1CSError> {
            self.verify_statement(LABEL, self.circuit, &self.commitments, proof)
                .map(|_| ())
        }
    }

    #[test]
    fn proofs_verify_and_leave_both_transcripts_in_the_same_state() {
        for circuit in CIRCUITS {
            let mut instance = Instance::deterministic(circuit);
            let proof = &instance.proof;

            let mut transcript = instance
                .verify_statement(LABEL, circuit, &instance.commitments, proof)
                .unwrap();
            assert_eq!(
                fingerprint(&mut transcript),
                fingerprint(&mut instance.transcript),
                "{:?}",
                circuit
            );

            // The shape of the proof follows from the numbers of gates.
            let (_, n2) = circuit.gates();
            let rounds = circuit.padded_n().trailing_zeros() as usize;
            assert_eq!(proof.ipp_proof.L_vec.len(), rounds);
            assert_eq!(proof.ipp_proof.R_vec.len(), rounds);
            let elements = if n2 > 0 { 16 } else { 13 } + 2 * rounds;
            assert_eq!(proof.to_bytes().len(), 1 + 56 * elements);
            assert_eq!(proof.to_bytes()[0], (n2 > 0) as u8);

            // The proof survives serialization.
            let proof = R1CSProof::from_bytes(&proof.to_bytes()).unwrap();
            assert_eq!(instance.verify(&proof), Ok(()));
        }
    }

    /// Replays the messages and challenges of a proof by hand, with the
    /// labels written out, and arrives at the state in which the prover
    /// left its transcript.  This pins the labels, the order and the
    /// encodings: a change to any of them changes every proof.
    #[test]
    fn transcript_is_driven_as_documented() {
        for circuit in CIRCUITS {
            let mut instance = Instance::deterministic(circuit);
            let proof = &instance.proof;

            let challenge = |t: &mut Transcript, label: &'static [u8]| {
                let mut buf = [0u8; 112];
                t.challenge_bytes(label, &mut buf);
            };

            let mut t = Transcript::new(LABEL);
            t.append_message(b"dom-sep", b"r1cs v1");
            for V in instance.commitments.iter() {
                t.append_message(b"V", V.as_bytes());
            }
            t.append_message(b"m", &4u64.to_le_bytes());
            t.append_message(b"A_I1", proof.A_I1.as_bytes());
            t.append_message(b"A_O1", proof.A_O1.as_bytes());
            t.append_message(b"S1", proof.S1.as_bytes());
            if circuit.has_randomization_phase() {
                t.append_message(b"dom-sep", b"r1cs-2phase");
                // What the callback of the circuit asks for.
                challenge(&mut t, b"test challenge");
            } else {
                t.append_message(b"dom-sep", b"r1cs-1phase");
            }
            // 56 zero bytes each if the second phase has no gates.
            t.append_message(b"A_I2", proof.A_I2.as_bytes());
            t.append_message(b"A_O2", proof.A_O2.as_bytes());
            t.append_message(b"S2", proof.S2.as_bytes());
            challenge(&mut t, b"y");
            challenge(&mut t, b"z");
            t.append_message(b"T_1", proof.T_1.as_bytes());
            t.append_message(b"T_3", proof.T_3.as_bytes());
            t.append_message(b"T_4", proof.T_4.as_bytes());
            t.append_message(b"T_5", proof.T_5.as_bytes());
            t.append_message(b"T_6", proof.T_6.as_bytes());
            challenge(&mut t, b"u");
            challenge(&mut t, b"x");
            t.append_message(b"t_x", proof.t_x.as_bytes());
            t.append_message(b"t_x_blinding", proof.t_x_blinding.as_bytes());
            t.append_message(b"e_blinding", proof.e_blinding.as_bytes());
            challenge(&mut t, b"w");
            // The inner product proof.
            t.append_message(b"dom-sep", b"ipp v1");
            t.append_message(b"n", &(circuit.padded_n() as u64).to_le_bytes());
            for (L, R) in proof.ipp_proof.L_vec.iter().zip(&proof.ipp_proof.R_vec) {
                t.append_message(b"L", L.as_bytes());
                t.append_message(b"R", R.as_bytes());
                challenge(&mut t, b"u");
            }

            assert_eq!(
                fingerprint(&mut t),
                fingerprint(&mut instance.transcript),
                "{:?}",
                circuit
            );

            let (_, n2) = circuit.gates();
            let identity = CompressedDecaf::identity();
            assert_eq!(proof.A_I2 == identity, n2 == 0);
            assert_eq!(proof.A_O2 == identity, n2 == 0);
            assert_eq!(proof.S2 == identity, n2 == 0);
        }
    }

    #[test]
    fn tampering_with_any_component_is_detected() {
        for circuit in [OnePhase, Both] {
            let instance = Instance::deterministic(circuit);
            let proof = &instance.proof;
            assert_eq!(instance.verify(proof), Ok(()));

            let B = instance.pc_gens.B;
            let moved = |point: &CompressedDecaf| (point.decompress().unwrap() + B).compress();
            let negated = |point: &CompressedDecaf| (-point.decompress().unwrap()).compress();
            let bumped = |scalar: &Scalar| scalar + Scalar::ONE;

            let check = |name: &str, tamper: &dyn Fn(&mut R1CSProof)| {
                let mut tampered = proof.clone();
                tamper(&mut tampered);
                assert_ne!(tampered.to_bytes(), proof.to_bytes(), "{}", name);
                assert_eq!(
                    instance.verify(&tampered),
                    Err(R1CSError::VerificationError),
                    "{:?}: {}",
                    circuit,
                    name
                );
            };

            check("A_I1", &|p| p.A_I1 = moved(&p.A_I1));
            check("A_O1", &|p| p.A_O1 = moved(&p.A_O1));
            check("S1", &|p| p.S1 = moved(&p.S1));
            // These three are the identity in a proof of one phase, and
            // moving them makes commitments out of them.
            check("A_I2", &|p| p.A_I2 = moved(&p.A_I2));
            check("A_O2", &|p| p.A_O2 = moved(&p.A_O2));
            check("S2", &|p| p.S2 = moved(&p.S2));
            check("T_1", &|p| p.T_1 = moved(&p.T_1));
            check("T_3", &|p| p.T_3 = moved(&p.T_3));
            check("T_4", &|p| p.T_4 = moved(&p.T_4));
            check("T_5", &|p| p.T_5 = moved(&p.T_5));
            check("T_6", &|p| p.T_6 = moved(&p.T_6));
            check("t_x", &|p| p.t_x = bumped(&p.t_x));
            check("t_x_blinding", &|p| {
                p.t_x_blinding = bumped(&p.t_x_blinding)
            });
            check("e_blinding", &|p| p.e_blinding = bumped(&p.e_blinding));
            check("a", &|p| p.ipp_proof.a = bumped(&p.ipp_proof.a));
            check("b", &|p| p.ipp_proof.b = bumped(&p.ipp_proof.b));
            for j in 0..proof.ipp_proof.L_vec.len() {
                check("L", &|p| {
                    p.ipp_proof.L_vec[j] = moved(&p.ipp_proof.L_vec[j])
                });
                check("R", &|p| {
                    p.ipp_proof.R_vec[j] = moved(&p.ipp_proof.R_vec[j])
                });
                check("L and R swapped", &|p| {
                    mem::swap(&mut p.ipp_proof.L_vec[j], &mut p.ipp_proof.R_vec[j])
                });
            }

            // Sign changes and elements in each other's places.
            check("-A_I1", &|p| p.A_I1 = negated(&p.A_I1));
            check("-T_1", &|p| p.T_1 = negated(&p.T_1));
            check("-t_x", &|p| p.t_x = -p.t_x);
            check("A_I1 and A_O1 swapped", &|p| {
                mem::swap(&mut p.A_I1, &mut p.A_O1)
            });
            check("A_O1 and S1 swapped", &|p| {
                mem::swap(&mut p.A_O1, &mut p.S1)
            });
            check("T_1 and T_3 swapped", &|p| {
                mem::swap(&mut p.T_1, &mut p.T_3)
            });
            check("T_5 and T_6 swapped", &|p| {
                mem::swap(&mut p.T_5, &mut p.T_6)
            });
            check("t_x and t_x_blinding swapped", &|p| {
                mem::swap(&mut p.t_x, &mut p.t_x_blinding)
            });
            check("a and b swapped", &|p| {
                mem::swap(&mut p.ipp_proof.a, &mut p.ipp_proof.b)
            });
            check("rounds swapped", &|p| {
                p.ipp_proof.L_vec.swap(0, 1);
                p.ipp_proof.R_vec.swap(0, 1);
            });
            if circuit == Both {
                check("phases swapped", &|p| {
                    mem::swap(&mut p.A_I1, &mut p.A_I2);
                    mem::swap(&mut p.A_O1, &mut p.A_O2);
                    mem::swap(&mut p.S1, &mut p.S2);
                });
                check("second phase dropped", &|p| {
                    p.A_I2 = CompressedDecaf::identity();
                    p.A_O2 = CompressedDecaf::identity();
                    p.S2 = CompressedDecaf::identity();
                });
            }

            // A proof with another number of rounds.
            check("a round less", &|p| {
                p.ipp_proof.L_vec.pop();
                p.ipp_proof.R_vec.pop();
            });
            check("a round more", &|p| {
                p.ipp_proof.L_vec.push(p.T_1);
                p.ipp_proof.R_vec.push(p.T_3);
            });
        }
    }

    #[test]
    fn identity_and_invalid_points_are_rejected() {
        let instance = Instance::deterministic(Both);
        let rejected = Err(R1CSError::VerificationError);

        let identity = CompressedDecaf::identity();
        // Not the encoding of any group element.
        let invalid = CompressedDecaf([0xffu8; 56]);
        assert!(invalid.decompress().is_none());

        type Field = fn(&mut R1CSProof) -> &mut CompressedDecaf;
        let fields: [(&str, Field); 13] = [
            ("A_I1", |p| &mut p.A_I1),
            ("A_O1", |p| &mut p.A_O1),
            ("S1", |p| &mut p.S1),
            ("A_I2", |p| &mut p.A_I2),
            ("A_O2", |p| &mut p.A_O2),
            ("S2", |p| &mut p.S2),
            ("T_1", |p| &mut p.T_1),
            ("T_3", |p| &mut p.T_3),
            ("T_4", |p| &mut p.T_4),
            ("T_5", |p| &mut p.T_5),
            ("T_6", |p| &mut p.T_6),
            ("L", |p| &mut p.ipp_proof.L_vec[1]),
            ("R", |p| &mut p.ipp_proof.R_vec[1]),
        ];
        for (name, field) in fields {
            for bad in [identity, invalid] {
                let mut proof = instance.proof.clone();
                *field(&mut proof) = bad;
                assert_eq!(instance.verify(&proof), rejected, "{}", name);
            }
        }

        // A commitment that is not a group element is found out as well.
        for i in 0..4 {
            let mut commitments = instance.commitments.clone();
            commitments[i] = invalid;
            let result = instance.verify_statement(LABEL, Both, &commitments, &instance.proof);
            assert_eq!(result.map(|_| ()), rejected);
        }
    }

    /// The verification equation holds for a proof of the empty statement
    /// that consists of identity elements and zeros.  Such a proof says
    /// nothing, and the verifier refuses the identity elements.
    #[test]
    fn proof_made_of_identity_elements_is_rejected() {
        let identity = CompressedDecaf::identity();
        let proof = R1CSProof {
            A_I1: identity,
            A_O1: identity,
            S1: identity,
            A_I2: identity,
            A_O2: identity,
            S2: identity,
            T_1: identity,
            T_3: identity,
            T_4: identity,
            T_5: identity,
            T_6: identity,
            t_x: Scalar::ZERO,
            t_x_blinding: Scalar::ZERO,
            e_blinding: Scalar::ZERO,
            // l(x) = (0) and r(x) = (-1): the one padding gate.
            ipp_proof: InnerProductProof {
                L_vec: vec![],
                R_vec: vec![],
                a: Scalar::ZERO,
                b: -Scalar::ONE,
            },
        };

        let verifier = Verifier::new(Transcript::new(LABEL));
        assert_eq!(
            verifier.verify(
                &proof,
                &PedersenGens::default(),
                &BulletproofGens::new(1, 1)
            ),
            Err(R1CSError::VerificationError)
        );

        // The honest proof of the empty statement is accepted.
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(1, 1);
        let proof = Prover::new(&pc_gens, Transcript::new(LABEL))
            .prove(&bp_gens)
            .unwrap();
        assert_eq!(proof.to_bytes().len(), 1 + 56 * 13);
        let verifier = Verifier::new(Transcript::new(LABEL));
        assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), Ok(()));
    }

    #[test]
    fn proof_does_not_verify_for_another_statement() {
        let rejected = Err(R1CSError::VerificationError);

        for circuit in CIRCUITS {
            let instance = Instance::deterministic(circuit);
            let proof = &instance.proof;
            let commitments = &instance.commitments;
            let verify = |label, circuit, commitments: &[CompressedDecaf]| {
                instance
                    .verify_statement(label, circuit, commitments, proof)
                    .map(|_| ())
            };
            assert_eq!(verify(LABEL, circuit, commitments), Ok(()));

            // Another circuit over the same commitments.  That includes
            // `Linear` and `ChallengeOnly`, which state the same equation
            // with and without a randomization phase.
            for other in CIRCUITS.into_iter().filter(|other| *other != circuit) {
                assert_eq!(
                    verify(LABEL, other, commitments),
                    rejected,
                    "{:?} as {:?}",
                    circuit,
                    other
                );
            }

            // Another application.
            assert_eq!(verify(b"another label", circuit, commitments), rejected);

            // Other commitments: two of them exchanged, one of them to
            // the same value with another blinding factor, one more than
            // the prover had.
            let mut exchanged = commitments.clone();
            exchanged.swap(0, 1);
            assert_eq!(verify(LABEL, circuit, &exchanged), rejected);

            for i in 0..4 {
                let mut reblinded = commitments.clone();
                reblinded[i] =
                    (reblinded[i].decompress().unwrap() + instance.pc_gens.B_blinding).compress();
                assert_eq!(verify(LABEL, circuit, &reblinded), rejected);
            }

            let mut extended = commitments.clone();
            extended.push(commitments[0]);
            assert_eq!(verify(LABEL, circuit, &extended), rejected);
        }
    }

    #[test]
    fn proof_is_bound_to_what_the_transcript_absorbed_before() {
        let instance = Instance::deterministic(Both);

        let verify = |message: Option<&[u8]>, extra_gate: bool| {
            let mut transcript = Transcript::new(LABEL);
            if let Some(message) = message {
                transcript.append_message(b"context", message);
            }
            let mut verifier = Verifier::new(transcript);
            let vars: Vec<_> = instance
                .commitments
                .iter()
                .map(|V| verifier.commit(*V))
                .collect();
            Both.gadget(&mut verifier, vars[..].try_into().unwrap(), None)?;
            if extra_gate {
                // A gate that no constraint mentions.
                verifier.allocate_multiplier(None)?;
            }
            verifier.verify(&instance.proof, &instance.pc_gens, &instance.bp_gens)
        };

        assert_eq!(verify(None, false), Ok(()));
        assert_eq!(
            verify(Some(b"something"), false),
            Err(R1CSError::VerificationError)
        );
        assert_eq!(verify(Some(b""), false), Err(R1CSError::VerificationError));
        assert_eq!(verify(None, true), Err(R1CSError::VerificationError));
    }

    #[test]
    fn false_statements_are_rejected() {
        for circuit in CIRCUITS {
            for i in 0..4 {
                let mut witness = WITNESS;
                witness[i] += 1;
                let instance = Instance::new(circuit, witness, 2);

                // The prover does not check its own assignments and makes
                // a proof.  A circuit without gates leaves v2 free.
                let expected = if i == 2 && !circuit.constrains_v2() {
                    Ok(())
                } else {
                    Err(R1CSError::VerificationError)
                };
                assert_eq!(
                    instance.verify(&instance.proof),
                    expected,
                    "{:?}, v{}",
                    circuit,
                    i
                );
            }
        }
    }

    #[test]
    fn every_byte_of_a_proof_matters() {
        for circuit in [OnePhase, TwoPhase] {
            let instance = Instance::deterministic(circuit);
            let bytes = instance.proof.to_bytes();

            // One flipped bit per byte, in a position that moves along.
            for i in 0..bytes.len() {
                let mut flipped = bytes.clone();
                flipped[i] ^= 1 << (i % 8);
                match R1CSProof::from_bytes(&flipped) {
                    Err(e) => assert_eq!(e, R1CSError::FormatError),
                    Ok(proof) => assert_eq!(
                        instance.verify(&proof),
                        Err(R1CSError::VerificationError),
                        "{:?}: bit {} of byte {}",
                        circuit,
                        i % 8,
                        i
                    ),
                }
            }
        }
    }

    #[test]
    fn verification_needs_enough_generators() {
        for circuit in CIRCUITS {
            let mut instance = Instance::deterministic(circuit);
            let needed = circuit.padded_n();

            instance.bp_gens = BulletproofGens::new(needed, 1);
            assert_eq!(instance.verify(&instance.proof), Ok(()));

            instance.bp_gens = BulletproofGens::new(needed - 1, 1);
            assert_eq!(
                instance.verify(&instance.proof),
                Err(R1CSError::InvalidGeneratorsLength)
            );
        }
    }

    #[test]
    fn error_of_a_callback_is_passed_on() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(1, 1);
        let error = R1CSError::GadgetError {
            description: "refused".to_string(),
        };

        // The second callback fails; the third must not run.
        fn gadget<CS: RandomizableConstraintSystem>(cs: &mut CS) -> Result<(), R1CSError> {
            cs.specify_randomized_constraints(|cs| {
                cs.challenge_scalar(b"first");
                Ok(())
            })?;
            cs.specify_randomized_constraints(|_| {
                Err(R1CSError::GadgetError {
                    description: "refused".to_string(),
                })
            })?;
            cs.specify_randomized_constraints(|_| panic!("ran after an error"))
        }

        let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
        gadget(&mut prover).unwrap();
        assert_eq!(prover.prove(&bp_gens).unwrap_err(), error);

        let proof = Prover::new(&pc_gens, Transcript::new(LABEL))
            .prove(&bp_gens)
            .unwrap();
        let mut verifier = Verifier::new(Transcript::new(LABEL));
        gadget(&mut verifier).unwrap();
        assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), Err(error));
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
        let bp_gens = BulletproofGens::new(1, 1);

        // Any proof with the three points A_I1, A_O1, S1 will do:
        // verification stops before it looks at more.
        let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
        prover
            .allocate_multiplier(Some((Scalar::from(2u64), Scalar::from(3u64))))
            .unwrap();
        let proof = prover.prove(&bp_gens).unwrap();

        let mut verifier = Verifier::new(Transcript::new(LABEL));
        verifier.allocate_multiplier(None).unwrap();
        verifier
            .specify_randomized_constraints(|cs| {
                let mut cp = cs.checkpoint();
                cp.n_multipliers = 0;
                cs.rollback(cp);
                Ok(())
            })
            .unwrap();

        assert_eq!(
            verifier.verify(&proof, &pc_gens, &bp_gens),
            Err(R1CSError::GadgetError {
                description: "the randomization phase removed gates of the first phase".into()
            })
        );
    }

    #[test]
    fn callbacks_run_in_the_order_in_which_they_were_given() {
        // Each callback multiplies by its own challenge; the product is
        // the same in any order, the proof is not.
        fn gadget<CS: RandomizableConstraintSystem>(
            cs: &mut CS,
            v: Variable,
            labels: [&'static [u8]; 2],
        ) -> Result<(), R1CSError> {
            for label in labels {
                cs.specify_randomized_constraints(move |cs| {
                    let z = cs.challenge_scalar(label);
                    cs.constrain((v - Scalar::from(9u64)) * z);
                    Ok(())
                })?;
            }
            Ok(())
        }

        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(1, 1);

        let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
        let (commitment, var) = prover.commit(Scalar::from(9u64), Scalar::from(1234u64));
        gadget(&mut prover, var, [b"one", b"two"]).unwrap();
        let proof = prover.prove(&bp_gens).unwrap();

        let verify = |labels| {
            let mut verifier = Verifier::new(Transcript::new(LABEL));
            let var = verifier.commit(commitment);
            gadget(&mut verifier, var, labels)?;
            verifier.verify(&proof, &pc_gens, &bp_gens)
        };
        assert_eq!(verify([b"one", b"two"]), Ok(()));
        assert_eq!(verify([b"two", b"one"]), Err(R1CSError::VerificationError));
    }

    #[test]
    fn verifier_counts_what_the_prover_counts() {
        let pc_gens = PedersenGens::default();

        for circuit in CIRCUITS {
            let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
            let w = WITNESS.map(Scalar::from);
            let (commitments, vars): (Vec<_>, Vec<_>) =
                w.iter().map(|v| prover.commit(*v, Scalar::ONE)).unzip();
            circuit
                .gadget(&mut prover, vars[..].try_into().unwrap(), Some(w))
                .unwrap();

            let mut verifier = Verifier::new(Transcript::new(LABEL));
            let vars: Vec<_> = commitments.iter().map(|V| verifier.commit(*V)).collect();
            circuit
                .gadget(&mut verifier, vars[..].try_into().unwrap(), None)
                .unwrap();

            // Before the randomization phase: the gates of the first
            // phase, the constraints added so far and the callbacks that
            // wait.
            let (p, v) = (prover.metrics(), verifier.metrics());
            let (n1, _) = circuit.gates();
            let phase_one = match circuit {
                ChallengeOnly => 0,
                Linear | TwoPhase => 1,
                // multiply adds two constraints by itself
                OnePhase | Both => 1 + 3 + 2 + 3,
            };
            let phase_two = circuit.has_randomization_phase() as usize;
            for m in [p, v] {
                assert_eq!(m.multipliers, n1, "{:?}", circuit);
                assert_eq!(m.phase_one_constraints, phase_one, "{:?}", circuit);
                assert_eq!(m.phase_two_constraints, phase_two, "{:?}", circuit);
                assert_eq!(m.constraints, phase_one + phase_two, "{:?}", circuit);
            }
        }
    }

    /// A gate whose left wire was allocated in the first phase is closed
    /// when that phase ends: the first `allocate` of the randomization
    /// phase opens a new gate, for the prover and the verifier alike.
    #[test]
    fn half_used_gate_does_not_reach_into_the_randomization_phase() {
        fn gadget<CS: RandomizableConstraintSystem>(
            cs: &mut CS,
            v: Variable,
            w: Option<Scalar>,
        ) -> Result<(), R1CSError> {
            let x = cs.allocate(w)?;
            assert_eq!(x, Variable::MultiplierLeft(0));
            cs.constrain(x - v);
            cs.specify_randomized_constraints(move |cs| {
                let y = cs.allocate(w)?;
                assert_eq!(y, Variable::MultiplierLeft(1));
                let z = cs.allocate(w)?;
                assert_eq!(z, Variable::MultiplierRight(1));
                cs.constrain(y - v);
                cs.constrain(z - v);
                Ok(())
            })
        }

        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(2, 1);

        let mut prover = Prover::new(&pc_gens, Transcript::new(LABEL));
        let (commitment, var) = prover.commit(Scalar::from(6u64), Scalar::from(77u64));
        gadget(&mut prover, var, Some(Scalar::from(6u64))).unwrap();
        let proof = prover.prove(&bp_gens).unwrap();

        let mut verifier = Verifier::new(Transcript::new(LABEL));
        let var = verifier.commit(commitment);
        gadget(&mut verifier, var, None).unwrap();
        assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), Ok(()));
    }

    // The frozen proofs below were printed by `print_golden_r1cs_proofs`:
    //
    //     cargo test -p bulletproofs --all-features --lib \
    //         print_golden_r1cs_proofs -- --ignored --nocapture
    //
    // They change only if the protocol, the generators or the way the
    // prover derives its blinding factors change.

    const GOLDEN_ONE_PHASE: &[&str] = &[
        "00e84a91983d543ab5f5430e16562ac0494571bd9a685e75329a0ff60a494fa66a687c15b1eb01c63867ca068faf290f78ada9c4ffc76783",
        "71aa65e091d4123c255692652b5a81fd118901f66b87788601d282c616e44550249dfd0cff13b44cde016f72494d6392f1da538f04d68777",
        "ca5c22486d2b825dd0204a662ac933492c9fd20b168eb5f94180a6f6be9b0b1a0c50c8a4ed2ec169048933c0d27f87c5c12864eb18c52923",
        "3b142987e012d526e08edee07e289b0b0b5574cc039213f7b5df8dbea8b5bb043dddb3936d82f80df2d9a13f02467057a03a28c84d8bfcf5",
        "8e6e599272ef506cf555751b5e5b02d18c0d701cf37eb69068284cdc314a9614e0a3430ee26c473cdcc91de270991505151a5c92c6a10d29",
        "3596e69561eb74a565a20fe525935a83893fa5ff69789117d7ddebf098f4f2775269d78ff8ed321c557d381b9758c729db059453ba55e8cb",
        "e580a57215200eb00382a9a21020292b2cf4e4319b22b110bd4b9a098d1b9694d6dad2d3058885be9075c55f780eb94d7ff732cdfe273956",
        "7dfe49d9a8f9a72ec300904c90892754133aff55c91aaf08f8edab0c7012490ced214a4cca98f13f8f59e93c409bb8c022526847415cb727",
        "3106712a81a5d99e436966d8efccbe0b02ab8b7b1a47b7b64100a1dfd5524e6b280980945205867850c77e79432d8efce2ec3627672b9edb",
        "381db6b9b7c8ee937a9ab98f75cf8fc6b85f92aca706dfae8e1eb034cb7035f3f3812e8ae3a08756406859f36ecc37b3740ca53b27e38dcf",
        "27e5821b1b02174aaa096d696bcd6b4912dd4f8ce09ccd1c2f2901db1c4b8c0b5f49b8fa8334149c08a7a518a318c3e66782219daf96c7f5",
        "0860b6e82e2ddee8e3288e2908a46dc0300408fcc796583b8f54e5d369a349f67eb274051b0e2287d79450cfd4a6906513d014649f0b8028",
        "634e9053f18b1006de8b227115b6719c459f90d7615f5c84d1ea5ef1f7f492203652cf780b12f639fdfae35638a5d8c12ae1234f8885286d",
        "97bcd5b76dc70dfeec990b4671a6f855eea4d8770fdc5a799bb84251e3824bd2cb29138f175e04cecac41b42bc7aa021d9a29b2cd5ded123",
        "79804e1816d4cbba64240958c2be09baa81bf38d1309b7d05c748ebc24685dc410e66ba74ad670215c36b10a4bb9e585a4d4742184f40a59",
        "853e55ee5abc6c67ac117415bad6692f46fa3590983c1e6f0bb6c044e535a4fa5fec4fece62bc7d5b5d89e84b6815ade58391463786ad35d",
        "26bd35932ab3bf4404935f7094d610f24a610225945c0a45b1ca4e0bf1b2b37b1c7500a90c1250e1cd2b8cdc373790b8f825c0d3efbae567",
        "3b",
    ];

    const GOLDEN_TWO_PHASE: &[&str] = &[
        "01e84a91983d543ab5f5430e16562ac0494571bd9a685e75329a0ff60a494fa66a687c15b1eb01c63867ca068faf290f78ada9c4ffc76783",
        "71aa65e091d4123c255692652b5a81fd118901f66b87788601d282c616e44550249dfd0cff13b44cde016f72494d6392f1da538f04d68777",
        "ca5c22486d2b825dd0204a662ac933492c9fd20b168eb5f94180a6f6be9b0b1a0c50c8a4ed2ec169048933c0d27f87c5c12864eb18c52923",
        "3b8e728eefcf898414ded692bc2e1fa672aaa10de55f63e5b46505d59930797cab03248e2aaf9478355057ac24460f84b07052c75f5a4bdc",
        "a3e6c8868ba5014bab5b0e93686d8f40aa2adef5866a508e4f86c9d09fca81d161f2ae0587b8618094dbd90fcb12197e4b819178ba066364",
        "1acacc844d9df11ef420da0378df1c2796335fc26c0999f81ddc06bccf4fbce8ff03e56eda74903436f562ae944bd660690fcf13056d6d6d",
        "b524cbd83cccc03a2e2a248abb2071dc4932de2dd7534a9002865c04b7fe957ef048c02ec2d0c4b0c9611ecb2e96bdc3df7319d1e3697390",
        "0b862cebd0298e4bd83a5ecdc099e2c74e1e72d5ddc3c318fe5e6866c37bdc500de638c9c21fcb2fe447aa13bb39d5453d7efb6547ad0c63",
        "93f611793600ee3264fa985fb34debf0872b9ce7ef23a097595c1f26733c25fe6893cfbe1e5fd3e2c8a843d93ac1407bbbdaca1e70a19a91",
        "6d7207ecfa29280e78fdbf49961d8825cfea2699251ed8b22f804cb47d039a3c69a1e46eb22424e72262eb1211f24ad534299b399c06b554",
        "d24451cbb151d91b7bd3d0bc592ecf11415078ad8b860795f18ced692b1964d8043f231d45a4cb9810cf35a1722ba193071b67bf9a5f4dbf",
        "197860655b016e6c81c640c59feec1e4ce3cb3de99b5713cff605473a783ee5ccb238a10d9110a404d8f81ba0e70a6ab13fb730516613079",
        "2eed68cbd612d7789be74ec2f38044bf47ef87f5929358245d7d4c7b650da68e1a5d10d4005d7cbb150f9a6b1ba38aaffeedbd74c50e74ac",
        "337d66e6cd656c5eab0899ae200d3c030d591ba7fcfd6209df293f5326bfbbf0c8ab85f34176a94f7419e9ccfea7535de3607c03b82073ca",
        "0b08cd3ab0790b7e5c168eefd67718bb8c7c355ac08c0e277f4988533936d4ac83db17cb90bb1c6bbf6d51a12c08941331ed5e7b77d37d2b",
        "74523b1a97d05940372b8d26c0356a57dbcedc4819e93703697a29a56f5a6cb35bc8004d077cb81e539ae1e1a1ebc8a094af57e15aa8d86c",
        "f5fa3e4cfa32ef20472ae90059860ffb67b4e8f6db10961391f91910113cf37b0e04c6dc5354f4ac9829648eafb59fbac059a8d5edd69501",
        "b2c8e86edcfad843b26d2a36f57a66656a95937d09d24f9b105c473935465d6ffe99cdd0f97d9300093247e4cb9a67ed9bcc5f88d067dcc1",
        "30faefd62f8ad02c2d475e4e70cd3d4191c3de9a209de224b7758d08d10b5aab20fae012368342b814d6a17850dc3789fc39208e7a1c5534",
        "a8d4160ed768455463235fdf03148611aab5d00280e4936e01ad5f086456dfde8f5fac97c777b0ba97047dd40971a9d6428372408e92ac7e",
        "95c1f711ebce42124deae0a86eed0ec8fc627ac14d027d86449abdaa86406b110b112ae5b606681eb8529a33887cffa783e85fc307d69fef",
        "15362aeb6cb6a9065ebfb113e4bb7129122bb7f185580e8b444ca2cb0422a61ba155b032eb4e75017c6e29ae09c31603a9860b0a34b46c96",
        "17",
    ];

    #[test]
    #[ignore]
    fn print_golden_r1cs_proofs() {
        for (name, circuit) in [("GOLDEN_ONE_PHASE", OnePhase), ("GOLDEN_TWO_PHASE", Both)] {
            println!("{}", name);
            let hex = hex::encode(Instance::deterministic(circuit).proof.to_bytes());
            for line in hex.as_bytes().chunks(112) {
                println!("        \"{}\",", core::str::from_utf8(line).unwrap());
            }
        }
    }

    #[test]
    fn golden_proofs_are_reproduced_and_verify() {
        for (golden, circuit) in [(GOLDEN_ONE_PHASE, OnePhase), (GOLDEN_TWO_PHASE, Both)] {
            let instance = Instance::deterministic(circuit);
            assert_eq!(hex::encode(instance.proof.to_bytes()), golden.concat());

            let proof = R1CSProof::from_bytes(&hex::decode(golden.concat()).unwrap()).unwrap();
            assert_eq!(instance.verify(&proof), Ok(()));

            // Other randomness gives another proof of the same statement.
            let other = Instance::new(circuit, WITNESS, 3);
            assert_ne!(other.proof.to_bytes(), instance.proof.to_bytes());
            assert_eq!(other.verify(&other.proof), Ok(()));
        }
    }
}
