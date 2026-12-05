//! The `party` module contains the API for the party state while the
//! party is engaging in an aggregated multiparty computation protocol.
//!
//! Each state of the MPC protocol is a Rust type of its own, and a
//! transition consumes the state it starts from.  Performing the steps
//! out of order, or performing a step twice, is therefore a compile
//! error.
//!
//! How the `dealer`, `party` and `messages` modules work together is
//! described in the documentation of the
//! [`range_proof_mpc`](crate::range_proof_mpc) module.

extern crate alloc;

use alloc::vec::Vec;
use core::iter;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::MultiscalarMul;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::errors::MPCError;
use crate::generators::{BulletproofGens, PedersenGens};
use crate::util;

#[cfg(feature = "std")]
use rand::thread_rng;

use super::messages::*;

/// The entry point of a party to the aggregated rangeproof MPC protocol.
///
/// The type has no values.  It only holds the constructor of the first
/// state, [`Party::new`].
pub struct Party {}

impl Party {
    /// Creates a party that wants to prove that `v`, committed to with
    /// the blinding factor `v_blinding`, has at most `n` bits.
    ///
    /// The result is [`MPCError::InvalidBitsize`] if `n` is not 8, 16, 32
    /// or 64, and [`MPCError::InvalidGeneratorsLength`] if `bp_gens` has
    /// fewer than `n` generators for each party.
    // `Party` is the name the protocol starts under, not a state of it.
    #[allow(clippy::new_ret_no_self)]
    pub fn new<'a>(
        bp_gens: &'a BulletproofGens,
        pc_gens: &'a PedersenGens,
        v: u64,
        v_blinding: Scalar,
        n: usize,
    ) -> Result<PartyAwaitingPosition<'a>, MPCError> {
        if !(n == 8 || n == 16 || n == 32 || n == 64) {
            return Err(MPCError::InvalidBitsize);
        }
        if bp_gens.gens_capacity < n {
            return Err(MPCError::InvalidGeneratorsLength);
        }

        let V = pc_gens.commit(v.into(), v_blinding).compress();

        Ok(PartyAwaitingPosition {
            bp_gens,
            pc_gens,
            n,
            v,
            v_blinding,
            V,
        })
    }
}

/// A party that has a value to prove and does not know yet which of the
/// \\(m\\) positions in the aggregated proof is its own.
pub struct PartyAwaitingPosition<'a> {
    bp_gens: &'a BulletproofGens,
    pc_gens: &'a PedersenGens,
    n: usize,
    v: u64,
    v_blinding: Scalar,
    V: CompressedDecaf,
}

impl<'a> PartyAwaitingPosition<'a> {
    /// Gives the party its position `j` in the aggregated proof, and
    /// with it its share of the generators.  The party commits to the
    /// bits of its value and returns the [`BitCommitment`] to send to the
    /// dealer.
    ///
    /// This is
    /// [`assign_position_with_rng`](PartyAwaitingPosition::assign_position_with_rng)
    /// with the thread-local random number generator of the `rand` crate.
    #[cfg(feature = "std")]
    pub fn assign_position(
        self,
        j: usize,
    ) -> Result<(PartyAwaitingBitChallenge<'a>, BitCommitment), MPCError> {
        self.assign_position_with_rng(j, &mut thread_rng())
    }

    /// Gives the party its position `j` in the aggregated proof, and
    /// with it its share of the generators.  The party commits to the
    /// bits of its value and returns the [`BitCommitment`] to send to the
    /// dealer.
    ///
    /// The blinding factors are drawn from `rng`.  The result is
    /// [`MPCError::InvalidGeneratorsLength`] if `bp_gens` has no
    /// generators for position `j`.
    pub fn assign_position_with_rng<T: RngCore + CryptoRng>(
        self,
        j: usize,
        rng: &mut T,
    ) -> Result<(PartyAwaitingBitChallenge<'a>, BitCommitment), MPCError> {
        if self.bp_gens.party_capacity <= j {
            return Err(MPCError::InvalidGeneratorsLength);
        }

        let bp_share = self.bp_gens.share(j);

        let a_blinding = Scalar::random(rng);
        // A = <a_L, G> + <a_R, H> + a_blinding * B_blinding
        let mut A = self.pc_gens.B_blinding * a_blinding;

        use subtle::{Choice, ConditionallySelectable};
        for (i, (G_i, H_i)) in bp_share.G(self.n).zip(bp_share.H(self.n)).enumerate() {
            // Bit i of v decides which generator is added, and the
            // choice is made without branching on the bit:
            // v_i = 0 gives a_L[i] * G[i] + a_R[i] * H[i] = -H[i],
            // v_i = 1 gives a_L[i] * G[i] + a_R[i] * H[i] =  G[i].
            let v_i = Choice::from(((self.v >> i) & 1) as u8);
            let mut point = -H_i;
            point.conditional_assign(G_i, v_i);
            A += point;
        }

        let s_blinding = Scalar::random(rng);
        let s_L: Vec<Scalar> = (0..self.n).map(|_| Scalar::random(rng)).collect();
        let s_R: Vec<Scalar> = (0..self.n).map(|_| Scalar::random(rng)).collect();

        // S = <s_L, G> + <s_R, H> + s_blinding * B_blinding
        let S = DecafPoint::multiscalar_mul(
            iter::once(&s_blinding).chain(s_L.iter()).chain(s_R.iter()),
            iter::once(&self.pc_gens.B_blinding)
                .chain(bp_share.G(self.n))
                .chain(bp_share.H(self.n)),
        );

        // The commitments go to the dealer and the secrets to the next state.
        let bit_commitment = BitCommitment {
            V_j: self.V,
            A_j: A,
            S_j: S,
        };
        let next_state = PartyAwaitingBitChallenge {
            n: self.n,
            v: self.v,
            v_blinding: self.v_blinding,
            pc_gens: self.pc_gens,
            j,
            a_blinding,
            s_blinding,
            s_L,
            s_R,
        };
        Ok((next_state, bit_commitment))
    }
}

/// The value and its blinding factor are wiped when the state is dropped.
impl Drop for PartyAwaitingPosition<'_> {
    fn drop(&mut self) {
        self.v.zeroize();
        self.v_blinding.zeroize();
    }
}

/// A party that has sent its [`BitCommitment`] and waits for the
/// [`BitChallenge`] that the dealer derives from the commitments of all
/// the parties.
pub struct PartyAwaitingBitChallenge<'a> {
    n: usize, // bitsize of the range
    v: u64,
    v_blinding: Scalar,
    j: usize,
    pc_gens: &'a PedersenGens,
    a_blinding: Scalar,
    s_blinding: Scalar,
    s_L: Vec<Scalar>,
    s_R: Vec<Scalar>,
}

impl PartyAwaitingBitChallenge<'_> {
    /// Takes the [`BitChallenge`] of the dealer, builds the polynomials
    /// of the party with it and returns the [`PolyCommitment`] to send to
    /// the dealer.
    ///
    /// This is
    /// [`apply_challenge_with_rng`](PartyAwaitingBitChallenge::apply_challenge_with_rng)
    /// with the thread-local random number generator of the `rand` crate.
    #[cfg(feature = "std")]
    pub fn apply_challenge(
        self,
        vc: &BitChallenge,
    ) -> (PartyAwaitingPolyChallenge, PolyCommitment) {
        self.apply_challenge_with_rng(vc, &mut thread_rng())
    }

    /// Takes the [`BitChallenge`] of the dealer, builds the polynomials
    /// of the party with it and returns the [`PolyCommitment`] to send to
    /// the dealer.
    ///
    /// The blinding factors of the commitments are drawn from `rng`.
    pub fn apply_challenge_with_rng<T: RngCore + CryptoRng>(
        self,
        vc: &BitChallenge,
        rng: &mut T,
    ) -> (PartyAwaitingPolyChallenge, PolyCommitment) {
        let n = self.n;
        let offset_y = util::scalar_exp_vartime(&vc.y, (self.j * n) as u64);
        let offset_z = util::scalar_exp_vartime(&vc.z, self.j as u64);

        // t(x) = <l(x), r(x)>, from the coefficients l0, l1, r0, r1.
        let mut l_poly = util::VecPoly1::zero(n);
        let mut r_poly = util::VecPoly1::zero(n);

        let offset_zz = vc.z * vc.z * offset_z;
        let mut exp_y = offset_y; // starts at y^(j*n)
        let mut exp_2 = Scalar::ONE; // starts at 2^0 = 1
        for i in 0..n {
            let a_L_i = Scalar::from((self.v >> i) & 1);
            let a_R_i = a_L_i - Scalar::ONE;

            l_poly.0[i] = a_L_i - vc.z;
            l_poly.1[i] = self.s_L[i];
            r_poly.0[i] = exp_y * (a_R_i + vc.z) + offset_zz * exp_2;
            r_poly.1[i] = exp_y * self.s_R[i];

            exp_y *= vc.y; // y^i -> y^(i+1)
            exp_2 = exp_2 + exp_2; // 2^i -> 2^(i+1)
        }

        let t_poly = l_poly.inner_product(&r_poly);

        // Commit to the coefficients t_1 and t_2.
        let t_1_blinding = Scalar::random(rng);
        let t_2_blinding = Scalar::random(rng);
        let T_1 = self.pc_gens.commit(t_poly.1, t_1_blinding);
        let T_2 = self.pc_gens.commit(t_poly.2, t_2_blinding);

        let poly_commitment = PolyCommitment {
            T_1_j: T_1,
            T_2_j: T_2,
        };

        let papc = PartyAwaitingPolyChallenge {
            v_blinding: self.v_blinding,
            a_blinding: self.a_blinding,
            s_blinding: self.s_blinding,
            offset_zz,
            l_poly,
            r_poly,
            t_poly,
            t_1_blinding,
            t_2_blinding,
        };

        (papc, poly_commitment)
    }
}

/// The value and every blinding factor are wiped when the state is dropped.
impl Drop for PartyAwaitingBitChallenge<'_> {
    fn drop(&mut self) {
        self.v.zeroize();
        self.v_blinding.zeroize();
        self.a_blinding.zeroize();
        self.s_blinding.zeroize();

        // The scalars are wiped one by one, in the buffers of the
        // vectors.  The lengths of the vectors are not secret and stay.
        for e in self.s_L.iter_mut() {
            e.zeroize();
        }
        for e in self.s_R.iter_mut() {
            e.zeroize();
        }
    }
}

/// A party that has sent its [`PolyCommitment`] and waits for the
/// [`PolyChallenge`] at which to evaluate its polynomials.
pub struct PartyAwaitingPolyChallenge {
    offset_zz: Scalar,
    l_poly: util::VecPoly1,
    r_poly: util::VecPoly1,
    t_poly: util::Poly2,
    v_blinding: Scalar,
    a_blinding: Scalar,
    s_blinding: Scalar,
    t_1_blinding: Scalar,
    t_2_blinding: Scalar,
}

impl PartyAwaitingPolyChallenge {
    /// Takes the [`PolyChallenge`] of the dealer, evaluates the
    /// polynomials of the party at it and returns the [`ProofShare`] to
    /// send to the dealer.
    ///
    /// The result is [`MPCError::MaliciousDealer`] if the challenge is
    /// zero.
    pub fn apply_challenge(self, pc: &PolyChallenge) -> Result<ProofShare, MPCError> {
        // With x = 0 the blinding terms, all multiples of x, would
        // vanish and the share would reveal the bits of the value.
        if pc.x == Scalar::ZERO {
            return Err(MPCError::MaliciousDealer);
        }

        let t_blinding_poly = util::Poly2(
            self.offset_zz * self.v_blinding,
            self.t_1_blinding,
            self.t_2_blinding,
        );

        let t_x = self.t_poly.eval(pc.x);
        let t_x_blinding = t_blinding_poly.eval(pc.x);
        let e_blinding = self.a_blinding + self.s_blinding * pc.x;
        let l_vec = self.l_poly.eval(pc.x);
        let r_vec = self.r_poly.eval(pc.x);

        Ok(ProofShare {
            t_x_blinding,
            t_x,
            e_blinding,
            l_vec,
            r_vec,
        })
    }
}

/// The blinding factors are wiped when the state is dropped.
impl Drop for PartyAwaitingPolyChallenge {
    fn drop(&mut self) {
        self.v_blinding.zeroize();
        self.a_blinding.zeroize();
        self.s_blinding.zeroize();
        self.t_1_blinding.zeroize();
        self.t_2_blinding.zeroize();

        // The polynomials l_poly, r_poly and t_poly wipe themselves:
        // their types implement Drop.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use core::mem::ManuallyDrop;

    /// Runs the destructor of every state of a party and looks at what it
    /// leaves behind in the fields that hold secrets directly.  (The
    /// vectors are wiped in buffers that are freed right after, which a
    /// test cannot look at.)
    #[test]
    fn secrets_are_wiped_when_a_state_is_dropped() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 1);
        let mut rng = rand::thread_rng();

        let v = 0xa5u64;
        let v_blinding = Scalar::random(&mut rng);
        let new_party = || Party::new(&bp_gens, &pc_gens, v, v_blinding, 8).unwrap();

        // Waiting for a position.
        let mut state = ManuallyDrop::new(new_party());
        assert_eq!(state.v, v);
        assert_eq!(state.v_blinding, v_blinding);
        // SAFETY: the state is dropped once and not used as a party
        // afterwards.  Only fields that are plain data are read from what
        // the destructor leaves.
        unsafe { ManuallyDrop::drop(&mut state) };
        assert_eq!(state.v, 0);
        assert_eq!(state.v_blinding, Scalar::ZERO);

        // Waiting for the bit challenge.
        let (state, _) = new_party().assign_position(0).unwrap();
        let mut state = ManuallyDrop::new(state);
        assert_eq!(state.v, v);
        assert_eq!(state.v_blinding, v_blinding);
        assert_ne!(state.a_blinding, Scalar::ZERO);
        assert_ne!(state.s_blinding, Scalar::ZERO);
        // SAFETY: as above.  The two vectors are not touched again.
        unsafe { ManuallyDrop::drop(&mut state) };
        assert_eq!(state.v, 0);
        assert_eq!(state.v_blinding, Scalar::ZERO);
        assert_eq!(state.a_blinding, Scalar::ZERO);
        assert_eq!(state.s_blinding, Scalar::ZERO);

        // Waiting for the polynomial challenge.
        let (state, _) = new_party().assign_position(0).unwrap();
        let bit_challenge = BitChallenge {
            y: Scalar::random(&mut rng),
            z: Scalar::random(&mut rng),
        };
        let (state, _) = state.apply_challenge(&bit_challenge);
        let mut state = ManuallyDrop::new(state);
        assert_eq!(state.v_blinding, v_blinding);
        assert_ne!(state.a_blinding, Scalar::ZERO);
        assert_ne!(state.s_blinding, Scalar::ZERO);
        assert_ne!(state.t_1_blinding, Scalar::ZERO);
        assert_ne!(state.t_2_blinding, Scalar::ZERO);
        assert_ne!(state.t_poly.0, Scalar::ZERO);
        assert_ne!(state.t_poly.1, Scalar::ZERO);
        assert_ne!(state.t_poly.2, Scalar::ZERO);
        // SAFETY: as above.  The vector polynomials are not touched again.
        unsafe { ManuallyDrop::drop(&mut state) };
        assert_eq!(state.v_blinding, Scalar::ZERO);
        assert_eq!(state.a_blinding, Scalar::ZERO);
        assert_eq!(state.s_blinding, Scalar::ZERO);
        assert_eq!(state.t_1_blinding, Scalar::ZERO);
        assert_eq!(state.t_2_blinding, Scalar::ZERO);
        // The polynomial t(x) has wiped itself.
        assert_eq!(state.t_poly.0, Scalar::ZERO);
        assert_eq!(state.t_poly.1, Scalar::ZERO);
        assert_eq!(state.t_poly.2, Scalar::ZERO);
    }
}
