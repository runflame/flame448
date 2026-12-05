//! The `dealer` module contains the API for the dealer state while the
//! dealer is engaging in an aggregated multiparty computation protocol.
//!
//! As with the parties, each state of the dealer is a type of its own
//! and each step consumes the state it starts from.
//!
//! How the `dealer`, `party` and `messages` modules work together is
//! described in
//! [the API for the aggregated multiparty computation protocol](crate::range_proof_mpc#api-for-the-aggregated-multiparty-computation-protocol).

use core::iter;

extern crate alloc;

use alloc::vec::Vec;

use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use merlin::Transcript;

use crate::errors::MPCError;
use crate::generators::{BulletproofGens, PedersenGens};
use crate::inner_product_proof;
use crate::range_proof::RangeProof;
use crate::transcript::TranscriptProtocol;

use rand_core::{CryptoRng, RngCore};

use crate::util;

#[cfg(feature = "std")]
use rand::thread_rng;

use super::messages::*;

/// The entry point of the dealer to the aggregated rangeproof MPC
/// protocol.
///
/// The type has no values.  It only holds the constructor of the first
/// state, [`Dealer::new`].
pub struct Dealer {}

impl Dealer {
    /// Creates a dealer for `m` parties that each prove a range of `n`
    /// bits.  The proof will continue `transcript`.
    ///
    /// The checks, in this order:
    ///
    /// * [`MPCError::InvalidBitsize`] if `n` is not 8, 16, 32 or 64;
    /// * [`MPCError::InvalidAggregation`] if `m` is not a power of two;
    /// * [`MPCError::InvalidGeneratorsLength`] if `bp_gens` has fewer
    ///   than `n` generators for each party, or generators for fewer than
    ///   `m` parties.
    // `Dealer` is the name the protocol starts under, not a state of it.
    #[allow(clippy::new_ret_no_self)]
    pub fn new<'a, 'b>(
        bp_gens: &'b BulletproofGens,
        pc_gens: &'b PedersenGens,
        transcript: &'a mut Transcript,
        n: usize,
        m: usize,
    ) -> Result<DealerAwaitingBitCommitments<'a, 'b>, MPCError> {
        if !(n == 8 || n == 16 || n == 32 || n == 64) {
            return Err(MPCError::InvalidBitsize);
        }
        if !m.is_power_of_two() {
            return Err(MPCError::InvalidAggregation);
        }
        if bp_gens.gens_capacity < n {
            return Err(MPCError::InvalidGeneratorsLength);
        }
        if bp_gens.party_capacity < m {
            return Err(MPCError::InvalidGeneratorsLength);
        }

        // When the protocol is over, the dealer verifies the proof it
        // has assembled, and if the proof is wrong it finds out whose
        // shares are to blame.
        //
        // The verifier starts from the transcript as it is now, before
        // the dealer has written anything to it.  The dealer could verify
        // with the challenges it has kept instead, but that would be a
        // second implementation of the verifier.  A copy of the
        // transcript lets it run the one there is.
        let initial_transcript = transcript.clone();

        transcript.rangeproof_domain_sep(n as u64, m as u64);

        Ok(DealerAwaitingBitCommitments {
            bp_gens,
            pc_gens,
            transcript,
            initial_transcript,
            n,
            m,
        })
    }
}

/// A dealer that has not heard from the parties yet and waits for their
/// [`BitCommitment`]s.
pub struct DealerAwaitingBitCommitments<'a, 'b> {
    bp_gens: &'b BulletproofGens,
    pc_gens: &'b PedersenGens,
    transcript: &'a mut Transcript,
    /// The transcript as the dealer found it, for verifying the
    /// aggregated proof when the protocol is over.
    initial_transcript: Transcript,
    n: usize,
    m: usize,
}

impl<'a, 'b> DealerAwaitingBitCommitments<'a, 'b> {
    /// Takes the [`BitCommitment`] of every party, in the order of their
    /// positions, and returns the [`BitChallenge`] to send to all of
    /// them.
    ///
    /// The result is [`MPCError::WrongNumBitCommitments`] if there is not
    /// one commitment for each party.
    pub fn receive_bit_commitments(
        self,
        bit_commitments: Vec<BitCommitment>,
    ) -> Result<(DealerAwaitingPolyCommitments<'a, 'b>, BitChallenge), MPCError> {
        if self.m != bit_commitments.len() {
            return Err(MPCError::WrongNumBitCommitments);
        }

        // Every V_j goes into the transcript on its own ...
        for vc in bit_commitments.iter() {
            self.transcript.append_point(b"V", &vc.V_j);
        }

        // ... and the A_j and the S_j as their sums.
        let A: DecafPoint = bit_commitments.iter().map(|vc| vc.A_j).sum();
        self.transcript.append_point(b"A", &A.compress());

        let S: DecafPoint = bit_commitments.iter().map(|vc| vc.S_j).sum();
        self.transcript.append_point(b"S", &S.compress());

        let y = self.transcript.challenge_scalar(b"y");
        let z = self.transcript.challenge_scalar(b"z");
        let bit_challenge = BitChallenge { y, z };

        Ok((
            DealerAwaitingPolyCommitments {
                n: self.n,
                m: self.m,
                transcript: self.transcript,
                initial_transcript: self.initial_transcript,
                bp_gens: self.bp_gens,
                pc_gens: self.pc_gens,
                bit_challenge,
                bit_commitments,
                A,
                S,
            },
            bit_challenge,
        ))
    }
}

/// A dealer that has answered the bit commitments with a
/// [`BitChallenge`] and waits for the [`PolyCommitment`]s of the parties.
pub struct DealerAwaitingPolyCommitments<'a, 'b> {
    n: usize,
    m: usize,
    transcript: &'a mut Transcript,
    initial_transcript: Transcript,
    bp_gens: &'b BulletproofGens,
    pc_gens: &'b PedersenGens,
    bit_challenge: BitChallenge,
    bit_commitments: Vec<BitCommitment>,
    /// The sum of the parties' commitments to their bits.
    A: DecafPoint,
    /// The sum of the parties' commitments to the blinding of their bits.
    S: DecafPoint,
}

impl<'a, 'b> DealerAwaitingPolyCommitments<'a, 'b> {
    /// Takes the [`PolyCommitment`] of every party, in the order of
    /// their positions, and returns the [`PolyChallenge`] to send to all
    /// of them.
    ///
    /// The result is [`MPCError::WrongNumPolyCommitments`] if there is
    /// not one commitment for each party.
    pub fn receive_poly_commitments(
        self,
        poly_commitments: Vec<PolyCommitment>,
    ) -> Result<(DealerAwaitingProofShares<'a, 'b>, PolyChallenge), MPCError> {
        if self.m != poly_commitments.len() {
            return Err(MPCError::WrongNumPolyCommitments);
        }

        // The T_1_j and the T_2_j go into the transcript as their sums.
        let T_1: DecafPoint = poly_commitments.iter().map(|pc| pc.T_1_j).sum();
        let T_2: DecafPoint = poly_commitments.iter().map(|pc| pc.T_2_j).sum();

        self.transcript.append_point(b"T_1", &T_1.compress());
        self.transcript.append_point(b"T_2", &T_2.compress());

        let x = self.transcript.challenge_scalar(b"x");
        let poly_challenge = PolyChallenge { x };

        Ok((
            DealerAwaitingProofShares {
                n: self.n,
                m: self.m,
                transcript: self.transcript,
                initial_transcript: self.initial_transcript,
                bp_gens: self.bp_gens,
                pc_gens: self.pc_gens,
                bit_challenge: self.bit_challenge,
                bit_commitments: self.bit_commitments,
                A: self.A,
                S: self.S,
                poly_challenge,
                poly_commitments,
                T_1,
                T_2,
            },
            poly_challenge,
        ))
    }
}

/// A dealer that has answered the polynomial commitments with a
/// [`PolyChallenge`] and waits for the [`ProofShare`]s, from which it
/// makes the [`RangeProof`].
pub struct DealerAwaitingProofShares<'a, 'b> {
    n: usize,
    m: usize,
    transcript: &'a mut Transcript,
    initial_transcript: Transcript,
    bp_gens: &'b BulletproofGens,
    pc_gens: &'b PedersenGens,
    bit_challenge: BitChallenge,
    bit_commitments: Vec<BitCommitment>,
    poly_challenge: PolyChallenge,
    poly_commitments: Vec<PolyCommitment>,
    A: DecafPoint,
    S: DecafPoint,
    T_1: DecafPoint,
    T_2: DecafPoint,
}

impl DealerAwaitingProofShares<'_, '_> {
    /// Assembles proof shares into a `RangeProof`.
    ///
    /// Both `receive_trusted_shares`, which hands the result back as it
    /// is, and `receive_shares_with_rng`, which verifies it first, are
    /// built on this function.
    fn assemble_shares(&mut self, proof_shares: &[ProofShare]) -> Result<RangeProof, MPCError> {
        if self.m != proof_shares.len() {
            return Err(MPCError::WrongNumProofShares);
        }

        // A share whose vectors have the wrong length cannot be
        // aggregated at all.
        let mut bad_shares = Vec::<usize>::new(); // no allocations until we append
        for (j, share) in proof_shares.iter().enumerate() {
            share
                .check_size(self.n, self.bp_gens, j)
                .unwrap_or_else(|_| {
                    bad_shares.push(j);
                });
        }

        if !bad_shares.is_empty() {
            return Err(MPCError::MalformedProofShares { bad_shares });
        }

        let t_x: Scalar = proof_shares.iter().map(|ps| ps.t_x).sum();
        let t_x_blinding: Scalar = proof_shares.iter().map(|ps| ps.t_x_blinding).sum();
        let e_blinding: Scalar = proof_shares.iter().map(|ps| ps.e_blinding).sum();

        self.transcript.append_scalar(b"t_x", &t_x);
        self.transcript
            .append_scalar(b"t_x_blinding", &t_x_blinding);
        self.transcript.append_scalar(b"e_blinding", &e_blinding);

        // The challenge w ties the claimed value t(x) to the commitment
        // that the inner product argument is about.
        let w = self.transcript.challenge_scalar(b"w");
        let Q = w * self.pc_gens.B;

        let G_factors: Vec<Scalar> = iter::repeat_n(Scalar::ONE, self.n * self.m).collect();
        let H_factors: Vec<Scalar> = util::exp_iter(self.bit_challenge.y.invert())
            .take(self.n * self.m)
            .collect();

        // l(x) and r(x) are the vectors of the parties, one after another.
        let l_vec: Vec<Scalar> = proof_shares
            .iter()
            .flat_map(|ps| ps.l_vec.clone().into_iter())
            .collect();
        let r_vec: Vec<Scalar> = proof_shares
            .iter()
            .flat_map(|ps| ps.r_vec.clone().into_iter())
            .collect();

        let ipp_proof = inner_product_proof::InnerProductProof::create(
            self.transcript,
            &Q,
            &G_factors,
            &H_factors,
            self.bp_gens.G(self.n, self.m).cloned().collect(),
            self.bp_gens.H(self.n, self.m).cloned().collect(),
            l_vec,
            r_vec,
        );

        Ok(RangeProof {
            A: self.A.compress(),
            S: self.S.compress(),
            T_1: self.T_1.compress(),
            T_2: self.T_2.compress(),
            t_x,
            t_x_blinding,
            e_blinding,
            ipp_proof,
        })
    }

    /// Takes the [`ProofShare`] of every party, in the order of their
    /// positions, makes the aggregated [`RangeProof`] and verifies it.
    ///
    /// This is
    /// [`receive_shares_with_rng`](DealerAwaitingProofShares::receive_shares_with_rng)
    /// with the thread-local random number generator of the `rand` crate.
    /// See there for the errors, and for the one case in which
    /// [`MPCError::MalformedProofShares`] names no party.
    #[cfg(feature = "std")]
    pub fn receive_shares(self, proof_shares: &[ProofShare]) -> Result<RangeProof, MPCError> {
        self.receive_shares_with_rng(proof_shares, &mut thread_rng())
    }

    /// Takes the [`ProofShare`] of every party, in the order of their
    /// positions, makes the aggregated [`RangeProof`] and verifies it.
    ///
    /// A proof that verifies is returned.  If it does not verify, the
    /// dealer checks each share against the commitments its party sent
    /// before, and the result is [`MPCError::MalformedProofShares`] with
    /// the positions of the parties whose shares failed.  Shares whose
    /// vectors do not have `n` entries are reported in the same way.
    ///
    /// The list of positions is empty in one case.  A verifier refuses a
    /// proof in which \\(A\\), \\(S\\), \\(T\_1\\) or \\(T\_2\\) is the
    /// identity element, and the dealer makes these four from the sums of
    /// what the parties committed to, as they come.  If such a sum is the
    /// identity, the proof is refused although every share is right, and
    /// there is nobody to name.  No party can bring this about against
    /// the others, because each party commits with generators of its
    /// own: it takes every party, or a single party alone whose
    /// randomness has failed, such as one that blinds its bits with
    /// zeros.  The protocol has to be run again with fresh randomness.
    ///
    /// The result is [`MPCError::WrongNumProofShares`] if there is not
    /// one share for each party.
    ///
    /// `rng` is the source of randomness of the verification, and what
    /// [`RangeProof::verify_multiple_with_rng`] says about it holds
    /// here, with the parties in the place of the prover: it must be a
    /// cryptographically secure generator that no party can predict.
    ///
    /// When every party is trusted, as when one program plays all of
    /// them,
    /// [`receive_trusted_shares`](DealerAwaitingProofShares::receive_trusted_shares)
    /// gives the same proof without the cost of verifying it.
    pub fn receive_shares_with_rng<T: RngCore + CryptoRng>(
        mut self,
        proof_shares: &[ProofShare],
        rng: &mut T,
    ) -> Result<RangeProof, MPCError> {
        let proof = self.assemble_shares(proof_shares)?;

        let Vs: Vec<_> = self.bit_commitments.iter().map(|vc| vc.V_j).collect();

        // The verifier starts where the dealer started: see `Dealer::new`.
        let transcript = &mut self.initial_transcript;
        if proof
            .verify_multiple_with_rng(self.bp_gens, self.pc_gens, transcript, &Vs, self.n, rng)
            .is_ok()
        {
            Ok(proof)
        } else {
            // The proof is wrong.  Check every share on its own to find
            // out which of them made it so.
            let bad_shares: Vec<usize> = proof_shares
                .iter()
                .enumerate()
                .filter(|(j, share)| {
                    share
                        .audit_share(
                            self.bp_gens,
                            self.pc_gens,
                            *j,
                            &self.bit_commitments[*j],
                            &self.bit_challenge,
                            &self.poly_commitments[*j],
                            &self.poly_challenge,
                        )
                        .is_err()
                })
                .map(|(j, _)| j)
                .collect();
            Err(MPCError::MalformedProofShares { bad_shares })
        }
    }

    /// Takes the [`ProofShare`] of every party, in the order of their
    /// positions, and makes the aggregated [`RangeProof`] without
    /// verifying it.
    ///
    /// ## WARNING
    ///
    /// Nothing here checks that the shares are right.  A single wrong
    /// share gives a proof that does not verify, and this function
    /// returns it as if it were good.  Use it only when the dealer has
    /// reason to trust every party, the usual case being one program that
    /// plays the dealer and all the parties.
    ///
    /// In every other setting use
    /// [`receive_shares_with_rng`](DealerAwaitingProofShares::receive_shares_with_rng)
    /// or `receive_shares`, which verify the proof and name the parties
    /// whose shares are wrong.  A proof in which a sum of the parties'
    /// commitments is the identity element, which no verifier accepts, is
    /// returned here like any other.
    ///
    /// The result is [`MPCError::WrongNumProofShares`] if there is not
    /// one share for each party, and [`MPCError::MalformedProofShares`]
    /// if some shares have vectors that do not have `n` entries.
    pub fn receive_trusted_shares(
        mut self,
        proof_shares: &[ProofShare],
    ) -> Result<RangeProof, MPCError> {
        self.assemble_shares(proof_shares)
    }
}
