#![allow(non_snake_case)]
#![doc = include_str!("../../docs/range-proof-protocol.md")]

extern crate alloc;

use alloc::vec::Vec;

use core::iter;

use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::{IsIdentity, VartimeMultiscalarMul};
use merlin::Transcript;

use crate::errors::ProofError;
use crate::generators::{BulletproofGens, PedersenGens};
use crate::inner_product_proof::InnerProductProof;
use crate::transcript::TranscriptProtocol;
use crate::util;

#[cfg(feature = "std")]
use rand::thread_rng;
use rand_core::{CryptoRng, RngCore};
use serde::de::Visitor;
use serde::{self, Deserialize, Deserializer, Serialize, Serializer};

// The multiparty protocol that all proving goes through.

pub mod dealer;
pub mod messages;
pub mod party;

/// The size in bytes of an encoded scalar and of an encoded group element.
const ELEMENT_SIZE: usize = 56;

/// A proof that each of one or more committed values lies in the range
/// \\([0, 2^n)\\).
///
/// One `RangeProof` covers \\(m\\) values at once: it is an *aggregated*
/// range proof, and a proof for a single value is the case \\(m = 1\\).
/// The functions of this type create and verify such proofs.
///
/// The proof carries neither the bitsize \\(n\\) nor the commitments to
/// the values.  The verifier has to know both.
///
/// The bitsize and the number of values must be powers of two:
/// \\(n = 8, 16, 32, 64\\) and \\(m = 1, 2, 4, 8, 16, \ldots\\)  The
/// number of values is never passed as an argument.  It is the number of
/// values the prover is given, or the number of commitments the verifier
/// is given.
///
/// A proof for \\(m\\) values of \\(n\\) bits takes
/// \\(56 \cdot (2 \lg (n \cdot m) + 9)\\) bytes when it is serialized.
///
/// # Note
///
/// The proving functions run the multiparty aggregation protocol with
/// all the parties and the dealer in one place.  The protocol itself is
/// available in the [`range_proof_mpc`](crate::range_proof_mpc) module,
/// for parties that want to make a proof together without showing each
/// other their values.
#[derive(Clone, Debug)]
pub struct RangeProof {
    /// \\(A\\): commits to the bits of the values, as the vectors
    /// \\(\mathbf{a}\_L\\) and \\(\mathbf{a}\_R\\).
    A: CompressedDecaf,
    /// \\(S\\): commits to the vectors \\(\mathbf{s}\_L\\) and
    /// \\(\mathbf{s}\_R\\) that blind the bits.
    S: CompressedDecaf,
    /// \\(T\_1\\): commits to the coefficient \\(t\_1\\) of \\(t(x)\\).
    T_1: CompressedDecaf,
    /// \\(T\_2\\): commits to the coefficient \\(t\_2\\) of \\(t(x)\\).
    T_2: CompressedDecaf,
    /// \\(t(x)\\): the value of the polynomial \\(t\\) at the challenge \\(x\\).
    t_x: Scalar,
    /// \\(\tilde{t}(x)\\): the blinding factor that opens the commitment
    /// to \\(t(x)\\) which the verifier puts together.
    t_x_blinding: Scalar,
    /// \\(\tilde{e}\\): the blinding factor of the commitment to
    /// \\(\mathbf{l}(x)\\) and \\(\mathbf{r}(x)\\) which the verifier
    /// puts together.
    e_blinding: Scalar,
    /// The inner product argument for \\(\mathbf{l}(x)\\) and
    /// \\(\mathbf{r}(x)\\).
    ipp_proof: InnerProductProof,
}

impl RangeProof {
    /// Creates a range proof for the value `v`, committed to with the
    /// blinding factor `v_blinding`, and returns it with the commitment.
    ///
    /// This is [`RangeProof::prove_multiple_with_rng`] for one value.
    /// The blinding factors of the proof are drawn from `rng`.
    pub fn prove_single_with_rng<T: RngCore + CryptoRng>(
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        v: u64,
        v_blinding: &Scalar,
        n: usize,
        rng: &mut T,
    ) -> Result<(RangeProof, CompressedDecaf), ProofError> {
        let (p, Vs) = RangeProof::prove_multiple_with_rng(
            bp_gens,
            pc_gens,
            transcript,
            &[v],
            &[*v_blinding],
            n,
            rng,
        )?;
        Ok((p, Vs[0]))
    }

    /// Creates a range proof for the value `v`, committed to with the
    /// blinding factor `v_blinding`, and returns it with the commitment.
    ///
    /// This is [`RangeProof::prove_single_with_rng`] with the thread-local
    /// random number generator of the `rand` crate.
    ///
    /// # Example
    /// ```
    /// use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
    /// use decaf448::scalar::Scalar;
    /// use merlin::Transcript;
    /// use rand::thread_rng;
    ///
    /// // The generators of the Pedersen commitment to the value.  They
    /// // need not be related to the Bulletproofs generators.
    /// let pc_gens = PedersenGens::default();
    ///
    /// // Bulletproofs generators for one value of up to 64 bits.
    /// let bp_gens = BulletproofGens::new(64, 1);
    ///
    /// // The secret: a value that fits in 32 bits.
    /// let secret_value = 1037578891u64;
    ///
    /// // The blinding factor of its commitment is chosen by the caller.
    /// let blinding = Scalar::random(&mut thread_rng());
    ///
    /// // A proof continues the transcript it is given.  This one starts
    /// // with nothing but a label.
    /// let mut prover_transcript = Transcript::new(b"doctest example");
    ///
    /// // Prove that the value lies in [0, 2^32).
    /// let (proof, committed_value) = RangeProof::prove_single(
    ///     &bp_gens,
    ///     &pc_gens,
    ///     &mut prover_transcript,
    ///     secret_value,
    ///     &blinding,
    ///     32,
    /// )
    /// .expect("A real program could handle errors");
    ///
    /// // 2 lg 32 + 9 = 19 elements of 56 bytes.
    /// assert_eq!(proof.to_bytes().len(), 19 * 56);
    ///
    /// // The verifier must start from a transcript in the same state.
    /// let mut verifier_transcript = Transcript::new(b"doctest example");
    /// assert!(proof
    ///     .verify_single(&bp_gens, &pc_gens, &mut verifier_transcript, &committed_value, 32)
    ///     .is_ok());
    /// ```
    #[cfg(feature = "std")]
    pub fn prove_single(
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        v: u64,
        v_blinding: &Scalar,
        n: usize,
    ) -> Result<(RangeProof, CompressedDecaf), ProofError> {
        RangeProof::prove_single_with_rng(
            bp_gens,
            pc_gens,
            transcript,
            v,
            v_blinding,
            n,
            &mut thread_rng(),
        )
    }

    /// Creates one range proof for all of `values`, committed to with the
    /// blinding factors `blindings`, and returns it with the commitments.
    ///
    /// The blinding factors of the proof are drawn from `rng`.
    ///
    /// The checks, in this order:
    ///
    /// * [`ProofError::WrongNumBlindingFactors`] if there is not one
    ///   blinding factor for each value;
    /// * [`ProofError::InvalidBitsize`] if `n` is not 8, 16, 32 or 64;
    /// * [`ProofError::InvalidAggregation`] if the number of values is
    ///   not a power of two;
    /// * [`ProofError::InvalidGeneratorsLength`] if `bp_gens` has fewer
    ///   than `n` generators for each party, or generators for fewer
    ///   parties than there are values.
    ///
    /// The values are not checked to fit in `n` bits.  A proof for a
    /// value outside the range is created all the same, and it does not
    /// verify.
    pub fn prove_multiple_with_rng<T: RngCore + CryptoRng>(
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        values: &[u64],
        blindings: &[Scalar],
        n: usize,
        rng: &mut T,
    ) -> Result<(RangeProof, Vec<CompressedDecaf>), ProofError> {
        use self::dealer::*;
        use self::party::*;

        if values.len() != blindings.len() {
            return Err(ProofError::WrongNumBlindingFactors);
        }

        let dealer = Dealer::new(bp_gens, pc_gens, transcript, n, values.len())?;

        let parties: Vec<_> = values
            .iter()
            .zip(blindings.iter())
            .map(|(&v, &v_blinding)| Party::new(bp_gens, pc_gens, v, v_blinding, n))
            // The first error, if any, ends the collection and is returned.
            .collect::<Result<Vec<_>, _>>()?;

        let (parties, bit_commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .enumerate()
            .map(|(j, p)| {
                p.assign_position_with_rng(j, rng)
                    .expect("the dealer has checked that there are generators for every party")
            })
            .unzip();

        let value_commitments: Vec<_> = bit_commitments.iter().map(|c| c.V_j).collect();

        let (dealer, bit_challenge) = dealer.receive_bit_commitments(bit_commitments)?;

        let (parties, poly_commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.apply_challenge_with_rng(&bit_challenge, rng))
            .unzip();

        let (dealer, poly_challenge) = dealer.receive_poly_commitments(poly_commitments)?;

        let proof_shares: Vec<_> = parties
            .into_iter()
            .map(|p| p.apply_challenge(&poly_challenge))
            // The first error, if any, ends the collection and is returned.
            .collect::<Result<Vec<_>, _>>()?;

        // All the parties are this very function: nobody to distrust.
        let proof = dealer.receive_trusted_shares(&proof_shares)?;

        Ok((proof, value_commitments))
    }

    /// Creates one range proof for all of `values`, committed to with the
    /// blinding factors `blindings`, and returns it with the commitments.
    ///
    /// This is [`RangeProof::prove_multiple_with_rng`] with the
    /// thread-local random number generator of the `rand` crate.
    ///
    /// # Example
    /// ```
    /// use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
    /// use decaf448::scalar::Scalar;
    /// use merlin::Transcript;
    /// use rand::thread_rng;
    ///
    /// // The generators of the Pedersen commitments to the values.  They
    /// // need not be related to the Bulletproofs generators.
    /// let pc_gens = PedersenGens::default();
    ///
    /// // Bulletproofs generators for up to 16 values of up to 64 bits.
    /// let bp_gens = BulletproofGens::new(64, 16);
    ///
    /// // The secrets: four values that fit in 32 bits.
    /// let secrets = [4242344947u64, 3718732727u64, 2255562556u64, 2526146994u64];
    ///
    /// // The blinding factors of their commitments are chosen by the caller.
    /// let blindings: Vec<_> = (0..4).map(|_| Scalar::random(&mut thread_rng())).collect();
    ///
    /// // A proof continues the transcript it is given.  This one starts
    /// // with nothing but a label.
    /// let mut prover_transcript = Transcript::new(b"doctest example");
    ///
    /// // Prove that all four values lie in [0, 2^32).
    /// let (proof, commitments) = RangeProof::prove_multiple(
    ///     &bp_gens,
    ///     &pc_gens,
    ///     &mut prover_transcript,
    ///     &secrets,
    ///     &blindings,
    ///     32,
    /// )
    /// .expect("A real program could handle errors");
    ///
    /// // 2 lg (32 * 4) + 9 = 23 elements of 56 bytes, where four
    /// // separate proofs would take 4 * 19 = 76 elements.
    /// assert_eq!(proof.to_bytes().len(), 23 * 56);
    ///
    /// // The verifier must start from a transcript in the same state.
    /// let mut verifier_transcript = Transcript::new(b"doctest example");
    /// assert!(proof
    ///     .verify_multiple(&bp_gens, &pc_gens, &mut verifier_transcript, &commitments, 32)
    ///     .is_ok());
    /// ```
    #[cfg(feature = "std")]
    pub fn prove_multiple(
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        values: &[u64],
        blindings: &[Scalar],
        n: usize,
    ) -> Result<(RangeProof, Vec<CompressedDecaf>), ProofError> {
        RangeProof::prove_multiple_with_rng(
            bp_gens,
            pc_gens,
            transcript,
            values,
            blindings,
            n,
            &mut thread_rng(),
        )
    }

    /// Verifies the proof against one value commitment \\(V\\).
    ///
    /// This is [`RangeProof::verify_multiple_with_rng`] for one
    /// commitment.  What is said there about `rng` holds here.
    pub fn verify_single_with_rng<T: RngCore + CryptoRng>(
        &self,
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        V: &CompressedDecaf,
        n: usize,
        rng: &mut T,
    ) -> Result<(), ProofError> {
        self.verify_multiple_with_rng(bp_gens, pc_gens, transcript, &[*V], n, rng)
    }

    /// Verifies the proof against one value commitment \\(V\\).
    ///
    /// This is [`RangeProof::verify_single_with_rng`] with the
    /// thread-local random number generator of the `rand` crate.
    #[cfg(feature = "std")]
    pub fn verify_single(
        &self,
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        V: &CompressedDecaf,
        n: usize,
    ) -> Result<(), ProofError> {
        self.verify_single_with_rng(bp_gens, pc_gens, transcript, V, n, &mut thread_rng())
    }

    /// Verifies the aggregated proof against the given value commitments.
    ///
    /// The verifier has two equations to check.  It adds one of them,
    /// multiplied by a random factor, to the other, and the whole
    /// verification becomes a single multiscalar multiplication.
    ///
    /// # The source of randomness
    ///
    /// `rng` must be a cryptographically secure generator whose output
    /// cannot be predicted by whoever made the proof: never a constant,
    /// and never a generator with a fixed or a guessable seed.
    ///
    /// The check of the sum stands for the check of both equations only
    /// as long as the prover does not know the factor when it makes the
    /// proof.  A prover that knows it can make a proof in which each
    /// equation is false and their sum holds, by moving a part of one
    /// blinding factor into the other.  A verifier with that factor
    /// accepts the proof and every other verifier refuses it.  It has not
    /// been shown that a value outside the range can be proved in this
    /// way, but verifiers that disagree are harm enough wherever a proof
    /// decides what several parties accept.
    ///
    /// The factor is therefore not taken from `rng` as it comes.  It is
    /// drawn from a generator that is keyed with the transcript, when
    /// the transcript depends on the commitments and on the whole proof
    /// but its last two scalars, and that is then reseeded from `rng`.
    /// With a good `rng` the factor is random whatever the proof is.
    /// With an `rng` that can be predicted, the factor is a function of
    /// the proof that cannot be known before the proof is complete: the
    /// check then rests on the transcript alone, as the challenges of
    /// the proof do.  That is a second line of defence, and no reason to
    /// give up the first.
    ///
    /// # Errors
    ///
    /// The checks, in this order:
    ///
    /// * [`ProofError::InvalidBitsize`] if `n` is not 8, 16, 32 or 64;
    /// * [`ProofError::InvalidGeneratorsLength`] if `bp_gens` has fewer
    ///   than `n` generators for each party, or generators for fewer
    ///   parties than there are commitments;
    /// * [`ProofError::VerificationError`] in every other case in which
    ///   the proof is not accepted: it was made for other commitments,
    ///   for another number of them or for another bitsize, it continues
    ///   another transcript, or one of its elements or one of the
    ///   commitments is not the encoding of a group element.
    pub fn verify_multiple_with_rng<T: RngCore + CryptoRng>(
        &self,
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        value_commitments: &[CompressedDecaf],
        n: usize,
        rng: &mut T,
    ) -> Result<(), ProofError> {
        let m = value_commitments.len();

        // Write to the transcript what the dealer wrote and read the
        // challenges it read.
        if !(n == 8 || n == 16 || n == 32 || n == 64) {
            return Err(ProofError::InvalidBitsize);
        }
        if bp_gens.gens_capacity < n {
            return Err(ProofError::InvalidGeneratorsLength);
        }
        if bp_gens.party_capacity < m {
            return Err(ProofError::InvalidGeneratorsLength);
        }

        transcript.rangeproof_domain_sep(n as u64, m as u64);

        for V in value_commitments.iter() {
            // A commitment may be the identity: that is the commitment
            // to the value 0 with the blinding factor 0.
            transcript.append_point(b"V", V);
        }

        transcript.validate_and_append_point(b"A", &self.A)?;
        transcript.validate_and_append_point(b"S", &self.S)?;

        let y = transcript.challenge_scalar(b"y");
        let z = transcript.challenge_scalar(b"z");
        let zz = z * z;
        let minus_z = -z;

        transcript.validate_and_append_point(b"T_1", &self.T_1)?;
        transcript.validate_and_append_point(b"T_2", &self.T_2)?;

        let x = transcript.challenge_scalar(b"x");

        transcript.append_scalar(b"t_x", &self.t_x);
        transcript.append_scalar(b"t_x_blinding", &self.t_x_blinding);
        transcript.append_scalar(b"e_blinding", &self.e_blinding);

        let w = transcript.challenge_scalar(b"w");

        let (x_sq, x_inv_sq, s) = self.ipp_proof.verification_scalars(n * m, transcript)?;
        let s_inv = s.iter().rev();

        // The random factor that merges the check of t(x) into the check
        // of the inner product argument.
        //
        // Whoever knows the factor while making a proof can make one in
        // which both equations are false and only their sum holds.  So
        // the factor does not come from `rng` alone: its generator is
        // keyed with the transcript, which by now depends on the whole
        // proof except the scalars a and b, and is then reseeded from
        // `rng`.  If `rng` is good, the factor is random whatever the
        // proof.  If `rng` can be predicted, the factor is still not
        // known before the proof is complete.
        let c = Scalar::random(&mut transcript.build_rng().finalize(rng));

        let a = self.ipp_proof.a;
        let b = self.ipp_proof.b;

        // z^0 * \vec(2)^n || z^1 * \vec(2)^n || ... || z^(m-1) * \vec(2)^n
        let powers_of_2: Vec<Scalar> = util::exp_iter(Scalar::from(2u64)).take(n).collect();
        let concat_z_and_2: Vec<Scalar> = util::exp_iter(z)
            .take(m)
            .flat_map(|exp_z| powers_of_2.iter().map(move |exp_2| exp_2 * exp_z))
            .collect();

        // The coefficients of the generators G and H.
        let g = s.iter().map(|s_i| minus_z - a * s_i);
        let h = s_inv
            .zip(util::exp_iter(y.invert()))
            .zip(concat_z_and_2.iter())
            .map(|((s_i_inv, exp_y_inv), z_and_2)| z + exp_y_inv * (zz * z_and_2 - b * s_i_inv));

        let value_commitment_scalars = util::exp_iter(z).take(m).map(|z_exp| c * zz * z_exp);
        let basepoint_scalar = w * (self.t_x - a * b) + c * (delta(n, m, &y, &z) - self.t_x);

        // Every point of the proof is decoded here.  One that is not the
        // encoding of a group element makes the whole sum `None`.
        let mega_check = DecafPoint::optional_multiscalar_mul(
            iter::once(Scalar::ONE)
                .chain(iter::once(x))
                .chain(iter::once(c * x))
                .chain(iter::once(c * x * x))
                .chain(x_sq.iter().cloned())
                .chain(x_inv_sq.iter().cloned())
                .chain(iter::once(-self.e_blinding - c * self.t_x_blinding))
                .chain(iter::once(basepoint_scalar))
                .chain(g)
                .chain(h)
                .chain(value_commitment_scalars),
            iter::once(self.A.decompress())
                .chain(iter::once(self.S.decompress()))
                .chain(iter::once(self.T_1.decompress()))
                .chain(iter::once(self.T_2.decompress()))
                .chain(self.ipp_proof.L_vec.iter().map(|L| L.decompress()))
                .chain(self.ipp_proof.R_vec.iter().map(|R| R.decompress()))
                .chain(iter::once(Some(pc_gens.B_blinding)))
                .chain(iter::once(Some(pc_gens.B)))
                .chain(bp_gens.G(n, m).map(|&x| Some(x)))
                .chain(bp_gens.H(n, m).map(|&x| Some(x)))
                .chain(value_commitments.iter().map(|V| V.decompress())),
        )
        .ok_or(ProofError::VerificationError)?;

        if mega_check.is_identity() {
            Ok(())
        } else {
            Err(ProofError::VerificationError)
        }
    }

    /// Verifies the aggregated proof against the given value commitments.
    ///
    /// This is [`RangeProof::verify_multiple_with_rng`] with the
    /// thread-local random number generator of the `rand` crate.
    #[cfg(feature = "std")]
    pub fn verify_multiple(
        &self,
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        transcript: &mut Transcript,
        value_commitments: &[CompressedDecaf],
        n: usize,
    ) -> Result<(), ProofError> {
        self.verify_multiple_with_rng(
            bp_gens,
            pc_gens,
            transcript,
            value_commitments,
            n,
            &mut thread_rng(),
        )
    }

    /// Serializes the proof into a byte array of \\(2 \lg (n \cdot m) + 9\\)
    /// elements of 56 bytes each, where \\(n \cdot m\\) is the number of
    /// secret bits: \\(m\\) values of \\(n\\) bits.
    ///
    /// # Layout
    ///
    /// With \\(k = \lg (n \cdot m)\\), the proof is laid out as:
    ///
    /// * four compressed decaf448 points \\(A,S,T\_1,T\_2\\),
    /// * three scalars \\(t\_x, \tilde{t}\_x, \tilde{e}\\),
    /// * \\(k\\) pairs of compressed decaf448 points \\(L\_k,R\_k,\dots,L\_1,R\_1\\), in the order of the rounds of the inner product argument,
    /// * two scalars \\(a, b\\).
    pub fn to_bytes(&self) -> Vec<u8> {
        // 7 elements: points A, S, T1, T2, scalars tx, tx_bl, e_bl.
        let mut buf = Vec::with_capacity(7 * ELEMENT_SIZE + self.ipp_proof.serialized_size());
        buf.extend_from_slice(self.A.as_bytes());
        buf.extend_from_slice(self.S.as_bytes());
        buf.extend_from_slice(self.T_1.as_bytes());
        buf.extend_from_slice(self.T_2.as_bytes());
        buf.extend_from_slice(self.t_x.as_bytes());
        buf.extend_from_slice(self.t_x_blinding.as_bytes());
        buf.extend_from_slice(self.e_blinding.as_bytes());
        buf.extend(self.ipp_proof.to_bytes_iter());
        buf
    }

    /// Reads a proof from the bytes that `to_bytes` produces.
    ///
    /// The result is [`ProofError::FormatError`] if
    /// * the slice does not consist of \\(2k+9\\) elements of 56 bytes,
    /// * \\(k\\) is 32 or more (the proof is too big), or
    /// * one of the five scalars is not canonical, that is, not below the order of the decaf448 group.
    ///
    /// The points are stored as they come and are not decoded here.
    /// Verification decodes them and fails if one of them is not a valid
    /// compressed decaf448 point.
    pub fn from_bytes(slice: &[u8]) -> Result<RangeProof, ProofError> {
        if !slice.len().is_multiple_of(ELEMENT_SIZE) {
            return Err(ProofError::FormatError);
        }
        if slice.len() < 7 * ELEMENT_SIZE {
            return Err(ProofError::FormatError);
        }

        use crate::util::read56;

        let A = CompressedDecaf(read56(&slice[0..]));
        let S = CompressedDecaf(read56(&slice[ELEMENT_SIZE..]));
        let T_1 = CompressedDecaf(read56(&slice[2 * ELEMENT_SIZE..]));
        let T_2 = CompressedDecaf(read56(&slice[3 * ELEMENT_SIZE..]));

        let t_x = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56(
            &slice[4 * ELEMENT_SIZE..],
        )))
        .ok_or(ProofError::FormatError)?;
        let t_x_blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56(
            &slice[5 * ELEMENT_SIZE..],
        )))
        .ok_or(ProofError::FormatError)?;
        let e_blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56(
            &slice[6 * ELEMENT_SIZE..],
        )))
        .ok_or(ProofError::FormatError)?;

        let ipp_proof = InnerProductProof::from_bytes(&slice[7 * ELEMENT_SIZE..])?;

        Ok(RangeProof {
            A,
            S,
            T_1,
            T_2,
            t_x,
            t_x_blinding,
            e_blinding,
            ipp_proof,
        })
    }
}

/// A proof is serialized as one byte string, the output of
/// [`RangeProof::to_bytes`].
impl Serialize for RangeProof {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(&self.to_bytes()[..])
    }
}

/// A proof is deserialized from one byte string, with the checks of
/// [`RangeProof::from_bytes`].
impl<'de> Deserialize<'de> for RangeProof {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RangeProofVisitor;

        impl<'de> Visitor<'de> for RangeProofVisitor {
            type Value = RangeProof;

            fn expecting(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                formatter.write_str("a valid RangeProof")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<RangeProof, E>
            where
                E: serde::de::Error,
            {
                // `Error::custom` wants a message that implements
                // `Display`, and `ProofError` does so only with `std`.
                #[cfg(feature = "std")]
                return RangeProof::from_bytes(v).map_err(serde::de::Error::custom);
                // Without `std` a fixed message takes its place.
                #[cfg(not(feature = "std"))]
                return RangeProof::from_bytes(v)
                    .map_err(|_| serde::de::Error::custom("deserialization error"));
            }
        }

        deserializer.deserialize_bytes(RangeProofVisitor)
    }
}

/// Compute
/// \\[
/// \delta(y,z) = (z - z^{2}) \langle \mathbf{1}, {\mathbf{y}}^{n \cdot m} \rangle - \sum\_{j=0}^{m-1} z^{j+3} \cdot \langle \mathbf{1}, {\mathbf{2}}^{n} \rangle
/// \\]
fn delta(n: usize, m: usize, y: &Scalar, z: &Scalar) -> Scalar {
    let sum_y = util::sum_of_powers(y, n * m);
    let sum_2 = util::sum_of_powers(&Scalar::from(2u64), n);
    let sum_z = util::sum_of_powers(z, m);

    (z - z * z) * sum_y - z * z * z * sum_2 * sum_z
}

#[cfg(test)]
mod tests {
    use super::*;

    use self::dealer::*;
    use self::messages::*;
    use self::party::*;
    use crate::errors::MPCError;
    use crate::inner_product_proof::inner_product;
    use decaf448::constants::BASEPOINT_ORDER;
    use decaf448::traits::Identity;
    use rand::Rng;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    const LABEL: &[u8] = b"AggregatedRangeProofTest";

    /// The next 32 bytes a transcript would produce: two transcripts agree
    /// on them exactly when they absorbed the same messages.
    fn fingerprint(transcript: &mut Transcript) -> [u8; 32] {
        let mut buf = [0u8; 32];
        transcript.challenge_bytes(b"fingerprint", &mut buf);
        buf
    }

    fn lg(n: usize) -> usize {
        assert!(n.is_power_of_two());
        n.trailing_zeros() as usize
    }

    /// The largest value of `n` bits.
    fn max_value(n: usize) -> u64 {
        ((1u128 << n) - 1) as u64
    }

    /// `delta`, one term at a time.
    fn delta_slow(n: usize, m: usize, y: &Scalar, z: &Scalar) -> Scalar {
        let mut result = Scalar::ZERO;
        let mut exp_y = Scalar::ONE; // y^(j*n + i)
        let mut exp_z = z * z * z; // z^(j+3)
        for _ in 0..m {
            let mut exp_2 = Scalar::ONE; // 2^i
            for _ in 0..n {
                result += (z - z * z) * exp_y - exp_z * exp_2;
                exp_y *= y;
                exp_2 += exp_2;
            }
            exp_z *= z;
        }
        result
    }

    #[test]
    fn test_delta() {
        let mut rng = rand::thread_rng();
        let y = Scalar::random(&mut rng);
        let z = Scalar::random(&mut rng);

        // With n = 256 the sum of the powers of 2 is 2^256 - 1, and its
        // product with z^3 goes through the reduction modulo the order.
        let n = 256;

        // For one party the definition is a single sum over the bits.
        let z2 = z * z;
        let z3 = z2 * z;
        let mut power_g = Scalar::ZERO;
        let mut exp_y = Scalar::ONE; // y^0 = 1
        let mut exp_2 = Scalar::ONE; // 2^0 = 1
        for _ in 0..n {
            power_g += (z - z2) * exp_y - z3 * exp_2;

            exp_y *= y; // y^i -> y^(i+1)
            exp_2 = exp_2 + exp_2; // 2^i -> 2^(i+1)
        }

        assert_eq!(power_g, delta(n, 1, &y, &z));
        assert_eq!(power_g, delta_slow(n, 1, &y, &z));
    }

    #[test]
    fn delta_of_an_aggregated_proof() {
        let mut rng = rand::thread_rng();
        let y = Scalar::random(&mut rng);
        let z = Scalar::random(&mut rng);

        for (n, m) in [(8, 1), (8, 2), (16, 4), (32, 8), (64, 8), (64, 16)] {
            assert_eq!(delta(n, m, &y, &z), delta_slow(n, m, &y, &z), "{} {}", n, m);
        }

        // delta is the sum of the deltas of the parties, each with its
        // own offsets y^(j*n) and z^j.
        let (n, m) = (16, 4);
        let sum_y = util::sum_of_powers(&y, n);
        let sum_2 = util::sum_of_powers(&Scalar::from(2u64), n);
        let mut sum_of_parties = Scalar::ZERO;
        for j in 0..m {
            let y_jn = util::scalar_exp_vartime(&y, (j * n) as u64);
            let z_j = util::scalar_exp_vartime(&z, j as u64);
            sum_of_parties += (z - z * z) * sum_y * y_jn - z * z * z * z_j * sum_2;
        }
        assert_eq!(delta(n, m, &y, &z), sum_of_parties);
    }

    /// Given a bitsize `n`, test the following:
    ///
    /// 1. Generate `m` random values and create a proof they are all in range;
    /// 2. Serialize to wire format;
    /// 3. Deserialize from wire format;
    /// 4. Verify the proof.
    fn singleparty_create_and_verify_helper(n: usize, m: usize) {
        // The prover and the verifier get a scope each, so that it is
        // plain what goes from one to the other: the generators, which
        // both have from the start, the serialized proof and the
        // commitments.
        let max_bitsize = 64;
        let max_parties = 8;
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(max_bitsize, max_parties);

        // Prover's scope
        let (proof_bytes, value_commitments) = {
            let mut rng = rand::thread_rng();

            // 0. Create witness data
            let (min, max) = (0u64, max_value(n));
            let values: Vec<u64> = (0..m).map(|_| rng.gen_range(min..=max)).collect();
            let blindings: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut rng)).collect();

            // 1. Create the proof
            let mut transcript = Transcript::new(LABEL);
            let (proof, value_commitments) = RangeProof::prove_multiple(
                &bp_gens,
                &pc_gens,
                &mut transcript,
                &values,
                &blindings,
                n,
            )
            .unwrap();

            // The commitments are the Pedersen commitments to the values.
            for ((V, v), v_blinding) in value_commitments.iter().zip(&values).zip(&blindings) {
                assert_eq!(*V, pc_gens.commit(Scalar::from(*v), *v_blinding).compress());
            }

            // 2. Return serialized proof and value commitments
            (bincode::serialize(&proof).unwrap(), value_commitments)
        };

        // A length prefix of 8 bytes, then 2 lg(n m) + 9 elements.
        assert_eq!(proof_bytes.len(), 8 + 56 * (2 * lg(n * m) + 9));

        // Verifier's scope
        {
            // 3. Deserialize
            let proof: RangeProof = bincode::deserialize(&proof_bytes).unwrap();

            // 4. Verify with the same customization label as above
            let mut transcript = Transcript::new(LABEL);

            assert!(proof
                .verify_multiple(&bp_gens, &pc_gens, &mut transcript, &value_commitments, n)
                .is_ok());
        }
    }

    #[test]
    fn create_and_verify_n_8_m_1() {
        singleparty_create_and_verify_helper(8, 1);
    }

    #[test]
    fn create_and_verify_n_8_m_2() {
        singleparty_create_and_verify_helper(8, 2);
    }

    #[test]
    fn create_and_verify_n_8_m_4() {
        singleparty_create_and_verify_helper(8, 4);
    }

    #[test]
    fn create_and_verify_n_8_m_8() {
        singleparty_create_and_verify_helper(8, 8);
    }

    #[test]
    fn create_and_verify_n_16_m_1() {
        singleparty_create_and_verify_helper(16, 1);
    }

    #[test]
    fn create_and_verify_n_16_m_2() {
        singleparty_create_and_verify_helper(16, 2);
    }

    #[test]
    fn create_and_verify_n_16_m_4() {
        singleparty_create_and_verify_helper(16, 4);
    }

    #[test]
    fn create_and_verify_n_16_m_8() {
        singleparty_create_and_verify_helper(16, 8);
    }

    #[test]
    fn create_and_verify_n_32_m_1() {
        singleparty_create_and_verify_helper(32, 1);
    }

    #[test]
    fn create_and_verify_n_32_m_2() {
        singleparty_create_and_verify_helper(32, 2);
    }

    #[test]
    fn create_and_verify_n_32_m_4() {
        singleparty_create_and_verify_helper(32, 4);
    }

    #[test]
    fn create_and_verify_n_32_m_8() {
        singleparty_create_and_verify_helper(32, 8);
    }

    #[test]
    fn create_and_verify_n_64_m_1() {
        singleparty_create_and_verify_helper(64, 1);
    }

    #[test]
    fn create_and_verify_n_64_m_2() {
        singleparty_create_and_verify_helper(64, 2);
    }

    #[test]
    fn create_and_verify_n_64_m_4() {
        singleparty_create_and_verify_helper(64, 4);
    }

    #[test]
    fn create_and_verify_n_64_m_8() {
        singleparty_create_and_verify_helper(64, 8);
    }

    #[test]
    fn create_and_verify_the_ends_of_the_range() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(64, 2);
        let mut rng = rand::thread_rng();

        for n in [8, 16, 32, 64] {
            let values = [0, max_value(n)];
            let blindings = [Scalar::random(&mut rng), Scalar::random(&mut rng)];

            let mut transcript = Transcript::new(LABEL);
            let (proof, commitments) = RangeProof::prove_multiple(
                &bp_gens,
                &pc_gens,
                &mut transcript,
                &values,
                &blindings,
                n,
            )
            .unwrap();

            let mut transcript = Transcript::new(LABEL);
            assert_eq!(
                proof.verify_multiple(&bp_gens, &pc_gens, &mut transcript, &commitments, n),
                Ok(())
            );

            for (v, v_blinding) in values.iter().zip(blindings.iter()) {
                let mut transcript = Transcript::new(LABEL);
                let (proof, V) = RangeProof::prove_single(
                    &bp_gens,
                    &pc_gens,
                    &mut transcript,
                    *v,
                    v_blinding,
                    n,
                )
                .unwrap();

                let mut transcript = Transcript::new(LABEL);
                assert_eq!(
                    proof.verify_single(&bp_gens, &pc_gens, &mut transcript, &V, n),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn a_value_outside_the_range_has_no_valid_proof() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(64, 1);
        let mut rng = rand::thread_rng();

        let cases = [
            (8, 1u64 << 8),
            (8, u64::MAX),
            (16, 1u64 << 16),
            (16, (1u64 << 16) + 1),
            (32, 1u64 << 32),
            (32, 1u64 << 63),
            (32, u64::MAX),
        ];
        for (n, v) in cases {
            let v_blinding = Scalar::random(&mut rng);

            // The prover does not look at the value: it makes a proof ...
            let mut transcript = Transcript::new(LABEL);
            let (proof, V) =
                RangeProof::prove_single(&bp_gens, &pc_gens, &mut transcript, v, &v_blinding, n)
                    .unwrap();
            assert_eq!(V, pc_gens.commit(Scalar::from(v), v_blinding).compress());

            // ... that proves nothing.
            let mut transcript = Transcript::new(LABEL);
            assert_eq!(
                proof.verify_single(&bp_gens, &pc_gens, &mut transcript, &V, n),
                Err(ProofError::VerificationError),
                "n = {}, v = {}",
                n,
                v
            );

            // The same value has a proof for a range that holds it.
            let mut transcript = Transcript::new(LABEL);
            let (proof, V) =
                RangeProof::prove_single(&bp_gens, &pc_gens, &mut transcript, v, &v_blinding, 64)
                    .unwrap();
            let mut transcript = Transcript::new(LABEL);
            assert_eq!(
                proof.verify_single(&bp_gens, &pc_gens, &mut transcript, &V, 64),
                Ok(())
            );
        }
    }

    #[test]
    fn a_commitment_to_zero_with_zero_blinding_is_accepted() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 2);

        // The commitment is the identity element.
        let mut transcript = Transcript::new(LABEL);
        let (proof, V) =
            RangeProof::prove_single(&bp_gens, &pc_gens, &mut transcript, 0, &Scalar::ZERO, 8)
                .unwrap();
        assert_eq!(V, CompressedDecaf::identity());

        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            proof.verify_single(&bp_gens, &pc_gens, &mut transcript, &V, 8),
            Ok(())
        );

        // And so are two of them.
        let mut transcript = Transcript::new(LABEL);
        let (proof, Vs) = RangeProof::prove_multiple(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            &[0, 0],
            &[Scalar::ZERO, Scalar::ZERO],
            8,
        )
        .unwrap();
        assert_eq!(Vs, vec![CompressedDecaf::identity(); 2]);

        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            proof.verify_multiple(&bp_gens, &pc_gens, &mut transcript, &Vs, 8),
            Ok(())
        );
    }

    #[test]
    fn detect_dishonest_party_during_aggregation() {
        // Simulate four parties, two of which will be dishonest and use a 64-bit value.
        let m = 4;
        let n = 32;

        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(n, m);

        let mut rng = rand::thread_rng();
        let mut transcript = Transcript::new(LABEL);

        // Parties 0, 2 are honest and use a 32-bit value
        let v0 = rng.gen::<u32>() as u64;
        let v0_blinding = Scalar::random(&mut rng);
        let party0 = Party::new(&bp_gens, &pc_gens, v0, v0_blinding, n).unwrap();

        let v2 = rng.gen::<u32>() as u64;
        let v2_blinding = Scalar::random(&mut rng);
        let party2 = Party::new(&bp_gens, &pc_gens, v2, v2_blinding, n).unwrap();

        // Parties 1, 3 are dishonest and use a value that does not fit
        // in 32 bits: bit 32 or bit 63 is set whatever the other bits are.
        let v1 = rng.gen::<u64>() | (1 << 32);
        let v1_blinding = Scalar::random(&mut rng);
        let party1 = Party::new(&bp_gens, &pc_gens, v1, v1_blinding, n).unwrap();

        let v3 = rng.gen::<u64>() | (1 << 63);
        let v3_blinding = Scalar::random(&mut rng);
        let party3 = Party::new(&bp_gens, &pc_gens, v3, v3_blinding, n).unwrap();

        let dealer = Dealer::new(&bp_gens, &pc_gens, &mut transcript, n, m).unwrap();

        let (party0, bit_com0) = party0.assign_position(0).unwrap();
        let (party1, bit_com1) = party1.assign_position(1).unwrap();
        let (party2, bit_com2) = party2.assign_position(2).unwrap();
        let (party3, bit_com3) = party3.assign_position(3).unwrap();

        let (dealer, bit_challenge) = dealer
            .receive_bit_commitments(vec![bit_com0, bit_com1, bit_com2, bit_com3])
            .unwrap();

        let (party0, poly_com0) = party0.apply_challenge(&bit_challenge);
        let (party1, poly_com1) = party1.apply_challenge(&bit_challenge);
        let (party2, poly_com2) = party2.apply_challenge(&bit_challenge);
        let (party3, poly_com3) = party3.apply_challenge(&bit_challenge);

        let (dealer, poly_challenge) = dealer
            .receive_poly_commitments(vec![poly_com0, poly_com1, poly_com2, poly_com3])
            .unwrap();

        let share0 = party0.apply_challenge(&poly_challenge).unwrap();
        let share1 = party1.apply_challenge(&poly_challenge).unwrap();
        let share2 = party2.apply_challenge(&poly_challenge).unwrap();
        let share3 = party3.apply_challenge(&poly_challenge).unwrap();

        match dealer.receive_shares(&[share0, share1, share2, share3]) {
            Err(MPCError::MalformedProofShares { bad_shares }) => {
                assert_eq!(bad_shares, vec![1, 3]);
            }
            Err(_) => {
                panic!("Got wrong error type from malformed shares");
            }
            Ok(_) => {
                panic!("The proof was malformed, but it was not detected");
            }
        }
    }

    #[test]
    fn detect_dishonest_dealer_during_aggregation() {
        // Simulate one party
        let m = 1;
        let n = 32;

        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(n, m);

        let mut rng = rand::thread_rng();
        let mut transcript = Transcript::new(LABEL);

        let v0 = rng.gen::<u32>() as u64;
        let v0_blinding = Scalar::random(&mut rng);
        let party0 = Party::new(&bp_gens, &pc_gens, v0, v0_blinding, n).unwrap();

        let dealer = Dealer::new(&bp_gens, &pc_gens, &mut transcript, n, m).unwrap();

        // Now do the protocol flow as normal....

        let (party0, bit_com0) = party0.assign_position(0).unwrap();

        let (dealer, bit_challenge) = dealer.receive_bit_commitments(vec![bit_com0]).unwrap();

        let (party0, poly_com0) = party0.apply_challenge(&bit_challenge);

        let (_dealer, mut poly_challenge) =
            dealer.receive_poly_commitments(vec![poly_com0]).unwrap();

        // But now simulate a malicious dealer choosing x = 0
        poly_challenge.x = Scalar::ZERO;

        let maybe_share0 = party0.apply_challenge(&poly_challenge);

        assert!(maybe_share0.unwrap_err() == MPCError::MaliciousDealer);
    }

    /// Runs the multiparty protocol for `values`, with fresh blinding
    /// factors, up to the point where the dealer holds every message but
    /// the proof shares.  The two closures stand between the parties and
    /// the dealer and may change the commitments on their way.
    ///
    /// Returns the dealer, the shares, the value commitments and the
    /// challenge \\(x\\) that the shares were made with.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    fn run_until_shares_with<'a, 'b, R: RngCore + CryptoRng>(
        bp_gens: &'b BulletproofGens,
        pc_gens: &'b PedersenGens,
        transcript: &'a mut Transcript,
        values: &[u64],
        n: usize,
        rng: &mut R,
        on_bit_commitments: impl FnOnce(&mut Vec<BitCommitment>),
        on_poly_commitments: impl FnOnce(&mut Vec<PolyCommitment>),
    ) -> (
        DealerAwaitingProofShares<'a, 'b>,
        Vec<ProofShare>,
        Vec<CompressedDecaf>,
        Scalar,
    ) {
        let m = values.len();
        let dealer = Dealer::new(bp_gens, pc_gens, transcript, n, m).unwrap();

        let mut parties = Vec::new();
        let mut bit_commitments = Vec::new();
        for (j, v) in values.iter().enumerate() {
            let party = Party::new(bp_gens, pc_gens, *v, Scalar::random(rng), n).unwrap();
            let (party, bit_commitment) = party.assign_position_with_rng(j, rng).unwrap();
            parties.push(party);
            bit_commitments.push(bit_commitment);
        }
        on_bit_commitments(&mut bit_commitments);
        let value_commitments = bit_commitments.iter().map(|c| c.V_j).collect();

        let (dealer, bit_challenge) = dealer.receive_bit_commitments(bit_commitments).unwrap();

        let (parties, mut poly_commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.apply_challenge_with_rng(&bit_challenge, rng))
            .unzip();
        on_poly_commitments(&mut poly_commitments);

        let (dealer, poly_challenge) = dealer.receive_poly_commitments(poly_commitments).unwrap();

        let shares = parties
            .into_iter()
            .map(|p| p.apply_challenge(&poly_challenge).unwrap())
            .collect();

        (dealer, shares, value_commitments, poly_challenge.x)
    }

    /// `run_until_shares_with` when every message arrives as it was sent.
    fn run_until_shares<'a, 'b, R: RngCore + CryptoRng>(
        bp_gens: &'b BulletproofGens,
        pc_gens: &'b PedersenGens,
        transcript: &'a mut Transcript,
        values: &[u64],
        n: usize,
        rng: &mut R,
    ) -> (
        DealerAwaitingProofShares<'a, 'b>,
        Vec<ProofShare>,
        Vec<CompressedDecaf>,
    ) {
        let (dealer, shares, value_commitments, _) =
            run_until_shares_with(bp_gens, pc_gens, transcript, values, n, rng, |_| {}, |_| {});
        (dealer, shares, value_commitments)
    }

    #[test]
    fn multiparty_create_and_verify() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(64, 8);
        let mut rng = rand::thread_rng();

        for (n, m) in [(8, 1), (8, 2), (16, 4), (32, 8), (64, 2)] {
            let values: Vec<u64> = (0..m).map(|_| rng.gen_range(0..=max_value(n))).collect();

            let mut transcript = Transcript::new(LABEL);
            let (dealer, shares, commitments) =
                run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, n, &mut rng);
            for share in shares.iter() {
                assert_eq!(share.l_vec.len(), n);
                assert_eq!(share.r_vec.len(), n);
            }

            // The dealer verifies the proof before it hands it out.
            let proof = dealer.receive_shares(&shares).unwrap();
            assert_eq!(proof.to_bytes().len(), 56 * (2 * lg(n * m) + 9));

            let mut verifier = Transcript::new(LABEL);
            assert_eq!(
                proof.verify_multiple(&bp_gens, &pc_gens, &mut verifier, &commitments, n),
                Ok(())
            );

            // The dealer has left the transcript where the verifier
            // leaves it.
            assert_eq!(fingerprint(&mut transcript), fingerprint(&mut verifier));
        }
    }

    #[test]
    fn trusted_shares_give_the_proof_that_checked_shares_give() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 4);
        let values = [1, 22, 133, 244];

        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let mut transcript = Transcript::new(LABEL);
        let (dealer, shares, _) =
            run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, 8, &mut rng);
        let checked = dealer.receive_shares(&shares).unwrap();

        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let mut transcript = Transcript::new(LABEL);
        let (dealer, shares, _) =
            run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, 8, &mut rng);
        let trusted = dealer.receive_trusted_shares(&shares).unwrap();

        assert_eq!(checked.to_bytes(), trusted.to_bytes());
    }

    #[test]
    fn dealer_rejects_invalid_parameters() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(32, 4);

        let check = |n: usize, m: usize| {
            let mut transcript = Transcript::new(LABEL);
            let result = Dealer::new(&bp_gens, &pc_gens, &mut transcript, n, m).map(|_| ());
            if result.is_err() {
                // A dealer that was not created has written nothing.
                assert_eq!(
                    fingerprint(&mut transcript),
                    fingerprint(&mut Transcript::new(LABEL))
                );
            }
            result
        };

        for n in [8, 16, 32] {
            for m in [1, 2, 4] {
                assert_eq!(check(n, m), Ok(()));
            }
        }

        for n in [0, 1, 2, 4, 7, 9, 12, 24, 31, 33, 48, 63, 65, 128, 256] {
            assert_eq!(check(n, 1), Err(MPCError::InvalidBitsize), "n = {}", n);
        }
        for m in [0, 3, 5, 6, 7, 9, 12] {
            assert_eq!(check(8, m), Err(MPCError::InvalidAggregation), "m = {}", m);
        }
        // More bits than there are generators for each party.
        assert_eq!(check(64, 1), Err(MPCError::InvalidGeneratorsLength));
        // More parties than there are generators for.
        assert_eq!(check(8, 8), Err(MPCError::InvalidGeneratorsLength));
        assert_eq!(check(32, 16), Err(MPCError::InvalidGeneratorsLength));

        // The bitsize is looked at first, then the number of parties,
        // then the generators.
        assert_eq!(check(24, 3), Err(MPCError::InvalidBitsize));
        assert_eq!(check(128, 8), Err(MPCError::InvalidBitsize));
        assert_eq!(check(64, 3), Err(MPCError::InvalidAggregation));
        assert_eq!(check(8, 7), Err(MPCError::InvalidAggregation));
    }

    #[test]
    fn party_rejects_invalid_parameters() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(32, 4);
        let v_blinding = Scalar::from(5u64);

        let new = |n: usize| Party::new(&bp_gens, &pc_gens, 77, v_blinding, n);

        for n in [0, 1, 2, 4, 7, 9, 12, 24, 31, 33, 48, 63, 65, 128, 256] {
            assert_eq!(
                new(n).map(|_| ()),
                Err(MPCError::InvalidBitsize),
                "n = {}",
                n
            );
        }
        // More bits than there are generators for each party.
        assert_eq!(new(64).map(|_| ()), Err(MPCError::InvalidGeneratorsLength));

        // A position that there are no generators for.
        for j in [4, 5, 100, usize::MAX] {
            assert_eq!(
                new(32).unwrap().assign_position(j).map(|_| ()),
                Err(MPCError::InvalidGeneratorsLength),
                "j = {}",
                j
            );
        }
        for j in 0..4 {
            let (_, bit_commitment) = new(32).unwrap().assign_position(j).unwrap();
            assert_eq!(
                bit_commitment.V_j,
                pc_gens.commit(Scalar::from(77u64), v_blinding).compress()
            );
        }
    }

    #[test]
    fn dealer_rejects_a_wrong_number_of_messages() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 4);
        let mut rng = rand::thread_rng();
        let n = 8;
        let values = [3u64, 250];

        // The messages of an honest run, to pick from.
        let mut bit_commitments = Vec::new();
        let mut poly_commitments = Vec::new();
        let mut transcript = Transcript::new(LABEL);
        let (_, shares, _, _) = run_until_shares_with(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            &values,
            n,
            &mut rng,
            |sent| bit_commitments = sent.clone(),
            |sent| poly_commitments = sent.clone(),
        );

        for count in [0, 1, 3, 4] {
            // The commitments and shares of parties 0, 1, 0, 1.
            let some_bit_commitments: Vec<_> = bit_commitments
                .iter()
                .cycle()
                .take(count)
                .cloned()
                .collect();
            let some_poly_commitments: Vec<_> = poly_commitments
                .iter()
                .cycle()
                .take(count)
                .cloned()
                .collect();
            let some_shares: Vec<_> = shares.iter().cycle().take(count).cloned().collect();

            let mut transcript = Transcript::new(LABEL);
            let dealer = Dealer::new(&bp_gens, &pc_gens, &mut transcript, n, 2).unwrap();
            assert_eq!(
                dealer
                    .receive_bit_commitments(some_bit_commitments)
                    .map(|_| ())
                    .unwrap_err(),
                MPCError::WrongNumBitCommitments
            );

            let mut transcript = Transcript::new(LABEL);
            let dealer = Dealer::new(&bp_gens, &pc_gens, &mut transcript, n, 2).unwrap();
            let (dealer, _) = dealer
                .receive_bit_commitments(bit_commitments.clone())
                .unwrap();
            assert_eq!(
                dealer
                    .receive_poly_commitments(some_poly_commitments)
                    .map(|_| ())
                    .unwrap_err(),
                MPCError::WrongNumPolyCommitments
            );

            for trusted in [false, true] {
                let mut transcript = Transcript::new(LABEL);
                let (dealer, _, _) =
                    run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, n, &mut rng);
                let result = if trusted {
                    dealer.receive_trusted_shares(&some_shares)
                } else {
                    dealer.receive_shares(&some_shares)
                };
                assert_eq!(
                    result.map(|_| ()).unwrap_err(),
                    MPCError::WrongNumProofShares
                );
            }
        }
    }

    #[test]
    fn shares_of_the_wrong_size_are_blamed() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(16, 4);
        let mut rng = rand::thread_rng();
        let n = 8;
        let values = [1u64, 2, 3, 4];

        for trusted in [false, true] {
            let mut transcript = Transcript::new(LABEL);
            let (dealer, mut shares, _) =
                run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, n, &mut rng);

            // Party 0 sends a vector that is too long, party 2 one that
            // is too short, and party 3 two vectors for a 16-bit range.
            shares[0].r_vec.push(Scalar::ONE);
            shares[2].l_vec.pop();
            let l_vec = shares[3].l_vec.clone();
            shares[3].l_vec.extend_from_slice(&l_vec);
            let r_vec = shares[3].r_vec.clone();
            shares[3].r_vec.extend_from_slice(&r_vec);

            let result = if trusted {
                dealer.receive_trusted_shares(&shares)
            } else {
                dealer.receive_shares(&shares)
            };
            assert_eq!(
                result.map(|_| ()).unwrap_err(),
                MPCError::MalformedProofShares {
                    bad_shares: vec![0, 2, 3]
                }
            );
        }
    }

    #[test]
    fn check_size_looks_at_both_vectors_and_at_the_generators() {
        let bp_gens = BulletproofGens::new(16, 2);
        let share = |l: usize, r: usize| ProofShare {
            t_x: Scalar::ZERO,
            t_x_blinding: Scalar::ZERO,
            e_blinding: Scalar::ZERO,
            l_vec: vec![Scalar::ZERO; l],
            r_vec: vec![Scalar::ZERO; r],
        };

        assert_eq!(share(8, 8).check_size(8, &bp_gens, 0), Ok(()));
        assert_eq!(share(16, 16).check_size(16, &bp_gens, 1), Ok(()));

        assert_eq!(share(8, 8).check_size(16, &bp_gens, 0), Err(()));
        assert_eq!(share(7, 8).check_size(8, &bp_gens, 0), Err(()));
        assert_eq!(share(8, 9).check_size(8, &bp_gens, 0), Err(()));
        // More entries than there are generators for a party.
        assert_eq!(share(32, 32).check_size(32, &bp_gens, 0), Err(()));
        // A party that there are no generators for.
        assert_eq!(share(8, 8).check_size(8, &bp_gens, 2), Err(()));
    }

    #[test]
    fn audit_blames_exactly_the_tampered_share() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 4);
        let n = 8;
        let values = [0u64, 255, 100, 7];

        // Keeps t_x consistent with changed vectors, so that the change
        // is not caught by the comparison of t_x with their inner product.
        fn fix_t_x(share: &mut ProofShare) {
            share.t_x = inner_product(&share.l_vec, &share.r_vec);
        }

        type Tampering = fn(&mut ProofShare);
        let tamperings: [(&str, Tampering); 7] = [
            ("t_x", |share| share.t_x += Scalar::ONE),
            ("t_x_blinding", |share| share.t_x_blinding += Scalar::ONE),
            ("e_blinding", |share| share.e_blinding += Scalar::ONE),
            ("l_vec", |share| share.l_vec[0] += Scalar::ONE),
            ("r_vec", |share| share.r_vec[7] += Scalar::ONE),
            ("l_vec, with the matching t_x", |share| {
                share.l_vec[5] += Scalar::ONE;
                fix_t_x(share);
            }),
            ("r_vec, with the matching t_x", |share| {
                share.r_vec[0] -= Scalar::ONE;
                fix_t_x(share);
            }),
        ];

        let mut rng = rand::thread_rng();
        for (name, tamper) in tamperings {
            for bad_party in 0..4 {
                let mut transcript = Transcript::new(LABEL);
                let (dealer, mut shares, _) =
                    run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, n, &mut rng);

                tamper(&mut shares[bad_party]);

                assert_eq!(
                    dealer.receive_shares(&shares).map(|_| ()).unwrap_err(),
                    MPCError::MalformedProofShares {
                        bad_shares: vec![bad_party]
                    },
                    "{} of party {}",
                    name,
                    bad_party
                );
            }
        }
    }

    #[test]
    fn audit_blames_every_tampered_share() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 4);
        let mut rng = rand::thread_rng();
        let values = [9u64, 99, 199, 249];

        // The shares of parties 0 and 3 change places.
        let mut transcript = Transcript::new(LABEL);
        let (dealer, mut shares, _) =
            run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, 8, &mut rng);
        shares.swap(0, 3);
        assert_eq!(
            dealer.receive_shares(&shares).map(|_| ()).unwrap_err(),
            MPCError::MalformedProofShares {
                bad_shares: vec![0, 3]
            }
        );

        // Every share is wrong.
        let mut transcript = Transcript::new(LABEL);
        let (dealer, mut shares, _) =
            run_until_shares(&bp_gens, &pc_gens, &mut transcript, &values, 8, &mut rng);
        for share in shares.iter_mut() {
            share.e_blinding = -share.e_blinding;
        }
        assert_eq!(
            dealer.receive_shares(&shares).map(|_| ()).unwrap_err(),
            MPCError::MalformedProofShares {
                bad_shares: vec![0, 1, 2, 3]
            }
        );
    }

    #[test]
    fn audit_blames_a_party_whose_commitments_do_not_match_its_share() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 4);
        let mut rng = rand::thread_rng();
        let values = [9u64, 99, 199, 249];
        let B = pc_gens.B;

        type BitTampering<'a> = &'a dyn Fn(&mut BitCommitment);
        let bit_tamperings: [(&str, BitTampering); 4] = [
            ("V_j", &|c| {
                c.V_j = (c.V_j.decompress().unwrap() + B).compress()
            }),
            ("V_j that is not a point", &|c| {
                c.V_j = CompressedDecaf([0xff; 56])
            }),
            ("A_j", &|c| c.A_j += B),
            ("S_j", &|c| c.S_j += B),
        ];
        for (name, tamper) in bit_tamperings {
            for bad_party in [0, 2] {
                let mut transcript = Transcript::new(LABEL);
                let (dealer, shares, _, _) = run_until_shares_with(
                    &bp_gens,
                    &pc_gens,
                    &mut transcript,
                    &values,
                    8,
                    &mut rng,
                    |sent| tamper(&mut sent[bad_party]),
                    |_| {},
                );
                assert_eq!(
                    dealer.receive_shares(&shares).map(|_| ()).unwrap_err(),
                    MPCError::MalformedProofShares {
                        bad_shares: vec![bad_party]
                    },
                    "{} of party {}",
                    name,
                    bad_party
                );
            }
        }

        type PolyTampering<'a> = &'a dyn Fn(&mut PolyCommitment);
        let poly_tamperings: [(&str, PolyTampering); 2] =
            [("T_1_j", &|c| c.T_1_j += B), ("T_2_j", &|c| c.T_2_j -= B)];
        for (name, tamper) in poly_tamperings {
            for bad_party in [1, 3] {
                let mut transcript = Transcript::new(LABEL);
                let (dealer, shares, _, _) = run_until_shares_with(
                    &bp_gens,
                    &pc_gens,
                    &mut transcript,
                    &values,
                    8,
                    &mut rng,
                    |_| {},
                    |sent| tamper(&mut sent[bad_party]),
                );
                assert_eq!(
                    dealer.receive_shares(&shares).map(|_| ()).unwrap_err(),
                    MPCError::MalformedProofShares {
                        bad_shares: vec![bad_party]
                    },
                    "{} of party {}",
                    name,
                    bad_party
                );
            }
        }
    }

    #[test]
    fn audit_compares_t_x_with_the_inner_product_of_the_vectors() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 4);
        let mut rng = rand::thread_rng();
        let values = [9u64, 99, 199, 249];
        let B = pc_gens.B;

        for bad_party in 0..4 {
            // The party commits to t_1 + 1 in the place of t_1 ...
            let mut transcript = Transcript::new(LABEL);
            let (dealer, mut shares, _, x) = run_until_shares_with(
                &bp_gens,
                &pc_gens,
                &mut transcript,
                &values,
                8,
                &mut rng,
                |_| {},
                |sent| sent[bad_party].T_1_j += B,
            );
            // ... and sends the value at x of the polynomial it committed
            // to.  Its share now agrees with all its commitments, and the
            // only thing wrong with it is that t_x is not the inner
            // product of the two vectors.
            shares[bad_party].t_x += x;

            assert_eq!(
                dealer.receive_shares(&shares).map(|_| ()).unwrap_err(),
                MPCError::MalformedProofShares {
                    bad_shares: vec![bad_party]
                }
            );
        }
    }

    #[test]
    fn trusted_shares_are_not_checked() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 2);
        let mut rng = rand::thread_rng();

        let mut transcript = Transcript::new(LABEL);
        let (dealer, mut shares, commitments) =
            run_until_shares(&bp_gens, &pc_gens, &mut transcript, &[1, 2], 8, &mut rng);
        shares[1].t_x_blinding += Scalar::ONE;

        // The dealer hands out a proof ...
        let proof = dealer.receive_trusted_shares(&shares).unwrap();

        // ... that no verifier accepts.
        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            proof.verify_multiple(&bp_gens, &pc_gens, &mut transcript, &commitments, 8),
            Err(ProofError::VerificationError)
        );
    }

    #[test]
    fn messages_keep_their_size_and_content_when_serialized() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(16, 2);
        let mut rng = rand::thread_rng();
        let (n, m) = (16, 2);

        // Every message goes through its serialized form.
        fn resend<T: Serialize + for<'de> Deserialize<'de>>(message: &T, size: usize) -> T {
            let bytes = bincode::serialize(message).unwrap();
            assert_eq!(bytes.len(), size);
            bincode::deserialize(&bytes).unwrap()
        }

        let mut transcript = Transcript::new(LABEL);
        let dealer = Dealer::new(&bp_gens, &pc_gens, &mut transcript, n, m).unwrap();

        let mut parties = Vec::new();
        let mut bit_commitments = Vec::new();
        for j in 0..m {
            let v = rng.gen::<u16>() as u64;
            let party = Party::new(&bp_gens, &pc_gens, v, Scalar::random(&mut rng), n).unwrap();
            let (party, bit_commitment) = party.assign_position(j).unwrap();
            parties.push(party);
            // Three group elements.
            bit_commitments.push(resend(&bit_commitment, 3 * 56));
        }
        let commitments: Vec<_> = bit_commitments.iter().map(|c| c.V_j).collect();

        let (dealer, bit_challenge) = dealer.receive_bit_commitments(bit_commitments).unwrap();
        // Two scalars.
        let bit_challenge = resend(&bit_challenge, 2 * 56);

        let mut parties_next = Vec::new();
        let mut poly_commitments = Vec::new();
        for party in parties {
            let (party, poly_commitment) = party.apply_challenge(&bit_challenge);
            parties_next.push(party);
            // Two group elements.
            poly_commitments.push(resend(&poly_commitment, 2 * 56));
        }

        let (dealer, poly_challenge) = dealer.receive_poly_commitments(poly_commitments).unwrap();
        // One scalar.
        let poly_challenge = resend(&poly_challenge, 56);

        let mut shares = Vec::new();
        for party in parties_next {
            let share = party.apply_challenge(&poly_challenge).unwrap();
            // Three scalars and two vectors of n scalars, each vector
            // with a length prefix of 8 bytes.
            shares.push(resend(&share, 3 * 56 + 2 * (8 + n * 56)));
        }

        let proof = dealer.receive_shares(&shares).unwrap();

        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            proof.verify_multiple(&bp_gens, &pc_gens, &mut transcript, &commitments, n),
            Ok(())
        );
    }

    #[test]
    fn messages_with_invalid_elements_do_not_deserialize() {
        let invalid_point = [0xffu8; 56];
        assert!(CompressedDecaf(invalid_point).decompress().is_none());
        let valid_point = PedersenGens::default().B.compress().to_bytes();
        let valid_scalar = Scalar::from(3u64).to_bytes();
        let invalid_scalar = BASEPOINT_ORDER;

        let concat = |parts: &[[u8; 56]]| parts.concat();

        // A_j and S_j are decoded when the message is read ...
        assert!(bincode::deserialize::<BitCommitment>(&concat(&[valid_point; 3])).is_ok());
        assert!(bincode::deserialize::<BitCommitment>(&concat(&[
            valid_point,
            invalid_point,
            valid_point
        ]))
        .is_err());
        assert!(bincode::deserialize::<BitCommitment>(&concat(&[
            valid_point,
            valid_point,
            invalid_point
        ]))
        .is_err());
        // ... and V_j is kept as it comes.
        assert!(bincode::deserialize::<BitCommitment>(&concat(&[
            invalid_point,
            valid_point,
            valid_point
        ]))
        .is_ok());

        assert!(bincode::deserialize::<PolyCommitment>(&concat(&[valid_point; 2])).is_ok());
        assert!(
            bincode::deserialize::<PolyCommitment>(&concat(&[invalid_point, valid_point])).is_err()
        );
        assert!(
            bincode::deserialize::<PolyCommitment>(&concat(&[valid_point, invalid_point])).is_err()
        );

        assert!(bincode::deserialize::<BitChallenge>(&concat(&[valid_scalar; 2])).is_ok());
        assert!(
            bincode::deserialize::<BitChallenge>(&concat(&[invalid_scalar, valid_scalar])).is_err()
        );
        assert!(
            bincode::deserialize::<BitChallenge>(&concat(&[valid_scalar, invalid_scalar])).is_err()
        );

        assert!(bincode::deserialize::<PolyChallenge>(&valid_scalar).is_ok());
        assert!(bincode::deserialize::<PolyChallenge>(&invalid_scalar).is_err());

        // Messages of the size they have over a 255-bit group.
        assert!(bincode::deserialize::<BitCommitment>(&[0u8; 3 * 32]).is_err());
        assert!(bincode::deserialize::<PolyChallenge>(&[0u8; 32]).is_err());
    }

    #[test]
    fn prover_reports_errors_in_the_documented_order() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(32, 4);
        let mut rng = rand::thread_rng();

        let mut prove = |n: usize, values: usize, blindings: usize| {
            let values = vec![1u64; values];
            let blindings = vec![Scalar::ONE; blindings];
            let mut transcript = Transcript::new(LABEL);
            let result = RangeProof::prove_multiple_with_rng(
                &bp_gens,
                &pc_gens,
                &mut transcript,
                &values,
                &blindings,
                n,
                &mut rng,
            )
            .map(|_| ());
            if result.is_err() {
                // A failed prover has written nothing.
                assert_eq!(
                    fingerprint(&mut transcript),
                    fingerprint(&mut Transcript::new(LABEL))
                );
            }
            result
        };

        assert_eq!(prove(32, 4, 4), Ok(()));
        assert_eq!(prove(8, 1, 1), Ok(()));

        assert_eq!(prove(32, 4, 3), Err(ProofError::WrongNumBlindingFactors));
        assert_eq!(prove(32, 1, 2), Err(ProofError::WrongNumBlindingFactors));
        assert_eq!(prove(32, 0, 1), Err(ProofError::WrongNumBlindingFactors));
        // Before anything else.
        assert_eq!(prove(24, 3, 5), Err(ProofError::WrongNumBlindingFactors));
        assert_eq!(prove(64, 8, 7), Err(ProofError::WrongNumBlindingFactors));

        for n in [0, 1, 7, 24, 33, 48, 128] {
            assert_eq!(prove(n, 1, 1), Err(ProofError::InvalidBitsize), "n = {}", n);
        }
        // Before the number of values and the generators.
        assert_eq!(prove(24, 3, 3), Err(ProofError::InvalidBitsize));
        assert_eq!(prove(128, 8, 8), Err(ProofError::InvalidBitsize));

        for m in [0, 3, 5, 6, 7] {
            assert_eq!(
                prove(32, m, m),
                Err(ProofError::InvalidAggregation),
                "m = {}",
                m
            );
        }
        // Before the generators.
        assert_eq!(prove(64, 3, 3), Err(ProofError::InvalidAggregation));

        assert_eq!(prove(64, 1, 1), Err(ProofError::InvalidGeneratorsLength));
        assert_eq!(prove(32, 8, 8), Err(ProofError::InvalidGeneratorsLength));
        assert_eq!(prove(64, 8, 8), Err(ProofError::InvalidGeneratorsLength));
    }

    #[test]
    fn single_value_functions_are_the_aggregated_ones_for_one_value() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(16, 1);
        let v = 54321u64;
        let v_blinding = Scalar::from(987654321u64);

        let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
        let mut transcript = Transcript::new(LABEL);
        let (single, V) = RangeProof::prove_single_with_rng(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            v,
            &v_blinding,
            16,
            &mut rng,
        )
        .unwrap();

        let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
        let mut transcript = Transcript::new(LABEL);
        let (multiple, Vs) = RangeProof::prove_multiple_with_rng(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            &[v],
            &[v_blinding],
            16,
            &mut rng,
        )
        .unwrap();

        assert_eq!(single.to_bytes(), multiple.to_bytes());
        assert_eq!(vec![V], Vs);

        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            single.verify_single_with_rng(&bp_gens, &pc_gens, &mut transcript, &V, 16, &mut rng),
            Ok(())
        );
        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            single.verify_multiple_with_rng(&bp_gens, &pc_gens, &mut transcript, &Vs, 16, &mut rng),
            Ok(())
        );

        // The errors of the prover come through unchanged.
        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            RangeProof::prove_single(&bp_gens, &pc_gens, &mut transcript, v, &v_blinding, 17)
                .map(|_| ())
                .unwrap_err(),
            ProofError::InvalidBitsize
        );
        let mut transcript = Transcript::new(LABEL);
        assert_eq!(
            RangeProof::prove_single(&bp_gens, &pc_gens, &mut transcript, v, &v_blinding, 32)
                .map(|_| ())
                .unwrap_err(),
            ProofError::InvalidGeneratorsLength
        );
    }

    /// A statement and a proof of it, the same on every run.
    struct Instance {
        n: usize,
        m: usize,
        bp_gens: BulletproofGens,
        pc_gens: PedersenGens,
        commitments: Vec<CompressedDecaf>,
        proof: RangeProof,
    }

    impl Instance {
        /// Proves `m` values of `n` bits, with everything drawn from a
        /// generator seeded with `n` and `m`.
        fn deterministic(n: usize, m: usize) -> Instance {
            let mut seed = [0u8; 32];
            seed[0] = n as u8;
            seed[1] = m as u8;
            let mut rng = ChaCha20Rng::from_seed(seed);

            let pc_gens = PedersenGens::default();
            let bp_gens = BulletproofGens::new(n, m);

            let values: Vec<u64> = (0..m).map(|_| rng.gen::<u64>() >> (64 - n)).collect();
            let blindings: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut rng)).collect();

            let mut transcript = Transcript::new(LABEL);
            let (proof, commitments) = RangeProof::prove_multiple_with_rng(
                &bp_gens,
                &pc_gens,
                &mut transcript,
                &values,
                &blindings,
                n,
                &mut rng,
            )
            .unwrap();

            Instance {
                n,
                m,
                bp_gens,
                pc_gens,
                commitments,
                proof,
            }
        }

        /// Verifies `proof` against the statement of this instance.
        fn verify(&self, proof: &RangeProof) -> Result<(), ProofError> {
            let mut transcript = Transcript::new(LABEL);
            proof.verify_multiple(
                &self.bp_gens,
                &self.pc_gens,
                &mut transcript,
                &self.commitments,
                self.n,
            )
        }
    }

    #[test]
    fn proving_is_deterministic_for_a_given_rng() {
        let first = Instance::deterministic(8, 2);
        let second = Instance::deterministic(8, 2);
        assert_eq!(first.proof.to_bytes(), second.proof.to_bytes());
        assert_eq!(first.commitments, second.commitments);
        assert_eq!(first.verify(&first.proof), Ok(()));

        // The same statement proved with other blinding factors.
        let other = Instance::deterministic(8, 4);
        assert_ne!(first.proof.to_bytes(), other.proof.to_bytes());
    }

    #[test]
    fn prover_and_verifier_leave_the_transcript_in_the_same_state() {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(8, 2);
        let mut rng = rand::thread_rng();
        let blindings = [Scalar::random(&mut rng), Scalar::random(&mut rng)];

        let mut prover = Transcript::new(LABEL);
        prover.append_message(b"parent", b"data");
        let (proof, commitments) =
            RangeProof::prove_multiple(&bp_gens, &pc_gens, &mut prover, &[11, 222], &blindings, 8)
                .unwrap();

        let mut verifier = Transcript::new(LABEL);
        verifier.append_message(b"parent", b"data");
        assert_eq!(
            proof.verify_multiple(&bp_gens, &pc_gens, &mut verifier, &commitments, 8),
            Ok(())
        );

        // A protocol that goes on after the proof gets the same
        // challenges on both sides.
        assert_eq!(fingerprint(&mut prover), fingerprint(&mut verifier));

        // The proof is bound to what the transcript held before it.
        let mut verifier = Transcript::new(LABEL);
        assert_eq!(
            proof.verify_multiple(&bp_gens, &pc_gens, &mut verifier, &commitments, 8),
            Err(ProofError::VerificationError)
        );
        let mut verifier = Transcript::new(LABEL);
        verifier.append_message(b"parent", b"other data");
        assert_eq!(
            proof.verify_multiple(&bp_gens, &pc_gens, &mut verifier, &commitments, 8),
            Err(ProofError::VerificationError)
        );
    }

    /// The verifier of the protocol description, taken literally: it
    /// replays the transcript and checks the two equations one after the
    /// other, the first with single multiplications and the second by
    /// handing \\(P'\\) to the verifier of the inner product argument.
    fn verify_in_two_steps(instance: &Instance, proof: &RangeProof) -> bool {
        let (n, m) = (instance.n, instance.m);
        let (B, B_blinding) = (instance.pc_gens.B, instance.pc_gens.B_blinding);

        let mut transcript = Transcript::new(LABEL);
        transcript.rangeproof_domain_sep(n as u64, m as u64);
        for V in instance.commitments.iter() {
            transcript.append_point(b"V", V);
        }
        transcript.append_point(b"A", &proof.A);
        transcript.append_point(b"S", &proof.S);
        let y = transcript.challenge_scalar(b"y");
        let z = transcript.challenge_scalar(b"z");
        transcript.append_point(b"T_1", &proof.T_1);
        transcript.append_point(b"T_2", &proof.T_2);
        let x = transcript.challenge_scalar(b"x");
        transcript.append_scalar(b"t_x", &proof.t_x);
        transcript.append_scalar(b"t_x_blinding", &proof.t_x_blinding);
        transcript.append_scalar(b"e_blinding", &proof.e_blinding);
        let w = transcript.challenge_scalar(b"w");

        let decompress = |point: &CompressedDecaf| point.decompress().expect("a valid point");
        let (A, S) = (decompress(&proof.A), decompress(&proof.S));
        let (T_1, T_2) = (decompress(&proof.T_1), decompress(&proof.T_2));

        // 1. t(x) B + t_blinding(x) B_blinding
        //      = sum_j z^(j+2) V_j + delta(y,z) B + x T_1 + x^2 T_2
        let mut rhs = B * delta_slow(n, m, &y, &z) + T_1 * x + T_2 * (x * x);
        let mut exp_z = z * z; // z^(j+2)
        for V in instance.commitments.iter() {
            rhs += decompress(V) * exp_z;
            exp_z *= z;
        }
        if B * proof.t_x + B_blinding * proof.t_x_blinding != rhs {
            return false;
        }

        // 2. P = -e_blinding B_blinding + A + x S - z <1, G> + z <1, H>
        //        + sum_j <z^(j+2) y^(-n m)[j n : (j+1) n] o 2^n, H[j n : (j+1) n]>
        let G: Vec<DecafPoint> = instance.bp_gens.G(n, m).cloned().collect();
        let H: Vec<DecafPoint> = instance.bp_gens.H(n, m).cloned().collect();
        let y_inv = y.invert();

        let mut P = A + S * x - B_blinding * proof.e_blinding;
        let mut exp_y_inv = Scalar::ONE; // y^(-(j n + i))
        let mut exp_z = z * z; // z^(j+2)
        for j in 0..m {
            let mut exp_2 = Scalar::ONE; // 2^i
            for i in 0..n {
                P -= G[j * n + i] * z;
                P += H[j * n + i] * (z + exp_z * exp_2 * exp_y_inv);
                exp_y_inv *= y_inv;
                exp_2 += exp_2;
            }
            exp_z *= z;
        }

        //    P' = P + t(x) Q is the commitment that the inner product
        //    argument is about, with Q = w B and H' = y^(-n m) o H.
        let Q = B * w;
        let P_prime = P + Q * proof.t_x;
        proof
            .ipp_proof
            .verify(
                n * m,
                &mut transcript,
                iter::repeat_n(Scalar::ONE, n * m),
                util::exp_iter(y_inv).take(n * m),
                &P_prime,
                &Q,
                &G,
                &H,
            )
            .is_ok()
    }

    #[test]
    fn verification_agrees_with_checking_the_two_equations_separately() {
        for (n, m) in [(8, 1), (8, 4), (16, 2)] {
            let instance = Instance::deterministic(n, m);
            assert!(verify_in_two_steps(&instance, &instance.proof));
            assert_eq!(instance.verify(&instance.proof), Ok(()));

            // And they agree on proofs that are wrong.  The first two
            // break the first equation only, the third the second
            // equation only.
            let mut wrong = instance.proof.clone();
            wrong.t_x_blinding += Scalar::ONE;
            assert!(!verify_in_two_steps(&instance, &wrong));
            assert_eq!(instance.verify(&wrong), Err(ProofError::VerificationError));

            let mut wrong = instance.proof.clone();
            wrong.T_2 = (wrong.T_2.decompress().unwrap() + instance.pc_gens.B).compress();
            assert!(!verify_in_two_steps(&instance, &wrong));
            assert_eq!(instance.verify(&wrong), Err(ProofError::VerificationError));

            let mut wrong = instance.proof.clone();
            wrong.e_blinding += Scalar::ONE;
            assert!(!verify_in_two_steps(&instance, &wrong));
            assert_eq!(instance.verify(&wrong), Err(ProofError::VerificationError));
        }
    }

    #[test]
    fn tampering_with_any_component_is_detected() {
        let instance = Instance::deterministic(8, 2);
        let proof = &instance.proof;
        assert_eq!(instance.verify(proof), Ok(()));
        assert_eq!(proof.ipp_proof.L_vec.len(), 4);
        assert_eq!(proof.ipp_proof.R_vec.len(), 4);

        let B = instance.pc_gens.B;
        // Another group element, and another scalar.
        let moved = |point: &CompressedDecaf| (point.decompress().unwrap() + B).compress();
        let bumped = |scalar: &Scalar| scalar + Scalar::ONE;

        let rejected = Err(ProofError::VerificationError);
        let check = |name: &str, tamper: &dyn Fn(&mut RangeProof)| {
            let mut tampered = proof.clone();
            tamper(&mut tampered);
            assert_ne!(tampered.to_bytes(), proof.to_bytes(), "{}", name);
            assert_eq!(instance.verify(&tampered), rejected, "{}", name);
        };

        check("A", &|p| p.A = moved(&p.A));
        check("S", &|p| p.S = moved(&p.S));
        check("T_1", &|p| p.T_1 = moved(&p.T_1));
        check("T_2", &|p| p.T_2 = moved(&p.T_2));
        check("t_x", &|p| p.t_x = bumped(&p.t_x));
        check("t_x_blinding", &|p| {
            p.t_x_blinding = bumped(&p.t_x_blinding)
        });
        check("e_blinding", &|p| p.e_blinding = bumped(&p.e_blinding));
        for round in 0..4 {
            check("L", &|p| {
                p.ipp_proof.L_vec[round] = moved(&p.ipp_proof.L_vec[round])
            });
            check("R", &|p| {
                p.ipp_proof.R_vec[round] = moved(&p.ipp_proof.R_vec[round])
            });
            check("L and R of a round swapped", &|p| {
                core::mem::swap(&mut p.ipp_proof.L_vec[round], &mut p.ipp_proof.R_vec[round])
            });
        }
        check("a", &|p| p.ipp_proof.a = bumped(&p.ipp_proof.a));
        check("b", &|p| p.ipp_proof.b = bumped(&p.ipp_proof.b));

        // Elements of the same kind in each other's place.
        check("A and S swapped", &|p| core::mem::swap(&mut p.A, &mut p.S));
        check("T_1 and T_2 swapped", &|p| {
            core::mem::swap(&mut p.T_1, &mut p.T_2)
        });
        check("t_x and t_x_blinding swapped", &|p| {
            core::mem::swap(&mut p.t_x, &mut p.t_x_blinding)
        });
        check("a and b swapped", &|p| {
            core::mem::swap(&mut p.ipp_proof.a, &mut p.ipp_proof.b)
        });
        check("rounds swapped", &|p| {
            p.ipp_proof.L_vec.swap(0, 1);
            p.ipp_proof.R_vec.swap(0, 1);
        });

        // Negated elements.
        check("-A", &|p| p.A = (-p.A.decompress().unwrap()).compress());
        check("-t_x", &|p| p.t_x = -p.t_x);

        // The inner product argument of another proof.
        let other = Instance::deterministic(16, 1);
        assert_eq!(other.proof.ipp_proof.L_vec.len(), 4);
        check("another inner product argument", &|p| {
            p.ipp_proof = other.proof.ipp_proof.clone()
        });

        // A round less, a round more.
        check("a round less", &|p| {
            p.ipp_proof.L_vec.pop();
            p.ipp_proof.R_vec.pop();
        });
        check("a round more", &|p| {
            p.ipp_proof.L_vec.push(p.A);
            p.ipp_proof.R_vec.push(p.S);
        });
    }

    #[test]
    fn identity_points_are_rejected_by_verification() {
        let instance = Instance::deterministic(8, 1);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 15 * 56);

        // A, S, T_1, T_2, and the L and R of the three rounds.
        for element in [0, 1, 2, 3, 7, 8, 9, 10, 11, 12] {
            let mut tampered = bytes.clone();
            tampered[56 * element..56 * (element + 1)].copy_from_slice(&[0u8; 56]);
            let proof = RangeProof::from_bytes(&tampered).unwrap();

            assert_eq!(
                instance.verify(&proof),
                Err(ProofError::VerificationError),
                "element {}",
                element
            );
        }
    }

    /// A generator for tests that gives zero bytes for the draws whose
    /// index is in `zeroed`, and the bytes of a real generator for the
    /// others.  A draw is one call of `fill_bytes`, which is what
    /// `Scalar::random` makes.
    struct RiggedRng {
        inner: ChaCha20Rng,
        draw: usize,
        zeroed: Vec<usize>,
    }

    impl RngCore for RiggedRng {
        fn next_u32(&mut self) -> u32 {
            rand_core::impls::next_u32_via_fill(self)
        }

        fn next_u64(&mut self) -> u64 {
            rand_core::impls::next_u64_via_fill(self)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            if self.zeroed.contains(&self.draw) {
                dest.fill(0);
            } else {
                self.inner.fill_bytes(dest);
            }
            self.draw += 1;
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    // Only so that the prover takes it.
    impl CryptoRng for RiggedRng {}

    /// A prover without blinding factors makes a proof in which some
    /// elements are the identity and both equations of the verifier hold.
    /// The verifier still refuses it.
    #[test]
    fn identity_points_are_rejected_in_a_proof_whose_equations_hold() {
        let n = 8;
        let pc_gens = PedersenGens::default();
        let v_blinding = Scalar::random(&mut rand::thread_rng());

        // A single party makes 4 + 2n draws: a_blinding, s_blinding, the
        // n entries of s_L and the n entries of s_R, then t_1_blinding
        // and t_2_blinding.
        let (s_blinding, t_1_blinding, t_2_blinding) = (1, 2 + 2 * n, 3 + 2 * n);
        // With s_L and s_R zero, the bits are not blinded and t_1 and
        // t_2 are zero.  Each of S, T_1 and T_2 is then its blinding
        // factor times B_blinding.
        let s_vectors = 2..2 + 2 * n;
        let without = |draw: usize| -> Vec<usize> { s_vectors.clone().chain([draw]).collect() };
        let cases = [
            // One identity element at a time: S, T_1, T_2.
            (without(s_blinding), [false, true, false, false]),
            (without(t_1_blinding), [false, false, true, false]),
            (without(t_2_blinding), [false, false, false, true]),
            // No blinding at all.
            ((0..4 + 2 * n).collect(), [false, true, true, true]),
        ];
        for (zeroed, expect_identity) in cases {
            let mut rng = RiggedRng {
                inner: ChaCha20Rng::from_seed([5u8; 32]),
                draw: 0,
                zeroed,
            };
            let bp_gens = BulletproofGens::new(n, 1);
            let mut transcript = Transcript::new(LABEL);
            let (proof, V) = RangeProof::prove_single_with_rng(
                &bp_gens,
                &pc_gens,
                &mut transcript,
                200,
                &v_blinding,
                n,
                &mut rng,
            )
            .unwrap();

            let is_identity = [proof.A, proof.S, proof.T_1, proof.T_2]
                .map(|point| point == CompressedDecaf::identity());
            assert_eq!(is_identity, expect_identity);

            let instance = Instance {
                n,
                m: 1,
                bp_gens,
                pc_gens,
                commitments: vec![V],
                proof,
            };
            // The equations hold ...
            assert!(verify_in_two_steps(&instance, &instance.proof));
            // ... and the proof is refused.
            assert_eq!(
                instance.verify(&instance.proof),
                Err(ProofError::VerificationError)
            );
        }
    }

    #[test]
    fn invalid_points_are_rejected_by_verification() {
        let instance = Instance::deterministic(8, 2);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 17 * 56);

        // Not an encoding of any group element.
        let invalid = [0xffu8; 56];
        assert!(CompressedDecaf(invalid).decompress().is_none());

        // A, S, T_1, T_2, and the L and R of the four rounds.
        for element in [0, 1, 2, 3, 7, 8, 9, 10, 11, 12, 13, 14] {
            let mut tampered = bytes.clone();
            tampered[56 * element..56 * (element + 1)].copy_from_slice(&invalid);

            // Parsing does not look at the points ...
            let proof = RangeProof::from_bytes(&tampered).unwrap();
            // ... and verification does.
            assert_eq!(
                instance.verify(&proof),
                Err(ProofError::VerificationError),
                "element {}",
                element
            );
        }

        // The same for a commitment.
        for j in 0..2 {
            let mut commitments = instance.commitments.clone();
            commitments[j] = CompressedDecaf(invalid);
            let mut transcript = Transcript::new(LABEL);
            assert_eq!(
                instance.proof.verify_multiple(
                    &instance.bp_gens,
                    &instance.pc_gens,
                    &mut transcript,
                    &commitments,
                    instance.n,
                ),
                Err(ProofError::VerificationError)
            );
        }
    }

    #[test]
    fn verifier_checks_the_parameters_first() {
        let instance = Instance::deterministic(8, 2);
        let proof = &instance.proof;
        let pc_gens = &instance.pc_gens;
        let commitments = &instance.commitments;

        let verify = |bp_gens: &BulletproofGens, n: usize, commitments: &[CompressedDecaf]| {
            let mut transcript = Transcript::new(LABEL);
            let result = proof.verify_multiple(bp_gens, pc_gens, &mut transcript, commitments, n);
            if result == Err(ProofError::InvalidBitsize)
                || result == Err(ProofError::InvalidGeneratorsLength)
            {
                // Refused before anything was written.
                assert_eq!(
                    fingerprint(&mut transcript),
                    fingerprint(&mut Transcript::new(LABEL))
                );
            }
            result
        };

        let exact = BulletproofGens::new(8, 2);
        let roomy = BulletproofGens::new(64, 16);
        assert_eq!(verify(&exact, 8, commitments), Ok(()));
        // Generators that the proof does not need do no harm.
        assert_eq!(verify(&roomy, 8, commitments), Ok(()));

        for n in [0, 1, 2, 4, 7, 9, 12, 24, 48, 128] {
            assert_eq!(
                verify(&roomy, n, commitments),
                Err(ProofError::InvalidBitsize),
                "n = {}",
                n
            );
        }
        // The bitsize comes before the generators.
        assert_eq!(
            verify(&BulletproofGens::new(4, 1), 24, commitments),
            Err(ProofError::InvalidBitsize)
        );

        // Too few generators for each party, or too few parties.
        assert_eq!(
            verify(&BulletproofGens::new(4, 2), 8, commitments),
            Err(ProofError::InvalidGeneratorsLength)
        );
        assert_eq!(
            verify(&exact, 16, commitments),
            Err(ProofError::InvalidGeneratorsLength)
        );
        assert_eq!(
            verify(&BulletproofGens::new(8, 1), 8, commitments),
            Err(ProofError::InvalidGeneratorsLength)
        );

        // With enough generators, a wrong bitsize or a wrong number of
        // commitments is a proof that does not verify.
        let rejected = Err(ProofError::VerificationError);
        assert_eq!(verify(&roomy, 16, commitments), rejected);
        assert_eq!(verify(&roomy, 64, commitments), rejected);
        assert_eq!(verify(&roomy, 8, &[]), rejected);
        assert_eq!(verify(&roomy, 8, &commitments[..1]), rejected);
        let three = [commitments[0], commitments[1], commitments[0]];
        assert_eq!(verify(&roomy, 8, &three), rejected);
        let four = [
            commitments[0],
            commitments[1],
            commitments[0],
            commitments[1],
        ];
        assert_eq!(verify(&roomy, 8, &four), rejected);
        // 16 bits of one value are as many bits as 8 bits of two values,
        // so here the inner product argument has the right size.
        assert_eq!(verify(&roomy, 16, &commitments[..1]), rejected);
    }

    #[test]
    fn verification_rejects_a_different_statement() {
        let instance = Instance::deterministic(8, 2);
        let proof = &instance.proof;
        let bp_gens = &instance.bp_gens;
        let pc_gens = &instance.pc_gens;
        let commitments = &instance.commitments;

        let verify =
            |label: &'static [u8], pc_gens: &PedersenGens, commitments: &[CompressedDecaf]| {
                let mut transcript = Transcript::new(label);
                proof.verify_multiple(bp_gens, pc_gens, &mut transcript, commitments, 8)
            };

        // The statement itself, to see that the closure is not the reason
        // for the rejections below.
        assert_eq!(verify(LABEL, pc_gens, commitments), Ok(()));

        let rejected = Err(ProofError::VerificationError);
        assert_eq!(verify(b"another protocol", pc_gens, commitments), rejected);

        // The commitments in another order.
        let swapped = [commitments[1], commitments[0]];
        assert_eq!(verify(LABEL, pc_gens, &swapped), rejected);

        // A commitment to another value, and one with another blinding
        // factor.
        let V = commitments[0].decompress().unwrap();
        let other_value = [(V + pc_gens.B).compress(), commitments[1]];
        assert_eq!(verify(LABEL, pc_gens, &other_value), rejected);
        let other_blinding = [(V + pc_gens.B_blinding).compress(), commitments[1]];
        assert_eq!(verify(LABEL, pc_gens, &other_blinding), rejected);
        let negated = [(-V).compress(), commitments[1]];
        assert_eq!(verify(LABEL, pc_gens, &negated), rejected);

        // The commitments of another proof.
        let other = Instance::deterministic(16, 2).commitments;
        assert_ne!(other, *commitments);
        assert_eq!(verify(LABEL, pc_gens, &other), rejected);

        // Other Pedersen generators.
        let swapped_gens = PedersenGens {
            B: pc_gens.B_blinding,
            B_blinding: pc_gens.B,
        };
        assert_eq!(verify(LABEL, &swapped_gens, commitments), rejected);
        let other_gens = PedersenGens {
            B: pc_gens.B,
            B_blinding: pc_gens.B_blinding + pc_gens.B,
        };
        assert_eq!(verify(LABEL, &other_gens, commitments), rejected);
    }

    #[test]
    fn serialized_proof_has_the_documented_size_and_layout() {
        for (n, m) in [(8, 1), (8, 2), (16, 1), (16, 4), (32, 8), (64, 1), (64, 8)] {
            let instance = Instance::deterministic(n, m);
            let proof = &instance.proof;
            let k = lg(n * m);

            let bytes = proof.to_bytes();
            assert_eq!(bytes.len(), 56 * (2 * k + 9), "n = {}, m = {}", n, m);

            let element = |i: usize| &bytes[56 * i..56 * (i + 1)];
            assert_eq!(element(0), proof.A.as_bytes());
            assert_eq!(element(1), proof.S.as_bytes());
            assert_eq!(element(2), proof.T_1.as_bytes());
            assert_eq!(element(3), proof.T_2.as_bytes());
            assert_eq!(element(4), proof.t_x.as_bytes());
            assert_eq!(element(5), proof.t_x_blinding.as_bytes());
            assert_eq!(element(6), proof.e_blinding.as_bytes());
            assert_eq!(proof.ipp_proof.L_vec.len(), k);
            assert_eq!(proof.ipp_proof.R_vec.len(), k);
            for j in 0..k {
                assert_eq!(element(7 + 2 * j), proof.ipp_proof.L_vec[j].as_bytes());
                assert_eq!(element(8 + 2 * j), proof.ipp_proof.R_vec[j].as_bytes());
            }
            assert_eq!(element(7 + 2 * k), proof.ipp_proof.a.as_bytes());
            assert_eq!(element(8 + 2 * k), proof.ipp_proof.b.as_bytes());
            // The tail is the inner product proof as it serializes itself.
            assert_eq!(&bytes[7 * 56..], proof.ipp_proof.to_bytes().as_slice());

            // Parsing gives back the same proof.
            let parsed = RangeProof::from_bytes(&bytes).unwrap();
            assert_eq!(parsed.A, proof.A);
            assert_eq!(parsed.S, proof.S);
            assert_eq!(parsed.T_1, proof.T_1);
            assert_eq!(parsed.T_2, proof.T_2);
            assert_eq!(parsed.t_x, proof.t_x);
            assert_eq!(parsed.t_x_blinding, proof.t_x_blinding);
            assert_eq!(parsed.e_blinding, proof.e_blinding);
            assert_eq!(parsed.ipp_proof.L_vec, proof.ipp_proof.L_vec);
            assert_eq!(parsed.ipp_proof.R_vec, proof.ipp_proof.R_vec);
            assert_eq!(parsed.ipp_proof.a, proof.ipp_proof.a);
            assert_eq!(parsed.ipp_proof.b, proof.ipp_proof.b);
            assert_eq!(parsed.to_bytes(), bytes);
            assert_eq!(instance.verify(&parsed), Ok(()));
        }
    }

    #[test]
    fn from_bytes_rejects_wrong_lengths() {
        // Zero scalars are canonical and points are not looked at, so
        // only the length decides: 9 elements or more, and an odd number
        // of them.
        for len in 0..=16 * 56 {
            let result = RangeProof::from_bytes(&vec![0u8; len]);
            let elements = len / 56;
            if len % 56 == 0 && elements >= 9 && elements % 2 == 1 {
                let proof = result.unwrap();
                assert_eq!(proof.ipp_proof.L_vec.len(), (elements - 9) / 2);
                assert_eq!(proof.to_bytes(), vec![0u8; len]);
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    ProofError::FormatError,
                    "length {}",
                    len
                );
            }
        }

        // A real proof, cut short and made longer.
        let instance = Instance::deterministic(8, 1);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 15 * 56);
        assert!(RangeProof::from_bytes(&bytes).is_ok());
        for len in [0, 1, 55, 56, 7 * 56, 8 * 56, 14 * 56, 15 * 56 - 1] {
            assert_eq!(
                RangeProof::from_bytes(&bytes[..len]).unwrap_err(),
                ProofError::FormatError,
                "length {}",
                len
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(RangeProof::from_bytes(&longer).is_err());
        longer.extend_from_slice(&[0u8; 55]);
        assert!(RangeProof::from_bytes(&longer).is_err());

        // The sizes a proof over Ristretto would have.
        assert!(RangeProof::from_bytes(&[0u8; 9 * 32]).is_err());
        assert!(RangeProof::from_bytes(&[0u8; 15 * 32]).is_err());
        assert!(RangeProof::from_bytes(&[0u8; 21 * 32]).is_err());
    }

    #[test]
    fn from_bytes_rejects_proofs_with_32_rounds_or_more() {
        let rounds_31 = vec![0u8; (2 * 31 + 9) * 56];
        let proof = RangeProof::from_bytes(&rounds_31).unwrap();
        assert_eq!(proof.ipp_proof.L_vec.len(), 31);

        let rounds_32 = vec![0u8; (2 * 32 + 9) * 56];
        assert_eq!(
            RangeProof::from_bytes(&rounds_32).unwrap_err(),
            ProofError::FormatError
        );
        let rounds_40 = vec![0u8; (2 * 40 + 9) * 56];
        assert_eq!(
            RangeProof::from_bytes(&rounds_40).unwrap_err(),
            ProofError::FormatError
        );
    }

    #[test]
    fn from_bytes_rejects_non_canonical_scalars() {
        let instance = Instance::deterministic(8, 1);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 15 * 56);

        // The largest canonical scalar, the order (which is the smallest
        // value that is not canonical), and the largest 448-bit value.
        let order_minus_one = (-Scalar::ONE).to_bytes();
        let order = BASEPOINT_ORDER;
        let all_ones = [0xffu8; 56];

        // t_x, t_x_blinding, e_blinding, a and b.
        for element in [4, 5, 6, 13, 14] {
            let offset = 56 * element;

            let mut accepted = bytes.clone();
            accepted[offset..offset + 56].copy_from_slice(&order_minus_one);
            assert!(RangeProof::from_bytes(&accepted).is_ok());

            for non_canonical in [order, all_ones] {
                let mut rejected = bytes.clone();
                rejected[offset..offset + 56].copy_from_slice(&non_canonical);
                assert_eq!(
                    RangeProof::from_bytes(&rejected).unwrap_err(),
                    ProofError::FormatError,
                    "element {}",
                    element
                );
            }

            // A canonical scalar with one of the two top bits set is not
            // canonical any more: the order has 446 bits.
            for bit in [0x40u8, 0x80u8] {
                let mut rejected = bytes.clone();
                rejected[offset + 55] |= bit;
                assert_eq!(
                    RangeProof::from_bytes(&rejected).unwrap_err(),
                    ProofError::FormatError,
                    "element {}",
                    element
                );
            }
        }

        // The same bytes in the place of a point are not looked at.
        for element in [0, 1, 2, 3, 7, 8, 9, 10, 11, 12] {
            let offset = 56 * element;
            let mut accepted = bytes.clone();
            accepted[offset..offset + 56].copy_from_slice(&all_ones);
            assert!(RangeProof::from_bytes(&accepted).is_ok());
        }
    }

    #[test]
    fn serde_writes_the_bytes_of_to_bytes() {
        let instance = Instance::deterministic(8, 2);
        let bytes = instance.proof.to_bytes();

        // bincode writes a byte string as its length in 8 bytes and then
        // the bytes.
        let serialized = bincode::serialize(&instance.proof).unwrap();
        assert_eq!(serialized.len(), 8 + bytes.len());
        assert_eq!(&serialized[..8], &(bytes.len() as u64).to_le_bytes());
        assert_eq!(&serialized[8..], bytes.as_slice());

        let proof: RangeProof = bincode::deserialize(&serialized).unwrap();
        assert_eq!(proof.to_bytes(), bytes);
        assert_eq!(instance.verify(&proof), Ok(()));

        // What `from_bytes` refuses does not deserialize: a proof with a
        // scalar that is not canonical ...
        let mut non_canonical = bytes.clone();
        non_canonical[4 * 56..5 * 56].copy_from_slice(&BASEPOINT_ORDER);
        assert!(RangeProof::from_bytes(&non_canonical).is_err());
        assert!(bincode::deserialize::<RangeProof>(
            &bincode::serialize(&non_canonical.as_slice()).unwrap()
        )
        .is_err());

        // ... and one that is too short.
        let truncated = &bytes[..bytes.len() - 56];
        assert!(RangeProof::from_bytes(truncated).is_err());
        assert!(
            bincode::deserialize::<RangeProof>(&bincode::serialize(&truncated).unwrap()).is_err()
        );

        // A length prefix that promises more than there is.
        assert!(bincode::deserialize::<RangeProof>(&serialized[..serialized.len() - 1]).is_err());
    }

    /// Flips every bit of a serialized proof in turn.  Whatever still
    /// parses must not verify.
    #[test]
    fn every_flipped_bit_is_rejected() {
        let instance = Instance::deterministic(8, 1);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 15 * 56);

        let mut parsed = 0;
        for position in 0..8 * bytes.len() {
            let mut tampered = bytes.clone();
            tampered[position / 8] ^= 1 << (position % 8);

            match RangeProof::from_bytes(&tampered) {
                Err(error) => {
                    // Only a scalar can make parsing fail: t_x,
                    // t_x_blinding and e_blinding, or a and b.
                    assert_eq!(error, ProofError::FormatError);
                    let element = position / 8 / 56;
                    assert!(
                        (4..7).contains(&element) || element >= 13,
                        "bit {}",
                        position
                    );
                }
                Ok(proof) => {
                    parsed += 1;
                    assert_eq!(
                        instance.verify(&proof),
                        Err(ProofError::VerificationError),
                        "bit {}",
                        position
                    );
                }
            }
        }
        // All the flips in the points get as far as verification.
        assert!(parsed >= 8 * 10 * 56);
    }
}
