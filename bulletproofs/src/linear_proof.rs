#![allow(non_snake_case)]

extern crate alloc;

use alloc::vec::Vec;

use core::iter;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::{MultiscalarMul, VartimeMultiscalarMul};
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};

use crate::errors::ProofError;
use crate::inner_product_proof::inner_product;
use crate::transcript::TranscriptProtocol;

/// The size in bytes of an encoded scalar and of an encoded group element.
const ELEMENT_SIZE: usize = 56;

/// A linear proof, a "lightweight" relative of the Bulletproofs
/// inner-product proof.
/// Protocol: Section E.3 of [GHL'21](https://eprint.iacr.org/2021/1397.pdf)
///
/// It proves that \\(\langle \mathbf{a}, \mathbf{b} \rangle = c\\), where
/// \\(\mathbf{a}\\) is secret and \\(\mathbf{b}\\) is public, for the
/// \\(\mathbf{a}\\) and \\(c\\) inside the commitment
/// \\(C = \langle \mathbf{a}, \mathbf{G} \rangle + r \cdot B + c \cdot F\\).
/// Unlike the inner-product proof it hides \\(\mathbf{a}\\).
#[derive(Clone, Debug)]
pub struct LinearProof {
    /// The elements \\(L\_j\\), in the order of the rounds.
    pub(crate) L_vec: Vec<CompressedDecaf>,
    /// The elements \\(R\_j\\), in the order of the rounds.
    pub(crate) R_vec: Vec<CompressedDecaf>,
    /// A commitment to the base case elements
    pub(crate) S: CompressedDecaf,
    /// a_star, corresponding to the base case `a`
    pub(crate) a: Scalar,
    /// r_star, corresponding to the base case `r`
    pub(crate) r: Scalar,
}

impl LinearProof {
    /// Creates a proof that `<a, b> = c`, where `a` is secret, `b` is
    /// public and `a` and `c` are the values committed to in `C`.
    ///
    /// The arguments are:
    ///
    /// * `transcript`: the transcript of the parent protocol;
    /// * `rng`: the source of the blinding factors of the proof;
    /// * `C`: the commitment to the witness,
    ///   `C = <a, G> + r * B + <a, b> * F`;
    /// * `r`: the blinding factor of `C`;
    /// * `a_vec`: the secret vector `a`;
    /// * `b_vec`: the public vector `b`;
    /// * `G_vec`: the generators for the entries of `a`;
    /// * `F`: the generator for the value `<a, b>`;
    /// * `B`: the generator for the blinding factor.
    ///
    /// The three vectors must have the same length, a power of 2.
    /// Otherwise the result is [`ProofError::InvalidGeneratorsLength`]
    /// if `G_vec` is the odd one out and
    /// [`ProofError::InvalidInputLength`] in every other case.
    #[allow(clippy::too_many_arguments)]
    pub fn create<T: RngCore + CryptoRng>(
        transcript: &mut Transcript,
        rng: &mut T,
        // Commitment to witness
        C: &CompressedDecaf,
        // Blinding factor for C
        mut r: Scalar,
        // Secret scalar vector a
        mut a_vec: Vec<Scalar>,
        // Public scalar vector b
        mut b_vec: Vec<Scalar>,
        // Generator vector
        mut G_vec: Vec<DecafPoint>,
        // Pedersen generator F, for committing to the secret value
        F: &DecafPoint,
        // Pedersen generator B, for committing to the blinding value
        B: &DecafPoint,
    ) -> Result<LinearProof, ProofError> {
        let mut n = b_vec.len();
        // All of the input vectors must have the same length.
        if G_vec.len() != n {
            return Err(ProofError::InvalidGeneratorsLength);
        }
        if a_vec.len() != n {
            return Err(ProofError::InvalidInputLength);
        }
        // All of the input vectors must have a length that is a power of two.
        if !n.is_power_of_two() {
            return Err(ProofError::InvalidInputLength);
        }

        // Append all public data to the transcript
        transcript.innerproduct_domain_sep(n as u64);
        transcript.append_point(b"C", C);
        for b_i in &b_vec {
            transcript.append_scalar(b"b_i", b_i);
        }
        for G_i in &G_vec {
            transcript.append_point(b"G_i", &G_i.compress());
        }
        transcript.append_point(b"F", &F.compress());
        transcript.append_point(b"B", &B.compress());

        // Every round folds the high half of each vector into its low
        // half, in place.  These slices follow the part still in use.
        let mut G = &mut G_vec[..];
        let mut a = &mut a_vec[..];
        let mut b = &mut b_vec[..];

        let lg_n = n.trailing_zeros() as usize;
        let mut L_vec = Vec::with_capacity(lg_n);
        let mut R_vec = Vec::with_capacity(lg_n);

        while n != 1 {
            n /= 2;
            let (a_lo, a_hi) = a.split_at_mut(n);
            let (b_lo, b_hi) = b.split_at_mut(n);
            let (G_lo, G_hi) = G.split_at_mut(n);

            let c_L = inner_product(a_lo, b_hi);
            let c_R = inner_product(a_hi, b_lo);

            let s_j = Scalar::random(rng);
            let t_j = Scalar::random(rng);

            // The scalars of L and R are the witness and the blinding
            // factors of the round: constant-time multiplication.
            //
            // L = a_lo * G_hi + s_j * B + c_L * F
            let L = DecafPoint::multiscalar_mul(
                a_lo.iter().chain(iter::once(&s_j)).chain(iter::once(&c_L)),
                G_hi.iter().chain(iter::once(B)).chain(iter::once(F)),
            )
            .compress();

            // R = a_hi * G_lo + t_j * B + c_R * F
            let R = DecafPoint::multiscalar_mul(
                a_hi.iter().chain(iter::once(&t_j)).chain(iter::once(&c_R)),
                G_lo.iter().chain(iter::once(B)).chain(iter::once(F)),
            )
            .compress();

            L_vec.push(L);
            R_vec.push(R);

            transcript.append_point(b"L", &L);
            transcript.append_point(b"R", &R);

            let x_j = transcript.challenge_scalar(b"x_j");
            let x_j_inv = x_j.invert();

            for i in 0..n {
                // a_lo = a_lo + x_j^{-1} * a_hi
                a_lo[i] += x_j_inv * a_hi[i];
                // b_lo = b_lo + x_j * b_hi
                b_lo[i] += x_j * b_hi[i];
                // G_lo = G_lo + x_j * G_hi; the generators and the
                // challenge are public.
                G_lo[i] =
                    DecafPoint::vartime_multiscalar_mul(&[Scalar::ONE, x_j], &[G_lo[i], G_hi[i]]);
            }
            a = a_lo;
            b = b_lo;
            G = G_lo;
            r = r + x_j * s_j + x_j_inv * t_j;
        }

        // The base case: a Schnorr-style proof of knowledge of the one
        // entry left of a and of the folded blinding factor.
        let s_star = Scalar::random(rng);
        let t_star = Scalar::random(rng);
        let S = (t_star * B + s_star * b[0] * F + s_star * G[0]).compress();
        transcript.append_point(b"S", &S);

        let x_star = transcript.challenge_scalar(b"x_star");
        let a_star = s_star + x_star * a[0];
        let r_star = t_star + x_star * r;

        Ok(LinearProof {
            L_vec,
            R_vec,
            S,
            a: a_star,
            r: r_star,
        })
    }

    /// Checks the proof against a commitment `C` and a public vector `b`.
    ///
    /// The arguments are:
    ///
    /// * `transcript`: the transcript of the parent protocol, in the
    ///   state the prover's was in;
    /// * `C`: the commitment to the witness;
    /// * `G`: the generators for the entries of `a`;
    /// * `F`: the generator for the value `<a, b>`;
    /// * `B`: the generator for the blinding factor;
    /// * `b_vec`: the public vector `b`.
    ///
    /// The result is [`ProofError::InvalidGeneratorsLength`] if `G` and
    /// `b_vec` differ in length, and [`ProofError::VerificationError`] if
    /// the proof is not a valid one for these inputs.
    pub fn verify(
        &self,
        transcript: &mut Transcript,
        // Commitment to witness
        C: &CompressedDecaf,
        // Generator vector
        G: &[DecafPoint],
        // Pedersen generator F, for committing to the secret value
        F: &DecafPoint,
        // Pedersen generator B, for committing to the blinding value
        B: &DecafPoint,
        // Public scalar vector b
        b_vec: Vec<Scalar>,
    ) -> Result<(), ProofError> {
        let n = b_vec.len();
        if G.len() != n {
            return Err(ProofError::InvalidGeneratorsLength);
        }

        // Append all public data to the transcript
        transcript.innerproduct_domain_sep(n as u64);
        transcript.append_point(b"C", C);
        for b_i in &b_vec {
            transcript.append_scalar(b"b_i", b_i);
        }
        for G_i in G {
            transcript.append_point(b"G_i", &G_i.compress());
        }
        transcript.append_point(b"F", &F.compress());
        transcript.append_point(b"B", &B.compress());

        let (x_vec, x_inv_vec, b_0) = self.verification_scalars(n, transcript, b_vec)?;
        transcript.append_point(b"S", &self.S);
        let x_star = transcript.challenge_scalar(b"x_star");

        // Decompress the compressed L values
        let Ls = self
            .L_vec
            .iter()
            .map(|p| p.decompress().ok_or(ProofError::VerificationError))
            .collect::<Result<Vec<_>, _>>()?;

        // Decompress the compressed R values
        let Rs = self
            .R_vec
            .iter()
            .map(|p| p.decompress().ok_or(ProofError::VerificationError))
            .collect::<Result<Vec<_>, _>>()?;

        // L_R_factors = sum_{j=0}^{l-1} (x_j * L_j + x_j^{-1} * R_j)
        //
        // Note: GHL'21 states this sum with x_j and x_j^{-1} exchanged,
        // as sum_{j=0}^{l-1} (x_j^{-1} * L_j + x_j * R_j), which does not
        // match the prover.
        let L_R_factors: DecafPoint = DecafPoint::vartime_multiscalar_mul(
            x_vec.iter().chain(x_inv_vec.iter()),
            Ls.iter().chain(Rs.iter()),
        );

        // The base case G (G_0 in the paper) without folding G round by
        // round:
        // G_0 = sum_{i=0}^{2^{l-1}} (x<i> * G_i)
        let s = self.subset_product(n, x_vec);
        let G_0: DecafPoint = DecafPoint::vartime_multiscalar_mul(s.iter(), G.iter());

        let S = self.S.decompress().ok_or(ProofError::VerificationError)?;
        let C = C.decompress().ok_or(ProofError::VerificationError)?;

        // The verification equation:
        // S == r_star * B + a_star * b_0 * F
        //      - x_star * (C + sum_{j=0}^{l-1} (x_j * L_j + x_j^{-1} * R_j))
        //      + a_star * sum_{i=0}^{2^{l-1}} (x<i> * G_i)
        //
        // where L_R_factors = sum_{j=0}^{l-1} (x_j * L_j + x_j^{-1} * R_j)
        // and G_0 = sum_{i=0}^{2^{l-1}} (x<i> * G_i)
        let expect_S = self.r * B + self.a * b_0 * F - x_star * (C + L_R_factors) + self.a * G_0;

        if expect_S == S {
            Ok(())
        } else {
            Err(ProofError::VerificationError)
        }
    }

    /// Returns the scalars with which a parent protocol folds the check
    /// of this proof into its own multiscalar multiplication: the
    /// challenges \\([x\_{i}]\\), their inverses \\([x\_{i}^{-1}]\\), and
    /// \\(b\_0\\), the one entry that is left of the public vector \\(b\\)
    /// after all the rounds.
    ///
    /// Both vectors are in the order of the rounds.
    ///
    /// The verifier must provide the input length \\(n\\) explicitly, so
    /// that the proof cannot make the verifier allocate more than that.
    /// `b_vec` must have that length.
    pub(crate) fn verification_scalars(
        &self,
        n: usize,
        transcript: &mut Transcript,
        mut b_vec: Vec<Scalar>,
    ) -> Result<(Vec<Scalar>, Vec<Scalar>, Scalar), ProofError> {
        let lg_n = self.L_vec.len();
        if lg_n >= 32 {
            // Vectors of 4 billion entries are out of reach anyway, and
            // the bound keeps 1 << lg_n from overflowing.
            return Err(ProofError::VerificationError);
        }
        if n != (1 << lg_n) {
            return Err(ProofError::VerificationError);
        }

        // 1. Recompute x_k,...,x_1 based on the proof transcript
        // 2. Generate b_0 from the public vector b
        let mut n_mut = n;
        let mut b = &mut b_vec[..];
        let mut challenges = Vec::with_capacity(lg_n);
        for (L, R) in self.L_vec.iter().zip(self.R_vec.iter()) {
            transcript.validate_and_append_point(b"L", L)?;
            transcript.validate_and_append_point(b"R", R)?;
            let x_j = transcript.challenge_scalar(b"x_j");
            challenges.push(x_j);
            n_mut /= 2;
            let (b_lo, b_hi) = b.split_at_mut(n_mut);
            for i in 0..n_mut {
                b_lo[i] += x_j * b_hi[i];
            }
            b = b_lo;
        }

        // 3. Compute the challenge inverses: 1/x_k, ..., 1/x_1
        let mut challenges_inv = challenges.clone();
        Scalar::batch_invert(&mut challenges_inv);

        Ok((challenges, challenges_inv, b[0]))
    }

    /// Returns the subset products of the challenges: for
    /// \\(i = 0..n\\), \\(s\_i = \prod\_{j=1}^{\lg n} x\_j^{b(i,j)}\\),
    /// where \\(b(i,j)\\) is 1 if bit \\(j-1\\) of \\(i\\) is set and 0 if not.
    /// GHL'21 writes \\(x\langle i \rangle\\) for \\(s\_i\\).  Each one is
    /// computed from an earlier one with a single multiplication.
    ///
    /// These are not the \\(s\_i\\) of the inner product proof, where the
    /// exponent of a challenge whose bit is not set is -1 instead of 0.
    ///
    /// `challenges` is in the order of the rounds, \\(x\_{\lg n}\\) first.
    fn subset_product(&self, n: usize, challenges: Vec<Scalar>) -> Vec<Scalar> {
        let lg_n = self.L_vec.len();

        let mut s = Vec::with_capacity(n);
        s.push(Scalar::ONE);
        for i in 1..n {
            let lg_i = i.ilog2() as usize;
            let k = 1 << lg_i;
            // The challenges are stored in "creation order" as [x_k,...,x_1],
            // so x_{lg(i)+1} is indexed by (lg_n-1) - lg_i
            let x_lg_i = challenges[(lg_n - 1) - lg_i];
            s.push(s[i - k] * x_lg_i);
        }

        s
    }

    /// Returns the number of bytes that `to_bytes` produces.
    ///
    /// A proof for vectors of length `n` has
    /// \\(56 \cdot (2\lg n+3)\\) bytes.
    pub fn serialized_size(&self) -> usize {
        (self.L_vec.len() * 2 + 3) * ELEMENT_SIZE
    }

    /// Serializes the proof as \\(2k+3\\) elements of 56 bytes each,
    /// where \\(k = \lg n\\) is the number of rounds:
    /// * \\(k\\) pairs of compressed decaf448 points \\(L\_0, R\_0 \dots, L\_{k-1}, R\_{k-1}\\), in the order of the rounds,
    /// * one compressed decaf448 point \\(S\\),
    /// * two scalars \\(a, r\\).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.serialized_size());
        for (l, r) in self.L_vec.iter().zip(self.R_vec.iter()) {
            buf.extend_from_slice(l.as_bytes());
            buf.extend_from_slice(r.as_bytes());
        }
        buf.extend_from_slice(self.S.as_bytes());
        buf.extend_from_slice(self.a.as_bytes());
        buf.extend_from_slice(self.r.as_bytes());
        buf
    }

    /// Returns an iterator over the bytes of the serialized proof, the
    /// same bytes in the same order as `to_bytes` produces, without
    /// allocating.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn to_bytes_iter(&self) -> impl Iterator<Item = u8> + '_ {
        self.L_vec
            .iter()
            .zip(self.R_vec.iter())
            .flat_map(|(l, r)| l.as_bytes().iter().chain(r.as_bytes()))
            .chain(self.S.as_bytes())
            .chain(self.a.as_bytes())
            .chain(self.r.as_bytes())
            .copied()
    }

    /// Reads a proof from the bytes that `to_bytes` produces.
    /// The result is [`ProofError::FormatError`] if
    /// * the slice does not consist of \\(2k+3\\) elements of 56 bytes,
    /// * \\(k\\) is 32 or more (the proof is too big), or
    /// * one of the two scalars is not canonical, that is, not below the order of the decaf448 group.
    ///
    /// The \\(2k + 1\\) points are stored as they come and are not
    /// decoded here.  Verification decodes them and fails if one of them
    /// is not a valid compressed decaf448 point.
    pub fn from_bytes(slice: &[u8]) -> Result<LinearProof, ProofError> {
        let b = slice.len();
        if !b.is_multiple_of(ELEMENT_SIZE) {
            return Err(ProofError::FormatError);
        }
        let num_elements = b / ELEMENT_SIZE;
        if num_elements < 3 {
            return Err(ProofError::FormatError);
        }
        if !(num_elements - 3).is_multiple_of(2) {
            return Err(ProofError::FormatError);
        }
        let lg_n = (num_elements - 3) / 2;
        if lg_n >= 32 {
            return Err(ProofError::FormatError);
        }

        use crate::util::read56;

        let mut L_vec: Vec<CompressedDecaf> = Vec::with_capacity(lg_n);
        let mut R_vec: Vec<CompressedDecaf> = Vec::with_capacity(lg_n);
        for i in 0..lg_n {
            let pos = 2 * i * ELEMENT_SIZE;
            L_vec.push(CompressedDecaf(read56(&slice[pos..])));
            R_vec.push(CompressedDecaf(read56(&slice[pos + ELEMENT_SIZE..])));
        }

        let pos = 2 * lg_n * ELEMENT_SIZE;
        let S = CompressedDecaf(read56(&slice[pos..]));
        let a = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56(
            &slice[pos + ELEMENT_SIZE..],
        )))
        .ok_or(ProofError::FormatError)?;
        let r = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56(
            &slice[pos + 2 * ELEMENT_SIZE..],
        )))
        .ok_or(ProofError::FormatError)?;

        Ok(LinearProof {
            L_vec,
            R_vec,
            S,
            a,
            r,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::generators::{BulletproofGens, PedersenGens};
    use decaf448::constants::BASEPOINT_ORDER;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use sha3::Shake256;

    /// A statement, as a parent protocol would hand it to the verifier,
    /// and a proof of it.
    struct Instance {
        G: Vec<DecafPoint>,
        F: DecafPoint,
        B: DecafPoint,
        b: Vec<Scalar>,
        C: CompressedDecaf,
        proof: LinearProof,
    }

    impl Instance {
        /// Commits to a random vector `a` of length `n` and proves its
        /// inner product with a random public vector `b`.
        fn new<R: RngCore + CryptoRng>(n: usize, rng: &mut R) -> Instance {
            let bp_gens = BulletproofGens::new(n, 1);
            let G: Vec<DecafPoint> = bp_gens.share(0).G(n).cloned().collect();

            let pedersen_gens = PedersenGens::default();
            let F = pedersen_gens.B;
            let B = pedersen_gens.B_blinding;

            // a and b are the vectors for which we want to prove c = <a,b>
            // a is a private vector, b is a public vector
            let a: Vec<_> = (0..n).map(|_| Scalar::random(rng)).collect();
            let b: Vec<_> = (0..n).map(|_| Scalar::random(rng)).collect();

            let mut prover_transcript = Transcript::new(b"linearprooftest");

            // C = <a, G> + r * B + <a, b> * F
            let r = Scalar::random(rng);
            let c = inner_product(&a, &b);
            let C = DecafPoint::vartime_multiscalar_mul(
                a.iter().chain(iter::once(&r)).chain(iter::once(&c)),
                G.iter().chain(Some(&B)).chain(iter::once(&F)),
            )
            .compress();

            let proof = LinearProof::create(
                &mut prover_transcript,
                rng,
                &C,
                r,
                a,
                b.clone(),
                G.clone(),
                &F,
                &B,
            )
            .unwrap();

            Instance {
                G,
                F,
                B,
                b,
                C,
                proof,
            }
        }

        /// A fixed instance.
        fn deterministic(n: usize) -> Instance {
            let mut rng = ChaCha20Rng::from_seed([n as u8; 32]);
            Instance::new(n, &mut rng)
        }

        /// Verifies `proof` against the statement of this instance.
        fn verify(&self, proof: &LinearProof) -> Result<(), ProofError> {
            let mut verifier_transcript = Transcript::new(b"linearprooftest");
            proof.verify(
                &mut verifier_transcript,
                &self.C,
                &self.G,
                &self.F,
                &self.B,
                self.b.clone(),
            )
        }
    }

    fn lg(n: usize) -> usize {
        assert!(n.is_power_of_two());
        n.trailing_zeros() as usize
    }

    fn test_helper(n: usize) {
        let mut rng = rand::thread_rng();
        let instance = Instance::new(n, &mut rng);
        let proof = &instance.proof;

        assert!(instance.verify(proof).is_ok());

        // Test serialization and deserialization
        let serialized_proof = proof.to_bytes();
        assert_eq!(proof.serialized_size(), serialized_proof.len());

        let deserialized_proof = LinearProof::from_bytes(&serialized_proof).unwrap();
        assert!(instance.verify(&deserialized_proof).is_ok());
    }

    #[test]
    fn test_linear_proof_base() {
        test_helper(1);
    }

    #[test]
    fn test_linear_proof_16() {
        test_helper(16);
    }

    #[test]
    fn test_linear_proof_32() {
        test_helper(32);
    }

    #[test]
    fn test_linear_proof_64() {
        test_helper(64);
    }

    #[test]
    fn test_linear_proof_small_sizes() {
        for n in [1, 2, 4, 8] {
            let instance = Instance::deterministic(n);
            assert_eq!(instance.proof.L_vec.len(), lg(n));
            assert_eq!(instance.proof.R_vec.len(), lg(n));
            assert_eq!(instance.verify(&instance.proof), Ok(()));
        }
    }

    #[test]
    fn create_rejects_wrong_lengths() {
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let pedersen_gens = PedersenGens::default();
        let F = pedersen_gens.B;
        let B = pedersen_gens.B_blinding;
        let bp_gens = BulletproofGens::new(8, 1);
        let C = B.compress();

        let mut create = |a_len: usize, b_len: usize, G_len: usize| {
            let mut transcript = Transcript::new(b"linearprooftest");
            LinearProof::create(
                &mut transcript,
                &mut rng,
                &C,
                Scalar::ONE,
                vec![Scalar::ONE; a_len],
                vec![Scalar::ONE; b_len],
                bp_gens.share(0).G(G_len).cloned().collect(),
                &F,
                &B,
            )
            .map(|_| ())
        };

        assert_eq!(create(4, 4, 4), Ok(()));
        assert_eq!(create(1, 1, 1), Ok(()));

        // The generators do not match the public vector.
        assert_eq!(create(4, 4, 8), Err(ProofError::InvalidGeneratorsLength));
        assert_eq!(create(4, 4, 2), Err(ProofError::InvalidGeneratorsLength));
        assert_eq!(create(8, 4, 8), Err(ProofError::InvalidGeneratorsLength));
        // The secret vector does not match the public one.
        assert_eq!(create(8, 4, 4), Err(ProofError::InvalidInputLength));
        assert_eq!(create(2, 4, 4), Err(ProofError::InvalidInputLength));
        // Not a power of two.
        assert_eq!(create(3, 3, 3), Err(ProofError::InvalidInputLength));
        assert_eq!(create(6, 6, 6), Err(ProofError::InvalidInputLength));
        assert_eq!(create(0, 0, 0), Err(ProofError::InvalidInputLength));
    }

    #[test]
    fn verify_rejects_wrong_lengths() {
        let instance = Instance::deterministic(4);
        let proof = &instance.proof;
        let Instance { G, F, B, b, C, .. } = &instance;

        let verify = |G: &[DecafPoint], b: &[Scalar]| {
            let mut transcript = Transcript::new(b"linearprooftest");
            proof.verify(&mut transcript, C, G, F, B, b.to_vec())
        };

        assert_eq!(verify(G, b), Ok(()));

        // The generators do not match the public vector.
        assert_eq!(verify(&G[..2], b), Err(ProofError::InvalidGeneratorsLength));
        assert_eq!(verify(G, &b[..2]), Err(ProofError::InvalidGeneratorsLength));
        // They match each other and not the proof.
        assert_eq!(verify(&G[..2], &b[..2]), Err(ProofError::VerificationError));
        assert_eq!(verify(&G[..3], &b[..3]), Err(ProofError::VerificationError));
        assert_eq!(verify(&[], &[]), Err(ProofError::VerificationError));

        let bp_gens = BulletproofGens::new(8, 1);
        let G_8: Vec<DecafPoint> = bp_gens.share(0).G(8).cloned().collect();
        let b_8 = [b.as_slice(), b.as_slice()].concat();
        assert_eq!(verify(&G_8, &b_8), Err(ProofError::VerificationError));
    }

    /// The verifier of the paper, taken literally: it folds the
    /// generators, the public vector and the commitment round by round,
    /// and checks the base case against what is left.
    fn verify_by_folding(instance: &Instance, proof: &LinearProof) -> bool {
        let Instance { F, B, .. } = instance;
        let mut G = instance.G.clone();
        let mut b = instance.b.clone();
        let mut C = instance.C.decompress().expect("a valid point");

        let mut transcript = Transcript::new(b"linearprooftest");
        transcript.innerproduct_domain_sep(G.len() as u64);
        transcript.append_point(b"C", &instance.C);
        for b_i in &b {
            transcript.append_scalar(b"b_i", b_i);
        }
        for G_i in &G {
            transcript.append_point(b"G_i", &G_i.compress());
        }
        transcript.append_point(b"F", &F.compress());
        transcript.append_point(b"B", &B.compress());

        for (L, R) in proof.L_vec.iter().zip(proof.R_vec.iter()) {
            transcript.append_point(b"L", L);
            transcript.append_point(b"R", R);
            let x = transcript.challenge_scalar(b"x_j");

            let half = G.len() / 2;
            G = (0..half).map(|i| G[i] + G[half + i] * x).collect();
            b = (0..half).map(|i| b[i] + b[half + i] * x).collect();

            let L = L.decompress().expect("a valid point");
            let R = R.decompress().expect("a valid point");
            C += L * x + R * x.invert();
        }
        assert_eq!(G.len(), 1);
        assert_eq!(b.len(), 1);

        transcript.append_point(b"S", &proof.S);
        let x_star = transcript.challenge_scalar(b"x_star");
        let S = proof.S.decompress().expect("a valid point");

        // The proof of knowledge of a_0 and r for the folded commitment
        // C = a_0 * (G_0 + b_0 * F) + r * B.
        S + C * x_star == (G[0] + F * b[0]) * proof.a + B * proof.r
    }

    #[test]
    fn verification_agrees_with_folding() {
        for n in [1, 2, 4, 8, 16] {
            let instance = Instance::deterministic(n);
            assert!(verify_by_folding(&instance, &instance.proof));

            // And they agree on proofs that are wrong.
            let mut wrong = instance.proof.clone();
            wrong.a += Scalar::ONE;
            assert!(!verify_by_folding(&instance, &wrong));
            assert_eq!(instance.verify(&wrong), Err(ProofError::VerificationError));

            let mut wrong = instance.proof.clone();
            wrong.r += Scalar::ONE;
            assert!(!verify_by_folding(&instance, &wrong));
            assert_eq!(instance.verify(&wrong), Err(ProofError::VerificationError));
        }
    }

    #[test]
    fn verification_scalars_have_the_documented_structure() {
        let n = 8;
        let instance = Instance::deterministic(n);
        let proof = &instance.proof;

        // The transcript is not prepared the way `verify` does it: any
        // state will do for comparing the scalars with each other.
        let mut transcript = Transcript::new(b"linearprooftest");
        let (x, x_inv, b_0) = proof
            .verification_scalars(n, &mut transcript, instance.b.clone())
            .unwrap();
        assert_eq!(x.len(), 3);
        assert_eq!(x_inv.len(), 3);
        for j in 0..3 {
            assert_eq!(x[j] * x_inv[j], Scalar::ONE);
        }

        // s_i is the product of the challenges whose bit is set in i.
        // The challenge of the first round goes with the highest bit.
        let s = proof.subset_product(n, x.clone());
        assert_eq!(s.len(), n);
        for (i, s_i) in s.iter().enumerate() {
            let mut expected = Scalar::ONE;
            for (j, x_j) in x.iter().enumerate() {
                if (i >> (2 - j)) & 1 == 1 {
                    expected *= x_j;
                }
            }
            assert_eq!(*s_i, expected);
        }

        // b_0 is the public vector folded with the same weights.
        assert_eq!(b_0, inner_product(&s, &instance.b));
    }

    #[test]
    fn serialized_proof_has_the_documented_size_and_layout() {
        for n in [1, 2, 4, 64] {
            let instance = Instance::deterministic(n);
            let proof = &instance.proof;
            let k = lg(n);

            let bytes = proof.to_bytes();
            assert_eq!(bytes.len(), 56 * (2 * k + 3));
            assert_eq!(proof.serialized_size(), bytes.len());
            assert_eq!(proof.to_bytes_iter().collect::<Vec<u8>>(), bytes);

            for j in 0..k {
                assert_eq!(&bytes[112 * j..112 * j + 56], proof.L_vec[j].as_bytes());
                assert_eq!(
                    &bytes[112 * j + 56..112 * j + 112],
                    proof.R_vec[j].as_bytes()
                );
            }
            assert_eq!(&bytes[112 * k..112 * k + 56], proof.S.as_bytes());
            assert_eq!(&bytes[112 * k + 56..112 * k + 112], proof.a.as_bytes());
            assert_eq!(&bytes[112 * k + 112..], proof.r.as_bytes());

            // Parsing gives back the same proof.
            let parsed = LinearProof::from_bytes(&bytes).unwrap();
            assert_eq!(parsed.L_vec, proof.L_vec);
            assert_eq!(parsed.R_vec, proof.R_vec);
            assert_eq!(parsed.S, proof.S);
            assert_eq!(parsed.a, proof.a);
            assert_eq!(parsed.r, proof.r);
            assert_eq!(parsed.to_bytes(), bytes);
            assert_eq!(instance.verify(&parsed), Ok(()));
        }
    }

    #[test]
    fn from_bytes_rejects_wrong_lengths() {
        let instance = Instance::deterministic(4);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 7 * 56);

        // Every length but those of 3, 5 and 7 elements.
        for len in 0..bytes.len() {
            let result = LinearProof::from_bytes(&bytes[bytes.len() - len..]);
            if len == 3 * 56 || len == 5 * 56 {
                assert!(result.is_ok(), "length {}", len);
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    ProofError::FormatError,
                    "length {}",
                    len
                );
            }
        }

        // The sizes a proof over Ristretto would have.
        assert!(LinearProof::from_bytes(&[0u8; 3 * 32]).is_err());
        assert!(LinearProof::from_bytes(&[0u8; 7 * 32]).is_err());

        let mut longer = bytes.clone();
        longer.push(0);
        assert!(LinearProof::from_bytes(&longer).is_err());
        longer.extend_from_slice(&[0u8; 55]);
        assert!(LinearProof::from_bytes(&longer).is_err());
    }

    #[test]
    fn from_bytes_rejects_proofs_with_32_rounds_or_more() {
        // Zero scalars are canonical and points are not looked at, so
        // only the size decides.
        let rounds_31 = vec![0u8; (2 * 31 + 3) * 56];
        let proof = LinearProof::from_bytes(&rounds_31).unwrap();
        assert_eq!(proof.L_vec.len(), 31);

        let rounds_32 = vec![0u8; (2 * 32 + 3) * 56];
        assert_eq!(
            LinearProof::from_bytes(&rounds_32).unwrap_err(),
            ProofError::FormatError
        );
        let rounds_40 = vec![0u8; (2 * 40 + 3) * 56];
        assert_eq!(
            LinearProof::from_bytes(&rounds_40).unwrap_err(),
            ProofError::FormatError
        );
    }

    #[test]
    fn from_bytes_rejects_non_canonical_scalars() {
        let instance = Instance::deterministic(2);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 5 * 56);

        // The largest canonical scalar, the order (which is the smallest
        // value that is not canonical), and the largest 448-bit value.
        let order_minus_one = (-Scalar::ONE).to_bytes();
        let order = BASEPOINT_ORDER;
        let all_ones = [0xffu8; 56];

        for offset in [3 * 56, 4 * 56] {
            let mut accepted = bytes.clone();
            accepted[offset..offset + 56].copy_from_slice(&order_minus_one);
            assert!(LinearProof::from_bytes(&accepted).is_ok());

            for non_canonical in [order, all_ones] {
                let mut rejected = bytes.clone();
                rejected[offset..offset + 56].copy_from_slice(&non_canonical);
                assert_eq!(
                    LinearProof::from_bytes(&rejected).unwrap_err(),
                    ProofError::FormatError
                );
            }

            // A canonical scalar with one of the two top bits set is not
            // canonical any more: the order has 446 bits.
            for bit in [0x40u8, 0x80u8] {
                let mut rejected = bytes.clone();
                rejected[offset + 55] |= bit;
                assert_eq!(
                    LinearProof::from_bytes(&rejected).unwrap_err(),
                    ProofError::FormatError
                );
            }
        }
    }

    #[test]
    fn invalid_points_are_rejected_by_verification() {
        let instance = Instance::deterministic(4);
        let bytes = instance.proof.to_bytes();

        // Not an encoding of any group element.
        let invalid = [0xffu8; 56];
        assert!(CompressedDecaf(invalid).decompress().is_none());

        // L_0, R_0, L_1, R_1 and S.
        for element in 0..5 {
            let mut tampered = bytes.clone();
            tampered[56 * element..56 * (element + 1)].copy_from_slice(&invalid);

            // Parsing does not look at the points ...
            let proof = LinearProof::from_bytes(&tampered).unwrap();
            // ... and verification does.
            assert_eq!(instance.verify(&proof), Err(ProofError::VerificationError));
        }

        // The commitment is decoded by verification as well.
        let mut transcript = Transcript::new(b"linearprooftest");
        assert_eq!(
            instance.proof.verify(
                &mut transcript,
                &CompressedDecaf(invalid),
                &instance.G,
                &instance.F,
                &instance.B,
                instance.b.clone(),
            ),
            Err(ProofError::VerificationError)
        );
    }

    #[test]
    fn identity_points_are_rejected_by_verification() {
        let instance = Instance::deterministic(4);
        let bytes = instance.proof.to_bytes();

        // L_0, R_0, L_1, R_1 and S.  An identity among the first four is
        // refused outright; an identity S passes that check and then
        // fails the verification equation.
        for element in 0..5 {
            let mut tampered = bytes.clone();
            tampered[56 * element..56 * (element + 1)].copy_from_slice(&[0u8; 56]);
            let proof = LinearProof::from_bytes(&tampered).unwrap();

            assert_eq!(instance.verify(&proof), Err(ProofError::VerificationError));
        }
    }

    #[test]
    fn verification_rejects_a_different_statement() {
        let instance = Instance::deterministic(8);
        let proof = &instance.proof;
        let Instance { G, F, B, b, C, .. } = &instance;
        let other = DecafPoint::hash_from_bytes::<Shake256>(b"another test point");

        let check = |label: &'static [u8],
                     C: &CompressedDecaf,
                     G: &[DecafPoint],
                     F: &DecafPoint,
                     B: &DecafPoint,
                     b: &[Scalar]| {
            let mut transcript = Transcript::new(label);
            proof.verify(&mut transcript, C, G, F, B, b.to_vec())
        };

        // The statement itself, to see that the closure is not the reason
        // for the rejections below.
        assert_eq!(check(b"linearprooftest", C, G, F, B, b), Ok(()));

        let rejected = Err(ProofError::VerificationError);
        assert_eq!(check(b"another protocol", C, G, F, B, b), rejected);
        assert_eq!(
            check(b"linearprooftest", &other.compress(), G, F, B, b),
            rejected
        );
        assert_eq!(check(b"linearprooftest", C, G, &other, B, b), rejected);
        assert_eq!(check(b"linearprooftest", C, G, F, &other, b), rejected);
        assert_eq!(check(b"linearprooftest", C, G, B, F, b), rejected);

        let mut G_swapped = G.clone();
        G_swapped.swap(0, 1);
        assert_eq!(check(b"linearprooftest", C, &G_swapped, F, B, b), rejected);

        // A public vector with another inner product ...
        let mut b_changed = b.clone();
        b_changed[3] += Scalar::ONE;
        assert_eq!(check(b"linearprooftest", C, G, F, B, &b_changed), rejected);

        // ... and a commitment to another inner product.
        let C_changed = (C.decompress().unwrap() + F).compress();
        assert_eq!(check(b"linearprooftest", &C_changed, G, F, B, b), rejected);
    }

    #[test]
    fn proof_depends_on_the_state_of_the_transcript() {
        let instance = Instance::deterministic(4);

        // A parent protocol that has put something else in the transcript.
        let mut transcript = Transcript::new(b"linearprooftest");
        transcript.append_message(b"parent", b"data");
        assert_eq!(
            instance.proof.verify(
                &mut transcript,
                &instance.C,
                &instance.G,
                &instance.F,
                &instance.B,
                instance.b.clone(),
            ),
            Err(ProofError::VerificationError)
        );
    }

    #[test]
    fn proofs_of_one_statement_differ() {
        // The proof is randomized: it hides the witness.
        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        let first = Instance::new(4, &mut rng);

        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        let same = Instance::new(4, &mut rng);
        assert_eq!(first.proof.to_bytes(), same.proof.to_bytes());

        // The same witness, and other blinding factors in the proof.
        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        let n = 4;
        let a: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let b: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let r = Scalar::random(&mut rng);
        assert_eq!(b, first.b);

        let mut other_rng = ChaCha20Rng::from_seed([2u8; 32]);
        let mut transcript = Transcript::new(b"linearprooftest");
        let other = LinearProof::create(
            &mut transcript,
            &mut other_rng,
            &first.C,
            r,
            a,
            b,
            first.G.clone(),
            &first.F,
            &first.B,
        )
        .unwrap();

        assert_eq!(first.verify(&other), Ok(()));
        assert_ne!(first.proof.to_bytes(), other.to_bytes());
    }

    /// Flips every bit of a serialized proof in turn.  Whatever still
    /// parses must not verify.
    #[test]
    fn every_flipped_bit_is_rejected() {
        let instance = Instance::deterministic(4);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 7 * 56);

        let mut parsed = 0;
        for position in 0..8 * bytes.len() {
            let mut tampered = bytes.clone();
            tampered[position / 8] ^= 1 << (position % 8);

            match LinearProof::from_bytes(&tampered) {
                Err(error) => {
                    // Only a scalar can make parsing fail.
                    assert_eq!(error, ProofError::FormatError);
                    assert!(position / 8 >= 5 * 56, "bit {}", position);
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
        assert!(parsed >= 8 * 5 * 56);
    }

    /// Whether a multiplication runs in constant time does not show in
    /// its result, so this test reads the source of `create` instead.
    /// The points `L` and `R` are sums over the witness and the blinding
    /// factors and take the two constant-time multiscalar
    /// multiplications.  The one variable-time multiplication left folds
    /// the generators with a challenge, both public.
    #[test]
    fn create_multiplies_its_secrets_in_constant_time() {
        let source = include_str!("linear_proof.rs");
        let start = source.find("pub fn create<").unwrap();
        let end = source.find("pub fn verify(").unwrap();
        let create = &source[start..end];

        assert_eq!(create.matches("DecafPoint::multiscalar_mul(").count(), 2);
        assert_eq!(create.matches("vartime_multiscalar_mul").count(), 1);
        assert!(create.contains(
            "DecafPoint::vartime_multiscalar_mul(&[Scalar::ONE, x_j], &[G_lo[i], G_hi[i]])"
        ));
    }

    /// Prints the proof that `proof_has_not_changed` holds.  Run
    ///
    /// ```text
    /// cargo test -p bulletproofs print_golden_linear_proof -- --ignored --nocapture
    /// ```
    ///
    /// and paste the output over `GOLDEN_PROOF`.
    #[test]
    #[ignore]
    fn print_golden_linear_proof() {
        let hex = hex::encode(Instance::deterministic(4).proof.to_bytes());
        for line in hex.as_bytes().chunks(112) {
            println!("        \"{}\",", core::str::from_utf8(line).unwrap());
        }
    }

    // The proof of `Instance::deterministic(4)`: L_0, R_0, L_1, R_1, S, a,
    // r, one 56-byte element per line.  Generated by
    // `print_golden_linear_proof`; never edited by hand.
    const GOLDEN_PROOF: &[&str] = &[
        "08019bd044f12f5a7fb1dba0136671f8ab0449a298483fe7b03f3d284efb9ca4e43f4338d021f064c0e34fcd550934608f841773e883c09c",
        "260e3425e84b04dfbed5f763afd4af1b1e7d086d0c287abc1dcba44ad944c5f70db973fd08b297d4989de688f0f8fa0bf649266e8f6e4954",
        "204e03299950d331480d163b53271a9f5a9424f9bd8bbd87033b26eaf0b6bf87a2846f1757ccf58b482f84dcb487f151d8ec9716890f679b",
        "e28754c51538a0a62e3fee53f56e885869af5bc62f946aec89469247a0e229a40e820538a3a423cd13fe743097c1ace661bf129c49e2f1ff",
        "da57b6ba37ce0359c25b9dab2fe45e47ad6170047a238be93f0a83055be8ae53ce982994d0a3e5694f649acca69a571fc5efef353db3905a",
        "be05bd1cbfacf33cedc6fc8e5009295bb6a4b43610d0a525ff643f1bc7144dd934fe2962bb0f2cbba35e1727a5bd846072b47b0b98d20716",
        "ac6cc0e494386af967c5fc75986eea8e74eb9759e02318304c3a2e4e1ecd10d61d13e857df1f940adcb3aeb46a65a69e038d24aadd9c492c",
    ];

    /// With a fixed source of randomness creating a proof is
    /// deterministic, so any change to the bytes is a change to the
    /// protocol: to the generators, the transcript labels, the order of
    /// the messages, the derivation of the challenges or the order in
    /// which the blinding factors are drawn.
    #[test]
    fn proof_has_not_changed() {
        let instance = Instance::deterministic(4);
        assert_eq!(
            hex::encode(instance.proof.to_bytes()),
            GOLDEN_PROOF.concat()
        );

        let proof = LinearProof::from_bytes(&hex::decode(GOLDEN_PROOF.concat()).unwrap()).unwrap();
        assert_eq!(instance.verify(&proof), Ok(()));
    }
}
