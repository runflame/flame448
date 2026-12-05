#![allow(non_snake_case)]
#![doc = include_str!("../docs/inner-product-protocol.md")]

extern crate alloc;

use alloc::borrow::Borrow;
use alloc::vec::Vec;

use core::iter;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::VartimeMultiscalarMul;
use merlin::Transcript;

use crate::errors::ProofError;
use crate::transcript::TranscriptProtocol;

/// The size in bytes of an encoded scalar and of an encoded group element.
const ELEMENT_SIZE: usize = 56;

/// A proof that the prover knows two vectors of scalars whose commitment
/// and whose inner product are the ones the verifier holds.
///
/// For vectors of length \\(n = 2^k\\) it consists of \\(k\\) pairs of
/// group elements and two scalars.
#[derive(Clone, Debug)]
pub struct InnerProductProof {
    /// The elements \\(L\_k, \ldots, L\_1\\), in the order of the rounds.
    pub(crate) L_vec: Vec<CompressedDecaf>,
    /// The elements \\(R\_k, \ldots, R\_1\\), in the order of the rounds.
    pub(crate) R_vec: Vec<CompressedDecaf>,
    /// What is left of \\(\mathbf{a}\\) after the last round.
    pub(crate) a: Scalar,
    /// What is left of \\(\mathbf{b}\\) after the last round.
    pub(crate) b: Scalar,
}

impl InnerProductProof {
    /// Creates a proof for the vectors `a_vec` and `b_vec`.
    ///
    /// The proof is created with respect to the bases \\(G\'\\), \\(H\'\\),
    /// where \\(G\'\_i = G\_i \cdot \texttt{G\\_factors}\_i\\) and
    /// \\(H\'\_i = H\_i \cdot \texttt{H\\_factors}\_i\\).
    ///
    /// The `transcript` is the one of the parent protocol, in the state
    /// that protocol has brought it to, so that the challenges depend on
    /// everything that came before.
    ///
    /// All six vectors must have the same length, and that length must be
    /// a power of 2.  The function panics otherwise.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        transcript: &mut Transcript,
        Q: &DecafPoint,
        G_factors: &[Scalar],
        H_factors: &[Scalar],
        mut G_vec: Vec<DecafPoint>,
        mut H_vec: Vec<DecafPoint>,
        mut a_vec: Vec<Scalar>,
        mut b_vec: Vec<Scalar>,
    ) -> InnerProductProof {
        let mut n = G_vec.len();

        // All of the input vectors must have the same length ...
        assert_eq!(H_vec.len(), n);
        assert_eq!(a_vec.len(), n);
        assert_eq!(b_vec.len(), n);
        assert_eq!(G_factors.len(), n);
        assert_eq!(H_factors.len(), n);

        // ... and that length must be a power of two.
        assert!(n.is_power_of_two());

        transcript.innerproduct_domain_sep(n as u64);

        let lg_n = n.trailing_zeros() as usize;
        let mut L_vec = Vec::with_capacity(lg_n);
        let mut R_vec = Vec::with_capacity(lg_n);

        // Every round folds the high half of each vector into its low
        // half, in place.  These slices follow the part still in use.
        let mut G = &mut G_vec[..];
        let mut H = &mut H_vec[..];
        let mut a = &mut a_vec[..];
        let mut b = &mut b_vec[..];

        // The first round works on the bases G_i * G_factors_i and
        // H_i * H_factors_i without ever computing them: the factors are
        // moved into the scalars of the multiscalar multiplications.
        if n != 1 {
            n /= 2;
            let (a_lo, a_hi) = a.split_at_mut(n);
            let (b_lo, b_hi) = b.split_at_mut(n);
            let (G_lo, G_hi) = G.split_at_mut(n);
            let (H_lo, H_hi) = H.split_at_mut(n);
            let (G_factors_lo, G_factors_hi) = G_factors.split_at(n);
            let (H_factors_lo, H_factors_hi) = H_factors.split_at(n);

            let c_L = inner_product(a_lo, b_hi);
            let c_R = inner_product(a_hi, b_lo);

            let L = DecafPoint::vartime_multiscalar_mul(
                a_lo.iter()
                    .zip(G_factors_hi)
                    .map(|(a_i, g_i)| a_i * g_i)
                    .chain(b_hi.iter().zip(H_factors_lo).map(|(b_i, h_i)| b_i * h_i))
                    .chain(iter::once(c_L)),
                G_hi.iter().chain(H_lo.iter()).chain(iter::once(Q)),
            )
            .compress();

            let R = DecafPoint::vartime_multiscalar_mul(
                a_hi.iter()
                    .zip(G_factors_lo)
                    .map(|(a_i, g_i)| a_i * g_i)
                    .chain(b_lo.iter().zip(H_factors_hi).map(|(b_i, h_i)| b_i * h_i))
                    .chain(iter::once(c_R)),
                G_lo.iter().chain(H_hi.iter()).chain(iter::once(Q)),
            )
            .compress();

            L_vec.push(L);
            R_vec.push(R);

            transcript.append_point(b"L", &L);
            transcript.append_point(b"R", &R);

            let u = transcript.challenge_scalar(b"u");
            let u_inv = u.invert();

            for i in 0..n {
                a_lo[i] = a_lo[i] * u + u_inv * a_hi[i];
                b_lo[i] = b_lo[i] * u_inv + u * b_hi[i];
                G_lo[i] = DecafPoint::vartime_multiscalar_mul(
                    &[u_inv * G_factors_lo[i], u * G_factors_hi[i]],
                    &[G_lo[i], G_hi[i]],
                );
                H_lo[i] = DecafPoint::vartime_multiscalar_mul(
                    &[u * H_factors_lo[i], u_inv * H_factors_hi[i]],
                    &[H_lo[i], H_hi[i]],
                );
            }

            a = a_lo;
            b = b_lo;
            G = G_lo;
            H = H_lo;
        }

        // From the second round on the bases are plain points.
        while n != 1 {
            n /= 2;
            let (a_lo, a_hi) = a.split_at_mut(n);
            let (b_lo, b_hi) = b.split_at_mut(n);
            let (G_lo, G_hi) = G.split_at_mut(n);
            let (H_lo, H_hi) = H.split_at_mut(n);

            let c_L = inner_product(a_lo, b_hi);
            let c_R = inner_product(a_hi, b_lo);

            let L = DecafPoint::vartime_multiscalar_mul(
                a_lo.iter().chain(b_hi.iter()).chain(iter::once(&c_L)),
                G_hi.iter().chain(H_lo.iter()).chain(iter::once(Q)),
            )
            .compress();

            let R = DecafPoint::vartime_multiscalar_mul(
                a_hi.iter().chain(b_lo.iter()).chain(iter::once(&c_R)),
                G_lo.iter().chain(H_hi.iter()).chain(iter::once(Q)),
            )
            .compress();

            L_vec.push(L);
            R_vec.push(R);

            transcript.append_point(b"L", &L);
            transcript.append_point(b"R", &R);

            let u = transcript.challenge_scalar(b"u");
            let u_inv = u.invert();

            for i in 0..n {
                a_lo[i] = a_lo[i] * u + u_inv * a_hi[i];
                b_lo[i] = b_lo[i] * u_inv + u * b_hi[i];
                G_lo[i] = DecafPoint::vartime_multiscalar_mul(&[u_inv, u], &[G_lo[i], G_hi[i]]);
                H_lo[i] = DecafPoint::vartime_multiscalar_mul(&[u, u_inv], &[H_lo[i], H_hi[i]]);
            }

            a = a_lo;
            b = b_lo;
            G = G_lo;
            H = H_lo;
        }

        InnerProductProof {
            L_vec,
            R_vec,
            a: a[0],
            b: b[0],
        }
    }

    /// Returns the scalars with which a parent protocol folds the check
    /// of this proof into its own multiscalar multiplication: the three
    /// vectors \\([u\_{i}^{2}]\\), \\([u\_{i}^{-2}]\\) and \\([s\_{i}]\\) of the
    /// [verification equation](self#verification-equation).
    ///
    /// The first two vectors are in the order of the rounds, the same
    /// order in which the proof stores its \\(L\\) and \\(R\\) elements.
    ///
    /// The verifier must provide the input length \\(n\\) explicitly, so
    /// that the size of the allocation is decided by the verifier and not
    /// by the proof.
    #[allow(clippy::type_complexity)]
    pub(crate) fn verification_scalars(
        &self,
        n: usize,
        transcript: &mut Transcript,
    ) -> Result<(Vec<Scalar>, Vec<Scalar>, Vec<Scalar>), ProofError> {
        let lg_n = self.L_vec.len();
        if lg_n >= 32 {
            // Vectors of 4 billion entries are out of reach anyway, and
            // the bound keeps 1 << lg_n from overflowing.
            return Err(ProofError::VerificationError);
        }
        if n != (1 << lg_n) {
            return Err(ProofError::VerificationError);
        }

        transcript.innerproduct_domain_sep(n as u64);

        // 1. Recompute u_k,...,u_1 based on the proof transcript

        let mut challenges = Vec::with_capacity(lg_n);
        for (L, R) in self.L_vec.iter().zip(self.R_vec.iter()) {
            transcript.validate_and_append_point(b"L", L)?;
            transcript.validate_and_append_point(b"R", R)?;
            challenges.push(transcript.challenge_scalar(b"u"));
        }

        // 2. Compute 1/(u_k...u_1) and 1/u_k, ..., 1/u_1

        let mut challenges_inv = challenges.clone();
        let allinv = Scalar::batch_invert(&mut challenges_inv);

        // 3. Compute u_i^2 and (1/u_i)^2

        for (u, u_inv) in challenges.iter_mut().zip(challenges_inv.iter_mut()) {
            *u = *u * *u;
            *u_inv = *u_inv * *u_inv;
        }
        let challenges_sq = challenges;
        let challenges_inv_sq = challenges_inv;

        // 4. Compute s values inductively.
        //
        // s_0 is the product of all the inverses.  Setting the highest
        // bit of an index, bit lg_i, turns the exponent of one challenge
        // from -1 to +1, that is, multiplies by its square.

        let mut s = Vec::with_capacity(n);
        s.push(allinv);
        for i in 1..n {
            let lg_i = i.ilog2() as usize;
            let k = 1 << lg_i;
            // The challenges are stored in "creation order" as [u_k,...,u_1],
            // so u_{lg(i)+1} is indexed by (lg_n-1) - lg_i
            let u_lg_i_sq = challenges_sq[(lg_n - 1) - lg_i];
            s.push(s[i - k] * u_lg_i_sq);
        }

        Ok((challenges_sq, challenges_inv_sq, s))
    }

    /// Checks the proof on its own, with one multiscalar multiplication.
    ///
    /// This exists for testing that proofs are created correctly.  A
    /// parent protocol does not call it: it takes the scalars from
    /// `verification_scalars` and merges this check with its own checks
    /// into a single multiscalar multiplication.
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub fn verify<IG, IH>(
        &self,
        n: usize,
        transcript: &mut Transcript,
        G_factors: IG,
        H_factors: IH,
        P: &DecafPoint,
        Q: &DecafPoint,
        G: &[DecafPoint],
        H: &[DecafPoint],
    ) -> Result<(), ProofError>
    where
        IG: IntoIterator,
        IG::Item: Borrow<Scalar>,
        IH: IntoIterator,
        IH::Item: Borrow<Scalar>,
    {
        let (u_sq, u_inv_sq, s) = self.verification_scalars(n, transcript)?;

        let g_times_a_times_s = G_factors
            .into_iter()
            .zip(s.iter())
            .map(|(g_i, s_i)| (self.a * s_i) * g_i.borrow())
            .take(G.len());

        // 1/s[i] is s[!i], and !i runs from n-1 to 0 as i runs from 0 to n-1
        let inv_s = s.iter().rev();

        let h_times_b_div_s = H_factors
            .into_iter()
            .zip(inv_s)
            .map(|(h_i, s_i_inv)| (self.b * s_i_inv) * h_i.borrow());

        let neg_u_sq = u_sq.iter().map(|ui| -ui);
        let neg_u_inv_sq = u_inv_sq.iter().map(|ui| -ui);

        let Ls = self
            .L_vec
            .iter()
            .map(|p| p.decompress().ok_or(ProofError::VerificationError))
            .collect::<Result<Vec<_>, _>>()?;

        let Rs = self
            .R_vec
            .iter()
            .map(|p| p.decompress().ok_or(ProofError::VerificationError))
            .collect::<Result<Vec<_>, _>>()?;

        let expect_P = DecafPoint::vartime_multiscalar_mul(
            iter::once(self.a * self.b)
                .chain(g_times_a_times_s)
                .chain(h_times_b_div_s)
                .chain(neg_u_sq)
                .chain(neg_u_inv_sq),
            iter::once(Q)
                .chain(G.iter())
                .chain(H.iter())
                .chain(Ls.iter())
                .chain(Rs.iter()),
        );

        if expect_P == *P {
            Ok(())
        } else {
            Err(ProofError::VerificationError)
        }
    }

    /// Returns the number of bytes that `to_bytes` produces.
    ///
    /// A proof for vectors of length `n` has
    /// \\(56 \cdot (2\lg n+2)\\) bytes.
    pub fn serialized_size(&self) -> usize {
        (self.L_vec.len() * 2 + 2) * ELEMENT_SIZE
    }

    /// Serializes the proof as \\(2k+2\\) elements of 56 bytes each,
    /// where \\(k = \lg n\\) is the number of rounds:
    /// * \\(k\\) pairs of compressed decaf448 points \\(L\_k, R\_k, \dots, L\_1, R\_1\\), in the order of the rounds,
    /// * two scalars \\(a, b\\).
    #[allow(dead_code)]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.serialized_size());
        for (l, r) in self.L_vec.iter().zip(self.R_vec.iter()) {
            buf.extend_from_slice(l.as_bytes());
            buf.extend_from_slice(r.as_bytes());
        }
        buf.extend_from_slice(self.a.as_bytes());
        buf.extend_from_slice(self.b.as_bytes());
        buf
    }

    /// Returns an iterator over the bytes of the serialized proof, the
    /// same bytes in the same order as `to_bytes` produces, without
    /// allocating.
    #[inline]
    pub(crate) fn to_bytes_iter(&self) -> impl Iterator<Item = u8> + '_ {
        self.L_vec
            .iter()
            .zip(self.R_vec.iter())
            .flat_map(|(l, r)| l.as_bytes().iter().chain(r.as_bytes()))
            .chain(self.a.as_bytes())
            .chain(self.b.as_bytes())
            .copied()
    }

    /// Reads a proof from the bytes that `to_bytes` produces.
    /// The result is [`ProofError::FormatError`] if
    /// * the slice does not consist of \\(2k+2\\) elements of 56 bytes,
    /// * \\(k\\) is 32 or more (the proof is too big), or
    /// * one of the two scalars is not canonical, that is, not below the order of the decaf448 group.
    ///
    /// The \\(2k\\) points are stored as they come and are not decoded
    /// here.  Verification decodes them and fails if one of them is not a
    /// valid compressed decaf448 point.
    pub fn from_bytes(slice: &[u8]) -> Result<InnerProductProof, ProofError> {
        let b = slice.len();
        if !b.is_multiple_of(ELEMENT_SIZE) {
            return Err(ProofError::FormatError);
        }
        let num_elements = b / ELEMENT_SIZE;
        if num_elements < 2 {
            return Err(ProofError::FormatError);
        }
        if !(num_elements - 2).is_multiple_of(2) {
            return Err(ProofError::FormatError);
        }
        let lg_n = (num_elements - 2) / 2;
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
        let a = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56(&slice[pos..])))
            .ok_or(ProofError::FormatError)?;
        let b = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56(
            &slice[pos + ELEMENT_SIZE..],
        )))
        .ok_or(ProofError::FormatError)?;

        Ok(InnerProductProof { L_vec, R_vec, a, b })
    }
}

/// Returns the inner product of two vectors of the same length,
/// \\[
///    {\langle {\mathbf{a}}, {\mathbf{b}} \rangle} = \sum\_{i=0}^{n-1} a\_i \cdot b\_i.
/// \\]
/// Panics if \\(\mathbf{a}\\) and \\(\mathbf{b}\\) differ in length.
pub fn inner_product(a: &[Scalar], b: &[Scalar]) -> Scalar {
    if a.len() != b.len() {
        panic!("inner_product(a,b): lengths of vectors do not match");
    }
    let mut out = Scalar::ZERO;
    for (a_i, b_i) in a.iter().zip(b.iter()) {
        out += a_i * b_i;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::generators::BulletproofGens;
    use crate::util;
    use decaf448::constants::BASEPOINT_ORDER;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{CryptoRng, RngCore, SeedableRng};
    use sha3::Shake256;

    /// A statement, as a parent protocol would hand it to the verifier,
    /// and a proof of it.
    struct Instance {
        n: usize,
        G: Vec<DecafPoint>,
        H: Vec<DecafPoint>,
        G_factors: Vec<Scalar>,
        H_factors: Vec<Scalar>,
        P: DecafPoint,
        Q: DecafPoint,
        proof: InnerProductProof,
    }

    impl Instance {
        /// Commits to random vectors `a` and `b` of the length of the
        /// factors and proves their inner product.
        fn new<R: RngCore + CryptoRng>(
            G_factors: Vec<Scalar>,
            H_factors: Vec<Scalar>,
            rng: &mut R,
        ) -> Instance {
            let n = G_factors.len();

            let bp_gens = BulletproofGens::new(n, 1);
            let G: Vec<DecafPoint> = bp_gens.share(0).G(n).cloned().collect();
            let H: Vec<DecafPoint> = bp_gens.share(0).H(n).cloned().collect();

            // Q would be determined upstream in the protocol, so we pick a random one.
            let Q = DecafPoint::hash_from_bytes::<Shake256>(b"test point");

            // a and b are the vectors for which we want to prove c = <a,b>
            let a: Vec<_> = (0..n).map(|_| Scalar::random(rng)).collect();
            let b: Vec<_> = (0..n).map(|_| Scalar::random(rng)).collect();
            let c = inner_product(&a, &b);

            // P would be determined upstream, but we need a correct P to check the proof.
            //
            // To generate P = <a,G'> + <b,H'> + <a,b> Q, compute
            //             P = <a',G> + <b',H> + <a,b> Q,
            // where a' = a \circ G_factors and b' = b \circ H_factors
            let a_prime = a.iter().zip(G_factors.iter()).map(|(a_i, g_i)| a_i * g_i);
            let b_prime = b.iter().zip(H_factors.iter()).map(|(b_i, h_i)| b_i * h_i);

            let P = DecafPoint::vartime_multiscalar_mul(
                a_prime.chain(b_prime).chain(iter::once(c)),
                G.iter().chain(H.iter()).chain(iter::once(&Q)),
            );

            let mut prover = Transcript::new(b"innerproducttest");
            let proof = InnerProductProof::create(
                &mut prover,
                &Q,
                &G_factors,
                &H_factors,
                G.clone(),
                H.clone(),
                a,
                b,
            );

            Instance {
                n,
                G,
                H,
                G_factors,
                H_factors,
                P,
                Q,
                proof,
            }
        }

        /// The instance the tests of the original crate use: no factors
        /// on `G`, and the powers of a random challenge on `H`.
        fn with_powers_on_H<R: RngCore + CryptoRng>(n: usize, rng: &mut R) -> Instance {
            let G_factors: Vec<Scalar> = iter::repeat_n(Scalar::ONE, n).collect();

            // y_inv is (the inverse of) a random challenge
            let y_inv = Scalar::random(rng);
            let H_factors: Vec<Scalar> = util::exp_iter(y_inv).take(n).collect();

            Instance::new(G_factors, H_factors, rng)
        }

        /// A fixed instance with factors on both sides.
        fn deterministic(n: usize) -> Instance {
            let mut rng = ChaCha20Rng::from_seed([n as u8; 32]);
            let G_factors: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
            let H_factors: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
            Instance::new(G_factors, H_factors, &mut rng)
        }

        /// Verifies `proof` against the statement of this instance.
        fn verify(&self, proof: &InnerProductProof) -> Result<(), ProofError> {
            let mut verifier = Transcript::new(b"innerproducttest");
            proof.verify(
                self.n,
                &mut verifier,
                self.G_factors.iter(),
                self.H_factors.iter(),
                &self.P,
                &self.Q,
                &self.G,
                &self.H,
            )
        }
    }

    fn lg(n: usize) -> usize {
        assert!(n.is_power_of_two());
        n.trailing_zeros() as usize
    }

    fn test_helper_create(n: usize) {
        let mut rng = rand::thread_rng();
        let instance = Instance::with_powers_on_H(n, &mut rng);
        let proof = &instance.proof;

        // The factors are given to the verifier as iterators, the way
        // the parent protocols do it.
        let y_inv = if n > 1 {
            instance.H_factors[1]
        } else {
            Scalar::ONE
        };
        let mut verifier = Transcript::new(b"innerproducttest");
        assert!(proof
            .verify(
                n,
                &mut verifier,
                iter::repeat_n(Scalar::ONE, n),
                util::exp_iter(y_inv).take(n),
                &instance.P,
                &instance.Q,
                &instance.G,
                &instance.H
            )
            .is_ok());

        let proof = InnerProductProof::from_bytes(proof.to_bytes().as_slice()).unwrap();
        assert!(instance.verify(&proof).is_ok());
    }

    #[test]
    fn make_ipp_1() {
        test_helper_create(1);
    }

    #[test]
    fn make_ipp_2() {
        test_helper_create(2);
    }

    #[test]
    fn make_ipp_4() {
        test_helper_create(4);
    }

    #[test]
    fn make_ipp_32() {
        test_helper_create(32);
    }

    #[test]
    fn make_ipp_64() {
        test_helper_create(64);
    }

    #[test]
    fn make_ipp_with_factors_on_both_sides() {
        for n in [1, 2, 4, 8, 16] {
            let instance = Instance::deterministic(n);
            assert_eq!(instance.proof.L_vec.len(), lg(n));
            assert_eq!(instance.proof.R_vec.len(), lg(n));
            assert_eq!(instance.verify(&instance.proof), Ok(()));
        }
    }

    #[test]
    fn test_inner_product() {
        let a = vec![
            Scalar::from(1u64),
            Scalar::from(2u64),
            Scalar::from(3u64),
            Scalar::from(4u64),
        ];
        let b = vec![
            Scalar::from(2u64),
            Scalar::from(3u64),
            Scalar::from(4u64),
            Scalar::from(5u64),
        ];
        assert_eq!(Scalar::from(40u64), inner_product(&a, &b));
        assert_eq!(Scalar::ZERO, inner_product(&[], &[]));
    }

    #[test]
    #[should_panic(expected = "lengths of vectors do not match")]
    fn inner_product_panics_on_different_lengths() {
        inner_product(&[Scalar::ONE, Scalar::ONE], &[Scalar::ONE]);
    }

    #[test]
    #[should_panic]
    fn create_panics_on_a_length_that_is_not_a_power_of_two() {
        let n = 3;
        let bp_gens = BulletproofGens::new(n, 1);
        let G: Vec<DecafPoint> = bp_gens.share(0).G(n).cloned().collect();
        let H: Vec<DecafPoint> = bp_gens.share(0).H(n).cloned().collect();
        let ones = vec![Scalar::ONE; n];
        let mut transcript = Transcript::new(b"innerproducttest");
        InnerProductProof::create(
            &mut transcript,
            &G[0].clone(),
            &ones,
            &ones,
            G,
            H,
            ones.clone(),
            ones.clone(),
        );
    }

    /// The verifier of the protocol notes, taken literally: it folds the
    /// bases round by round as the prover does, and checks the final
    /// equation with the one remaining pair of bases.
    fn verify_by_folding(instance: &Instance, proof: &InnerProductProof) -> bool {
        let mut transcript = Transcript::new(b"innerproducttest");
        transcript.innerproduct_domain_sep(instance.n as u64);

        let mut G: Vec<DecafPoint> = instance
            .G
            .iter()
            .zip(instance.G_factors.iter())
            .map(|(G_i, g_i)| G_i * g_i)
            .collect();
        let mut H: Vec<DecafPoint> = instance
            .H
            .iter()
            .zip(instance.H_factors.iter())
            .map(|(H_i, h_i)| H_i * h_i)
            .collect();
        let mut P = instance.P;

        for (L, R) in proof.L_vec.iter().zip(proof.R_vec.iter()) {
            transcript.append_point(b"L", L);
            transcript.append_point(b"R", R);
            let u = transcript.challenge_scalar(b"u");
            let u_inv = u.invert();

            let half = G.len() / 2;
            G = (0..half).map(|i| G[i] * u_inv + G[half + i] * u).collect();
            H = (0..half).map(|i| H[i] * u + H[half + i] * u_inv).collect();

            let L = L.decompress().expect("a valid point");
            let R = R.decompress().expect("a valid point");
            P += L * (u * u) + R * (u_inv * u_inv);
        }
        assert_eq!(G.len(), 1);
        assert_eq!(H.len(), 1);

        P == G[0] * proof.a + H[0] * proof.b + instance.Q * (proof.a * proof.b)
    }

    #[test]
    fn verification_agrees_with_folding_the_bases() {
        for n in [1, 2, 4, 8, 16] {
            let instance = Instance::deterministic(n);
            assert!(verify_by_folding(&instance, &instance.proof));

            // And they agree on a proof that is wrong.
            let mut wrong = instance.proof.clone();
            wrong.a += Scalar::ONE;
            assert!(!verify_by_folding(&instance, &wrong));
            assert_eq!(instance.verify(&wrong), Err(ProofError::VerificationError));
        }
    }

    #[test]
    fn verification_scalars_have_the_documented_structure() {
        let n = 8;
        let instance = Instance::deterministic(n);

        let mut transcript = Transcript::new(b"innerproducttest");
        let (u_sq, u_inv_sq, s) = instance
            .proof
            .verification_scalars(n, &mut transcript)
            .unwrap();
        assert_eq!(u_sq.len(), 3);
        assert_eq!(u_inv_sq.len(), 3);
        assert_eq!(s.len(), n);

        // The challenges, as the transcript gives them.
        let mut transcript = Transcript::new(b"innerproducttest");
        transcript.innerproduct_domain_sep(n as u64);
        let mut u = Vec::new();
        for (L, R) in instance.proof.L_vec.iter().zip(instance.proof.R_vec.iter()) {
            transcript.append_point(b"L", L);
            transcript.append_point(b"R", R);
            u.push(transcript.challenge_scalar(b"u"));
        }

        for j in 0..3 {
            assert_eq!(u_sq[j], u[j] * u[j]);
            assert_eq!(u_inv_sq[j], (u[j] * u[j]).invert());
        }

        // s_i is the product of the challenges, each to the power +1 or
        // -1.  The challenge of the first round goes with the highest bit
        // of i.
        for (i, s_i) in s.iter().enumerate() {
            let mut expected = Scalar::ONE;
            for (j, u_j) in u.iter().enumerate() {
                let bit = (i >> (2 - j)) & 1;
                expected *= if bit == 1 { *u_j } else { u_j.invert() };
            }
            assert_eq!(*s_i, expected);
            // The inverses are the same vector read backwards.
            assert_eq!(s[n - 1 - i], s_i.invert());
        }
    }

    #[test]
    fn serialized_proof_has_the_documented_size_and_layout() {
        for n in [1, 2, 4, 64] {
            let instance = Instance::deterministic(n);
            let proof = &instance.proof;
            let k = lg(n);

            let bytes = proof.to_bytes();
            assert_eq!(bytes.len(), 56 * (2 * k + 2));
            assert_eq!(proof.serialized_size(), bytes.len());
            assert_eq!(proof.to_bytes_iter().collect::<Vec<u8>>(), bytes);

            for j in 0..k {
                assert_eq!(&bytes[112 * j..112 * j + 56], proof.L_vec[j].as_bytes());
                assert_eq!(
                    &bytes[112 * j + 56..112 * j + 112],
                    proof.R_vec[j].as_bytes()
                );
            }
            assert_eq!(&bytes[112 * k..112 * k + 56], proof.a.as_bytes());
            assert_eq!(&bytes[112 * k + 56..], proof.b.as_bytes());

            // Parsing gives back the same proof.
            let parsed = InnerProductProof::from_bytes(&bytes).unwrap();
            assert_eq!(parsed.L_vec, proof.L_vec);
            assert_eq!(parsed.R_vec, proof.R_vec);
            assert_eq!(parsed.a, proof.a);
            assert_eq!(parsed.b, proof.b);
            assert_eq!(parsed.to_bytes(), bytes);
            assert_eq!(instance.verify(&parsed), Ok(()));
        }
    }

    #[test]
    fn from_bytes_rejects_wrong_lengths() {
        let instance = Instance::deterministic(4);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 6 * 56);

        // Every length but those of 2, 4 and 6 elements.
        for len in 0..bytes.len() {
            let result = InnerProductProof::from_bytes(&bytes[bytes.len() - len..]);
            if len == 2 * 56 || len == 4 * 56 {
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
        assert!(InnerProductProof::from_bytes(&[0u8; 2 * 32]).is_err());
        assert!(InnerProductProof::from_bytes(&[0u8; 6 * 32]).is_err());

        let mut longer = bytes.clone();
        longer.push(0);
        assert!(InnerProductProof::from_bytes(&longer).is_err());
        longer.extend_from_slice(&[0u8; 55]);
        assert!(InnerProductProof::from_bytes(&longer).is_err());
    }

    #[test]
    fn from_bytes_rejects_proofs_with_32_rounds_or_more() {
        // Zero scalars are canonical and points are not looked at, so
        // only the size decides.
        let rounds_31 = vec![0u8; (2 * 31 + 2) * 56];
        let proof = InnerProductProof::from_bytes(&rounds_31).unwrap();
        assert_eq!(proof.L_vec.len(), 31);

        let rounds_32 = vec![0u8; (2 * 32 + 2) * 56];
        assert_eq!(
            InnerProductProof::from_bytes(&rounds_32).unwrap_err(),
            ProofError::FormatError
        );
        let rounds_40 = vec![0u8; (2 * 40 + 2) * 56];
        assert_eq!(
            InnerProductProof::from_bytes(&rounds_40).unwrap_err(),
            ProofError::FormatError
        );
    }

    #[test]
    fn from_bytes_rejects_non_canonical_scalars() {
        let instance = Instance::deterministic(2);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 4 * 56);

        // The largest canonical scalar, the order (which is the smallest
        // value that is not canonical), and the largest 448-bit value.
        let order_minus_one = (-Scalar::ONE).to_bytes();
        let order = BASEPOINT_ORDER;
        let all_ones = [0xffu8; 56];

        for offset in [2 * 56, 3 * 56] {
            let mut accepted = bytes.clone();
            accepted[offset..offset + 56].copy_from_slice(&order_minus_one);
            assert!(InnerProductProof::from_bytes(&accepted).is_ok());

            for non_canonical in [order, all_ones] {
                let mut rejected = bytes.clone();
                rejected[offset..offset + 56].copy_from_slice(&non_canonical);
                assert_eq!(
                    InnerProductProof::from_bytes(&rejected).unwrap_err(),
                    ProofError::FormatError
                );
            }

            // A canonical scalar with one of the two top bits set is not
            // canonical any more: the order has 446 bits.
            for bit in [0x40u8, 0x80u8] {
                let mut rejected = bytes.clone();
                rejected[offset + 55] |= bit;
                assert_eq!(
                    InnerProductProof::from_bytes(&rejected).unwrap_err(),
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

        for element in 0..4 {
            let mut tampered = bytes.clone();
            tampered[56 * element..56 * (element + 1)].copy_from_slice(&invalid);

            // Parsing does not look at the points ...
            let proof = InnerProductProof::from_bytes(&tampered).unwrap();
            // ... and verification does.
            assert_eq!(instance.verify(&proof), Err(ProofError::VerificationError));
        }
    }

    #[test]
    fn identity_points_are_rejected_by_verification() {
        let instance = Instance::deterministic(4);
        let bytes = instance.proof.to_bytes();

        for element in 0..4 {
            let mut tampered = bytes.clone();
            tampered[56 * element..56 * (element + 1)].copy_from_slice(&[0u8; 56]);
            let proof = InnerProductProof::from_bytes(&tampered).unwrap();

            assert_eq!(instance.verify(&proof), Err(ProofError::VerificationError));
            // The scalars are refused as well: the identity never
            // reaches the transcript.
            let mut transcript = Transcript::new(b"innerproducttest");
            assert_eq!(
                proof.verification_scalars(4, &mut transcript).unwrap_err(),
                ProofError::VerificationError
            );
        }
    }

    #[test]
    fn verification_rejects_a_wrong_length() {
        let instance = Instance::deterministic(8);
        let proof = &instance.proof;

        for n in [0, 1, 2, 4, 7, 9, 16, 64] {
            let mut transcript = Transcript::new(b"innerproducttest");
            assert_eq!(
                proof.verification_scalars(n, &mut transcript).unwrap_err(),
                ProofError::VerificationError,
                "n = {}",
                n
            );
        }

        let mut transcript = Transcript::new(b"innerproducttest");
        assert!(proof.verification_scalars(8, &mut transcript).is_ok());
    }

    #[test]
    fn verification_rejects_a_proof_with_32_rounds_or_more() {
        let instance = Instance::deterministic(2);
        let mut proof = instance.proof.clone();
        while proof.L_vec.len() < 32 {
            proof.L_vec.push(instance.proof.L_vec[0]);
            proof.R_vec.push(instance.proof.R_vec[0]);
        }

        // Before any attempt to compute 1 << 32 or to allocate.
        let mut transcript = Transcript::new(b"innerproducttest");
        assert_eq!(
            proof.verification_scalars(0, &mut transcript).unwrap_err(),
            ProofError::VerificationError
        );
    }

    #[test]
    fn verification_rejects_a_different_statement() {
        let instance = Instance::deterministic(8);
        let proof = &instance.proof;
        let n = instance.n;
        let other = DecafPoint::hash_from_bytes::<Shake256>(b"another test point");

        let check = |label: &'static [u8],
                     G_factors: &[Scalar],
                     H_factors: &[Scalar],
                     P: &DecafPoint,
                     Q: &DecafPoint,
                     G: &[DecafPoint],
                     H: &[DecafPoint]| {
            let mut verifier = Transcript::new(label);
            proof.verify(n, &mut verifier, G_factors, H_factors, P, Q, G, H)
        };
        let Instance {
            G_factors: g,
            H_factors: h,
            P,
            Q,
            G,
            H,
            ..
        } = &instance;

        // The statement itself, to see that the closure is not the reason
        // for the rejections below.
        assert_eq!(check(b"innerproducttest", g, h, P, Q, G, H), Ok(()));

        let rejected = Err(ProofError::VerificationError);
        assert_eq!(check(b"another protocol", g, h, P, Q, G, H), rejected);
        assert_eq!(check(b"innerproducttest", h, g, P, Q, G, H), rejected);
        assert_eq!(check(b"innerproducttest", g, h, &other, Q, G, H), rejected);
        assert_eq!(
            check(b"innerproducttest", g, h, &(P + Q), Q, G, H),
            rejected
        );
        assert_eq!(check(b"innerproducttest", g, h, P, &other, G, H), rejected);
        assert_eq!(check(b"innerproducttest", g, h, P, Q, H, G), rejected);

        let mut G_swapped = G.clone();
        G_swapped.swap(0, 1);
        assert_eq!(
            check(b"innerproducttest", g, h, P, Q, &G_swapped, H),
            rejected
        );
    }

    #[test]
    fn proof_depends_on_the_state_of_the_transcript() {
        let instance = Instance::deterministic(4);

        // A parent protocol that has put something else in the transcript.
        let mut verifier = Transcript::new(b"innerproducttest");
        verifier.append_message(b"parent", b"data");
        assert_eq!(
            instance.proof.verify(
                instance.n,
                &mut verifier,
                instance.G_factors.iter(),
                instance.H_factors.iter(),
                &instance.P,
                &instance.Q,
                &instance.G,
                &instance.H,
            ),
            Err(ProofError::VerificationError)
        );
    }

    /// Flips every bit of a serialized proof in turn.  Whatever still
    /// parses must not verify.
    #[test]
    fn every_flipped_bit_is_rejected() {
        let instance = Instance::deterministic(4);
        let bytes = instance.proof.to_bytes();
        assert_eq!(bytes.len(), 6 * 56);

        let mut parsed = 0;
        for position in 0..8 * bytes.len() {
            let mut tampered = bytes.clone();
            tampered[position / 8] ^= 1 << (position % 8);

            match InnerProductProof::from_bytes(&tampered) {
                Err(error) => {
                    // Only a scalar can make parsing fail.
                    assert_eq!(error, ProofError::FormatError);
                    assert!(position / 8 >= 4 * 56, "bit {}", position);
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
        assert!(parsed >= 8 * 4 * 56);
    }

    /// Prints the proof that `proof_has_not_changed` holds.  Run
    ///
    /// ```text
    /// cargo test -p bulletproofs print_golden_inner_product_proof -- --ignored --nocapture
    /// ```
    ///
    /// and paste the output over `GOLDEN_PROOF`.
    #[test]
    #[ignore]
    fn print_golden_inner_product_proof() {
        let hex = hex::encode(Instance::deterministic(4).proof.to_bytes());
        for line in hex.as_bytes().chunks(112) {
            println!("        \"{}\",", core::str::from_utf8(line).unwrap());
        }
    }

    // The proof of `Instance::deterministic(4)`: L_2, R_2, L_1, R_1, a, b,
    // one 56-byte element per line.  Generated by
    // `print_golden_inner_product_proof`; never edited by hand.
    const GOLDEN_PROOF: &[&str] = &[
        "f6792b60fb6c33a37f15e9709880ad1d6515e0b93b369a9c5864fcc24d125c654186528a74b90efa1027ed36beb88dd284199d6088272b4e",
        "b0e8e873a62f370fda36488da6e062e398179a7c646582c78a039180586a11dd7c808d9cc758d449abdf5f35f976fe6e0a9092af797c93f8",
        "848a699dac0b963a2954838a9192a8289e208b9b63eadb61d92a8053f1dbdbd1fabd5a28b0b010448200ec9d063b0d61aeaaeaeb143b49f3",
        "82444c40d892ce31e0fb92973a276d37bdd4c1b2203223a11f568c7c226eb14c4d5f9b38aae75f4ea4072659a2c91e7ef0c5ba4651a054de",
        "f03c6dee1c57d1fee2314ac4511302441d8450363ed50cf957df73a1cdeb4b0f6269a6ba3ebc6b43a9c2be994f25dfd3e0cd063ce4cdd102",
        "77a06c0a545472f596efc4710110989b94b24af21e27e111cf3861b89cff2a0acbe4e7f1985e7730b831f95d4085ee8d8257801d55ac472e",
    ];

    /// Creating a proof is deterministic, so any change to the bytes is a
    /// change to the protocol: to the generators, the transcript labels,
    /// the order of the messages or the derivation of the challenges.
    #[test]
    fn proof_has_not_changed() {
        let instance = Instance::deterministic(4);
        assert_eq!(
            hex::encode(instance.proof.to_bytes()),
            GOLDEN_PROOF.concat()
        );

        let proof =
            InnerProductProof::from_bytes(&hex::decode(GOLDEN_PROOF.concat()).unwrap()).unwrap();
        assert_eq!(instance.verify(&proof), Ok(()));
    }
}
