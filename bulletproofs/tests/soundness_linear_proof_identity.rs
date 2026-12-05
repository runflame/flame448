//! Identity elements in a linear proof whose equation holds.
//!
//! The verifier refuses a proof in which an `L` or an `R` is the
//! identity, as the Ristretto original does, and it refuses it before it
//! looks at the equation.  A valid proof in which an element was replaced
//! by the identity cannot show that: it fails the equation as well.  The
//! proofs of this file can.  They are the proofs of the crate's own
//! prover for witnesses with zeros in the right places, made with a
//! source of randomness that gives zero for chosen blinding factors:
//!
//! ```text
//! L = <a_lo, G_hi> + s B + <a_lo, b_hi> F
//! R = <a_hi, G_lo> + t B + <a_hi, b_lo> F
//! ```
//!
//! so that `L` is the identity when `a_lo` and `s` are zero, and `R` when
//! `a_hi` and `t` are.  The equation holds for such a proof, and whether
//! it is valid is a rule on which all verifiers have to agree.
//!
//! The last commitment `S` is not looked at, here as in the original: a
//! proof whose `S` is the identity is accepted.

#![allow(non_snake_case)]

mod soundness_support;

use bulletproofs::{LinearProof, ProofError};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};
use sha3::Shake256;

use soundness_support::*;

const LABEL: &[u8] = b"identity elements";

/// The length of the vectors: two rounds.
const N: usize = 4;

/// The names of the commitments of a proof for vectors of length 4, in
/// the order in which the proof holds them.
const NAMES: [&str; 5] = ["L_1", "R_1", "L_2", "R_2", "S"];

/// A source of randomness that answers chosen requests with zeros.  The
/// prover makes one request for every scalar it draws: `s` and `t` of
/// the first round, `s` and `t` of the second round, and the two
/// blinding factors of `S`.
struct Rigged {
    inner: ChaCha20Rng,
    request: usize,
    zeroed: &'static [usize],
}

impl RngCore for Rigged {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if self.zeroed.contains(&self.request) {
            dest.fill(0);
        } else {
            self.inner.fill_bytes(dest);
        }
        self.request += 1;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// Only so that the prover takes it.
impl CryptoRng for Rigged {}

/// What a linear proof is verified against.
struct Statement {
    C: CompressedDecaf,
    G: Vec<DecafPoint>,
    F: DecafPoint,
    B: DecafPoint,
    b: Vec<Scalar>,
}

/// Whether the equation of the verifier holds, found by folding round by
/// round as the protocol is defined:
///
/// ```text
/// G <- G_lo + x G_hi,   b <- b_lo + x b_hi,   C <- C + x L + x^(-1) R
/// ```
///
/// and after the last round, with the challenge `x*` that follows `S`,
///
/// ```text
/// S + x* C = a* G_0 + r* B + a* b_0 F.
/// ```
///
/// Identity elements are elements like any other here.
fn equation_holds(st: &Statement, proof: &[u8]) -> bool {
    // Two rounds: {L_1, R_1, L_2, R_2, S, a*, r*}.
    let elems = match elements(proof) {
        Some(e) if e.len() == 7 => e,
        _ => return false,
    };
    let (a_star, r_star) = match (scalar(&elems[5]), scalar(&elems[6])) {
        (Some(a), Some(r)) => (a, r),
        _ => return false,
    };

    let mut t = Transcript::new(LABEL);
    t.append_message(b"dom-sep", b"ipp v1");
    t.append_u64(b"n", N as u64);
    t.append_message(b"C", st.C.as_bytes());
    for b_i in &st.b {
        t.append_message(b"b_i", b_i.as_bytes());
    }
    for G_i in &st.G {
        t.append_message(b"G_i", G_i.compress().as_bytes());
    }
    t.append_message(b"F", st.F.compress().as_bytes());
    t.append_message(b"B", st.B.compress().as_bytes());

    let mut C = match st.C.decompress() {
        Some(C) => C,
        None => return false,
    };
    let mut G = st.G.clone();
    let mut b = st.b.clone();
    for round in 0..2 {
        let L = CompressedDecaf(elems[2 * round]);
        let R = CompressedDecaf(elems[2 * round + 1]);
        t.append_message(b"L", L.as_bytes());
        t.append_message(b"R", R.as_bytes());
        let x = challenge(&mut t, b"x_j");
        let (L, R) = match (L.decompress(), R.decompress()) {
            (Some(L), Some(R)) => (L, R),
            _ => return false,
        };

        let half = G.len() / 2;
        G = (0..half).map(|i| G[i] + G[half + i] * x).collect();
        b = (0..half).map(|i| b[i] + x * b[half + i]).collect();
        C = C + L * x + R * x.invert();
    }

    let S = CompressedDecaf(elems[4]);
    t.append_message(b"S", S.as_bytes());
    let x_star = challenge(&mut t, b"x_star");
    let S = match S.decompress() {
        Some(S) => S,
        None => return false,
    };

    S + C * x_star == G[0] * a_star + st.B * r_star + st.F * (a_star * b[0])
}

/// The verdict of the crate.
fn verify(st: &Statement, proof: &[u8]) -> Result<(), ProofError> {
    let proof = LinearProof::from_bytes(proof)?;
    let mut t = Transcript::new(LABEL);
    proof.verify(&mut t, &st.C, &st.G, &st.F, &st.B, st.b.clone())
}

/// A statement whose witness is zero in the entries `zero_entries`, and
/// the proof that the crate's prover makes of it when the requests
/// `zeroed` for randomness are answered with zeros.
fn prove(seed: u64, zero_entries: &[usize], zeroed: &'static [usize]) -> (Statement, Vec<u8>) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut a: Vec<Scalar> = (0..N).map(|_| Scalar::random(&mut rng)).collect();
    for i in zero_entries {
        a[*i] = Scalar::ZERO;
    }
    let b: Vec<Scalar> = (0..N).map(|_| Scalar::random(&mut rng)).collect();
    let r = Scalar::random(&mut rng);

    let G = chain(b'G', 0, N);
    let F = DecafPoint::hash_from_bytes::<Shake256>(b"linear proof F");
    let B = DecafPoint::hash_from_bytes::<Shake256>(b"linear proof B");
    let C = (msm(&a, &G) + B * r + F * dot(&a, &b)).compress();

    let mut rigged = Rigged {
        inner: rng,
        request: 0,
        zeroed,
    };
    let mut t = Transcript::new(LABEL);
    let proof = LinearProof::create(&mut t, &mut rigged, &C, r, a, b.clone(), G.clone(), &F, &B)
        .expect("the vectors have the same length, a power of two");
    assert_eq!(rigged.request, 6, "the prover draws six scalars");

    (Statement { C, G, F, B, b }, proof.to_bytes())
}

/// Which of the five commitments of a proof are the identity.
fn identities(proof: &[u8]) -> Vec<&'static str> {
    let elems = elements(proof).expect("whole elements");
    (0..5)
        .filter(|i| is_identity_encoding(&CompressedDecaf(elems[*i])))
        .map(|i| NAMES[i])
        .collect()
}

/// The equation of this file is the equation of the crate: it holds for
/// the proofs of the crate's prover and for nothing that is made of them
/// by changing an element.
#[test]
fn the_equation_agrees_with_the_crate_on_ordinary_proofs() {
    for seed in 0..3 {
        let (st, proof) = prove(seed, &[], &[]);
        assert_eq!(identities(&proof), Vec::<&str>::new());
        assert!(equation_holds(&st, &proof));
        assert_eq!(verify(&st, &proof), Ok(()));

        for (what, bad) in mutations(&proof, &[5, 6], &[0, 1, 2, 3, 4]) {
            assert!(!equation_holds(&st, &bad), "the equation holds: {what}");
            assert!(verify(&st, &bad).is_err(), "accepted: {what}");
        }
    }
}

/// Zeros in the witness alone, or in the randomness alone, give no
/// identity element, and the proof is accepted.
#[test]
fn zeros_on_one_side_only_are_accepted() {
    let cases: [(&[usize], &'static [usize]); 4] = [
        (&[0, 1], &[]),
        (&[0, 1, 2, 3], &[]),
        (&[], &[0, 1, 2, 3]),
        (&[2, 3], &[0, 2]),
    ];
    for (seed, (zero_entries, zeroed)) in cases.into_iter().enumerate() {
        let (st, proof) = prove(10 + seed as u64, zero_entries, zeroed);
        assert_eq!(identities(&proof), Vec::<&str>::new(), "case {seed}");
        assert!(equation_holds(&st, &proof), "case {seed}");
        assert_eq!(verify(&st, &proof), Ok(()), "case {seed}");
    }
}

#[test]
fn identity_elements_are_refused_in_a_proof_whose_equation_holds() {
    // The witness entries that are zero, the requests for randomness
    // that are answered with zeros, and the identity elements that come
    // of it.  After the first round the witness is
    // (a_0 + a_2 / x, a_1 + a_3 / x).
    type Case = (&'static [usize], &'static [usize], &'static [&'static str]);
    let cases: [Case; 6] = [
        // One identity element at a time.
        (&[0, 1], &[0], &["L_1"]),
        (&[2, 3], &[1], &["R_1"]),
        (&[0, 2], &[2], &["L_2"]),
        (&[1, 3], &[3], &["R_2"]),
        // A witness of zeros and no blinding in the rounds.
        (&[0, 1, 2, 3], &[0, 1, 2, 3], &["L_1", "R_1", "L_2", "R_2"]),
        // No randomness at all.
        (&[0, 1, 2, 3], &[0, 1, 2, 3, 4, 5], &NAMES),
    ];
    for (seed, (zero_entries, zeroed, expected)) in cases.into_iter().enumerate() {
        let (st, proof) = prove(20 + seed as u64, zero_entries, zeroed);

        assert_eq!(identities(&proof), expected.to_vec());
        // The equation holds ...
        assert!(equation_holds(&st, &proof), "{expected:?}");
        // ... and the proof is refused.
        assert_eq!(
            verify(&st, &proof),
            Err(ProofError::VerificationError),
            "{expected:?}"
        );
    }
}

/// The verifier does not look at `S`, like the verifier of the Ristretto
/// original: a proof without the last two blinding factors is accepted.
#[test]
fn the_identity_as_the_last_commitment_is_accepted() {
    // The witness may be anything, zero included.
    let cases: [&[usize]; 2] = [&[], &[0, 1, 2, 3]];
    for (seed, zero_entries) in cases.into_iter().enumerate() {
        let (st, proof) = prove(30 + seed as u64, zero_entries, &[4, 5]);
        assert_eq!(identities(&proof), vec!["S"]);
        assert!(equation_holds(&st, &proof));
        assert_eq!(verify(&st, &proof), Ok(()));
    }
}
