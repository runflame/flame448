//! Soundness and completeness of the linear proof, checked against an
//! independent verifier.
//!
//! `plain_verify` below follows the protocol round by round: in every
//! round it folds the generators, the public vector and the commitment
//! with the challenge of that round, and at the end it checks the
//! Schnorr-style equation that is left.  It parses the proof bytes
//! itself and writes the transcript with literal labels.  The crate's
//! verifier never folds anything: it computes the subset products of the
//! challenges and two multiscalar multiplications.

#![allow(non_snake_case)]

mod soundness_support;

use bulletproofs::{LinearProof, ProofError};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::Identity;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sha3::Shake256;

use soundness_support::*;

/// What a linear proof is verified against.
#[derive(Clone)]
struct Statement {
    label: &'static [u8],
    C: CompressedDecaf,
    G: Vec<DecafPoint>,
    F: DecafPoint,
    B: DecafPoint,
    b: Vec<Scalar>,
}

/// The verifier of the linear proof, folding round by round.
///
/// The prover's statement is `C = <a, G> + r B + <a, b> F`.  A round with
/// challenge `x` replaces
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
fn plain_verify(st: &Statement, proof: &[u8]) -> bool {
    let n = st.b.len();
    if st.G.len() != n {
        return false;
    }

    // {L_0, R_0, ..., L_(k-1), R_(k-1), S, a, r}
    let elems = match elements(proof) {
        Some(e) if e.len() >= 3 && (e.len() - 3) % 2 == 0 => e,
        _ => return false,
    };
    let k = (elems.len() - 3) / 2;
    if k >= 32 || n == 0 || (1usize << k) != n {
        return false;
    }
    let S = CompressedDecaf(elems[2 * k]);
    let (a_star, r_star) = match (scalar(&elems[2 * k + 1]), scalar(&elems[2 * k + 2])) {
        (Some(a), Some(r)) => (a, r),
        _ => return false,
    };

    let mut t = Transcript::new(st.label);
    t.append_message(b"dom-sep", b"ipp v1");
    t.append_u64(b"n", n as u64);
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

    for i in 0..k {
        let L = CompressedDecaf(elems[2 * i]);
        let R = CompressedDecaf(elems[2 * i + 1]);
        if is_identity_encoding(&L) || is_identity_encoding(&R) {
            return false;
        }
        t.append_message(b"L", L.as_bytes());
        t.append_message(b"R", R.as_bytes());
        let x = challenge(&mut t, b"x_j");
        let x_inv = x.invert();
        let (L, R) = match (L.decompress(), R.decompress()) {
            (Some(L), Some(R)) => (L, R),
            _ => return false,
        };

        let half = G.len() / 2;
        let mut G_next = Vec::with_capacity(half);
        let mut b_next = Vec::with_capacity(half);
        for i in 0..half {
            G_next.push(G[i] + G[half + i] * x);
            b_next.push(b[i] + x * b[half + i]);
        }
        G = G_next;
        b = b_next;
        C = C + L * x + R * x_inv;
    }

    t.append_message(b"S", S.as_bytes());
    let x_star = challenge(&mut t, b"x_star");
    let S = match S.decompress() {
        Some(S) => S,
        None => return false,
    };

    S + C * x_star == G[0] * a_star + st.B * r_star + st.F * (a_star * b[0])
}

fn crate_verify(st: &Statement, proof: &[u8]) -> Result<(), ProofError> {
    let proof = LinearProof::from_bytes(proof)?;
    let mut t = Transcript::new(st.label);
    proof.verify(&mut t, &st.C, &st.G, &st.F, &st.B, st.b.clone())
}

/// Runs both verifiers, insists that they agree and returns the verdict.
fn verdict(st: &Statement, proof: &[u8], what: &str) -> bool {
    let by_crate = crate_verify(st, proof).is_ok();
    let by_hand = plain_verify(st, proof);
    assert_eq!(
        by_crate,
        by_hand,
        "the verifiers disagree ({what}): n = {}, proof = {}",
        st.b.len(),
        hex::encode(proof)
    );
    by_crate
}

fn point(label: &[u8]) -> DecafPoint {
    DecafPoint::hash_from_bytes::<Shake256>(label)
}

/// A true statement with the witness `a`, `r` and a proof of it.
fn prove_with(
    label: &'static [u8],
    a: Vec<Scalar>,
    b: Vec<Scalar>,
    r: Scalar,
    rng: &mut ChaCha20Rng,
) -> (Statement, Vec<u8>) {
    let n = a.len();
    let G = chain(b'G', 0, n);
    let F = point(b"linear proof F");
    let B = point(b"linear proof B");
    let C = (msm(&a, &G) + B * r + F * dot(&a, &b)).compress();

    let mut t = Transcript::new(label);
    let proof = LinearProof::create(&mut t, rng, &C, r, a, b.clone(), G.clone(), &F, &B)
        .expect("the vectors have the same length, a power of two");
    assert_eq!(
        proof.serialized_size(),
        56 * (2 * n.trailing_zeros() as usize + 3)
    );
    let bytes = proof.to_bytes();
    assert_eq!(bytes.len(), proof.serialized_size());

    let st = Statement {
        label,
        C,
        G,
        F,
        B,
        b,
    };
    (st, bytes)
}

fn prove(label: &'static [u8], n: usize, rng: &mut ChaCha20Rng) -> (Statement, Vec<u8>) {
    let a: Vec<Scalar> = (0..n).map(|_| Scalar::random(rng)).collect();
    let b: Vec<Scalar> = (0..n).map(|_| Scalar::random(rng)).collect();
    let r = Scalar::random(rng);
    prove_with(label, a, b, r, rng)
}

#[test]
fn valid_proofs_are_accepted_by_both_verifiers() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    for n in [1usize, 2, 4, 8, 16, 32, 64, 128] {
        let (st, proof) = prove(b"linear", n, &mut rng);
        assert!(verdict(&st, &proof, "valid proof"), "n = {n}");
    }
}

#[test]
fn degenerate_witnesses_are_accepted() {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    let minus_one = -Scalar::ONE;
    for n in [1usize, 2, 8] {
        let random: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let cases = [
            (vec![Scalar::ZERO; n], random.clone(), Scalar::ZERO),
            (random.clone(), vec![Scalar::ZERO; n], Scalar::ZERO),
            (vec![Scalar::ZERO; n], vec![Scalar::ZERO; n], Scalar::ONE),
            (vec![minus_one; n], vec![minus_one; n], minus_one),
            (
                vec![Scalar::ONE; n],
                random.clone(),
                Scalar::random(&mut rng),
            ),
        ];
        for (i, (a, b, r)) in cases.into_iter().enumerate() {
            let (st, proof) = prove_with(b"degenerate", a, b, r, &mut rng);
            assert!(
                verdict(&st, &proof, "degenerate witness"),
                "n = {n}, case {i}"
            );
        }
    }
}

#[test]
fn tampered_proofs_are_rejected_by_both_verifiers() {
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    for n in [1usize, 2, 8] {
        let (st, proof) = prove(b"tamper", n, &mut rng);
        assert!(verdict(&st, &proof, "valid proof"));

        let count = proof.len() / ELEMENT;
        let scalars = [count - 2, count - 1];
        let points: Vec<usize> = (0..count - 2).collect();
        for (what, bad) in mutations(&proof, &scalars, &points) {
            assert!(!verdict(&st, &bad, &what), "accepted: {what} (n = {n})");
        }
    }
}

#[test]
fn proofs_are_bound_to_their_statement() {
    let mut rng = ChaCha20Rng::seed_from_u64(4);
    for n in [1usize, 2, 4, 16] {
        let (st, proof) = prove(b"bound", n, &mut rng);
        assert!(verdict(&st, &proof, "valid proof"));

        let mut other = st.clone();
        other.label = b"bound?";
        assert!(!verdict(&other, &proof, "another transcript label"));

        // Another commitment: to another inner product, with another
        // blinding factor, to another vector.
        let C = st.C.decompress().expect("a commitment");
        for (what, C2) in [
            ("inner product plus one", (C + st.F).compress()),
            ("another blinding factor", (C + st.B).compress()),
            ("another vector", (C + st.G[0]).compress()),
            ("the identity", CompressedDecaf::identity()),
            ("not a point", CompressedDecaf([0xff; 56])),
        ] {
            let mut other = st.clone();
            other.C = C2;
            assert!(!verdict(&other, &proof, what), "{what}, n = {n}");
        }

        // Another public vector, in every position.
        for i in 0..n {
            let mut other = st.clone();
            other.b[i] += Scalar::ONE;
            assert!(
                !verdict(&other, &proof, "another public vector"),
                "n = {n}, i = {i}"
            );
        }

        // Other generators.
        for i in 0..n {
            let mut other = st.clone();
            other.G[i] = point(b"another generator");
            assert!(
                !verdict(&other, &proof, "another generator"),
                "n = {n}, i = {i}"
            );
        }
        if n > 1 {
            let mut other = st.clone();
            other.G.swap(0, n - 1);
            assert!(!verdict(&other, &proof, "generators in another order"));
            let mut other = st.clone();
            other.b.swap(0, n - 1);
            assert!(!verdict(&other, &proof, "public vector in another order"));
        }
        let mut other = st.clone();
        other.F = point(b"another F");
        assert!(!verdict(&other, &proof, "another F"));
        let mut other = st.clone();
        other.B = point(b"another B");
        assert!(!verdict(&other, &proof, "another B"));
        let mut other = st.clone();
        std::mem::swap(&mut other.F, &mut other.B);
        assert!(!verdict(&other, &proof, "F and B exchanged"));

        // Other lengths.
        let mut other = st.clone();
        other.G.extend(st.G.iter().cloned());
        other.b.extend(st.b.iter().cloned());
        assert!(!verdict(&other, &proof, "vectors twice as long"));
        if n > 1 {
            let mut other = st.clone();
            other.G.truncate(n / 2);
            other.b.truncate(n / 2);
            assert!(!verdict(&other, &proof, "vectors half as long"));
        }
        let mut other = st.clone();
        other.G.push(point(b"one more"));
        other.b.push(Scalar::ONE);
        assert!(!verdict(&other, &proof, "one entry more"));
        let mut other = st.clone();
        other.G.clear();
        other.b.clear();
        assert!(!verdict(&other, &proof, "no entries"));

        // Vectors that do not match each other.
        let mut other = st.clone();
        other.G.push(point(b"one more"));
        assert_eq!(
            crate_verify(&other, &proof),
            Err(ProofError::InvalidGeneratorsLength)
        );
        assert!(!verdict(&other, &proof, "a generator too many"));
        let mut other = st.clone();
        other.b.push(Scalar::ONE);
        assert_eq!(
            crate_verify(&other, &proof),
            Err(ProofError::InvalidGeneratorsLength)
        );
        assert!(!verdict(&other, &proof, "a scalar too many"));
    }
}

#[test]
fn a_false_statement_has_no_proof_from_the_prover() {
    // The prover is handed a commitment that is not the commitment to
    // its witness: whatever it returns must not verify.
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    for n in [1usize, 4, 8] {
        let a: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let b: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let r = Scalar::random(&mut rng);
        let G = chain(b'G', 0, n);
        let F = point(b"linear proof F");
        let B = point(b"linear proof B");
        let honest = msm(&a, &G) + B * r + F * dot(&a, &b);

        for (what, C) in [
            ("inner product plus one", honest + F),
            ("blinding factor plus one", honest + B),
            ("first entry plus one", honest + G[0]),
            ("twice the commitment", honest + honest),
        ] {
            let C = C.compress();
            let mut t = Transcript::new(b"false");
            let proof = LinearProof::create(
                &mut t,
                &mut rng,
                &C,
                r,
                a.clone(),
                b.clone(),
                G.clone(),
                &F,
                &B,
            )
            .expect("the lengths are valid");
            let st = Statement {
                label: b"false",
                C,
                G: G.clone(),
                F,
                B,
                b: b.clone(),
            };
            assert!(!verdict(&st, &proof.to_bytes(), what), "{what}, n = {n}");
        }

        // A wrong blinding factor, and a public vector that is not the
        // one in the commitment.
        let C = honest.compress();
        let mut t = Transcript::new(b"false");
        let proof = LinearProof::create(
            &mut t,
            &mut rng,
            &C,
            r + Scalar::ONE,
            a.clone(),
            b.clone(),
            G.clone(),
            &F,
            &B,
        )
        .expect("the lengths are valid");
        let st = Statement {
            label: b"false",
            C,
            G: G.clone(),
            F,
            B,
            b: b.clone(),
        };
        assert!(!verdict(&st, &proof.to_bytes(), "wrong blinding factor"));

        let mut b2 = b.clone();
        b2[n - 1] += Scalar::ONE;
        let mut t = Transcript::new(b"false");
        let proof = LinearProof::create(
            &mut t,
            &mut rng,
            &C,
            r,
            a.clone(),
            b2.clone(),
            G.clone(),
            &F,
            &B,
        )
        .expect("the lengths are valid");
        let st = Statement {
            label: b"false",
            C,
            G: G.clone(),
            F,
            B,
            b: b2,
        };
        assert!(!verdict(&st, &proof.to_bytes(), "another public vector"));
    }
}

#[test]
fn the_prover_refuses_vectors_of_the_wrong_length() {
    let mut rng = ChaCha20Rng::seed_from_u64(6);
    let F = point(b"linear proof F");
    let B = point(b"linear proof B");
    let C = CompressedDecaf::identity();

    let mut create = |a: usize, b: usize, g: usize| {
        let mut t = Transcript::new(b"lengths");
        LinearProof::create(
            &mut t,
            &mut rng,
            &C,
            Scalar::ONE,
            vec![Scalar::ONE; a],
            vec![Scalar::ONE; b],
            chain(b'G', 0, g),
            &F,
            &B,
        )
        .map(|_| ())
    };

    assert_eq!(create(4, 4, 2), Err(ProofError::InvalidGeneratorsLength));
    assert_eq!(create(4, 4, 8), Err(ProofError::InvalidGeneratorsLength));
    assert_eq!(create(2, 4, 4), Err(ProofError::InvalidInputLength));
    assert_eq!(create(8, 4, 4), Err(ProofError::InvalidInputLength));
    for n in [0usize, 3, 5, 6, 7, 12] {
        assert_eq!(
            create(n, n, n),
            Err(ProofError::InvalidInputLength),
            "n = {n}"
        );
    }
}

#[test]
fn arbitrary_bytes_are_rejected_without_a_panic() {
    use rand_core::RngCore;

    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let (st, _) = prove(b"garbage", 4, &mut rng);

    for len in (0..=13 * 56).step_by(5).chain((0..=13).map(|e| e * 56)) {
        let mut bytes = vec![0u8; len];
        rng.fill_bytes(&mut bytes);
        assert!(!verdict(&st, &bytes, "random bytes"), "length {len}");
        let small: Vec<u8> = bytes.iter().map(|b| b & 1).collect();
        assert!(
            !verdict(&st, &small, "bytes of zeros and ones"),
            "length {len}"
        );
    }

    // The right frame around wrong content, for every number of rounds
    // up to the limit of the parser.
    let p = point(b"frame").compress();
    for k in [0usize, 1, 2, 3, 4, 31, 32] {
        let mut bytes = Vec::new();
        for _ in 0..2 * k + 1 {
            bytes.extend_from_slice(p.as_bytes());
        }
        for _ in 0..2 {
            bytes.extend_from_slice(Scalar::random(&mut rng).as_bytes());
        }
        assert!(!verdict(&st, &bytes, "a well-formed frame"), "k = {k}");
    }
}
