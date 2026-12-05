//! Soundness and completeness of the range proof, checked against an
//! independent verifier.
//!
//! `plain_verify` below is the verifier of `docs/range-proof-protocol.md`
//! written out step by step: the two equations are checked separately as
//! equations between group elements, every product is a single scalar
//! multiplication, and the inner product argument is verified by folding
//! the generators round by round.  It shares no code with the crate: it
//! parses the proof bytes itself, derives the generators from SHAKE256
//! itself and drives the Merlin transcript with literal labels.
//!
//! Every test compares its verdict with the verdict of the crate's
//! single-multiscalar verifier, on valid proofs and on proofs and
//! statements that were tampered with.

#![allow(non_snake_case)]

mod soundness_support;

use std::sync::OnceLock;

use bulletproofs::range_proof_mpc::dealer::Dealer;
use bulletproofs::range_proof_mpc::party::Party;
use bulletproofs::range_proof_mpc::MPCError;
use bulletproofs::{BulletproofGens, PedersenGens, ProofError, RangeProof};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::Identity;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

use soundness_support::*;

/// What a range proof is verified against.
#[derive(Clone)]
struct Statement {
    label: &'static [u8],
    n: usize,
    V: Vec<CompressedDecaf>,
    B: DecafPoint,
    B_blinding: DecafPoint,
}

fn bp_gens() -> &'static BulletproofGens {
    static GENS: OnceLock<BulletproofGens> = OnceLock::new();
    GENS.get_or_init(|| BulletproofGens::new(64, 8))
}

/// The range proof verifier of the protocol document, with no batching.
fn plain_verify(st: &Statement, proof: &[u8]) -> bool {
    let n = st.n;
    let m = st.V.len();
    if ![8usize, 16, 32, 64].contains(&n) {
        return false;
    }

    // {A, S, T_1, T_2, t(x), t~(x), e~, L_k, R_k, ..., L_1, R_1, a, b}
    let elems = match elements(proof) {
        Some(e) if e.len() >= 9 => e,
        _ => return false,
    };
    let A = CompressedDecaf(elems[0]);
    let S = CompressedDecaf(elems[1]);
    let T_1 = CompressedDecaf(elems[2]);
    let T_2 = CompressedDecaf(elems[3]);
    let (t_x, t_x_blinding, e_blinding) =
        match (scalar(&elems[4]), scalar(&elems[5]), scalar(&elems[6])) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => return false,
        };
    let ipp = match parse_ipp(&elems[7..]) {
        Some(ipp) => ipp,
        None => return false,
    };
    let nm = n * m;
    if nm == 0 || (1usize << ipp.L.len()) != nm {
        return false;
    }

    // The transcript, as the dealer drives it.
    let mut t = Transcript::new(st.label);
    t.append_message(b"dom-sep", b"rangeproof v1");
    t.append_u64(b"n", n as u64);
    t.append_u64(b"m", m as u64);
    for V in &st.V {
        t.append_message(b"V", V.as_bytes());
    }
    if is_identity_encoding(&A) || is_identity_encoding(&S) {
        return false;
    }
    t.append_message(b"A", A.as_bytes());
    t.append_message(b"S", S.as_bytes());
    let y = challenge(&mut t, b"y");
    let z = challenge(&mut t, b"z");
    if is_identity_encoding(&T_1) || is_identity_encoding(&T_2) {
        return false;
    }
    t.append_message(b"T_1", T_1.as_bytes());
    t.append_message(b"T_2", T_2.as_bytes());
    let x = challenge(&mut t, b"x");
    t.append_message(b"t_x", t_x.as_bytes());
    t.append_message(b"t_x_blinding", t_x_blinding.as_bytes());
    t.append_message(b"e_blinding", e_blinding.as_bytes());
    let w = challenge(&mut t, b"w");

    // Every point must be the encoding of a group element.
    let mut Vs = Vec::new();
    for V in &st.V {
        match V.decompress() {
            Some(V) => Vs.push(V),
            None => return false,
        }
    }
    let (A, S, T_1, T_2) = match (
        A.decompress(),
        S.decompress(),
        T_1.decompress(),
        T_2.decompress(),
    ) {
        (Some(a), Some(s), Some(t1), Some(t2)) => (a, s, t1, t2),
        _ => return false,
    };

    // The generators of the parties, joined end to end.
    let mut G = Vec::new();
    let mut H = Vec::new();
    for j in 0..m {
        G.extend(chain(b'G', j as u32, n));
        H.extend(chain(b'H', j as u32, n));
    }

    let B = st.B;
    let B_blinding = st.B_blinding;
    let zz = z * z;
    let y_pow = powers(&y, nm);
    let two_pow = powers(&Scalar::from(2u64), n);
    let z_pow = powers(&z, m);

    // Equation 1: the constant term of t(x).
    //
    // t(x) B + t~(x) B~ = sum_j z^(j+2) V_j + delta(y,z) B + x T_1 + x^2 T_2
    // delta(y,z) = (z - z^2) <1, y^(nm)> - sum_j z^(j+3) <1, 2^n>
    let sum_y: Scalar = y_pow.iter().sum();
    let sum_2: Scalar = two_pow.iter().sum();
    let mut delta = (z - zz) * sum_y;
    for z_j in z_pow.iter() {
        delta -= zz * z * z_j * sum_2;
    }
    let lhs = B * t_x + B_blinding * t_x_blinding;
    let mut rhs = B * delta + T_1 * x + T_2 * (x * x);
    for (V_j, z_j) in Vs.iter().zip(z_pow.iter()) {
        rhs += V_j * (zz * z_j);
    }
    if lhs != rhs {
        return false;
    }

    // Equation 2: the inner product argument for l(x), r(x), with respect
    // to G and H' = y^(-nm) o H.
    //
    // P = -e~ B~ + A + x S - z <1, G> + z <y^(nm), H'>
    //     + sum_j <z^(j+2) 2^n, H'_[jn : (j+1)n]>
    let y_inv = y.invert();
    let y_inv_pow = powers(&y_inv, nm);
    let H_prime: Vec<DecafPoint> = H.iter().zip(y_inv_pow.iter()).map(|(h, e)| h * e).collect();

    let mut P = A + S * x - B_blinding * e_blinding;
    for G_i in G.iter() {
        P -= G_i * z;
    }
    for (H_i, y_i) in H_prime.iter().zip(y_pow.iter()) {
        P += H_i * (z * y_i);
    }
    for j in 0..m {
        for i in 0..n {
            P += H_prime[j * n + i] * (zz * z_pow[j] * two_pow[i]);
        }
    }

    // P' = P + t(x) Q with Q = w B.
    let Q = B * w;
    let P_prime = P + Q * t_x;

    ipp_fold_verify(&mut t, G, H_prime, &Q, P_prime, &ipp)
}

/// The verdict of the crate: parse, then verify with one multiscalar
/// multiplication.
fn crate_verify(st: &Statement, proof: &[u8]) -> Result<(), ProofError> {
    let pc_gens = PedersenGens {
        B: st.B,
        B_blinding: st.B_blinding,
    };
    let proof = RangeProof::from_bytes(proof)?;
    let mut t = Transcript::new(st.label);
    proof.verify_multiple(bp_gens(), &pc_gens, &mut t, &st.V, st.n)
}

/// Runs both verifiers, insists that they agree and returns the verdict.
fn verdict(st: &Statement, proof: &[u8], what: &str) -> bool {
    let by_crate = crate_verify(st, proof).is_ok();
    let by_hand = plain_verify(st, proof);
    assert_eq!(
        by_crate,
        by_hand,
        "the verifiers disagree ({what}): n = {}, m = {}, proof = {}",
        st.n,
        st.V.len(),
        hex::encode(proof)
    );
    by_crate
}

fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

fn max_value(n: usize) -> u64 {
    if n == 64 {
        u64::MAX
    } else {
        (1u64 << n) - 1
    }
}

/// Proves `values` with fresh blinding factors under the default bases.
fn prove(
    label: &'static [u8],
    n: usize,
    values: &[u64],
    rng: &mut ChaCha20Rng,
) -> (Statement, Vec<u8>) {
    let pc_gens = PedersenGens::default();
    let blindings: Vec<Scalar> = values.iter().map(|_| Scalar::random(rng)).collect();
    let mut t = Transcript::new(label);
    let (proof, V) = RangeProof::prove_multiple_with_rng(
        bp_gens(),
        &pc_gens,
        &mut t,
        values,
        &blindings,
        n,
        rng,
    )
    .expect("the parameters are valid");
    let st = Statement {
        label,
        n,
        V,
        B: pc_gens.B,
        B_blinding: pc_gens.B_blinding,
    };
    (st, proof.to_bytes())
}

#[test]
fn the_independent_generators_are_the_crates() {
    let (B, B_blinding) = pedersen_bases();
    let pc_gens = PedersenGens::default();
    assert_eq!(pc_gens.B, B);
    assert_eq!(pc_gens.B_blinding, B_blinding);

    for j in [0usize, 1, 7] {
        let G: Vec<DecafPoint> = bp_gens().share(j).G(64).cloned().collect();
        assert_eq!(G, chain(b'G', j as u32, 64));
    }
}

#[test]
fn valid_proofs_are_accepted_by_both_verifiers() {
    let mut rng = rng(1);
    for n in [8usize, 16, 32, 64] {
        for m in [1usize, 2, 4, 8] {
            let values: Vec<u64> = (0..m).map(|_| rng.next_u64() & max_value(n)).collect();
            let (st, proof) = prove(b"soundness", n, &values, &mut rng);
            assert_eq!(
                proof.len(),
                56 * (2 * (n * m).trailing_zeros() as usize + 9)
            );
            assert!(verdict(&st, &proof, "valid proof"), "n = {n}, m = {m}");
        }
    }
}

#[test]
fn the_ends_of_every_range_are_accepted() {
    let mut rng = rng(2);
    for n in [8usize, 16, 32, 64] {
        let max = max_value(n);
        for v in [0u64, 1, 2, max / 2, max / 2 + 1, max - 1, max] {
            let (st, proof) = prove(b"edges", n, &[v], &mut rng);
            assert!(verdict(&st, &proof, "edge value"), "n = {n}, v = {v}");
        }
        for m in [2usize, 4, 8] {
            let edge = [0u64, max, 1, max - 1, max / 2 + 1, 0, max, max];
            let (st, proof) = prove(b"edges", n, &edge[..m], &mut rng);
            assert!(verdict(&st, &proof, "edge values"), "n = {n}, m = {m}");
        }
    }
}

#[test]
fn the_identity_as_a_value_commitment_is_accepted() {
    // The value 0 with the blinding factor 0.
    let pc_gens = PedersenGens::default();
    let mut rng = rng(3);
    for (values, blindings) in [
        (vec![0u64], vec![Scalar::ZERO]),
        (vec![0u64, 5], vec![Scalar::ZERO, Scalar::ZERO]),
    ] {
        let mut t = Transcript::new(b"zero");
        let (proof, V) = RangeProof::prove_multiple_with_rng(
            bp_gens(),
            &pc_gens,
            &mut t,
            &values,
            &blindings,
            8,
            &mut rng,
        )
        .expect("the parameters are valid");
        assert_eq!(V[0], CompressedDecaf::identity());
        let st = Statement {
            label: b"zero",
            n: 8,
            V,
            B: pc_gens.B,
            B_blinding: pc_gens.B_blinding,
        };
        assert!(verdict(&st, &proof.to_bytes(), "identity commitment"));
    }
}

#[test]
fn a_value_outside_the_range_never_verifies() {
    let mut rng = rng(4);
    for n in [8usize, 16, 32] {
        let max = max_value(n);
        for v in [max + 1, max + 2, 2 * max + 1, 1u64 << 63, u64::MAX] {
            // The prover does not refuse; what it returns must not verify.
            let (st, proof) = prove(b"outside", n, &[v], &mut rng);
            assert!(
                !verdict(&st, &proof, "value outside the range"),
                "n = {n}, v = {v}"
            );

            // The proof is not one for the low bits of the value either:
            // the commitment it was made for is the one in the transcript.
            let mut low = st.clone();
            low.V[0] = (low.V[0].decompress().expect("a commitment")
                - st.B * Scalar::from(v - (v & max)))
            .compress();
            assert!(!verdict(&low, &proof, "commitment to the low bits"));
        }

        // One value outside the range spoils an aggregated proof, in any
        // position.
        for m in [2usize, 4] {
            for bad in 0..m {
                let mut values: Vec<u64> = (0..m).map(|_| rng.next_u64() & max).collect();
                values[bad] = max + 1 + (rng.next_u64() & max);
                let (st, proof) = prove(b"outside", n, &values, &mut rng);
                assert!(
                    !verdict(&st, &proof, "one value outside the range"),
                    "n = {n}, m = {m}, position {bad}"
                );
            }
        }
    }
}

#[test]
fn the_dealer_blames_the_party_whose_value_is_outside_the_range() {
    let pc_gens = PedersenGens::default();
    let n = 16usize;
    let m = 4usize;
    for bad in 0..m {
        let mut rng = rng(50 + bad as u64);
        let mut values = [3u64, 65535, 0, 1000];
        values[bad] = 65536 + 7 * bad as u64;

        let mut t = Transcript::new(b"blame");
        let dealer = Dealer::new(bp_gens(), &pc_gens, &mut t, n, m).expect("valid parameters");
        let mut parties = Vec::new();
        let mut bit_commitments = Vec::new();
        for (j, v) in values.iter().enumerate() {
            let party = Party::new(bp_gens(), &pc_gens, *v, Scalar::random(&mut rng), n)
                .expect("valid parameters");
            let (party, commitment) = party
                .assign_position_with_rng(j, &mut rng)
                .expect("there are generators for the position");
            parties.push(party);
            bit_commitments.push(commitment);
        }
        let (dealer, bit_challenge) = dealer
            .receive_bit_commitments(bit_commitments)
            .expect("one commitment for each party");
        let (parties, poly_commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.apply_challenge_with_rng(&bit_challenge, &mut rng))
            .unzip();
        let (dealer, poly_challenge) = dealer
            .receive_poly_commitments(poly_commitments)
            .expect("one commitment for each party");
        let shares: Vec<_> = parties
            .into_iter()
            .map(|p| p.apply_challenge(&poly_challenge).expect("x is not zero"))
            .collect();

        match dealer.receive_shares_with_rng(&shares, &mut rng) {
            Err(MPCError::MalformedProofShares { bad_shares }) => {
                assert_eq!(bad_shares, vec![bad])
            }
            Err(e) => panic!("unexpected error {e:?}"),
            Ok(_) => panic!("a proof for a value outside the range was accepted"),
        }
    }
}

/// A source of randomness that fails for a while: the requests whose
/// numbers lie in `zeroed` are answered with zeros, the others by `inner`.
struct Failing {
    inner: ChaCha20Rng,
    request: usize,
    zeroed: std::ops::Range<usize>,
}

impl RngCore for Failing {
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

// Only so that a party takes it.
impl rand_core::CryptoRng for Failing {}

/// Runs the aggregation protocol for the values given, with a dealer that
/// checks the shares.  The parties named in `unblinded` draw zeros for
/// `s_blinding`, `s_L` and `s_R`, so that their `S_j` is the identity;
/// everything else is random.
fn aggregate_with_unblinded_parties(
    n: usize,
    values: &[u64],
    unblinded: &[usize],
    seed: u64,
) -> (Vec<CompressedDecaf>, Result<RangeProof, MPCError>) {
    let pc_gens = PedersenGens::default();
    let m = values.len();
    let mut rng = rng(seed);

    let mut t = Transcript::new(b"nobody to blame");
    let dealer = Dealer::new(bp_gens(), &pc_gens, &mut t, n, m).expect("valid parameters");
    let mut parties = Vec::new();
    let mut bit_commitments = Vec::new();
    let mut Vs = Vec::new();
    for (j, v) in values.iter().enumerate() {
        let party = Party::new(bp_gens(), &pc_gens, *v, Scalar::random(&mut rng), n)
            .expect("valid parameters");

        // A party draws a_blinding, then s_blinding, the n entries of
        // s_L and the n entries of s_R, one request for each scalar.
        let mut source = Failing {
            inner: ChaCha20Rng::seed_from_u64(rng.next_u64()),
            request: 0,
            zeroed: if unblinded.contains(&j) {
                1..2 + 2 * n
            } else {
                0..0
            },
        };
        let (party, commitment) = party
            .assign_position_with_rng(j, &mut source)
            .expect("there are generators for the position");
        // V_j is the first of the three elements of the message and S_j
        // is the last.
        let bytes = bincode::serialize(&commitment).expect("a message can be serialized");
        assert_eq!(
            bytes[2 * ELEMENT..].iter().all(|b| *b == 0),
            unblinded.contains(&j),
            "S_j of party {j}"
        );
        Vs.push(pc_gens_commitment(&commitment));
        parties.push(party);
        bit_commitments.push(commitment);
    }
    let (dealer, bit_challenge) = dealer
        .receive_bit_commitments(bit_commitments)
        .expect("one commitment for each party");
    let (parties, poly_commitments): (Vec<_>, Vec<_>) = parties
        .into_iter()
        .map(|p| p.apply_challenge_with_rng(&bit_challenge, &mut rng))
        .unzip();
    let (dealer, poly_challenge) = dealer
        .receive_poly_commitments(poly_commitments)
        .expect("one commitment for each party");
    let shares: Vec<_> = parties
        .into_iter()
        .map(|p| p.apply_challenge(&poly_challenge).expect("x is not zero"))
        .collect();

    (Vs, dealer.receive_shares_with_rng(&shares, &mut rng))
}

// A proof can be refused without a share being wrong.  When the
// commitments S_j of all the parties add up to the identity, the dealer
// writes the identity into the proof, the verifier refuses it as it
// refuses every proof with such an S, and each share passes its check:
// the list of the parties to blame is empty.  This is the behaviour of
// the original, and the documentation of the dealer says so.
#[test]
fn the_dealer_blames_nobody_when_the_commitments_add_up_to_the_identity() {
    let nobody = MPCError::MalformedProofShares {
        bad_shares: Vec::new(),
    };

    // One party alone, whose randomness for S fails.
    let (_, result) = aggregate_with_unblinded_parties(8, &[200], &[0], 60);
    assert_eq!(result.as_ref().err(), Some(&nobody));
    assert_eq!(nobody.to_string(), "Malformed proof shares from parties []");

    // It takes every party.  With two parties, one that does not blind
    // its bits harms nobody but itself: the sum is the S_j of the other,
    // and the proof is good.
    for unblinded in [[0usize], [1]] {
        let (Vs, result) = aggregate_with_unblinded_parties(8, &[200, 7], &unblinded, 61);
        let proof = result.expect("a proof that verifies");
        let st = Statement {
            label: b"nobody to blame",
            n: 8,
            V: Vs,
            B: pedersen_bases().0,
            B_blinding: pedersen_bases().1,
        };
        assert!(verdict(
            &st,
            &proof.to_bytes(),
            "one party of two unblinded"
        ));
    }

    // Both together are in the place of the single party.
    let (_, result) = aggregate_with_unblinded_parties(8, &[200, 7], &[0, 1], 62);
    assert_eq!(result.err(), Some(nobody));
}

#[test]
fn tampered_proofs_are_rejected_by_both_verifiers() {
    let mut rng = rng(5);
    for (n, m) in [(8usize, 1usize), (8, 2), (16, 1)] {
        let values: Vec<u64> = (0..m).map(|_| rng.next_u64() & max_value(n)).collect();
        let (st, proof) = prove(b"tamper", n, &values, &mut rng);
        assert!(verdict(&st, &proof, "valid proof"));

        // Elements 4, 5, 6 and the last two are scalars; the rest are points.
        let count = proof.len() / ELEMENT;
        let scalars = [4, 5, 6, count - 2, count - 1];
        let points: Vec<usize> = (0..4).chain(7..count - 2).collect();
        for (what, bad) in mutations(&proof, &scalars, &points) {
            assert!(
                !verdict(&st, &bad, &what),
                "accepted: {what} (n = {n}, m = {m})"
            );
        }
    }
}

#[test]
fn proofs_are_bound_to_their_statement() {
    let mut rng = rng(6);
    let other_point = DecafPoint::hash_from_bytes::<sha3::Shake256>(b"another base");

    for (n, m) in [(8usize, 1usize), (8, 2), (16, 1), (16, 4), (32, 2), (64, 1)] {
        let values: Vec<u64> = (0..m).map(|_| rng.next_u64() & max_value(n)).collect();
        let (st, proof) = prove(b"bound", n, &values, &mut rng);
        assert!(verdict(&st, &proof, "valid proof"));

        // Another transcript.
        let mut other = st.clone();
        other.label = b"bound?";
        assert!(!verdict(&other, &proof, "another transcript label"));

        // Other commitments.
        for j in 0..m {
            let mut other = st.clone();
            other.V[j] = (st.V[j].decompress().expect("a commitment") + st.B).compress();
            assert!(!verdict(
                &other,
                &proof,
                "a commitment to the value plus one"
            ));

            let mut other = st.clone();
            other.V[j] = (st.V[j].decompress().expect("a commitment") + st.B_blinding).compress();
            assert!(!verdict(
                &other,
                &proof,
                "a commitment with another blinding factor"
            ));

            let mut other = st.clone();
            other.V[j] = CompressedDecaf::identity();
            assert!(!verdict(&other, &proof, "the identity as a commitment"));

            let mut other = st.clone();
            other.V[j] = CompressedDecaf([0xff; 56]);
            assert!(!verdict(&other, &proof, "a commitment that is not a point"));
        }
        if m > 1 {
            let mut other = st.clone();
            other.V.swap(0, 1);
            assert!(!verdict(&other, &proof, "commitments in another order"));
        }

        // Another number of commitments.
        let mut other = st.clone();
        other.V.push(st.V[0]);
        assert!(!verdict(&other, &proof, "one commitment more"));
        let mut other = st.clone();
        other.V.pop();
        assert!(!verdict(&other, &proof, "one commitment less"));
        let mut other = st.clone();
        other.V.extend(st.V.iter().cloned());
        assert!(!verdict(&other, &proof, "the commitments twice"));

        // Another bitsize: with the same commitments, and with a number
        // of commitments that keeps the length n * m of the vectors.
        for other_n in [8usize, 16, 32, 64] {
            if other_n == n {
                continue;
            }
            let mut other = st.clone();
            other.n = other_n;
            assert!(!verdict(&other, &proof, "another bitsize"));

            let other_m = n * m / other_n;
            if (1..=8).contains(&other_m) && other_m * other_n == n * m {
                let mut other = st.clone();
                other.n = other_n;
                other.V = (0..other_m).map(|j| st.V[j % m]).collect();
                assert!(!verdict(
                    &other,
                    &proof,
                    "another bitsize, same vector length"
                ));
            }
        }

        // Other Pedersen bases.
        let mut other = st.clone();
        std::mem::swap(&mut other.B, &mut other.B_blinding);
        assert!(!verdict(&other, &proof, "the Pedersen bases exchanged"));
        let mut other = st.clone();
        other.B_blinding = other_point;
        assert!(!verdict(&other, &proof, "another blinding base"));
        let mut other = st.clone();
        other.B = other_point;
        assert!(!verdict(&other, &proof, "another value base"));
    }
}

#[test]
fn a_proof_made_with_the_generators_of_another_party_is_rejected() {
    // A single party that takes position 1 uses the generators and the
    // challenge offsets of the second party; the dealer and the verifier
    // of a proof for one value use those of the first.
    let pc_gens = PedersenGens::default();
    let mut rng = rng(7);
    let n = 8usize;

    let run = |position: usize, checked: bool, rng: &mut ChaCha20Rng| {
        let mut t = Transcript::new(b"position");
        let dealer = Dealer::new(bp_gens(), &pc_gens, &mut t, n, 1).expect("valid parameters");
        let party =
            Party::new(bp_gens(), &pc_gens, 77, Scalar::random(rng), n).expect("valid parameters");
        let (party, bit_commitment) = party
            .assign_position_with_rng(position, rng)
            .expect("there are generators for the position");
        let V = pc_gens_commitment(&bit_commitment);
        let (dealer, bit_challenge) = dealer
            .receive_bit_commitments(vec![bit_commitment])
            .expect("one commitment");
        let (party, poly_commitment) = party.apply_challenge_with_rng(&bit_challenge, rng);
        let (dealer, poly_challenge) = dealer
            .receive_poly_commitments(vec![poly_commitment])
            .expect("one commitment");
        let share = party
            .apply_challenge(&poly_challenge)
            .expect("x is not zero");
        let proof = if checked {
            dealer.receive_shares_with_rng(&[share], rng)
        } else {
            dealer.receive_trusted_shares(&[share])
        };
        (V, proof)
    };

    // Position 0 is the honest run.
    let (V, proof) = run(0, true, &mut rng);
    let st = Statement {
        label: b"position",
        n,
        V: vec![V],
        B: pc_gens.B,
        B_blinding: pc_gens.B_blinding,
    };
    assert!(verdict(
        &st,
        &proof.expect("an honest share").to_bytes(),
        "honest run"
    ));

    // Position 1: the checking dealer blames the party ...
    let (_, proof) = run(1, true, &mut rng);
    match proof {
        Err(MPCError::MalformedProofShares { bad_shares }) => assert_eq!(bad_shares, vec![0]),
        other => panic!("unexpected result {:?}", other.map(|p| p.to_bytes())),
    }
    // ... and the trusting dealer hands out a proof that does not verify.
    let (V, proof) = run(1, false, &mut rng);
    let st = Statement {
        label: b"position",
        n,
        V: vec![V],
        B: pc_gens.B,
        B_blinding: pc_gens.B_blinding,
    };
    assert!(!verdict(
        &st,
        &proof.expect("shares of the right size").to_bytes(),
        "the generators of another party"
    ));
}

/// The value commitment inside a `BitCommitment`.  Its fields are not
/// public, so it is read from the serialized message, whose first 56
/// bytes it is.
fn pc_gens_commitment(
    bit_commitment: &bulletproofs::range_proof_mpc::messages::BitCommitment,
) -> CompressedDecaf {
    let bytes = bincode::serialize(bit_commitment).expect("a message serializes");
    assert_eq!(bytes.len(), 3 * 56);
    CompressedDecaf::from_slice(&bytes[..56]).expect("56 bytes")
}

#[test]
fn arbitrary_bytes_are_rejected_without_a_panic() {
    let mut rng = rng(8);
    let (st, proof) = prove(b"garbage", 8, &[200], &mut rng);

    // Random strings of many lengths, among them every valid length.
    for len in (0..=(9 + 2 * 9) * 56)
        .step_by(7)
        .chain((0..=27).map(|e| e * 56))
    {
        let mut bytes = vec![0u8; len];
        rng.fill_bytes(&mut bytes);
        assert!(!verdict(&st, &bytes, "random bytes"), "length {len}");

        // Small values pass for canonical scalars and reach verification.
        let small: Vec<u8> = bytes.iter().map(|b| b & 1).collect();
        assert!(
            !verdict(&st, &small, "bytes of zeros and ones"),
            "length {len}"
        );
    }

    // The right frame around wrong content: valid points and canonical
    // scalars that have nothing to do with each other.
    let point = DecafPoint::hash_from_bytes::<sha3::Shake256>(b"frame").compress();
    for k in [0usize, 1, 2, 3, 4, 5, 6, 31] {
        let mut bytes = Vec::new();
        for _ in 0..4 {
            bytes.extend_from_slice(point.as_bytes());
        }
        for _ in 0..3 {
            bytes.extend_from_slice(Scalar::random(&mut rng).as_bytes());
        }
        for _ in 0..2 * k {
            bytes.extend_from_slice(point.as_bytes());
        }
        for _ in 0..2 {
            bytes.extend_from_slice(Scalar::random(&mut rng).as_bytes());
        }
        assert!(!verdict(&st, &bytes, "a well-formed frame"), "k = {k}");
    }

    // A real proof in front of the wrong number of commitments, none
    // included.
    for m in [0usize, 3, 5, 6, 7, 8] {
        let mut other = st.clone();
        other.V = (0..m).map(|_| st.V[0]).collect();
        assert!(
            !verdict(&other, &proof, "a number of commitments"),
            "m = {m}"
        );
    }
}

#[test]
fn the_verifier_reports_its_parameters_before_the_proof() {
    let mut rng = rng(9);
    let (st, proof) = prove(b"parameters", 8, &[1], &mut rng);
    let proof = RangeProof::from_bytes(&proof).expect("a proof");
    let pc_gens = PedersenGens::default();

    for n in [0usize, 1, 7, 9, 24, 63, 65, 128, usize::MAX] {
        let mut t = Transcript::new(b"parameters");
        assert_eq!(
            proof.verify_multiple(bp_gens(), &pc_gens, &mut t, &st.V, n),
            Err(ProofError::InvalidBitsize),
            "n = {n}"
        );
    }

    // More commitments than there are parties with generators.
    let many: Vec<CompressedDecaf> = (0..9).map(|_| st.V[0]).collect();
    let mut t = Transcript::new(b"parameters");
    assert_eq!(
        proof.verify_multiple(bp_gens(), &pc_gens, &mut t, &many, 8),
        Err(ProofError::InvalidGeneratorsLength)
    );

    // Fewer generators than bits.
    let short = BulletproofGens::new(4, 1);
    let mut t = Transcript::new(b"parameters");
    assert_eq!(
        proof.verify_multiple(&short, &pc_gens, &mut t, &st.V, 8),
        Err(ProofError::InvalidGeneratorsLength)
    );
}

#[test]
fn the_prover_refuses_invalid_parameters() {
    let pc_gens = PedersenGens::default();
    let mut rng = rng(10);
    let blindings: Vec<Scalar> = (0..9).map(|_| Scalar::random(&mut rng)).collect();
    let values = [1u64; 9];

    let mut prove = |values: &[u64], blindings: &[Scalar], n: usize| {
        let mut t = Transcript::new(b"refuse");
        RangeProof::prove_multiple_with_rng(
            bp_gens(),
            &pc_gens,
            &mut t,
            values,
            blindings,
            n,
            &mut rng,
        )
        .map(|_| ())
    };

    assert_eq!(
        prove(&values[..2], &blindings[..1], 8),
        Err(ProofError::WrongNumBlindingFactors)
    );
    for n in [0usize, 1, 4, 12, 63, 65, 128] {
        assert_eq!(
            prove(&values[..1], &blindings[..1], n),
            Err(ProofError::InvalidBitsize)
        );
    }
    for m in [0usize, 3, 5, 6, 7] {
        assert_eq!(
            prove(&values[..m], &blindings[..m], 8),
            Err(ProofError::InvalidAggregation)
        );
    }
    // Nine values are not a power of two; sixteen would need more parties.
    let sixteen = [1u64; 16];
    let sixteen_blindings = [Scalar::ONE; 16];
    assert_eq!(
        prove(&sixteen, &sixteen_blindings, 8),
        Err(ProofError::InvalidGeneratorsLength)
    );
}
