//! The random factor that joins the two equations of the range proof
//! verifier.
//!
//! The verifier has two equations to check, the one of `t(x)` and the one
//! of the inner product argument (`docs/range-proof-protocol.md`).  It
//! takes a scalar `c` and checks the second equation plus `c` times the
//! first as a single sum.  Both equations have a term in `B_blinding`,
//! and in the sum the two terms meet in one coefficient:
//!
//! ```text
//! -e_blinding - c * t_x_blinding
//! ```
//!
//! A prover who takes `k` away from `t_x_blinding` and adds `c * k` to
//! `e_blinding` before the inner product argument is made leaves this
//! coefficient as it was, for this one `c` and for no other.  The
//! equation of `t(x)` is then false by `k B_blinding`, and unless `c` is
//! zero the other equation is false as well; only their sum holds.  Such
//! a proof must be refused, and what refuses it is that the prover does
//! not know `c` while it makes the proof.
//!
//! The verifier is given a source of randomness for the factor.  It does
//! not use what the source gives as the factor: it draws `c` from a
//! generator that is keyed with the transcript, which has absorbed the
//! proof by then, and reseeded from the source.  A prover that knows
//! every byte the source will give does not know `c` before its proof is
//! complete, and a proof made for the scalar that the source holds is a
//! proof made for the wrong factor.  The original takes the factor from
//! the source as it comes, and so did this crate at first: a verifier
//! whose source the prover could predict then accepted such proofs.
//!
//! The proofs are made through the aggregation protocol of the crate
//! with one party.  The party's share is changed in its serialized form
//! and given to the dealer as a trusted share, so that the dealer writes
//! the changed scalars to the transcript and makes the inner product
//! argument after them, as a prover that cheats would.  What such a proof
//! is worth is read off the two equations themselves, which the tests
//! compute with the helpers of `soundness_support` and nothing of the
//! crate.

#![allow(non_snake_case)]

mod soundness_support;

use bulletproofs::range_proof_mpc::dealer::Dealer;
use bulletproofs::range_proof_mpc::messages::ProofShare;
use bulletproofs::range_proof_mpc::party::Party;
use bulletproofs::range_proof_mpc::MPCError;
use bulletproofs::{BulletproofGens, PedersenGens, ProofError, RangeProof};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::IsIdentity;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};

use soundness_support::*;

const LABEL: &[u8] = b"the weight of the two equations";

/// The bitsize of the proofs.
const N: usize = 8;

/// A source of "randomness" that a prover can predict: every request is
/// answered with the bytes of the scalar it holds, followed by zeros.
/// `Scalar::random` draws that scalar from it.
struct Fixed(Scalar);

impl RngCore for Fixed {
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
        dest.fill(0);
        let len = dest.len().min(ELEMENT);
        dest[..len].copy_from_slice(&self.0.as_bytes()[..len]);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// Only so that the verifier takes it.
impl CryptoRng for Fixed {}

/// Takes `k` away from the `t_x_blinding` of a share and adds `c * k` to
/// its `e_blinding`.
fn move_blinding(share: &ProofShare, k: Scalar, c: Scalar) -> ProofShare {
    // A share is serialized as t_x, t_x_blinding, e_blinding and the two
    // vectors.
    let mut bytes = bincode::serialize(share).expect("a share can be serialized");
    let read = |bytes: &[u8], i: usize| -> Scalar {
        let mut element = [0u8; ELEMENT];
        element.copy_from_slice(&bytes[i * ELEMENT..(i + 1) * ELEMENT]);
        Option::<Scalar>::from(Scalar::from_canonical_bytes(element)).expect("a canonical scalar")
    };
    let t_x_blinding = read(&bytes, 1) - k;
    let e_blinding = read(&bytes, 2) + c * k;
    bytes[ELEMENT..2 * ELEMENT].copy_from_slice(t_x_blinding.as_bytes());
    bytes[2 * ELEMENT..3 * ELEMENT].copy_from_slice(e_blinding.as_bytes());
    bincode::deserialize(&bytes).expect("the scalars are canonical")
}

/// A proof for one value in the range, made by a party whose share was
/// put through `move_blinding(_, k, c)`, with the commitment it is for.
struct Made {
    V: CompressedDecaf,
    /// The proof of a dealer that does not check the share.
    proof: RangeProof,
    /// What a dealer that checks the share makes of it.
    checked: Result<RangeProof, MPCError>,
}

fn make(seed: u64, k: Scalar, c: Scalar) -> Made {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(N, 1);

    // The protocol is run twice with the same randomness, once for each
    // kind of dealer: a dealer is used up by the shares it receives.
    let run = |trusting: bool| -> (CompressedDecaf, Result<RangeProof, MPCError>) {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let v = rng.next_u64() & 0xff;
        let v_blinding = Scalar::random(&mut rng);
        let V = pc_gens.commit(Scalar::from(v), v_blinding).compress();

        let mut transcript = Transcript::new(LABEL);
        let dealer =
            Dealer::new(&bp_gens, &pc_gens, &mut transcript, N, 1).expect("valid parameters");
        let party = Party::new(&bp_gens, &pc_gens, v, v_blinding, N).expect("valid parameters");
        let (party, bit_commitment) = party
            .assign_position_with_rng(0, &mut rng)
            .expect("there are generators for the position");
        let (dealer, bit_challenge) = dealer
            .receive_bit_commitments(vec![bit_commitment])
            .expect("one commitment for the one party");
        let (party, poly_commitment) = party.apply_challenge_with_rng(&bit_challenge, &mut rng);
        let (dealer, poly_challenge) = dealer
            .receive_poly_commitments(vec![poly_commitment])
            .expect("one commitment for the one party");
        let share = party
            .apply_challenge(&poly_challenge)
            .expect("x is not zero");
        let shares = [move_blinding(&share, k, c)];

        let result = if trusting {
            dealer.receive_trusted_shares(&shares)
        } else {
            dealer.receive_shares_with_rng(&shares, &mut rng)
        };
        (V, result)
    };

    let (V, trusted) = run(true);
    let (V_again, checked) = run(false);
    assert_eq!(V, V_again);
    Made {
        V,
        proof: trusted.expect("a trusted share is not checked"),
        checked,
    }
}

/// The verdict of the verifier when its source of randomness is `source`.
fn verify<R: RngCore + CryptoRng>(made: &Made, source: &mut R) -> Result<(), ProofError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(N, 1);
    let mut transcript = Transcript::new(LABEL);
    made.proof
        .verify_single_with_rng(&bp_gens, &pc_gens, &mut transcript, &made.V, N, source)
}

/// The two equations of the verifier for one proof, worked out apart
/// from each other and without the crate.
struct Equations {
    /// The right side of the equation of `t(x)` minus its left side: the
    /// identity if the equation holds.
    first: DecafPoint,
    /// The statement of the inner product argument,
    /// `P' = <a, G> + <b, H'> + <a, b> Q`, and the transcript at the
    /// point where the argument begins.
    transcript: Transcript,
    G: Vec<DecafPoint>,
    H_prime: Vec<DecafPoint>,
    Q: DecafPoint,
    P_prime: DecafPoint,
    ipp: Ipp,
}

impl Equations {
    /// Follows `docs/range-proof-protocol.md` for one value of `N` bits.
    fn of(made: &Made) -> Equations {
        // {A, S, T_1, T_2, t(x), t~(x), e~, L_k, R_k, ..., L_1, R_1, a, b}
        let elems = elements(&made.proof.to_bytes()).expect("whole elements");
        let point = |i: usize| CompressedDecaf(elems[i]);
        let number = |i: usize| scalar(&elems[i]).expect("a canonical scalar");
        let (t_x, t_x_blinding, e_blinding) = (number(4), number(5), number(6));
        let ipp = parse_ipp(&elems[7..]).expect("an inner product argument");

        let mut t = Transcript::new(LABEL);
        t.append_message(b"dom-sep", b"rangeproof v1");
        t.append_u64(b"n", N as u64);
        t.append_u64(b"m", 1);
        t.append_message(b"V", made.V.as_bytes());
        t.append_message(b"A", point(0).as_bytes());
        t.append_message(b"S", point(1).as_bytes());
        let y = challenge(&mut t, b"y");
        let z = challenge(&mut t, b"z");
        t.append_message(b"T_1", point(2).as_bytes());
        t.append_message(b"T_2", point(3).as_bytes());
        let x = challenge(&mut t, b"x");
        t.append_message(b"t_x", t_x.as_bytes());
        t.append_message(b"t_x_blinding", t_x_blinding.as_bytes());
        t.append_message(b"e_blinding", e_blinding.as_bytes());
        let w = challenge(&mut t, b"w");

        let decode = |p: CompressedDecaf| p.decompress().expect("a group element");
        let V = decode(made.V);
        let (A, S, T_1, T_2) = (
            decode(point(0)),
            decode(point(1)),
            decode(point(2)),
            decode(point(3)),
        );
        let (B, B_blinding) = pedersen_bases();
        let G = chain(b'G', 0, N);
        let H = chain(b'H', 0, N);

        let zz = z * z;
        let y_pow = powers(&y, N);
        let two_pow = powers(&Scalar::from(2u64), N);

        // t(x) B + t~(x) B~ = z^2 V + delta(y,z) B + x T_1 + x^2 T_2,
        // delta(y,z) = (z - z^2) <1, y^n> - z^3 <1, 2^n>
        let sum_y: Scalar = y_pow.iter().sum();
        let sum_2: Scalar = two_pow.iter().sum();
        let delta = (z - zz) * sum_y - zz * z * sum_2;
        let right = V * zz + B * delta + T_1 * x + T_2 * (x * x);
        let left = B * t_x + B_blinding * t_x_blinding;

        // P = -e~ B~ + A + x S - z <1, G> + <z y^n + z^2 2^n, H'>,
        // with H' = y^(-n) o H.
        let y_inv_pow = powers(&y.invert(), N);
        let H_prime: Vec<DecafPoint> = H.iter().zip(&y_inv_pow).map(|(h, e)| h * e).collect();
        let mut P = A + S * x - B_blinding * e_blinding;
        for i in 0..N {
            P -= G[i] * z;
            P += H_prime[i] * (z * y_pow[i] + zz * two_pow[i]);
        }
        let Q = B * w;

        Equations {
            first: right - left,
            transcript: t,
            G,
            H_prime,
            Q,
            P_prime: P + Q * t_x,
            ipp,
        }
    }

    /// Whether the second equation plus `c` times the first holds.
    fn sum_holds(&self, c: Scalar) -> bool {
        ipp_fold_verify(
            &mut self.transcript.clone(),
            self.G.clone(),
            self.H_prime.clone(),
            &self.Q,
            self.P_prime + self.first * c,
            &self.ipp,
        )
    }

    fn first_holds(&self) -> bool {
        self.first.is_identity()
    }

    fn second_holds(&self) -> bool {
        self.sum_holds(Scalar::ZERO)
    }
}

/// The factors that the tests try: the ones a careless verifier would
/// use, and two that mean nothing.
fn factors(rng: &mut ChaCha20Rng) -> [Scalar; 5] {
    [
        Scalar::ZERO,
        Scalar::ONE,
        -Scalar::ONE,
        Scalar::from(2u64),
        Scalar::random(rng),
    ]
}

#[test]
fn the_fixed_source_gives_the_scalar_it_holds() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    for c in factors(&mut rng) {
        assert_eq!(Scalar::random(&mut Fixed(c)), c);
    }
}

#[test]
fn an_honest_proof_is_accepted_whatever_the_source() {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    // Nothing is moved: with k = 0 the share goes through unchanged.
    let made = make(20, Scalar::ZERO, Scalar::ONE);
    assert!(made.checked.is_ok());

    // Each equation holds, and so does every sum of the two.
    let equations = Equations::of(&made);
    assert!(equations.first_holds());
    assert!(equations.second_holds());

    assert_eq!(verify(&made, &mut rng), Ok(()));
    for c in factors(&mut rng) {
        assert!(equations.sum_holds(c));
        assert_eq!(verify(&made, &mut Fixed(c)), Ok(()));
    }
}

#[test]
fn a_proof_made_for_a_factor_the_prover_knows_is_refused() {
    let (_, B_blinding) = pedersen_bases();
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    for (i, c) in factors(&mut rng).into_iter().enumerate() {
        for k in [Scalar::ONE, -Scalar::ONE, Scalar::random(&mut rng)] {
            let made = make(30 + i as u64, k, c);

            // The proof is what it is meant to be.  The equation of t(x)
            // is false by k B_blinding, the other one is false unless c
            // is zero, and of all their sums the one with the factor c
            // holds and no other.
            let equations = Equations::of(&made);
            assert_eq!(equations.first, B_blinding * k, "factor {i}");
            assert!(!equations.first_holds(), "factor {i}");
            assert_eq!(equations.second_holds(), c == Scalar::ZERO, "factor {i}");
            assert!(equations.sum_holds(c), "factor {i}");
            for (j, other) in factors(&mut rng).into_iter().enumerate() {
                if other != c {
                    assert!(
                        !equations.sum_holds(other),
                        "made for factor {i}, summed with factor {j}"
                    );
                }
            }

            // A verifier whose source holds c would accept the proof if
            // it took its factor from the source as it comes.  It does
            // not, and refuses.
            assert_eq!(
                verify(&made, &mut Fixed(c)),
                Err(ProofError::VerificationError),
                "factor {i}"
            );

            // The other sources that a prover can predict do no better
            // for it ...
            for (j, other) in factors(&mut rng).into_iter().enumerate() {
                assert_eq!(
                    verify(&made, &mut Fixed(other)),
                    Err(ProofError::VerificationError),
                    "made for factor {i}, verified with source {j}"
                );
            }
            // ... and neither does a source that it cannot predict.
            assert_eq!(
                verify(&made, &mut rng),
                Err(ProofError::VerificationError),
                "made for factor {i}"
            );

            // A dealer that checks the shares finds the party out.
            match &made.checked {
                Err(MPCError::MalformedProofShares { bad_shares }) => {
                    assert_eq!(bad_shares, &vec![0usize], "factor {i}")
                }
                other => panic!("unexpected result of the dealer: {other:?}"),
            }
        }
    }
}

/// A source that counts the bytes it is asked for.
struct Counting {
    inner: ChaCha20Rng,
    bytes: usize,
}

impl RngCore for Counting {
    fn next_u32(&mut self) -> u32 {
        self.bytes += 4;
        self.inner.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.bytes += 8;
        self.inner.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.bytes += dest.len();
        self.inner.fill_bytes(dest)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Counting {}

// The transcript is not all that the factor depends on: the verifier
// does read its source, so that with a good source the factor is random
// whatever the proof is.
#[test]
fn the_verifier_reads_its_source() {
    let made = make(40, Scalar::ZERO, Scalar::ONE);
    let mut source = Counting {
        inner: ChaCha20Rng::seed_from_u64(4),
        bytes: 0,
    };
    assert_eq!(verify(&made, &mut source), Ok(()));
    assert!(source.bytes >= 32, "{} bytes", source.bytes);
}
