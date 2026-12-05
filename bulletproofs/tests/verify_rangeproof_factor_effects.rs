//! What the range proof verifier does around its random factor.
//!
//! The factor that joins the two equations of the verifier is drawn from
//! a generator that is keyed with the transcript and reseeded from the
//! caller's source of randomness (`docs/range-proof-protocol.md`).  The
//! tests of `verify_rangeproof_factor_attack` are about what a prover
//! can do with a source it knows.  These are about everything else:
//!
//! * whatever the source is, proofs that are right are accepted and
//!   proofs that were damaged are refused, for single and aggregated
//!   proofs, and by a dealer that checks the shares of its parties;
//! * the transcript of the caller is left where the proof ends.  The
//!   generator of the factor is made from a copy of the transcript, so a
//!   caller that goes on with its transcript reads what it would read
//!   after a verifier that takes its factor from the source as it comes;
//! * the caller's source is asked once, for 32 bytes.

#![allow(non_snake_case)]

mod soundness_support;
mod verify_rangeproof_factor_kit;

use std::sync::OnceLock;

use bulletproofs::range_proof_mpc::dealer::Dealer;
use bulletproofs::range_proof_mpc::messages::ProofShare;
use bulletproofs::range_proof_mpc::party::Party;
use bulletproofs::range_proof_mpc::MPCError;
use bulletproofs::{BulletproofGens, PedersenGens, ProofError, RangeProof};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};

use verify_rangeproof_factor_kit::*;

const LABEL: &[u8] = b"around the factor";

fn bp_gens() -> &'static BulletproofGens {
    static GENS: OnceLock<BulletproofGens> = OnceLock::new();
    GENS.get_or_init(|| BulletproofGens::new(64, 8))
}

/// Sources that a prover can predict.
fn sources() -> Vec<(&'static str, Fixed)> {
    let mut random = [0u8; 32];
    ChaCha20Rng::seed_from_u64(99).fill_bytes(&mut random);
    vec![
        ("zeros", Fixed([0u8; 32])),
        ("ones", Fixed([1u8; 32])),
        ("0xff", Fixed([0xff; 32])),
        ("fixed bytes", Fixed(random)),
    ]
}

/// A proof of the crate for `m` values of `n` bits, with its commitments.
fn prove_with_the_crate(n: usize, m: usize, seed: u64) -> (Vec<CompressedDecaf>, Vec<u8>) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let values: Vec<u64> = (0..m)
        .map(|_| rng.next_u64() & (u64::MAX >> (64 - n)))
        .collect();
    let blindings: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut rng)).collect();
    let (proof, commitments) = RangeProof::prove_multiple_with_rng(
        bp_gens(),
        &PedersenGens::default(),
        &mut Transcript::new(LABEL),
        &values,
        &blindings,
        n,
        &mut rng,
    )
    .expect("valid parameters");
    (commitments, proof.to_bytes())
}

/// The verdict of the crate on `proof`, and the transcript it leaves.
fn verify<R: RngCore + CryptoRng>(
    n: usize,
    commitments: &[CompressedDecaf],
    proof: &[u8],
    source: &mut R,
) -> (Result<(), ProofError>, Transcript) {
    let mut transcript = Transcript::new(LABEL);
    let result = RangeProof::from_bytes(proof).and_then(|proof| {
        proof.verify_multiple_with_rng(
            bp_gens(),
            &PedersenGens::default(),
            &mut transcript,
            commitments,
            n,
            source,
        )
    });
    (result, transcript)
}

/// What a caller reads from its transcript when it goes on with it.
fn read_on(mut transcript: Transcript) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    transcript.challenge_bytes(b"what comes next", &mut bytes);
    bytes
}

#[test]
fn honest_proofs_are_accepted_whatever_the_source() {
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    for n in [8usize, 16, 32, 64] {
        for m in [1usize, 2, 4, 8] {
            let (commitments, bytes) = prove_with_the_crate(n, m, (n * 100 + m) as u64);
            let what = format!("n = {n}, m = {m}");

            for (name, source) in sources() {
                let (result, _) = verify(n, &commitments, &bytes, &mut source.clone());
                assert_eq!(result, Ok(()), "{what}, source {name}");
            }
            let (result, _) = verify(n, &commitments, &bytes, &mut rng);
            assert_eq!(result, Ok(()), "{what}");

            // The functions that are built on verify_multiple_with_rng.
            let proof = RangeProof::from_bytes(&bytes).expect("a well-formed proof");
            let mut t = Transcript::new(LABEL);
            assert_eq!(
                proof.verify_multiple(bp_gens(), &pc_gens, &mut t, &commitments, n),
                Ok(()),
                "{what}"
            );
            if m == 1 {
                let V = &commitments[0];
                let mut t = Transcript::new(LABEL);
                assert_eq!(
                    proof.verify_single(bp_gens(), &pc_gens, &mut t, V, n),
                    Ok(()),
                    "{what}"
                );
                for (name, source) in sources() {
                    let mut t = Transcript::new(LABEL);
                    assert_eq!(
                        proof.verify_single_with_rng(
                            bp_gens(),
                            &pc_gens,
                            &mut t,
                            V,
                            n,
                            &mut source.clone()
                        ),
                        Ok(()),
                        "{what}, source {name}"
                    );
                }
            }
        }
    }
}

// With a source that the prover knows, the check rests on the transcript
// alone.  It must still refuse every proof that a verifier with a good
// source refuses.
#[test]
fn damaged_proofs_are_refused_whatever_the_source() {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    for (n, m) in [(8usize, 1usize), (8, 2)] {
        let (commitments, bytes) = prove_with_the_crate(n, m, 20 + m as u64);

        // Elements 4, 5, 6 and the last two are scalars; the rest are points.
        let count = bytes.len() / ELEMENT;
        let scalars = [4, 5, 6, count - 2, count - 1];
        let points: Vec<usize> = (0..4).chain(7..count - 2).collect();

        for (what, bad) in mutations(&bytes, &scalars, &points) {
            for (name, source) in sources() {
                let (result, _) = verify(n, &commitments, &bad, &mut source.clone());
                assert!(
                    result.is_err(),
                    "accepted with source {name}: {what} (n = {n}, m = {m})"
                );
            }
            let (result, _) = verify(n, &commitments, &bad, &mut rng);
            assert!(result.is_err(), "accepted: {what} (n = {n}, m = {m})");
        }

        // Each commitment replaced by another one.
        for j in 0..m {
            let mut others = commitments.clone();
            others[j] = PedersenGens::default()
                .commit(Scalar::from(1u64), Scalar::from(j as u64))
                .compress();
            for (name, source) in sources() {
                let (result, _) = verify(n, &others, &bytes, &mut source.clone());
                assert!(result.is_err(), "commitment {j}, source {name}");
            }
        }
    }
}

/// Takes `k` away from the `t_x_blinding` of a share and adds `c * k` to
/// its `e_blinding`.  A share is serialized as t_x, t_x_blinding,
/// e_blinding and the two vectors.
fn move_blinding(share: &ProofShare, k: Scalar, c: Scalar) -> ProofShare {
    let mut bytes = bincode::serialize(share).expect("a share can be serialized");
    let read = |bytes: &[u8], i: usize| -> Scalar {
        let mut element = [0u8; ELEMENT];
        element.copy_from_slice(&bytes[i * ELEMENT..(i + 1) * ELEMENT]);
        scalar(&element).expect("a canonical scalar")
    };
    let t_x_blinding = read(&bytes, 1) - k;
    let e_blinding = read(&bytes, 2) + c * k;
    bytes[ELEMENT..2 * ELEMENT].copy_from_slice(t_x_blinding.as_bytes());
    bytes[2 * ELEMENT..3 * ELEMENT].copy_from_slice(e_blinding.as_bytes());
    bincode::deserialize(&bytes).expect("the scalars are canonical")
}

/// Two parties and a dealer that checks their shares with `source`.
/// The second party puts its share through `move_blinding(_, k, c)`.
fn aggregate<R: RngCore + CryptoRng>(
    source: &mut R,
    k: Scalar,
    c: Scalar,
) -> (Vec<CompressedDecaf>, Result<RangeProof, MPCError>) {
    let n = 8;
    let pc_gens = PedersenGens::default();
    let mut rng = ChaCha20Rng::seed_from_u64(30);
    let mut transcript = Transcript::new(LABEL);

    let dealer = Dealer::new(bp_gens(), &pc_gens, &mut transcript, n, 2).expect("valid parameters");
    let mut parties = Vec::new();
    let mut bit_commitments = Vec::new();
    let mut commitments = Vec::new();
    for (j, v) in [200u64, 7].into_iter().enumerate() {
        let v_blinding = Scalar::random(&mut rng);
        commitments.push(pc_gens.commit(Scalar::from(v), v_blinding).compress());
        let party = Party::new(bp_gens(), &pc_gens, v, v_blinding, n).expect("valid parameters");
        let (party, bit_commitment) = party
            .assign_position_with_rng(j, &mut rng)
            .expect("there are generators for the position");
        parties.push(party);
        bit_commitments.push(bit_commitment);
    }
    let (dealer, bit_challenge) = dealer
        .receive_bit_commitments(bit_commitments)
        .expect("one commitment for each party");

    let mut poly_commitments = Vec::new();
    let mut waiting = Vec::new();
    for party in parties {
        let (party, poly_commitment) = party.apply_challenge_with_rng(&bit_challenge, &mut rng);
        waiting.push(party);
        poly_commitments.push(poly_commitment);
    }
    let (dealer, poly_challenge) = dealer
        .receive_poly_commitments(poly_commitments)
        .expect("one commitment for each party");

    let mut shares: Vec<ProofShare> = waiting
        .into_iter()
        .map(|party| {
            party
                .apply_challenge(&poly_challenge)
                .expect("x is not zero")
        })
        .collect();
    shares[1] = move_blinding(&shares[1], k, c);

    (commitments, dealer.receive_shares_with_rng(&shares, source))
}

// The dealer verifies the proof it has put together with the source it
// is given.  A party that knows the source gains nothing by it.
#[test]
fn a_dealer_with_a_known_source_finds_the_party_that_cheats() {
    for (name, source) in sources() {
        // Nothing moved: the dealer hands out the proof, and it verifies.
        let mut counting = Counting::new(3);
        let (commitments, result) = aggregate(&mut counting, Scalar::ZERO, Scalar::ZERO);
        let proof = result.expect("the shares are right");
        assert_eq!((counting.calls, counting.bytes), (1, 32));
        let (commitments_again, result) =
            aggregate(&mut source.clone(), Scalar::ZERO, Scalar::ZERO);
        assert_eq!(commitments_again, commitments);
        assert_eq!(
            result.expect("the shares are right").to_bytes(),
            proof.to_bytes(),
            "{name}"
        );
        let (result, _) = verify(8, &commitments, &proof.to_bytes(), &mut source.clone());
        assert_eq!(result, Ok(()), "{name}");

        // A share made for the scalar that the source holds.
        let c = scalar_of(&source);
        for k in [Scalar::ONE, -Scalar::ONE, Scalar::from(1u64 << 40)] {
            let (_, result) = aggregate(&mut source.clone(), k, c);
            match result {
                Err(MPCError::MalformedProofShares { bad_shares }) => {
                    assert_eq!(bad_shares, vec![1usize], "{name}")
                }
                other => panic!("unexpected result of the dealer with source {name}: {other:?}"),
            }
        }
    }
}

// A caller may go on with its transcript after a verification, as a
// protocol does that has a range proof in the middle.  What it reads
// then must not depend on how the verifier came by its factor: the
// transcript has absorbed the commitments and the proof up to the last
// round of the inner product argument, and nothing else.  `replay`
// writes exactly those messages with literal labels, in the order in
// which the original verifier writes them.
#[test]
fn the_transcript_is_left_where_the_proof_ends() {
    let mut rng = ChaCha20Rng::seed_from_u64(4);
    for n in [8usize, 16, 32, 64] {
        for m in [1usize, 2, 4] {
            let (commitments, bytes) = prove_with_the_crate(n, m, (n * 10 + m) as u64);
            let what = format!("n = {n}, m = {m}");

            // A proof that is accepted, and one that is refused at the
            // very end: its last scalar is off by one.
            let mut refused = bytes.clone();
            let len = refused.len();
            let b = replay(LABEL, n, &commitments, &bytes).b;
            refused[len - ELEMENT..].copy_from_slice((b + Scalar::ONE).as_bytes());

            for (proof, accepted) in [(&bytes, true), (&refused, false)] {
                let expected = read_on(replay(LABEL, n, &commitments, proof).transcript);

                for (name, source) in sources() {
                    let (result, transcript) = verify(n, &commitments, proof, &mut source.clone());
                    assert_eq!(result.is_ok(), accepted, "{what}, source {name}");
                    assert_eq!(read_on(transcript), expected, "{what}, source {name}");
                }
                let (result, transcript) = verify(n, &commitments, proof, &mut rng);
                assert_eq!(result.is_ok(), accepted, "{what}");
                assert_eq!(read_on(transcript), expected, "{what}");
            }

            // The last two scalars leave no trace in the transcript.
            assert_eq!(
                read_on(replay(LABEL, n, &commitments, &bytes).transcript),
                read_on(replay(LABEL, n, &commitments, &refused).transcript),
                "{what}"
            );
        }
    }
}

/// The proof of `the_transcript_after_a_fixed_proof`: made by the prover
/// of the kit, which draws its blinding from a seeded generator.
fn fixed_proof() -> Made {
    prove(LABEL, &bits(0xc3, 8), 2026, &Cheat::none())
}

// The same with bytes written down, so that a change of the messages or
// of their order shows even if the replay of the kit were changed with
// it.  The values come from `print_the_transcript_after_a_fixed_proof`:
//
//     cargo test -p bulletproofs --test verify_rangeproof_factor_effects \
//         -- --ignored --nocapture print_the_transcript_after_a_fixed_proof
#[test]
fn the_transcript_after_a_fixed_proof() {
    const PROOF_SHAKE: &str = "7b05ba2a1558f78286d211336de8391a0dfc92b30d80e6f59071037807fc60ce";
    const NEXT: &str = "0907ad832671ea54bd89f5f8c433400eed2c9a5d6392500b57def9495bfaab93";

    let made = fixed_proof();
    assert_eq!(hex::encode(digest_of(&made)), PROOF_SHAKE);

    for (name, source) in sources() {
        let (result, transcript) = verify(8, &[made.V], &made.proof, &mut source.clone());
        assert_eq!(result, Ok(()), "{name}");
        assert_eq!(hex::encode(read_on(transcript)), NEXT, "{name}");
    }
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    let (result, transcript) = verify(8, &[made.V], &made.proof, &mut rng);
    assert_eq!(result, Ok(()));
    assert_eq!(hex::encode(read_on(transcript)), NEXT);
}

/// 32 bytes of SHAKE256 over the commitment and the proof.
fn digest_of(made: &Made) -> [u8; 32] {
    use digest::{ExtendableOutput, Update, XofReader};
    let mut shake = sha3::Shake256::default();
    shake.update(made.V.as_bytes());
    shake.update(&made.proof);
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

#[test]
#[ignore]
fn print_the_transcript_after_a_fixed_proof() {
    let made = fixed_proof();
    println!("PROOF_SHAKE = {}", hex::encode(digest_of(&made)));
    let (result, transcript) = verify(8, &[made.V], &made.proof, &mut Fixed([0u8; 32]));
    assert_eq!(result, Ok(()));
    println!("NEXT = {}", hex::encode(read_on(transcript)));
}

// The verifier asks its source once, for the 32 bytes that Merlin takes
// to reseed the generator of the factor.
#[test]
fn the_source_is_asked_once_for_32_bytes() {
    for (n, m) in [(8usize, 1usize), (16, 2), (64, 8)] {
        let (commitments, bytes) = prove_with_the_crate(n, m, (n + m) as u64);

        let mut source = Counting::new(6);
        let (result, _) = verify(n, &commitments, &bytes, &mut source);
        assert_eq!(result, Ok(()));
        assert_eq!((source.calls, source.bytes), (1, 32), "n = {n}, m = {m}");

        // A proof that is refused by the sum has cost as much.
        let mut refused = bytes.clone();
        let len = refused.len();
        let b = replay(LABEL, n, &commitments, &bytes).b;
        refused[len - ELEMENT..].copy_from_slice((b + Scalar::ONE).as_bytes());
        let mut source = Counting::new(6);
        let (result, _) = verify(n, &commitments, &refused, &mut source);
        assert_eq!(result, Err(ProofError::VerificationError));
        assert_eq!((source.calls, source.bytes), (1, 32), "n = {n}, m = {m}");
    }

    // Parameters that are refused cost nothing.
    let (commitments, bytes) = prove_with_the_crate(8, 1, 7);
    let mut source = Counting::new(6);
    let (result, _) = verify(7, &commitments, &bytes, &mut source);
    assert_eq!(result, Err(ProofError::InvalidBitsize));
    assert_eq!((source.calls, source.bytes), (0, 0));
}
