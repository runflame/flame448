//! Security review tests: what verifiers and signing parties must turn
//! away, through the public API only.

#![allow(non_snake_case)]

use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use musig::{
    BatchVerifier, Multikey, Multimessage, Multisignature, MusigContext, MusigError, Signature,
    Signer, StarsigError, VerificationKey,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn keys(n: usize) -> Vec<Scalar> {
    (1..=n)
        .map(|i| Scalar::from_bytes_mod_order_wide(&[i as u8; 112]))
        .collect()
}

fn pubkeys(privkeys: &[Scalar]) -> Vec<VerificationKey> {
    privkeys.iter().map(VerificationKey::from_secret).collect()
}

fn transcript() -> Transcript {
    Transcript::new(b"security review")
}

/// Single and batch verification must agree on every multi-message
/// signature.
fn accepted_multi(sig: &Signature, t: &Transcript, pairs: &[(VerificationKey, &str)]) -> bool {
    let single = sig.verify_multi(&mut t.clone(), pairs.to_vec());
    let mut batch = BatchVerifier::new(rng(0xb1));
    sig.verify_multi_batched(&mut t.clone(), pairs.to_vec(), &mut batch);
    match (single, batch.verify()) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

/// Runs the three rounds with every party honest and returns the signature.
fn sign_together<C: MusigContext + Clone>(privkeys: &[Scalar], context: &C) -> Signature {
    let mut transcripts = vec![transcript(); privkeys.len()];
    let (parties, precommitments): (Vec<_>, Vec<_>) = privkeys
        .iter()
        .zip(transcripts.iter_mut())
        .enumerate()
        .map(|(i, (x, t))| Signer::start(t, i, *x, context.clone()))
        .unzip();
    let (parties, commitments): (Vec<_>, Vec<_>) = parties
        .into_iter()
        .map(|p| p.receive_precommitments(precommitments.clone()))
        .unzip();
    let (parties, shares): (Vec<_>, Vec<_>) = parties
        .into_iter()
        .map(|p| {
            p.receive_commitments(commitments.clone())
                .expect("honest commitments")
        })
        .unzip();
    let signatures: Vec<Signature> = parties
        .into_iter()
        .map(|p| p.receive_shares(shares.clone()).expect("honest shares"))
        .collect();
    for sig in &signatures {
        assert_eq!(sig.to_bytes(), signatures[0].to_bytes());
    }
    signatures[0]
}

#[test]
fn multimessage_signature_covers_every_pair_in_order() {
    let privkeys = keys(3);
    let X = pubkeys(&privkeys);
    let pairs = vec![(X[0], "one"), (X[1], "two"), (X[2], "three")];

    let sig = Signature::sign_multi(&privkeys, pairs.clone(), &mut transcript()).unwrap();
    assert!(accepted_multi(&sig, &transcript(), &pairs));

    // Messages exchanged between two keys.
    let swapped = vec![(X[0], "two"), (X[1], "one"), (X[2], "three")];
    // Pairs in another order.
    let reordered = vec![(X[1], "two"), (X[0], "one"), (X[2], "three")];
    // A pair left out, at either end.
    let without_last = pairs[..2].to_vec();
    let without_first = pairs[1..].to_vec();
    // One key standing in for another, and a pair said twice.
    let repeated_key = vec![(X[0], "one"), (X[0], "two"), (X[2], "three")];
    let repeated_pair = vec![
        (X[0], "one"),
        (X[1], "two"),
        (X[2], "three"),
        (X[2], "three"),
    ];
    // One message changed.
    let changed = vec![(X[0], "one"), (X[1], "two"), (X[2], "thre")];

    for (i, other) in [
        swapped,
        reordered,
        without_last,
        without_first,
        repeated_key,
        repeated_pair,
        changed,
    ]
    .iter()
    .enumerate()
    {
        assert!(!accepted_multi(&sig, &transcript(), other), "case {}", i);
    }

    // Another common message.
    assert!(!accepted_multi(
        &sig,
        &Transcript::new(b"something else"),
        &pairs
    ));

    // A key that is no group element.
    let mut undecodable = pairs.clone();
    undecodable[1].0 = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]));
    assert!(!accepted_multi(&sig, &transcript(), &undecodable));
}

#[test]
fn sign_multi_checks_its_arguments() {
    let privkeys = keys(2);
    let X = pubkeys(&privkeys);
    let pairs = vec![(X[0], "one"), (X[1], "two")];

    let none: Vec<Scalar> = Vec::new();
    assert_eq!(
        Signature::sign_multi(
            none,
            Vec::<(VerificationKey, &str)>::new(),
            &mut transcript()
        )
        .err(),
        Some(MusigError::BadArguments)
    );
    assert_eq!(
        Signature::sign_multi(&privkeys[..1], pairs.clone(), &mut transcript()).err(),
        Some(MusigError::BadArguments)
    );
    assert_eq!(
        Signature::sign_multi(&privkeys, pairs[..1].to_vec(), &mut transcript()).err(),
        Some(MusigError::BadArguments)
    );

    // A signer without the key of a pair makes nothing that verifies.
    let wrong = [privkeys[0], privkeys[0]];
    let sig = Signature::sign_multi(wrong, pairs.clone(), &mut transcript()).unwrap();
    assert!(!accepted_multi(&sig, &transcript(), &pairs));
}

#[test]
fn aggregated_key_binds_the_whole_ordered_list() {
    let privkeys = keys(3);
    let X = pubkeys(&privkeys);
    let multikey = Multikey::new(X.clone()).unwrap();
    let sig = sign_together(&privkeys, &multikey);

    // An ordinary signature for the aggregated key.
    assert!(sig
        .verify(&mut transcript(), multikey.aggregated_key())
        .is_ok());
    assert!(sig
        .verify(
            &mut Transcript::new(b"something else"),
            multikey.aggregated_key()
        )
        .is_err());

    // Not for the same keys in another order, a subset, a superset, or
    // any single one of them.
    let others = [
        vec![X[1], X[0], X[2]],
        vec![X[0], X[1]],
        vec![X[0], X[1], X[2], X[2]],
        vec![X[0]],
    ];
    for list in others {
        let other = Multikey::new(list).unwrap().aggregated_key();
        assert_ne!(other, multikey.aggregated_key());
        assert!(sig.verify(&mut transcript(), other).is_err());
    }

    // Lists that cannot be aggregated.
    assert_eq!(
        Multikey::new(Vec::new()).err(),
        Some(MusigError::BadArguments)
    );
    let undecodable = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]));
    assert_eq!(
        Multikey::new(vec![X[0], undecodable]).err(),
        Some(MusigError::InvalidPoint)
    );
}

/// A party that sends, at the commitment round, something other than what
/// it precommitted to is named by every other party. Its own signer, which
/// finds a commitment other than its own in its own place, refuses the
/// round and names nobody.
fn check_wrong_commitment<C: MusigContext + Clone>(privkeys: &[Scalar], context: &C) {
    let n = privkeys.len();
    let X = pubkeys(privkeys);

    for cheater in 0..n {
        // A second run of the same parties supplies valid commitments that
        // were never precommitted to in the first.
        let mut first = vec![transcript(); n];
        let mut second = vec![transcript(); n];
        let (parties, precommitments): (Vec<_>, Vec<_>) = privkeys
            .iter()
            .zip(first.iter_mut())
            .enumerate()
            .map(|(i, (x, t))| Signer::start(t, i, *x, context.clone()))
            .unzip();
        let (others, other_precommitments): (Vec<_>, Vec<_>) = privkeys
            .iter()
            .zip(second.iter_mut())
            .enumerate()
            .map(|(i, (x, t))| Signer::start(t, i, *x, context.clone()))
            .unzip();

        let (parties, mut commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.receive_precommitments(precommitments.clone()))
            .unzip();
        let (_, other_commitments): (Vec<_>, Vec<_>) = others
            .into_iter()
            .map(|p| p.receive_precommitments(other_precommitments.clone()))
            .unzip();

        commitments[cheater] = other_commitments[cheater];

        for (i, party) in parties.into_iter().enumerate() {
            let expected = if i == cheater {
                MusigError::BadArguments
            } else {
                MusigError::ShareError {
                    pubkey: X[cheater].to_bytes(),
                }
            };
            assert_eq!(
                party.receive_commitments(commitments.clone()).err(),
                Some(expected)
            );
        }
    }
}

/// A party whose share is not a valid partial signature is named by every
/// other party, and no signature comes out.
fn check_wrong_share<C: MusigContext + Clone>(privkeys: &[Scalar], context: &C) {
    let n = privkeys.len();
    let X = pubkeys(privkeys);

    for cheater in 0..n {
        let mut transcripts = vec![transcript(); n];
        let (parties, precommitments): (Vec<_>, Vec<_>) = privkeys
            .iter()
            .zip(transcripts.iter_mut())
            .enumerate()
            .map(|(i, (x, t))| Signer::start(t, i, *x, context.clone()))
            .unzip();
        let (parties, commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.receive_precommitments(precommitments.clone()))
            .unzip();
        let (parties, mut shares): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.receive_commitments(commitments.clone()).unwrap())
            .unzip();

        shares[cheater] += Scalar::ONE;

        for party in parties {
            assert_eq!(
                party.receive_shares(shares.clone()).err(),
                Some(MusigError::ShareError {
                    pubkey: X[cheater].to_bytes()
                })
            );
        }
    }
}

#[test]
fn misbehaving_party_is_named() {
    let privkeys = keys(3);
    let X = pubkeys(&privkeys);
    let multikey = Multikey::new(X.clone()).unwrap();
    let multimessage = Multimessage::new(vec![(X[0], "one"), (X[1], "two"), (X[2], "three")]);

    check_wrong_commitment(&privkeys, &multikey);
    check_wrong_commitment(&privkeys, &multimessage);
    check_wrong_share(&privkeys, &multikey);
    check_wrong_share(&privkeys, &multimessage);
}

#[test]
fn parties_of_a_multimessage_signature_sign_together() {
    let privkeys = keys(3);
    let X = pubkeys(&privkeys);
    let pairs = vec![(X[0], "one"), (X[1], "two"), (X[2], "three")];

    let sig = sign_together(&privkeys, &Multimessage::new(pairs.clone()));
    assert!(accepted_multi(&sig, &transcript(), &pairs));

    // It is no ordinary signature for any of the keys.
    for key in &X {
        assert!(sig.verify(&mut transcript(), *key).is_err());
    }
}

/// A vector that does not have one item for each key stops the run: every
/// party refuses it with `BadArguments`, blames nobody, and gives out
/// neither a share nor a signature. Precommitments are taken by a step that
/// cannot fail, so there it is the next step that refuses.
#[test]
fn vectors_of_a_wrong_length_are_refused_by_every_party() {
    let privkeys = keys(3);
    let X = pubkeys(&privkeys);
    let multikey = Multikey::new(X.clone()).unwrap();
    let n = privkeys.len();

    // An unrelated run of one party supplies a stray precommitment and the
    // commitment that goes with it.
    let mut stray_transcript = Transcript::new(b"unrelated");
    let lone = Multikey::new(vec![X[0]]).unwrap();
    let (stray_party, stray_precommitment) =
        Signer::start(&mut stray_transcript, 0, privkeys[0], lone);
    let (_, stray_commitment) = stray_party.receive_precommitments(vec![stray_precommitment]);

    for case in [
        "extra precommitment",
        "missing precommitment",
        "extra commitment",
        "missing commitment",
        "extra precommitment and commitment",
        "extra share",
        "missing share",
    ] {
        let mut transcripts = vec![transcript(); n];
        let (parties, mut precommitments): (Vec<_>, Vec<_>) = privkeys
            .iter()
            .zip(transcripts.iter_mut())
            .enumerate()
            .map(|(i, (x, t))| Signer::start(t, i, *x, multikey.clone()))
            .unzip();
        match case {
            "extra precommitment" | "extra precommitment and commitment" => {
                precommitments.push(stray_precommitment)
            }
            "missing precommitment" => drop(precommitments.pop()),
            _ => {}
        }

        let (parties, mut commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.receive_precommitments(precommitments.clone()))
            .unzip();
        match case {
            "extra commitment" | "extra precommitment and commitment" => {
                commitments.push(stray_commitment)
            }
            "missing commitment" => drop(commitments.pop()),
            _ => {}
        }

        let results: Vec<_> = parties
            .into_iter()
            .map(|p| p.receive_commitments(commitments.clone()))
            .collect();

        if case.ends_with("share") {
            let (parties, mut shares): (Vec<_>, Vec<_>) = results
                .into_iter()
                .map(|result| result.expect("the first two rounds are in order"))
                .unzip();
            match case {
                "extra share" => shares.push(Scalar::ZERO),
                _ => drop(shares.pop()),
            }
            for party in parties {
                assert_eq!(
                    party.receive_shares(shares.clone()).err(),
                    Some(MusigError::BadArguments),
                    "{}",
                    case
                );
            }
        } else {
            for result in results {
                assert_eq!(result.err(), Some(MusigError::BadArguments), "{}", case);
            }
        }
    }
}
