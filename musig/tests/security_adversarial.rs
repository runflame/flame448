//! Security review tests, second round: parties that do not show everybody
//! the same messages, messages copied from another party, runs repeated
//! after a refusal, multi-message signatures whose keys are related to each
//! other, and errors spread over signatures of different kinds in one
//! batch. Through the public API only.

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

fn key(tag: u16) -> Scalar {
    let mut wide = [0xa5u8; 112];
    wide[..2].copy_from_slice(&tag.to_le_bytes());
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn keys(n: usize) -> Vec<Scalar> {
    (0..n).map(|i| key(i as u16)).collect()
}

fn pubkeys(privkeys: &[Scalar]) -> Vec<VerificationKey> {
    privkeys.iter().map(VerificationKey::from_secret).collect()
}

fn transcript() -> Transcript {
    Transcript::new(b"security review, second round")
}

/// How a finished signature of either context is verified.
trait Verified: MusigContext + Clone {
    fn accepts(&self, sig: &Signature) -> bool;
}

impl Verified for Multikey {
    fn accepts(&self, sig: &Signature) -> bool {
        sig.verify(&mut transcript(), self.aggregated_key()).is_ok()
    }
}

/// The pairs are kept next to the context, which does not give them back.
#[derive(Clone)]
struct Pairs(
    Vec<(VerificationKey, &'static str)>,
    Multimessage<&'static str>,
);

impl Pairs {
    fn new(pairs: Vec<(VerificationKey, &'static str)>) -> Self {
        Pairs(pairs.clone(), Multimessage::new(pairs))
    }
}

impl MusigContext for Pairs {
    fn commit(&self, transcript: &mut Transcript) {
        self.1.commit(transcript)
    }
    fn challenge(&self, index: usize, transcript: &mut Transcript) -> Scalar {
        self.1.challenge(index, transcript)
    }
    fn len(&self) -> usize {
        self.1.len()
    }
    fn key(&self, index: usize) -> VerificationKey {
        self.1.key(index)
    }
}

impl Verified for Pairs {
    fn accepts(&self, sig: &Signature) -> bool {
        sig.verify_multi(&mut transcript(), self.0.clone()).is_ok()
    }
}

fn three_party_contexts(X: &[VerificationKey]) -> (Multikey, Pairs) {
    (
        Multikey::new(X.to_vec()).unwrap(),
        Pairs::new(vec![(X[0], "one"), (X[1], "two"), (X[2], "three")]),
    )
}

/// Party 2 runs the protocol twice and shows one run to party 0 and the
/// other to party 1. Each honest party then signs for a nonce commitment
/// sum of its own. Neither may come out with a signature, and party 2,
/// which collects every share, must not be able to put one together.
fn check_two_faced_party<C: Verified>(privkeys: &[Scalar], context: &C) {
    let mut t_0 = transcript();
    let mut t_1 = transcript();
    let mut t_a = transcript();
    let mut t_b = transcript();

    let (party_0, h_0) = Signer::start(&mut t_0, 0, privkeys[0], context.clone());
    let (party_1, h_1) = Signer::start(&mut t_1, 1, privkeys[1], context.clone());
    let (face_a, h_a) = Signer::start(&mut t_a, 2, privkeys[2], context.clone());
    let (face_b, h_b) = Signer::start(&mut t_b, 2, privkeys[2], context.clone());

    let (party_0, R_0) = party_0.receive_precommitments(vec![h_0, h_1, h_a]);
    let (party_1, R_1) = party_1.receive_precommitments(vec![h_0, h_1, h_b]);
    let (face_a, R_a) = face_a.receive_precommitments(vec![h_0, h_1, h_a]);
    let (face_b, R_b) = face_b.receive_precommitments(vec![h_0, h_1, h_b]);

    // Every commitment matches the precommitment its receiver holds, so
    // nothing is noticed in this round.
    let (party_0, s_0) = party_0.receive_commitments(vec![R_0, R_1, R_a]).unwrap();
    let (party_1, s_1) = party_1.receive_commitments(vec![R_0, R_1, R_b]).unwrap();
    let (face_a, s_a) = face_a.receive_commitments(vec![R_0, R_1, R_a]).unwrap();
    let (face_b, s_b) = face_b.receive_commitments(vec![R_0, R_1, R_b]).unwrap();

    // The shares of the honest parties answer different challenges, so
    // each of them finds a share that does not fit: that of the other
    // honest party, which it names. Nobody names party 2. Blame points at
    // the party at fault only when all the parties were shown the same
    // messages, as the documentation of `Signer` says.
    let X = pubkeys(privkeys);
    assert_eq!(
        party_0.receive_shares(vec![s_0, s_1, s_a]).err(),
        Some(MusigError::ShareError {
            pubkey: X[1].to_bytes()
        })
    );
    assert_eq!(
        party_1.receive_shares(vec![s_0, s_1, s_b]).err(),
        Some(MusigError::ShareError {
            pubkey: X[0].to_bytes()
        })
    );

    // Party 2 holds every share, and its two runs hold the two sums of
    // nonce commitments. No sum of shares makes a signature for either.
    let on_a = face_a.receive_trusted_shares(vec![s_0, s_1, s_a]);
    let on_b = face_b.receive_trusted_shares(vec![s_0, s_1, s_b]);
    assert_ne!(on_a.R, on_b.R);
    for (R, own) in [(on_a.R, s_a), (on_b.R, s_b)] {
        let candidates = [
            s_0 + s_1 + own,
            s_0 + s_1 + s_a,
            s_0 + s_1 + s_b,
            s_0 + s_1,
            s_0 + own,
            s_1 + own,
            s_0 + s_0 + own,
            s_1 + s_1 + own,
        ];
        for s in candidates {
            assert!(!context.accepts(&Signature { s, R }));
        }
    }
}

#[test]
fn two_faced_party_gets_no_signature() {
    let privkeys = keys(3);
    let (multikey, pairs) = three_party_contexts(&pubkeys(&privkeys));
    check_two_faced_party(&privkeys, &multikey);
    check_two_faced_party(&privkeys, &pairs);
}

/// The vectors that reach party 0 hold, at party 0's own position, the
/// messages of somebody else's run. The party refuses them before it gives
/// out a share, and it names nobody: a share would answer for a sum of
/// nonce commitments that leaves its own out.
fn check_own_messages_replaced<C: Verified>(privkeys: &[Scalar], context: &C) {
    let mut t_0 = transcript();
    let mut t_1 = transcript();
    let mut t_x = transcript();

    let (party_0, _h_0) = Signer::start(&mut t_0, 0, privkeys[0], context.clone());
    let (party_1, h_1) = Signer::start(&mut t_1, 1, privkeys[1], context.clone());
    // Whoever replaces the messages does not have the key of party 0. A
    // precommitment and the commitment behind it are all it needs, and a
    // signer gives both out before it checks anything.
    let (stand_in, h_x) = Signer::start(&mut t_x, 0, key(0x7777), context.clone());

    let (party_0, _R_0) = party_0.receive_precommitments(vec![h_x, h_1]);
    let (party_1, R_1) = party_1.receive_precommitments(vec![h_x, h_1]);
    let (stand_in, R_x) = stand_in.receive_precommitments(vec![h_x, h_1]);

    // Party 0 does not find its own messages and stops. Party 1 has done
    // nothing wrong, and nobody is named.
    assert_eq!(
        party_0.receive_commitments(vec![R_x, R_1]).err(),
        Some(MusigError::BadArguments)
    );

    // The signer of the stand-in goes no further either: the key at its
    // position is not the key of its signing key.
    assert_eq!(
        stand_in.receive_commitments(vec![R_x, R_1]).err(),
        Some(MusigError::BadArguments)
    );

    // Party 1 finds its own messages in place and every commitment
    // precommitted to, so its share is out. It is the only one, and no
    // signature for the sum of the two commitments.
    let (party_1, s_1) = party_1.receive_commitments(vec![R_x, R_1]).unwrap();
    let R = party_1.receive_trusted_shares(vec![s_1]).R;
    for s in [s_1, s_1 + s_1, Scalar::ZERO] {
        assert!(!context.accepts(&Signature { s, R }));
    }
}

#[test]
fn party_whose_own_messages_are_replaced_gets_no_signature() {
    let privkeys = keys(2);
    let X = pubkeys(&privkeys);
    check_own_messages_replaced(&privkeys, &Multikey::new(X.clone()).unwrap());
    check_own_messages_replaced(&privkeys, &Pairs::new(vec![(X[0], "one"), (X[1], "two")]));
}

/// Party 1 has no nonce of its own: it repeats the precommitment of party 0
/// and then its commitment. The sum of the commitments is then twice that
/// of party 0, which the commitment round cannot notice. Party 1 is named
/// in the next round, whatever it sends as its share.
fn check_copied_nonce<C: Verified>(privkeys: &[Scalar], context: &C) {
    let X = pubkeys(privkeys);

    // The share of party 1 in an honest run, to have something to replay.
    let mut t_0 = transcript();
    let mut t_1 = transcript();
    let (party_0, h_0) = Signer::start(&mut t_0, 0, privkeys[0], context.clone());
    let (party_1, h_1) = Signer::start(&mut t_1, 1, privkeys[1], context.clone());
    let (party_0, R_0) = party_0.receive_precommitments(vec![h_0, h_1]);
    let (party_1, R_1) = party_1.receive_precommitments(vec![h_0, h_1]);
    assert!(party_0.receive_commitments(vec![R_0, R_1]).is_ok());
    let (_, old_share) = party_1.receive_commitments(vec![R_0, R_1]).unwrap();

    let shares_of_1 = |s_0: Scalar| [s_0, -s_0, Scalar::ZERO, old_share, s_0 + old_share];
    for choice in 0..5 {
        let mut t_0 = transcript();
        let (party_0, h_0) = Signer::start(&mut t_0, 0, privkeys[0], context.clone());
        let (party_0, R_0) = party_0.receive_precommitments(vec![h_0, h_0]);
        let (party_0, s_0) = party_0.receive_commitments(vec![R_0, R_0]).unwrap();
        assert_eq!(
            party_0
                .receive_shares(vec![s_0, shares_of_1(s_0)[choice]])
                .err(),
            Some(MusigError::ShareError {
                pubkey: X[1].to_bytes()
            }),
            "share {}",
            choice
        );
    }
}

#[test]
fn party_that_copies_a_nonce_is_named() {
    let privkeys = keys(2);
    let X = pubkeys(&privkeys);
    check_copied_nonce(&privkeys, &Multikey::new(X.clone()).unwrap());
    check_copied_nonce(&privkeys, &Pairs::new(vec![(X[0], "one"), (X[1], "two")]));
}

/// Runs the three rounds honestly on the given transcripts, one for each
/// party.
fn sign_together<C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: &C,
    transcripts: &mut [Transcript],
) -> Signature {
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
        .map(|p| p.receive_commitments(commitments.clone()).unwrap())
        .unzip();
    let signatures: Vec<Signature> = parties
        .into_iter()
        .map(|p| p.receive_shares(shares.clone()).unwrap())
        .collect();
    signatures[0]
}

/// A run that is refused in the commitment round has not touched the
/// transcripts of the parties: they can start again on the same ones, with
/// new nonces, and the signature is for the message as it was.
fn check_run_can_be_repeated<C: Verified>(privkeys: &[Scalar], context: &C) {
    let n = privkeys.len();
    let mut transcripts = vec![transcript(); n];

    // First attempt: a precommitment is missing.
    {
        let (parties, mut precommitments): (Vec<_>, Vec<_>) = privkeys
            .iter()
            .zip(transcripts.iter_mut())
            .enumerate()
            .map(|(i, (x, t))| Signer::start(t, i, *x, context.clone()))
            .unzip();
        precommitments.pop();
        let (parties, commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.receive_precommitments(precommitments.clone()))
            .unzip();
        for party in parties {
            assert_eq!(
                party.receive_commitments(commitments.clone()).err(),
                Some(MusigError::BadArguments)
            );
        }
    }

    // Second attempt: the last party sends the commitment of an earlier
    // run in place of the one it precommitted to.
    let stale = {
        let mut unrelated = transcript();
        let (party, precommitment) =
            Signer::start(&mut unrelated, n - 1, privkeys[n - 1], context.clone());
        party.receive_precommitments(vec![precommitment; n]).1
    };
    {
        let (parties, precommitments): (Vec<_>, Vec<_>) = privkeys
            .iter()
            .zip(transcripts.iter_mut())
            .enumerate()
            .map(|(i, (x, t))| Signer::start(t, i, *x, context.clone()))
            .unzip();
        let (parties, mut commitments): (Vec<_>, Vec<_>) = parties
            .into_iter()
            .map(|p| p.receive_precommitments(precommitments.clone()))
            .unzip();
        commitments[n - 1] = stale;
        let blamed = MusigError::ShareError {
            pubkey: VerificationKey::from_secret(&privkeys[n - 1]).to_bytes(),
        };
        for (i, party) in parties.into_iter().enumerate() {
            // The others name the last party. Its own signer misses its
            // own commitment and names nobody.
            let expected = if i == n - 1 {
                MusigError::BadArguments
            } else {
                blamed.clone()
            };
            assert_eq!(
                party.receive_commitments(commitments.clone()).err(),
                Some(expected)
            );
        }
    }

    // Third attempt, in order.
    let signature = sign_together(privkeys, context, &mut transcripts);
    assert!(context.accepts(&signature));
}

#[test]
fn refused_run_can_be_repeated_on_the_same_transcripts() {
    let privkeys = keys(3);
    let (multikey, pairs) = three_party_contexts(&pubkeys(&privkeys));
    check_run_can_be_repeated(&privkeys, &multikey);
    check_run_can_be_repeated(&privkeys, &pairs);
}

/// Single and batch verification must agree on every multi-message
/// signature.
fn accepted_multi(sig: &Signature, pairs: &[(VerificationKey, String)]) -> bool {
    let single = sig.verify_multi(&mut transcript(), pairs.to_vec());
    let mut batch = BatchVerifier::new(rng(0xb2));
    sig.verify_multi_batched(&mut transcript(), pairs.to_vec(), &mut batch);
    match (single, batch.verify()) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

/// A multi-message signature has one term for each key, so with a few
/// hundred keys its check is a large sum of products (decaf448 changed its
/// method at 350 terms when this was written). The key lists are the ones
/// an adversary would pick to upset a sum of either size: one key all
/// over, a key with its opposite, and the identity in between. (Lists of
/// keys that are all different are in `fidelity_batch_sizes.rs`.)
#[test]
fn multimessage_signatures_with_related_keys() {
    let same = vec![key(1); 348];
    let opposite: Vec<Scalar> = (0..348)
        .map(|i| if i % 2 == 0 { key(2) } else { -key(2) })
        .collect();
    let with_identity: Vec<Scalar> = (0..348)
        .map(|i| {
            if i % 3 == 0 {
                Scalar::ZERO
            } else {
                key(i as u16)
            }
        })
        .collect();

    // The sum has n + 2 terms: on both sides of the change of method, and
    // at it.
    for n in [5, 347, 348] {
        for (kind, privkeys) in [&same, &opposite, &with_identity].into_iter().enumerate() {
            let privkeys = &privkeys[..n];
            let pairs: Vec<(VerificationKey, String)> = privkeys
                .iter()
                .enumerate()
                .map(|(i, x)| (VerificationKey::from_secret(x), format!("message {}", i)))
                .collect();
            let what = format!("{} keys of kind {}", n, kind);

            let sig = Signature::sign_multi(privkeys, pairs.clone(), &mut transcript()).unwrap();
            assert!(accepted_multi(&sig, &pairs), "{}", what);

            // A changed response.
            let mut other = sig;
            other.s += Scalar::ONE;
            assert!(!accepted_multi(&other, &pairs), "{}", what);

            // Every change is tried at one place of a long list and at
            // three places of a short one, to keep the test quick.
            let positions = if n > 100 {
                vec![n / 2]
            } else {
                vec![0, n / 2, n - 1]
            };
            for position in positions {
                // A changed message.
                let mut changed = pairs.clone();
                changed[position].1.push('!');
                assert!(!accepted_multi(&sig, &changed), "{}, {}", what, position);

                // A pair left out.
                let mut shorter = pairs.clone();
                shorter.remove(position);
                assert!(!accepted_multi(&sig, &shorter), "{}, {}", what, position);

                // Another key in its place, and bytes that are no key.
                let mut rekeyed = pairs.clone();
                rekeyed[position].0 = VerificationKey::from_secret(&key(0x7000));
                assert!(!accepted_multi(&sig, &rekeyed), "{}, {}", what, position);
                rekeyed[position].0 = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]));
                assert!(!accepted_multi(&sig, &rekeyed), "{}, {}", what, position);
            }

            // Two pairs exchanged.
            let mut exchanged = pairs.clone();
            exchanged.swap(0, n - 1);
            assert!(!accepted_multi(&sig, &exchanged), "{}", what);

            // A signer that lacks one of the keys.
            let mut fewer = privkeys.to_vec();
            fewer[n / 2] += Scalar::ONE;
            let sig = Signature::sign_multi(&fewer, pairs.clone(), &mut transcript()).unwrap();
            assert!(!accepted_multi(&sig, &pairs), "{}", what);
        }
    }
}

/// One batch with signatures of every kind, in which the errors of two
/// signatures of different kinds add up to nothing.
#[test]
fn errors_in_signatures_of_different_kinds_do_not_cancel() {
    let privkeys = keys(3);
    let X = pubkeys(&privkeys);
    let (multikey, pairs) = three_party_contexts(&X);

    let plain = Signature::sign(&mut transcript(), privkeys[0]);
    let aggregated = sign_together(&privkeys, &multikey, &mut vec![transcript(); 3]);
    let multi = Signature::sign_multi(&privkeys, pairs.0.clone(), &mut transcript()).unwrap();
    let together = sign_together(&privkeys, &pairs, &mut vec![transcript(); 3]);

    let verify = |sigs: [Signature; 4], seed: u8| {
        let mut batch = BatchVerifier::new(rng(seed));
        sigs[0].verify_batched(&mut transcript(), X[0], &mut batch);
        sigs[1].verify_batched(&mut transcript(), multikey.aggregated_key(), &mut batch);
        sigs[2].verify_multi_batched(&mut transcript(), pairs.0.clone(), &mut batch);
        sigs[3].verify_multi_batched(&mut transcript(), pairs.0.clone(), &mut batch);
        batch.verify()
    };
    let good = [plain, aggregated, multi, together];
    assert_eq!(verify(good, 0), Ok(()));

    let error = key(0x6000);
    for first in 0..4 {
        for second in 0..4 {
            if first == second {
                continue;
            }
            let mut bad = good;
            bad[first].s += error;
            bad[second].s -= error;
            for seed in 0..3 {
                assert_eq!(
                    verify(bad, seed),
                    Err(StarsigError::InvalidBatch),
                    "errors in {} and {}, seed {}",
                    first,
                    second,
                    seed
                );
            }
        }
    }
}
