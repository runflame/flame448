use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use starsig::{Signature, TranscriptProtocol, VerificationKey};

use crate::counterparty::{NonceCommitment, NoncePrecommitment};
use crate::multisignature::sign_multi_with_rng;
use crate::TranscriptProtocol as MusigTranscriptProtocol;
use crate::{
    BatchCheckpoint, BatchVerifier, Multikey, Multimessage, Multisignature, MusigContext,
    MusigError, Signer, SignerAwaitingCommitments, SignerAwaitingPrecommitments,
    SignerAwaitingShares, StarsigError,
};

// ------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------

/// A reproducible generator.
fn test_rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

/// A signing key that fills all 56 bytes.
fn test_key(tag: u8) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&[tag; 112])
}

/// `n` different signing keys that fill all 56 bytes.
fn test_keys(n: usize) -> Vec<Scalar> {
    (1..=n).map(|i| test_key(i as u8)).collect()
}

/// The signing keys 1, 2, 3 and 4. Super secret, sshhh!
fn four_keys() -> Vec<Scalar> {
    (1..=4u64).map(Scalar::from).collect()
}

fn pubkeys(priv_keys: &[Scalar]) -> Vec<VerificationKey> {
    priv_keys.iter().map(VerificationKey::from_secret).collect()
}

fn multikey_helper(priv_keys: &[Scalar]) -> Multikey {
    Multikey::new(pubkeys(priv_keys)).unwrap()
}

fn multimessage_helper<M: AsRef<[u8]>>(
    priv_keys: &[Scalar],
    messages: Vec<M>,
) -> Vec<(VerificationKey, M)> {
    priv_keys
        .iter()
        .zip(messages)
        .map(|(priv_key, msg)| (VerificationKey::from_secret(priv_key), msg))
        .collect()
}

/// A key whose 56 bytes are not the encoding of a group element.
fn undecodable_key() -> VerificationKey {
    let bytes = CompressedDecaf([0xff; 56]);
    assert!(bytes.decompress().is_none());
    VerificationKey::from_compressed(bytes)
}

/// The group element of a key that decodes.
fn point(key: &VerificationKey) -> DecafPoint {
    key.as_point().decompress().unwrap()
}

/// The group element inside a nonce commitment.
fn commitment_point(commitment: &NonceCommitment) -> DecafPoint {
    NonceCommitment::sum(&[*commitment])
}

/// A value that stands for the whole state of a transcript.
fn fingerprint(t: &Transcript) -> [u8; 16] {
    let mut buf = [0u8; 16];
    t.clone().challenge_bytes(b"fingerprint", &mut buf);
    buf
}

/// A challenge scalar spelled out: 112 challenge bytes, reduced.
fn wide_challenge(t: &mut Transcript, label: &'static [u8]) -> Scalar {
    let mut buf = [0u8; 112];
    t.challenge_bytes(label, &mut buf);
    Scalar::from_bytes_mod_order_wide(&buf)
}

/// The transcript that key aggregation derives the factors from, spelled
/// out in plain transcript operations.
fn key_list_transcript(keys: &[VerificationKey]) -> Transcript {
    let mut t = Transcript::new(b"Musig.aggregated-key");
    t.append_message(b"n", &(keys.len() as u64).to_le_bytes());
    for X in keys {
        t.append_message(b"X", X.as_bytes());
    }
    t
}

/// The factor of the key at position `i`, spelled out.
fn key_factor(key_list: &Transcript, i: usize) -> Scalar {
    let mut t = key_list.clone();
    t.append_message(b"i", &(i as u64).to_le_bytes());
    wide_challenge(&mut t, b"a_i")
}

/// What a multi-message context appends to a transcript, spelled out.
fn append_pairs<M: AsRef<[u8]>>(t: &mut Transcript, pairs: &[(VerificationKey, M)]) {
    t.append_message(b"dom-sep", b"musig-multimessage v1");
    t.append_message(b"n", &(pairs.len() as u64).to_le_bytes());
    for (X, m) in pairs {
        t.append_message(b"X", X.as_bytes());
        t.append_message(b"m", m.as_ref());
    }
}

/// The challenge of the key at position `i` of a multi-message signature,
/// spelled out. `t` holds the message, the pairs and the nonce commitment.
fn multimessage_challenge(t: &Transcript, i: usize) -> Scalar {
    let mut t_i = t.clone();
    t_i.append_message(b"i", &(i as u64).to_le_bytes());
    wide_challenge(&mut t_i, b"c")
}

/// Verifies an ordinary signature alone and as a batch of one, checks that
/// the two agree, and tells whether it was accepted.
fn accepts(sig: &Signature, transcript: &Transcript, X: VerificationKey) -> bool {
    let single = sig.verify(&mut transcript.clone(), X);

    let mut batch = BatchVerifier::new(test_rng(0xb0));
    sig.verify_batched(&mut transcript.clone(), X, &mut batch);
    let batched = batch.verify();

    match (single, batched) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

/// Verifies a multi-message signature alone and as a batch of one, checks
/// that the two agree, and tells whether it was accepted.
fn accepts_multi<M: AsRef<[u8]> + Clone>(
    sig: &Signature,
    transcript: &Transcript,
    pairs: &[(VerificationKey, M)],
) -> bool {
    let single = sig.verify_multi(&mut transcript.clone(), pairs.to_vec());

    let mut batch = BatchVerifier::new(test_rng(0xb1));
    sig.verify_multi_batched(&mut transcript.clone(), pairs.to_vec(), &mut batch);
    let batched = batch.verify();

    match (single, batched) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

// ------------------------------------------------------------------------
// The rounds of the multi-party protocol, for all the parties at once
// ------------------------------------------------------------------------

type Round1<'t, C> = (
    Vec<SignerAwaitingPrecommitments<'t, C>>,
    Vec<NoncePrecommitment>,
);
type Round2<'t, C> = (Vec<SignerAwaitingCommitments<'t, C>>, Vec<NonceCommitment>);
type Round3<C> = (Vec<SignerAwaitingShares<C>>, Vec<Scalar>);

/// Every party starts, on a transcript of its own.
fn start_all<'t, C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: &C,
    transcripts: &'t mut [Transcript],
) -> Round1<'t, C> {
    assert_eq!(privkeys.len(), transcripts.len());
    privkeys
        .iter()
        .zip(transcripts.iter_mut())
        .enumerate()
        .map(|(i, (x_i, transcript))| Signer::start(transcript, i, *x_i, context.clone()))
        .unzip()
}

/// Every party receives the same precommitments.
fn precommit_all<'t, C: MusigContext>(
    parties: Vec<SignerAwaitingPrecommitments<'t, C>>,
    precomms: &[NoncePrecommitment],
) -> Round2<'t, C> {
    parties
        .into_iter()
        .map(|p| p.receive_precommitments(precomms.to_vec()))
        .unzip()
}

/// Every party receives the same commitments, and accepts them.
fn commit_all<C: MusigContext>(
    parties: Vec<SignerAwaitingCommitments<'_, C>>,
    comms: &[NonceCommitment],
) -> Round3<C> {
    parties
        .into_iter()
        .map(|p| p.receive_commitments(comms.to_vec()).unwrap())
        .unzip()
}

/// Three rounds with every party honest: what is left is to exchange the
/// shares.
fn run_to_shares<C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: &C,
    transcript: &Transcript,
) -> Round3<C> {
    let mut transcripts = vec![transcript.clone(); privkeys.len()];
    let (parties, precomms) = start_all(privkeys, context, &mut transcripts);
    let (parties, comms) = precommit_all(parties, &precomms);
    commit_all(parties, &comms)
}

/// The context that a cheating party hands to its own signer. It appends
/// what the context inside appends, so the cheater signs along with the
/// others, but it can report a key of the cheater's choosing at one
/// position, which gets a signing key that does not belong there past the
/// check a signer makes of its own key, and it can answer for one position
/// with the challenge of another.
#[derive(Clone)]
struct Rigged<C> {
    context: C,
    // (position, the key reported there)
    key: Option<(usize, VerificationKey)>,
    // (position, the position whose challenge is given out for it)
    challenge: Option<(usize, usize)>,
}

impl<C> Rigged<C> {
    /// The context inside, unchanged: what an honest party has.
    fn honest(context: C) -> Self {
        Rigged {
            context,
            key: None,
            challenge: None,
        }
    }
}

impl<C: MusigContext> MusigContext for Rigged<C> {
    fn commit(&self, transcript: &mut Transcript) {
        self.context.commit(transcript)
    }

    fn challenge(&self, index: usize, transcript: &mut Transcript) -> Scalar {
        match self.challenge {
            Some((position, other)) if position == index => {
                self.context.challenge(other, transcript)
            }
            _ => self.context.challenge(index, transcript),
        }
    }

    fn len(&self) -> usize {
        self.context.len()
    }

    fn key(&self, index: usize) -> VerificationKey {
        match self.key {
            Some((position, key)) if position == index => key,
            _ => self.context.key(index),
        }
    }
}

/// Three rounds in which each party has a context of its own and accepts
/// what it is given: what is left is to exchange the shares.
fn run_to_shares_each<C: MusigContext>(
    privkeys: &[Scalar],
    contexts: Vec<C>,
    transcript: &Transcript,
) -> Round3<C> {
    assert_eq!(privkeys.len(), contexts.len());
    let mut transcripts = vec![transcript.clone(); privkeys.len()];
    let (parties, precomms): (Vec<_>, Vec<_>) = privkeys
        .iter()
        .zip(contexts)
        .zip(transcripts.iter_mut())
        .enumerate()
        .map(|(i, ((x_i, context), transcript))| Signer::start(transcript, i, *x_i, context))
        .unzip();
    let (parties, comms) = precommit_all(parties, &precomms);
    commit_all(parties, &comms)
}

/// The whole protocol with every party honest. Checks that all the parties
/// arrive at the same signature and leave their transcripts in the same
/// state. Returns the signature and a challenge drawn from that state.
fn sign_with_mpc<C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: C,
    transcript: Transcript,
) -> Result<(Signature, Scalar), MusigError> {
    let mut transcripts = vec![transcript; privkeys.len()];

    let (parties, precomms) = start_all(privkeys, &context, &mut transcripts);
    let (parties, comms) = precommit_all(parties, &precomms);

    let mut awaiting_shares = Vec::new();
    let mut shares = Vec::new();
    for party in parties {
        let (party, share) = party.receive_commitments(comms.clone())?;
        awaiting_shares.push(party);
        shares.push(share);
    }

    let mut signatures = Vec::new();
    for party in awaiting_shares {
        signatures.push(party.receive_shares(shares.clone())?);
    }

    // All the parties have assembled the same signature.
    for sig in &signatures {
        assert_eq!(signatures[0].s, sig.s);
        assert_eq!(signatures[0].R, sig.R);
    }

    // All the transcripts are in the same state.
    let challenges: Vec<Scalar> = transcripts
        .iter_mut()
        .map(|t| t.challenge_scalar(b"test"))
        .collect();
    for challenge in &challenges {
        assert_eq!(challenges[0], *challenge);
    }

    Ok((signatures[0], challenges[0]))
}

/// Everything that passes between the parties in one run of the protocol.
struct ProtocolRun {
    nonces: Vec<Scalar>,
    precommitments: Vec<[u8; 32]>,
    commitments: Vec<DecafPoint>,
    shares: Vec<Scalar>,
    signature: Signature,
}

/// The whole protocol with every party honest and with fixed entropy: the
/// party at position `i` has a ChaCha20 generator seeded with 32 bytes `i`
/// in place of the system's generator.
fn run_with_fixed_entropy<C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: &C,
    transcript: &Transcript,
) -> ProtocolRun {
    // The nonces are private to the signers, so they are derived here once
    // more, in plain transcript operations.
    let nonces = privkeys
        .iter()
        .enumerate()
        .map(|(i, x_i)| {
            let mut rng = transcript
                .build_rng()
                .rekey_with_witness_bytes(b"x_i", x_i.as_bytes())
                .finalize(&mut test_rng(i as u8));
            let mut wide = [0u8; 112];
            rng.fill_bytes(&mut wide);
            Scalar::from_bytes_mod_order_wide(&wide)
        })
        .collect();

    let mut transcripts = vec![transcript.clone(); privkeys.len()];
    let (parties, precomms): (Vec<_>, Vec<_>) = privkeys
        .iter()
        .zip(transcripts.iter_mut())
        .enumerate()
        .map(|(i, (x_i, transcript))| {
            Signer::start_with_rng(transcript, i, *x_i, context.clone(), &mut test_rng(i as u8))
        })
        .unzip();
    let (parties, comms) = precommit_all(parties, &precomms);
    let (mut parties, shares) = commit_all(parties, &comms);
    let signature = parties.remove(0).receive_shares(shares.clone()).unwrap();

    ProtocolRun {
        nonces,
        precommitments: precomms.iter().map(|p| p.0).collect(),
        commitments: comms.iter().map(commitment_point).collect(),
        shares,
        signature,
    }
}

// ------------------------------------------------------------------------
// Signing with an aggregated key
// ------------------------------------------------------------------------

#[test]
fn sign_verify_single_multikey() {
    let privkey = Scalar::from(1u64);
    let privkeys = vec![privkey];
    let multikey = multikey_helper(&privkeys);
    let (sig, _) = sign_with_mpc(
        &privkeys,
        multikey.clone(),
        Transcript::new(b"example transcript"),
    )
    .unwrap();

    assert!(sig
        .verify(
            &mut Transcript::new(b"example transcript"),
            multikey.aggregated_key()
        )
        .is_ok());
}

#[test]
fn sign_multikey() {
    let priv_keys = four_keys();
    let multikey = multikey_helper(&priv_keys);

    assert!(sign_with_mpc(&priv_keys, multikey, Transcript::new(b"example transcript")).is_ok());
}

#[test]
fn verify_multikey() {
    let priv_keys = four_keys();
    let multikey = multikey_helper(&priv_keys);

    let (signature, _) = sign_with_mpc(
        &priv_keys,
        multikey.clone(),
        Transcript::new(b"example transcript"),
    )
    .unwrap();

    assert!(signature
        .verify(
            &mut Transcript::new(b"example transcript"),
            multikey.aggregated_key()
        )
        .is_ok());

    // The aggregated signing key belongs to the same verification key.
    let aggregated_privkey = Multikey::aggregated_signing_key(&priv_keys);
    assert!(signature
        .verify(
            &mut Transcript::new(b"example transcript"),
            VerificationKey::from_secret(&aggregated_privkey)
        )
        .is_ok());
}

#[test]
fn check_transcripts_multikey() {
    let priv_keys = four_keys();
    let multikey = multikey_helper(&priv_keys);

    let (signature, prover_challenge) = sign_with_mpc(
        &priv_keys,
        multikey.clone(),
        Transcript::new(b"example transcript"),
    )
    .unwrap();

    let verifier_transcript = &mut Transcript::new(b"example transcript");
    assert!(signature
        .verify(verifier_transcript, multikey.aggregated_key())
        .is_ok());

    let verifier_challenge = verifier_transcript.challenge_scalar(b"test");

    // The protocol leaves the transcripts of the signers and of the
    // verifier in the same state.
    assert_eq!(prover_challenge, verifier_challenge);
}

#[test]
fn multikey_signing_with_any_number_of_parties() {
    for n in [1, 2, 3, 5, 8] {
        let priv_keys = test_keys(n);
        let multikey = multikey_helper(&priv_keys);
        let transcript = Transcript::new(b"any number of parties");

        let (signature, _) =
            sign_with_mpc(&priv_keys, multikey.clone(), transcript.clone()).unwrap();

        assert!(accepts(&signature, &transcript, multikey.aggregated_key()));
    }
}

#[test]
fn aggregated_signature_is_an_ordinary_signature() {
    let priv_keys = test_keys(3);
    let multikey = multikey_helper(&priv_keys);
    let X = multikey.aggregated_key();
    let transcript = Transcript::new(b"ordinary signature");

    let (signature, _) = sign_with_mpc(&priv_keys, multikey, transcript.clone()).unwrap();

    // It travels as the same 112 bytes ...
    let decoded = Signature::from_bytes(signature.to_bytes()).unwrap();
    assert_eq!(decoded.to_bytes(), signature.to_bytes());

    // ... verifies like one, alone and in a batch with signatures made by
    // a single key ...
    assert!(decoded.verify(&mut transcript.clone(), X).is_ok());

    let x = test_key(0x51);
    let plain = Signature::sign(&mut transcript.clone(), x);
    let mut batch = BatchVerifier::new(test_rng(1));
    plain.verify_batched(
        &mut transcript.clone(),
        VerificationKey::from_secret(&x),
        &mut batch,
    );
    decoded.verify_batched(&mut transcript.clone(), X, &mut batch);
    assert!(batch.verify().is_ok());

    // ... and a signature made in one piece with the aggregated signing
    // key verifies with the aggregated key just the same.
    let aggregated_privkey = Multikey::aggregated_signing_key(&priv_keys);
    let in_one_piece = Signature::sign(&mut transcript.clone(), aggregated_privkey);
    assert!(accepts(&in_one_piece, &transcript, X));
}

#[test]
fn multikey_signature_is_bound_to_keys_order_and_message() {
    let priv_keys = test_keys(4);
    let keys = pubkeys(&priv_keys);
    let multikey = multikey_helper(&priv_keys);
    let transcript = Transcript::new(b"bound signature");

    let (signature, _) = sign_with_mpc(&priv_keys, multikey.clone(), transcript.clone()).unwrap();
    assert!(accepts(&signature, &transcript, multikey.aggregated_key()));

    let aggregate = |keys: Vec<VerificationKey>| Multikey::new(keys).unwrap().aggregated_key();

    // A different set of keys: one replaced, one missing, one more.
    let mut replaced = keys.clone();
    replaced[2] = VerificationKey::from_secret(&test_key(0x77));
    assert!(!accepts(&signature, &transcript, aggregate(replaced)));
    assert!(!accepts(
        &signature,
        &transcript,
        aggregate(keys[..3].to_vec())
    ));
    assert!(!accepts(
        &signature,
        &transcript,
        aggregate(keys[1..].to_vec())
    ));
    let mut extended = keys.clone();
    extended.push(VerificationKey::from_secret(&test_key(0x77)));
    assert!(!accepts(&signature, &transcript, aggregate(extended)));

    // The same keys in a different order.
    let mut swapped = keys.clone();
    swapped.swap(0, 1);
    assert!(!accepts(&signature, &transcript, aggregate(swapped)));
    let reversed: Vec<_> = keys.iter().rev().copied().collect();
    assert!(!accepts(&signature, &transcript, aggregate(reversed)));

    // Each key alone, and the plain sum of the keys.
    for X in &keys {
        assert!(!accepts(&signature, &transcript, *X));
    }
    let sum: DecafPoint = keys.iter().map(point).sum();
    assert!(!accepts(&signature, &transcript, sum.into()));

    // A different message.
    let other_label = Transcript::new(b"another signature");
    assert!(!accepts(
        &signature,
        &other_label,
        multikey.aggregated_key()
    ));
    let mut longer = transcript.clone();
    longer.append_message(b"extra", b"");
    assert!(!accepts(&signature, &longer, multikey.aggregated_key()));

    // A signature that was tampered with.
    let mut bad_s = signature;
    bad_s.s += Scalar::ONE;
    assert!(!accepts(&bad_s, &transcript, multikey.aggregated_key()));
    let mut bad_R = signature;
    bad_R.R = (signature.R.decompress().unwrap() + DECAF_BASEPOINT_POINT).compress();
    assert!(!accepts(&bad_R, &transcript, multikey.aggregated_key()));
}

// ------------------------------------------------------------------------
// Key aggregation
// ------------------------------------------------------------------------

// The frozen values below were printed by this crate. To print them again:
//
//     cargo test -p musig -- --ignored --nocapture print_frozen_vectors
//
// docs/musig-spec.md lists the same values and must follow any change.

/// The signing keys 1, 2, 3 and 4 aggregated.
const FROZEN_AGGREGATED_KEY: &str = "545ad1b1f57ffb13127de6ded094bfe7bfa1296e597842f30a1c6418527fe863057ae6a0a7a6f62be1903f3cbfced43cfdacb3b85303a805";

/// The factors of the four keys in the aggregated key.
const FROZEN_FACTORS: [&str; 4] = [
    "ff0b0a5bfe15779b4be775c9ae233088d50eec0fc684fbb211a5689e6b45c735c7b922b2c7311cff69b9c1f59e53cf474df3d964dd5a273c",
    "0f629dd3bf7bfb9005016ad4d5bc5e26b13177a49e8ff437a5ce4be1be6d0c3da062656f6085fc220b92615b8279e784e6d6853f5eb76710",
    "606407b121edf2e1e867561e449fee38fd5d92de2c0e0227b5aaa8303d4882139e2088a8faeec9b0da377d85f8aaf008dc700c91059cd73d",
    "0363d22631e8667ae6d391aa2690f3d1ce09a56d9c8dd159314f282de7a032a30936aa829c2667b59bd01565164bc8e5a465f313e511e801",
];

#[test]
fn make_multikey() {
    let priv_keys = four_keys();
    let multikey = multikey_helper(&priv_keys);

    let expected_pubkey = CompressedDecaf::from_slice(&hex::decode(FROZEN_AGGREGATED_KEY).unwrap())
        .expect("valid 56-byte slice");

    assert_eq!(expected_pubkey, multikey.aggregated_key().into_point());
}

#[test]
fn frozen_factors_are_reproduced() {
    let key_list = key_list_transcript(&pubkeys(&four_keys()));
    for (i, frozen) in FROZEN_FACTORS.iter().enumerate() {
        assert_eq!(hex::encode(key_factor(&key_list, i).as_bytes()), *frozen);
    }
}

#[test]
fn multikey_rejects_an_empty_list() {
    assert_eq!(Multikey::new(vec![]).err(), Some(MusigError::BadArguments));
}

#[test]
fn multikey_of_one_key_is_that_key() {
    let x = test_key(1);
    let X = VerificationKey::from_secret(&x);
    let multikey = Multikey::new(vec![X]).unwrap();

    assert_eq!(multikey.aggregated_key(), X);
    assert_eq!(Multikey::aggregated_signing_key(&[x]), x);

    // The challenge is that of an ordinary signature, with no factor.
    let transcript = Transcript::new(b"single key");
    assert_eq!(
        multikey.challenge(0, &mut transcript.clone()),
        wide_challenge(&mut transcript.clone(), b"c")
    );

    // The key is taken as it is, even if it does not decode.
    let multikey = Multikey::new(vec![undecodable_key()]).unwrap();
    assert_eq!(multikey.aggregated_key(), undecodable_key());
}

#[test]
fn multikey_rejects_keys_that_do_not_decode() {
    for n in 2..=4 {
        for bad in 0..n {
            let mut keys = pubkeys(&test_keys(n));
            keys[bad] = undecodable_key();
            assert_eq!(Multikey::new(keys).err(), Some(MusigError::InvalidPoint));
        }
    }
}

#[test]
fn aggregated_key_follows_the_specification() {
    for n in 2..=5 {
        let keys = pubkeys(&test_keys(n));
        let key_list = key_list_transcript(&keys);

        // X = sum_i ( a_i * X_i )
        let expected: DecafPoint = keys
            .iter()
            .enumerate()
            .map(|(i, X_i)| key_factor(&key_list, i) * point(X_i))
            .sum();

        let multikey = Multikey::new(keys).unwrap();
        assert_eq!(multikey.aggregated_key().into_point(), expected.compress());
    }
}

#[test]
fn aggregated_signing_key_belongs_to_the_aggregated_key() {
    assert_eq!(Multikey::aggregated_signing_key(&[]), Scalar::ZERO);

    for n in 1..=6 {
        let priv_keys = test_keys(n);
        let multikey = multikey_helper(&priv_keys);
        let aggregated_privkey = Multikey::aggregated_signing_key(&priv_keys);

        assert_eq!(
            VerificationKey::from_secret(&aggregated_privkey),
            multikey.aggregated_key()
        );
    }
}

#[test]
fn aggregated_key_depends_on_the_keys_and_their_order() {
    let keys = pubkeys(&test_keys(3));
    let aggregate = |keys: Vec<VerificationKey>| Multikey::new(keys).unwrap().aggregated_key();
    let X = aggregate(keys.clone());

    // It is none of the keys, nor their plain sum.
    assert!(!keys.contains(&X));
    let sum: DecafPoint = keys.iter().map(point).sum();
    assert_ne!(X, VerificationKey::from(sum));

    // Every order of the same keys gives a key of its own.
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let aggregated: Vec<VerificationKey> = orders
        .iter()
        .map(|order| aggregate(order.iter().map(|i| keys[*i]).collect()))
        .collect();
    for (i, a) in aggregated.iter().enumerate() {
        for b in &aggregated[i + 1..] {
            assert_ne!(a, b);
        }
    }

    // So does a part of the list, and a list with a key repeated.
    assert_ne!(X, aggregate(keys[..2].to_vec()));
    assert_ne!(X, aggregate(vec![keys[0], keys[1], keys[2], keys[2]]));
    assert_ne!(
        aggregate(vec![keys[0], keys[0]]),
        aggregate(vec![keys[0], keys[0], keys[0]])
    );
}

#[test]
fn aggregation_defeats_a_rogue_key() {
    // Against a plain sum of keys, the owner of x_2 would announce the key
    // X_2 - X_1 and end up as the only owner of the "aggregated" key X_2.
    let x_1 = test_key(1);
    let x_2 = test_key(2);
    let X_1 = VerificationKey::from_secret(&x_1);
    let X_2 = VerificationKey::from_secret(&x_2);
    let rogue = VerificationKey::from(point(&X_2) - point(&X_1));

    let multikey = Multikey::new(vec![X_1, rogue]).unwrap();
    assert_ne!(multikey.aggregated_key(), X_2);

    // With the factors in place, a signature by x_2 alone is worthless.
    let transcript = Transcript::new(b"rogue key");
    let signature = Signature::sign(&mut transcript.clone(), x_2);
    assert!(accepts(&signature, &transcript, X_2));
    assert!(!accepts(&signature, &transcript, multikey.aggregated_key()));
}

#[test]
fn identity_key_in_a_multikey_stands_for_nobody() {
    // The warning on `Multikey::new`, shown to be true. The identity is
    // the key of the signing key zero, which everybody knows: whoever
    // likes plays the party that holds it, and the party with the other
    // key gets a signature for the aggregated key with nobody's consent
    // but its own.
    let x = test_key(1);
    let keys = vec![VerificationKey::from_secret(&x), VerificationKey::default()];
    let multikey = Multikey::new(keys).unwrap();

    let transcript = Transcript::new(b"identity in a multikey");
    let (signature, _) =
        sign_with_mpc(&[x, Scalar::ZERO], multikey.clone(), transcript.clone()).unwrap();
    assert!(accepts(&signature, &transcript, multikey.aggregated_key()));

    // A multikey of the identity alone is the identity, for which anyone
    // signs.
    let nobody = Multikey::new(vec![VerificationKey::default()]).unwrap();
    assert_eq!(nobody.aggregated_key(), VerificationKey::default());
    let (signature, _) = sign_with_mpc(&[Scalar::ZERO], nobody, transcript.clone()).unwrap();
    assert!(accepts(&signature, &transcript, VerificationKey::default()));
}

#[test]
fn multikey_accessors() {
    let keys = pubkeys(&test_keys(3));
    let multikey = Multikey::new(keys.clone()).unwrap();

    assert_eq!(multikey.len(), 3);
    assert!(!multikey.is_empty());
    for (i, X) in keys.iter().enumerate() {
        assert_eq!(multikey.key(i), *X);
    }

    let single = Multikey::new(keys[..1].to_vec()).unwrap();
    assert_eq!(single.len(), 1);
    assert!(!single.is_empty());
    assert_eq!(single.key(0), keys[0]);
}

#[test]
#[should_panic]
fn multikey_has_no_key_beyond_the_last() {
    // The panic that the documentation of `MusigContext::key` warns of.
    let multikey = multikey_helper(&test_keys(3));
    let _ = multikey.key(3);
}

#[test]
fn multikey_challenge_takes_any_index() {
    // The other half of that warning: `challenge` does not look at the
    // number of keys. Past the last key it returns the product that the
    // rule gives for the index, which is the challenge of no key.
    let keys = pubkeys(&test_keys(3));
    let multikey = Multikey::new(keys.clone()).unwrap();
    let key_list = key_list_transcript(&keys);

    let mut transcript = Transcript::new(b"multikey context");
    multikey.commit(&mut transcript);
    let c = wide_challenge(&mut transcript.clone(), b"c");

    for index in [3, 4, usize::MAX] {
        let challenge = multikey.challenge(index, &mut transcript.clone());
        assert_eq!(challenge, c * key_factor(&key_list, index));
        for i in 0..3 {
            assert_ne!(challenge, multikey.challenge(i, &mut transcript.clone()));
        }
    }

    // A lone key has the factor one at every index.
    let single = Multikey::new(keys[..1].to_vec()).unwrap();
    for index in [0, 1, usize::MAX] {
        assert_eq!(single.challenge(index, &mut transcript.clone()), c);
    }
}

#[test]
fn multikey_commit_and_challenge_follow_the_specification() {
    let keys = pubkeys(&test_keys(3));
    let multikey = Multikey::new(keys.clone()).unwrap();
    let key_list = key_list_transcript(&keys);

    // The context is committed the way an ordinary signature commits its
    // key.
    let mut transcript = Transcript::new(b"multikey context");
    multikey.commit(&mut transcript);

    let mut expected = Transcript::new(b"multikey context");
    expected.append_message(b"dom-sep", b"starsig v1");
    expected.append_message(b"X", multikey.aggregated_key().as_bytes());
    assert_eq!(fingerprint(&transcript), fingerprint(&expected));

    // c_i = c * a_i, with c read from the transcript itself.
    let c = wide_challenge(&mut expected, b"c");
    for i in 0..keys.len() {
        let mut t = transcript.clone();
        assert_eq!(multikey.challenge(i, &mut t), c * key_factor(&key_list, i));
        assert_eq!(fingerprint(&t), fingerprint(&expected));
    }
}

// ------------------------------------------------------------------------
// Multi-message signatures
// ------------------------------------------------------------------------

#[test]
fn sign_multimessage() {
    let priv_keys = four_keys();
    let messages = vec![b"message1", b"message2", b"message3", b"message4"];
    let multimessage = Multimessage::new(multimessage_helper(&priv_keys, messages));

    assert!(sign_with_mpc(
        &priv_keys,
        multimessage,
        Transcript::new(b"example transcript")
    )
    .is_ok());
}

#[test]
fn verify_multimessage_mpc() {
    let priv_keys = four_keys();
    let messages = vec![b"message1", b"message2", b"message3", b"message4"];
    let multimessage = Multimessage::new(multimessage_helper(&priv_keys, messages.clone()));

    let (signature, _) = sign_with_mpc(
        &priv_keys,
        multimessage.clone(),
        Transcript::new(b"example transcript"),
    )
    .unwrap();

    assert!(signature
        .verify_multi(
            &mut Transcript::new(b"example transcript"),
            multimessage_helper(&priv_keys, messages)
        )
        .is_ok());
}

#[test]
fn verify_multimessage_singleplayer() {
    let priv_keys = four_keys();
    let messages = vec![b"message1", b"message2", b"message3", b"message4"];
    let pairs = multimessage_helper(&priv_keys, messages.clone());

    let signature = Signature::sign_multi(
        priv_keys.clone(),
        pairs,
        &mut Transcript::new(b"example transcript"),
    )
    .unwrap();

    assert!(signature
        .verify_multi(
            &mut Transcript::new(b"example transcript"),
            multimessage_helper(&priv_keys, messages)
        )
        .is_ok());
}

#[test]
fn check_transcripts_multimessage() {
    let priv_keys = four_keys();
    let messages = vec![b"message1", b"message2", b"message3", b"message4"];
    let multimessage = Multimessage::new(multimessage_helper(&priv_keys, messages.clone()));

    let (signature, prover_challenge) = sign_with_mpc(
        &priv_keys,
        multimessage.clone(),
        Transcript::new(b"example transcript"),
    )
    .unwrap();

    let verifier_transcript = &mut Transcript::new(b"example transcript");
    assert!(signature
        .verify_multi(
            verifier_transcript,
            multimessage_helper(&priv_keys, messages)
        )
        .is_ok());

    let verifier_challenge = verifier_transcript.challenge_scalar(b"test");

    // The protocol leaves the transcripts of the signers and of the
    // verifier in the same state.
    assert_eq!(prover_challenge, verifier_challenge);
}

#[test]
fn check_transcripts_multimessage_singleplayer() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);

    let prover_transcript = &mut Transcript::new(b"example transcript");
    let signature = Signature::sign_multi(&priv_keys, pairs.clone(), prover_transcript).unwrap();

    let verifier_transcript = &mut Transcript::new(b"example transcript");
    assert!(signature.verify_multi(verifier_transcript, pairs).is_ok());

    assert_eq!(
        prover_transcript.challenge_scalar(b"test"),
        verifier_transcript.challenge_scalar(b"test")
    );
}

#[test]
fn multimessage_signing_with_any_number_of_parties() {
    for n in [1, 2, 3, 5, 8] {
        let priv_keys = test_keys(n);
        let messages: Vec<String> = (0..n).map(|i| format!("message of party {}", i)).collect();
        let pairs = multimessage_helper(&priv_keys, messages);
        let transcript = Transcript::new(b"any number of parties");

        // By the parties together ...
        let (signature, _) = sign_with_mpc(
            &priv_keys,
            Multimessage::new(pairs.clone()),
            transcript.clone(),
        )
        .unwrap();
        assert!(accepts_multi(&signature, &transcript, &pairs));

        // ... and by one signer with all the keys.
        let signature =
            Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()).unwrap();
        assert!(accepts_multi(&signature, &transcript, &pairs));
    }
}

#[test]
fn sign_multi_rejects_bad_arguments() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let sign = |privkeys: &[Scalar], pairs: &[(VerificationKey, &'static str)]| {
        Signature::sign_multi(privkeys, pairs.to_vec(), &mut Transcript::new(b"arguments")).err()
    };

    // Nothing to sign with.
    assert_eq!(sign(&[], &[]), Some(MusigError::BadArguments));

    // Too few and too many signing keys.
    assert_eq!(
        sign(&priv_keys[..2], &pairs),
        Some(MusigError::BadArguments)
    );
    assert_eq!(sign(&[], &pairs), Some(MusigError::BadArguments));
    assert_eq!(
        sign(&priv_keys, &pairs[..2]),
        Some(MusigError::BadArguments)
    );
    assert_eq!(sign(&priv_keys, &[]), Some(MusigError::BadArguments));

    assert_eq!(sign(&priv_keys, &pairs), None);
}

#[test]
fn sign_multi_takes_keys_by_value_and_by_reference() {
    let priv_keys = test_keys(2);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two"]);
    let transcript = Transcript::new(b"forms of keys");

    let signatures = [
        Signature::sign_multi(priv_keys.clone(), pairs.clone(), &mut transcript.clone()),
        Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()),
        Signature::sign_multi(priv_keys.iter(), pairs.clone(), &mut transcript.clone()),
        Signature::sign_multi(
            [priv_keys[0], priv_keys[1]],
            pairs.clone(),
            &mut transcript.clone(),
        ),
    ];
    for signature in signatures {
        assert!(accepts_multi(&signature.unwrap(), &transcript, &pairs));
    }
}

#[test]
fn multimessage_takes_messages_of_any_kind() {
    let priv_keys = test_keys(2);
    let transcript = Transcript::new(b"kinds of messages");

    // Byte strings, owned and borrowed, identifiers of a fixed size, and
    // empty messages.
    let vecs = multimessage_helper(&priv_keys, vec![vec![1u8, 2, 3], vec![]]);
    let signature =
        Signature::sign_multi(&priv_keys, vecs.clone(), &mut transcript.clone()).unwrap();
    assert!(accepts_multi(&signature, &transcript, &vecs));

    // The same bytes in another container are the same messages.
    let slices = multimessage_helper(&priv_keys, vec![&[1u8, 2, 3][..], &[][..]]);
    assert!(accepts_multi(&signature, &transcript, &slices));

    let ids = multimessage_helper(&priv_keys, vec![[0x11u8; 32], [0x22u8; 32]]);
    let signature =
        Signature::sign_multi(&priv_keys, ids.clone(), &mut transcript.clone()).unwrap();
    assert!(accepts_multi(&signature, &transcript, &ids));

    // Where one message ends and the next begins is part of what is signed.
    let ab_c = multimessage_helper(&priv_keys, vec!["ab", "c"]);
    let a_bc = multimessage_helper(&priv_keys, vec!["a", "bc"]);
    let signature =
        Signature::sign_multi(&priv_keys, ab_c.clone(), &mut transcript.clone()).unwrap();
    assert!(accepts_multi(&signature, &transcript, &ab_c));
    assert!(!accepts_multi(&signature, &transcript, &a_bc));
}

#[test]
fn multimessage_signature_is_bound_to_keys_messages_and_order() {
    let priv_keys = test_keys(4);
    let messages = vec!["message1", "message2", "message3", "message4"];
    let pairs = multimessage_helper(&priv_keys, messages);
    let transcript = Transcript::new(b"bound signature");

    let by_one = Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()).unwrap();
    let (by_all, _) = sign_with_mpc(
        &priv_keys,
        Multimessage::new(pairs.clone()),
        transcript.clone(),
    )
    .unwrap();

    for signature in [by_one, by_all] {
        assert!(accepts_multi(&signature, &transcript, &pairs));

        // A different message for one of the keys.
        for i in 0..pairs.len() {
            let mut changed = pairs.clone();
            changed[i].1 = "another message";
            assert!(!accepts_multi(&signature, &transcript, &changed));
        }

        // A different key for one of the messages.
        for i in 0..pairs.len() {
            let mut changed = pairs.clone();
            changed[i].0 = VerificationKey::from_secret(&test_key(0x77));
            assert!(!accepts_multi(&signature, &transcript, &changed));
        }

        // The same pairs in a different order.
        let mut swapped = pairs.clone();
        swapped.swap(1, 2);
        assert!(!accepts_multi(&signature, &transcript, &swapped));
        let reversed: Vec<_> = pairs.iter().rev().copied().collect();
        assert!(!accepts_multi(&signature, &transcript, &reversed));

        // The same keys and messages, paired differently.
        let mut exchanged = pairs.clone();
        exchanged[0].1 = pairs[3].1;
        exchanged[3].1 = pairs[0].1;
        assert!(!accepts_multi(&signature, &transcript, &exchanged));

        // Fewer pairs, more pairs, and none.
        assert!(!accepts_multi(&signature, &transcript, &pairs[..3]));
        assert!(!accepts_multi(&signature, &transcript, &pairs[1..]));
        let mut extended = pairs.clone();
        extended.push(pairs[0]);
        assert!(!accepts_multi(&signature, &transcript, &extended));
        assert!(!accepts_multi(&signature, &transcript, &pairs[..0]));

        // A different message in the transcript.
        let other_label = Transcript::new(b"another signature");
        assert!(!accepts_multi(&signature, &other_label, &pairs));
        let mut longer = transcript.clone();
        longer.append_message(b"extra", b"");
        assert!(!accepts_multi(&signature, &longer, &pairs));
    }
}

#[test]
fn tampered_multimessage_signature_is_rejected() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let transcript = Transcript::new(b"tampered signature");

    let signature =
        Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()).unwrap();
    assert!(accepts_multi(&signature, &transcript, &pairs));

    let mut bad = signature;
    bad.s += Scalar::ONE;
    assert!(!accepts_multi(&bad, &transcript, &pairs));

    let mut bad = signature;
    bad.s = -bad.s;
    assert!(!accepts_multi(&bad, &transcript, &pairs));

    let mut bad = signature;
    bad.R = (signature.R.decompress().unwrap() + DECAF_BASEPOINT_POINT).compress();
    assert!(!accepts_multi(&bad, &transcript, &pairs));

    let mut bad = signature;
    bad.R = (-signature.R.decompress().unwrap()).compress();
    assert!(!accepts_multi(&bad, &transcript, &pairs));

    // An R that is not the encoding of a group element.
    let mut bad = signature;
    bad.R = CompressedDecaf([0xff; 56]);
    assert!(!accepts_multi(&bad, &transcript, &pairs));

    // A key that is not the encoding of a group element.
    for i in 0..pairs.len() {
        let mut changed = pairs.clone();
        changed[i].0 = undecodable_key();
        assert!(!accepts_multi(&signature, &transcript, &changed));
    }
}

/// A multi-message signature made by hand, with the nonce `r` and its
/// commitment `R` given separately, by the signing keys that are present.
fn handmade_multi_signature<M: AsRef<[u8]>>(
    transcript: &Transcript,
    pairs: &[(VerificationKey, M)],
    priv_keys: &[Option<Scalar>],
    r: Scalar,
    R: CompressedDecaf,
) -> Signature {
    let mut t = transcript.clone();
    append_pairs(&mut t, pairs);
    t.append_message(b"R", R.as_bytes());

    let mut s = r;
    for (i, x_i) in priv_keys.iter().enumerate() {
        if let Some(x_i) = x_i {
            s += multimessage_challenge(&t, i) * x_i;
        }
    }
    Signature { s, R }
}

#[test]
fn point_that_does_not_decode_is_not_taken_for_the_identity() {
    let priv_keys = test_keys(3);
    let all_keys: Vec<Option<Scalar>> = priv_keys.iter().copied().map(Some).collect();
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let transcript = Transcript::new(b"identity");

    // The identity is a nonce commitment like any other: that of nonce zero.
    let identity = CompressedDecaf::default();
    let signature =
        handmade_multi_signature(&transcript, &pairs, &all_keys, Scalar::ZERO, identity);
    assert!(accepts_multi(&signature, &transcript, &pairs));

    // An R that does not decode must not pass for it.
    let undecodable = CompressedDecaf([0xff; 56]);
    let signature =
        handmade_multi_signature(&transcript, &pairs, &all_keys, Scalar::ZERO, undecodable);
    assert!(!accepts_multi(&signature, &transcript, &pairs));

    let r = test_key(0x33);
    let R = (DECAF_BASEPOINT_POINT * r).compress();
    for absent in 0..pairs.len() {
        let mut keys_present = all_keys.clone();
        keys_present[absent] = None;

        // The identity is a key that anyone can sign for: its signing key
        // is zero.
        let mut with_identity = pairs.clone();
        with_identity[absent].0 = VerificationKey::default();
        let signature = handmade_multi_signature(&transcript, &with_identity, &keys_present, r, R);
        assert!(accepts_multi(&signature, &transcript, &with_identity));

        // A key that does not decode must not pass for it.
        let mut with_undecodable = pairs.clone();
        with_undecodable[absent].0 = undecodable_key();
        let signature =
            handmade_multi_signature(&transcript, &with_undecodable, &keys_present, r, R);
        assert!(!accepts_multi(&signature, &transcript, &with_undecodable));
    }
}

#[test]
fn sign_multi_with_a_wrong_key_does_not_verify() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let transcript = Transcript::new(b"wrong key");

    for i in 0..priv_keys.len() {
        let mut wrong = priv_keys.clone();
        wrong[i] = test_key(0x77);
        let signature =
            Signature::sign_multi(&wrong, pairs.clone(), &mut transcript.clone()).unwrap();
        assert!(!accepts_multi(&signature, &transcript, &pairs));
    }

    // Keys in an order other than that of the pairs.
    let reversed: Vec<Scalar> = priv_keys.iter().rev().copied().collect();
    let signature =
        Signature::sign_multi(&reversed, pairs.clone(), &mut transcript.clone()).unwrap();
    assert!(!accepts_multi(&signature, &transcript, &pairs));
}

#[test]
fn multimessage_with_one_key_is_not_an_ordinary_signature() {
    let x = test_key(1);
    let X = VerificationKey::from_secret(&x);
    let transcript = Transcript::new(b"domain separation");

    // A message that is empty, so that only the protocols differ.
    let pairs = vec![(X, "")];
    let multi = Signature::sign_multi([x], pairs.clone(), &mut transcript.clone()).unwrap();
    let plain = Signature::sign(&mut transcript.clone(), x);

    assert!(accepts_multi(&multi, &transcript, &pairs));
    assert!(accepts(&plain, &transcript, X));

    assert!(!accepts(&multi, &transcript, X));
    assert!(!accepts_multi(&plain, &transcript, &pairs));
}

#[test]
fn multimessage_without_keys_is_signed_by_nobody() {
    // With no pairs the equation is s·B = R, which anyone can satisfy.
    // A verifier must not take such a signature for an authorization.
    let transcript = Transcript::new(b"nobody");
    let s = test_key(0x31);
    let forged = Signature {
        s,
        R: (DECAF_BASEPOINT_POINT * s).compress(),
    };
    let nothing: [(VerificationKey, &str); 0] = [];
    assert!(accepts_multi(&forged, &transcript, &nothing));

    // The same trick does not work once there is a key.
    let pairs = [(VerificationKey::from_secret(&test_key(1)), "message")];
    assert!(!accepts_multi(&forged, &transcript, &pairs));
}

#[test]
fn multimessage_verification_follows_the_specification() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);

    let mut message = Transcript::new(b"specification");
    message.append_message(b"common", b"what all the signers sign");

    let signature = Signature::sign_multi(&priv_keys, pairs.clone(), &mut message.clone()).unwrap();

    // The transcript takes the pairs and then the nonce commitment ...
    let mut t = message.clone();
    append_pairs(&mut t, &pairs);
    t.append_message(b"R", signature.R.as_bytes());

    // ... and the verifier checks s·B == R + sum{c_i·X_i}.
    let mut rhs = signature.R.decompress().unwrap();
    for (i, (X_i, _)) in pairs.iter().enumerate() {
        rhs += multimessage_challenge(&t, i) * point(X_i);
    }
    assert_eq!(signature.s * DECAF_BASEPOINT_POINT, rhs);

    // Verification leaves the transcript where R went in.
    let mut verifier = message.clone();
    assert!(signature.verify_multi(&mut verifier, pairs).is_ok());
    assert_eq!(fingerprint(&verifier), fingerprint(&t));
}

#[test]
fn multimessage_accessors() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let multimessage = Multimessage::new(pairs.clone());

    assert_eq!(multimessage.len(), 3);
    assert!(!multimessage.is_empty());
    for (i, (X, _)) in pairs.iter().enumerate() {
        assert_eq!(multimessage.key(i), *X);
    }

    let empty = Multimessage::<&str>::new(vec![]);
    assert_eq!(empty.len(), 0);
    assert!(empty.is_empty());
}

#[test]
#[should_panic]
fn multimessage_has_no_key_beyond_the_last() {
    // The panic that the documentation of `MusigContext::key` warns of.
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let _ = Multimessage::new(pairs).key(3);
}

#[test]
fn multimessage_challenge_takes_any_index() {
    // `challenge` does not look at the number of keys: past the last key
    // it returns what the rule gives for the index, the challenge of no
    // key, and with no keys at all it does the same.
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let multimessage = Multimessage::new(pairs);
    let empty = Multimessage::<&str>::new(vec![]);

    let transcript = Transcript::new(b"multimessage context");
    for index in [3, 4, usize::MAX] {
        let challenge = multimessage.challenge(index, &mut transcript.clone());
        assert_eq!(challenge, multimessage_challenge(&transcript, index));
        assert_eq!(challenge, empty.challenge(index, &mut transcript.clone()));
        for i in 0..3 {
            assert_ne!(
                challenge,
                multimessage.challenge(i, &mut transcript.clone())
            );
        }
    }
}

#[test]
fn multimessage_commit_and_challenge_follow_the_specification() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "", "three"]);
    let multimessage = Multimessage::new(pairs.clone());

    let mut transcript = Transcript::new(b"multimessage context");
    multimessage.commit(&mut transcript);

    let mut expected = Transcript::new(b"multimessage context");
    append_pairs(&mut expected, &pairs);
    assert_eq!(fingerprint(&transcript), fingerprint(&expected));

    // Each key has a challenge of its own, read from a copy: the transcript
    // itself does not move.
    let mut challenges = Vec::new();
    for i in 0..pairs.len() {
        let mut t = transcript.clone();
        let c_i = multimessage.challenge(i, &mut t);
        assert_eq!(c_i, multimessage_challenge(&expected, i));
        assert_eq!(fingerprint(&t), fingerprint(&expected));
        challenges.push(c_i);
    }
    assert_ne!(challenges[0], challenges[1]);
    assert_ne!(challenges[0], challenges[2]);
    assert_ne!(challenges[1], challenges[2]);
}

#[test]
fn multimessage_domain_separator() {
    let mut transcript = Transcript::new(b"domain separator");
    transcript.musig_multimessage_domain_sep(3);

    let mut expected = Transcript::new(b"domain separator");
    expected.append_message(b"dom-sep", b"musig-multimessage v1");
    expected.append_message(b"n", &3u64.to_le_bytes());
    assert_eq!(fingerprint(&transcript), fingerprint(&expected));

    // The number of keys is part of it.
    let mut other = Transcript::new(b"domain separator");
    other.musig_multimessage_domain_sep(4);
    assert_ne!(fingerprint(&transcript), fingerprint(&other));
}

// ------------------------------------------------------------------------
// Batch verification
// ------------------------------------------------------------------------

/// One of several signatures of different kinds over the same transcript.
enum Signed {
    Plain(Signature, VerificationKey),
    Multi(Signature, Vec<(VerificationKey, String)>),
}

impl Signed {
    fn verify_batched(&self, transcript: &Transcript, batch: &mut BatchVerifier<ChaCha20Rng>) {
        match self {
            Signed::Plain(sig, X) => sig.verify_batched(&mut transcript.clone(), *X, batch),
            Signed::Multi(sig, pairs) => {
                sig.verify_multi_batched(&mut transcript.clone(), pairs.clone(), batch)
            }
        }
    }

    fn signature_mut(&mut self) -> &mut Signature {
        match self {
            Signed::Plain(sig, _) => sig,
            Signed::Multi(sig, _) => sig,
        }
    }
}

/// Signatures of every kind this crate makes: by one key, by an aggregated
/// key, and multi-message signatures for one, two and four keys, made by
/// one signer or by several.
fn signatures_of_every_kind(transcript: &Transcript) -> Vec<Signed> {
    let mut signed = Vec::new();

    let x = test_key(0x41);
    signed.push(Signed::Plain(
        Signature::sign(&mut transcript.clone(), x),
        VerificationKey::from_secret(&x),
    ));

    let priv_keys = test_keys(3);
    let multikey = multikey_helper(&priv_keys);
    let (sig, _) = sign_with_mpc(&priv_keys, multikey.clone(), transcript.clone()).unwrap();
    signed.push(Signed::Plain(sig, multikey.aggregated_key()));

    for n in [1, 2, 4] {
        let priv_keys: Vec<Scalar> = (0..n).map(|i| test_key(0x50 + (n * 8 + i) as u8)).collect();
        let messages: Vec<String> = (0..n).map(|i| format!("message {} of {}", i, n)).collect();
        let pairs = multimessage_helper(&priv_keys, messages);
        let sig =
            Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()).unwrap();
        signed.push(Signed::Multi(sig, pairs));
    }

    let priv_keys = test_keys(2);
    let pairs = multimessage_helper(&priv_keys, vec!["left".to_string(), "right".to_string()]);
    let (sig, _) = sign_with_mpc(
        &priv_keys,
        Multimessage::new(pairs.clone()),
        transcript.clone(),
    )
    .unwrap();
    signed.push(Signed::Multi(sig, pairs));

    signed
}

#[test]
fn verify_multi_batched_with_other_signatures() {
    let transcript = Transcript::new(b"batch");
    let signed = signatures_of_every_kind(&transcript);

    let mut batch = BatchVerifier::new(test_rng(1));
    for item in &signed {
        item.verify_batched(&transcript, &mut batch);
    }
    assert!(batch.verify().is_ok());
}

#[test]
fn batch_with_one_bad_signature_is_rejected() {
    let transcript = Transcript::new(b"batch");

    for bad in 0..signatures_of_every_kind(&transcript).len() {
        let mut signed = signatures_of_every_kind(&transcript);
        signed[bad].signature_mut().s += Scalar::ONE;

        let mut batch = BatchVerifier::new(test_rng(2));
        for item in &signed {
            item.verify_batched(&transcript, &mut batch);
        }
        assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));
    }
}

#[test]
fn batch_checkpoint_drops_a_multimessage_signature() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let transcript = Transcript::new(b"checkpoint");

    let good = Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()).unwrap();
    let mut bad = good;
    bad.s += Scalar::ONE;

    // The bad signature spoils the batch ...
    let mut batch = BatchVerifier::new(test_rng(3));
    good.verify_multi_batched(&mut transcript.clone(), pairs.clone(), &mut batch);
    bad.verify_multi_batched(&mut transcript.clone(), pairs.clone(), &mut batch);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    // ... unless the batch is taken back to where it was before it.
    let mut batch = BatchVerifier::new(test_rng(3));
    good.verify_multi_batched(&mut transcript.clone(), pairs.clone(), &mut batch);
    let snapshot = batch.snapshot();
    bad.verify_multi_batched(&mut transcript.clone(), pairs.clone(), &mut batch);
    batch.restore(&snapshot);
    good.verify_multi_batched(&mut transcript.clone(), pairs, &mut batch);
    assert!(batch.verify().is_ok());
}

// ------------------------------------------------------------------------
// The multi-party protocol
// ------------------------------------------------------------------------

#[test]
fn precommitment_follows_the_specification() {
    let R = DECAF_BASEPOINT_POINT * test_key(0x61);
    let precommitment = NonceCommitment::new(R).precommit();

    let mut h = Transcript::new(b"Musig.nonce-precommit");
    h.append_message(b"R", R.compress().as_bytes());
    let mut expected = [0u8; 32];
    h.challenge_bytes(b"precommitment", &mut expected);

    assert_eq!(precommitment.0, expected);

    // Another commitment has another precommitment.
    let other = NonceCommitment::new(R + DECAF_BASEPOINT_POINT).precommit();
    assert_ne!(precommitment.0, other.0);
}

/// Checks one run of the protocol, step by step, against the equations of
/// the specification.
fn check_protocol_run<C: MusigContext + Clone>(privkeys: &[Scalar], context: &C) {
    let mut transcript = Transcript::new(b"specification");
    transcript.append_message(b"common", b"what all the signers sign");

    let run = run_with_fixed_entropy(privkeys, context, &transcript);
    let n = privkeys.len();

    // R_i = r_i·B, and the precommitment is its hash.
    for i in 0..n {
        assert_eq!(run.commitments[i], run.nonces[i] * DECAF_BASEPOINT_POINT);
        assert_eq!(
            run.precommitments[i],
            NonceCommitment::new(run.commitments[i]).precommit().0
        );
    }

    // R = sum_i(R_i)
    let R: DecafPoint = run.commitments.iter().sum();
    assert_eq!(run.signature.R, R.compress());

    // The transcript takes the context and then R.
    context.commit(&mut transcript);
    transcript.append_message(b"R", R.compress().as_bytes());

    // s_i = r_i + c_i·x_i, which anyone can check as s_i·B = R_i + c_i·X_i.
    for (i, x_i) in privkeys.iter().enumerate() {
        let c_i = context.challenge(i, &mut transcript.clone());
        assert_eq!(run.shares[i], run.nonces[i] + c_i * x_i);
        assert_eq!(
            run.shares[i] * DECAF_BASEPOINT_POINT,
            run.commitments[i] + c_i * point(&context.key(i))
        );
    }

    // s = sum_i(s_i)
    let s: Scalar = run.shares.iter().sum();
    assert_eq!(run.signature.s, s);
}

#[test]
fn multi_party_signing_follows_the_specification() {
    for n in [1, 2, 4] {
        let priv_keys = test_keys(n);

        check_protocol_run(&priv_keys, &multikey_helper(&priv_keys));

        let messages: Vec<String> = (0..n).map(|i| format!("message {}", i)).collect();
        let pairs = multimessage_helper(&priv_keys, messages);
        check_protocol_run(&priv_keys, &Multimessage::new(pairs));
    }
}

#[test]
fn signing_is_randomized() {
    let priv_keys = test_keys(2);
    let multikey = multikey_helper(&priv_keys);
    let transcript = Transcript::new(b"randomized");

    let (first, _) = sign_with_mpc(&priv_keys, multikey.clone(), transcript.clone()).unwrap();
    let (second, _) = sign_with_mpc(&priv_keys, multikey.clone(), transcript.clone()).unwrap();
    assert_ne!(first.R, second.R);
    assert!(accepts(&first, &transcript, multikey.aggregated_key()));
    assert!(accepts(&second, &transcript, multikey.aggregated_key()));

    let pairs = multimessage_helper(&priv_keys, vec!["one", "two"]);
    let first = Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()).unwrap();
    let second = Signature::sign_multi(&priv_keys, pairs.clone(), &mut transcript.clone()).unwrap();
    assert_ne!(first.R, second.R);
    assert!(accepts_multi(&first, &transcript, &pairs));
    assert!(accepts_multi(&second, &transcript, &pairs));
}

#[test]
fn nonce_depends_on_key_message_and_entropy() {
    let x = test_key(1);
    let multikey = multikey_helper(&[x]);

    // The nonce commitment a party would reveal.
    let commitment = |x: Scalar, label: &'static [u8], seed: u8| {
        let mut transcript = Transcript::new(label);
        let (party, precommitment) =
            Signer::start_with_rng(&mut transcript, 0, x, multikey.clone(), &mut test_rng(seed));
        let (_, commitment) = party.receive_precommitments(vec![precommitment]);
        commitment_point(&commitment)
    };

    let R = commitment(x, b"message", 1);
    assert_eq!(R, commitment(x, b"message", 1));
    assert_ne!(R, commitment(test_key(2), b"message", 1));
    assert_ne!(R, commitment(x, b"another message", 1));
    assert_ne!(R, commitment(x, b"message", 2));
}

#[test]
fn sign_multi_nonce_depends_on_everything_that_is_signed() {
    // A signer who holds all the keys of a multi-message signature draws
    // one nonce. With the entropy held fixed, as when the system's
    // generator repeats itself, the nonce must still change with anything
    // that changes a challenge, or two signatures would share a nonce and
    // give the signing keys away.
    let keys = test_keys(2);
    let pairs = multimessage_helper(&keys, vec!["one", "two"]);
    let nonce_commitment = |priv_keys: &[Scalar],
                            pairs: &[(VerificationKey, &'static str)],
                            label: &'static [u8],
                            seed: u8| {
        sign_multi_with_rng(
            priv_keys,
            pairs.to_vec(),
            &mut Transcript::new(label),
            &mut test_rng(seed),
        )
        .unwrap()
        .R
    };

    let R = nonce_commitment(&keys, &pairs, b"message", 1);
    assert_eq!(R, nonce_commitment(&keys, &pairs, b"message", 1));

    // The common message and the entropy.
    assert_ne!(R, nonce_commitment(&keys, &pairs, b"another message", 1));
    assert_ne!(R, nonce_commitment(&keys, &pairs, b"message", 2));

    // Each of the pairs: either message, a key, and their order.
    let first_message = multimessage_helper(&keys, vec!["ONE", "two"]);
    assert_ne!(R, nonce_commitment(&keys, &first_message, b"message", 1));
    let last_message = multimessage_helper(&keys, vec!["one", "TWO"]);
    assert_ne!(R, nonce_commitment(&keys, &last_message, b"message", 1));
    let mut other_key = pairs.clone();
    other_key[1].0 = VerificationKey::from_secret(&test_key(9));
    assert_ne!(R, nonce_commitment(&keys, &other_key, b"message", 1));
    let mut swapped = pairs.clone();
    swapped.swap(0, 1);
    assert_ne!(R, nonce_commitment(&keys, &swapped, b"message", 1));

    // Each of the signing keys, with the pairs as they are, and their
    // order.
    let other_first = [test_key(8), keys[1]];
    assert_ne!(R, nonce_commitment(&other_first, &pairs, b"message", 1));
    let other_last = [keys[0], test_key(9)];
    assert_ne!(R, nonce_commitment(&other_last, &pairs, b"message", 1));
    let exchanged = [keys[1], keys[0]];
    assert_ne!(R, nonce_commitment(&exchanged, &pairs, b"message", 1));
}

#[test]
fn commitment_that_differs_from_the_precommitment_is_blamed() {
    let priv_keys = test_keys(4);
    let keys = pubkeys(&priv_keys);
    let multikey = multikey_helper(&priv_keys);
    let n = priv_keys.len();

    for cheater in 0..n {
        for receiver in 0..n {
            let mut transcripts = vec![Transcript::new(b"example transcript"); n];
            let (parties, precomms) = start_all(&priv_keys, &multikey, &mut transcripts);
            let (mut parties, mut comms) = precommit_all(parties, &precomms);

            // The cheater reveals a commitment other than the one it
            // precommitted to, shifted by something of its choosing.
            let shifted = commitment_point(&comms[cheater]) + DECAF_BASEPOINT_POINT;
            comms[cheater] = NonceCommitment::new(shifted);

            // Every other party names the cheater. To the party in whose
            // own place the changed commitment stands, it is the round
            // that is wrong, and it blames nobody.
            let expected = if receiver == cheater {
                MusigError::BadArguments
            } else {
                MusigError::ShareError {
                    pubkey: keys[cheater].to_bytes(),
                }
            };
            let result = parties.remove(receiver).receive_commitments(comms);
            assert_eq!(result.err(), Some(expected));
        }
    }
}

#[test]
fn precommitment_that_differs_from_the_commitment_is_blamed() {
    let priv_keys = test_keys(4);
    let keys = pubkeys(&priv_keys);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three", "four"]);
    let multimessage = Multimessage::new(pairs);
    let n = priv_keys.len();

    for cheater in 0..n {
        for receiver in 0..n {
            let mut transcripts = vec![Transcript::new(b"example transcript"); n];
            let (parties, mut precomms) = start_all(&priv_keys, &multimessage, &mut transcripts);

            // The cheater precommits to something else than what it reveals.
            let other = NonceCommitment::new(DECAF_BASEPOINT_POINT * test_key(0x62));
            precomms[cheater] = other.precommit();

            // As above: the others name the cheater, and the party that
            // finds a precommitment other than its own in its own place
            // blames nobody.
            let expected = if receiver == cheater {
                MusigError::BadArguments
            } else {
                MusigError::ShareError {
                    pubkey: keys[cheater].to_bytes(),
                }
            };
            let (mut parties, comms) = precommit_all(parties, &precomms);
            let result = parties.remove(receiver).receive_commitments(comms);
            assert_eq!(result.err(), Some(expected));
        }
    }
}

#[test]
fn every_byte_of_a_precommitment_matters() {
    let priv_keys = test_keys(2);
    let keys = pubkeys(&priv_keys);
    let multikey = multikey_helper(&priv_keys);

    for byte in 0..32 {
        let mut transcripts = vec![Transcript::new(b"example transcript"); 2];
        let (parties, mut precomms) = start_all(&priv_keys, &multikey, &mut transcripts);

        // One bit of the precommitment of party 1 is flipped on the way.
        let mut bytes = precomms[1].0;
        bytes[byte] ^= 1 << (byte % 8);
        precomms[1] = NoncePrecommitment(bytes);

        let (mut parties, comms) = precommit_all(parties, &precomms);
        let result = parties.remove(0).receive_commitments(comms);
        assert_eq!(
            result.err(),
            Some(MusigError::ShareError {
                pubkey: keys[1].to_bytes()
            })
        );
    }
}

#[test]
fn exchanged_commitments_blame_the_first_of_the_two() {
    let priv_keys = test_keys(4);
    let keys = pubkeys(&priv_keys);
    let multikey = multikey_helper(&priv_keys);

    let mut transcripts = vec![Transcript::new(b"example transcript"); 4];
    let (parties, precomms) = start_all(&priv_keys, &multikey, &mut transcripts);
    let (mut parties, mut comms) = precommit_all(parties, &precomms);

    // The commitments of parties 1 and 3 arrive in each other's place. The
    // sum R is the same, but neither matches the precommitment before it.
    comms.swap(1, 3);

    let result = parties.remove(0).receive_commitments(comms);
    assert_eq!(
        result.err(),
        Some(MusigError::ShareError {
            pubkey: keys[1].to_bytes()
        })
    );
}

/// With every party but one honest, each party finds the bad share and
/// names the key of the party that sent it.
fn check_bad_share_is_blamed<C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: &C,
    spoil: impl Fn(&mut [Scalar], usize),
) {
    let transcript = Transcript::new(b"example transcript");
    let n = privkeys.len();

    for (cheater, key) in pubkeys(privkeys).iter().enumerate() {
        for receiver in 0..n {
            let (mut parties, mut shares) = run_to_shares(privkeys, context, &transcript);
            spoil(&mut shares, cheater);

            let result = parties.remove(receiver).receive_shares(shares);
            assert_eq!(
                result.err(),
                Some(MusigError::ShareError {
                    pubkey: key.to_bytes()
                })
            );
        }
    }
}

#[test]
fn invalid_share_is_blamed() {
    let priv_keys = test_keys(4);
    let multikey = multikey_helper(&priv_keys);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three", "four"]);
    let multimessage = Multimessage::new(pairs);

    let off_by_one = |shares: &mut [Scalar], i: usize| shares[i] += Scalar::ONE;
    let negated = |shares: &mut [Scalar], i: usize| shares[i] = -shares[i];
    let zero = |shares: &mut [Scalar], i: usize| shares[i] = Scalar::ZERO;
    let of_the_next_party = |shares: &mut [Scalar], i: usize| shares[i] = shares[(i + 1) % 4];

    check_bad_share_is_blamed(&priv_keys, &multikey, off_by_one);
    check_bad_share_is_blamed(&priv_keys, &multikey, negated);
    check_bad_share_is_blamed(&priv_keys, &multikey, zero);
    check_bad_share_is_blamed(&priv_keys, &multikey, of_the_next_party);

    check_bad_share_is_blamed(&priv_keys, &multimessage, off_by_one);
    check_bad_share_is_blamed(&priv_keys, &multimessage, negated);
    check_bad_share_is_blamed(&priv_keys, &multimessage, zero);
    check_bad_share_is_blamed(&priv_keys, &multimessage, of_the_next_party);
}

#[test]
fn several_invalid_shares_blame_the_first() {
    let priv_keys = test_keys(4);
    let keys = pubkeys(&priv_keys);
    let multikey = multikey_helper(&priv_keys);
    let transcript = Transcript::new(b"example transcript");

    let (mut parties, mut shares) = run_to_shares(&priv_keys, &multikey, &transcript);

    // Errors that cancel in the sum are found all the same.
    shares[1] += Scalar::ONE;
    shares[3] -= Scalar::ONE;

    let result = parties.remove(0).receive_shares(shares);
    assert_eq!(
        result.err(),
        Some(MusigError::ShareError {
            pubkey: keys[1].to_bytes()
        })
    );
}

#[test]
fn party_without_the_signing_key_is_blamed() {
    let priv_keys = test_keys(3);
    let keys = pubkeys(&priv_keys);
    let multikey = multikey_helper(&priv_keys);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let multimessage = Multimessage::new(pairs);
    let transcript = Transcript::new(b"example transcript");

    /// The context of each party: the cheater's signer is told that the
    /// key at its position is the one it has the signing key of. An honest
    /// signer would refuse to go on otherwise.
    fn contexts<C: MusigContext + Clone>(
        context: &C,
        cheater: usize,
        key: VerificationKey,
    ) -> Vec<Rigged<C>> {
        (0..context.len())
            .map(|i| Rigged {
                key: Some((cheater, key)).filter(|_| i == cheater),
                ..Rigged::honest(context.clone())
            })
            .collect()
    }

    for cheater in 0..3 {
        // The cheater follows the protocol, but with a key of its own
        // in place of the signing key of the key it stands for.
        let mut used_keys = priv_keys.clone();
        used_keys[cheater] = test_key(0x77);
        let used_key = VerificationKey::from_secret(&used_keys[cheater]);
        let blamed = Some(MusigError::ShareError {
            pubkey: keys[cheater].to_bytes(),
        });

        let contexts_of_all = contexts(&multikey, cheater, used_key);
        let (mut parties, shares) = run_to_shares_each(&used_keys, contexts_of_all, &transcript);
        let receiver = (cheater + 1) % 3;
        assert_eq!(
            parties.remove(receiver).receive_shares(shares).err(),
            blamed
        );

        let contexts_of_all = contexts(&multimessage, cheater, used_key);
        let (mut parties, shares) = run_to_shares_each(&used_keys, contexts_of_all, &transcript);
        assert_eq!(
            parties.remove(receiver).receive_shares(shares).err(),
            blamed
        );
    }
}

#[test]
fn party_that_answers_for_another_position_is_blamed() {
    let priv_keys = test_keys(3);
    let keys = pubkeys(&priv_keys);
    let multikey = multikey_helper(&priv_keys);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let multimessage = Multimessage::new(pairs);

    // The share of party 1 answers the challenge of the key at position 2.
    // It is what a party would send that took its key to be at position 2;
    // an honest signer refuses to do that (see
    // `signer_refuses_a_slot_that_is_not_its_own`), so the cheater's signer
    // is given a context that hands out the other challenge.
    fn run<C: MusigContext + Clone>(priv_keys: &[Scalar], context: &C) -> Option<MusigError> {
        let contexts = (0..3)
            .map(|i| Rigged {
                challenge: Some((1, 2)).filter(|_| i == 1),
                ..Rigged::honest(context.clone())
            })
            .collect();
        let transcript = Transcript::new(b"example transcript");
        let (mut parties, shares) = run_to_shares_each(priv_keys, contexts, &transcript);
        parties.remove(0).receive_shares(shares).err()
    }

    let blamed = Some(MusigError::ShareError {
        pubkey: keys[1].to_bytes(),
    });
    assert_eq!(run(&priv_keys, &multikey), blamed);
    assert_eq!(run(&priv_keys, &multimessage), blamed);
}

#[test]
fn party_that_signs_something_else_is_blamed() {
    let priv_keys = test_keys(3);
    let keys = pubkeys(&priv_keys);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let transcript = Transcript::new(b"example transcript");

    // Party 1 has its own idea of the message of party 2 ...
    let mut other_pairs = pairs.clone();
    other_pairs[2].1 = "another message";
    // ... or of what all the parties sign in common.
    let other_transcript = Transcript::new(b"another transcript");

    let views = [
        (other_pairs, transcript.clone()),
        (pairs.clone(), other_transcript),
    ];
    for (pairs_of_1, transcript_of_1) in views {
        let mut transcripts = vec![transcript.clone(), transcript_of_1, transcript.clone()];
        let (parties, precomms): (Vec<_>, Vec<_>) = priv_keys
            .iter()
            .zip(transcripts.iter_mut())
            .enumerate()
            .map(|(i, (x_i, transcript))| {
                let pairs = if i == 1 { &pairs_of_1 } else { &pairs };
                Signer::start(transcript, i, *x_i, Multimessage::new(pairs.clone()))
            })
            .unzip();
        let (parties, comms) = precommit_all(parties, &precomms);
        let (mut parties, shares) = commit_all(parties, &comms);

        // To the others, the share of party 1 is not valid ...
        let party_0 = parties.remove(0);
        assert_eq!(
            party_0.receive_shares(shares.clone()).err(),
            Some(MusigError::ShareError {
                pubkey: keys[1].to_bytes()
            })
        );

        // ... and to party 1, the very first share is not.
        let party_1 = parties.remove(0);
        assert_eq!(
            party_1.receive_shares(shares).err(),
            Some(MusigError::ShareError {
                pubkey: keys[0].to_bytes()
            })
        );
    }
}

#[test]
fn key_that_does_not_decode_is_reported_with_the_shares() {
    let priv_keys = test_keys(3);
    let transcript = Transcript::new(b"example transcript");

    // A multi-message context takes keys as they are, so to the other
    // parties a bad one shows up only when the share of its party is to be
    // checked. Nobody has the signing key of such a key, and an honest
    // signer at its position refuses to go on (see
    // `signer_refuses_a_slot_that_is_not_its_own`), so the party there is
    // one that tells its signer of another key.
    let keys = pubkeys(&priv_keys);
    for bad in 0..3 {
        let mut pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
        pairs[bad].0 = undecodable_key();
        let multimessage = Multimessage::new(pairs);

        for receiver in (0..3).filter(|receiver| *receiver != bad) {
            let contexts = (0..3)
                .map(|i| Rigged {
                    key: Some((bad, keys[bad])).filter(|_| i == bad),
                    ..Rigged::honest(multimessage.clone())
                })
                .collect();
            let (mut parties, shares) = run_to_shares_each(&priv_keys, contexts, &transcript);
            assert_eq!(
                parties.remove(receiver).receive_shares(shares).err(),
                Some(MusigError::InvalidPoint)
            );
        }
    }
}

/// Every party refuses, and blames nobody for it, a round in which the
/// item at its own position is not the one it sent.
fn check_own_messages_must_come_back<C: MusigContext + Clone>(privkeys: &[Scalar], context: &C) {
    let transcript = Transcript::new(b"example transcript");
    let n = privkeys.len();
    assert!(n > 1);

    for receiver in 0..n {
        let neighbour = (receiver + 1) % n;

        for case in 0..5 {
            let mut transcripts = vec![transcript.clone(); n];
            let (parties, mut precomms) = start_all(privkeys, context, &mut transcripts);

            // A second run of the same parties: its messages are as good
            // as those of the first, only they are not the ones the
            // receiver sent.
            let mut other_transcripts = vec![transcript.clone(); n];
            let (others, other_precomms) = start_all(privkeys, context, &mut other_transcripts);
            let (_, other_comms) = precommit_all(others, &other_precomms);

            // 0: the precommitment of the receiver is replaced;
            // 1: its commitment is;
            // 2: both are, by a pair that fits together;
            // 3: both arrive in the place of the neighbour's, and the
            //    neighbour's in theirs;
            // 4: the neighbour's are said twice, the receiver's not at all.
            // The last three leave every commitment with a precommitment
            // that stands for it.
            match case {
                0 | 2 => precomms[receiver] = other_precomms[receiver],
                3 => precomms.swap(receiver, neighbour),
                4 => precomms[receiver] = precomms[neighbour],
                _ => {}
            }
            let (mut parties, mut comms) = precommit_all(parties, &precomms);
            match case {
                1 | 2 => comms[receiver] = other_comms[receiver],
                3 => comms.swap(receiver, neighbour),
                4 => comms[receiver] = comms[neighbour],
                _ => {}
            }

            let result = parties.remove(receiver).receive_commitments(comms);
            assert_eq!(
                result.err(),
                Some(MusigError::BadArguments),
                "party {}, case {}",
                receiver,
                case
            );
        }
    }
}

#[test]
fn signer_refuses_rounds_without_its_own_messages() {
    let priv_keys = test_keys(3);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);

    check_own_messages_must_come_back(&priv_keys, &multikey_helper(&priv_keys));
    check_own_messages_must_come_back(&priv_keys, &Multimessage::new(pairs));
}

/// A party refuses to sign, and blames nobody, if the key at its position
/// is not the key of its signing key. `position` and `x_i` are what the
/// party at `index` among the honest ones is started with in their place;
/// its messages travel at `position` if that is the place of a key, and at
/// `index` otherwise.
fn check_slot_is_refused<C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: &C,
    index: usize,
    position: usize,
    x_i: Scalar,
) {
    let n = privkeys.len();
    let mut transcripts = vec![Transcript::new(b"example transcript"); n];
    let (parties, mut precomms): (Vec<_>, Vec<_>) = privkeys
        .iter()
        .zip(transcripts.iter_mut())
        .enumerate()
        .map(|(i, (x, transcript))| {
            if i == index {
                Signer::start(transcript, position, x_i, context.clone())
            } else {
                Signer::start(transcript, i, *x, context.clone())
            }
        })
        .unzip();

    // The messages of the party are put where it expects to find them, so
    // that the place of its key is all that is wrong.
    if position < n {
        precomms.swap(index, position);
    }
    let (mut parties, mut comms) = precommit_all(parties, &precomms);
    if position < n {
        comms.swap(index, position);
    }

    let result = parties.remove(index).receive_commitments(comms);
    assert_eq!(
        result.err(),
        Some(MusigError::BadArguments),
        "position {}",
        position
    );
}

#[test]
fn signer_refuses_a_slot_that_is_not_its_own() {
    let priv_keys = test_keys(3);
    let multikey = multikey_helper(&priv_keys);
    let pairs = multimessage_helper(&priv_keys, vec!["one", "two", "three"]);
    let multimessage = Multimessage::new(pairs.clone());

    for index in 0..3 {
        // The right position with a signing key that is not that of the
        // key there.
        check_slot_is_refused(&priv_keys, &multikey, index, index, test_key(0x77));
        check_slot_is_refused(&priv_keys, &multimessage, index, index, test_key(0x77));

        // The right signing key at the position of another key, and at
        // positions where there is no key at all.
        for position in [(index + 1) % 3, (index + 2) % 3, 3, 4, usize::MAX] {
            let x_i = priv_keys[index];
            check_slot_is_refused(&priv_keys, &multikey, index, position, x_i);
            check_slot_is_refused(&priv_keys, &multimessage, index, position, x_i);
        }

        // A key that does not decode is the key of no signing key.
        let mut undecodable = pairs.clone();
        undecodable[index].0 = undecodable_key();
        let context = Multimessage::new(undecodable);
        check_slot_is_refused(&priv_keys, &context, index, index, priv_keys[index]);
    }

    // The same for a lone key that does not decode.
    let lone = Multikey::new(vec![undecodable_key()]).unwrap();
    check_slot_is_refused(&priv_keys[..1], &lone, 0, 0, priv_keys[0]);

    // A context without keys has no position to sign at.
    let nobody = Multimessage::new(Vec::<(VerificationKey, &str)>::new());
    let mut transcript = Transcript::new(b"example transcript");
    let (party, _) = Signer::start(&mut transcript, 0, priv_keys[0], nobody);
    let (party, _) = party.receive_precommitments(Vec::new());
    assert_eq!(
        party.receive_commitments(Vec::new()).err(),
        Some(MusigError::BadArguments)
    );
}

/// A signer that holds no key of the context looks on: it is started at a
/// position beyond the last key and is given the messages of the parties
/// that hold the keys, all of them honest. Nothing it receives is wrong,
/// so nothing but its position can refuse it.
fn check_onlooker_is_refused<C: MusigContext + Clone>(privkeys: &[Scalar], context: &C) {
    let n = privkeys.len();
    for position in [n, n + 1, usize::MAX] {
        let mut transcripts = vec![Transcript::new(b"example transcript"); n];
        let mut transcript = Transcript::new(b"example transcript");
        let (parties, precomms) = start_all(privkeys, context, &mut transcripts);
        let (onlooker, _) =
            Signer::start(&mut transcript, position, test_key(0x77), context.clone());

        let (parties, comms) = precommit_all(parties, &precomms);
        let (onlooker, _) = onlooker.receive_precommitments(precomms.clone());

        assert_eq!(
            onlooker.receive_commitments(comms.clone()).err(),
            Some(MusigError::BadArguments),
            "position {}",
            position
        );

        // The parties themselves go on to their signature.
        let (parties, shares) = commit_all(parties, &comms);
        for party in parties {
            assert!(party.receive_shares(shares.clone()).is_ok());
        }
    }
}

#[test]
fn signer_that_only_looks_on_is_refused() {
    // In the Ristretto crate such a signer passes every round and returns
    // the signature of the parties, without having added anything to it.
    let priv_keys = test_keys(3);
    let multikey = multikey_helper(&priv_keys);
    let multimessage = Multimessage::new(multimessage_helper(&priv_keys, vec!["a", "b", "c"]));
    let lone = multikey_helper(&priv_keys[..1]);
    check_onlooker_is_refused(&priv_keys, &multikey);
    check_onlooker_is_refused(&priv_keys, &multimessage);
    check_onlooker_is_refused(&priv_keys[..1], &lone);

    // The only key of a `Multikey` has a challenge that does not depend on
    // its position, so the party that holds it could sign at any position,
    // and in the Ristretto crate it does. Here it is held to its own.
    for position in [1, 2, usize::MAX] {
        let mut transcript = Transcript::new(b"example transcript");
        let (party, precommitment) =
            Signer::start(&mut transcript, position, priv_keys[0], lone.clone());
        let (party, commitment) = party.receive_precommitments(vec![precommitment]);
        assert_eq!(
            party.receive_commitments(vec![commitment]).err(),
            Some(MusigError::BadArguments),
            "position {}",
            position
        );
    }
}

/// The messages of one round with the wrong number of items: none at all,
/// the last one missing, the first one missing, and one too many.
fn wrong_lengths<T: Clone>(items: &[T]) -> [Vec<T>; 4] {
    let mut longer = items.to_vec();
    longer.push(items[0].clone());
    [
        Vec::new(),
        items[..items.len() - 1].to_vec(),
        items[1..].to_vec(),
        longer,
    ]
}

/// In every round, every party refuses a vector that does not have one
/// item for each key, and blames nobody for it.
fn check_wrong_lengths_are_refused<C: MusigContext + Clone>(privkeys: &[Scalar], context: &C) {
    let transcript = Transcript::new(b"example transcript");
    let n = privkeys.len();

    for case in 0..4 {
        // Precommitments. The step that takes them cannot fail, so the
        // next one refuses, although the commitments it gets are in order.
        let mut transcripts = vec![transcript.clone(); n];
        let (parties, precomms) = start_all(privkeys, context, &mut transcripts);
        let (parties, comms) = precommit_all(parties, &wrong_lengths(&precomms)[case]);
        assert_eq!(comms.len(), n);
        for party in parties {
            assert_eq!(
                party.receive_commitments(comms.clone()).err(),
                Some(MusigError::BadArguments)
            );
        }

        // Commitments.
        let mut transcripts = vec![transcript.clone(); n];
        let (parties, precomms) = start_all(privkeys, context, &mut transcripts);
        let (parties, comms) = precommit_all(parties, &precomms);
        for party in parties {
            assert_eq!(
                party
                    .receive_commitments(wrong_lengths(&comms)[case].clone())
                    .err(),
                Some(MusigError::BadArguments)
            );
        }

        // Shares.
        let (parties, shares) = run_to_shares(privkeys, context, &transcript);
        for party in parties {
            assert_eq!(
                party
                    .receive_shares(wrong_lengths(&shares)[case].clone())
                    .err(),
                Some(MusigError::BadArguments)
            );
        }
    }
}

#[test]
fn vectors_of_a_wrong_length_are_refused() {
    for n in [1, 2, 4] {
        let priv_keys = test_keys(n);

        check_wrong_lengths_are_refused(&priv_keys, &multikey_helper(&priv_keys));

        let messages: Vec<String> = (0..n).map(|i| format!("message {}", i)).collect();
        let pairs = multimessage_helper(&priv_keys, messages);
        check_wrong_lengths_are_refused(&priv_keys, &Multimessage::new(pairs));
    }
}

#[test]
fn commitment_without_a_precommitment_is_refused() {
    let priv_keys = test_keys(3);
    let multikey = multikey_helper(&priv_keys);

    let mut transcripts = vec![Transcript::new(b"example transcript"); 3];
    let (parties, precomms) = start_all(&priv_keys, &multikey, &mut transcripts);
    let (mut parties, mut comms) = precommit_all(parties, &precomms);

    // One more commitment than there are keys, chosen with the others in
    // view: it would cancel the nonce commitment of party 0 in the sum R.
    // No key stands behind it and nothing was precommitted for it.
    comms.push(NonceCommitment::new(-commitment_point(&comms[0])));

    let result = parties.remove(0).receive_commitments(comms);
    assert_eq!(result.err(), Some(MusigError::BadArguments));
}

#[test]
fn trusted_shares_are_not_verified() {
    let priv_keys = test_keys(3);
    let multikey = multikey_helper(&priv_keys);
    let transcript = Transcript::new(b"example transcript");

    let (mut parties, shares) = run_to_shares(&priv_keys, &multikey, &transcript);

    // Good shares give the same signature either way.
    let verified = parties.remove(0).receive_shares(shares.clone()).unwrap();
    let trusted = parties.remove(0).receive_trusted_shares(shares.clone());
    assert_eq!(verified.to_bytes(), trusted.to_bytes());
    assert!(accepts(&trusted, &transcript, multikey.aggregated_key()));

    // A bad share goes unnoticed, into a signature that does not verify.
    let mut bad_shares = shares.clone();
    bad_shares[1] += Scalar::ONE;
    let spoiled = parties.remove(0).receive_trusted_shares(bad_shares);
    assert_eq!(spoiled.R, verified.R);
    assert_eq!(spoiled.s, verified.s + Scalar::ONE);
    assert!(!accepts(&spoiled, &transcript, multikey.aggregated_key()));
}

#[test]
fn trusted_shares_are_not_counted() {
    let priv_keys = test_keys(3);
    let multikey = multikey_helper(&priv_keys);
    let transcript = Transcript::new(b"example transcript");

    let (mut parties, shares) = run_to_shares(&priv_keys, &multikey, &transcript);
    let verified = parties.remove(0).receive_shares(shares.clone()).unwrap();

    // The step that cannot fail adds up whatever it is given: with a share
    // missing, the signature lacks it and does not verify.
    let incomplete = parties
        .remove(0)
        .receive_trusted_shares(shares[..2].to_vec());
    assert_eq!(incomplete.R, verified.R);
    assert_eq!(incomplete.s, verified.s - shares[2]);
    assert!(!accepts(
        &incomplete,
        &transcript,
        multikey.aggregated_key()
    ));
}

#[test]
fn signer_states_cannot_be_duplicated() {
    // The first two states hold the secret nonce, and each step consumes
    // its state. A copy of such a state would let the same nonce answer
    // two different challenges, which gives the signing key away. So these
    // states must not be `Clone`: for a type that is, both impls below
    // apply, the call becomes ambiguous, and this test no longer compiles.
    trait AmbiguousIfClone<A> {
        fn check() {}
    }
    impl<T> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}

    <SignerAwaitingPrecommitments<'_, Multikey> as AmbiguousIfClone<_>>::check();
    <SignerAwaitingCommitments<'_, Multikey> as AmbiguousIfClone<_>>::check();
    <SignerAwaitingPrecommitments<'_, Multimessage<&str>> as AmbiguousIfClone<_>>::check();
    <SignerAwaitingCommitments<'_, Multimessage<&str>> as AmbiguousIfClone<_>>::check();
}

#[test]
fn nonce_commitment_is_printed_as_its_encoding() {
    // A nonce commitment is public as a group element. The coordinates it
    // is held in are not: they are what the multiplication by the secret
    // nonce left behind, and they differ from one way of computing the
    // same element to another. `Debug` must show the 56 bytes of the
    // encoding and nothing that depends on the coordinates. The Ristretto
    // crate derives `Debug`, which prints the coordinates.
    let privkeys = test_keys(3);
    let multikey = multikey_helper(&privkeys);
    let mut transcripts = vec![Transcript::new(b"printed commitments"); 3];
    let (parties, precomms) = start_all(&privkeys, &multikey, &mut transcripts);
    let (_, comms) = precommit_all(parties, &precomms);

    for commitment in comms {
        let R_i = commitment_point(&commitment);
        let encoding = R_i.compress();
        let printed = format!("{:?}", commitment);

        // The tuple struct around the encoding, as a derive would print it
        // if the encoding were the field.
        assert_eq!(printed, format!("NonceCommitment({:?})", encoding));
        assert_eq!(
            format!("{:#?}", commitment),
            format!("NonceCommitment(\n    {:#?},\n)", encoding)
        );

        // The same element in other coordinates: decoded afresh, and
        // reached by another chain of additions.
        let others = [
            encoding.decompress().unwrap(),
            (R_i + DECAF_BASEPOINT_POINT) - DECAF_BASEPOINT_POINT,
        ];
        for other in others {
            assert_eq!(other, R_i);
            assert_eq!(format!("{:?}", NonceCommitment::new(other)), printed);
        }

        // Nothing of the form of a point in coordinates.
        for name in ["DecafPoint", "EdwardsPoint", "FieldElement", "coset"] {
            assert!(!printed.contains(name), "{} is printed", name);
        }
    }
}

// ------------------------------------------------------------------------
// Frozen signatures
// ------------------------------------------------------------------------

// See the note on the frozen values of key aggregation above for how to
// print these again.

/// What the party at each position sends and keeps in a run of the protocol
/// with the signing keys 1, 2, 3 and 4 under their aggregated key, on
/// `Transcript("example transcript")`, with ChaCha20 seeded with 32 bytes
/// equal to the position in place of the system's generator.
struct FrozenParty {
    nonce: &'static str,
    precommitment: &'static str,
    commitment: &'static str,
    share: &'static str,
}

const FROZEN_PARTIES: [FrozenParty; 4] = [
    FrozenParty {
        nonce: "4290fadfe6bcfd594f73cc3100a7c4bf513989445b2c3683b8038d65e388215ccababc0c50e8690c64ecc36f56b87869d708f57a4dfbd911",
        precommitment: "23d50234c0eb7b69b102e024483d97aa236d411a08786e61b28eb5529d6786c9",
        commitment: "5cf6a0c30660a63aeb8e717a7bf5526484fe92e5e379cda17712dc75a4aa238ba16443cb762586d74dbfda98c9f9683170a87a1e4a3e57e8",
        share: "1791a2a6e746e7b547282118ea34610a4765154a0b428b77890cb6086957d03179eb8ab90204b5ae09b3dd39232684ac7b4efee99cf18724",
    },
    FrozenParty {
        nonce: "3d38d33b5c8b9c403ecb5fc0401b9b57b7cc079dec5e7bd0147eaf1c41ccdd299aff33d43c6d5990cda020f1db55e2d8f1dbe611b165b53b",
        precommitment: "2a6e27a8d2e453db52b09c403608c1380fce9ac101fb962675f13e2c7ee2868a",
        commitment: "443bdde8a83191748fe7cfdaaf45034ea7d6d29f100f6e812fc555459ef17b70c8beac631851914b81bacd3977e0d008a9472a40ff284a81",
        share: "1f9d8ffdae3f424ecb0ac9019a407e1e4fd31dab996572f69b7a4ab4cdc90d02411944d45d542773852449bb0708b0afebe706cf439b371f",
    },
    FrozenParty {
        nonce: "f5e3f4c74eb40b1664167594ea9cf1263527d2b5a83857f6638045b92cc0564492b14f6cb1230c62d75d677aa93e2c5f38c3d9d882c38f1b",
        precommitment: "1fdff07e5bb52200505a6c07820a9917d6425b36fa5291a67f6363ed2dcab033",
        commitment: "5a0226d1456ddc84cfe974f0b136ece7b7923ecff36daabcf371ca3774b8b6019138dc901aa41f7f4251f71e18743f848c4970528746c8d2",
        share: "5e4149c79f0f6bee2128dc8161e5ca9de5a28b2586ae4606885297f82c307e82431b76b4987e718aee8ac60f3259770ff3d6465c29a2b508",
    },
    FrozenParty {
        nonce: "2052c16eec660c227298eb3a6bff75c99faf9f140bd11ba1324074d1bc583f12b6d8b3f63753de1517f6d30546a502d6699acb962556c50b",
        precommitment: "2fb600aa321528808a902701046897787ed29f53ffec1b71b20150851d586323",
        commitment: "6c0d60a6a4d801f37a193edc9c423bb2f9012ce9f0ae3a6e52d77d2ca30fec3f5f1c7e905ffff2472fa2b725ca8d35cbb66e6e0f87d16e11",
        share: "1723c8779ee6ccaed0c86b6398620138ab7c21469d808f7c783c9dd52126b05ac0dc294247d53797b3a2745c180fd481f456b6f5f493eb15",
    },
];

/// The signature of that run, as `R` and `s`.
const FROZEN_MULTIKEY_SIGNATURE: (&str, &str) = (
    "64b461954810fe44c36a0724a4bcfb334927f0d49f052be5d4b413485fb5fc2bc6fe51a4e5089fd2e2d70121642c67ed228587b802824263",
    "b84deb3742bae87db0946c710bfb3edd96210ab27efb842c3cf26a0e86770c11befc6e8440ac85433105626175967fed4e64020bffc26022",
);

/// The nonce and the signature, as `R` and `s`, of `sign_multi` with the
/// same keys for the messages "message1" to "message4" on
/// `Transcript("example transcript")`, with ChaCha20 seeded with 32 bytes
/// equal to 4.
const FROZEN_MULTIMESSAGE_NONCE: &str = "cb710612f093f5a59c6b9482a60e571fad4e953a2f99c5159a79419de25d2a3f6e260afa3b326a7cfca6c7b13a78978a748f509c9d329b18";
const FROZEN_MULTIMESSAGE_SIGNATURE: (&str, &str) = (
    "18937d0b7541afcc7de4a04c76683702a41007a1b628ed617f5822813ae0d1559e09ae3cd1bdef068501dc055cbfcd97b4f1c4ae0a238140",
    "2352e810edafcc0bba7de331bb8137a99f8979ed249f51c32a306320814a9cc93d3b17d46f21933b4a8dc7f459e876871cf926b990b23c36",
);

const FROZEN_MESSAGES: [&str; 4] = ["message1", "message2", "message3", "message4"];

fn frozen_multikey_run() -> ProtocolRun {
    let priv_keys = four_keys();
    run_with_fixed_entropy(
        &priv_keys,
        &multikey_helper(&priv_keys),
        &Transcript::new(b"example transcript"),
    )
}

fn frozen_multimessage_signature() -> (Scalar, Signature) {
    let priv_keys = four_keys();
    let pairs = multimessage_helper(&priv_keys, FROZEN_MESSAGES.to_vec());
    let transcript = Transcript::new(b"example transcript");

    // The nonce, derived in plain transcript operations: the generator is
    // forked off the transcript that holds the pairs, and keyed with every
    // signing key in turn.
    let mut with_pairs = transcript.clone();
    append_pairs(&mut with_pairs, &pairs);
    let mut rng_builder = with_pairs.build_rng();
    for x_i in &priv_keys {
        rng_builder = rng_builder.rekey_with_witness_bytes(b"x_i", x_i.as_bytes());
    }
    let mut rng = rng_builder.finalize(&mut test_rng(4));
    let mut wide = [0u8; 112];
    rng.fill_bytes(&mut wide);
    let nonce = Scalar::from_bytes_mod_order_wide(&wide);

    let signature =
        sign_multi_with_rng(&priv_keys, pairs, &mut transcript.clone(), &mut test_rng(4)).unwrap();
    (nonce, signature)
}

fn frozen_signature(frozen: (&str, &str)) -> Signature {
    let bytes = hex::decode([frozen.0, frozen.1].concat()).unwrap();
    Signature::from_bytes(&bytes[..]).unwrap()
}

#[test]
#[ignore]
fn print_frozen_vectors() {
    let priv_keys = four_keys();
    let keys = pubkeys(&priv_keys);
    let key_list = key_list_transcript(&keys);

    println!("keys:");
    for X in &keys {
        println!("    {}", hex::encode(X.as_bytes()));
    }

    println!(
        "const FROZEN_AGGREGATED_KEY: &str = \"{}\";",
        hex::encode(multikey_helper(&priv_keys).aggregated_key().as_bytes())
    );

    println!("const FROZEN_FACTORS: [&str; 4] = [");
    for i in 0..keys.len() {
        println!(
            "    \"{}\",",
            hex::encode(key_factor(&key_list, i).as_bytes())
        );
    }
    println!("];");

    let run = frozen_multikey_run();
    println!("const FROZEN_PARTIES: [FrozenParty; 4] = [");
    for i in 0..keys.len() {
        println!("    FrozenParty {{");
        println!(
            "        nonce: \"{}\",",
            hex::encode(run.nonces[i].as_bytes())
        );
        println!(
            "        precommitment: \"{}\",",
            hex::encode(run.precommitments[i])
        );
        println!(
            "        commitment: \"{}\",",
            hex::encode(run.commitments[i].compress().as_bytes())
        );
        println!(
            "        share: \"{}\",",
            hex::encode(run.shares[i].as_bytes())
        );
        println!("    }},");
    }
    println!("];");

    println!("const FROZEN_MULTIKEY_SIGNATURE: (&str, &str) = (");
    println!("    \"{}\",", hex::encode(run.signature.R.as_bytes()));
    println!("    \"{}\",", hex::encode(run.signature.s.as_bytes()));
    println!(");");

    let (nonce, signature) = frozen_multimessage_signature();
    println!(
        "const FROZEN_MULTIMESSAGE_NONCE: &str = \"{}\";",
        hex::encode(nonce.as_bytes())
    );
    println!("const FROZEN_MULTIMESSAGE_SIGNATURE: (&str, &str) = (");
    println!("    \"{}\",", hex::encode(signature.R.as_bytes()));
    println!("    \"{}\",", hex::encode(signature.s.as_bytes()));
    println!(");");
}

#[test]
fn frozen_multikey_signature_is_reproduced() {
    let run = frozen_multikey_run();

    for (i, frozen) in FROZEN_PARTIES.iter().enumerate() {
        assert_eq!(hex::encode(run.nonces[i].as_bytes()), frozen.nonce);
        assert_eq!(hex::encode(run.precommitments[i]), frozen.precommitment);
        assert_eq!(
            hex::encode(run.commitments[i].compress().as_bytes()),
            frozen.commitment
        );
        assert_eq!(hex::encode(run.shares[i].as_bytes()), frozen.share);
    }

    assert_eq!(
        hex::encode(run.signature.R.as_bytes()),
        FROZEN_MULTIKEY_SIGNATURE.0
    );
    assert_eq!(
        hex::encode(run.signature.s.as_bytes()),
        FROZEN_MULTIKEY_SIGNATURE.1
    );
}

#[test]
fn frozen_multikey_signature_verifies() {
    let signature = frozen_signature(FROZEN_MULTIKEY_SIGNATURE);
    let X = VerificationKey::from_compressed(
        CompressedDecaf::from_slice(&hex::decode(FROZEN_AGGREGATED_KEY).unwrap()).unwrap(),
    );

    let transcript = Transcript::new(b"example transcript");
    assert!(accepts(&signature, &transcript, X));
    assert!(!accepts(
        &signature,
        &Transcript::new(b"another transcript"),
        X
    ));
}

#[test]
fn frozen_multimessage_signature_is_reproduced() {
    let (nonce, signature) = frozen_multimessage_signature();

    assert_eq!(hex::encode(nonce.as_bytes()), FROZEN_MULTIMESSAGE_NONCE);
    assert_eq!(
        hex::encode(signature.R.as_bytes()),
        FROZEN_MULTIMESSAGE_SIGNATURE.0
    );
    assert_eq!(
        hex::encode(signature.s.as_bytes()),
        FROZEN_MULTIMESSAGE_SIGNATURE.1
    );
    assert_eq!(signature.R, (DECAF_BASEPOINT_POINT * nonce).compress());
}

#[test]
fn frozen_multimessage_signature_verifies() {
    let signature = frozen_signature(FROZEN_MULTIMESSAGE_SIGNATURE);
    let pairs = multimessage_helper(&four_keys(), FROZEN_MESSAGES.to_vec());

    let transcript = Transcript::new(b"example transcript");
    assert!(accepts_multi(&signature, &transcript, &pairs));
    assert!(!accepts_multi(
        &signature,
        &Transcript::new(b"another transcript"),
        &pairs
    ));
}

#[test]
fn specification_lists_the_frozen_values() {
    let spec = include_str!("../docs/musig-spec.md");
    let mut values = vec![
        hex::encode(decaf448::constants::DECAF_BASEPOINT_COMPRESSED.as_bytes()),
        FROZEN_AGGREGATED_KEY.to_string(),
        FROZEN_MULTIKEY_SIGNATURE.0.to_string(),
        FROZEN_MULTIKEY_SIGNATURE.1.to_string(),
        FROZEN_MULTIMESSAGE_NONCE.to_string(),
        FROZEN_MULTIMESSAGE_SIGNATURE.0.to_string(),
        FROZEN_MULTIMESSAGE_SIGNATURE.1.to_string(),
    ];
    for X in pubkeys(&four_keys()) {
        values.push(hex::encode(X.as_bytes()));
    }
    for factor in FROZEN_FACTORS {
        values.push(factor.to_string());
    }
    for party in &FROZEN_PARTIES {
        values.push(party.nonce.to_string());
        values.push(party.precommitment.to_string());
        values.push(party.commitment.to_string());
        values.push(party.share.to_string());
    }

    for value in values {
        assert!(!value.is_empty());
        assert!(spec.contains(&value), "the specification lacks {}", value);
    }
}

#[test]
fn readme_states_the_base_point() {
    let readme = include_str!("../README.md");
    let base_point = hex::encode(decaf448::constants::DECAF_BASEPOINT_COMPRESSED.as_bytes());
    assert!(readme.contains(&format!("B = {}", base_point)));
}

#[test]
fn readme_lists_the_differences_from_the_ristretto_crate() {
    // The behaviour that differs from the Ristretto crate on purpose is
    // pinned by `vectors_of_a_wrong_length_are_refused`,
    // `signer_refuses_rounds_without_its_own_messages`,
    // `signer_refuses_a_slot_that_is_not_its_own`,
    // `signer_that_only_looks_on_is_refused`,
    // `sign_multi_nonce_depends_on_everything_that_is_signed` and
    // `nonce_commitment_is_printed_as_its_encoding`. Here: the README says
    // so, in a section of its own, and does not claim that nothing but the
    // group has changed.
    let readme = include_str!("../README.md");
    let heading = "\n## Differences from the Ristretto crate\n";
    let start = readme.find(heading).expect("the section is there") + heading.len();
    let section = &readme[start..];
    let section = &section[..section.find("\n## ").unwrap_or(section.len())];

    for named in [
        "receive_commitments",
        "receive_shares",
        "MusigError::BadArguments",
        "sign_multi",
        "position",
        "onlooker",
        "NonceCommitment",
        "`Debug`",
    ] {
        assert!(section.contains(named), "the section lacks {:?}", named);
    }
    for item in 1..=4 {
        assert_eq!(section.matches(&format!("\n{}. ", item)).count(), 1);
    }
    assert_eq!(section.matches("\n5. ").count(), 0);
    assert!(section.contains("in all but four places"));
    assert!(readme.contains("but for the four [differences]"));

    // What the Ristretto crate does with a position that is not that of
    // the signer's key depends on the case, and a signer that only looks
    // on is not reported there at all: no blanket statement about it.
    assert!(!section.contains("a wrong key or position shows up"));

    assert!(!readme.contains("The protocols, the transcript labels and the API are the same;"));
}

// ------------------------------------------------------------------------
// Errors
// ------------------------------------------------------------------------

#[test]
fn error_messages() {
    assert_eq!(
        MusigError::InvalidPoint.to_string(),
        "Point decoding failed"
    );
    assert_eq!(
        MusigError::ShareError { pubkey: [7u8; 56] }.to_string(),
        format!("Share #{:?} failed to verify correctly", [7u8; 56])
    );
    assert_eq!(
        MusigError::PointOperationFailed.to_string(),
        "Point operation failed"
    );
    assert_eq!(MusigError::BadArguments.to_string(), "Bad arguments");
}
