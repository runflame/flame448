//! Fidelity review: the public surface of the crate as a dependent crate
//! sees it, item by item against the Ristretto original, and the ways in
//! which flamevm, the main consumer of the original, calls it.
//!
//! The unit tests live inside the crate and reach its private modules, so
//! they would not notice an item that lost its `pub`, a re-export that went
//! missing or a signature that changed shape. Everything here goes through
//! `musig::` paths only, and most of it is checked by the compiler: a
//! function coerced to a function pointer has exactly that signature, and a
//! `match` without a wildcard arm lists exactly the variants of an enum.
#![allow(non_snake_case)]
// The long function-pointer types are the point: they are the signatures
// being pinned.
#![allow(clippy::type_complexity)]

use core::borrow::Borrow;
use core::fmt::Debug;

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::rngs::ThreadRng;

use musig::{
    BatchCheckpoint, BatchSnapshot, BatchVerification, BatchVerifier, Multikey, Multimessage,
    Multisignature, MusigContext, MusigError, Signature, Signer, SignerAwaitingCommitments,
    SignerAwaitingPrecommitments, SignerAwaitingShares, SingleVerifier, StarsigError,
    StarsigTranscriptProtocol, TranscriptProtocol, VerificationKey,
};

/// 112 challenge bytes reduced modulo the group order, in Merlin's own
/// operations.
fn wide_challenge(t: &mut Transcript, label: &'static [u8]) -> Scalar {
    let mut wide = [0u8; 112];
    t.challenge_bytes(label, &mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn keys(n: u64) -> Vec<Scalar> {
    (1..=n).map(|i| Scalar::from(1000 * i + 7)).collect()
}

fn pubkeys(privkeys: &[Scalar]) -> Vec<VerificationKey> {
    privkeys.iter().map(VerificationKey::from_secret).collect()
}

/// A collector written outside the crate that records the statements it
/// is handed.
#[derive(Default)]
struct Recorder {
    statements: Vec<(Scalar, Vec<Scalar>, Vec<Option<DecafPoint>>)>,
}

impl BatchVerification for Recorder {
    fn append<I, J>(&mut self, basepoint_scalar: I::Item, dynamic_scalars: I, dynamic_points: J)
    where
        I: IntoIterator<Item = Scalar>,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<DecafPoint>>,
    {
        self.statements.push((
            basepoint_scalar,
            dynamic_scalars.into_iter().collect(),
            dynamic_points.into_iter().collect(),
        ));
    }
}

/// A context written outside the crate, with the methods the original
/// trait has. It is a multikey under another name; `is_empty` is left to
/// the default of the trait.
#[derive(Clone)]
struct Wrapped(Multikey);

impl MusigContext for Wrapped {
    fn commit(&self, transcript: &mut Transcript) {
        self.0.commit(transcript)
    }

    fn challenge(&self, index: usize, transcript: &mut Transcript) -> Scalar {
        self.0.challenge(index, transcript)
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn key(&self, index: usize) -> VerificationKey {
        self.0.key(index)
    }
}

/// The three rounds with every party honest, on the public API alone. The
/// messages between the parties have types that cannot be named outside
/// the crate, as in the original, so they are left to inference.
fn sign_together<C: MusigContext + Clone>(
    privkeys: &[Scalar],
    context: &C,
    transcript: &Transcript,
) -> (Signature, Vec<Transcript>) {
    let mut transcripts = vec![transcript.clone(); privkeys.len()];

    let (parties, precommitments): (Vec<SignerAwaitingPrecommitments<'_, C>>, Vec<_>) = privkeys
        .iter()
        .copied()
        .zip(transcripts.iter_mut())
        .enumerate()
        .map(|(i, (x_i, t))| Signer::start(t, i, x_i, context.clone()))
        .unzip();

    let (parties, commitments): (Vec<SignerAwaitingCommitments<'_, C>>, Vec<_>) = parties
        .into_iter()
        .map(|p| p.receive_precommitments(precommitments.clone()))
        .unzip();

    let (parties, shares): (Vec<SignerAwaitingShares<C>>, Vec<Scalar>) = parties
        .into_iter()
        .map(|p| p.receive_commitments(commitments.clone()).unwrap())
        .unzip();

    let signatures: Vec<Signature> = parties
        .into_iter()
        .map(|p| p.receive_shares(shares.clone()).unwrap())
        .collect();
    for signature in &signatures {
        assert_eq!(signature.to_bytes(), signatures[0].to_bytes());
    }

    (signatures[0], transcripts)
}

#[test]
fn reexports_are_the_types_of_starsig() {
    fn signature(x: musig::Signature) -> starsig::Signature {
        x
    }
    fn key(x: musig::VerificationKey) -> starsig::VerificationKey {
        x
    }
    fn error(x: musig::StarsigError) -> starsig::StarsigError {
        x
    }
    fn snapshot(x: musig::BatchSnapshot) -> starsig::BatchSnapshot {
        x
    }
    fn verifier(x: musig::BatchVerifier<ThreadRng>) -> starsig::BatchVerifier<ThreadRng> {
        x
    }
    fn single(x: &mut musig::SingleVerifier) -> &mut starsig::SingleVerifier {
        x
    }
    let _ = (signature, key, error, snapshot, verifier, single);

    // The two traits of the batch API and the transcript protocol of
    // starsig, under the names the original gives them.
    fn collector<T: starsig::BatchVerification + starsig::BatchCheckpoint>() {}
    fn reexported<T: musig::BatchVerification + musig::BatchCheckpoint>() {
        collector::<T>()
    }
    reexported::<BatchVerifier<ThreadRng>>();

    fn starsig_protocol<T: starsig::TranscriptProtocol>() {}
    fn reexported_protocol<T: StarsigTranscriptProtocol>() {
        starsig_protocol::<T>()
    }
    reexported_protocol::<Transcript>();

    // The protocol of this crate extends that of starsig.
    fn extends<T: TranscriptProtocol>() {
        reexported_protocol::<T>()
    }
    extends::<Transcript>();
}

#[test]
fn functions_have_the_signatures_of_the_original() {
    // context.rs
    let _: fn(Vec<VerificationKey>) -> Result<Multikey, MusigError> = Multikey::new;
    let _: fn(&Multikey) -> VerificationKey = Multikey::aggregated_key;
    let _: fn(&[Scalar]) -> Scalar = Multikey::aggregated_signing_key;
    let _: fn(Vec<(VerificationKey, Vec<u8>)>) -> Multimessage<Vec<u8>> = Multimessage::new;

    let _: fn(&Multikey, &mut Transcript) = MusigContext::commit;
    let _: fn(&Multikey, usize, &mut Transcript) -> Scalar = MusigContext::challenge;
    let _: fn(&Multikey) -> usize = MusigContext::len;
    let _: fn(&Multikey) -> bool = MusigContext::is_empty;
    let _: fn(&Multikey, usize) -> VerificationKey = MusigContext::key;
    let _: fn(&Multimessage<Vec<u8>>, usize, &mut Transcript) -> Scalar = MusigContext::challenge;

    // transcript.rs
    let _: fn(&mut Transcript, usize) = TranscriptProtocol::musig_multimessage_domain_sep;

    // multisignature.rs
    let _: fn(
        Vec<Scalar>,
        Vec<(VerificationKey, [u8; 32])>,
        &mut Transcript,
    ) -> Result<Signature, MusigError> = <Signature as Multisignature>::sign_multi;
    let _: fn(
        &Signature,
        &mut Transcript,
        Vec<(VerificationKey, [u8; 32])>,
    ) -> Result<(), StarsigError> = <Signature as Multisignature>::verify_multi;
    let _: fn(&Signature, &mut Transcript, Vec<(VerificationKey, [u8; 32])>, &mut Recorder) =
        <Signature as Multisignature>::verify_multi_batched;
}

#[test]
fn types_have_the_traits_of_the_original() {
    fn context<T: MusigContext + Clone>() {}
    context::<Multikey>();
    context::<Multimessage<&[u8]>>();
    context::<Multimessage<[u8; 32]>>();
    context::<Multimessage<Vec<u8>>>();
    context::<Multimessage<String>>();

    fn error<T: std::error::Error + Clone + Debug + Eq + PartialEq + Send + Sync + 'static>() {}
    error::<MusigError>();

    fn multisignature<T: Multisignature>() {}
    multisignature::<Signature>();
}

#[test]
fn errors_are_the_four_of_the_original() {
    // No wildcard arm: a variant added or removed stops this compiling,
    // and so does a blamed key of any size but 56 bytes.
    fn text(e: &MusigError) -> String {
        match e {
            MusigError::InvalidPoint => "Point decoding failed".to_string(),
            MusigError::ShareError { pubkey } => {
                let pubkey: &[u8; 56] = pubkey;
                format!("Share #{:?} failed to verify correctly", pubkey)
            }
            MusigError::PointOperationFailed => "Point operation failed".to_string(),
            MusigError::BadArguments => "Bad arguments".to_string(),
        }
    }
    for e in [
        MusigError::InvalidPoint,
        MusigError::ShareError { pubkey: [9u8; 56] },
        MusigError::PointOperationFailed,
        MusigError::BadArguments,
    ] {
        assert_eq!(e.to_string(), text(&e));
    }
}

#[test]
fn a_context_written_outside_the_crate_signs() {
    let privkeys = keys(3);
    let multikey = Multikey::new(pubkeys(&privkeys)).unwrap();
    let wrapped = Wrapped(multikey.clone());
    assert!(!wrapped.is_empty());
    assert_eq!(wrapped.len(), 3);

    let transcript = Transcript::new(b"fidelity");
    let (signature, party_transcripts) = sign_together(&privkeys, &wrapped, &transcript);

    // An ordinary signature for the aggregated key ...
    let mut verifier = transcript.clone();
    assert_eq!(
        signature.verify(&mut verifier, multikey.aggregated_key()),
        Ok(())
    );
    // ... which is also the key of the aggregated signing key.
    assert_eq!(
        VerificationKey::from_secret(&Multikey::aggregated_signing_key(&privkeys)),
        multikey.aggregated_key()
    );

    // Every party's transcript ends in the verifier's state.
    let after = wide_challenge(&mut verifier, b"next");
    for mut t in party_transcripts {
        assert_eq!(wide_challenge(&mut t, b"next"), after);
    }
}

#[test]
fn verify_multi_batched_hands_out_the_statement_of_the_original() {
    // The original describes a multi-message signature to a collector as
    //     basepoint scalar: -s,   scalars: [1, c_0, …],   points: [R, X_0, …]
    // with c_i read from a copy of the transcript after ("i", LE64(i)).
    let privkeys = keys(3);
    let pairs: Vec<(VerificationKey, &[u8])> = pubkeys(&privkeys)
        .into_iter()
        .zip([&b"first"[..], &b"second"[..], &b""[..]])
        .collect();

    let transcript = Transcript::new(b"fidelity");
    let mut prover = transcript.clone();
    let signature = Signature::sign_multi(&privkeys, pairs.clone(), &mut prover).unwrap();

    // The transcript of the specification, in Merlin's own operations.
    let mut expected = transcript.clone();
    expected.append_message(b"dom-sep", b"musig-multimessage v1");
    expected.append_message(b"n", &3u64.to_le_bytes());
    for (X, m) in &pairs {
        expected.append_message(b"X", X.as_bytes());
        expected.append_message(b"m", m);
    }
    expected.append_message(b"R", signature.R.as_bytes());
    let challenges: Vec<Scalar> = (0..3u64)
        .map(|i| {
            let mut t_i = expected.clone();
            t_i.append_message(b"i", &i.to_le_bytes());
            wide_challenge(&mut t_i, b"c")
        })
        .collect();

    let mut recorder = Recorder::default();
    let mut verifier = transcript.clone();
    signature.verify_multi_batched(&mut verifier, pairs.clone(), &mut recorder);

    assert_eq!(recorder.statements.len(), 1);
    let (basepoint_scalar, scalars, points) = &recorder.statements[0];
    assert_eq!(*basepoint_scalar, -signature.s);
    assert_eq!(scalars[0], Scalar::ONE);
    assert_eq!(scalars[1..], challenges[..]);
    assert_eq!(points[0], signature.R.decompress());
    for (point, x) in points[1..].iter().zip(&privkeys) {
        assert_eq!(*point, Some(x * DECAF_BASEPOINT_POINT));
    }

    // Signer, verifier and the transcript spelled out by hand agree on
    // the state in which the protocol leaves the transcript.
    let after = wide_challenge(&mut expected, b"next");
    assert_eq!(wide_challenge(&mut prover, b"next"), after);
    assert_eq!(wide_challenge(&mut verifier, b"next"), after);
}

// ------------------------------------------------------------------------
// The calls of flamevm, with the names of E1 and the sizes of E2
// ------------------------------------------------------------------------

/// flamevm's `Delegate`: the batch accumulator is an associated type bound
/// by the two batch traits.
trait Delegate {
    type BatchVerifier: musig::BatchVerification + musig::BatchCheckpoint;
    fn batch_verifier(&mut self) -> &mut Self::BatchVerifier;
}

struct StubDelegate {
    batch: musig::BatchVerifier<ThreadRng>,
}

impl Delegate for StubDelegate {
    type BatchVerifier = musig::BatchVerifier<ThreadRng>;
    fn batch_verifier(&mut self) -> &mut Self::BatchVerifier {
        &mut self.batch
    }
}

fn signcall_transcript(message: &[u8; 32]) -> Transcript {
    let mut t = Transcript::new(b"flamevm.signcall");
    t.append_message(b"msg", message);
    t
}

#[test]
fn flamevm_explicit_signatures() {
    // vm.rs, verifier.rs and tests/test_authorization.rs: a signature
    // travels as a byte array (64 bytes there, 112 here) next to a key in
    // compressed form.
    let signing_key = Scalar::from(42u64);
    let verification_key: CompressedDecaf = (signing_key * DECAF_BASEPOINT_POINT).compress();
    let message = [0x5a; 32];

    let wire: [u8; 112] =
        musig::Signature::sign(&mut signcall_transcript(&message), signing_key).to_bytes();

    // Immediate verification (internal context).
    let signature = musig::Signature::from_bytes(wire).expect("canonical bytes");
    let key = musig::VerificationKey::from_compressed(verification_key);
    assert_eq!(
        signature.verify(&mut signcall_transcript(&message), key),
        Ok(())
    );

    // Deferred verification (external context), from a borrowed array.
    let stored: &[u8; 112] = &wire;
    let starsig = musig::Signature::from_bytes(*stored).expect("canonical bytes");
    let mut batch = musig::BatchVerifier::new(rand::thread_rng());
    starsig.verify_batched(&mut signcall_transcript(&message), key, &mut batch);
    assert!(batch.verify().is_ok());

    // A tampered signature, built as the test of flamevm builds it.
    let mut bytes = wire;
    bytes[111] ^= 0x01;
    let tampered = musig::Signature::from_bytes(bytes)
        .or_else(|_| {
            Ok::<_, ()>(musig::Signature {
                R: signature.R,
                s: signature.s + Scalar::ONE,
            })
        })
        .unwrap();
    let mut batch = musig::BatchVerifier::new(rand::thread_rng());
    tampered.verify_batched(&mut signcall_transcript(&message), key, &mut batch);
    assert!(batch.verify().is_err());

    // tx.rs: all zeros stands for "no signature" on the wire, yet decodes;
    // so does a first byte of one, which is not a point.
    assert_eq!(
        musig::Signature::from_bytes([0; 112]).unwrap().to_bytes(),
        [0u8; 112]
    );
    let mut odd = [0; 112];
    odd[0] = 1;
    let carried: Option<musig::Signature> = Some(musig::Signature::from_bytes(odd).unwrap());
    assert_eq!(carried.map(|s| s.to_bytes()), Some(odd));
}

#[test]
fn flamevm_transaction_signatures() {
    // verifier.rs and the tests: the keys of a transaction sign pairs of
    // (key, 32-byte contract ID) over a transcript bound to the TxID.
    let txid = [9u8; 32];
    let signtx = || {
        let mut t = Transcript::new(b"flamevm.signtx");
        t.append_message(b"txid", &txid);
        t
    };

    let sk1 = Scalar::from(7u64);
    let sk2 = Scalar::from(8u64);
    let vk1 = (sk1 * DECAF_BASEPOINT_POINT).compress();
    let vk2 = (sk2 * DECAF_BASEPOINT_POINT).compress();
    let recorded = [(vk1, [1u8; 32]), (vk2, [2u8; 32])];

    // Keys by value in a vector (flamevm), items with an inferred type.
    let items = recorded
        .iter()
        .map(|(key, id)| (musig::VerificationKey::from_compressed(*key), *id))
        .collect();
    let signature =
        musig::Signature::sign_multi(vec![sk1, sk2], items, &mut signtx()).expect("sign_multi");

    // Keys by reference in a slice (flamebench, flamepayments).
    let items: Vec<_> = recorded
        .iter()
        .map(|(key, id)| (VerificationKey::from_compressed(*key), *id))
        .collect();
    let keys: &[Scalar] = &[sk1, sk2];
    let again: Result<Signature, MusigError> = Signature::sign_multi(keys, items, &mut signtx());
    assert!(again.is_ok());

    // The verifier adds it to the batch that holds everything else.
    let txbound_items: Vec<(musig::VerificationKey, [u8; 32])> = recorded
        .iter()
        .map(|(key, id)| (musig::VerificationKey::from_compressed(*key), *id))
        .collect();
    let mut batch = musig::BatchVerifier::new(rand::thread_rng());
    signature.verify_multi_batched(&mut signtx(), txbound_items.clone(), &mut batch);
    assert!(batch.verify().is_ok());

    // On its own (flamebench).
    let verdict: Result<(), musig::StarsigError> =
        signature.verify_multi(&mut signtx(), txbound_items.clone());
    assert_eq!(verdict, Ok(()));

    // The wrong key signs: the signing succeeds and the batch fails.
    let wrong = musig::Signature::sign_multi(
        vec![sk2],
        vec![(musig::VerificationKey::from_compressed(vk1), [1u8; 32])],
        &mut signtx(),
    )
    .expect("sign_multi");
    let mut batch = musig::BatchVerifier::new(rand::thread_rng());
    wrong.verify_multi_batched(
        &mut signtx(),
        vec![(musig::VerificationKey::from_compressed(vk1), [1u8; 32])],
        &mut batch,
    );
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    // One key for two items is a caller's mistake.
    assert_eq!(
        Signature::sign_multi(vec![sk1], txbound_items, &mut signtx()).err(),
        Some(MusigError::BadArguments)
    );
}

#[test]
fn flamevm_batched_statements_and_checkpoints() {
    // vm.rs: the VM appends statements of its own to the delegate's batch,
    // with a snapshot per call frame.
    let mut delegate = StubDelegate {
        batch: musig::BatchVerifier::new(rand::thread_rng()),
    };

    // An MSM that must be the identity, as vectors with a zero base point
    // scalar: 2·P - Q = 0.
    let P = DECAF_BASEPOINT_POINT * Scalar::from(5u64);
    let Q = DECAF_BASEPOINT_POINT * Scalar::from(10u64);
    let terms = [
        (Scalar::from(2u64), P.compress()),
        (-Scalar::ONE, Q.compress()),
    ];
    let scalars: Vec<Scalar> = terms.iter().map(|(s, _)| *s).collect();
    let points: Vec<Option<DecafPoint>> = terms.iter().map(|(_, p)| p.decompress()).collect();
    musig::BatchVerification::append(delegate.batch_verifier(), Scalar::ZERO, scalars, points);

    // A callee fails: what it appended goes away with the snapshot.
    let snap_batch: Option<musig::BatchSnapshot> = {
        use musig::BatchCheckpoint;
        Some(delegate.batch_verifier().snapshot())
    };
    musig::BatchVerification::append(
        delegate.batch_verifier(),
        Scalar::ZERO,
        vec![Scalar::ONE],
        vec![Some(P)],
    );
    musig::BatchVerification::append(
        delegate.batch_verifier(),
        Scalar::ZERO,
        vec![Scalar::ONE],
        vec![CompressedDecaf([0xff; 56]).decompress()],
    );
    if let Some(snap) = snap_batch {
        use musig::BatchCheckpoint;
        delegate.batch_verifier().restore(&snap);
    }

    // The opening of a Pedersen commitment, as arrays with the value on
    // the base point: q·B + q_blind·B_blinding - C = 0.
    let B_blinding = DECAF_BASEPOINT_POINT * Scalar::from(1234u64);
    let q_value = Scalar::from(100u64);
    let q_blind = Scalar::from(11u64);
    let qty_point = (DECAF_BASEPOINT_POINT * q_value + B_blinding * q_blind)
        .compress()
        .decompress();
    let neg_one = -Scalar::ONE;
    musig::BatchVerification::append(
        delegate.batch_verifier(),
        q_value,
        [q_blind, neg_one],
        [Some(B_blinding), qty_point],
    );

    let batch = core::mem::replace(
        &mut delegate.batch,
        musig::BatchVerifier::new(rand::thread_rng()),
    );
    batch.verify().expect("batch verifies on correct witness");

    // A wrong blinding factor surfaces when the batch is drained.
    musig::BatchVerification::append(
        delegate.batch_verifier(),
        q_value,
        [Scalar::from(99u64), neg_one],
        [Some(B_blinding), qty_point],
    );
    let batch = core::mem::replace(
        &mut delegate.batch,
        musig::BatchVerifier::new(rand::thread_rng()),
    );
    batch
        .verify()
        .expect_err("batch must reject mismatched blinding");

    // benches/gas.rs: capacity for n signatures, then n of them.
    let secret = Scalar::from(7u64);
    let key = VerificationKey::from_secret(&secret);
    let signature = Signature::sign_message(b"gas.bench", b"message", secret);
    signature
        .verify_message(b"gas.bench", b"message", key)
        .unwrap();
    for n in [1usize, 8, 64, 256] {
        let mut batch = BatchVerifier::with_capacity(rand::thread_rng(), n);
        for _ in 0..n {
            signature.verify_message_batched(b"gas.bench", b"message", key, &mut batch);
        }
        batch.verify().unwrap()
    }

    // A single statement goes through the same interface.
    let single: Result<(), StarsigError> = SingleVerifier::verify(|v| {
        v.append(q_value, [q_blind, neg_one], [Some(B_blinding), qty_point])
    });
    assert_eq!(single, Ok(()));

    let _: fn(&BatchVerifier<ThreadRng>) -> BatchSnapshot = BatchCheckpoint::snapshot;
}
