//! Fidelity review: the public surface of the crate as a dependent crate
//! sees it, item by item against the Ristretto original.
//!
//! The unit tests live inside the crate and reach it through `super::`, so
//! they would not notice an item that lost its `pub`, a re-export that went
//! missing or a signature that changed shape. Everything here goes through
//! `starsig::` paths only, and most of it is checked by the compiler: a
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
use decaf448::traits::Identity;
use merlin::Transcript;
use rand::rngs::ThreadRng;
use serde::de::DeserializeOwned;
use serde::Serialize;

use starsig::{
    BatchCheckpoint, BatchSnapshot, BatchVerification, BatchVerifier, Signature, SigningKey,
    SingleVerifier, StarsigError, TranscriptProtocol, VerificationKey,
};

/// 112 challenge bytes reduced modulo the group order, in Merlin's own
/// operations.
fn wide_challenge(t: &mut Transcript, label: &'static [u8]) -> Scalar {
    let mut wide = [0u8; 112];
    t.challenge_bytes(label, &mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// A collector written outside the crate, with the method signature that
/// the original trait has. It records the statements as they arrive.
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

/// The entries of one table of the crate's manifest: its lines without the
/// comments and the blank ones.
fn manifest_table(header: &str) -> Vec<&'static str> {
    include_str!("../Cargo.toml")
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

#[test]
fn manifest_keeps_the_dependencies_of_the_original() {
    // The `[dependencies]` of the original with their version requirements
    // as written there, but for the newer rand and rand_core, and decaf448
    // in the place of curve25519-dalek.
    let expected = [
        ("thiserror", "\"1\""),
        ("merlin", "\"3\""),
        ("rand_core", "version = \"0.10\""),
        ("rand", "\"0.10\""),
        ("decaf448", "path = \"../decaf448\""),
        ("serde", "version = \"1.0\""),
        ("hex", "\"^0.3\""),
    ];

    let dependencies = manifest_table("[dependencies]");
    assert_eq!(dependencies.len(), expected.len(), "{:?}", dependencies);
    for (name, requirement) in expected {
        let entry = dependencies
            .iter()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
            .unwrap_or_else(|| panic!("no dependency on {}", name));
        assert!(entry.contains(requirement), "{} = {}", name, entry);
    }
}

#[test]
fn functions_have_the_signatures_of_the_original() {
    // key.rs
    let _: fn(&Scalar) -> VerificationKey = VerificationKey::from_secret;
    let _: fn(&Scalar) -> DecafPoint = VerificationKey::from_secret_decompressed;
    let _: fn(CompressedDecaf) -> VerificationKey = VerificationKey::from_compressed;
    let _: fn(VerificationKey) -> CompressedDecaf = VerificationKey::into_point;
    let _: fn(&VerificationKey) -> &CompressedDecaf = VerificationKey::as_point;
    let _: fn(&VerificationKey) -> &[u8; 56] = VerificationKey::as_bytes;
    let _: fn(&VerificationKey) -> [u8; 56] = VerificationKey::to_bytes;

    // signature.rs
    let _: fn(&mut Transcript, Scalar) -> Signature = Signature::sign;
    let _: fn(&Signature, &mut Transcript, VerificationKey) -> Result<(), StarsigError> =
        Signature::verify;
    let _: fn(&Signature, &mut Transcript, VerificationKey, &mut Recorder) =
        Signature::verify_batched;
    let _: fn(&'static [u8], &[u8], Scalar) -> Signature = Signature::sign_message;
    let _: fn(&Signature, &'static [u8], &[u8], VerificationKey) -> Result<(), StarsigError> =
        Signature::verify_message;
    let _: fn(&Signature, &'static [u8], &[u8], VerificationKey, &mut Recorder) =
        Signature::verify_message_batched;

    // serialization.rs: the three input forms of the original, with the
    // array grown from 64 to 112 bytes.
    let _: fn(&Signature) -> [u8; 112] = Signature::to_bytes;
    let _: fn([u8; 112]) -> Result<Signature, StarsigError> = Signature::from_bytes;
    fn from_slice(bytes: &[u8]) -> Result<Signature, StarsigError> {
        Signature::from_bytes(bytes)
    }
    assert!(from_slice(&[0u8; 112]).is_ok());
    assert!(from_slice(&[0u8; 64]).is_err());

    // batch.rs
    let _: fn(ThreadRng) -> BatchVerifier<ThreadRng> = BatchVerifier::new;
    let _: fn(ThreadRng, usize) -> BatchVerifier<ThreadRng> = BatchVerifier::with_capacity;
    let _: fn(BatchVerifier<ThreadRng>) -> Result<(), StarsigError> = BatchVerifier::verify;
    let _: fn(&BatchVerifier<ThreadRng>) -> BatchSnapshot = BatchCheckpoint::snapshot;
    let _: fn(&mut BatchVerifier<ThreadRng>, &BatchSnapshot) = BatchCheckpoint::restore;
    let _: Result<(), StarsigError> = SingleVerifier::verify(|_: &mut SingleVerifier| {});

    // transcript.rs
    let _: fn(&mut Transcript) = TranscriptProtocol::starsig_domain_sep;
    let _: fn(&mut Transcript, &'static [u8], &Scalar) = TranscriptProtocol::append_scalar;
    let _: fn(&mut Transcript, &'static [u8], &CompressedDecaf) = TranscriptProtocol::append_point;
    let _: fn(&mut Transcript, &'static [u8]) -> Scalar = TranscriptProtocol::challenge_scalar;
}

#[test]
fn types_have_the_traits_of_the_original() {
    fn key<T>()
    where
        T: Copy + Clone + PartialEq + Eq + Default + Debug + Serialize + DeserializeOwned,
        T: From<DecafPoint> + From<CompressedDecaf> + Into<CompressedDecaf>,
    {
    }
    key::<VerificationKey>();

    fn signature<T: Copy + Clone + Debug + Serialize + DeserializeOwned>() {}
    signature::<Signature>();

    fn error<T: std::error::Error + Clone + Debug + Eq + PartialEq + Send + Sync + 'static>() {}
    error::<StarsigError>();

    fn snapshot<T: Clone>() {}
    snapshot::<BatchSnapshot>();

    fn collector<T: BatchVerification>() {}
    collector::<SingleVerifier>();
    collector::<BatchVerifier<ThreadRng>>();

    fn checkpoint<T: BatchVerification + BatchCheckpoint>() {}
    checkpoint::<BatchVerifier<ThreadRng>>();

    fn protocol<T: TranscriptProtocol>() {}
    protocol::<Transcript>();

    // The signing key is the scalar type itself, not a wrapper.
    fn same(x: SigningKey) -> Scalar {
        x
    }
    assert_eq!(same(Scalar::ONE), Scalar::ONE);

    // The two fields of a signature are public, under the original names.
    let Signature { s, R } = Signature {
        s: Scalar::ZERO,
        R: CompressedDecaf::identity(),
    };
    assert_eq!(s, Scalar::ZERO);
    assert_eq!(R, CompressedDecaf([0u8; 56]));
}

#[test]
fn errors_are_the_two_of_the_original() {
    // No wildcard arm: a variant added or removed stops this compiling.
    fn text(e: &StarsigError) -> &'static str {
        match e {
            StarsigError::InvalidSignature => "Signature verification failed",
            StarsigError::InvalidBatch => "Batch signature verification failed",
        }
    }
    for e in [StarsigError::InvalidSignature, StarsigError::InvalidBatch] {
        assert_eq!(e.to_string(), text(&e));
    }
}

#[test]
fn verify_batched_hands_out_the_statement_of_the_original() {
    // The original describes a signature to a collector as
    //     basepoint scalar: -s,   scalars: [1, c],   points: [R, X]
    // in that order. A collector outside the crate may rely on the shape.
    let privkey = Scalar::from(31337u64);
    let X = VerificationKey::from_secret(&privkey);

    let mut message = Transcript::new(b"fidelity");
    message.append_message(b"body", b"statement shape");
    let sig = Signature::sign(&mut message.clone(), privkey);

    let mut c_transcript = message.clone();
    c_transcript.append_message(b"dom-sep", b"starsig v1");
    c_transcript.append_message(b"X", X.as_bytes());
    c_transcript.append_message(b"R", sig.R.as_bytes());
    let c = wide_challenge(&mut c_transcript, b"c");

    let mut recorder = Recorder::default();
    sig.verify_batched(&mut message.clone(), X, &mut recorder);

    assert_eq!(recorder.statements.len(), 1);
    let (basepoint_scalar, scalars, points) = &recorder.statements[0];
    assert_eq!(*basepoint_scalar, -sig.s);
    assert_eq!(scalars, &[Scalar::ONE, c]);
    assert_eq!(
        points,
        &[
            Some(sig.R.decompress().expect("R decodes")),
            Some(privkey * DECAF_BASEPOINT_POINT)
        ]
    );

    // The message API hands out the same statement for the same transcript.
    let msg_sig = Signature::sign_message(b"label", b"message", privkey);
    let mut by_message = Recorder::default();
    msg_sig.verify_message_batched(b"label", b"message", X, &mut by_message);
    let mut by_transcript = Recorder::default();
    let mut t = Transcript::new(b"Starsig.sign_message");
    t.append_message(b"label", b"message");
    msg_sig.verify_batched(&mut t, X, &mut by_transcript);
    assert_eq!(by_message.statements, by_transcript.statements);

    // Points that do not decode arrive as `None`, in their places.
    let garbage = CompressedDecaf([0xff; 56]);
    let bad = Signature {
        s: sig.s,
        R: garbage,
    };
    let mut recorder = Recorder::default();
    bad.verify_batched(
        &mut message.clone(),
        VerificationKey::from_compressed(garbage),
        &mut recorder,
    );
    assert_eq!(recorder.statements[0].2, vec![None, None]);
}

#[test]
fn signing_and_verifying_leave_the_transcript_in_the_same_state() {
    // The original appends the same three items and reads the same
    // challenge on both sides, so what follows the signature in a larger
    // protocol sees one state.
    let privkey = Scalar::from(7u64);
    let X = VerificationKey::from_secret(&privkey);

    let mut prover = Transcript::new(b"fidelity");
    let sig = Signature::sign(&mut prover, privkey);

    let mut verifier = Transcript::new(b"fidelity");
    assert_eq!(sig.verify(&mut verifier, X), Ok(()));

    let mut batched = Transcript::new(b"fidelity");
    sig.verify_batched(&mut batched, X, &mut Recorder::default());

    let after_prover = wide_challenge(&mut prover, b"next");
    assert_eq!(wide_challenge(&mut verifier, b"next"), after_prover);
    assert_eq!(wide_challenge(&mut batched, b"next"), after_prover);
}

#[test]
fn sizes_follow_the_group() {
    let privkey = Scalar::from(5u64);
    let X = VerificationKey::from_secret(&privkey);
    let sig = Signature::sign_message(b"label", b"message", privkey);

    // Keys and scalars are 56 bytes, a signature is R then s.
    assert_eq!(X.as_bytes().len(), 56);
    assert_eq!(sig.s.as_bytes().len(), 56);
    let bytes = sig.to_bytes();
    assert_eq!(bytes.len(), 112);
    assert_eq!(bytes[..56], sig.R.as_bytes()[..]);
    assert_eq!(bytes[56..], sig.s.as_bytes()[..]);

    // The sizes of the Ristretto original are not signatures here.
    for length in [32, 64] {
        assert_eq!(
            Signature::from_bytes(&bytes[..length]).err(),
            Some(StarsigError::InvalidSignature)
        );
    }

    // `Debug` keeps the original's form: s, then R, in hex.
    let debug = format!("{:?}", sig);
    assert_eq!(
        debug,
        format!(
            "Signature({}{})",
            hex::encode(sig.s.as_bytes()),
            hex::encode(sig.R.as_bytes())
        )
    );
}
