//! Second ways of writing a key or a nonce commitment, in the places where
//! this crate decodes points itself: key aggregation and the verification
//! of multi-message signatures. Through the public API only.
//!
//! The counterpart of `tests/security_encodings.rs` in starsig. A point is
//! encoded as a field element `s` below the field prime `p`, and of `s` and
//! `p - s` only the one that counts as non-negative is an encoding. A
//! decoder that forgot the sign would read `p - s` as the point of `s`,
//! and one that forgot the range would read `p` as the identity, as it
//! reads zero.
//!
//! Bytes like these in a signature that was made for the usual spelling
//! fail whatever the decoder does, because every challenge is computed
//! from the bytes. So here the holders of the signing keys sign for the
//! other spelling: the signature is right in everything but the encoding,
//! and only a decoder that refuses the encoding refuses it.

#![allow(non_snake_case)]

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use musig::{
    BatchVerifier, Multikey, Multimessage, Multisignature, MusigContext, MusigError, Signature,
    StarsigError, StarsigTranscriptProtocol, VerificationKey,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

type Pairs = Vec<(VerificationKey, &'static str)>;

fn key(tag: u8) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&[tag; 112])
}

fn message() -> Transcript {
    Transcript::new(b"security review: musig encodings")
}

/// The field prime p = 2^448 - 2^224 - 1 of RFC 9496, section 5.1, as a
/// little-endian number.
fn field_prime() -> [u8; 56] {
    // 2^448 - 1 is all ones; 2^224 is the lowest bit of byte 28.
    let mut p = [0xffu8; 56];
    p[28] -= 1;
    p
}

/// `p - s` for the field element `s` that encodes a point: the bytes that
/// a decoder without the sign check would take for the same point.
fn other_sign(encoding: &[u8; 56]) -> CompressedDecaf {
    let p = field_prime();
    let mut negated = [0u8; 56];
    let mut borrow = 0i16;
    for i in 0..56 {
        let digit = i16::from(p[i]) - i16::from(encoding[i]) - borrow;
        negated[i] = digit.rem_euclid(256) as u8;
        borrow = i16::from(digit < 0);
    }
    assert_eq!(borrow, 0, "the encoding is above p");
    CompressedDecaf(negated)
}

/// The identity as 56 zero bytes, which is its encoding, and as `p`, which
/// is the same field element written out of range.
fn identity_spellings() -> (CompressedDecaf, CompressedDecaf) {
    (CompressedDecaf([0u8; 56]), CompressedDecaf(field_prime()))
}

/// Three signing keys with a message for each of their keys.
fn signers() -> (Vec<Scalar>, Pairs) {
    let x: Vec<Scalar> = (1..=3).map(key).collect();
    let pairs = x
        .iter()
        .map(VerificationKey::from_secret)
        .zip(["one", "two", "three"])
        .collect();
    (x, pairs)
}

/// Verifies a multi-message signature alone and in a batch, checks that the
/// two agree, and tells whether it was accepted.
fn accepted(sig: &Signature, pairs: &Pairs) -> bool {
    let single = sig.verify_multi(&mut message(), pairs.clone());
    let mut batch = BatchVerifier::new(ChaCha20Rng::from_seed([0xe1; 32]));
    sig.verify_multi_batched(&mut message(), pairs.clone(), &mut batch);
    match (single, batch.verify()) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

/// A multi-message signature by the holders of `x` with the nonce `r`, for
/// the pairs as they are written and with the given bytes in the place of
/// the nonce commitment. It satisfies the equation of the verifier if the
/// verifier decodes the keys of the pairs to `x_i·B` and `R` to `r·B`.
fn sign_for(x: &[Scalar], r: Scalar, pairs: &Pairs, R: CompressedDecaf) -> Signature {
    let context = Multimessage::new(pairs.clone());
    let mut t = message();
    context.commit(&mut t);
    t.append_point(b"R", &R);
    let s = r
        + (0..x.len())
            .map(|i| context.challenge(i, &mut t.clone()) * x[i])
            .sum::<Scalar>();
    Signature { s, R }
}

#[test]
fn aggregation_refuses_a_key_in_another_spelling() {
    let (_, pairs) = signers();
    let keys: Vec<VerificationKey> = pairs.iter().map(|(X, _)| *X).collect();
    assert!(Multikey::new(keys.clone()).is_ok());

    // Each key in turn with the other sign.
    for i in 0..keys.len() {
        let mut respelled = keys.clone();
        respelled[i] = VerificationKey::from_compressed(other_sign(keys[i].as_bytes()));
        assert_eq!(
            Multikey::new(respelled).err(),
            Some(MusigError::InvalidPoint),
            "key {}",
            i
        );
    }

    // The identity is a key like any other, as zero and not as p.
    let (zero, p) = identity_spellings();
    for i in 0..=keys.len() {
        let mut with_identity = keys.clone();
        with_identity.insert(i, VerificationKey::from_compressed(zero));
        assert!(Multikey::new(with_identity).is_ok());

        let mut respelled = keys.clone();
        respelled.insert(i, VerificationKey::from_compressed(p));
        assert_eq!(
            Multikey::new(respelled).err(),
            Some(MusigError::InvalidPoint),
            "identity at {}",
            i
        );
    }
}

#[test]
fn lone_key_of_a_multikey_has_no_second_spelling() {
    // A single key is taken into a `Multikey` as it is, without being
    // decoded, so here the other spelling gets as far as verification.
    let x = key(4);
    let r = key(5);
    let X = VerificationKey::from_secret(&x);
    let R = (DECAF_BASEPOINT_POINT * r).compress();

    // The holder of the key signs for the key as the multikey has it.
    let sign_for = |multikey: &Multikey| {
        let mut t = message();
        multikey.commit(&mut t);
        t.append_point(b"R", &R);
        Signature {
            s: r + multikey.challenge(0, &mut t) * x,
            R,
        }
    };

    let usual = Multikey::new(vec![X]).unwrap();
    assert_eq!(usual.aggregated_key(), X);
    assert!(sign_for(&usual)
        .verify(&mut message(), usual.aggregated_key())
        .is_ok());

    let respelled = VerificationKey::from_compressed(other_sign(X.as_bytes()));
    let other = Multikey::new(vec![respelled]).expect("a lone key is not decoded");
    assert_eq!(other.aggregated_key(), respelled);
    assert_eq!(
        sign_for(&other).verify(&mut message(), other.aggregated_key()),
        Err(StarsigError::InvalidSignature)
    );
}

#[test]
fn multimessage_key_has_no_second_spelling() {
    let (x, pairs) = signers();
    let sig = Signature::sign_multi(&x, pairs.clone(), &mut message()).unwrap();
    assert!(accepted(&sig, &pairs));

    // `sign_multi` takes the keys of the pairs as bytes and never decodes
    // them, so it signs for another spelling of a key as readily as for
    // the usual one.
    for i in 0..pairs.len() {
        let mut respelled = pairs.clone();
        respelled[i].0 = VerificationKey::from_compressed(other_sign(pairs[i].0.as_bytes()));

        let sig = Signature::sign_multi(&x, respelled.clone(), &mut message()).unwrap();
        assert!(!accepted(&sig, &respelled), "key {}", i);
        assert!(!accepted(&sig, &pairs), "key {}", i);
    }

    // The identity among the keys, signed for with the signing key zero.
    let (zero, p) = identity_spellings();
    for i in 0..pairs.len() {
        let mut x = x.clone();
        x[i] = Scalar::ZERO;

        let mut with_identity = pairs.clone();
        with_identity[i].0 = VerificationKey::from_compressed(zero);
        let sig = Signature::sign_multi(&x, with_identity.clone(), &mut message()).unwrap();
        assert!(accepted(&sig, &with_identity), "identity at {}", i);

        let mut respelled = pairs.clone();
        respelled[i].0 = VerificationKey::from_compressed(p);
        let sig = Signature::sign_multi(&x, respelled.clone(), &mut message()).unwrap();
        assert!(!accepted(&sig, &respelled), "identity at {}", i);
    }
}

#[test]
fn multimessage_nonce_commitment_has_no_second_spelling() {
    let (x, pairs) = signers();
    let r = key(6);
    let R = (DECAF_BASEPOINT_POINT * r).compress();

    // A signature made by hand is what the verifier expects.
    assert!(accepted(&sign_for(&x, r, &pairs, R), &pairs));
    // The same nonce with its commitment written the other way.
    assert!(!accepted(
        &sign_for(&x, r, &pairs, other_sign(R.as_bytes())),
        &pairs
    ));

    // The nonce zero, whose commitment is the identity.
    let (zero, p) = identity_spellings();
    assert!(accepted(&sign_for(&x, Scalar::ZERO, &pairs, zero), &pairs));
    assert!(!accepted(&sign_for(&x, Scalar::ZERO, &pairs, p), &pairs));

    // A key and the nonce commitment respelled at once.
    let mut respelled = pairs.clone();
    respelled[1].0 = VerificationKey::from_compressed(other_sign(pairs[1].0.as_bytes()));
    assert!(!accepted(
        &sign_for(&x, r, &respelled, other_sign(R.as_bytes())),
        &respelled
    ));
}
