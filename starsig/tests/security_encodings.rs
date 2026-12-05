//! Security review tests, third round: second ways of writing a signature
//! or a key, through the public API only.
//!
//! A string of 56 bytes holds numbers up to 2^448. That is four times the
//! group order, so a response `s` has three or four other spellings
//! `s + k·l`, and it is a little more than the field prime `p`, so a field
//! element below 2^224 has the other spelling `s + p`. A point is encoded
//! as a field element, and `p - s` stands for the same point as `s` to a
//! decoder that forgets the sign.
//!
//! The earlier tests put such bytes into a signature that was valid before.
//! That signature fails whatever the decoder does, because the challenge is
//! computed from the bytes and so changes with them. Here the signatures
//! are made for the other spelling by somebody who holds the signing key:
//! they are valid in every respect but the encoding, and a verifier that
//! decoded leniently would accept them.

#![allow(non_snake_case)]

use decaf448::constants::{BASEPOINT_ORDER, DECAF_BASEPOINT_POINT};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use starsig::{BatchVerifier, Signature, StarsigError, TranscriptProtocol, VerificationKey};

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn key(tag: u8) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&[tag; 112])
}

fn message() -> Transcript {
    Transcript::new(b"security review: encodings")
}

/// `a + b` as little-endian numbers, or `None` if the sum needs a 57th byte.
fn add(a: &[u8; 56], b: &[u8; 56]) -> Option<[u8; 56]> {
    let mut sum = [0u8; 56];
    let mut carry = 0u16;
    for i in 0..56 {
        let digit = u16::from(a[i]) + u16::from(b[i]) + carry;
        sum[i] = digit as u8;
        carry = digit >> 8;
    }
    (carry == 0).then_some(sum)
}

/// `a - b` as little-endian numbers, for `a >= b`.
fn sub(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
    let mut difference = [0u8; 56];
    let mut borrow = 0i16;
    for i in 0..56 {
        let digit = i16::from(a[i]) - i16::from(b[i]) - borrow;
        difference[i] = digit.rem_euclid(256) as u8;
        borrow = i16::from(digit < 0);
    }
    assert_eq!(borrow, 0, "the difference is negative");
    difference
}

/// The field prime p = 2^448 - 2^224 - 1 of RFC 9496, section 5.1.
fn field_prime() -> [u8; 56] {
    // 2^448 - 1, less 2^224, which is the lowest bit of byte 28.
    let mut p = [0xffu8; 56];
    p[28] -= 1;
    p
}

/// The challenge of the signature protocol, as the specification has it.
fn challenge(X: &CompressedDecaf, R: &CompressedDecaf) -> Scalar {
    let mut t = message();
    t.starsig_domain_sep();
    t.append_point(b"X", X);
    t.append_point(b"R", R);
    t.challenge_scalar(b"c")
}

/// A signature by the holder of `x` for the nonce `r`, with the given
/// bytes in the places of the key and of the nonce commitment. If the bytes
/// are `x·B` and `r·B` in any spelling that the verifier decodes, the
/// signature satisfies the equation the verifier checks.
fn sign_for(x: Scalar, r: Scalar, X: CompressedDecaf, R: CompressedDecaf) -> Signature {
    Signature {
        s: r + challenge(&X, &R) * x,
        R,
    }
}

/// Single and batch verification must agree.
fn accepted(sig: &Signature, X: CompressedDecaf) -> bool {
    let X = VerificationKey::from_compressed(X);
    let single = sig.verify(&mut message(), X);
    let mut batch = BatchVerifier::new(rng(0xe0));
    sig.verify_batched(&mut message(), X, &mut batch);
    match (single, batch.verify()) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

#[test]
fn no_multiple_of_the_group_order_can_be_added_to_the_response() {
    let sig = Signature::sign(&mut message(), key(1));
    let encoded = sig.to_bytes();
    let serialized = bincode::serialize(&sig).expect("a signature serializes");
    assert_eq!(serialized.len(), 8 + 112);

    // Both decoders, for the signature with other bytes in the place of s.
    let decode = |s: &[u8; 56]| {
        let mut bytes = encoded;
        bytes[56..].copy_from_slice(s);
        let mut framed = serialized.clone();
        framed[8 + 56..].copy_from_slice(s);
        let plain = Signature::from_bytes(bytes).ok();
        let serde = bincode::deserialize::<Signature>(&framed).ok();
        assert_eq!(
            plain.map(|sig| sig.to_bytes()),
            serde.map(|sig| sig.to_bytes()),
            "the two decoders disagree"
        );
        plain
    };

    // Every s + k·l that fits in 56 bytes: three of them for any s, since
    // 4·l is below 2^448, and a fourth for the smallest values of s.
    let aliases = |s: Scalar| {
        let mut count = 0;
        let mut spelling = s.to_bytes();
        assert_eq!(decode(&spelling).map(|sig| sig.s), Some(s));
        while let Some(next) = add(&spelling, &BASEPOINT_ORDER) {
            spelling = next;
            count += 1;
            assert_eq!(Scalar::from_bytes_mod_order(spelling), s);
            assert!(decode(&spelling).is_none(), "s + {}·l is decoded", count);
        }
        count
    };
    assert_eq!(aliases(sig.s), 3);
    assert_eq!(aliases(-Scalar::ONE), 3);
    assert_eq!(aliases(Scalar::ZERO), 4);
    assert_eq!(aliases(Scalar::ONE), 4);

    // The numbers next to the largest scalar, and the largest of all.
    let largest = (-Scalar::ONE).to_bytes();
    assert!(decode(&largest).is_some());
    assert_eq!(
        add(&largest, &Scalar::ONE.to_bytes()),
        Some(BASEPOINT_ORDER)
    );
    assert!(decode(&BASEPOINT_ORDER).is_none());
    assert!(decode(&[0xff; 56]).is_none());
}

#[test]
fn the_identity_has_one_encoding() {
    let p = CompressedDecaf(field_prime());
    let zero = CompressedDecaf([0u8; 56]);
    assert!(zero.decompress().is_some());
    assert!(p.decompress().is_none(), "p is decoded, as 0 is");

    // As a key. For the identity anyone can sign, with s = r, and that
    // must stay with the one encoding of it.
    let r = key(2);
    let R = (DECAF_BASEPOINT_POINT * r).compress();
    assert!(accepted(&sign_for(Scalar::ZERO, r, zero, R), zero));
    assert!(!accepted(&sign_for(Scalar::ZERO, r, p, R), p));

    // As a nonce commitment, by a signer who takes the nonce zero.
    let x = key(3);
    let X = (DECAF_BASEPOINT_POINT * x).compress();
    assert!(accepted(&sign_for(x, Scalar::ZERO, X, zero), X));
    assert!(!accepted(&sign_for(x, Scalar::ZERO, X, p), X));
}

#[test]
fn a_point_has_no_encoding_of_the_opposite_sign() {
    let p = field_prime();
    for tag in 0..16u8 {
        let x = key(0x10 + tag);
        let r = key(0x30 + tag);
        let X = (DECAF_BASEPOINT_POINT * x).compress();
        let R = (DECAF_BASEPOINT_POINT * r).compress();
        assert!(accepted(&sign_for(x, r, X, R), X));

        // p - s, the negative of the field element that encodes the point.
        let X_negative = CompressedDecaf(sub(&p, X.as_bytes()));
        let R_negative = CompressedDecaf(sub(&p, R.as_bytes()));
        assert!(X_negative.decompress().is_none());
        assert!(R_negative.decompress().is_none());

        // The holder of the key signs for the other spelling of the key,
        // of the nonce commitment, and of both.
        assert!(!accepted(&sign_for(x, r, X_negative, R), X_negative));
        assert!(!accepted(&sign_for(x, r, X, R_negative), X));
        assert!(!accepted(
            &sign_for(x, r, X_negative, R_negative),
            X_negative
        ));
    }
}
