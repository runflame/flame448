//! Fidelity review: `docs/spec.md` describes the decaf448 version.
//!
//! The unit tests check that the specification *contains* the frozen hex
//! strings. Here the document is read the way an implementer reads it: each
//! value is taken from the line that names it (`X = …`, `R = …`, `s = …`,
//! `B = …`, `ℓ = …`) and checked against the crate through its public API,
//! so a value under the wrong name, a wrong constant or a stale size would
//! be caught.
#![allow(non_snake_case)]

use decaf448::constants::{BASEPOINT_ORDER, DECAF_BASEPOINT_COMPRESSED, DECAF_BASEPOINT_POINT};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;

use starsig::{BatchVerifier, Signature, StarsigError, VerificationKey};

const SPEC: &str = include_str!("../docs/spec.md");

/// The body of the section under the given heading line, up to the next
/// heading.
fn section(heading: &str) -> &'static str {
    let start = SPEC
        .find(&format!("\n{}\n", heading))
        .unwrap_or_else(|| panic!("the specification has no section {:?}", heading))
        + heading.len()
        + 2;
    let rest = &SPEC[start..];
    let end = rest.find("\n#").unwrap_or(rest.len());
    &rest[..end]
}

/// The text that follows `name = ` on the one line of `text` that starts
/// with it.
fn stated(text: &str, name: &str) -> String {
    let prefix = format!("{} = ", name);
    let mut found = text
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix(prefix.as_str()));
    let value = found
        .next()
        .unwrap_or_else(|| panic!("no line states {:?}", name));
    assert!(found.next().is_none(), "{:?} is stated twice", name);
    value.to_string()
}

fn stated_bytes<const N: usize>(text: &str, name: &str) -> [u8; N] {
    let bytes = hex::decode(stated(text, name)).expect("hex");
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("{:?} is not {} bytes long", name, N))
}

/// The items of a numbered list: the text of each from its `n. ` marker to
/// the next one.
fn numbered_items(text: &'static str, count: usize) -> Vec<&'static str> {
    let starts: Vec<usize> = (1..=count)
        .map(|n| {
            text.find(&format!("\n{}. ", n))
                .unwrap_or_else(|| panic!("no item {}", n))
        })
        .collect();
    assert!(!text.contains(&format!("\n{}. ", count + 1)));
    (0..count)
        .map(|i| {
            let end = if i + 1 < count {
                starts[i + 1]
            } else {
                text.len()
            };
            &text[starts[i]..end]
        })
        .collect()
}

/// `2^446 - decimal` as 56 little-endian bytes.
fn two_to_446_minus(decimal: &str) -> [u8; 56] {
    // The subtrahend, by decimal long multiplication.
    let mut subtrahend = [0u8; 56];
    for digit in decimal.bytes() {
        assert!(digit.is_ascii_digit());
        let mut carry = u32::from(digit - b'0');
        for byte in subtrahend.iter_mut() {
            let wide = u32::from(*byte) * 10 + carry;
            *byte = wide as u8;
            carry = wide >> 8;
        }
        assert_eq!(carry, 0);
    }

    // 2^446 is bit 6 of byte 55.
    let mut minuend = [0u8; 56];
    minuend[55] = 1 << 6;

    let mut difference = [0u8; 56];
    let mut borrow = 0i32;
    for i in 0..56 {
        let wide = i32::from(minuend[i]) - i32::from(subtrahend[i]) - borrow;
        difference[i] = wide.rem_euclid(256) as u8;
        borrow = i32::from(wide < 0);
    }
    assert_eq!(borrow, 0);
    difference
}

#[test]
fn group_order_is_that_of_decaf448() {
    let scalar = section("### Scalar");
    let order = stated(scalar, "ℓ");
    let decimal = order
        .strip_prefix("2^446 - ")
        .expect("the order is written as 2^446 minus a decimal number");

    assert_eq!(two_to_446_minus(decimal), BASEPOINT_ORDER);
    assert!(scalar.contains("56-byte"));
}

#[test]
fn base_point_is_the_generator_of_decaf448() {
    let B: [u8; 56] = stated_bytes(section("### Base point"), "B");
    assert_eq!(CompressedDecaf(B), DECAF_BASEPOINT_COMPRESSED);
    assert_eq!(
        CompressedDecaf(B).decompress().expect("B decodes"),
        DECAF_BASEPOINT_POINT
    );
}

#[test]
fn sizes_are_those_of_decaf448() {
    // 56-byte scalars and points, 112-byte signatures and challenges; none
    // of the sizes of the Ristretto original is left over.
    assert!(section("### Point").contains("56-byte"));
    assert!(section("### Verification key").contains("56-byte"));
    assert!(section("### Signature").contains("112-byte"));
    assert!(section("### Transcript").contains("T.challenge_bytes<112>(label) mod ℓ"));
    assert!(section("### Nonce generation").contains("rng.bytes<112>() mod ℓ"));

    for stale in [
        "32-byte",
        "64-byte",
        "64 challenge bytes",
        "512-bit",
        "256-bit",
        "challenge_bytes<64>",
        "2^252",
    ] {
        assert!(!SPEC.contains(stale), "the specification says {:?}", stale);
    }
}

#[test]
fn protocol_steps_name_the_labels_of_the_code() {
    let protocol = section("### Signature protocol");

    // The labels, in the order in which the code uses them.
    let order = [
        "T.append(\"dom-sep\", \"starsig v1\")",
        "T.append(\"X\", X)",
        "T.append(\"R\", R)",
        "c = T.challenge_scalar(\"c\")",
        "s = r + c·x",
        "s·B  ==  R + c·X",
    ];
    let mut from = 0;
    for step in order {
        let at = protocol[from..]
            .find(step)
            .unwrap_or_else(|| panic!("{:?} is missing or out of order", step));
        from += at + step.len();
    }

    let message = section("### Signing a byte string");
    assert!(message.contains("T := Transcript(\"Starsig.sign_message\")"));
    assert!(message.contains("T.append(label, message)"));

    let nonce = section("### Nonce generation");
    assert!(nonce.contains(".rekey_with_witness_bytes(\"x\", x)"));
}

/// One test vector of the specification: the key and the two halves of the
/// signature, each from the line that names it.
struct Vector {
    X: VerificationKey,
    signature: Signature,
}

fn vectors() -> Vec<Vector> {
    numbered_items(section("### Test vectors"), 3)
        .into_iter()
        .map(|item| {
            let X: [u8; 56] = stated_bytes(item, "X");
            let R: [u8; 56] = stated_bytes(item, "R");
            let s: [u8; 56] = stated_bytes(item, "s");

            // "The 112-byte encoding of the signature is R followed by s."
            let mut encoding = [0u8; 112];
            encoding[..56].copy_from_slice(&R);
            encoding[56..].copy_from_slice(&s);
            let signature = Signature::from_bytes(encoding).expect("a canonical signature");
            assert_eq!(signature.R, CompressedDecaf(R));
            assert_eq!(signature.s.to_bytes(), s);

            Vector {
                X: VerificationKey::from_compressed(CompressedDecaf(X)),
                signature,
            }
        })
        .collect()
}

#[test]
fn test_vectors_have_the_keys_they_describe() {
    let vectors = vectors();
    let items = numbered_items(section("### Test vectors"), 3);

    // 1. "The signing key is `1`"
    assert!(items[0].contains("The signing key is `1`"));
    assert_eq!(vectors[0].X, VerificationKey::from_secret(&Scalar::ONE));

    // 2. "the 112-byte string of bytes `0x42`, reduced modulo `ℓ`"
    assert!(items[1].contains("112-byte string of bytes `0x42`"));
    assert_eq!(
        vectors[1].X,
        VerificationKey::from_secret(&Scalar::from_bytes_mod_order_wide(&[0x42; 112]))
    );

    // 3. "The signing key is `ℓ - 1`"
    assert!(items[2].contains("The signing key is `ℓ - 1`"));
    assert_eq!(vectors[2].X, VerificationKey::from_secret(&-Scalar::ONE));
}

#[test]
fn test_vectors_verify_as_described() {
    let vectors = vectors();
    let items = numbered_items(section("### Test vectors"), 3);

    // 1. T := Transcript("example transcript")
    assert!(items[0].contains("T := Transcript(\"example transcript\")"));
    let first = || Transcript::new(b"example transcript");
    assert_eq!(
        vectors[0].signature.verify(&mut first(), vectors[0].X),
        Ok(())
    );

    // 2. T := Transcript("Starsig.sign_message"); T.append("note", …)
    assert!(items[1].contains("T := Transcript(\"Starsig.sign_message\")"));
    assert!(items[1].contains("T.append(\"note\", \"decaf448 starsig test vector\")"));
    assert_eq!(
        vectors[1]
            .signature
            .verify_message(b"note", b"decaf448 starsig test vector", vectors[1].X),
        Ok(())
    );

    // 3. T := Transcript("Starsig.sign_message"); T.append("empty", "")
    assert!(items[2].contains("T.append(\"empty\", \"\")"));
    assert_eq!(
        vectors[2]
            .signature
            .verify_message(b"empty", b"", vectors[2].X),
        Ok(())
    );

    // The message API is the transcript API on the transcript the
    // specification spells out.
    let mut second = Transcript::new(b"Starsig.sign_message");
    second.append_message(b"note", b"decaf448 starsig test vector");
    let mut third = Transcript::new(b"Starsig.sign_message");
    third.append_message(b"empty", b"");

    // All three as one batch.
    let mut batch = BatchVerifier::new(rand::thread_rng());
    vectors[0]
        .signature
        .verify_batched(&mut first(), vectors[0].X, &mut batch);
    vectors[1]
        .signature
        .verify_batched(&mut second, vectors[1].X, &mut batch);
    vectors[2]
        .signature
        .verify_batched(&mut third, vectors[2].X, &mut batch);
    assert_eq!(batch.verify(), Ok(()));

    // A vector does not verify under the description of another.
    assert_eq!(
        vectors[1].signature.verify(&mut first(), vectors[1].X),
        Err(StarsigError::InvalidSignature)
    );
    assert_eq!(
        vectors[0].signature.verify(&mut first(), vectors[1].X),
        Err(StarsigError::InvalidSignature)
    );
    assert_eq!(
        vectors[2]
            .signature
            .verify_message(b"note", b"", vectors[2].X),
        Err(StarsigError::InvalidSignature)
    );
}
