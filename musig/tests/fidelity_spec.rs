//! Fidelity review: `docs/musig-spec.md` describes the decaf448 version.
//!
//! The unit tests check that the specification *contains* the frozen hex
//! strings. Here the document is read the way an implementer reads it: each
//! value is taken from the line that names it (`a[1] = …`, `h[2] = …`,
//! `R = …`) and recomputed from the steps the specification gives, with
//! Merlin's own operations and the arithmetic of the group, and the
//! signatures are verified through the public API. A value under the wrong
//! name, a label that differs from the code or a stale size would be caught.
#![allow(non_snake_case)]

use decaf448::constants::{BASEPOINT_ORDER, DECAF_BASEPOINT_COMPRESSED, DECAF_BASEPOINT_POINT};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use merlin::Transcript;

use musig::{Multikey, Multisignature, Signature, VerificationKey};

const SPEC: &str = include_str!("../docs/musig-spec.md");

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

fn stated_scalar(text: &str, name: &str) -> Scalar {
    Option::from(Scalar::from_canonical_bytes(stated_bytes(text, name)))
        .unwrap_or_else(|| panic!("{:?} is not a canonical scalar", name))
}

fn stated_point(text: &str, name: &str) -> DecafPoint {
    CompressedDecaf(stated_bytes(text, name))
        .decompress()
        .unwrap_or_else(|| panic!("{:?} is not the encoding of a point", name))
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

/// Checks that the given fragments occur in `text` in the given order.
fn in_order(text: &str, fragments: &[&str]) {
    let mut from = 0;
    for fragment in fragments {
        let at = text[from..]
            .find(fragment)
            .unwrap_or_else(|| panic!("{:?} is missing or out of order", fragment));
        from += at + fragment.len();
    }
}

/// `T.challenge_scalar(label)` of the specification: 112 challenge bytes,
/// reduced as a little-endian integer.
fn challenge_scalar(t: &mut Transcript, label: &'static [u8]) -> Scalar {
    let mut wide = [0u8; 112];
    t.challenge_bytes(label, &mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// `2^446 - decimal` as 56 little-endian bytes.
fn two_to_446_minus(decimal: &str) -> [u8; 56] {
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

// ------------------------------------------------------------------------
// What the test vectors state
// ------------------------------------------------------------------------

/// The signing keys of the test vectors: "the scalars x[0] = 1, x[1] = 2,
/// x[2] = 3 and x[3] = 4".
fn signing_keys() -> Vec<Scalar> {
    let vectors = section("## Test vectors");
    assert!(vectors.contains("`x[0] = 1`, `x[1] = 2`, `x[2] = 3` and `x[3] = 4`"));
    (1..=4u64).map(Scalar::from).collect()
}

/// The keys `X[0]` to `X[3]`, from the lines that state them.
fn stated_keys() -> Vec<DecafPoint> {
    let vectors = section("## Test vectors");
    (0..4)
        .map(|i| stated_point(vectors, &format!("X[{}]", i)))
        .collect()
}

/// The three numbered vectors: key aggregation, multi-party signing and a
/// multi-message signature.
fn vectors() -> Vec<&'static str> {
    numbered_items(section("## Test vectors"), 3)
}

/// The transcript `L` of key aggregation, by the steps of the section.
fn key_list(keys: &[DecafPoint]) -> Transcript {
    let mut L = Transcript::new(b"Musig.aggregated-key");
    L.append_message(b"n", &(keys.len() as u64).to_le_bytes());
    for X in keys {
        L.append_message(b"X", X.compress().as_bytes());
    }
    L
}

/// The factor `a[i]`, by the steps of the section.
fn factor(L: &Transcript, i: usize) -> Scalar {
    let mut copy = L.clone();
    copy.append_message(b"i", &(i as u64).to_le_bytes());
    challenge_scalar(&mut copy, b"a_i")
}

// ------------------------------------------------------------------------
// Definitions
// ------------------------------------------------------------------------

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
}

#[test]
fn sizes_are_those_of_decaf448() {
    // 56-byte scalars and points, 112-byte signatures and challenges.
    assert!(section("### Point").contains("56-byte"));
    assert!(section("### Verification key").contains("56-byte"));
    assert!(section("### Signature").contains("112-byte"));
    assert!(section("### Transcript").contains("T.challenge_bytes<112>(label) mod ℓ"));
    assert!(section("### Nonce generation").contains("rng.bytes<112>() mod ℓ"));

    // None of the sizes of the Ristretto original is left over.
    for stale in [
        "64-byte",
        "64 challenge bytes",
        "512-bit",
        "256-bit",
        "challenge_bytes<64>",
        "2^252",
    ] {
        assert!(!SPEC.contains(stale), "the specification says {:?}", stale);
    }

    // The one 32-byte value is the nonce precommitment, which is a hash
    // and keeps the size it has in the original.
    assert_eq!(SPEC.matches("32-byte").count(), 1);
    assert!(SPEC.contains("a 32-byte hash of its nonce commitment"));
    assert!(SPEC.contains("h[i] = P.challenge_bytes<32>(\"precommitment\")"));
}

// ------------------------------------------------------------------------
// The protocols name the labels of the code, in its order
// ------------------------------------------------------------------------

#[test]
fn protocol_sections_name_the_labels_of_the_code() {
    in_order(
        section("## Single-message signature"),
        &[
            "T.append(\"dom-sep\", \"starsig v1\")",
            "T.append(\"X\", X)",
            "T.append(\"R\", R)",
            "c = T.challenge_scalar(\"c\")",
            "s = r + c·x",
            "s·B  ==  R + c·X",
        ],
    );

    in_order(
        section("## Multi-message signature"),
        &[
            "T.append(\"dom-sep\", \"musig-multimessage v1\")",
            "T.append(\"n\", LE64(n))",
            "T.append(\"X\", X[0])",
            "T.append(\"m\", m[0])",
            "T.append(\"X\", X[n-1])",
            "T.append(\"m\", m[n-1])",
            "T.append(\"R\", R)",
            "T’ = copy(T)",
            "T’.append(\"i\", LE64(i))",
            "c[i] = T’.challenge_scalar(\"c\")",
            "s = r + sum{c[i]·x[i]}",
            "s·B  ==  R + sum{c[i]·X[i]}",
        ],
    );

    in_order(
        section("## Key aggregation"),
        &[
            "L := Transcript(\"Musig.aggregated-key\")",
            "L.append(\"n\", LE64(n))",
            "L.append(\"X\", X[0])",
            "L.append(\"X\", X[n-1])",
            "L’ = copy(L)",
            "L’.append(\"i\", LE64(i))",
            "a[i] = L’.challenge_scalar(\"a_i\")",
            "X = sum{a[i]·X[i]}",
        ],
    );

    in_order(
        section("## Multi-party signing"),
        &[
            "R[i] = r[i]·B",
            "P := Transcript(\"Musig.nonce-precommit\")",
            "P.append(\"R\", R[i])",
            "h[i] = P.challenge_bytes<32>(\"precommitment\")",
            "R = sum{R[j]}",
            "T.append(\"dom-sep\", \"starsig v1\")",
            "T.append(\"X\", X)",
            "T.append(\"dom-sep\", \"musig-multimessage v1\")",
            "T.append(\"R\", R)",
            "c = T.challenge_scalar(\"c\")",
            "c[j] = c·a[j]",
            "c[j] = T’.challenge_scalar(\"c\")",
            "s[i] = r[i] + c[i]·x[i]",
            "s[j]·B  ==  R[j] + c[j]·X[j]",
            "s = sum{s[j]}",
        ],
    );

    // Where the generator is forked and what it is keyed with, for each of
    // the three protocols, as the code does it.
    in_order(
        section("### Nonce generation"),
        &[
            "rng = T.build_rng()",
            ".rekey_with_witness_bytes(label, x)",
            ".finalize(system_rng)",
            "r = rng.bytes<112>() mod ℓ",
            "In the single-message protocol, `T` is forked as it stands at step 1",
            "The label is `\"x\"`.",
            "[multi-message](#multi-message-signature) protocol, `T` is forked as it stands after step 2",
            "keyed with all the signing keys, in the order of the keys",
            "rng = T.build_rng()",
            ".rekey_with_witness_bytes(\"x_i\", x[0])",
            ".rekey_with_witness_bytes(\"x_i\", x[n-1])",
            ".finalize(system_rng)",
            "[multi-party signing](#multi-party-signing), each party forks its `T` as it stands at step 1",
            "its own signing key `x[i]` under the label `\"x_i\"`",
        ],
    );
}

// ------------------------------------------------------------------------
// Test vectors
// ------------------------------------------------------------------------

#[test]
fn stated_keys_belong_to_the_signing_keys() {
    let keys = stated_keys();
    for (x, X) in signing_keys().iter().zip(&keys) {
        assert_eq!(x * DECAF_BASEPOINT_POINT, *X);
    }
    assert_eq!(keys[0].compress(), DECAF_BASEPOINT_COMPRESSED);
}

#[test]
fn key_aggregation_vector_follows_the_section() {
    let aggregation = vectors()[0];
    let keys = stated_keys();
    let L = key_list(&keys);

    let mut sum = DecafPoint::default();
    for (i, X_i) in keys.iter().enumerate() {
        let a_i = stated_scalar(aggregation, &format!("a[{}]", i));
        assert_eq!(a_i, factor(&L, i), "a[{}]", i);
        sum += a_i * X_i;
    }

    let X = stated_point(aggregation, "X");
    assert_eq!(X, sum);

    // The crate arrives at the same key, for verification keys ...
    let multikey = Multikey::new(keys.iter().map(|X| VerificationKey::from(*X)).collect()).unwrap();
    assert_eq!(multikey.aggregated_key(), VerificationKey::from(X));
    // ... and for signing keys: "The signing key of the aggregated key is
    // x = sum{a[i]·x[i]}".
    assert_eq!(
        Multikey::aggregated_signing_key(&signing_keys()) * DECAF_BASEPOINT_POINT,
        X
    );
}

#[test]
fn multi_party_vector_follows_the_section() {
    let aggregation = vectors()[0];
    let signing = vectors()[1];
    assert!(signing.contains("T := Transcript(\"example transcript\")"));

    let privkeys = signing_keys();
    let keys = stated_keys();
    let X = stated_point(aggregation, "X");
    let R = stated_point(signing, "R");
    let s = stated_scalar(signing, "s");

    // Steps 2 and 3: nonce commitments and their precommitments.
    let mut commitments = Vec::new();
    for i in 0..4 {
        let r_i = stated_scalar(signing, &format!("r[{}]", i));
        let R_i = stated_point(signing, &format!("R[{}]", i));
        assert_eq!(r_i * DECAF_BASEPOINT_POINT, R_i, "R[{}]", i);

        let mut P = Transcript::new(b"Musig.nonce-precommit");
        P.append_message(b"R", R_i.compress().as_bytes());
        let mut h_i = [0u8; 32];
        P.challenge_bytes(b"precommitment", &mut h_i);
        let stated_h: [u8; 32] = stated_bytes(signing, &format!("h[{}]", i));
        assert_eq!(h_i, stated_h, "h[{}]", i);

        commitments.push(R_i);
    }

    // Step 7: R = sum{R[j]}.
    assert_eq!(commitments.iter().sum::<DecafPoint>(), R);

    // Steps 8 to 10 for an aggregated key.
    let mut T = Transcript::new(b"example transcript");
    T.append_message(b"dom-sep", b"starsig v1");
    T.append_message(b"X", X.compress().as_bytes());
    T.append_message(b"R", R.compress().as_bytes());
    let c = challenge_scalar(&mut T, b"c");

    // Steps 11 to 14: the shares, their checks and their sum.
    let mut sum = Scalar::ZERO;
    for i in 0..4 {
        let a_i = stated_scalar(aggregation, &format!("a[{}]", i));
        let r_i = stated_scalar(signing, &format!("r[{}]", i));
        let s_i = stated_scalar(signing, &format!("s[{}]", i));
        let c_i = c * a_i;

        assert_eq!(s_i, r_i + c_i * privkeys[i], "s[{}]", i);
        assert_eq!(
            s_i * DECAF_BASEPOINT_POINT,
            commitments[i] + c_i * keys[i],
            "the check of s[{}]",
            i
        );
        sum += s_i;
    }
    assert_eq!(sum, s);

    // "a single-message signature for the aggregated key X"
    let signature = Signature { s, R: R.compress() };
    let mut verifier = Transcript::new(b"example transcript");
    assert_eq!(
        signature.verify(&mut verifier, VerificationKey::from(X)),
        Ok(())
    );

    // "the transcript of every party is in the state in which the verifier
    // of the signature leaves its own": T above has been through the steps
    // of a party.
    assert_eq!(
        challenge_scalar(&mut T, b"next"),
        challenge_scalar(&mut verifier, b"next")
    );
}

#[test]
fn multi_message_vector_follows_the_section() {
    let multimessage = vectors()[2];
    assert!(multimessage.contains("T := Transcript(\"example transcript\")"));

    let privkeys = signing_keys();
    let keys = stated_keys();

    // The submessages, from the lines that state them.
    let messages: Vec<String> = (0..4)
        .map(|i| {
            let quoted = stated(multimessage, &format!("m[{}]", i));
            let message = quoted
                .strip_prefix('"')
                .and_then(|m| m.strip_suffix('"'))
                .expect("a quoted string");
            assert_eq!(message.len(), 8, "8-byte ASCII strings");
            message.to_string()
        })
        .collect();

    let r = stated_scalar(multimessage, "r");
    let R = stated_point(multimessage, "R");
    let s = stated_scalar(multimessage, "s");
    assert_eq!(r * DECAF_BASEPOINT_POINT, R);

    // Steps 2 and 6 of the multi-message protocol.
    let mut T = Transcript::new(b"example transcript");
    T.append_message(b"dom-sep", b"musig-multimessage v1");
    T.append_message(b"n", &4u64.to_le_bytes());
    for (X_i, m_i) in keys.iter().zip(&messages) {
        T.append_message(b"X", X_i.compress().as_bytes());
        T.append_message(b"m", m_i.as_bytes());
    }
    T.append_message(b"R", R.compress().as_bytes());

    // Steps 7 and 8.
    let mut expected = r;
    for (i, x_i) in privkeys.iter().enumerate() {
        let mut copy = T.clone();
        copy.append_message(b"i", &(i as u64).to_le_bytes());
        expected += challenge_scalar(&mut copy, b"c") * x_i;
    }
    assert_eq!(s, expected);

    // Step 10, by the crate.
    let pairs: Vec<(VerificationKey, String)> = keys
        .iter()
        .map(|X| VerificationKey::from(*X))
        .zip(messages)
        .collect();
    let signature = Signature { s, R: R.compress() };
    let mut verifier = Transcript::new(b"example transcript");
    assert_eq!(signature.verify_multi(&mut verifier, pairs.clone()), Ok(()));

    // "The transcript T itself is left in the state of step 6."
    assert_eq!(
        challenge_scalar(&mut T, b"next"),
        challenge_scalar(&mut verifier, b"next")
    );

    // The order of the pairs is part of what is signed.
    let mut swapped = pairs;
    swapped.swap(0, 1);
    assert!(signature
        .verify_multi(&mut Transcript::new(b"example transcript"), swapped)
        .is_err());
}
