use core::borrow::Borrow;
use core::iter;

use decaf448::constants::{BASEPOINT_ORDER, DECAF_BASEPOINT_COMPRESSED, DECAF_BASEPOINT_POINT};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::{Identity, IsIdentity, VartimeMultiscalarMul};
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{
    BatchCheckpoint, BatchVerification, BatchVerifier, Signature, SigningKey, SingleVerifier,
    StarsigError, TranscriptProtocol, VerificationKey,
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

/// Verifies a signature alone and as a batch of one, checks that the two
/// agree, and tells whether it was accepted.
fn accepts(sig: &Signature, transcript: impl Fn() -> Transcript, X: VerificationKey) -> bool {
    let single = sig.verify(&mut transcript(), X);

    let mut batch = BatchVerifier::new(test_rng(0xb0));
    sig.verify_batched(&mut transcript(), X, &mut batch);
    let batched = batch.verify();

    match (single, batched) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

/// The transcript that the message API signs, spelled out.
fn message_transcript(label: &'static [u8], message: &[u8]) -> Transcript {
    let mut t = Transcript::new(b"Starsig.sign_message");
    t.append_message(label, message);
    t
}

/// The little-endian sum of a canonical scalar and the group order, which
/// fits in 56 bytes because both are below 2^446.
fn plus_group_order(s: &Scalar) -> [u8; 56] {
    let mut sum = [0u8; 56];
    let mut carry = 0u16;
    for i in 0..56 {
        let digit = u16::from(s.as_bytes()[i]) + u16::from(BASEPOINT_ORDER[i]) + carry;
        sum[i] = digit as u8;
        carry = digit >> 8;
    }
    assert_eq!(carry, 0);
    sum
}

/// A collector that adds statements up as they come, without the random
/// factors of `BatchVerifier`.
struct UnweightedSum {
    basepoint_scalar: Scalar,
    scalars: Vec<Scalar>,
    points: Vec<Option<DecafPoint>>,
}

impl UnweightedSum {
    fn new() -> Self {
        UnweightedSum {
            basepoint_scalar: Scalar::ZERO,
            scalars: Vec::new(),
            points: Vec::new(),
        }
    }

    fn vanishes(self) -> bool {
        DecafPoint::optional_multiscalar_mul(
            iter::once(self.basepoint_scalar).chain(self.scalars),
            iter::once(Some(DECAF_BASEPOINT_POINT)).chain(self.points),
        )
        .expect("every point decodes")
        .is_identity()
    }
}

impl BatchVerification for UnweightedSum {
    fn append<I, J>(&mut self, basepoint_scalar: I::Item, dynamic_scalars: I, dynamic_points: J)
    where
        I: IntoIterator<Item = Scalar>,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<DecafPoint>>,
    {
        self.basepoint_scalar += basepoint_scalar;
        self.scalars.extend(dynamic_scalars);
        self.points.extend(dynamic_points);
    }
}

/// A statement about the base point alone: `k·B = 0`, true only for k = 0.
fn append_basepoint_statement(batch: &mut impl BatchVerification, k: Scalar) {
    batch.append(k, Vec::<Scalar>::new(), Vec::<Option<DecafPoint>>::new());
}

/// A statement without a base point term: `k·P = 0`.
fn append_dynamic_statement(batch: &mut impl BatchVerification, k: Scalar, P: Option<DecafPoint>) {
    batch.append(Scalar::ZERO, [k], [P]);
}

// ------------------------------------------------------------------------
// Signing and verifying
// ------------------------------------------------------------------------

#[test]
fn sign_and_verify_single() {
    let privkey = Scalar::from(1u64);
    let sig = Signature::sign(&mut Transcript::new(b"example transcript"), privkey);

    let X = VerificationKey::from_secret(&privkey);

    assert!(sig
        .verify(&mut Transcript::new(b"example transcript"), X)
        .is_ok());

    let priv_bad = Scalar::from(2u64);
    let X_bad = VerificationKey::from_secret(&priv_bad);
    assert!(sig
        .verify(&mut Transcript::new(b"example transcript"), X_bad)
        .is_err());
    assert!(sig
        .verify(&mut Transcript::new(b"invalid transcript"), X)
        .is_err());
}

#[test]
fn verification_follows_the_specification() {
    let privkey = test_key(0x11);
    let X = VerificationKey::from_secret(&privkey);

    let mut message = Transcript::new(b"spec check");
    message.append_message(b"body", b"some bytes");

    let sig = Signature::sign(&mut message.clone(), privkey);
    assert_eq!(sig.verify(&mut message.clone(), X), Ok(()));

    // The challenge, with nothing but Merlin's own operations.
    let mut t = message.clone();
    t.append_message(b"dom-sep", b"starsig v1");
    t.append_message(b"X", X.as_bytes());
    t.append_message(b"R", sig.R.as_bytes());
    let mut wide = [0u8; 112];
    t.challenge_bytes(b"c", &mut wide);
    let c = Scalar::from_bytes_mod_order_wide(&wide);

    // s·B = R + c·X
    let R = sig.R.decompress().expect("R is a group element");
    let X_point = X.as_point().decompress().expect("X is a group element");
    assert_eq!(sig.s * DECAF_BASEPOINT_POINT, R + c * X_point);

    // And the signer's side of it: s = r + c·x for the r behind R.
    let r = sig.s - c * privkey;
    assert_eq!((r * DECAF_BASEPOINT_POINT).compress(), sig.R);
}

#[test]
fn signing_is_randomized() {
    let privkey = test_key(0x12);
    let X = VerificationKey::from_secret(&privkey);
    let transcript = || Transcript::new(b"same message");

    let first = Signature::sign(&mut transcript(), privkey);
    let second = Signature::sign(&mut transcript(), privkey);

    assert_ne!(first.R, second.R);
    assert_ne!(first.s, second.s);
    assert!(accepts(&first, transcript, X));
    assert!(accepts(&second, transcript, X));
}

#[test]
fn nonce_depends_on_key_message_and_entropy() {
    let sign = |label: &'static [u8], privkey: Scalar, seed: u8| {
        Signature::sign_with_rng(&mut Transcript::new(label), privkey, &mut test_rng(seed))
    };

    let reference = sign(b"message", test_key(1), 7);

    // The same inputs give the same signature.
    assert_eq!(
        sign(b"message", test_key(1), 7).to_bytes(),
        reference.to_bytes()
    );

    // With the entropy held fixed, another key or another message still
    // gives another nonce.
    assert_ne!(sign(b"message", test_key(2), 7).R, reference.R);
    assert_ne!(sign(b"another message", test_key(1), 7).R, reference.R);

    // And so does other entropy for the same key and message.
    assert_ne!(sign(b"message", test_key(1), 8).R, reference.R);
}

// ------------------------------------------------------------------------
// Frozen signatures
// ------------------------------------------------------------------------

/// A verification key and a signature, as hex of their 56-byte parts.
struct Frozen {
    X: &'static str,
    R: &'static str,
    s: &'static str,
}

// To regenerate after a deliberate change of the protocol, run
//
//     cargo test -p starsig -- --ignored --nocapture print_frozen_signatures
//
// and paste what it prints over this array. docs/spec.md lists the same
// values as test vectors and has to follow.
const FROZEN: [Frozen; 3] = [
    Frozen {
        X: "6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333",
        R: "6c4a7d843af2614b49df63b6423a2a8f936ad776b014b5b4073943c344654d4b6e69ae2fbef27ed7eef2914c697b1e387e43b2cdf17acf49",
        s: "daafbe283e0a03c8b23bb6487da05f0509c9c35700a87c7281570c960e759248c4dfd792475bec8cecd0f1f0398d5f017239236dc3518a07",
    },
    Frozen {
        X: "2463a79b320fbdb793438d838936fc65c922e4e132f26a93ffe5972c1f281ca15f6ce618bd975a0d539d0c0cd2a3d228eec6cdb7ffcdb29e",
        R: "2455ab30188a2562bb801b2713fe4f74487a63f913da5d897bbec6fe007afb86efbc04c89bd616c31e501bc8386daaa6646ef57d2f7f1d19",
        s: "40f028710b383bbedb20f6b348ecdd663c0c67a17986349e44138b83d55836285408e311688cb3406c67b09e2618de605e81f927b8f68635",
    },
    Frozen {
        X: "00000000000000000000000000000000000000000000000000000000fdffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        R: "229b358415b7cb4f8ef1287c0f6bf7693a688762fe7456b3fed4f4b7d83cf8a4b1fe03645657a291d17c8f2868f305359fdb2e8767ec5a73",
        s: "6bcd165fce6e6400e6c7930432e003749bdec5b51e0b215f71ffd305062eb82e72c3e54861fd79fd2b5f6c235be09203e6311760ffff152c",
    },
];

/// What the frozen signatures sign: for each one the signing key and the
/// transcript in the state that is signed.
fn frozen_inputs() -> [(Scalar, Transcript); 3] {
    [
        // The key 1 and a bare transcript.
        (Scalar::from(1u64), Transcript::new(b"example transcript")),
        // A key of full length and a message, as `sign_message` signs it.
        (
            test_key(0x42),
            message_transcript(b"note", b"decaf448 starsig test vector"),
        ),
        // The largest scalar as the key, and an empty message.
        (-Scalar::ONE, message_transcript(b"empty", b"")),
    ]
}

/// Signs the frozen inputs with a ChaCha20 generator, seeded with 32 bytes
/// equal to the index of the signature, in the place of the system's
/// generator.
fn sign_frozen_inputs() -> Vec<(VerificationKey, Signature)> {
    frozen_inputs()
        .into_iter()
        .enumerate()
        .map(|(i, (privkey, mut transcript))| {
            let sig = Signature::sign_with_rng(&mut transcript, privkey, &mut test_rng(i as u8));
            (VerificationKey::from_secret(&privkey), sig)
        })
        .collect()
}

#[test]
#[ignore]
fn print_frozen_signatures() {
    println!("const FROZEN: [Frozen; 3] = [");
    for (X, sig) in sign_frozen_inputs() {
        println!("    Frozen {{");
        println!("        X: \"{}\",", hex::encode(X.as_bytes()));
        println!("        R: \"{}\",", hex::encode(sig.R.as_bytes()));
        println!("        s: \"{}\",", hex::encode(sig.s.as_bytes()));
        println!("    }},");
    }
    println!("];");
}

#[test]
fn frozen_signatures_are_reproduced() {
    let signed = sign_frozen_inputs();
    assert_eq!(signed.len(), FROZEN.len());

    for ((X, sig), frozen) in signed.iter().zip(FROZEN.iter()) {
        assert_eq!(hex::encode(X.as_bytes()), frozen.X);
        assert_eq!(hex::encode(sig.R.as_bytes()), frozen.R);
        assert_eq!(hex::encode(sig.s.as_bytes()), frozen.s);
        assert_eq!(
            hex::encode(sig.to_bytes()),
            [frozen.R, frozen.s].concat(),
            "a signature is R followed by s"
        );
    }
}

#[test]
fn frozen_signatures_verify() {
    let decode = |frozen: &Frozen| {
        let key_bytes = hex::decode(frozen.X).expect("hex");
        let X = VerificationKey::from_compressed(
            CompressedDecaf::from_slice(&key_bytes).expect("56 bytes"),
        );
        let sig_bytes = hex::decode([frozen.R, frozen.s].concat()).expect("hex");
        let sig = Signature::from_bytes(&sig_bytes[..]).expect("a canonical signature");
        (X, sig)
    };

    let mut batch = BatchVerifier::new(test_rng(0xf0));
    for (frozen, (_, transcript)) in FROZEN.iter().zip(frozen_inputs()) {
        let (X, sig) = decode(frozen);
        assert_eq!(sig.verify(&mut transcript.clone(), X), Ok(()));
        sig.verify_batched(&mut transcript.clone(), X, &mut batch);
    }
    assert_eq!(batch.verify(), Ok(()));

    // The second and the third are signatures of byte strings.
    let (X, sig) = decode(&FROZEN[1]);
    assert_eq!(
        sig.verify_message(b"note", b"decaf448 starsig test vector", X),
        Ok(())
    );
    let (X, sig) = decode(&FROZEN[2]);
    assert_eq!(sig.verify_message(b"empty", b"", X), Ok(()));
}

#[test]
fn specification_lists_the_frozen_values() {
    let spec = include_str!("../docs/spec.md");

    assert!(spec.contains(&hex::encode(DECAF_BASEPOINT_COMPRESSED.as_bytes())));
    for frozen in FROZEN.iter() {
        assert!(spec.contains(frozen.X));
        assert!(spec.contains(frozen.R));
        assert!(spec.contains(frozen.s));
    }
}

// ------------------------------------------------------------------------
// Tampering
// ------------------------------------------------------------------------

#[test]
fn tampered_message_is_rejected() {
    let privkey = test_key(0x21);
    let X = VerificationKey::from_secret(&privkey);

    let signed = || {
        let mut t = Transcript::new(b"payment");
        t.append_message(b"amount", &100u64.to_le_bytes());
        t
    };
    let sig = Signature::sign(&mut signed(), privkey);
    assert!(accepts(&sig, signed, X));

    // Another value under the same label.
    let other_value = || {
        let mut t = Transcript::new(b"payment");
        t.append_message(b"amount", &101u64.to_le_bytes());
        t
    };
    assert!(!accepts(&sig, other_value, X));

    // The same value under another label.
    let other_label = || {
        let mut t = Transcript::new(b"payment");
        t.append_message(b"refund", &100u64.to_le_bytes());
        t
    };
    assert!(!accepts(&sig, other_label, X));

    // Another protocol.
    let other_protocol = || {
        let mut t = Transcript::new(b"invoice");
        t.append_message(b"amount", &100u64.to_le_bytes());
        t
    };
    assert!(!accepts(&sig, other_protocol, X));

    // A message cut short, and one that goes on.
    assert!(!accepts(&sig, || Transcript::new(b"payment"), X));
    let longer = || {
        let mut t = signed();
        t.append_message(b"memo", b"");
        t
    };
    assert!(!accepts(&sig, longer, X));
}

#[test]
fn tampered_key_is_rejected() {
    let privkey = test_key(0x22);
    let X = VerificationKey::from_secret(&privkey);
    let transcript = || Transcript::new(b"key tampering");

    let sig = Signature::sign(&mut transcript(), privkey);
    assert!(accepts(&sig, transcript, X));

    let X_point = X.as_point().decompress().expect("a valid key");

    // Other keys: of another secret, a shifted one, the opposite one and
    // the identity.
    let others = [
        VerificationKey::from_secret(&test_key(0x23)),
        VerificationKey::from(X_point + DECAF_BASEPOINT_POINT),
        VerificationKey::from(-X_point),
        VerificationKey::from(DecafPoint::identity()),
        VerificationKey::default(),
    ];
    for other in others {
        assert_ne!(other, X);
        assert!(!accepts(&sig, transcript, other));
    }

    // Bytes that are not the encoding of a group element.
    let invalid = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]));
    assert!(invalid.as_point().decompress().is_none());
    assert!(!accepts(&sig, transcript, invalid));

    // Every single-bit change of the key, whether or not it still decodes.
    for bit in 0..448 {
        let mut bytes = X.to_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        let flipped = VerificationKey::from_compressed(CompressedDecaf(bytes));
        assert!(!accepts(&sig, transcript, flipped), "bit {}", bit);
    }
}

#[test]
fn tampered_R_is_rejected() {
    let privkey = test_key(0x24);
    let X = VerificationKey::from_secret(&privkey);
    let transcript = || Transcript::new(b"R tampering");

    let sig = Signature::sign(&mut transcript(), privkey);
    assert!(accepts(&sig, transcript, X));

    let R = sig.R.decompress().expect("a valid commitment");

    // Other group elements in the place of R.
    let replacements = [
        R + DECAF_BASEPOINT_POINT,
        -R,
        DecafPoint::identity(),
        DECAF_BASEPOINT_POINT,
    ];
    for replacement in replacements {
        let tampered = Signature {
            s: sig.s,
            R: replacement.compress(),
        };
        assert!(!accepts(&tampered, transcript, X));
    }

    // The commitment of another signature by the same key.
    let other = Signature::sign(&mut Transcript::new(b"another message"), privkey);
    let spliced = Signature {
        s: sig.s,
        R: other.R,
    };
    assert!(!accepts(&spliced, transcript, X));

    // Bytes that are not the encoding of a group element.
    let invalid = Signature {
        s: sig.s,
        R: CompressedDecaf([0xff; 56]),
    };
    assert!(invalid.R.decompress().is_none());
    assert!(!accepts(&invalid, transcript, X));
}

#[test]
fn tampered_s_is_rejected() {
    let privkey = test_key(0x25);
    let X = VerificationKey::from_secret(&privkey);
    let transcript = || Transcript::new(b"s tampering");

    let sig = Signature::sign(&mut transcript(), privkey);
    assert!(accepts(&sig, transcript, X));

    let replacements = [
        sig.s + Scalar::ONE,
        sig.s - Scalar::ONE,
        -sig.s,
        sig.s + sig.s,
        Scalar::ZERO,
        Scalar::ONE,
    ];
    for replacement in replacements {
        let tampered = Signature {
            s: replacement,
            R: sig.R,
        };
        assert!(!accepts(&tampered, transcript, X));
    }

    // The response of another signature by the same key.
    let other = Signature::sign(&mut Transcript::new(b"another message"), privkey);
    let spliced = Signature {
        s: other.s,
        R: sig.R,
    };
    assert!(!accepts(&spliced, transcript, X));
}

#[test]
fn every_bit_of_a_signature_matters() {
    let privkey = test_key(0x26);
    let X = VerificationKey::from_secret(&privkey);
    let transcript = || Transcript::new(b"bit flips");

    let bytes = Signature::sign(&mut transcript(), privkey).to_bytes();
    let intact = Signature::from_bytes(bytes).expect("a canonical signature");
    assert!(accepts(&intact, transcript, X));

    let mut turned_away = 0;
    for bit in 0..896 {
        let mut tampered = bytes;
        tampered[bit / 8] ^= 1 << (bit % 8);

        // The decoder turns away the scalars that are not reduced. What it
        // lets through must fail to verify.
        match Signature::from_bytes(tampered) {
            Ok(sig) => assert!(!accepts(&sig, transcript, X), "bit {}", bit),
            Err(error) => {
                assert_eq!(error, StarsigError::InvalidSignature);
                assert!(bit >= 448, "only the scalar is checked by the decoder");
                turned_away += 1;
            }
        }
    }

    // Setting either of the two top bits of s takes it above the group
    // order, whatever s is.
    assert!(turned_away >= 2);
}

#[test]
fn signatures_do_not_transfer_between_keys() {
    let (privkey_a, privkey_b) = (test_key(0x27), test_key(0x28));
    let X_a = VerificationKey::from_secret(&privkey_a);
    let X_b = VerificationKey::from_secret(&privkey_b);
    let transcript = || Transcript::new(b"shared message");

    let sig_a = Signature::sign(&mut transcript(), privkey_a);
    let sig_b = Signature::sign(&mut transcript(), privkey_b);

    assert!(accepts(&sig_a, transcript, X_a));
    assert!(accepts(&sig_b, transcript, X_b));
    assert!(!accepts(&sig_a, transcript, X_b));
    assert!(!accepts(&sig_b, transcript, X_a));
}

#[test]
fn anyone_can_sign_for_the_identity_key() {
    // The warning on `VerificationKey`, shown to be true. The default key
    // is the identity, the key of the signing key zero. With it the
    // challenge multiplies nothing and the equation is s·B = R, so the
    // pair (r·B, r) passes for any r, on any message, with no secret.
    let key = VerificationKey::default();
    assert_eq!(
        key.as_point().decompress(),
        Some(DecafPoint::identity()),
        "the default key is the identity"
    );

    for tag in 1..4u8 {
        let r = test_key(tag);
        let keyless = Signature {
            s: r,
            R: (DECAF_BASEPOINT_POINT * r).compress(),
        };

        let transcript = || {
            let mut t = Transcript::new(b"identity key");
            t.append_u64(b"message", u64::from(tag));
            t
        };
        assert!(accepts(&keyless, transcript, key));
        assert_eq!(keyless.verify_message(b"label", &[tag], key), Ok(()));

        // It is the key that makes the difference: the same pair is no
        // signature for a key that somebody holds.
        let held = VerificationKey::from_secret(&test_key(0x29));
        assert!(!accepts(&keyless, transcript, held));
    }

    // Signing with the key zero is the same thing done by the crate.
    let sig = Signature::sign(&mut Transcript::new(b"identity key"), Scalar::ZERO);
    assert!(accepts(&sig, || Transcript::new(b"identity key"), key));
}

// ------------------------------------------------------------------------
// Message API
// ------------------------------------------------------------------------

#[test]
fn sign_and_verify_message() {
    let privkey = test_key(0x31);
    let X = VerificationKey::from_secret(&privkey);
    let X_bad = VerificationKey::from_secret(&test_key(0x32));

    let sig = Signature::sign_message(b"label", b"message", privkey);

    assert_eq!(sig.verify_message(b"label", b"message", X), Ok(()));
    assert_eq!(
        sig.verify_message(b"label", b"massage", X),
        Err(StarsigError::InvalidSignature)
    );
    assert_eq!(
        sig.verify_message(b"lable", b"message", X),
        Err(StarsigError::InvalidSignature)
    );
    assert_eq!(
        sig.verify_message(b"label", b"message", X_bad),
        Err(StarsigError::InvalidSignature)
    );
    // The label and the message are separate inputs, not one string.
    assert_eq!(
        sig.verify_message(b"labelm", b"essage", X),
        Err(StarsigError::InvalidSignature)
    );

    // An empty message is a message.
    let empty = Signature::sign_message(b"label", b"", privkey);
    assert_eq!(empty.verify_message(b"label", b"", X), Ok(()));
    assert!(empty.verify_message(b"label", b"message", X).is_err());
    assert!(sig.verify_message(b"label", b"", X).is_err());
}

#[test]
fn verify_message_batched() {
    let privkey = test_key(0x33);
    let X = VerificationKey::from_secret(&privkey);

    let sig1 = Signature::sign_message(b"label", b"first", privkey);
    let sig2 = Signature::sign_message(b"label", b"second", privkey);

    let mut batch = BatchVerifier::new(rand::thread_rng());
    sig1.verify_message_batched(b"label", b"first", X, &mut batch);
    sig2.verify_message_batched(b"label", b"second", X, &mut batch);
    assert_eq!(batch.verify(), Ok(()));

    // The messages exchanged.
    let mut bad_batch = BatchVerifier::new(rand::thread_rng());
    sig1.verify_message_batched(b"label", b"second", X, &mut bad_batch);
    sig2.verify_message_batched(b"label", b"first", X, &mut bad_batch);
    assert_eq!(bad_batch.verify(), Err(StarsigError::InvalidBatch));

    // A single verifier behind the same interface.
    assert_eq!(
        SingleVerifier::verify(|v| sig1.verify_message_batched(b"label", b"first", X, v)),
        Ok(())
    );
    assert_eq!(
        SingleVerifier::verify(|v| sig1.verify_message_batched(b"label", b"second", X, v)),
        Err(StarsigError::InvalidSignature)
    );
}

#[test]
fn message_api_is_the_transcript_api() {
    let privkey = test_key(0x34);
    let X = VerificationKey::from_secret(&privkey);

    let transcript = || {
        let mut t = Transcript::new(b"Starsig.sign_message");
        t.append_message(b"label", b"message");
        t
    };

    let by_message = Signature::sign_message(b"label", b"message", privkey);
    assert_eq!(by_message.verify(&mut transcript(), X), Ok(()));

    let by_transcript = Signature::sign(&mut transcript(), privkey);
    assert_eq!(
        by_transcript.verify_message(b"label", b"message", X),
        Ok(())
    );
}

// ------------------------------------------------------------------------
// Batch verification
// ------------------------------------------------------------------------

#[test]
fn empty_batch() {
    let batch = BatchVerifier::new(rand::thread_rng());
    assert_eq!(batch.verify(), Ok(()));

    let batch = BatchVerifier::with_capacity(rand::thread_rng(), 10);
    assert_eq!(batch.verify(), Ok(()));
}

#[test]
fn sign_and_verify_batch() {
    let prv1 = Scalar::from(1u64);
    let prv2 = Scalar::from(2u64);
    let prv3 = Scalar::from(3u64);
    let sig1 = Signature::sign(&mut Transcript::new(b"example transcript 1"), prv1);
    let sig2 = Signature::sign(&mut Transcript::new(b"example transcript 2"), prv2);
    let sig3 = Signature::sign(&mut Transcript::new(b"example transcript 3"), prv3);

    let pub1 = VerificationKey::from_secret(&prv1);
    let pub2 = VerificationKey::from_secret(&prv2);
    let pub3 = VerificationKey::from_secret(&prv3);

    assert!(sig1
        .verify(&mut Transcript::new(b"example transcript 1"), pub1)
        .is_ok());
    assert!(sig2
        .verify(&mut Transcript::new(b"example transcript 2"), pub2)
        .is_ok());
    assert!(sig3
        .verify(&mut Transcript::new(b"example transcript 3"), pub3)
        .is_ok());

    let mut batch = BatchVerifier::new(rand::thread_rng());

    sig1.verify_batched(
        &mut Transcript::new(b"example transcript 1"),
        pub1,
        &mut batch,
    );
    sig2.verify_batched(
        &mut Transcript::new(b"example transcript 2"),
        pub2,
        &mut batch,
    );
    sig3.verify_batched(
        &mut Transcript::new(b"example transcript 3"),
        pub3,
        &mut batch,
    );

    assert!(batch.verify().is_ok());

    // Invalid batch (wrong message):

    let mut bad_batch = BatchVerifier::new(rand::thread_rng());

    sig1.verify_batched(
        &mut Transcript::new(b"example transcript 1"),
        pub1,
        &mut bad_batch,
    );
    sig2.verify_batched(&mut Transcript::new(b"wrong message"), pub2, &mut bad_batch);
    sig3.verify_batched(
        &mut Transcript::new(b"example transcript 3"),
        pub3,
        &mut bad_batch,
    );

    assert_eq!(bad_batch.verify(), Err(StarsigError::InvalidBatch));

    // Invalid batch (wrong key):

    let mut bad_batch = BatchVerifier::new(rand::thread_rng());

    sig1.verify_batched(
        &mut Transcript::new(b"example transcript 1"),
        pub1,
        &mut bad_batch,
    );
    sig2.verify_batched(
        &mut Transcript::new(b"example transcript 2"),
        pub1,
        &mut bad_batch,
    );
    sig3.verify_batched(
        &mut Transcript::new(b"example transcript 3"),
        pub3,
        &mut bad_batch,
    );

    assert_eq!(bad_batch.verify(), Err(StarsigError::InvalidBatch));

    // Invalid batch (wrong signature):

    let mut bad_batch = BatchVerifier::new(rand::thread_rng());

    sig1.verify_batched(
        &mut Transcript::new(b"example transcript 1"),
        pub1,
        &mut bad_batch,
    );
    sig1.verify_batched(
        &mut Transcript::new(b"example transcript 2"),
        pub2,
        &mut bad_batch,
    );
    sig3.verify_batched(
        &mut Transcript::new(b"example transcript 3"),
        pub3,
        &mut bad_batch,
    );

    assert_eq!(bad_batch.verify(), Err(StarsigError::InvalidBatch));
}

/// The ways in which the bad signature of the next test is bad.
#[derive(Copy, Clone, Debug)]
enum Fault {
    Message,
    Key,
    Response,
    Commitment,
    UndecodableCommitment,
    UndecodableKey,
}

#[test]
fn batch_with_one_bad_signature_among_many() {
    const N: usize = 12;
    const FAULTS: [Fault; 6] = [
        Fault::Message,
        Fault::Key,
        Fault::Response,
        Fault::Commitment,
        Fault::UndecodableCommitment,
        Fault::UndecodableKey,
    ];

    let transcript = |i: usize| {
        let mut t = Transcript::new(b"batch of many");
        t.append_u64(b"index", i as u64);
        t
    };
    let privkeys: Vec<Scalar> = (0..N).map(|i| test_key(0x40 + i as u8)).collect();
    let pubkeys: Vec<VerificationKey> = privkeys.iter().map(VerificationKey::from_secret).collect();
    let sigs: Vec<Signature> = (0..N)
        .map(|i| Signature::sign(&mut transcript(i), privkeys[i]))
        .collect();

    // All good.
    let mut batch = BatchVerifier::with_capacity(test_rng(0xa0), N);
    for i in 0..N {
        sigs[i].verify_batched(&mut transcript(i), pubkeys[i], &mut batch);
    }
    assert_eq!(batch.verify(), Ok(()));

    // One bad signature, at every position in turn and bad in every way.
    for bad in 0..N {
        for fault in FAULTS {
            let mut batch = BatchVerifier::new(test_rng(0xa1));
            for i in 0..N {
                let mut t = transcript(i);
                let mut sig = sigs[i];
                let mut X = pubkeys[i];
                if i == bad {
                    match fault {
                        Fault::Message => t = transcript(N + i),
                        Fault::Key => X = pubkeys[(i + 1) % N],
                        Fault::Response => sig.s += Scalar::ONE,
                        Fault::Commitment => sig.R = sigs[(i + 1) % N].R,
                        Fault::UndecodableCommitment => sig.R = CompressedDecaf([0xff; 56]),
                        Fault::UndecodableKey => {
                            X = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]))
                        }
                    }
                }
                sig.verify_batched(&mut t, X, &mut batch);
            }
            assert_eq!(
                batch.verify(),
                Err(StarsigError::InvalidBatch),
                "position {}, {:?}",
                bad,
                fault
            );
        }
    }
}

#[test]
fn batch_errors_do_not_cancel() {
    let (privkey_a, privkey_b) = (test_key(0x51), test_key(0x52));
    let X_a = VerificationKey::from_secret(&privkey_a);
    let X_b = VerificationKey::from_secret(&privkey_b);
    let transcript_a = || Transcript::new(b"message a");
    let transcript_b = || Transcript::new(b"message b");

    let sig_a = Signature::sign(&mut transcript_a(), privkey_a);
    let sig_b = Signature::sign(&mut transcript_b(), privkey_b);

    // Two invalid signatures whose errors are opposite.
    let forged_a = Signature {
        s: sig_a.s + Scalar::ONE,
        R: sig_a.R,
    };
    let forged_b = Signature {
        s: sig_b.s - Scalar::ONE,
        R: sig_b.R,
    };
    assert!(!accepts(&forged_a, transcript_a, X_a));
    assert!(!accepts(&forged_b, transcript_b, X_b));

    // Added up as they are, the two statements cancel ...
    let mut naive = UnweightedSum::new();
    forged_a.verify_batched(&mut transcript_a(), X_a, &mut naive);
    forged_b.verify_batched(&mut transcript_b(), X_b, &mut naive);
    assert!(naive.vanishes());

    // ... which is what the random factors of the batch verifier prevent.
    for seed in 0..8 {
        let mut batch = BatchVerifier::new(test_rng(seed));
        forged_a.verify_batched(&mut transcript_a(), X_a, &mut batch);
        forged_b.verify_batched(&mut transcript_b(), X_b, &mut batch);
        assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));
    }

    // The honest signatures pass both.
    let mut naive = UnweightedSum::new();
    sig_a.verify_batched(&mut transcript_a(), X_a, &mut naive);
    sig_b.verify_batched(&mut transcript_b(), X_b, &mut naive);
    assert!(naive.vanishes());

    let mut batch = BatchVerifier::new(test_rng(8));
    sig_a.verify_batched(&mut transcript_a(), X_a, &mut batch);
    sig_b.verify_batched(&mut transcript_b(), X_b, &mut batch);
    assert_eq!(batch.verify(), Ok(()));
}

#[test]
fn batch_takes_statements_that_are_not_signatures() {
    let x = test_key(0x53);
    let X = x * DECAF_BASEPOINT_POINT;
    let sig = Signature::sign_message(b"label", b"message", x);
    let key = VerificationKey::from(X);

    // x·B - X = 0, next to a signature.
    let mut batch = BatchVerifier::new(test_rng(1));
    batch.append(x, [-Scalar::ONE], [Some(X)]);
    sig.verify_message_batched(b"label", b"message", key, &mut batch);
    batch.append(Scalar::ZERO, vec![x, -x], vec![Some(X), Some(X)]);
    assert_eq!(batch.verify(), Ok(()));

    // (x + 1)·B - X = B
    let mut batch = BatchVerifier::new(test_rng(2));
    batch.append(x + Scalar::ONE, [-Scalar::ONE], [Some(X)]);
    sig.verify_message_batched(b"label", b"message", key, &mut batch);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    // A point that did not decode fails the batch, even with a zero scalar.
    let mut batch = BatchVerifier::new(test_rng(3));
    sig.verify_message_batched(b"label", b"message", key, &mut batch);
    batch.append(Scalar::ZERO, [Scalar::ZERO], [None]);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));
}

#[test]
fn statement_with_many_keys() {
    // The shape of a multi-key signature: (-s)·B + R + c_1·X_1 + … + c_n·X_n
    // with s = r + c_1·x_1 + … + c_n·x_n, the terms given by iterators.
    fn challenge(i: usize) -> Scalar {
        Scalar::from(1000 + i as u64)
    }

    fn statement<B: BatchVerification>(
        batch: &mut B,
        s: Scalar,
        R: CompressedDecaf,
        pubkeys: &[CompressedDecaf],
    ) {
        let n = pubkeys.len();
        batch.append(
            -s,
            iter::once(Scalar::ONE).chain((0..n).map(challenge)),
            iter::once(R.decompress()).chain((0..n).map(|i| pubkeys[i].decompress())),
        );
    }

    const N: usize = 5;
    let privkeys: Vec<Scalar> = (0..N).map(|i| test_key(0x58 + i as u8)).collect();
    let pubkeys: Vec<CompressedDecaf> = privkeys
        .iter()
        .map(|x| VerificationKey::from_secret(x).into_point())
        .collect();

    let r = test_key(0x57);
    let R = (r * DECAF_BASEPOINT_POINT).compress();
    let s = (0..N).fold(r, |sum, i| sum + challenge(i) * privkeys[i]);

    assert_eq!(
        SingleVerifier::verify(|v| statement(v, s, R, &pubkeys)),
        Ok(())
    );
    assert_eq!(
        SingleVerifier::verify(|v| statement(v, s + Scalar::ONE, R, &pubkeys)),
        Err(StarsigError::InvalidSignature)
    );
    assert_eq!(
        SingleVerifier::verify(|v| statement(v, s, R, &pubkeys[..N - 1])),
        Err(StarsigError::InvalidSignature)
    );

    // Among plain signatures in a batch.
    let sig = Signature::sign_message(b"label", b"message", privkeys[0]);
    let key = VerificationKey::from_compressed(pubkeys[0]);

    let mut batch = BatchVerifier::new(test_rng(1));
    sig.verify_message_batched(b"label", b"message", key, &mut batch);
    statement(&mut batch, s, R, &pubkeys);
    sig.verify_message_batched(b"label", b"message", key, &mut batch);
    assert_eq!(batch.verify(), Ok(()));

    let mut batch = BatchVerifier::new(test_rng(2));
    sig.verify_message_batched(b"label", b"message", key, &mut batch);
    statement(&mut batch, s + Scalar::ONE, R, &pubkeys);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));
}

#[test]
#[should_panic]
fn batch_panics_on_a_statement_of_mismatched_lengths() {
    let mut batch = BatchVerifier::new(test_rng(1));
    batch.append(
        Scalar::ZERO,
        [Scalar::ONE, Scalar::ONE],
        [Some(DECAF_BASEPOINT_POINT)],
    );
    let _ = batch.verify();
}

#[test]
#[should_panic]
fn single_verifier_panics_on_a_statement_of_mismatched_lengths() {
    let _ = SingleVerifier::verify(|v| {
        v.append(
            Scalar::ZERO,
            [Scalar::ONE],
            [Some(DECAF_BASEPOINT_POINT), Some(DECAF_BASEPOINT_POINT)],
        )
    });
}

#[test]
fn batch_does_not_notice_mismatches_that_even_out() {
    // What the documentation of `BatchVerifier::verify` says about its
    // panic: only the totals of scalars and points are compared. One
    // statement with a scalar too many and one with a point too many pass
    // unnoticed, and the scalars are then paired with points that they
    // were not meant for.
    let P = DECAF_BASEPOINT_POINT * test_key(0x71);
    let identity = DecafPoint::identity();

    // The second statement says 1·P = 0, which is false. Its scalar is
    // moved on to the identity by the surplus scalar before it, and the
    // batch is accepted.
    let mut batch = BatchVerifier::new(test_rng(1));
    batch.append(Scalar::ZERO, [Scalar::ZERO, Scalar::ZERO], [Some(P)]);
    batch.append(Scalar::ZERO, [Scalar::ONE], [Some(P), Some(identity)]);
    assert_eq!(batch.verify(), Ok(()));

    // The other way around: the second statement says 1·0 = 0, which is
    // true, and its scalar is moved on to P.
    let mut batch = BatchVerifier::new(test_rng(1));
    batch.append(Scalar::ZERO, [Scalar::ZERO, Scalar::ZERO], [Some(P)]);
    batch.append(Scalar::ZERO, [Scalar::ONE], [Some(identity), Some(P)]);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    // Each of the two statements alone leaves the totals unequal, which
    // is the case that panics.
    for (scalars, points) in [
        (vec![Scalar::ZERO, Scalar::ZERO], vec![Some(P)]),
        (vec![Scalar::ONE], vec![Some(P), Some(identity)]),
    ] {
        let outcome = std::panic::catch_unwind(|| {
            let mut batch = BatchVerifier::new(test_rng(1));
            batch.append(Scalar::ZERO, scalars, points);
            batch.verify()
        });
        assert!(outcome.is_err());
    }
}

// ------------------------------------------------------------------------
// Checkpoints
// ------------------------------------------------------------------------

#[test]
fn restore_drops_what_came_after_the_snapshot() {
    let privkey = test_key(0x61);
    let X = VerificationKey::from_secret(&privkey);
    let sig = Signature::sign_message(b"label", b"good", privkey);
    let good = |batch: &mut BatchVerifier<ChaCha20Rng>| {
        sig.verify_message_batched(b"label", b"good", X, batch)
    };
    let bad = |batch: &mut BatchVerifier<ChaCha20Rng>| {
        sig.verify_message_batched(b"label", b"bad", X, batch)
    };

    // Without a restore the bad statement stays.
    let mut batch = BatchVerifier::new(test_rng(1));
    good(&mut batch);
    let _unused = batch.snapshot();
    bad(&mut batch);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    // Back to an empty batch.
    let mut batch = BatchVerifier::new(test_rng(2));
    let snap = batch.snapshot();
    bad(&mut batch);
    batch.restore(&snap);
    assert_eq!(batch.verify(), Ok(()));

    // Back to a batch that has statements, which then goes on.
    let mut batch = BatchVerifier::new(test_rng(3));
    good(&mut batch);
    let snap = batch.snapshot();
    bad(&mut batch);
    bad(&mut batch);
    batch.restore(&snap);
    good(&mut batch);
    assert_eq!(batch.verify(), Ok(()));

    // A snapshot that is not restored changes nothing.
    let mut batch = BatchVerifier::new(test_rng(4));
    good(&mut batch);
    let _snap = batch.snapshot();
    good(&mut batch);
    assert_eq!(batch.verify(), Ok(()));
}

#[test]
fn restore_keeps_what_came_before_the_snapshot() {
    let privkey = test_key(0x62);
    let X = VerificationKey::from_secret(&privkey);
    let sig = Signature::sign_message(b"label", b"good", privkey);

    // A bad statement from before the snapshot survives the restore.
    let mut batch = BatchVerifier::new(test_rng(1));
    sig.verify_message_batched(b"label", b"bad", X, &mut batch);
    let snap = batch.snapshot();
    sig.verify_message_batched(b"label", b"good", X, &mut batch);
    batch.restore(&snap);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    // And so do the good ones: a restore right after the snapshot is a
    // no-op, and what is appended afterwards is checked along with them.
    let mut batch = BatchVerifier::new(test_rng(2));
    sig.verify_message_batched(b"label", b"good", X, &mut batch);
    let snap = batch.snapshot();
    batch.restore(&snap);
    sig.verify_message_batched(b"label", b"bad", X, &mut batch);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    let mut batch = BatchVerifier::new(test_rng(3));
    sig.verify_message_batched(b"label", b"good", X, &mut batch);
    let snap = batch.snapshot();
    batch.restore(&snap);
    sig.verify_message_batched(b"label", b"good", X, &mut batch);
    assert_eq!(batch.verify(), Ok(()));
}

#[test]
fn restore_covers_the_basepoint_scalar_and_the_dynamic_terms() {
    // A false statement that touches nothing but the base point scalar.
    let mut batch = BatchVerifier::new(test_rng(1));
    append_basepoint_statement(&mut batch, Scalar::ONE);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    let mut batch = BatchVerifier::new(test_rng(2));
    let snap = batch.snapshot();
    append_basepoint_statement(&mut batch, Scalar::ONE);
    batch.restore(&snap);
    assert_eq!(batch.verify(), Ok(()));

    // A false statement that has only dynamic terms.
    let P = Some(DecafPoint::from_uniform_bytes(&[0x50; 112]));
    let mut batch = BatchVerifier::new(test_rng(3));
    append_dynamic_statement(&mut batch, Scalar::ONE, P);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    let mut batch = BatchVerifier::new(test_rng(4));
    let snap = batch.snapshot();
    append_dynamic_statement(&mut batch, Scalar::ONE, P);
    batch.restore(&snap);
    assert_eq!(batch.verify(), Ok(()));

    // A point that did not decode goes away with its statement.
    let mut batch = BatchVerifier::new(test_rng(5));
    let snap = batch.snapshot();
    append_dynamic_statement(&mut batch, Scalar::ONE, None);
    batch.restore(&snap);
    assert_eq!(batch.verify(), Ok(()));

    // The base point scalar goes back to what it was, not to zero: the
    // false statement from before the snapshot is still there.
    let mut batch = BatchVerifier::new(test_rng(6));
    append_basepoint_statement(&mut batch, Scalar::ONE);
    let snap = batch.snapshot();
    append_basepoint_statement(&mut batch, Scalar::ONE);
    batch.restore(&snap);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));
}

#[test]
fn snapshots_nest_and_can_be_restored_again() {
    let privkey = test_key(0x63);
    let X = VerificationKey::from_secret(&privkey);
    let sig = Signature::sign_message(b"label", b"good", privkey);
    let good = |batch: &mut BatchVerifier<ChaCha20Rng>| {
        sig.verify_message_batched(b"label", b"good", X, batch)
    };
    let bad = |batch: &mut BatchVerifier<ChaCha20Rng>| {
        sig.verify_message_batched(b"label", b"bad", X, batch)
    };

    // An inner scope fails and is rolled back; the outer one goes on.
    let mut batch = BatchVerifier::new(test_rng(1));
    good(&mut batch);
    let inner = batch.snapshot();
    bad(&mut batch);
    batch.restore(&inner);
    good(&mut batch);
    assert_eq!(batch.verify(), Ok(()));

    // An outer scope fails after an inner one went well: both go.
    let mut batch = BatchVerifier::new(test_rng(2));
    good(&mut batch);
    let outer = batch.snapshot();
    bad(&mut batch);
    let _inner = batch.snapshot();
    good(&mut batch);
    batch.restore(&outer);
    assert_eq!(batch.verify(), Ok(()));

    // One snapshot, and a copy of it, serve several rollbacks.
    let mut batch = BatchVerifier::new(test_rng(3));
    good(&mut batch);
    let snap = batch.snapshot();
    let copy = snap.clone();
    bad(&mut batch);
    batch.restore(&snap);
    bad(&mut batch);
    bad(&mut batch);
    batch.restore(&snap);
    bad(&mut batch);
    batch.restore(&copy);
    assert_eq!(batch.verify(), Ok(()));

    // An older snapshot still works after a newer one was restored.
    let mut batch = BatchVerifier::new(test_rng(4));
    let empty = batch.snapshot();
    bad(&mut batch);
    let later = batch.snapshot();
    good(&mut batch);
    batch.restore(&later);
    batch.restore(&empty);
    assert_eq!(batch.verify(), Ok(()));
}

#[test]
fn snapshot_is_void_once_an_older_one_is_restored() {
    let privkey = test_key(0x64);
    let X = VerificationKey::from_secret(&privkey);
    let sig = Signature::sign_message(b"label", b"good", privkey);

    // Snapshots are restored from the newest to the oldest. Restoring an
    // older one drops what a newer one recorded, and restoring the newer
    // one afterwards does not bring it back: the batch gets the base point
    // scalar of the signature without its other two terms, and fails
    // although the state that was recorded held one valid signature.
    let mut batch = BatchVerifier::new(test_rng(1));
    let older = batch.snapshot();
    sig.verify_message_batched(b"label", b"good", X, &mut batch);
    let newer = batch.snapshot();
    batch.restore(&older);
    batch.restore(&newer);
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));

    // The same two snapshots restored newest first: each still finds what
    // it recorded.
    let mut batch = BatchVerifier::new(test_rng(2));
    let older = batch.snapshot();
    sig.verify_message_batched(b"label", b"good", X, &mut batch);
    let newer = batch.snapshot();
    sig.verify_message_batched(b"label", b"bad", X, &mut batch);
    batch.restore(&newer);
    batch.restore(&older);
    assert_eq!(batch.verify(), Ok(()));

    // A void snapshot does not bring back a false statement either. The
    // state that `newer` recorded here fails; the batch after the two
    // restores is empty and passes.
    let P = Some(DecafPoint::from_uniform_bytes(&[0x51; 112]));
    let mut batch = BatchVerifier::new(test_rng(3));
    let older = batch.snapshot();
    append_dynamic_statement(&mut batch, Scalar::ONE, P);
    let newer = batch.snapshot();
    assert_eq!(
        {
            let mut recorded = BatchVerifier::new(test_rng(4));
            append_dynamic_statement(&mut recorded, Scalar::ONE, P);
            recorded.verify()
        },
        Err(StarsigError::InvalidBatch)
    );
    batch.restore(&older);
    batch.restore(&newer);
    assert_eq!(batch.verify(), Ok(()));
}

// ------------------------------------------------------------------------
// Single verifier
// ------------------------------------------------------------------------

#[test]
fn single_verifier_checks_one_statement() {
    let x = test_key(0x71);
    let X = x * DECAF_BASEPOINT_POINT;

    // Nothing appended: there is nothing to accept.
    assert_eq!(
        SingleVerifier::verify(|_| {}),
        Err(StarsigError::InvalidSignature)
    );

    // x·B - X = 0
    assert_eq!(
        SingleVerifier::verify(|v| v.append(x, [-Scalar::ONE], [Some(X)])),
        Ok(())
    );
    // x·B - 2·X = -X
    assert_eq!(
        SingleVerifier::verify(|v| v.append(x, [-Scalar::from(2u64)], [Some(X)])),
        Err(StarsigError::InvalidSignature)
    );
    // A point that did not decode.
    assert_eq!(
        SingleVerifier::verify(|v| v.append(Scalar::ZERO, [Scalar::ZERO], [None])),
        Err(StarsigError::InvalidSignature)
    );
    // Statements about the base point alone.
    assert_eq!(
        SingleVerifier::verify(|v| append_basepoint_statement(v, Scalar::ZERO)),
        Ok(())
    );
    assert_eq!(
        SingleVerifier::verify(|v| append_basepoint_statement(v, Scalar::ONE)),
        Err(StarsigError::InvalidSignature)
    );
}

#[test]
fn single_verifier_accepts_only_if_every_statement_holds() {
    // The verifier is meant for one statement. A closure that appends
    // several must not get a false one through by putting a true one after
    // it, which is what the Ristretto crate allows: there the last
    // statement decides.
    let x = test_key(0x72);
    let X = x * DECAF_BASEPOINT_POINT;
    // x·B - X = 0
    let holds = |v: &mut SingleVerifier| v.append(x, [-Scalar::ONE], [Some(X)]);
    // x·B - 2·X = -X
    let fails = |v: &mut SingleVerifier| v.append(x, [-Scalar::from(2u64)], [Some(X)]);
    // A point that did not decode.
    let undecoded = |v: &mut SingleVerifier| v.append(Scalar::ZERO, [Scalar::ZERO], [None]);

    type Statement<'a> = &'a dyn Fn(&mut SingleVerifier);
    let verdict = |statements: &[Statement]| {
        SingleVerifier::verify(|v| statements.iter().for_each(|statement| statement(v)))
    };
    let rejected = Err(StarsigError::InvalidSignature);

    assert_eq!(verdict(&[&holds, &holds]), Ok(()));
    assert_eq!(verdict(&[&holds, &holds, &holds]), Ok(()));

    // Two statements, in both orders.
    assert_eq!(verdict(&[&fails, &holds]), rejected);
    assert_eq!(verdict(&[&holds, &fails]), rejected);
    assert_eq!(verdict(&[&undecoded, &holds]), rejected);
    assert_eq!(verdict(&[&holds, &undecoded]), rejected);
    assert_eq!(verdict(&[&fails, &fails]), rejected);

    // One false statement among three, at every position.
    assert_eq!(verdict(&[&fails, &holds, &holds]), rejected);
    assert_eq!(verdict(&[&holds, &fails, &holds]), rejected);
    assert_eq!(verdict(&[&holds, &holds, &fails]), rejected);

    // Two false statements do not make up for each other either, although
    // their sum vanishes: (x·B - 2·X) + (x·B - 0·X) = 0.
    let fails_the_other_way = |v: &mut SingleVerifier| v.append(x, [Scalar::ZERO], [Some(X)]);
    assert_eq!(verdict(&[&fails_the_other_way]), rejected);
    assert_eq!(verdict(&[&fails, &fails_the_other_way]), rejected);

    // The same with signatures, as a caller would come to it.
    let X = VerificationKey::from(X);
    let transcript = || Transcript::new(b"two statements");
    let good = Signature::sign(&mut transcript(), x);
    let bad = Signature {
        s: good.s + Scalar::ONE,
        R: good.R,
    };
    assert_eq!(
        SingleVerifier::verify(|v| {
            bad.verify_batched(&mut transcript(), X, v);
            good.verify_batched(&mut transcript(), X, v);
        }),
        rejected
    );
    assert_eq!(
        SingleVerifier::verify(|v| {
            good.verify_batched(&mut transcript(), X, v);
            bad.verify_batched(&mut transcript(), X, v);
        }),
        rejected
    );
    assert_eq!(
        SingleVerifier::verify(|v| {
            good.verify_batched(&mut transcript(), X, v);
            good.verify_batched(&mut transcript(), X, v);
        }),
        Ok(())
    );
}

#[test]
fn readme_states_the_difference_from_the_ristretto_crate() {
    // `single_verifier_accepts_only_if_every_statement_holds` pins the one
    // behaviour that differs from the Ristretto crate on purpose. Here:
    // the README tells callers so.
    let readme = include_str!("../README.md");
    let heading = "\n## Notes for callers\n";
    let start = readme.find(heading).expect("the section is there") + heading.len();
    let section = &readme[start..];
    let section = &section[..section.find("\n## ").unwrap_or(section.len())];

    let note = section
        .split("\n* ")
        .find(|note| note.contains("`SingleVerifier`"))
        .expect("a note on the single verifier");
    assert!(note.contains("Ristretto crate"));
    assert!(note.contains("the last statement decides"));

    // And it does not say elsewhere that nothing but the group differs.
    assert!(readme.contains("One behaviour differs on purpose"));
}

#[test]
#[should_panic]
fn single_verifier_checks_the_lengths_of_a_statement_that_follows_a_false_one() {
    // Every statement is evaluated, so a malformed one is found whatever
    // came before it.
    let _ = SingleVerifier::verify(|v| {
        append_basepoint_statement(v, Scalar::ONE);
        v.append(
            Scalar::ZERO,
            [Scalar::ONE],
            [Some(DECAF_BASEPOINT_POINT), Some(DECAF_BASEPOINT_POINT)],
        )
    });
}

// ------------------------------------------------------------------------
// Keys
// ------------------------------------------------------------------------

#[test]
fn verification_key_conversions() {
    let privkey: SigningKey = test_key(0x81);
    let point = privkey * DECAF_BASEPOINT_POINT;
    let compressed = point.compress();

    let X = VerificationKey::from_secret(&privkey);
    assert_eq!(VerificationKey::from_secret_decompressed(&privkey), point);
    assert_eq!(X, VerificationKey::from(point));
    assert_eq!(X, VerificationKey::from(compressed));
    assert_eq!(X, VerificationKey::from_compressed(compressed));

    assert_eq!(X.as_point(), &compressed);
    assert_eq!(X.into_point(), compressed);
    assert_eq!(CompressedDecaf::from(X), compressed);
    assert_eq!(X.as_bytes(), compressed.as_bytes());
    assert_eq!(X.to_bytes(), compressed.to_bytes());

    // The key of the secret 1 is the generator, and that of 0 the identity,
    // which is also the default key.
    assert_eq!(
        VerificationKey::from_secret(&Scalar::ONE).into_point(),
        DECAF_BASEPOINT_COMPRESSED
    );
    assert_eq!(
        VerificationKey::from_secret(&Scalar::ZERO),
        VerificationKey::default()
    );
    assert_eq!(VerificationKey::default().to_bytes(), [0u8; 56]);

    // Different secrets, different keys.
    assert_ne!(X, VerificationKey::from_secret(&test_key(0x82)));

    // Building a key from bytes does not validate them.
    let garbage = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]));
    assert_eq!(garbage.to_bytes(), [0xff; 56]);
    assert!(garbage.as_point().decompress().is_none());
}

#[test]
fn verification_key_serde() {
    let X = VerificationKey::from_secret(&test_key(0x83));

    // Exactly the 56 bytes of the key.
    let encoded = bincode::serialize(&X).expect("serialization");
    assert_eq!(encoded, X.as_bytes());

    let decoded: VerificationKey = bincode::deserialize(&encoded).expect("deserialization");
    assert_eq!(decoded, X);

    // Like `from_compressed`, deserialization takes any 56 bytes ...
    let garbage: VerificationKey = bincode::deserialize(&[0xff; 56]).expect("deserialization");
    assert_eq!(garbage.to_bytes(), [0xff; 56]);

    // ... but not fewer.
    assert!(bincode::deserialize::<VerificationKey>(&encoded[..55]).is_err());
    assert!(bincode::deserialize::<VerificationKey>(&[]).is_err());
}

// ------------------------------------------------------------------------
// Serialization of signatures
// ------------------------------------------------------------------------

#[test]
fn signature_bytes_round_trip() {
    let sig = Signature::sign_message(b"label", b"message", test_key(0x91));

    let bytes: [u8; 112] = sig.to_bytes();
    assert_eq!(&bytes[..56], sig.R.as_bytes());
    assert_eq!(&bytes[56..], sig.s.as_bytes());

    // From the array, from a slice and from a vector's slice.
    let from_array = Signature::from_bytes(bytes).expect("a canonical signature");
    let from_slice = Signature::from_bytes(&bytes[..]).expect("a canonical signature");
    let vector = bytes.to_vec();
    let from_vector = Signature::from_bytes(vector.as_slice()).expect("a canonical signature");

    for decoded in [from_array, from_slice, from_vector] {
        assert_eq!(decoded.R, sig.R);
        assert_eq!(decoded.s, sig.s);
        assert_eq!(decoded.to_bytes(), bytes);
    }
}

#[test]
fn signature_from_bytes_rejects_wrong_lengths() {
    let bytes = Signature::sign_message(b"label", b"message", test_key(0x92)).to_bytes();
    let mut long = bytes.to_vec();
    long.extend_from_slice(&bytes);

    for length in [0, 1, 32, 55, 56, 57, 64, 111, 113, 168, 224] {
        assert_eq!(
            Signature::from_bytes(&long[..length]).err(),
            Some(StarsigError::InvalidSignature),
            "length {}",
            length
        );
    }
    assert!(Signature::from_bytes(&long[..112]).is_ok());
}

#[test]
fn signature_from_bytes_rejects_non_canonical_scalars() {
    let sig = Signature::sign_message(b"label", b"message", test_key(0x93));
    let with_scalar = |s: [u8; 56]| {
        let mut bytes = sig.to_bytes();
        bytes[56..].copy_from_slice(&s);
        Signature::from_bytes(bytes)
    };

    // The same signature with s + l in the place of s: a verifier that
    // reduced it would accept a second encoding of one signature.
    let alias = plus_group_order(&sig.s);
    assert_eq!(Scalar::from_bytes_mod_order(alias), sig.s);
    assert_eq!(
        with_scalar(alias).err(),
        Some(StarsigError::InvalidSignature)
    );

    // The group order itself and the largest 448-bit number.
    assert_eq!(
        with_scalar(BASEPOINT_ORDER).err(),
        Some(StarsigError::InvalidSignature)
    );
    assert_eq!(
        with_scalar([0xff; 56]).err(),
        Some(StarsigError::InvalidSignature)
    );

    // The largest scalar and zero are canonical.
    let largest = with_scalar((-Scalar::ONE).to_bytes()).expect("l - 1 is canonical");
    assert_eq!(largest.s, -Scalar::ONE);
    let zero = with_scalar([0u8; 56]).expect("0 is canonical");
    assert_eq!(zero.s, Scalar::ZERO);
}

#[test]
fn signature_from_bytes_does_not_decode_R() {
    let privkey = test_key(0x94);
    let X = VerificationKey::from_secret(&privkey);
    let mut bytes = Signature::sign_message(b"label", b"message", privkey).to_bytes();
    bytes[..56].copy_from_slice(&[0xff; 56]);

    // The decoder accepts the bytes; verification finds out.
    let sig = Signature::from_bytes(bytes).expect("only the scalar is checked");
    assert!(sig.R.decompress().is_none());
    assert_eq!(
        sig.verify_message(b"label", b"message", X),
        Err(StarsigError::InvalidSignature)
    );
}

#[test]
fn signature_serde() {
    let privkey = test_key(0x95);
    let X = VerificationKey::from_secret(&privkey);
    let sig = Signature::sign_message(b"label", b"message", privkey);

    // One byte string: bincode writes its length, then the 112 bytes.
    let encoded = bincode::serialize(&sig).expect("serialization");
    assert_eq!(encoded.len(), 8 + 112);
    assert_eq!(&encoded[..8], &112u64.to_le_bytes());
    assert_eq!(&encoded[8..], &sig.to_bytes()[..]);

    let decoded: Signature = bincode::deserialize(&encoded).expect("deserialization");
    assert_eq!(decoded.to_bytes(), sig.to_bytes());
    assert_eq!(decoded.verify_message(b"label", b"message", X), Ok(()));

    // Byte strings of other lengths. A vector of bytes has the same bincode
    // form as a byte string.
    let body = sig.to_bytes().to_vec();
    for length in [0, 56, 111] {
        let short = bincode::serialize(&body[..length].to_vec()).expect("serialization");
        assert!(bincode::deserialize::<Signature>(&short).is_err());
    }
    let mut long = body.clone();
    long.push(0);
    let long = bincode::serialize(&long).expect("serialization");
    assert!(bincode::deserialize::<Signature>(&long).is_err());

    // A scalar that is not reduced.
    let mut alias = body.clone();
    alias[56..].copy_from_slice(&plus_group_order(&sig.s));
    let alias = bincode::serialize(&alias).expect("serialization");
    assert!(bincode::deserialize::<Signature>(&alias).is_err());

    // The intact body, through the same path.
    let intact = bincode::serialize(&body).expect("serialization");
    assert_eq!(intact, encoded);
}

#[test]
fn signature_serde_errors_read_as_in_the_original() {
    use serde::de::value::{BytesDeserializer, Error, U32Deserializer};
    use serde::Deserialize;

    // A format that offers something other than a byte string gets
    // serde's "invalid type" error, which ends in what the visitor says it
    // expects. The wording is that of the Ristretto original.
    let integer: U32Deserializer<Error> = U32Deserializer::new(7);
    assert_eq!(
        Signature::deserialize(integer).unwrap_err().to_string(),
        "invalid type: integer `7`, expected a valid schnorr signature"
    );

    // A byte string that is no signature is reported in the words of
    // `StarsigError::InvalidSignature`.
    let short: BytesDeserializer<'_, Error> = BytesDeserializer::new(&[0u8; 111]);
    assert_eq!(
        Signature::deserialize(short).unwrap_err().to_string(),
        "Signature verification failed"
    );
}

#[test]
fn signature_debug_is_s_then_R_in_hex() {
    let sig = Signature::sign_message(b"label", b"message", test_key(0x96));

    let expected = format!(
        "Signature({}{})",
        hex::encode(sig.s.as_bytes()),
        hex::encode(sig.R.as_bytes())
    );
    assert_eq!(format!("{:?}", sig), expected);
    assert_eq!(expected.len(), "Signature()".len() + 2 * 112);
}

// ------------------------------------------------------------------------
// Transcript protocol
// ------------------------------------------------------------------------

/// Reads 16 bytes off a transcript, to compare the states of two of them.
fn fingerprint(mut t: Transcript) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    t.challenge_bytes(b"fingerprint", &mut bytes);
    bytes
}

#[test]
fn challenge_scalar_is_112_bytes_reduced() {
    let mut t1 = Transcript::new(b"challenge");
    let mut t2 = t1.clone();

    let c = t1.challenge_scalar(b"c");

    let mut wide = [0u8; 112];
    t2.challenge_bytes(b"c", &mut wide);
    assert_eq!(c, Scalar::from_bytes_mod_order_wide(&wide));

    // Both transcripts moved on in the same way.
    assert_eq!(fingerprint(t1.clone()), fingerprint(t2));

    // Challenges depend on the label and on the position in the transcript.
    let mut t3 = Transcript::new(b"challenge");
    assert_ne!(t3.challenge_scalar(b"d"), c);
    assert_ne!(t1.challenge_scalar(b"c"), c);
}

#[test]
fn transcript_takes_points_and_scalars_as_56_bytes() {
    let scalar = test_key(0xa1);
    let point = (scalar * DECAF_BASEPOINT_POINT).compress();

    let mut with_trait = Transcript::new(b"inputs");
    with_trait.append_scalar(b"s", &scalar);
    with_trait.append_point(b"P", &point);

    let scalar_bytes: [u8; 56] = scalar.to_bytes();
    let point_bytes: [u8; 56] = point.to_bytes();
    let mut by_hand = Transcript::new(b"inputs");
    by_hand.append_message(b"s", &scalar_bytes);
    by_hand.append_message(b"P", &point_bytes);

    assert_eq!(fingerprint(with_trait), fingerprint(by_hand));
}

#[test]
fn domain_separator() {
    let mut with_trait = Transcript::new(b"separator");
    with_trait.starsig_domain_sep();

    let mut by_hand = Transcript::new(b"separator");
    by_hand.append_message(b"dom-sep", b"starsig v1");

    assert_eq!(fingerprint(with_trait.clone()), fingerprint(by_hand));
    assert_ne!(
        fingerprint(with_trait),
        fingerprint(Transcript::new(b"separator"))
    );
}

// ------------------------------------------------------------------------
// Errors
// ------------------------------------------------------------------------

#[test]
fn error_messages() {
    assert_eq!(
        StarsigError::InvalidSignature.to_string(),
        "Signature verification failed"
    );
    assert_eq!(
        StarsigError::InvalidBatch.to_string(),
        "Batch signature verification failed"
    );
    assert_ne!(StarsigError::InvalidSignature, StarsigError::InvalidBatch);
}
