//! Security review tests: what a verifier must turn away, through the
//! public API only.

#![allow(non_snake_case)]

use decaf448::constants::{BASEPOINT_ORDER, DECAF_BASEPOINT_POINT};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use starsig::{BatchCheckpoint, BatchVerifier, Signature, StarsigError, VerificationKey};

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn key(tag: u8) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&[tag; 112])
}

fn message(amount: u64) -> Transcript {
    let mut t = Transcript::new(b"security review");
    t.append_u64(b"amount", amount);
    t
}

/// Single and batch verification must agree on every signature.
fn accepted(sig: &Signature, t: &Transcript, X: VerificationKey) -> bool {
    let single = sig.verify(&mut t.clone(), X);
    let mut batch = BatchVerifier::new(rng(0xb0));
    sig.verify_batched(&mut t.clone(), X, &mut batch);
    match (single, batch.verify()) {
        (Ok(()), Ok(())) => true,
        (Err(StarsigError::InvalidSignature), Err(StarsigError::InvalidBatch)) => false,
        other => panic!("single and batch verification disagree: {:?}", other),
    }
}

#[test]
fn only_the_signed_message_and_key_are_accepted() {
    let x = key(1);
    let X = VerificationKey::from_secret(&x);
    let sig = Signature::sign(&mut message(100), x);
    assert!(accepted(&sig, &message(100), X));

    // Another message, another protocol label, another key.
    assert!(!accepted(&sig, &message(101), X));
    let mut relabelled = Transcript::new(b"another protocol");
    relabelled.append_u64(b"amount", 100);
    assert!(!accepted(&sig, &relabelled, X));
    assert!(!accepted(
        &sig,
        &message(100),
        VerificationKey::from_secret(&key(2))
    ));

    // The message API signs under its label and no other.
    let sig = Signature::sign_message(b"label", b"bytes", x);
    assert!(sig.verify_message(b"label", b"bytes", X).is_ok());
    assert!(sig.verify_message(b"other", b"bytes", X).is_err());
    assert!(sig.verify_message(b"label", b"byte", X).is_err());
}

#[test]
fn altered_signatures_are_rejected() {
    let x = key(3);
    let X = VerificationKey::from_secret(&x);
    let sig = Signature::sign(&mut message(7), x);
    assert!(accepted(&sig, &message(7), X));

    let R = sig.R.decompress().expect("R decodes");
    let altered = [
        Signature {
            s: sig.s + Scalar::ONE,
            R: sig.R,
        },
        Signature {
            s: -sig.s,
            R: sig.R,
        },
        Signature {
            s: sig.s,
            R: (-R).compress(),
        },
        Signature {
            s: -sig.s,
            R: (-R).compress(),
        },
        Signature {
            s: sig.s,
            R: (R + DECAF_BASEPOINT_POINT).compress(),
        },
        Signature {
            s: sig.s,
            R: CompressedDecaf([0u8; 56]),
        },
        Signature {
            s: Scalar::ZERO,
            R: CompressedDecaf([0u8; 56]),
        },
    ];
    for (i, other) in altered.iter().enumerate() {
        assert!(!accepted(other, &message(7), X), "alteration {}", i);
    }
}

#[test]
fn encodings_that_are_not_canonical_are_rejected() {
    let x = key(4);
    let X = VerificationKey::from_secret(&x);
    let sig = Signature::sign(&mut message(9), x);
    let bytes = sig.to_bytes();
    assert!(Signature::from_bytes(bytes).is_ok());

    // s + l is the same scalar written another way: the decoder refuses it.
    let mut wide = bytes;
    let mut carry = 0u16;
    for i in 0..56 {
        let digit = u16::from(bytes[56 + i]) + u16::from(BASEPOINT_ORDER[i]) + carry;
        wide[56 + i] = digit as u8;
        carry = digit >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        Signature::from_bytes(wide).err(),
        Some(StarsigError::InvalidSignature)
    );

    // Wrong lengths, including one byte either way and nothing at all.
    for len in [0usize, 1, 56, 111, 113, 224] {
        let padded = vec![0u8; len];
        assert_eq!(
            Signature::from_bytes(&padded[..]).err(),
            Some(StarsigError::InvalidSignature),
            "length {}",
            len
        );
    }

    // Bytes that are no group element, as R and as the key.
    let bad_R = Signature {
        s: sig.s,
        R: CompressedDecaf([0xff; 56]),
    };
    assert!(!accepted(&bad_R, &message(9), X));
    let bad_key = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]));
    assert!(!accepted(&sig, &message(9), bad_key));

    // A negative s coordinate: the low bit of the first byte set.
    let mut odd = sig.R.to_bytes();
    odd[0] |= 1;
    if odd != sig.R.to_bytes() {
        let negative_R = Signature {
            s: sig.s,
            R: CompressedDecaf(odd),
        };
        assert!(!accepted(&negative_R, &message(9), X));
    }
}

#[test]
fn one_bad_signature_fails_a_batch_wherever_it_is() {
    const N: usize = 6;
    let keys: Vec<Scalar> = (0..N).map(|i| key(0x10 + i as u8)).collect();
    let sigs: Vec<Signature> = (0..N)
        .map(|i| Signature::sign(&mut message(i as u64), keys[i]))
        .collect();

    for bad in 0..=N {
        let mut batch = BatchVerifier::with_capacity(rng(bad as u8), N);
        for i in 0..N {
            // The signature at `bad` is checked against the next message.
            let amount = if i == bad { i as u64 + 1000 } else { i as u64 };
            sigs[i].verify_batched(
                &mut message(amount),
                VerificationKey::from_secret(&keys[i]),
                &mut batch,
            );
        }
        let expected = if bad == N {
            Ok(())
        } else {
            Err(StarsigError::InvalidBatch)
        };
        assert_eq!(batch.verify(), expected, "bad signature at {}", bad);
    }
}

#[test]
fn a_restored_batch_is_the_batch_at_the_checkpoint() {
    let x = key(0x20);
    let X = VerificationKey::from_secret(&x);
    let good = Signature::sign(&mut message(1), x);

    // What is appended between a snapshot and a restore leaves no trace,
    // whether it was valid, invalid or undecodable.
    for before_is_good in [true, false] {
        let mut batch = BatchVerifier::new(rng(1));
        let amount = if before_is_good { 1 } else { 2 };
        good.verify_batched(&mut message(amount), X, &mut batch);

        let snapshot = batch.snapshot();
        good.verify_batched(&mut message(1), X, &mut batch);
        good.verify_batched(&mut message(3), X, &mut batch);
        let undecodable = Signature {
            s: good.s,
            R: CompressedDecaf([0xff; 56]),
        };
        undecodable.verify_batched(&mut message(1), X, &mut batch);
        batch.restore(&snapshot);

        let expected = if before_is_good {
            Ok(())
        } else {
            Err(StarsigError::InvalidBatch)
        };
        assert_eq!(batch.verify(), expected);
    }
}
