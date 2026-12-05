//! Fidelity review: batches of the sizes that the consumers of the
//! Ristretto original build.
//!
//! flamevm collects every deferred signature of a transaction in one
//! `BatchVerifier`, and its gas benchmark verifies batches of 1, 8, 64 and
//! 256 signatures. A batch of `n` signatures is one sum of `2n + 1`
//! products, and the group crate picks its method by the number of terms
//! (decaf448 changes over at another size than curve25519-dalek does). The
//! unit tests of this crate stop at 12 signatures, so they never leave the
//! method for short sums. Here a batch must tell a bad signature from good
//! ones at the consumer's sizes too, and at the sizes right around the
//! change of method.
#![allow(non_snake_case)]

use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use starsig::{BatchCheckpoint, BatchVerifier, Signature, StarsigError, VerificationKey};

/// The number of terms from which decaf448 goes from Straus's method to
/// Pippenger's. It is private to that crate; if it moves, the sizes below
/// still cover both methods, only no longer the very edge.
const CHANGE_OF_METHOD: usize = 350;

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

/// A message of its own for each signature.
fn message(i: usize) -> Transcript {
    let mut t = Transcript::new(b"fidelity batch sizes");
    t.append_u64(b"index", i as u64);
    t
}

struct Signed {
    X: VerificationKey,
    sig: Signature,
}

fn signed(n: usize) -> Vec<Signed> {
    (0..n)
        .map(|i| {
            let x = Scalar::from_bytes_mod_order_wide(&[0x33; 112]) + Scalar::from(i as u64);
            Signed {
                X: VerificationKey::from_secret(&x),
                sig: Signature::sign(&mut message(i), x),
            }
        })
        .collect()
}

/// Collects all the signatures, with `change` applied to the one at
/// position `at`, and returns the verdict of the batch.
fn verdict(
    all: &[Signed],
    at: usize,
    change: impl Fn(&mut Signature, &mut VerificationKey),
) -> Result<(), StarsigError> {
    let mut batch = BatchVerifier::with_capacity(rng(at as u8), all.len());
    for (i, signed) in all.iter().enumerate() {
        let mut sig = signed.sig;
        let mut X = signed.X;
        if i == at {
            change(&mut sig, &mut X);
        }
        sig.verify_batched(&mut message(i), X, &mut batch);
    }
    batch.verify()
}

#[test]
fn a_batch_of_any_size_tells_a_bad_signature() {
    // The last size with 2n + 1 terms below the change of method, the
    // first one at it, and the sizes of flamevm's benchmark.
    let below = (CHANGE_OF_METHOD - 1) / 2;
    let at = below + 1;
    assert!(2 * below + 1 < CHANGE_OF_METHOD && 2 * at + 1 >= CHANGE_OF_METHOD);

    for n in [1, 8, 64, below, at, 256] {
        let all = signed(n);

        assert_eq!(verdict(&all, n, |_, _| {}), Ok(()), "{} signatures", n);

        for position in [0, n / 2, n - 1] {
            // A response that is off by one.
            assert_eq!(
                verdict(&all, position, |sig, _| sig.s += Scalar::ONE),
                Err(StarsigError::InvalidBatch),
                "{} signatures, bad response at {}",
                n,
                position
            );
            // The key of another signer.
            let other = VerificationKey::from_secret(&Scalar::from(77u64));
            assert_eq!(
                verdict(&all, position, |_, X| *X = other),
                Err(StarsigError::InvalidBatch),
                "{} signatures, wrong key at {}",
                n,
                position
            );
            // A nonce commitment that is no group element.
            assert_eq!(
                verdict(&all, position, |sig, _| sig.R = CompressedDecaf([0xff; 56])),
                Err(StarsigError::InvalidBatch),
                "{} signatures, undecodable R at {}",
                n,
                position
            );
        }
    }
}

#[test]
fn a_checkpoint_holds_across_the_change_of_method() {
    // flamevm takes a snapshot when a call begins and restores it when the
    // call fails. The batch may be on one side of the change of method
    // with the failed call's statements and on the other without them.
    let kept = (CHANGE_OF_METHOD - 1) / 2 - 2;
    let dropped = 8;
    let all = signed(kept + dropped);
    assert!(2 * kept + 1 < CHANGE_OF_METHOD && 2 * (kept + dropped) + 1 >= CHANGE_OF_METHOD);

    let mut batch = BatchVerifier::new(rng(1));
    for (i, signed) in all[..kept].iter().enumerate() {
        signed
            .sig
            .verify_batched(&mut message(i), signed.X, &mut batch);
    }
    let snapshot = batch.snapshot();

    // The failed call: valid signatures and one that is not.
    for (i, signed) in all.iter().enumerate().skip(kept) {
        let mut sig = signed.sig;
        if i == kept + 3 {
            sig.s += Scalar::ONE;
        }
        sig.verify_batched(&mut message(i), signed.X, &mut batch);
    }
    batch.restore(&snapshot);
    assert_eq!(batch.verify(), Ok(()));

    // Without the restore the bad signature fails the larger batch.
    let mut batch = BatchVerifier::new(rng(1));
    for (i, signed) in all.iter().enumerate() {
        let mut sig = signed.sig;
        if i == kept + 3 {
            sig.s += Scalar::ONE;
        }
        sig.verify_batched(&mut message(i), signed.X, &mut batch);
    }
    assert_eq!(batch.verify(), Err(StarsigError::InvalidBatch));
}
