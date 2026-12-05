//! Fidelity review: multi-message signatures with as many keys as a
//! consumer of the Ristretto original may give them.
//!
//! flamevm signs one `(key, contract ID)` pair for every `signtx` of a
//! transaction, and nothing in this crate limits their number. A signature
//! for `n` pairs is verified as one sum of `n + 2` products, and the group
//! crate picks its method by the number of terms (decaf448 changes over at
//! another size than curve25519-dalek does). The unit tests of this crate
//! stay with a handful of keys, on the near side of that change. Here the
//! verification must hold, and must still notice a single changed pair, on
//! both sides of it.
#![allow(non_snake_case)]

use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use musig::{BatchVerifier, Multisignature, Signature, StarsigError, VerificationKey};

/// The number of terms from which decaf448 goes from Straus's method to
/// Pippenger's. It is private to that crate; if it moves, the sizes below
/// still cover both methods, only no longer the very edge.
const CHANGE_OF_METHOD: usize = 350;

fn signtx(txid: u8) -> Transcript {
    let mut t = Transcript::new(b"flamevm.signtx");
    t.append_message(b"txid", &[txid; 32]);
    t
}

fn contract_id(i: usize) -> [u8; 32] {
    let mut id = [0xc0; 32];
    id[..8].copy_from_slice(&(i as u64).to_le_bytes());
    id
}

#[test]
fn a_signature_for_many_pairs_covers_each_of_them() {
    // n pairs make n + 2 terms: the base point, R and the keys.
    let below = CHANGE_OF_METHOD - 3;
    let at = CHANGE_OF_METHOD - 2;

    for n in [64, below, at, 400] {
        let privkeys: Vec<Scalar> = (0..n)
            .map(|i| Scalar::from_bytes_mod_order_wide(&[0x44; 112]) + Scalar::from(i as u64))
            .collect();
        let pairs: Vec<(VerificationKey, [u8; 32])> = privkeys
            .iter()
            .enumerate()
            .map(|(i, x)| (VerificationKey::from_secret(x), contract_id(i)))
            .collect();

        let signature = Signature::sign_multi(&privkeys, pairs.clone(), &mut signtx(1))
            .expect("one signing key for each pair");

        assert_eq!(
            signature.verify_multi(&mut signtx(1), pairs.clone()),
            Ok(()),
            "{} pairs",
            n
        );

        // Another transaction.
        assert_eq!(
            signature.verify_multi(&mut signtx(2), pairs.clone()),
            Err(StarsigError::InvalidSignature),
            "{} pairs, another message",
            n
        );

        for position in [0, n / 2, n - 1] {
            // Another contract in one place.
            let mut changed = pairs.clone();
            changed[position].1[31] ^= 1;
            assert_eq!(
                signature.verify_multi(&mut signtx(1), changed),
                Err(StarsigError::InvalidSignature),
                "{} pairs, message {} changed",
                n,
                position
            );

            // Another key in one place.
            let mut changed = pairs.clone();
            changed[position].0 = VerificationKey::from_secret(&Scalar::from(5u64));
            assert_eq!(
                signature.verify_multi(&mut signtx(1), changed),
                Err(StarsigError::InvalidSignature),
                "{} pairs, key {} changed",
                n,
                position
            );
        }

        // Two neighbours exchanged.
        let mut changed = pairs.clone();
        changed.swap(n / 2, n / 2 + 1);
        assert_eq!(
            signature.verify_multi(&mut signtx(1), changed),
            Err(StarsigError::InvalidSignature),
            "{} pairs, two exchanged",
            n
        );

        // In a batch next to an ordinary signature, as flamevm has it.
        let plain = Signature::sign(&mut signtx(3), privkeys[0]);
        let mut batch = BatchVerifier::new(ChaCha20Rng::from_seed([n as u8; 32]));
        plain.verify_batched(&mut signtx(3), pairs[0].0, &mut batch);
        signature.verify_multi_batched(&mut signtx(1), pairs.clone(), &mut batch);
        assert_eq!(batch.verify(), Ok(()), "{} pairs, batched", n);

        let mut changed = pairs.clone();
        changed[n - 1].1[0] ^= 1;
        let mut batch = BatchVerifier::new(ChaCha20Rng::from_seed([n as u8; 32]));
        plain.verify_batched(&mut signtx(3), pairs[0].0, &mut batch);
        signature.verify_multi_batched(&mut signtx(1), changed, &mut batch);
        assert_eq!(
            batch.verify(),
            Err(StarsigError::InvalidBatch),
            "{} pairs, batched, last message changed",
            n
        );
    }
}
