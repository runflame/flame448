//! Security review tests, third round: a party that chooses its key with
//! the keys of the others in view, through the public API only.
//!
//! Key aggregation gives every key a factor, and what keeps one party from
//! taking over the aggregated key is that every factor depends on every key
//! of the list. A factor that depended on less, on the position alone or on
//! the key it multiplies, would give aggregated keys that still differ
//! from list to list and from order to order, which is all the other tests
//! look at, and would lose to the attack below.

#![allow(non_snake_case)]

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use musig::{Multikey, MusigContext, Signature, StarsigTranscriptProtocol, VerificationKey};

fn key(tag: u8) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&[tag; 112])
}

fn point(key: &VerificationKey) -> DecafPoint {
    key.as_point().decompress().expect("a key that decodes")
}

/// The factors the crate gives to the keys of a list. A challenge of a
/// multikey is `c·a_i`, with `c` read from the transcript it is given, so
/// dividing by `c` leaves the factor.
fn factors(keys: &[VerificationKey]) -> Vec<Scalar> {
    let multikey = Multikey::new(keys.to_vec()).expect("keys that decode");
    let transcript = Transcript::new(b"security review: keys");
    let c = transcript.clone().challenge_scalar(b"c");
    let factors: Vec<Scalar> = (0..keys.len())
        .map(|i| multikey.challenge(i, &mut transcript.clone()) * c.invert())
        .collect();

    // They are the factors of the aggregated key.
    let aggregated: DecafPoint = keys.iter().zip(&factors).map(|(X, a)| point(X) * a).sum();
    assert_eq!(multikey.aggregated_key(), VerificationKey::from(aggregated));
    factors
}

#[test]
fn every_factor_moves_with_every_key_of_the_list() {
    let keys: Vec<VerificationKey> = (1..=3)
        .map(|tag| VerificationKey::from_secret(&key(tag)))
        .collect();
    let other = VerificationKey::from_secret(&key(9));
    let base = factors(&keys);
    assert!(base.iter().all(|a| *a != Scalar::ZERO && *a != Scalar::ONE));
    assert!(base[0] != base[1] && base[1] != base[2] && base[0] != base[2]);

    // Another key in any one place changes the factor of every place.
    for j in 0..3 {
        let mut changed = keys.clone();
        changed[j] = other;
        let moved = factors(&changed);
        for i in 0..3 {
            assert_ne!(moved[i], base[i], "key {} changed, factor {}", j, i);
        }
    }

    // So does the same list in another order, with a key more or with a
    // key less.
    for list in [
        vec![keys[1], keys[0], keys[2]],
        vec![keys[0], keys[2], keys[1]],
        vec![keys[0], keys[1], keys[2], other],
        vec![keys[0], keys[1]],
    ] {
        let moved = factors(&list);
        for i in 0..list.len().min(3) {
            assert_ne!(moved[i], base[i], "list {:?}, factor {}", list, i);
        }
    }

    // One key in every place still gets a factor for each place.
    let same = factors(&[keys[0], keys[0], keys[0]]);
    assert!(same[0] != same[1] && same[1] != same[2] && same[0] != same[2]);
}

/// The party in `place` wants the aggregated key to be `Y`, whose signing
/// key it holds. It guesses its key, looks up the factors of the list with
/// that guess, and solves for the key that those factors would turn into
/// `Y`. If the factors stayed put when the key is exchanged for the
/// solution, the party would own the aggregated key. It tries again with
/// each solution as the next guess.
fn check_takeover(place: usize) {
    let honest = VerificationKey::from_secret(&key(1));
    let y = key(2);
    let Y = VerificationKey::from_secret(&y);
    let transcript = Transcript::new(b"security review: keys");
    let signature = Signature::sign(&mut transcript.clone(), y);
    assert!(signature.verify(&mut transcript.clone(), Y).is_ok());

    let list = |rogue: VerificationKey| {
        let mut keys = vec![honest];
        keys.insert(place, rogue);
        keys
    };

    let mut guess = Y;
    for attempt in 0..8 {
        let guessed = factors(&list(guess));
        let (a_rogue, a_honest) = (guessed[place], guessed[1 - place]);
        let rogue =
            VerificationKey::from((point(&Y) - point(&honest) * a_honest) * a_rogue.invert());

        // With the factors of the guess, the list aggregates to Y.
        assert_eq!(
            point(&honest) * a_honest + point(&rogue) * a_rogue,
            point(&Y)
        );

        // With its own factors it does not, and a signature by y alone is
        // not a signature of the two.
        let actual = factors(&list(rogue));
        assert_ne!(actual[0], guessed[0], "attempt {}", attempt);
        assert_ne!(actual[1], guessed[1], "attempt {}", attempt);
        let aggregated = Multikey::new(list(rogue)).unwrap().aggregated_key();
        assert_ne!(aggregated, Y, "attempt {}", attempt);
        assert!(
            signature
                .verify(&mut transcript.clone(), aggregated)
                .is_err(),
            "attempt {}",
            attempt
        );

        guess = rogue;
    }
}

#[test]
fn key_solved_for_the_factors_does_not_take_over_the_aggregated_key() {
    // The rogue party last in the list, and first.
    check_takeover(1);
    check_takeover(0);

    // The plain version of the attack, against a sum without factors.
    let honest = VerificationKey::from_secret(&key(1));
    let Y = DECAF_BASEPOINT_POINT * key(2);
    let rogue = VerificationKey::from(Y - point(&honest));
    let aggregated = Multikey::new(vec![honest, rogue]).unwrap().aggregated_key();
    assert_ne!(aggregated, VerificationKey::from(Y));
}
