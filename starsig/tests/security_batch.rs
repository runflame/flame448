//! Security review tests, second round: batches of the sizes and shapes
//! that whoever supplies the signatures gets to choose, through the public
//! API only.
//!
//! The group crate computes small and large sums of products by different
//! methods (it changes method at a few hundred terms), and a verifier of
//! many signatures is on the large side. `fidelity_batch_sizes.rs` has one
//! bad signature among good ones on both sides. Here the batches are the
//! ones an adversary would build: errors that add up to nothing, and the
//! points that could upset a sum, which are repeated ones, opposite ones,
//! the identity and the base point itself. The last tests are about the
//! random factors of the verifier.

#![allow(non_snake_case)]

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::Identity;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use starsig::{
    BatchCheckpoint, BatchVerification, BatchVerifier, Signature, StarsigError, TranscriptProtocol,
    VerificationKey,
};

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn key(tag: u16) -> Scalar {
    let mut wide = [0x5au8; 112];
    wide[..2].copy_from_slice(&tag.to_le_bytes());
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn message(index: usize) -> Transcript {
    let mut t = Transcript::new(b"security review, batches");
    t.append_u64(b"index", index as u64);
    t
}

/// The challenge of a signature, computed as the specification says.
fn challenge(t: &Transcript, X: &VerificationKey, R: &CompressedDecaf) -> Scalar {
    let mut t = t.clone();
    t.starsig_domain_sep();
    t.append_point(b"X", X.as_point());
    t.append_point(b"R", R);
    t.challenge_scalar(b"c")
}

/// One signature with what it is verified against.
#[derive(Clone)]
struct Signed {
    t: Transcript,
    X: VerificationKey,
    sig: Signature,
}

impl Signed {
    fn new(index: usize, x: Scalar) -> Self {
        let t = message(index);
        let sig = Signature::sign(&mut t.clone(), x);
        Signed {
            t,
            X: VerificationKey::from_secret(&x),
            sig,
        }
    }

    /// A signature with the nonce `r` chosen by the caller.
    fn with_nonce(index: usize, x: Scalar, X: VerificationKey, r: Scalar) -> Self {
        let t = message(index);
        let R = (DECAF_BASEPOINT_POINT * r).compress();
        let s = r + challenge(&t, &X, &R) * x;
        Signed {
            t,
            X,
            sig: Signature { s, R },
        }
    }

    fn append(&self, batch: &mut impl BatchVerification) {
        self.sig.verify_batched(&mut self.t.clone(), self.X, batch);
    }

    fn verify(&self) -> Result<(), StarsigError> {
        self.sig.verify(&mut self.t.clone(), self.X)
    }
}

fn verify_batch(items: &[Signed], seed: u8) -> Result<(), StarsigError> {
    let mut batch = BatchVerifier::with_capacity(rng(seed), items.len());
    for item in items {
        item.append(&mut batch);
    }
    batch.verify()
}

/// Batches of `n` signatures have `2n + 1` terms. These sizes lie on both
/// sides of the size at which decaf448 changes its method (350 terms when
/// this was written), next to it and well away from it.
const SIZES: [usize; 4] = [60, 174, 175, 200];

#[test]
fn errors_that_add_up_to_nothing_fail_a_batch_of_any_size() {
    let largest = *SIZES.iter().max().unwrap();
    let all: Vec<Signed> = (0..largest)
        .map(|i| Signed::new(i, key(0x100 + i as u16)))
        .collect();

    // Errors in the responses of two and of three signatures whose plain
    // sum is zero: without the factors of the verifier they would cancel.
    let pair = [Scalar::from(77u64), -Scalar::from(77u64)];
    let triple = [key(0x301), key(0x302), -(key(0x301) + key(0x302))];

    for n in SIZES {
        for errors in [&pair[..], &triple[..]] {
            assert_eq!(errors.iter().sum::<Scalar>(), Scalar::ZERO);

            // Next to each other at the front, and spread over the batch.
            let front: Vec<usize> = (0..errors.len()).collect();
            let spread: Vec<usize> = (0..errors.len())
                .map(|k| k * (n - 1) / (errors.len() - 1))
                .collect();
            for positions in [front, spread] {
                let mut items = all[..n].to_vec();
                for (position, error) in positions.iter().zip(errors) {
                    items[*position].sig.s += error;
                }
                for seed in 0..4 {
                    assert_eq!(
                        verify_batch(&items, seed),
                        Err(StarsigError::InvalidBatch),
                        "{} signatures, errors at {:?}, seed {}",
                        n,
                        positions,
                        seed
                    );
                }
            }
        }
    }
}

/// Valid signatures chosen for the points they put into the sum.
fn structured_signatures() -> Vec<Signed> {
    let x = key(0x400);
    let X = VerificationKey::from_secret(&x);
    let mut items = Vec::new();

    // One signature, as often as the caller likes: the same R and X.
    let repeated = Signed::new(0, x);
    items.extend([repeated.clone(), repeated.clone(), repeated]);

    // One key on several messages, and the opposite key: X and -X.
    items.push(Signed::new(1, x));
    items.push(Signed::new(2, x));
    items.push(Signed::new(1, -x));
    items.push(Signed::new(2, -x));

    // Opposite nonces: R and -R, under one key.
    let r = key(0x401);
    items.push(Signed::with_nonce(3, x, X, r));
    items.push(Signed::with_nonce(4, x, X, -r));

    // The nonce zero: R is the identity.
    items.push(Signed::with_nonce(5, x, X, Scalar::ZERO));

    // The key of zero: X is the identity, and anyone can sign for it.
    let identity_key = VerificationKey::default();
    assert_eq!(
        identity_key.as_point().decompress(),
        Some(DecafPoint::identity())
    );
    items.push(Signed::with_nonce(6, Scalar::ZERO, identity_key, r));
    items.push(Signed::with_nonce(
        7,
        Scalar::ZERO,
        identity_key,
        Scalar::ZERO,
    ));

    // The key one and the nonce one: X and R are the base point, which the
    // verifier has a term of its own for.
    let one = Scalar::ONE;
    let base_key = VerificationKey::from_secret(&one);
    items.push(Signed::with_nonce(8, one, base_key, one));
    items.push(Signed::with_nonce(
        9,
        -one,
        (-DECAF_BASEPOINT_POINT).into(),
        -one,
    ));

    // R equal to the key, and to the opposite of it.
    items.push(Signed::with_nonce(10, x, X, x));
    items.push(Signed::with_nonce(11, x, X, -x));

    items
}

#[test]
fn signatures_with_related_points_are_decided_correctly() {
    let structured = structured_signatures();
    for (i, item) in structured.iter().enumerate() {
        assert_eq!(item.verify(), Ok(()), "structured signature {}", i);
    }

    // As they are, which is a small sum, and repeated until the sum is a
    // large one.
    let repeated: Vec<Signed> = structured
        .iter()
        .cycle()
        .take(structured.len() * 12)
        .cloned()
        .collect();
    assert!(2 * repeated.len() + 1 > 350);

    for items in [&structured, &repeated] {
        let n = items.len();
        for seed in 0..4 {
            assert_eq!(verify_batch(items, seed), Ok(()), "{} signatures", n);
        }

        // Each of the structured signatures spoiled in turn, in its first
        // and in its last appearance.
        for i in 0..structured.len() {
            for position in [i, n - structured.len() + i] {
                let mut items = items.to_vec();
                items[position].sig.s += Scalar::ONE;
                assert_eq!(
                    verify_batch(&items, 5),
                    Err(StarsigError::InvalidBatch),
                    "{} signatures, bad at {}",
                    n,
                    position
                );
            }
        }
    }
}

#[test]
fn statements_with_zero_scalars_and_identity_points() {
    let P = DECAF_BASEPOINT_POINT * key(0x500);
    let k = key(0x501);

    // Statements that hold: nothing at all, zero times anything, anything
    // times the identity, and k·B - k·B written in several ways.
    fn append_true(batch: &mut impl BatchVerification, P: DecafPoint, k: Scalar) {
        let identity = DecafPoint::identity();
        let B = DECAF_BASEPOINT_POINT;
        batch.append(Scalar::ZERO, Vec::new(), Vec::new());
        batch.append(Scalar::ZERO, vec![Scalar::ZERO], vec![Some(P)]);
        batch.append(Scalar::ZERO, vec![k], vec![Some(identity)]);
        batch.append(Scalar::ZERO, vec![k, -k], vec![Some(P), Some(P)]);
        batch.append(Scalar::ZERO, vec![k, k], vec![Some(P), Some(-P)]);
        batch.append(k, vec![-k], vec![Some(B)]);
        batch.append(k, vec![k], vec![Some(-B)]);
        batch.append(-k, vec![Scalar::ONE], vec![Some(B * k)]);
    }

    for rounds in [1, 45] {
        let mut batch = BatchVerifier::new(rng(1));
        for _ in 0..rounds {
            append_true(&mut batch, P, k);
        }
        assert_eq!(batch.verify(), Ok(()), "{} rounds", rounds);

        // One false statement among them, of each kind.
        let false_statements: [(Scalar, Vec<Scalar>, Vec<Option<DecafPoint>>); 5] = [
            (Scalar::ONE, vec![], vec![]),
            (Scalar::ZERO, vec![Scalar::ONE], vec![Some(P)]),
            (Scalar::ZERO, vec![k, k], vec![Some(P), Some(P)]),
            (k, vec![k], vec![Some(DECAF_BASEPOINT_POINT)]),
            // A point that did not decode fails its statement even with a
            // zero scalar in front of it.
            (Scalar::ZERO, vec![Scalar::ZERO], vec![None]),
        ];
        for (i, (a, scalars, points)) in false_statements.into_iter().enumerate() {
            let mut batch = BatchVerifier::new(rng(2));
            for round in 0..rounds {
                if round == rounds / 2 {
                    batch.append(a, scalars.clone(), points.clone());
                }
                append_true(&mut batch, P, k);
            }
            assert_eq!(
                batch.verify(),
                Err(StarsigError::InvalidBatch),
                "{} rounds, false statement {}",
                rounds,
                i
            );
        }
    }
}

/// A generator that counts the bytes it hands out.
struct Counting {
    inner: ChaCha20Rng,
    bytes: usize,
}

impl rand_core::TryRng for Counting {
    type Error = rand_core::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.bytes += 4;
        Ok(self.inner.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.bytes += 8;
        Ok(self.inner.next_u64())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.bytes += dest.len();
        self.inner.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Counting {}

#[test]
fn every_statement_gets_a_factor_of_its_own() {
    let items: Vec<Signed> = (0..4)
        .map(|i| Signed::new(i, key(0x700 + i as u16)))
        .collect();
    let mut counting = Counting {
        inner: rng(5),
        bytes: 0,
    };

    // The specification gives each statement 112 bytes of the generator.
    // Nothing else draws from it: not a snapshot, a restore or the final
    // check, and a statement that is dropped does not give its factor back.
    let mut batch = BatchVerifier::new(&mut counting);
    items[0].append(&mut batch);
    items[1].append(&mut batch);
    let snapshot = batch.snapshot();
    items[2].append(&mut batch);
    batch.restore(&snapshot);
    items[3].append(&mut batch);
    batch.append(Scalar::ZERO, Vec::new(), Vec::new());
    assert_eq!(batch.verify(), Ok(()));
    assert_eq!(counting.bytes, 5 * 112);
}

#[test]
fn factors_known_beforehand_would_let_errors_cancel() {
    // Why the generator of a verifier must be unpredictable to whoever
    // supplies the signatures: with factors z_1 and z_2 known, errors d_1
    // and d_2 with z_1·d_1 + z_2·d_2 = 0 go through. The factors are the
    // ones the specification describes, 112 bytes each, reduced.
    let a = Signed::new(0, key(0x800));
    let b = Signed::new(1, key(0x801));

    let mut foreseen = rng(6);
    let z_1 = Scalar::random(&mut foreseen);
    let z_2 = Scalar::random(&mut foreseen);
    let d_1 = key(0x802);
    let d_2 = -(z_1 * d_1 * z_2.invert());

    let mut forged_a = a.clone();
    forged_a.sig.s += d_1;
    let mut forged_b = b.clone();
    forged_b.sig.s += d_2;
    assert_eq!(forged_a.verify(), Err(StarsigError::InvalidSignature));
    assert_eq!(forged_b.verify(), Err(StarsigError::InvalidSignature));

    // The verifier whose generator was foreseen is fooled ...
    let forged = [forged_a, forged_b];
    assert_eq!(verify_batch(&forged, 6), Ok(()));

    // ... and no other one is, nor this one by the same two in the other
    // order.
    for seed in [0, 1, 2, 3, 4, 5, 7, 8] {
        assert_eq!(
            verify_batch(&forged, seed),
            Err(StarsigError::InvalidBatch),
            "seed {}",
            seed
        );
    }
    let swapped = [forged[1].clone(), forged[0].clone()];
    assert_eq!(verify_batch(&swapped, 6), Err(StarsigError::InvalidBatch));
}
