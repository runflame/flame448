use core::borrow::Borrow;
use core::iter;

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use decaf448::traits::{IsIdentity, VartimeMultiscalarMul};
use rand_core::{CryptoRng, RngCore};

use super::errors::StarsigError;

/// A collector of verification statements.
///
/// A statement is a sum of products that a valid signature makes vanish:
/// `basepoint_scalar·B + Σ dynamic_scalars[i]·dynamic_points[i] = 0`.
/// Signatures describe themselves to a collector instead of evaluating the
/// sum, so that one evaluation can serve many of them. To verify signatures
/// and nothing else, use [`BatchVerifier`]; implement the trait to fold them
/// into the verification of other proofs.
pub trait BatchVerification {
    /// Adds one statement: the scalar that multiplies the base point, and
    /// the scalars and points of the remaining terms.
    ///
    /// The terms come as iterators of any length, which is what multi-key
    /// signatures need (see Musig). The caller must supply as many scalars
    /// as points. A collector may hand the iterators straight to a
    /// multiscalar multiplication, which panics unless both report the same
    /// exact length through `size_hint`. A collector that stores the terms
    /// of many statements may not notice the mismatch of one of them at
    /// all (see [`BatchVerifier::verify`]). A point that failed to decode
    /// is passed as `None` and makes the statement false.
    fn append<I, J>(&mut self, basepoint_scalar: I::Item, dynamic_scalars: I, dynamic_points: J)
    where
        I: IntoIterator<Item = Scalar>,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<DecafPoint>>;
}

/// An opaque record of how much a [`BatchVerifier`] had collected at some
/// moment. [`BatchCheckpoint::snapshot`] makes one and
/// [`BatchCheckpoint::restore`] goes back to it.
///
/// It lets a higher layer (a VM that rolls back a failed call frame, say)
/// discard the statements of a scope that failed: take a snapshot on the way
/// in, restore it on failure, and just drop it on success, which keeps the
/// statements.
///
/// Only the collected terms are recorded. The random number generator of
/// the verifier is not rewound, so the factors drawn between a snapshot and
/// a restore are spent. That costs nothing: every statement that remains
/// still carries the factor that was drawn for it.
///
/// A snapshot does not hold the statements, only how many terms there were
/// and what the base point scalar was. So it is good for the verifier it
/// was taken from, and only while that verifier still holds everything it
/// held at the time: restoring an older snapshot voids every snapshot taken
/// after it. Scopes that nest, with the snapshot of the innermost scope
/// restored first, satisfy this by construction. A snapshot may be restored
/// any number of times as long as it is not void.
#[derive(Clone)]
pub struct BatchSnapshot {
    basepoint_scalar: Scalar,
    dyn_len: usize,
}

/// Checkpoint and rollback for collectors that accumulate statements.
///
/// It is a trait of its own, apart from [`BatchVerification`], because a
/// collector that decides each statement on the spot has no state worth
/// saving and should not have to pretend.
pub trait BatchCheckpoint {
    /// Records the current state, for a later [`Self::restore`].
    fn snapshot(&self) -> BatchSnapshot;
    /// Returns to the state recorded in `snap`, dropping every statement
    /// appended since.
    ///
    /// The snapshot must come from this collector, and no snapshot older
    /// than it may have been restored in the meantime: snapshots are
    /// restored from the newest to the oldest. A snapshot that was voided
    /// that way is not detected. Restoring it does not bring back the
    /// statements it recorded: the batch keeps the terms it has and takes
    /// the recorded base point scalar, which belongs to statements that are
    /// gone. The verdict of such a batch means nothing.
    fn restore(&mut self, snap: &BatchSnapshot);
}

/// A collector that checks a single statement on the spot. It is what
/// verifies one signature through the batching interface.
pub struct SingleVerifier {
    // The verdict on the statements appended so far, `None` while there
    // are none.
    result: Option<Result<(), StarsigError>>,
}

impl SingleVerifier {
    /// Runs `closure` with a fresh verifier and returns the verdict on the
    /// statement the closure appended.
    ///
    /// The verifier is meant for exactly one statement. If the closure
    /// appends nothing the result is an error. If it appends several, each
    /// is checked by itself as it comes, and the result is an error unless
    /// every one of them holds: a statement that holds does not make up
    /// for one that does not, whichever comes first.
    pub fn verify<F>(closure: F) -> Result<(), StarsigError>
    where
        F: FnOnce(&mut Self),
    {
        let mut verifier = Self { result: None };
        closure(&mut verifier);
        verifier
            .result
            .unwrap_or(Err(StarsigError::InvalidSignature))
    }
}

impl BatchVerification for SingleVerifier {
    fn append<I, J>(&mut self, basepoint_scalar: I::Item, dynamic_scalars: I, dynamic_points: J)
    where
        I: IntoIterator<Item = Scalar>,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<DecafPoint>>,
    {
        let verdict = DecafPoint::optional_multiscalar_mul(
            iter::once(basepoint_scalar).chain(dynamic_scalars),
            iter::once(Some(DECAF_BASEPOINT_POINT)).chain(dynamic_points),
        )
        .ok_or(StarsigError::InvalidSignature)
        .and_then(|result| {
            if result.is_identity() {
                Ok(())
            } else {
                Err(StarsigError::InvalidSignature)
            }
        });

        // A failure stays: no later statement overwrites it.
        self.result = Some(self.result.take().unwrap_or(Ok(())).and(verdict));
    }
}

/// A collector that accumulates statements and checks them all at once, for
/// use with [`Signature::verify_batched`](crate::Signature::verify_batched).
///
/// Each statement is multiplied by a random factor of its own, and the
/// verifier checks that the sum of the scaled statements vanishes. The
/// multiples of the base point are merged into one term; every other term is
/// kept, so `n` plain signatures cost one multiscalar multiplication of
/// `2n + 1` terms.
///
/// The factors are drawn from the generator the verifier is made with, 112
/// bytes for each statement, and the verdict is only as good as they are
/// secret. The generator must be seeded with entropy that whoever supplies
/// the signatures can neither know nor influence: a system generator such
/// as `rand::thread_rng()`, never a fixed seed, and never a seed derived
/// from the contents of the batch alone. Somebody who knows the factors
/// beforehand can prepare invalid statements whose errors cancel in the
/// sum, and the batch accepts them.
pub struct BatchVerifier<R: RngCore + CryptoRng> {
    rng: R,
    basepoint_scalar: Scalar,
    dyn_weights: Vec<Scalar>,
    dyn_points: Vec<Option<DecafPoint>>,
}

impl<R: RngCore + CryptoRng> BatchVerifier<R> {
    /// Makes an empty batch. The `rng` supplies the random factors, which
    /// must be unpredictable to whoever supplies the statements: see the
    /// requirements on the generator in the documentation of the type.
    pub fn new(rng: R) -> Self {
        Self::with_capacity(rng, 0)
    }

    /// Makes an empty batch with room for `capacity` plain Schnorr
    /// signatures, each of which takes two terms. The `rng` is as for
    /// [`new`](BatchVerifier::new).
    pub fn with_capacity(rng: R, capacity: usize) -> Self {
        Self {
            rng,
            basepoint_scalar: Scalar::ZERO,
            dyn_weights: Vec::with_capacity(capacity * 2),
            dyn_points: Vec::with_capacity(capacity * 2),
        }
    }

    /// Checks everything collected and returns the verdict. An empty batch
    /// is valid.
    ///
    /// # Panics
    ///
    /// Panics if the total number of dynamic scalars appended differs from
    /// the total number of dynamic points. Only the totals are compared: a
    /// mismatch inside one statement that another statement evens out is
    /// not detected, and the scalars are then paired with points they were
    /// not meant for, which makes the verdict meaningless. Every caller of
    /// [`append`](BatchVerification::append) must pass as many scalars as
    /// points.
    pub fn verify(self) -> Result<(), StarsigError> {
        let result = DecafPoint::optional_multiscalar_mul(
            iter::once(self.basepoint_scalar).chain(self.dyn_weights),
            iter::once(Some(DECAF_BASEPOINT_POINT)).chain(self.dyn_points),
        )
        .ok_or(StarsigError::InvalidBatch)?;
        if result.is_identity() {
            Ok(())
        } else {
            Err(StarsigError::InvalidBatch)
        }
    }
}

impl<R: RngCore + CryptoRng> BatchCheckpoint for BatchVerifier<R> {
    fn snapshot(&self) -> BatchSnapshot {
        // `append` extends both vectors by the terms of one statement, so
        // a single length describes them.
        debug_assert_eq!(self.dyn_weights.len(), self.dyn_points.len());
        BatchSnapshot {
            basepoint_scalar: self.basepoint_scalar,
            dyn_len: self.dyn_weights.len(),
        }
    }

    fn restore(&mut self, snap: &BatchSnapshot) {
        self.basepoint_scalar = snap.basepoint_scalar;
        self.dyn_weights.truncate(snap.dyn_len);
        self.dyn_points.truncate(snap.dyn_len);
    }
}

impl<R: RngCore + CryptoRng> BatchVerification for BatchVerifier<R> {
    fn append<I, J>(&mut self, basepoint_scalar: I::Item, dynamic_scalars: I, dynamic_points: J)
    where
        I: IntoIterator<Item = Scalar>,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<DecafPoint>>,
    {
        // One random factor for the whole statement. Statements that do not
        // hold can then cancel each other only by guessing the factors,
        // which has a probability of about 2^-446, so the sum vanishes only
        // if every statement does.
        let r = Scalar::random(&mut self.rng);
        self.basepoint_scalar += r * basepoint_scalar.borrow();
        self.dyn_weights
            .extend(dynamic_scalars.into_iter().map(|f| r * f.borrow()));
        self.dyn_points.extend(dynamic_points);
    }
}
