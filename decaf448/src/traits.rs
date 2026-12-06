// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/traits.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Traits shared by the point types of the crate.
//!
//! The public traits describe what protocols ask of a group element without
//! naming its representation.  There are two families of them.
//!
//! [`Identity`] and [`IsIdentity`] give a neutral element to start a sum
//! from, and a test for it:
//!
//! ```
//! use decaf448::traits::{Identity, IsIdentity};
//! use decaf448::{CompressedDecaf, DecafPoint};
//!
//! let zero = DecafPoint::identity();
//! assert!(zero.is_identity());
//!
//! // The identity is the element whose encoding is 56 zero bytes.
//! assert_eq!(zero.compress(), CompressedDecaf::identity());
//! assert!(CompressedDecaf::identity().is_identity());
//! ```
//!
//! The others are about sums of products s_1·P_1 + … + s_n·P_n, which are
//! far cheaper to compute in one go than product by product:
//!
//! * [`MultiscalarMul`] computes such a sum in constant time;
//! * [`VartimeMultiscalarMul`] computes it faster, in time that depends on
//!   the scalars and so only for public inputs;
//! * [`VartimePrecomputedMultiscalarMul`] is the variable-time computation
//!   for points that come back in many sums and are worth preparing once;
//! * [`BasepointTable`] is the constant-time special case of a single
//!   point that is multiplied by many scalars.
//!
//! # Variable time
//!
//! Every function whose running time depends on its inputs has `vartime`
//! in its name or is a method of a trait that has it, the `optional_`
//! methods included. Use `MultiscalarMul` when the inputs include secrets.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use core::borrow::Borrow;

use subtle::ConstantTimeEq;

use crate::scalar::Scalar;

// ------------------------------------------------------------------------
// Public traits
// ------------------------------------------------------------------------

/// A type with a neutral element for its addition.
pub trait Identity {
    /// Returns the identity: the element that leaves every other element
    /// unchanged when added to it.
    fn identity() -> Self;
}

/// A test for the neutral element.
pub trait IsIdentity {
    /// Tells whether this is the identity.
    ///
    /// The comparison takes time that does not depend on the element; only
    /// its outcome is a plain `bool`.
    fn is_identity(&self) -> bool;
}

/// Every type that has an identity and a constant-time equality gets the
/// test by comparing with the identity.
impl<T> IsIdentity for T
where
    T: ConstantTimeEq + Identity,
{
    fn is_identity(&self) -> bool {
        self.ct_eq(&T::identity()).into()
    }
}

/// A precomputed table of the multiples of a point, for multiplying that
/// point by many scalars.
///
/// Building a table is slow, as slow as some tens of scalar
/// multiplications, and each multiplication through it then costs a
/// fraction of a generic one.  The point is called the basepoint of the
/// table; the usual one is the generator of the group, for which the crate
/// ships a table as a constant.
pub trait BasepointTable {
    /// The type of point the table holds multiples of.
    type Point;

    /// Builds the table of the multiples of `basepoint`.
    fn create(basepoint: &Self::Point) -> Self;

    /// Returns the point the table was built for.
    fn basepoint(&self) -> Self::Point;

    /// Multiplies the basepoint by `scalar`, in constant time.
    fn mul_base(&self, scalar: &Scalar) -> Self::Point;
}

/// A sum of products of scalars and points, computed in constant time.
///
/// The types that implement this trait compute
///
/// ```text
/// Q = c_1·P_1 + c_2·P_2 + … + c_n·P_n
/// ```
///
/// with the doublings shared between the n products, which makes the sum
/// several times cheaper than n separate multiplications.
pub trait MultiscalarMul {
    /// The type of point being multiplied.
    type Point;

    /// Computes the sum of the products of the scalars c_i and the points
    /// P_i, in constant time.
    ///
    /// The two iterators are read in step, the i-th scalar with the i-th
    /// point, and it is an error to pass iterators of different lengths.
    /// Both iterators must report exact, equal size hints, as slices,
    /// vectors and maps over them do. The implementation for
    /// [`DecafPoint`](crate::DecafPoint) also checks the actual item counts
    /// before returning a sum and panics on a mismatch.
    ///
    /// Both arguments are generic over the iterator and over whether its
    /// items are values or references, so that sequences can be passed
    /// without being collected first.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "alloc")]
    /// # {
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::traits::MultiscalarMul;
    /// use decaf448::{DecafPoint, Scalar};
    ///
    /// // Three scalars ...
    /// let a = Scalar::from(87329482u64);
    /// let b = Scalar::from(37264829u64);
    /// let c = Scalar::from(98098098u64);
    ///
    /// // ... and three points.
    /// let P = DECAF_BASEPOINT_POINT;
    /// let Q = P + P;
    /// let R = P + Q;
    ///
    /// // A1 = a·P + b·Q + c·R
    /// let abc = [a, b, c];
    /// let A1 = DecafPoint::multiscalar_mul(&abc, &[P, Q, R]);
    /// // The iterators may yield values as well as references.
    /// let A2 = DecafPoint::multiscalar_mul(abc.iter(), [P, Q, R]);
    ///
    /// // A3 = (-a)·P + (-b)·Q + (-c)·R, with the scalars negated on the fly.
    /// let A3 = DecafPoint::multiscalar_mul(abc.iter().map(|x| -x), &[P, Q, R]);
    ///
    /// assert_eq!(A1, a * P + b * Q + c * R);
    /// assert_eq!(A1, A2);
    /// assert_eq!(A1, -A3);
    /// # }
    /// ```
    fn multiscalar_mul<I, J>(scalars: I, points: J) -> Self::Point
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<Self::Point>;
}

/// A sum of products of scalars and points, computed in variable time.
///
/// The result is the one [`MultiscalarMul`] gives, at a lower cost.  The
/// running time and the memory accesses depend on the scalars, so the
/// methods are for inputs that are public, as in the verification of a
/// signature or of a proof.
pub trait VartimeMultiscalarMul {
    /// The type of point being multiplied.
    type Point;

    /// Computes the sum of the products of the scalars c_i and the points
    /// P_i, where each point is given as an `Option`: returns `None` if
    /// any of the points is `None`, and the sum otherwise.  Variable time.
    ///
    /// This is the form for points that have just been decoded.  Decoding
    /// yields an `Option`, and the sum can be fed from the decoder without
    /// an intermediate vector and without a separate pass that looks for
    /// failures.
    ///
    /// The two iterators are read in step, the i-th scalar with the i-th
    /// point, and it is an error to pass iterators of different lengths.
    /// Both iterators must report exact, equal size hints, as slices,
    /// vectors and maps over them do. The implementation for
    /// [`DecafPoint`](crate::DecafPoint) also checks the actual item counts
    /// before returning a sum and panics on a mismatch.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "alloc")]
    /// # {
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::traits::VartimeMultiscalarMul;
    /// use decaf448::{CompressedDecaf, DecafPoint, Scalar};
    ///
    /// let a = Scalar::from(87329482u64);
    /// let b = Scalar::from(37264829u64);
    /// let c = Scalar::from(98098098u64);
    /// let abc = [a, b, c];
    ///
    /// let P = DECAF_BASEPOINT_POINT;
    /// let Q = P + P;
    /// let R = P + Q;
    ///
    /// // The points arrive in compressed form ...
    /// let mut compressed = [P.compress(), Q.compress(), R.compress()];
    ///
    /// // ... and are decoded as the sum reads them.
    /// let A = DecafPoint::optional_multiscalar_mul(
    ///     &abc,
    ///     compressed.iter().map(|point| point.decompress()),
    /// );
    /// assert_eq!(A, Some(a * P + b * Q + c * R));
    ///
    /// // One string that is not an encoding spoils the sum.
    /// compressed[1] = CompressedDecaf([0xff; 56]);
    /// let A = DecafPoint::optional_multiscalar_mul(
    ///     &abc,
    ///     compressed.iter().map(|point| point.decompress()),
    /// );
    /// assert_eq!(A, None);
    /// # }
    /// ```
    fn optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<Self::Point>
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<Self::Point>>;

    /// Computes the sum of the products of the scalars c_i and the points
    /// P_i, in variable time.
    ///
    /// The two iterators are read in step, the i-th scalar with the i-th
    /// point, and it is an error to pass iterators of different lengths.
    /// Both iterators must report exact, equal size hints, as slices,
    /// vectors and maps over them do. The implementation for
    /// [`DecafPoint`](crate::DecafPoint) also checks the actual item counts
    /// before returning a sum and panics on a mismatch.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "alloc")]
    /// # {
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::traits::VartimeMultiscalarMul;
    /// use decaf448::{DecafPoint, Scalar};
    ///
    /// let a = Scalar::from(87329482u64);
    /// let b = Scalar::from(37264829u64);
    /// let c = Scalar::from(98098098u64);
    /// let abc = [a, b, c];
    ///
    /// let P = DECAF_BASEPOINT_POINT;
    /// let Q = P + P;
    /// let R = P + Q;
    ///
    /// // A1 = a·P + b·Q + c·R
    /// let A1 = DecafPoint::vartime_multiscalar_mul(&abc, &[P, Q, R]);
    /// // The iterators may yield values as well as references.
    /// let A2 = DecafPoint::vartime_multiscalar_mul(abc.iter(), [P, Q, R]);
    ///
    /// assert_eq!(A1, a * P + b * Q + c * R);
    /// assert_eq!(A1, A2);
    /// # }
    /// ```
    fn vartime_multiscalar_mul<I, J>(scalars: I, points: J) -> Self::Point
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<Self::Point>,
        Self::Point: Clone,
    {
        Self::optional_multiscalar_mul(
            scalars,
            points.into_iter().map(|P| Some(P.borrow().clone())),
        )
        .expect("every point is present")
    }
}

/// A variable-time sum of products in which some of the points are known
/// ahead of time.
///
/// The points of a sum are split in two groups.  The *static* points
/// B_1, …, B_m are given once, to [`new`](Self::new), which spends time
/// and memory on tables of their multiples.  The *dynamic* points
/// A_1, …, A_n are given with each sum.  A value of the implementing type
/// then computes
///
/// ```text
/// Q = a_1·A_1 + … + a_n·A_n + b_1·B_1 + … + b_m·B_m
/// ```
///
/// for any number of choices of the scalars and of the dynamic points,
/// and a static point costs less in each sum than a dynamic one.  This is
/// the shape of the verification equation of many proof systems, whose
/// generators are fixed.
///
/// All the methods run in variable time.
pub trait VartimePrecomputedMultiscalarMul: Sized {
    /// The type of point to be multiplied.
    type Point: Clone;

    /// Prepares the static points B_j for use in sums.
    fn new<I>(static_points: I) -> Self
    where
        I: IntoIterator,
        I::Item: Borrow<Self::Point>;

    /// Computes b_1·B_1 + … + b_m·B_m for the static points B_j given to
    /// [`new`](Self::new), in variable time.
    ///
    /// # Panics
    ///
    /// There must be exactly one scalar for each static point; the
    /// function panics otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "alloc")]
    /// # {
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::decaf::VartimeDecafPrecomputation;
    /// use decaf448::traits::VartimePrecomputedMultiscalarMul;
    /// use decaf448::Scalar;
    ///
    /// let B1 = DECAF_BASEPOINT_POINT;
    /// let B2 = B1 + B1;
    /// let precomputation = VartimeDecafPrecomputation::new(&[B1, B2]);
    ///
    /// let b1 = Scalar::from(87329482u64);
    /// let b2 = Scalar::from(37264829u64);
    /// let Q = precomputation.vartime_multiscalar_mul(&[b1, b2]);
    /// assert_eq!(Q, b1 * B1 + b2 * B2);
    /// # }
    /// ```
    fn vartime_multiscalar_mul<I>(&self, static_scalars: I) -> Self::Point
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
    {
        use core::iter;

        Self::vartime_mixed_multiscalar_mul(
            self,
            static_scalars,
            iter::empty::<Scalar>(),
            iter::empty::<Self::Point>(),
        )
    }

    /// Computes a_1·A_1 + … + a_n·A_n + b_1·B_1 + … + b_m·B_m for the
    /// static points B_j given to [`new`](Self::new) and the dynamic
    /// points A_i given here, in variable time.
    ///
    /// # Panics
    ///
    /// There must be exactly one static scalar for each static point and
    /// one dynamic scalar for each dynamic point; the function panics
    /// otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "alloc")]
    /// # {
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::decaf::VartimeDecafPrecomputation;
    /// use decaf448::traits::VartimePrecomputedMultiscalarMul;
    /// use decaf448::Scalar;
    ///
    /// // The generator is known in advance ...
    /// let B = DECAF_BASEPOINT_POINT;
    /// let precomputation = VartimeDecafPrecomputation::new(&[B]);
    ///
    /// // ... and the other point arrives with the request.
    /// let A = B * Scalar::from(98098098u64);
    /// let a = Scalar::from(87329482u64);
    /// let b = Scalar::from(37264829u64);
    ///
    /// let Q = precomputation.vartime_mixed_multiscalar_mul(&[b], &[a], &[A]);
    /// assert_eq!(Q, a * A + b * B);
    /// # }
    /// ```
    fn vartime_mixed_multiscalar_mul<I, J, K>(
        &self,
        static_scalars: I,
        dynamic_scalars: J,
        dynamic_points: K,
    ) -> Self::Point
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<Scalar>,
        K: IntoIterator,
        K::Item: Borrow<Self::Point>,
    {
        Self::optional_mixed_multiscalar_mul(
            self,
            static_scalars,
            dynamic_scalars,
            dynamic_points.into_iter().map(|P| Some(P.borrow().clone())),
        )
        .expect("every point is present")
    }

    /// Computes a_1·A_1 + … + a_n·A_n + b_1·B_1 + … + b_m·B_m for the
    /// static points B_j given to [`new`](Self::new) and dynamic points
    /// A_i that are each given as an `Option`: returns `None` if any of
    /// the dynamic points is `None`, and the sum otherwise.  Variable
    /// time.
    ///
    /// As with [`VartimeMultiscalarMul::optional_multiscalar_mul`], this
    /// is the form for dynamic points that are decoded as they are read.
    ///
    /// # Panics
    ///
    /// There must be exactly one static scalar for each static point and
    /// one dynamic scalar for each dynamic point; the function panics
    /// otherwise, unless a missing point has made it return `None` first.
    fn optional_mixed_multiscalar_mul<I, J, K>(
        &self,
        static_scalars: I,
        dynamic_scalars: J,
        dynamic_points: K,
    ) -> Option<Self::Point>
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<Scalar>,
        K: IntoIterator<Item = Option<Self::Point>>;
}

// ------------------------------------------------------------------------
// Private traits
// ------------------------------------------------------------------------

/// A check that a point is one the crate is allowed to hold.
///
/// No sequence of calls to the crate can produce a point that fails it, so
/// the check has no place in the arithmetic.  It is there for tests and
/// for debugging, and it is not constant time.
#[allow(dead_code)] // for tests and debugging
pub(crate) trait ValidityCheck {
    /// Tells whether the coordinates describe a point that satisfies the
    /// invariant of its type.
    fn is_valid(&self) -> bool;
}
