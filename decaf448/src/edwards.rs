// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/edwards.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2020 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Points of the twisted Edwards curve that decaf448 is computed on.
//!
//! A decaf448 group element is a pair of points of the curve
//!
//! ```text
//! Ê :  -x² + y² = 1 + d̂·x²·y²,    d̂ = -39082,
//! ```
//!
//! and [`EdwardsPoint`] is one such point, in extended coordinates.  The
//! type is internal: [`DecafPoint`](crate::decaf::DecafPoint) wraps it and
//! is the only way in or out.  There is no encoding of an `EdwardsPoint`
//! and no way to build one from coordinates, for the reason given below.
//!
//! # The invariant
//!
//! Every `EdwardsPoint` is an affine point of Ê that lies in the subgroup
//! H of doubles, which is the image of the Jacobi quartic that decaf448
//! encodings are points of.  H has 2ℓ elements: the points of order ℓ and
//! their translates by the point (0, −1) of order two.
//!
//! The addition formulas are free of exceptions on H and only there.  On
//! the rest of the curve they can divide by zero, and the equality test of
//! the group gives wrong answers.  The invariant is kept by construction:
//! the identity and the generator are in H, decoding and the element
//! derivation function produce points of H, and H is closed under
//! everything this module computes.  `docs/decaf448-twisted.md` states the invariant, in section
//! 4, and shows why it suffices.
//!
//! # Equality
//!
//! Equality of `EdwardsPoint`s is equality of curve points.  A group
//! element has two representatives, P and P + (0, −1), and they are *not*
//! equal here.  The test that identifies them is the one on `DecafPoint`.
//!
//! # Arithmetic
//!
//! Addition, subtraction and doubling pass through the models of
//! [`curve_models`](crate::backend::serial::curve_models).  Multiplication
//! by a scalar is handed to the backend, which picks an implementation,
//! and so are the sums of products behind the traits
//! [`traits::MultiscalarMul`](crate::traits::MultiscalarMul) and
//! [`traits::VartimeMultiscalarMul`](crate::traits::VartimeMultiscalarMul):
//! this module checks their arguments and chooses the algorithm by the
//! size of the sum.
//!
//! # The generator
//!
//! `EdwardsBasepointTable` holds multiples of one point, from which a
//! product with a scalar takes additions only.  With the
//! `precomputed-tables` feature the table of the generator is a constant
//! of the crate, and [`EdwardsPoint::mul_base`] reads it.

// The coordinates of a point are written in upper case, as in the formulas.
#![allow(non_snake_case)]

#[cfg(feature = "alloc")]
use core::borrow::Borrow;
use core::fmt::Debug;
use core::ops::{Add, Neg, Sub};
use core::ops::{AddAssign, SubAssign};
use core::ops::{Mul, MulAssign};

use subtle::Choice;
use subtle::ConditionallySelectable;
use subtle::ConstantTimeEq;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::backend::serial::curve_models::AffineNielsPoint;
use crate::backend::serial::curve_models::ProjectiveNielsPoint;
use crate::backend::serial::curve_models::ProjectivePoint;
use crate::constants;
use crate::field::FieldElement;
use crate::scalar::Scalar;
#[cfg(feature = "precomputed-tables")]
use crate::traits::BasepointTable;
use crate::traits::{Identity, ValidityCheck};
#[cfg(feature = "alloc")]
use crate::traits::{MultiscalarMul, VartimeMultiscalarMul};
#[cfg(feature = "precomputed-tables")]
use crate::window::LookupTable;

// ------------------------------------------------------------------------
// Internal point representation
// ------------------------------------------------------------------------

/// A point of the twisted curve in extended coordinates (X : Y : Z : T),
/// with x = X/Z, y = Y/Z and X·Y = Z·T.
///
/// The point lies in the subgroup H described in the
/// [module documentation](self), and its coordinates are tight in the
/// sense of the field backend.
#[derive(Copy, Clone)]
pub(crate) struct EdwardsPoint {
    pub(crate) X: FieldElement,
    pub(crate) Y: FieldElement,
    pub(crate) Z: FieldElement,
    pub(crate) T: FieldElement,
}

// ------------------------------------------------------------------------
// Constructors
// ------------------------------------------------------------------------

impl Identity for EdwardsPoint {
    fn identity() -> EdwardsPoint {
        EdwardsPoint {
            X: FieldElement::ZERO,
            Y: FieldElement::ONE,
            Z: FieldElement::ONE,
            T: FieldElement::ZERO,
        }
    }
}

impl Default for EdwardsPoint {
    fn default() -> EdwardsPoint {
        EdwardsPoint::identity()
    }
}

// ------------------------------------------------------------------------
// Zeroize implementation for wiping points from memory
// ------------------------------------------------------------------------

#[cfg(feature = "zeroize")]
impl Zeroize for EdwardsPoint {
    /// Overwrites the point with the identity, so that what is left is
    /// still a point.
    fn zeroize(&mut self) {
        self.X.zeroize();
        // An ordinary assignment can be elided when the point is dropped.
        self.Y.zeroize();
        self.Z.zeroize();
        self.Y = FieldElement::ONE;
        self.Z = FieldElement::ONE;
        self.T.zeroize();
    }
}

// ------------------------------------------------------------------------
// Validity checks (for debugging, not constant time)
// ------------------------------------------------------------------------

impl ValidityCheck for EdwardsPoint {
    /// Tells whether the invariant holds: the point is on the curve, T is
    /// consistent with the other coordinates, and the point lies in H.
    fn is_valid(&self) -> bool {
        let on_curve = self.as_projective().is_valid();
        let T_is_consistent = &self.X * &self.Y == &self.Z * &self.T;

        // A point of the curve is in H exactly when x = 0 or 1 - y² is a
        // nonzero square.  1 - y² is (Z² - Y²)/Z², a square when Z² - Y² is.
        let ZZ_minus_YY = &self.Z.square() - &self.Y.square();
        let (is_nonzero_square, _) = ZZ_minus_YY.invsqrt();
        let in_subgroup = bool::from(self.X.is_zero() | is_nonzero_square);

        on_curve && T_is_consistent && in_subgroup
    }
}

// ------------------------------------------------------------------------
// Constant-time assignment
// ------------------------------------------------------------------------

impl ConditionallySelectable for EdwardsPoint {
    fn conditional_select(a: &EdwardsPoint, b: &EdwardsPoint, choice: Choice) -> EdwardsPoint {
        EdwardsPoint {
            X: FieldElement::conditional_select(&a.X, &b.X, choice),
            Y: FieldElement::conditional_select(&a.Y, &b.Y, choice),
            Z: FieldElement::conditional_select(&a.Z, &b.Z, choice),
            T: FieldElement::conditional_select(&a.T, &b.T, choice),
        }
    }
}

// ------------------------------------------------------------------------
// Equality
// ------------------------------------------------------------------------

impl ConstantTimeEq for EdwardsPoint {
    /// Tests whether two points are the same point of the curve.
    ///
    /// The two representatives of a group element are different points;
    /// see the [module documentation](self).
    fn ct_eq(&self, other: &EdwardsPoint) -> Choice {
        // X1/Z1 = X2/Z2 and Y1/Z1 = Y2/Z2 with the denominators cleared.
        // Neither Z is zero, so nothing is lost by clearing them.
        (&self.X * &other.Z).ct_eq(&(&other.X * &self.Z))
            & (&self.Y * &other.Z).ct_eq(&(&other.Y * &self.Z))
    }
}

impl PartialEq for EdwardsPoint {
    fn eq(&self, other: &EdwardsPoint) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for EdwardsPoint {}

// ------------------------------------------------------------------------
// Point conversions
// ------------------------------------------------------------------------

impl EdwardsPoint {
    /// Converts to the cached form (Y+X, Y−X, Z, 2d̂T) of a right operand.
    pub(crate) fn as_projective_niels(&self) -> ProjectiveNielsPoint {
        ProjectiveNielsPoint {
            Y_plus_X: &self.Y + &self.X,
            Y_minus_X: &self.Y - &self.X,
            Z: self.Z,
            // 2d̂ = -78164: a multiplication by a word, then a negation.
            T2d: -&self.T.mul_small(constants::MINUS_TWO_DHAT),
        }
    }

    /// Converts to projective coordinates by dropping T.  This is free.
    pub(crate) const fn as_projective(&self) -> ProjectivePoint {
        ProjectivePoint {
            X: self.X,
            Y: self.Y,
            Z: self.Z,
        }
    }

    /// Converts to the affine cached form (y+x, y−x, 2d̂xy) of a right
    /// operand, at the price of an inversion.
    pub(crate) fn as_affine_niels(&self) -> AffineNielsPoint {
        let recip = self.Z.invert();
        let x = &self.X * &recip;
        let y = &self.Y * &recip;
        let xy2d = -&(&x * &y).mul_small(constants::MINUS_TWO_DHAT);

        AffineNielsPoint {
            y_plus_x: &y + &x,
            y_minus_x: &y - &x,
            xy2d,
        }
    }
}

// ------------------------------------------------------------------------
// Doubling
// ------------------------------------------------------------------------

impl EdwardsPoint {
    /// Adds the point to itself.
    pub(crate) fn double(&self) -> EdwardsPoint {
        self.as_projective().double().as_extended()
    }

    /// Multiplies the point by 2^k, for k > 0, by doubling it k times.
    ///
    /// The intermediate doubles stay in projective coordinates; only the
    /// last one is extended.
    // Its callers are the basepoint table and the multiscalar multiplications.
    #[cfg_attr(
        not(any(feature = "alloc", feature = "precomputed-tables")),
        allow(dead_code)
    )]
    pub(crate) fn mul_by_pow_2(&self, k: u32) -> EdwardsPoint {
        debug_assert!(k > 0);

        let mut s = self.as_projective();
        for _ in 1..k {
            s = s.double().as_projective();
        }
        s.double().as_extended()
    }
}

// ------------------------------------------------------------------------
// Addition and subtraction
// ------------------------------------------------------------------------

impl Add<&EdwardsPoint> for &EdwardsPoint {
    type Output = EdwardsPoint;

    fn add(self, other: &EdwardsPoint) -> EdwardsPoint {
        (self + &other.as_projective_niels()).as_extended()
    }
}

define_add_variants!(
    LHS = EdwardsPoint,
    RHS = EdwardsPoint,
    Output = EdwardsPoint
);

impl AddAssign<&EdwardsPoint> for EdwardsPoint {
    fn add_assign(&mut self, rhs: &EdwardsPoint) {
        *self = (self as &EdwardsPoint) + rhs;
    }
}

define_add_assign_variants!(LHS = EdwardsPoint, RHS = EdwardsPoint);

impl Sub<&EdwardsPoint> for &EdwardsPoint {
    type Output = EdwardsPoint;

    fn sub(self, other: &EdwardsPoint) -> EdwardsPoint {
        (self - &other.as_projective_niels()).as_extended()
    }
}

define_sub_variants!(
    LHS = EdwardsPoint,
    RHS = EdwardsPoint,
    Output = EdwardsPoint
);

impl SubAssign<&EdwardsPoint> for EdwardsPoint {
    fn sub_assign(&mut self, rhs: &EdwardsPoint) {
        *self = (self as &EdwardsPoint) - rhs;
    }
}

define_sub_assign_variants!(LHS = EdwardsPoint, RHS = EdwardsPoint);

// ------------------------------------------------------------------------
// Negation
// ------------------------------------------------------------------------

impl Neg for &EdwardsPoint {
    type Output = EdwardsPoint;

    /// The negation of (x, y) is (−x, y).
    fn neg(self) -> EdwardsPoint {
        EdwardsPoint {
            X: -&self.X,
            Y: self.Y,
            Z: self.Z,
            T: -&self.T,
        }
    }
}

impl Neg for EdwardsPoint {
    type Output = EdwardsPoint;

    fn neg(self) -> EdwardsPoint {
        -&self
    }
}

// ------------------------------------------------------------------------
// Scalar multiplication
// ------------------------------------------------------------------------

impl Mul<&Scalar> for &EdwardsPoint {
    type Output = EdwardsPoint;

    /// Multiplies the point by a scalar, in constant time.
    fn mul(self, scalar: &Scalar) -> EdwardsPoint {
        crate::backend::variable_base_mul(self, scalar)
    }
}

impl Mul<&EdwardsPoint> for &Scalar {
    type Output = EdwardsPoint;

    /// Multiplies the point by a scalar, in constant time.
    fn mul(self, point: &EdwardsPoint) -> EdwardsPoint {
        point * self
    }
}

impl MulAssign<&Scalar> for EdwardsPoint {
    fn mul_assign(&mut self, scalar: &Scalar) {
        *self = (self as &EdwardsPoint) * scalar;
    }
}

define_mul_assign_variants!(LHS = EdwardsPoint, RHS = Scalar);

define_mul_variants!(LHS = EdwardsPoint, RHS = Scalar, Output = EdwardsPoint);
define_mul_variants!(LHS = Scalar, RHS = EdwardsPoint, Output = EdwardsPoint);

impl EdwardsPoint {
    /// Multiplies the generator
    /// [`TWISTED_BASEPOINT_POINT`](constants::TWISTED_BASEPOINT_POINT) by a
    /// scalar, in constant time.
    ///
    /// With the `precomputed-tables` feature this reads the constant table
    /// of the generator, which takes a little over a quarter of the time
    /// of the generic multiplication used without it.
    pub(crate) fn mul_base(scalar: &Scalar) -> EdwardsPoint {
        #[cfg(not(feature = "precomputed-tables"))]
        {
            scalar * constants::TWISTED_BASEPOINT_POINT
        }

        #[cfg(feature = "precomputed-tables")]
        {
            scalar * constants::TWISTED_BASEPOINT_TABLE
        }
    }
}

// ------------------------------------------------------------------------
// Multiscalar multiplication
// ------------------------------------------------------------------------

/// The number of products from which a variable-time sum goes to
/// Pippenger's method, and below which it goes to Straus's.
///
/// This is where the two running times were measured to cross on the
/// serial backend, for scalars of full length: about 13 µs for each
/// product with Straus's method, against 10 µs and a fixed 1.3 ms with
/// Pippenger's at its best digit width for this size.  The crossing is
/// flat, and a threshold anywhere between 300 and 400 costs at most a few
/// percent.  A backend with other relative costs may want another value.
#[cfg(feature = "alloc")]
const PIPPENGER_THRESHOLD: usize = 350;

/// Returns the common length of two iterators that are to be read in
/// step, as their size hints report it.
///
/// # Panics
///
/// Panics if the lengths differ, or if either hint is not exact: a length
/// that cannot be checked before the computation would let a missing
/// scalar or point pass for a shorter sum.
#[cfg(feature = "alloc")]
fn common_length<I: Iterator, J: Iterator>(scalars: &I, points: &J) -> usize {
    let (scalars_lower, scalars_upper) = scalars.size_hint();
    let (points_lower, points_upper) = points.size_hint();

    assert_eq!(
        scalars_upper,
        Some(scalars_lower),
        "the number of scalars must be known exactly"
    );
    assert_eq!(
        points_upper,
        Some(points_lower),
        "the number of points must be known exactly"
    );
    assert_eq!(
        scalars_lower, points_lower,
        "one scalar is needed for each point"
    );

    scalars_lower
}

#[cfg(feature = "alloc")]
impl MultiscalarMul for EdwardsPoint {
    type Point = EdwardsPoint;

    fn multiscalar_mul<I, J>(scalars: I, points: J) -> EdwardsPoint
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<EdwardsPoint>,
    {
        let scalars = scalars.into_iter();
        let points = points.into_iter();

        // Straus's method is the only constant-time algorithm: the size
        // is checked and plays no part in a choice.
        let _size = common_length(&scalars, &points);

        crate::backend::straus_multiscalar_mul(scalars, points)
    }
}

#[cfg(feature = "alloc")]
impl VartimeMultiscalarMul for EdwardsPoint {
    type Point = EdwardsPoint;

    fn optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<EdwardsPoint>
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<EdwardsPoint>>,
    {
        let scalars = scalars.into_iter();
        let points = points.into_iter();

        let size = common_length(&scalars, &points);

        if size < PIPPENGER_THRESHOLD {
            crate::backend::straus_optional_multiscalar_mul(scalars, points)
        } else {
            crate::backend::pippenger_optional_multiscalar_mul(scalars, points)
        }
    }
}

impl EdwardsPoint {
    /// Computes a·A + b·B in variable time, where B is the generator
    /// [`TWISTED_BASEPOINT_POINT`](constants::TWISTED_BASEPOINT_POINT).
    pub(crate) fn vartime_double_scalar_mul_basepoint(
        a: &Scalar,
        A: &EdwardsPoint,
        b: &Scalar,
    ) -> EdwardsPoint {
        crate::backend::vartime_double_base_mul(a, A, b)
    }
}

// ------------------------------------------------------------------------
// Basepoint table
// ------------------------------------------------------------------------

/// A table of multiples of a point B, for multiplying B by scalars with
/// additions alone.
///
/// The table has 56 parts.  Part i is a [`LookupTable`] of the eight
/// points 256^i·B, 2·256^i·B, …, 8·256^i·B in affine cached form: 448
/// points and 86 kB in all.  A multiplication takes 112 additions and four
/// doublings.  A point without a table costs seven additions for its eight
/// multiples, then 112 additions and 444 doublings: four before every
/// digit but the top one.
#[cfg(feature = "precomputed-tables")]
#[derive(Clone)]
pub(crate) struct EdwardsBasepointTable(pub(crate) [LookupTable<AffineNielsPoint>; 56]);

#[cfg(feature = "precomputed-tables")]
impl BasepointTable for EdwardsBasepointTable {
    type Point = EdwardsPoint;

    /// Builds the table of the multiples of `basepoint`.
    fn create(basepoint: &EdwardsPoint) -> EdwardsBasepointTable {
        let mut table = EdwardsBasepointTable([LookupTable::default(); 56]);
        let mut P = *basepoint;
        for part in table.0.iter_mut() {
            // P = 256^i·B
            *part = LookupTable::from(&P);
            P = P.mul_by_pow_2(8);
        }
        table
    }

    /// Returns the point the table was built for.
    fn basepoint(&self) -> EdwardsPoint {
        // The first entry of the first part is 1·256^0·B.  It is stored in
        // affine cached form, and adding it to the identity is the way
        // back to extended coordinates.
        (&EdwardsPoint::identity() + &self.0[0].select(1)).as_extended()
    }

    /// Multiplies the basepoint by `scalar`, in constant time.
    ///
    /// The scalar is recoded in radix 16 with signed digits,
    ///
    /// ```text
    /// a = a_0 + a_1·16 + a_2·16² + … + a_111·16^111,    -8 ≤ a_i ≤ 8,
    /// ```
    ///
    /// and the digits are split by the parity of their position:
    ///
    /// ```text
    /// a·B =       a_0·B + a_2·256·B + … + a_110·256^55·B
    ///     + 16·(  a_1·B + a_3·256·B + … + a_111·256^55·B  ).
    /// ```
    ///
    /// Each line is a sum of 56 points, one from each part of the table:
    /// part i holds the multiples of 256^i·B by every magnitude a digit can
    /// have.  The second line is summed first and multiplied by 16 with
    /// four doublings, then the first line is added to it.  This is the
    /// arrangement of the Ed25519 paper, which halves the table at the
    /// price of those four doublings.
    ///
    /// Every entry of a part is read for each digit, and the sequence of
    /// operations is the same for every scalar.
    fn mul_base(&self, scalar: &Scalar) -> EdwardsPoint {
        // A scalar is below 2^446, so 112 digits hold it and the top one
        // is at most 4.
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut a = scalar.as_radix_16();

        let tables = &self.0;
        let mut P = EdwardsPoint::identity();

        for i in (0..112).filter(|i| i % 2 == 1) {
            P = (&P + &tables[i / 2].select(a[i])).as_extended();
        }

        P = P.mul_by_pow_2(4);

        for i in (0..112).filter(|i| i % 2 == 0) {
            P = (&P + &tables[i / 2].select(a[i])).as_extended();
        }

        // The digits spell out the scalar.
        #[cfg(feature = "zeroize")]
        a.zeroize();

        P
    }
}

#[cfg(feature = "precomputed-tables")]
impl Mul<&Scalar> for &EdwardsBasepointTable {
    type Output = EdwardsPoint;

    /// Multiplies the basepoint of the table by a scalar, in constant
    /// time.
    fn mul(self, scalar: &Scalar) -> EdwardsPoint {
        self.mul_base(scalar)
    }
}

#[cfg(feature = "precomputed-tables")]
impl Mul<&EdwardsBasepointTable> for &Scalar {
    type Output = EdwardsPoint;

    /// Multiplies the basepoint of the table by a scalar, in constant
    /// time.
    fn mul(self, basepoint_table: &EdwardsBasepointTable) -> EdwardsPoint {
        basepoint_table * self
    }
}

#[cfg(feature = "precomputed-tables")]
impl Debug for EdwardsBasepointTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "EdwardsBasepointTable([")?;
        for part in self.0.iter() {
            writeln!(f, "\t{:?},", part)?;
        }
        write!(f, "])")
    }
}

// ------------------------------------------------------------------------
// Debug traits
// ------------------------------------------------------------------------

impl Debug for EdwardsPoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "EdwardsPoint{{\n\tX: {:?},\n\tY: {:?},\n\tZ: {:?},\n\tT: {:?}\n}}",
            &self.X, &self.Y, &self.Z, &self.T
        )
    }
}

// ------------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------------

#[cfg(test)]
mod test {
    use super::*;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    use crate::backend::serial::curve_models::CompletedPoint;
    use crate::decaf::DecafPoint;

    /// The point (0, −1) of order two, which the two representatives of a
    /// group element differ by.
    fn two_torsion() -> EdwardsPoint {
        EdwardsPoint {
            X: FieldElement::ZERO,
            Y: FieldElement::MINUS_ONE,
            Z: FieldElement::ONE,
            T: FieldElement::ZERO,
        }
    }

    /// A random point of H, by the element derivation function.
    fn random_point(rng: &mut StdRng) -> EdwardsPoint {
        let mut bytes = [0u8; 112];
        rng.fill_bytes(&mut bytes);
        DecafPoint::from_uniform_bytes(&bytes).0
    }

    /// A random field element that is not zero.
    fn random_nonzero(rng: &mut StdRng) -> FieldElement {
        loop {
            let mut bytes = [0u8; 56];
            rng.fill_bytes(&mut bytes);
            let x = FieldElement::from_bytes(&bytes);
            if !bool::from(x.is_zero()) {
                return x;
            }
        }
    }

    /// Points on the edges, then random ones, each also with rescaled coordinates.
    fn samples(seed: u64, random_count: usize) -> Vec<EdwardsPoint> {
        let mut rng = StdRng::seed_from_u64(seed);
        let B = constants::TWISTED_BASEPOINT_POINT;
        let mut out = vec![
            EdwardsPoint::identity(),
            two_torsion(),
            B,
            -B,
            B + two_torsion(),
            B.double(),
        ];
        for _ in 0..random_count {
            let P = random_point(&mut rng);
            out.push(P);
            out.push(rescaled(&P, &random_nonzero(&mut rng)));
        }
        out
    }

    /// The same point with every coordinate multiplied by `factor`.
    fn rescaled(P: &EdwardsPoint, factor: &FieldElement) -> EdwardsPoint {
        EdwardsPoint {
            X: &P.X * factor,
            Y: &P.Y * factor,
            Z: &P.Z * factor,
            T: &P.T * factor,
        }
    }

    /// The affine coordinates of a point.
    fn affine(P: &EdwardsPoint) -> (FieldElement, FieldElement) {
        let recip = P.Z.invert();
        (&P.X * &recip, &P.Y * &recip)
    }

    /// The sum of two points by the affine addition law of the curve, which shares nothing with
    /// the projective formulas but the field arithmetic.
    fn affine_sum(P: &EdwardsPoint, Q: &EdwardsPoint) -> (FieldElement, FieldElement) {
        let (x1, y1) = affine(P);
        let (x2, y2) = affine(Q);
        let x1y2 = &x1 * &y2;
        let y1x2 = &y1 * &x2;
        let y1y2 = &y1 * &y2;
        let x1x2 = &x1 * &x2;
        let dxxyy = &constants::DHAT * &(&x1y2 * &y1x2);
        let x_denominator = &FieldElement::ONE + &dxxyy;
        let y_denominator = &FieldElement::ONE - &dxxyy;
        assert!(!bool::from(x_denominator.is_zero()));
        assert!(!bool::from(y_denominator.is_zero()));

        (
            &(&x1y2 + &y1x2) * &x_denominator.invert(),
            &(&y1y2 + &x1x2) * &y_denominator.invert(),
        )
    }

    /// Asserts that two points have the same coordinates, which says more than that they are
    /// the same point: the comparison of points does not read T.
    fn assert_same_coordinates(P: &EdwardsPoint, Q: &EdwardsPoint) {
        assert_eq!(P.X, Q.X);
        assert_eq!(P.Y, Q.Y);
        assert_eq!(P.Z, Q.Z);
        assert_eq!(P.T, Q.T);
    }

    /// Asserts the invariant of the type, bounds included.
    fn assert_valid(P: &EdwardsPoint) {
        assert!(P.is_valid(), "{:?}", P);
        for coordinate in [&P.X, &P.Y, &P.Z, &P.T] {
            for limb in coordinate.0 {
                assert!(limb < 1 << 57, "{:?}", P);
            }
        }
    }

    #[test]
    fn samples_are_valid() {
        for P in samples(1, 20) {
            assert_valid(&P);
        }
    }

    #[test]
    fn validity_check_rejects_what_is_not_a_point_of_the_subgroup() {
        let B = constants::TWISTED_BASEPOINT_POINT;

        // Off the curve.
        let mut P = B;
        P.Y = &P.Y + &FieldElement::ONE;
        P.T = &P.X * &P.Y;
        assert!(!P.is_valid());

        // On the curve with a wrong T.
        let mut P = B;
        P.T = -&P.T;
        assert!(!P.is_valid());

        // Z = 0.
        let mut P = EdwardsPoint::identity();
        P.Z = FieldElement::ZERO;
        assert!(!P.is_valid());

        // On the curve but outside H: (1/(c·y), 1/(c·x)) for c² = DHAT.
        let (was_square, c) = FieldElement::sqrt_ratio(&constants::DHAT, &FieldElement::ONE);
        assert!(bool::from(was_square));
        let (x, y) = affine(&B);
        let outside_x = (&c * &y).invert();
        let outside_y = (&c * &x).invert();
        let outside = EdwardsPoint {
            X: outside_x,
            Y: outside_y,
            Z: FieldElement::ONE,
            T: &outside_x * &outside_y,
        };
        assert!(outside.as_projective().is_valid());
        assert!(!outside.is_valid());
    }

    #[test]
    fn identity_is_neutral() {
        let id = EdwardsPoint::identity();
        assert_eq!(EdwardsPoint::default(), id);
        assert_eq!(id.double(), id);
        assert_eq!(-id, id);
        for P in samples(2, 10) {
            assert_eq!(P + id, P);
            assert_eq!(id + P, P);
            assert_eq!(P - id, P);
            assert_eq!(id - P, -P);
        }
    }

    #[test]
    fn addition_matches_the_affine_law() {
        let points = samples(3, 6);
        for P in &points {
            for Q in &points {
                let sum = P + Q;
                assert_valid(&sum);
                assert_eq!(affine(&sum), affine_sum(P, Q));
            }
        }
    }

    #[test]
    fn addition_is_commutative_and_associative() {
        let points = samples(4, 3);
        for P in &points {
            for Q in &points {
                assert_eq!(P + Q, Q + P);
                for R in &points {
                    assert_eq!((P + Q) + R, P + (Q + R));
                }
            }
        }
    }

    #[test]
    fn subtraction_adds_the_negation() {
        let points = samples(5, 6);
        for P in &points {
            assert_valid(&-P);
            assert_eq!(P - P, EdwardsPoint::identity());
            assert_eq!(P + -P, EdwardsPoint::identity());
            assert_eq!(-(-P), *P);
            for Q in &points {
                let difference = P - Q;
                assert_valid(&difference);
                assert_eq!(difference, P + -Q);
                assert_eq!(difference + Q, *P);
            }
        }
    }

    #[test]
    fn doubling_matches_addition() {
        for P in samples(6, 20) {
            let double = P.double();
            assert_valid(&double);
            assert_eq!(double, P + P);
            assert_eq!(affine(&double), affine_sum(&P, &P));
        }
    }

    #[test]
    fn mul_by_pow_2_doubles_k_times() {
        for P in samples(7, 4) {
            let mut expected = P;
            for k in 1..=9 {
                expected = expected.double();
                let power = P.mul_by_pow_2(k);
                assert_valid(&power);
                assert_eq!(power, expected);
            }
        }
    }

    #[test]
    fn the_two_torsion_point() {
        let T2 = two_torsion();
        assert_valid(&T2);
        assert_ne!(T2, EdwardsPoint::identity());
        assert_eq!(T2.double(), EdwardsPoint::identity());
        assert_eq!(-T2, T2);

        // Adding it negates both affine coordinates.
        for P in samples(8, 10) {
            let other = EdwardsPoint {
                X: -&P.X,
                Y: -&P.Y,
                Z: P.Z,
                T: P.T,
            };
            assert_valid(&other);
            assert_eq!(P + T2, other);
            assert_ne!(other, P);
            assert_eq!(other.double(), P.double());
        }
    }

    #[test]
    fn equality_is_that_of_curve_points() {
        let mut rng = StdRng::seed_from_u64(9);
        let points = samples(9, 5);
        for (i, P) in points.iter().enumerate() {
            let scaled = rescaled(P, &random_nonzero(&mut rng));
            assert_eq!(*P, scaled);
            assert!(bool::from(P.ct_eq(&scaled)));
            for (j, Q) in points.iter().enumerate() {
                // In `samples`, a random point is followed by itself rescaled.
                let same = i == j || (i >= 6 && i / 2 == j / 2);
                assert_eq!(P == Q, same, "{} {}", i, j);
            }
        }
    }

    #[test]
    fn cached_forms_agree() {
        let points = samples(10, 5);
        for P in &points {
            for Q in &points {
                let projective = Q.as_projective_niels();
                let affine = Q.as_affine_niels();
                let sum = P + Q;
                let difference = P - Q;

                assert_eq!((P + &projective).as_extended(), sum);
                assert_eq!((P + &affine).as_extended(), sum);
                assert_eq!((P - &projective).as_extended(), difference);
                assert_eq!((P - &affine).as_extended(), difference);

                // Negated operands.
                assert_eq!((P + &-&projective).as_extended(), difference);
                assert_eq!((P + &-&affine).as_extended(), difference);
                assert_eq!((P - &-&projective).as_extended(), sum);
                assert_eq!((P - &-&affine).as_extended(), sum);
            }
        }
    }

    #[test]
    fn cached_forms_hold_what_they_say() {
        for P in samples(11, 10) {
            let (x, y) = affine(&P);
            let two_dhat_xy = &constants::TWO_DHAT * &(&x * &y);

            let affine_niels = P.as_affine_niels();
            assert_eq!(affine_niels.y_plus_x, &y + &x);
            assert_eq!(affine_niels.y_minus_x, &y - &x);
            assert_eq!(affine_niels.xy2d, two_dhat_xy);

            let niels = P.as_projective_niels();
            assert_eq!(niels.Y_plus_X, &P.Y + &P.X);
            assert_eq!(niels.Y_minus_X, &P.Y - &P.X);
            assert_eq!(niels.Z, P.Z);
            assert_eq!(niels.T2d, &constants::TWO_DHAT * &P.T);
        }
    }

    #[test]
    fn cached_identities_are_neutral() {
        assert_eq!(
            EdwardsPoint::identity().as_affine_niels(),
            AffineNielsPoint::identity()
        );
        assert_eq!(AffineNielsPoint::default(), AffineNielsPoint::identity());

        let cached = EdwardsPoint::identity().as_projective_niels();
        let identity = ProjectiveNielsPoint::identity();
        assert_eq!(cached.Y_plus_X, identity.Y_plus_X);
        assert_eq!(cached.Y_minus_X, identity.Y_minus_X);
        assert_eq!(cached.Z, identity.Z);
        assert_eq!(cached.T2d, identity.T2d);

        for P in samples(12, 5) {
            assert_eq!((&P + &ProjectiveNielsPoint::identity()).as_extended(), P);
            assert_eq!((&P - &ProjectiveNielsPoint::default()).as_extended(), P);
            assert_eq!((&P + &AffineNielsPoint::identity()).as_extended(), P);
            assert_eq!((&P - &AffineNielsPoint::identity()).as_extended(), P);
        }
    }

    #[test]
    fn conversions_between_models() {
        assert!(ProjectivePoint::identity().is_valid());
        assert_eq!(
            ProjectivePoint::identity().as_extended(),
            EdwardsPoint::identity()
        );

        for P in samples(13, 10) {
            let projective = P.as_projective();
            assert!(projective.is_valid());
            let extended = projective.as_extended();
            assert_valid(&extended);
            assert_eq!(extended, P);

            // A completed point gives the same point in both of its conversions.
            let completed: CompletedPoint = projective.double();
            let from_projective = completed.as_projective().as_extended();
            assert_valid(&from_projective);
            assert_eq!(from_projective, completed.as_extended());
        }
    }

    #[test]
    fn conditional_selection() {
        let points = samples(14, 2);
        let (P, Q) = (points[2], points[6]);
        assert_ne!(P, Q);

        // The generator has Z = 1 and the random point has not, so no coordinate of one can
        // pass for the same coordinate of the other.
        assert_ne!(P.Z, Q.Z);
        assert_ne!(P.T, Q.T);

        let selected = EdwardsPoint::conditional_select(&P, &Q, Choice::from(0));
        assert_same_coordinates(&selected, &P);
        let selected = EdwardsPoint::conditional_select(&P, &Q, Choice::from(1));
        assert_same_coordinates(&selected, &Q);

        let mut R = P;
        R.conditional_assign(&Q, Choice::from(0));
        assert_same_coordinates(&R, &P);
        R.conditional_assign(&Q, Choice::from(1));
        assert_same_coordinates(&R, &Q);

        let (mut A, mut B) = (P, Q);
        EdwardsPoint::conditional_swap(&mut A, &mut B, Choice::from(1));
        assert_same_coordinates(&A, &Q);
        assert_same_coordinates(&B, &P);

        // The cached forms, through the addition they are made for.
        let base = points[8];
        let (p, q) = (P.as_projective_niels(), Q.as_projective_niels());
        let mut r = ProjectiveNielsPoint::conditional_select(&p, &q, Choice::from(0));
        assert_eq!((&base + &r).as_extended(), base + P);
        r.conditional_assign(&q, Choice::from(1));
        assert_eq!((&base + &r).as_extended(), base + Q);
        r = ProjectiveNielsPoint::conditional_select(&p, &q, Choice::from(1));
        assert_eq!((&base + &r).as_extended(), base + Q);

        let (p, q) = (P.as_affine_niels(), Q.as_affine_niels());
        let mut r = AffineNielsPoint::conditional_select(&p, &q, Choice::from(0));
        assert_eq!(r, p);
        r.conditional_assign(&q, Choice::from(1));
        assert_eq!(r, q);
        assert_eq!(
            AffineNielsPoint::conditional_select(&p, &q, Choice::from(1)),
            q
        );
    }

    #[test]
    #[allow(clippy::op_ref)]
    fn operator_forms_agree() {
        let points = samples(15, 2);
        let (P, Q) = (points[6], points[8]);
        let s = Scalar::from(0x0123_4567_89ab_cdefu64);

        let sum = &P + &Q;
        assert_eq!(P + Q, sum);
        assert_eq!(P + &Q, sum);
        assert_eq!(&P + Q, sum);
        let mut R = P;
        R += Q;
        assert_eq!(R, sum);
        let mut R = P;
        R += &Q;
        assert_eq!(R, sum);

        let difference = &P - &Q;
        assert_eq!(P - Q, difference);
        assert_eq!(P - &Q, difference);
        assert_eq!(&P - Q, difference);
        let mut R = P;
        R -= Q;
        assert_eq!(R, difference);
        let mut R = P;
        R -= &Q;
        assert_eq!(R, difference);

        let product = &P * &s;
        assert_valid(&product);
        assert_eq!(P * s, product);
        assert_eq!(P * &s, product);
        assert_eq!(&P * s, product);
        assert_eq!(&s * &P, product);
        assert_eq!(s * P, product);
        assert_eq!(s * &P, product);
        assert_eq!(&s * P, product);
        let mut R = P;
        R *= s;
        assert_eq!(R, product);
        let mut R = P;
        R *= &s;
        assert_eq!(R, product);
    }

    #[test]
    #[cfg(feature = "zeroize")]
    fn zeroize_leaves_the_identity() {
        let mut P = constants::TWISTED_BASEPOINT_POINT;
        P.zeroize();
        assert_eq!(P.X.0, FieldElement::ZERO.0);
        assert_eq!(P.Y.0, FieldElement::ONE.0);
        assert_eq!(P.Z.0, FieldElement::ONE.0);
        assert_eq!(P.T.0, FieldElement::ZERO.0);

        let mut cached = constants::TWISTED_BASEPOINT_POINT.as_projective_niels();
        cached.zeroize();
        for entry in [cached.Y_plus_X, cached.Y_minus_X, cached.Z, cached.T2d] {
            assert_eq!(entry.0, [0u64; 8]);
        }

        let mut cached = constants::TWISTED_BASEPOINT_POINT.as_affine_niels();
        cached.zeroize();
        for entry in [cached.y_plus_x, cached.y_minus_x, cached.xy2d] {
            assert_eq!(entry.0, [0u64; 8]);
        }
    }

    #[test]
    fn debug_names_the_coordinates() {
        let text = format!("{:?}", EdwardsPoint::identity());
        for name in ["EdwardsPoint", "X:", "Y:", "Z:", "T:"] {
            assert!(text.contains(name));
        }
        let P = constants::TWISTED_BASEPOINT_POINT;
        assert!(format!("{:?}", P.as_projective()).contains("ProjectivePoint"));
        assert!(format!("{:?}", P.as_projective().double()).contains("CompletedPoint"));
        assert!(format!("{:?}", P.as_projective_niels()).contains("ProjectiveNielsPoint"));
        assert!(format!("{:?}", P.as_affine_niels()).contains("AffineNielsPoint"));
    }

    // -- Sums of products ---------------------------------------------------------------

    use crate::backend::serial::scalar_mul::test_support::{
        assert_same_element, edge_scalars, mixed_scalars,
    };
    #[cfg(feature = "alloc")]
    use crate::backend::serial::scalar_mul::test_support::{
        edge_cases, mixed_points, sum_of_products,
    };

    #[cfg(feature = "alloc")]
    #[test]
    fn multiscalar_mul_on_edge_cases() {
        let mut rng = StdRng::seed_from_u64(0xed00);
        for (scalars, points) in edge_cases(&mut rng) {
            let expected = sum_of_products(&scalars, &points);
            assert_same_element(&EdwardsPoint::multiscalar_mul(&scalars, &points), &expected);
            assert_same_element(
                &EdwardsPoint::vartime_multiscalar_mul(&scalars, &points),
                &expected,
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn vartime_multiscalar_mul_on_both_sides_of_the_pippenger_threshold() {
        let mut rng = StdRng::seed_from_u64(0xed01);
        let count = PIPPENGER_THRESHOLD + 2;
        let all_scalars = mixed_scalars(&mut rng, count);
        let all_points = mixed_points(&mut rng, count);

        // Straus's method up to the threshold, Pippenger's from there on.
        let first = PIPPENGER_THRESHOLD - 2;
        let mut expected = sum_of_products(&all_scalars[..first], &all_points[..first]);
        for size in first..=count {
            let (scalars, points) = (&all_scalars[..size], &all_points[..size]);
            assert_same_element(
                &EdwardsPoint::vartime_multiscalar_mul(scalars, points),
                &expected,
            );
            let optional =
                EdwardsPoint::optional_multiscalar_mul(scalars, points.iter().map(|P| Some(*P)));
            assert_same_element(&optional.expect("every point is present"), &expected);

            if size < count {
                expected += all_points[size] * all_scalars[size];
            }
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn multiscalar_mul_of_hundreds_of_products() {
        let mut rng = StdRng::seed_from_u64(0xed02);
        for size in [150, PIPPENGER_THRESHOLD, 600] {
            let scalars = mixed_scalars(&mut rng, size);
            let points = mixed_points(&mut rng, size);
            let expected = sum_of_products(&scalars, &points);

            assert_same_element(&EdwardsPoint::multiscalar_mul(&scalars, &points), &expected);
            assert_same_element(
                &EdwardsPoint::vartime_multiscalar_mul(&scalars, &points),
                &expected,
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn multiscalar_mul_takes_iterators_of_values_and_of_references() {
        let mut rng = StdRng::seed_from_u64(0xed03);
        let scalars = mixed_scalars(&mut rng, 5);
        let points = mixed_points(&mut rng, 5);
        let expected = sum_of_products(&scalars, &points);

        let sums = [
            EdwardsPoint::multiscalar_mul(&scalars, &points),
            EdwardsPoint::multiscalar_mul(scalars.iter(), points.iter()),
            EdwardsPoint::multiscalar_mul(scalars.clone(), points.clone()),
            EdwardsPoint::multiscalar_mul(scalars.iter().map(|s| s * Scalar::ONE), &points),
            EdwardsPoint::vartime_multiscalar_mul(&scalars, &points),
            EdwardsPoint::vartime_multiscalar_mul(scalars.iter(), points.clone()),
            EdwardsPoint::vartime_multiscalar_mul(scalars.clone(), points.iter()),
        ];
        for sum in sums {
            assert_same_element(&sum, &expected);
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn optional_multiscalar_mul_with_a_missing_point() {
        let mut rng = StdRng::seed_from_u64(0xed04);
        // One size for each algorithm behind the function.
        for size in [1, 3, PIPPENGER_THRESHOLD - 1, PIPPENGER_THRESHOLD + 1] {
            let scalars = mixed_scalars(&mut rng, size);
            let points = mixed_points(&mut rng, size);

            for missing in [0, size / 2, size - 1] {
                let with_a_gap =
                    points
                        .iter()
                        .enumerate()
                        .map(|(i, P)| if i == missing { None } else { Some(*P) });
                assert!(
                    EdwardsPoint::optional_multiscalar_mul(&scalars, with_a_gap).is_none(),
                    "size {}, point {} missing",
                    size,
                    missing
                );
            }

            let all_present = points.iter().map(|P| Some(*P));
            assert!(EdwardsPoint::optional_multiscalar_mul(&scalars, all_present).is_some());
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn empty_multiscalar_mul_is_the_identity() {
        let no_scalars: [Scalar; 0] = [];
        let no_points: [EdwardsPoint; 0] = [];
        let identity = EdwardsPoint::identity();

        assert_eq!(
            EdwardsPoint::multiscalar_mul(no_scalars, no_points),
            identity
        );
        assert_eq!(
            EdwardsPoint::vartime_multiscalar_mul(no_scalars, no_points),
            identity
        );
        assert_eq!(
            EdwardsPoint::optional_multiscalar_mul(no_scalars, no_points.map(Some)),
            Some(identity)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each point")]
    fn multiscalar_mul_panics_on_a_missing_scalar() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let _ = EdwardsPoint::multiscalar_mul([Scalar::ONE], [B, B]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each point")]
    fn multiscalar_mul_panics_on_a_missing_point() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let _ = EdwardsPoint::multiscalar_mul([Scalar::ONE, Scalar::ONE], [B]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each point")]
    fn vartime_multiscalar_mul_panics_on_a_missing_scalar() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let _ = EdwardsPoint::vartime_multiscalar_mul([Scalar::ONE], [B, B]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each point")]
    fn optional_multiscalar_mul_panics_on_a_missing_point() {
        // The lengths are compared before any point is looked at.
        let _ = EdwardsPoint::optional_multiscalar_mul([Scalar::ONE, Scalar::ONE], [None]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "the number of scalars must be known exactly")]
    fn multiscalar_mul_panics_on_scalars_of_unknown_number() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let scalars = [Scalar::ONE, Scalar::ONE];
        // A filter cannot tell how many items it will let through.
        let _ = EdwardsPoint::multiscalar_mul(scalars.iter().filter(|_| true), [B, B]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "the number of points must be known exactly")]
    fn vartime_multiscalar_mul_panics_on_points_of_unknown_number() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let points = [B, B];
        let _ = EdwardsPoint::vartime_multiscalar_mul(
            [Scalar::ONE, Scalar::ONE],
            points.iter().filter(|_| true),
        );
    }

    #[test]
    fn vartime_double_scalar_mul_basepoint_is_a_sum_of_two_products() {
        let mut rng = StdRng::seed_from_u64(0xed05);
        let B = constants::TWISTED_BASEPOINT_POINT;
        for A in samples(0xed06, 4) {
            let scalars = mixed_scalars(&mut rng, 6);
            for pair in scalars.windows(2) {
                let (a, b) = (&pair[0], &pair[1]);
                assert_same_element(
                    &EdwardsPoint::vartime_double_scalar_mul_basepoint(a, &A, b),
                    &(A * a + B * b),
                );
            }
        }
    }

    // -- Multiples of the generator -----------------------------------------------------

    #[test]
    fn mul_base_multiplies_the_generator() {
        let mut rng = StdRng::seed_from_u64(0xed07);
        let B = constants::TWISTED_BASEPOINT_POINT;
        let mut scalars = edge_scalars();
        scalars.extend(mixed_scalars(&mut rng, 60));
        for s in scalars {
            // The generator has order ℓ exactly, so the curve points agree.
            let product = EdwardsPoint::mul_base(&s);
            assert_valid(&product);
            assert_eq!(product, B * s, "{:?}", s);
        }
    }

    #[cfg(feature = "precomputed-tables")]
    mod basepoint_table {
        use super::*;

        #[test]
        fn table_of_the_generator() {
            let mut rng = StdRng::seed_from_u64(0xed08);
            let B = constants::TWISTED_BASEPOINT_POINT;
            let table = EdwardsBasepointTable::create(&B);
            assert_eq!(table.basepoint(), B);

            let mut scalars = edge_scalars();
            scalars.extend(mixed_scalars(&mut rng, 40));
            for s in scalars {
                let product = table.mul_base(&s);
                assert_valid(&product);
                assert_eq!(product, B * s, "{:?}", s);
            }
        }

        #[test]
        fn tables_of_other_points() {
            let mut rng = StdRng::seed_from_u64(0xed09);
            // The identity and the point of order two among them, and points whose
            // coordinates are not affine.
            for P in samples(0xed0a, 3) {
                let table = EdwardsBasepointTable::create(&P);
                assert_eq!(table.basepoint(), P);

                let mut scalars = edge_scalars();
                scalars.extend(mixed_scalars(&mut rng, 6));
                for s in scalars {
                    assert_same_element(&table.mul_base(&s), &(P * s));
                }
            }
        }

        #[test]
        fn every_part_holds_the_multiples_of_a_power_of_256() {
            let P = random_point(&mut StdRng::seed_from_u64(0xed0b));
            let table = EdwardsBasepointTable::create(&P);

            let mut power = P;
            for part in table.0.iter() {
                let mut multiple = EdwardsPoint::identity();
                for x in 1i8..=8 {
                    multiple += power;
                    assert_eq!(part.select(x), multiple.as_affine_niels());
                    assert_eq!(part.select(-x), (-multiple).as_affine_niels());
                }
                power = power.mul_by_pow_2(8);
            }
        }

        #[test]
        fn every_digit_position_counts() {
            // One nonzero radix-16 digit at a time, positive and negative: 16^i and
            // 8·16^i, whose digits are -8 at position i and 1 above it.
            let B = constants::TWISTED_BASEPOINT_POINT;
            let table = EdwardsBasepointTable::create(&B);
            let mut power = Scalar::ONE;
            let sixteen = Scalar::from(16u8);
            let eight = Scalar::from(8u8);
            for i in 0..111 {
                assert_eq!(power.as_radix_16()[i], 1);
                assert_eq!(table.mul_base(&power), B * power, "16^{}", i);
                let s = power * eight;
                assert_eq!(s.as_radix_16()[i], -8);
                assert_eq!(table.mul_base(&s), B * s, "8·16^{}", i);
                power *= sixteen;
            }
        }

        #[test]
        fn operators_take_the_table_on_either_side() {
            let mut rng = StdRng::seed_from_u64(0xed0c);
            let P = random_point(&mut rng);
            let table = EdwardsBasepointTable::create(&P);
            let s = mixed_scalars(&mut rng, 1)[0];

            assert_eq!(&table * &s, table.mul_base(&s));
            assert_eq!(&s * &table, table.mul_base(&s));
        }

        #[test]
        fn clone_and_debug() {
            let table = EdwardsBasepointTable::create(&constants::TWISTED_BASEPOINT_POINT);
            let copy = table.clone();
            let s = Scalar::from(0xdecafu32);
            assert_eq!(copy.mul_base(&s), table.mul_base(&s));

            let text = format!("{:?}", table);
            assert!(text.starts_with("EdwardsBasepointTable(["));
            assert_eq!(text.matches("LookupTable(").count(), 56);
            assert_eq!(text.matches("AffineNielsPoint").count(), 448);
        }
    }
}
