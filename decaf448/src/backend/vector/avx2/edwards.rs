// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/vector/avx2/edwards.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Points of the twisted curve, with their four coordinates in one vector.
//!
//! The serial backend passes a point through several coordinate systems,
//! because each operation is cheapest in another one.  Here a point has two
//! forms only:
//!
//! * [`ExtendedPoint`], the extended coordinates (X : Y : Z : T), which is
//!   what doublings and additions take and return;
//! * [`CachedPoint`], a point prepared as the right operand of additions,
//!   (Y − X, Y + X, 2Z, −2d̂T).
//!
//! A doubling is one vector of four squarings and one of four
//! multiplications, an addition two vectors of four multiplications, and
//! the preparation of a cached point one vector of multiplications by small
//! constants.  `docs/parallel-formulas.md`, which is the documentation of
//! the [`vector`](crate::backend::vector) module, derives the formulas and
//! the order of the lanes; the notes of the [`avx2`](super) module count
//! the bits.
//!
//! # What the types promise
//!
//! A vector point is made from a serial [`EdwardsPoint`], which the crate
//! obtains from validated encodings only, or by an operation of this
//! module on other vector points.  The operations are those of the curve, so the
//! invariant of the serial type carries over: every point here lies in the
//! subgroup on which the formulas have no exceptional cases, and no
//! operation needs a special case for the identity or for equal or opposite
//! operands.
//!
//! The limbs of an [`ExtendedPoint`] are always reduced, in the sense of the
//! [`field`](super::field) module.  Those of a [`CachedPoint`] are reduced
//! too, with one exception: negating a cached point is lazy and leaves the
//! limbs of one of its elements as large as 2^29 − 2.  An addition accepts
//! that.  A second negation of the same value does not: the lazy negation
//! of the field arithmetic is documented for limbs up to 2^29 − 4, and
//! under debug assertions it refuses larger ones.  Nothing in the crate
//! negates a cached point twice: a subtraction or a table lookup negates a
//! stored point once and uses the result once.

// The coordinates of a point are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use core::ops::{Add, Neg, Sub};

use curve25519_dalek_derive::unsafe_target_feature;
use subtle::Choice;
use subtle::ConditionallySelectable;

use crate::constants::MINUS_TWO_DHAT;
use crate::edwards::EdwardsPoint;
use crate::traits::Identity;
#[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
use crate::window::NafLookupTable8;
use crate::window::{LookupTable, NafLookupTable5};

use super::constants;
use super::field::{FieldElement28x4, Lanes, Shuffle};

// ------------------------------------------------------------------------
// Extended points
// ------------------------------------------------------------------------

/// A point (X : Y : Z : T) of the twisted curve, with x = X/Z, y = Y/Z and
/// X·Y = Z·T, as the four elements of one vector.
///
/// # Invariant
///
/// The limbs of the four coordinates are reduced: below 2^28 + 2^10.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ExtendedPoint(pub(super) FieldElement28x4);

#[unsafe_target_feature("avx2")]
impl From<EdwardsPoint> for ExtendedPoint {
    /// Packs the coordinates of a serial point into a vector.
    fn from(P: EdwardsPoint) -> ExtendedPoint {
        ExtendedPoint(FieldElement28x4::new(&P.X, &P.Y, &P.Z, &P.T))
    }
}

#[unsafe_target_feature("avx2")]
impl From<ExtendedPoint> for EdwardsPoint {
    /// Unpacks the vector into a serial point.
    ///
    /// The coordinates come out tight, as the serial type keeps them,
    /// because the limbs of the vector are reduced.
    fn from(P: ExtendedPoint) -> EdwardsPoint {
        #[cfg(test)]
        UNPACKED_POINTS.with(|count| count.set(count.get() + 1));

        let [X, Y, Z, T] = P.0.split();
        EdwardsPoint { X, Y, Z, T }
    }
}

#[cfg(test)]
std::thread_local! {
    /// How many vector points the current thread has unpacked into serial
    /// ones.  It exists in the tests of the crate only.
    ///
    /// The two backends compute the same points, so a result does not tell
    /// which of them made it.  Every scalar multiplication of this backend
    /// ends by unpacking its result, and none of the serial backend
    /// unpacks anything: the tests of the dispatch in
    /// [`backend`](crate::backend) read this count around a computation to
    /// see where it ran.
    pub(crate) static UNPACKED_POINTS: core::cell::Cell<usize> =
        const { core::cell::Cell::new(0) };
}

#[unsafe_target_feature("avx2")]
impl ConditionallySelectable for ExtendedPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        ExtendedPoint(FieldElement28x4::conditional_select(&a.0, &b.0, choice))
    }

    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.0.conditional_assign(&other.0, choice);
    }
}

#[unsafe_target_feature("avx2")]
impl Default for ExtendedPoint {
    fn default() -> ExtendedPoint {
        ExtendedPoint::identity()
    }
}

#[unsafe_target_feature("avx2")]
impl Identity for ExtendedPoint {
    fn identity() -> ExtendedPoint {
        constants::EXTENDEDPOINT_IDENTITY
    }
}

#[unsafe_target_feature("avx2")]
impl ExtendedPoint {
    /// Adds the point to itself.
    ///
    /// With S1 = X², S2 = Y², S3 = Z² and S4 = (X + Y)², the double is
    ///
    /// ```text
    /// (S8·S9 : S5·S6 : S8·S6 : S5·S9),
    ///
    /// S5 = S1 + S2,          S8 = S1 − S2 + 2·S3,
    /// S6 = S1 − S2,          S9 = S1 + S2 − S4.
    /// ```
    pub(crate) fn double(&self) -> ExtendedPoint {
        // (X, Y, Z, X + Y).  The sum X + Y is made in every lane, from
        // (X, Y, X, Y) and (Y, X, Y, X), and kept in the last one.
        let XYXY = self.0.shuffle(Shuffle::ABAB);
        let YXYX = XYXY.shuffle(Shuffle::BADC);
        let operands = self.0.blend(XYXY + YXYX, Lanes::D);

        // (S1, S2, S3, −S4).  The sign of the fourth square is turned
        // where it is made, so that everything below is an addition but
        // for the one term −S2.
        let squares = operands.square_and_negate_D();

        // The four sums, lane by lane:
        //
        //       S5     S6     S8     S9
        //    ---------------------------
        //       S1     S1     S1     S1
        //       S2                   S2
        //                   2·S3    −S4
        //             −S2    −S2
        let S1 = squares.shuffle(Shuffle::AAAA);
        let S2 = squares.shuffle(Shuffle::BBBB);
        let zero = FieldElement28x4::ZERO;

        // (0, 0, 2·S3, −S4)
        let mut sums = zero.blend(squares + squares, Lanes::C);
        sums = sums.blend(squares, Lanes::D);
        // (S1, S1, S1 + 2·S3, S1 − S4)
        sums = sums + S1;
        // (S1 + S2, S1, S1 + 2·S3, S1 + S2 − S4)
        sums = sums + zero.blend(S2, Lanes::AD);
        // (S5, S6, S8, S9)
        sums = sums + zero.blend(S2.negate_lazy(), Lanes::BC);

        // The sums are of two, three, five and four limbs' worth, and a
        // product has room for six by one: carry before multiplying.
        let sums = sums.reduce();

        // (S8, S5, S8, S5) times (S9, S6, S6, S9).
        ExtendedPoint(&sums.shuffle(Shuffle::CACA) * &sums.shuffle(Shuffle::DBBD))
    }

    /// Multiplies the point by 2^k, by doubling it k times.
    pub(crate) fn mul_by_pow_2(&self, k: u32) -> ExtendedPoint {
        let mut power = *self;
        for _ in 0..k {
            power = power.double();
        }
        power
    }
}

// ------------------------------------------------------------------------
// Cached points
// ------------------------------------------------------------------------

/// A point prepared as the right operand of additions:
/// (Y − X, Y + X, 2·Z, −2d̂·T).
///
/// The constant −2d̂ is 78164.  The point enters an addition through four
/// products with these elements, and the factors 2 and −2d̂ that the
/// addition formulas ask for are paid here once, for all the additions the
/// point takes part in.
///
/// # Invariant
///
/// The limbs are reduced, except after a negation, which leaves the limbs
/// of the last element below 2^29.  See the
/// [module documentation](self) on negating twice.
#[derive(Copy, Clone, Debug)]
pub(crate) struct CachedPoint(pub(super) FieldElement28x4);

#[unsafe_target_feature("avx2")]
impl From<ExtendedPoint> for CachedPoint {
    /// Prepares a point for being added.
    fn from(P: ExtendedPoint) -> CachedPoint {
        // (Y − X, Y + X, Z, T), of three, two, one and one limbs' worth.
        let operands = P.0.blend(P.0.diff_sum(), Lanes::AB);

        // The curve constant is a small integer, and it is negative: its
        // opposite goes into the multiplication as it is, and the addition
        // takes the sign into account.  The multiplication carries, so the
        // first two elements come out reduced as well.
        CachedPoint(operands * (1, 1, 2, MINUS_TWO_DHAT))
    }
}

#[unsafe_target_feature("avx2")]
impl Default for CachedPoint {
    fn default() -> CachedPoint {
        CachedPoint::identity()
    }
}

#[unsafe_target_feature("avx2")]
impl Identity for CachedPoint {
    fn identity() -> CachedPoint {
        constants::CACHEDPOINT_IDENTITY
    }
}

#[unsafe_target_feature("avx2")]
impl ConditionallySelectable for CachedPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        CachedPoint(FieldElement28x4::conditional_select(&a.0, &b.0, choice))
    }

    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.0.conditional_assign(&other.0, choice);
    }
}

#[unsafe_target_feature("avx2")]
impl Neg for &CachedPoint {
    type Output = CachedPoint;

    /// Negates the point, lazily.
    ///
    /// The negation of (x, y) is (−x, y): the first two elements change
    /// places and the last changes sign.  The sign is changed without a
    /// reduction, which leaves the limbs of that element below 2^29.
    ///
    /// # Preconditions
    ///
    /// The point must be reduced: it must not itself be the result of a
    /// negation.
    fn neg(self) -> CachedPoint {
        let swapped = self.0.shuffle(Shuffle::BACD);
        CachedPoint(swapped.blend(swapped.negate_lazy(), Lanes::D))
    }
}

// ------------------------------------------------------------------------
// Addition and subtraction
// ------------------------------------------------------------------------

#[unsafe_target_feature("avx2")]
impl Add<&CachedPoint> for &ExtendedPoint {
    type Output = ExtendedPoint;

    /// Adds a cached point to an extended point.
    ///
    /// With (Q0, Q1, Q2, Q3) = (Y2 − X2, Y2 + X2, 2·Z2, −2d̂·T2) for the
    /// cached point, the sum is
    ///
    /// ```text
    /// (S12·S14 : S15·S13 : S15·S14 : S12·S13),
    ///
    /// S8  = (Y1 − X1)·Q0,     S12 = S9 − S8,      S14 = S10 + S11,
    /// S9  = (Y1 + X1)·Q1,     S13 = S9 + S8,      S15 = S10 − S11,
    /// S10 = Z1·Q2,
    /// S11 = T1·Q3.
    /// ```
    ///
    /// The formulas are unified: they hold for equal and for opposite
    /// operands and for the identity.
    fn add(self, other: &CachedPoint) -> ExtendedPoint {
        // (Y1 − X1, Y1 + X1, Z1, T1), of three, two, one and one limbs'
        // worth.  The elements of the cached point are of one limb's
        // worth, the last one of two if the point was negated.
        let operands = self.0.blend(self.0.diff_sum(), Lanes::AB);

        // (S8, S9, S10, S11), reduced.
        let products = &operands * &other.0;

        // (S8, S9, S11, S10), from which the differences and the sums are
        // (S12, S13, S15, S14): three, two, three and two limbs' worth.
        let sums = products.shuffle(Shuffle::ABDC).diff_sum();

        // (S12, S15, S15, S12) times (S14, S13, S14, S13).  Each product
        // is of a difference and a sum, three limbs' worth by two, which
        // is what a multiplication has room for.
        ExtendedPoint(&sums.shuffle(Shuffle::ACCA) * &sums.shuffle(Shuffle::DBDB))
    }
}

#[unsafe_target_feature("avx2")]
impl Sub<&CachedPoint> for &ExtendedPoint {
    type Output = ExtendedPoint;

    /// Subtracts a cached point from an extended point, by adding its
    /// negation.
    ///
    /// # Preconditions
    ///
    /// Those of the negation: `other` must not be the result of one.
    fn sub(self, other: &CachedPoint) -> ExtendedPoint {
        self + &(-other)
    }
}

// ------------------------------------------------------------------------
// Tables of multiples
// ------------------------------------------------------------------------

#[unsafe_target_feature("avx2")]
impl From<&EdwardsPoint> for LookupTable<CachedPoint> {
    /// Builds the table of P, 2P, …, 8P.
    fn from(point: &EdwardsPoint) -> Self {
        // Each entry is the one before it plus P.
        let P = ExtendedPoint::from(*point);
        let mut points = [CachedPoint::from(P); 8];
        for j in 0..7 {
            points[j + 1] = (&P + &points[j]).into();
        }
        LookupTable(points)
    }
}

#[unsafe_target_feature("avx2")]
impl From<&EdwardsPoint> for NafLookupTable5<CachedPoint> {
    /// Builds the table of the odd multiples A, 3A, …, 15A.
    fn from(point: &EdwardsPoint) -> Self {
        // Each entry is the one before it plus 2A.
        let A = ExtendedPoint::from(*point);
        let A2 = A.double();
        let mut multiples = [CachedPoint::from(A); 8];
        for i in 0..7 {
            multiples[i + 1] = (&A2 + &multiples[i]).into();
        }
        NafLookupTable5(multiples)
    }
}

#[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
#[unsafe_target_feature("avx2")]
impl From<&EdwardsPoint> for NafLookupTable8<CachedPoint> {
    /// Builds the table of the odd multiples A, 3A, …, 127A.
    fn from(point: &EdwardsPoint) -> Self {
        // Each entry is the one before it plus 2A.
        let A = ExtendedPoint::from(*point);
        let A2 = A.double();
        let mut multiples = [CachedPoint::from(A); 64];
        for i in 0..63 {
            multiples[i + 1] = (&A2 + &multiples[i]).into();
        }
        NafLookupTable8(multiples)
    }
}

// Compiled only in a build that enables AVX2 for the whole crate: the tests
// call the vector code directly, with no run-time check to hide behind.
#[cfg(all(test, target_feature = "avx2"))]
mod test {
    use super::*;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use subtle::ConditionallyNegatable;

    use crate::backend::serial::scalar_mul::test_support::{random_point, two_torsion};
    use crate::backend::vector::packed_simd::u32x8;
    use crate::constants::TWISTED_BASEPOINT_POINT;
    use crate::field::FieldElement;
    use crate::traits::ValidityCheck;

    // The serial backend is the oracle throughout: every operation is done
    // on vector points and on serial points, and the results are compared
    // as points of the curve.

    /// The bound on the limbs of a reduced vector.
    const REDUCED_BOUND: u32 = (1 << 28) + (1 << 10);

    /// The largest limb of each of the four elements of a vector.
    fn largest_limbs(x: &FieldElement28x4) -> [u32; 4] {
        let mut largest = [0u32; 4];
        for vector in x.0.iter() {
            let lanes = [
                vector.extract::<0>(),
                vector.extract::<1>(),
                vector.extract::<2>(),
                vector.extract::<3>(),
                vector.extract::<4>(),
                vector.extract::<5>(),
                vector.extract::<6>(),
                vector.extract::<7>(),
            ];
            for (k, slot) in largest.iter_mut().enumerate() {
                *slot = (*slot).max(lanes[2 * k]).max(lanes[2 * k + 1]);
            }
        }
        largest
    }

    fn is_reduced(x: &FieldElement28x4) -> bool {
        largest_limbs(x).iter().all(|&limb| limb < REDUCED_BOUND)
    }

    fn vector(P: &EdwardsPoint) -> ExtendedPoint {
        ExtendedPoint::from(*P)
    }

    fn cached(P: &EdwardsPoint) -> CachedPoint {
        CachedPoint::from(ExtendedPoint::from(*P))
    }

    /// Asserts that a vector point keeps its invariant and is the point
    /// `expected` of the curve.
    #[track_caller]
    fn assert_point(actual: ExtendedPoint, expected: &EdwardsPoint) {
        assert!(is_reduced(&actual.0), "limbs not reduced: {:?}", actual);
        let actual = EdwardsPoint::from(actual);
        for coordinate in [actual.X, actual.Y, actual.Z, actual.T] {
            assert!(coordinate.0.iter().all(|&limb| limb < 1 << 57));
        }
        assert!(actual.is_valid(), "not a point of the subgroup");
        assert_eq!(actual, *expected);
    }

    /// Asserts that two vectors hold the same four field elements.
    #[track_caller]
    fn assert_same_elements(actual: &FieldElement28x4, expected: &FieldElement28x4) {
        let (actual, expected) = (actual.split(), expected.split());
        for k in 0..4 {
            assert_eq!(
                FieldElement::reduce(actual[k].0),
                FieldElement::reduce(expected[k].0),
                "element {}",
                k
            );
        }
    }

    /// The identity, the point of order two, the generator and points
    /// related to it, and random points, each of the latter with its
    /// negation, its translate by the point of order two and its double.
    fn points(rng: &mut StdRng, random: usize) -> Vec<EdwardsPoint> {
        let B = TWISTED_BASEPOINT_POINT;
        let mut out = vec![
            EdwardsPoint::identity(),
            two_torsion(),
            B,
            -B,
            B + two_torsion(),
            B.double(),
        ];
        for _ in 0..random {
            let P = random_point(rng);
            out.extend([P, -P, P + two_torsion(), P.double()]);
        }
        out
    }

    #[test]
    fn the_processor_is_reported_to_have_avx2() {
        // Everything below runs vector code without asking.
        assert!(crate::backend::avx2_is_available());
    }

    // -- Conversions and constants ------------------------------------------

    #[test]
    fn conversion_keeps_the_coordinates() {
        let mut rng = StdRng::seed_from_u64(0xed00);
        for P in points(&mut rng, 8) {
            let packed = ExtendedPoint::from(P);
            assert!(is_reduced(&packed.0));

            // Not only the same point: the same four field elements.
            let back = EdwardsPoint::from(packed);
            assert_eq!(back.X, P.X);
            assert_eq!(back.Y, P.Y);
            assert_eq!(back.Z, P.Z);
            assert_eq!(back.T, P.T);
            assert_point(packed, &P);
        }
    }

    #[test]
    fn the_identity_constants_are_the_identity() {
        let identity = EdwardsPoint::identity();

        assert_same_elements(&ExtendedPoint::identity().0, &vector(&identity).0);
        assert_same_elements(&ExtendedPoint::default().0, &vector(&identity).0);
        assert_point(ExtendedPoint::identity(), &identity);

        // (Y − X, Y + X, 2·Z, −2d̂·T) of (0, 1, 1, 0).
        assert_same_elements(&CachedPoint::identity().0, &cached(&identity).0);
        assert_same_elements(&CachedPoint::default().0, &cached(&identity).0);
        assert!(is_reduced(&CachedPoint::identity().0));

        let mut rng = StdRng::seed_from_u64(0xed01);
        for P in points(&mut rng, 3) {
            assert_point(&vector(&P) + &CachedPoint::identity(), &P);
            assert_point(&vector(&P) - &CachedPoint::identity(), &P);
            assert_point(&ExtendedPoint::identity() + &cached(&P), &P);
            assert_point(&ExtendedPoint::identity() - &cached(&P), &-P);
        }
    }

    #[test]
    fn caching_computes_the_four_elements() {
        let mut rng = StdRng::seed_from_u64(0xed02);
        for P in points(&mut rng, 8) {
            let Q = cached(&P);
            assert!(is_reduced(&Q.0));

            let [Y_minus_X, Y_plus_X, Z2, T2d] = Q.0.split();
            assert_eq!(FieldElement::reduce(Y_minus_X.0), &P.Y - &P.X);
            assert_eq!(FieldElement::reduce(Y_plus_X.0), &P.Y + &P.X);
            assert_eq!(FieldElement::reduce(Z2.0), &P.Z + &P.Z);
            // −2d̂·T: the opposite of what the serial cached form holds.
            assert_eq!(FieldElement::reduce(T2d.0), -&P.as_projective_niels().T2d);
        }
    }

    // -- Doubling -----------------------------------------------------------

    #[test]
    fn double_agrees_with_the_serial_backend() {
        let mut rng = StdRng::seed_from_u64(0xed03);
        for P in points(&mut rng, 12) {
            assert_point(vector(&P).double(), &P.double());
        }
    }

    #[test]
    fn mul_by_pow_2_doubles_k_times() {
        let mut rng = StdRng::seed_from_u64(0xed04);
        for P in points(&mut rng, 3) {
            assert_point(vector(&P).mul_by_pow_2(0), &P);

            let mut expected = P;
            for k in 1..=12 {
                expected = expected.double();
                assert_point(vector(&P).mul_by_pow_2(k), &expected);
                assert_point(vector(&P).mul_by_pow_2(k), &P.mul_by_pow_2(k));
            }
        }
    }

    // -- Addition, subtraction and negation ---------------------------------

    #[test]
    fn add_and_sub_agree_with_the_serial_backend() {
        // Every pair of the list: among them P + P, P − P, P + (−P), sums
        // with the identity and pairs that differ by the point of order
        // two, all through the same formulas.
        let mut rng = StdRng::seed_from_u64(0xed05);
        let points = points(&mut rng, 5);
        for P in &points {
            for Q in &points {
                assert_point(&vector(P) + &cached(Q), &(P + Q));
                assert_point(&vector(P) - &cached(Q), &(P - Q));
            }
        }
    }

    #[test]
    fn the_unified_addition_doubles_and_cancels() {
        let mut rng = StdRng::seed_from_u64(0xed06);
        for P in points(&mut rng, 12) {
            assert_point(&vector(&P) + &cached(&P), &P.double());
            assert_point(
                &vector(&P) + &cached(&P),
                &EdwardsPoint::from(vector(&P).double()),
            );
            assert_point(&vector(&P) - &cached(&P), &EdwardsPoint::identity());
            assert_point(&vector(&P) + &cached(&-P), &EdwardsPoint::identity());

            // P and its translate by the point of order two.
            let translate = P + two_torsion();
            assert_point(
                &vector(&P) + &cached(&translate),
                &(P.double() + two_torsion()),
            );
            assert_point(&vector(&P) - &cached(&translate), &two_torsion());
        }
    }

    #[test]
    fn negation_of_a_cached_point() {
        let mut rng = StdRng::seed_from_u64(0xed07);
        let base = TWISTED_BASEPOINT_POINT.double();
        for P in points(&mut rng, 8) {
            let negated = -&cached(&P);

            // The cached form of −P, element for element, with the last
            // element left unreduced.
            assert_same_elements(&negated.0, &cached(&-P).0);
            let largest = largest_limbs(&negated.0);
            assert!(largest[..3].iter().all(|&limb| limb < REDUCED_BOUND));
            assert!(largest[3] < 1 << 29);

            assert_point(&vector(&base) + &negated, &(base - P));
            assert_point(&vector(&base) - &cached(&-P), &(base + P));
        }
    }

    #[test]
    fn conditional_selection_and_negation() {
        let mut rng = StdRng::seed_from_u64(0xed08);
        let points = points(&mut rng, 2);
        let (no, yes) = (Choice::from(0), Choice::from(1));
        let base = TWISTED_BASEPOINT_POINT;

        for (P, Q) in points.iter().zip(points.iter().skip(1)) {
            let (a, b) = (vector(P), vector(Q));
            assert_same_elements(&ExtendedPoint::conditional_select(&a, &b, no).0, &a.0);
            assert_same_elements(&ExtendedPoint::conditional_select(&a, &b, yes).0, &b.0);
            let mut assigned = a;
            assigned.conditional_assign(&b, no);
            assert_same_elements(&assigned.0, &a.0);
            assigned.conditional_assign(&b, yes);
            assert_same_elements(&assigned.0, &b.0);

            let (a, b) = (cached(P), cached(Q));
            assert_same_elements(&CachedPoint::conditional_select(&a, &b, no).0, &a.0);
            assert_same_elements(&CachedPoint::conditional_select(&a, &b, yes).0, &b.0);
            let mut assigned = a;
            assigned.conditional_assign(&b, no);
            assert_same_elements(&assigned.0, &a.0);
            assigned.conditional_assign(&b, yes);
            assert_same_elements(&assigned.0, &b.0);

            // What a table lookup does with the sign of a digit.
            let mut kept = a;
            kept.conditional_negate(no);
            assert_point(&vector(&base) + &kept, &(base + P));
            let mut turned = a;
            turned.conditional_negate(yes);
            assert_point(&vector(&base) + &turned, &(base - P));
        }
    }

    #[test]
    fn chains_of_operations_agree_with_the_serial_backend() {
        // The running point stays a vector for hundreds of operations, as
        // in a scalar multiplication, and is compared along the way.
        let mut rng = StdRng::seed_from_u64(0xed09);
        let points = points(&mut rng, 4);
        let tables: Vec<CachedPoint> = points.iter().map(cached).collect();

        let mut R = ExtendedPoint::from(TWISTED_BASEPOINT_POINT);
        let mut expected = TWISTED_BASEPOINT_POINT;
        for step in 0..600 {
            let i = rng.random_range(0..points.len());
            match rng.random_range(0..4) {
                0 | 1 => {
                    R = R.double();
                    expected = expected.double();
                }
                2 => {
                    R = &R + &tables[i];
                    expected += points[i];
                }
                _ => {
                    R = &R - &tables[i];
                    expected -= points[i];
                }
            }
            assert!(is_reduced(&R.0));
            if step % 25 == 24 {
                assert_point(R, &expected);
            }
        }
        assert_point(R, &expected);
    }

    #[test]
    fn the_last_products_of_an_addition_fit() {
        // Each of the four final products of an addition is of a
        // difference of two reduced values by a sum of two.  At the largest
        // limbs those can have, the product is within the bounds of the
        // multiplication, which checks them under debug assertions, and
        // correct.
        let unit = REDUCED_BOUND - 1;
        let difference = FieldElement28x4([u32x8::splat((1 << 29) - 2 + unit); 8]);
        let sum = FieldElement28x4([u32x8::splat(2 * unit); 8]);

        for (x, y) in [(difference, sum), (sum, difference)] {
            let product = (&x * &y).split();
            let (x, y) = (x.split(), y.split());
            for k in 0..4 {
                let expected = &FieldElement::reduce(x[k].0) * &FieldElement::reduce(y[k].0);
                assert_eq!(FieldElement::reduce(product[k].0), expected);
            }
        }
    }

    // -- Tables -------------------------------------------------------------

    /// The multiples −n·P, …, n·P by repeated addition, at index x + n.
    fn multiples(P: &EdwardsPoint, n: usize) -> Vec<EdwardsPoint> {
        let mut out = vec![EdwardsPoint::identity(); 2 * n + 1];
        for x in 1..=n {
            out[n + x] = out[n + x - 1] + P;
            out[n - x] = out[n - x + 1] - P;
        }
        out
    }

    /// Points for the tables: special ones, and one whose Z is not 1.
    fn points_for_tables(rng: &mut StdRng) -> [EdwardsPoint; 5] {
        let P = random_point(rng);
        let Q = (P + TWISTED_BASEPOINT_POINT).double();
        assert_ne!(Q.Z, FieldElement::ONE);
        [
            TWISTED_BASEPOINT_POINT,
            EdwardsPoint::identity(),
            two_torsion(),
            P,
            Q,
        ]
    }

    #[test]
    fn lookup_table_selects_every_signed_multiple() {
        let mut rng = StdRng::seed_from_u64(0xed0a);
        let base = vector(&TWISTED_BASEPOINT_POINT.double());
        let base_serial = TWISTED_BASEPOINT_POINT.double();
        for P in points_for_tables(&mut rng) {
            let table = LookupTable::<CachedPoint>::from(&P);
            for entry in table.0.iter() {
                assert!(is_reduced(&entry.0));
            }

            let expected = multiples(&P, 8);
            for x in -8i8..=8 {
                let selected = table.select(x);
                assert_point(
                    &base + &selected,
                    &(base_serial + expected[(x + 8) as usize]),
                );
            }
            // Zero selects the identity itself.
            assert_same_elements(&table.select(0).0, &CachedPoint::identity().0);
        }
    }

    #[test]
    fn naf_lookup_table_5_holds_the_odd_multiples() {
        let mut rng = StdRng::seed_from_u64(0xed0b);
        let base = vector(&TWISTED_BASEPOINT_POINT.double());
        let base_serial = TWISTED_BASEPOINT_POINT.double();
        for P in points_for_tables(&mut rng) {
            let table = NafLookupTable5::<CachedPoint>::from(&P);
            let expected = multiples(&P, 15);
            for x in (1..16).step_by(2) {
                let selected = table.select(x);
                assert!(is_reduced(&selected.0));
                assert_point(&base + &selected, &(base_serial + expected[15 + x]));
                assert_point(&base - &selected, &(base_serial + expected[15 - x]));
            }
        }
    }

    #[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
    #[test]
    fn naf_lookup_table_8_holds_the_odd_multiples() {
        let mut rng = StdRng::seed_from_u64(0xed0c);
        let base = vector(&TWISTED_BASEPOINT_POINT.double());
        let base_serial = TWISTED_BASEPOINT_POINT.double();
        for P in points_for_tables(&mut rng) {
            let table = NafLookupTable8::<CachedPoint>::from(&P);
            let expected = multiples(&P, 127);
            for x in (1..128).step_by(2) {
                let selected = table.select(x);
                assert!(is_reduced(&selected.0));
                assert_point(&base + &selected, &(base_serial + expected[127 + x]));
                assert_point(&base - &selected, &(base_serial + expected[127 - x]));
            }

            // The small table is the start of the large one.
            let small = NafLookupTable5::<CachedPoint>::from(&P);
            for (small_entry, large_entry) in small.0.iter().zip(table.0.iter()) {
                assert_same_elements(&small_entry.0, &large_entry.0);
            }
        }
    }

    #[cfg(feature = "precomputed-tables")]
    #[test]
    fn the_basepoint_table_is_what_the_constructor_builds() {
        use crate::backend::vector::avx2::constants::BASEPOINT_ODD_LOOKUP_TABLE;

        let built = NafLookupTable8::<CachedPoint>::from(&TWISTED_BASEPOINT_POINT);
        let constant = &BASEPOINT_ODD_LOOKUP_TABLE;
        assert_eq!(constant.0.len(), 64);

        for (j, (from_file, at_run_time)) in constant.0.iter().zip(built.0.iter()).enumerate() {
            // The same four field elements, not just the same point.
            let (file, run) = (from_file.0.split(), at_run_time.0.split());
            for k in 0..4 {
                assert_eq!(
                    FieldElement::reduce(file[k].0),
                    FieldElement::reduce(run[k].0),
                    "entry {}, element {}",
                    j,
                    k
                );

                // The constant holds the canonical limbs of each.
                let canonical = FieldElement::from_bytes(&file[k].to_bytes());
                assert_eq!(file[k].0, canonical.0, "entry {}, element {}", j, k);
            }
            assert!(largest_limbs(&from_file.0)
                .iter()
                .all(|&limb| limb < 1 << 28));
        }
    }

    #[cfg(feature = "precomputed-tables")]
    #[test]
    fn the_basepoint_table_holds_the_odd_multiples_of_the_generator() {
        use crate::backend::vector::avx2::constants::BASEPOINT_ODD_LOOKUP_TABLE;

        // Independently of the constructor: against serial additions.
        let B = TWISTED_BASEPOINT_POINT;
        let base = vector(&B.double());
        let expected = multiples(&B, 127);
        for x in (1..128).step_by(2) {
            let selected = BASEPOINT_ODD_LOOKUP_TABLE.select(x);
            assert_point(&base + &selected, &(B.double() + expected[127 + x]));
            assert_point(&base - &selected, &(B.double() + expected[127 - x]));
        }
    }
}
