// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/window.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Tables of the multiples of a point, for windowed scalar multiplication.
//!
//! A scalar multiplication that reads its scalar several bits at a time
//! needs the multiples of the point by every value a digit can take.  How
//! many that is depends on how the scalar is recoded, and the module has a
//! table for each recoding the crate uses.
//!
//! * [`LookupTable`] is for signed radix-16 digits, between −8 and 8.  It
//!   stores P, 2P, …, 8P; negating a point is nearly free, so the negative
//!   digits need no entries.  It is the table of the constant-time
//!   algorithms, and its only access reads every entry.
//! * [`NafLookupTable5`] and `NafLookupTable8` are for scalars in
//!   non-adjacent form, whose nonzero digits are odd.  They store the odd
//!   multiples P, 3P, 5P, … below 16P and below 128P.  They are the tables
//!   of the variable-time algorithms and are indexed directly.  The second
//!   exists with the `alloc` or the `precomputed-tables` feature only,
//!   which is why its name here is not a link.
//!
//! Each table can hold its points in either cached form.  The projective
//! one is cheap to make, and suits a table that serves one computation.
//! The affine one costs an inversion and saves a multiplication in every
//! addition, which pays off for tables that are kept.
//!
//! Those are the forms of the serial backend.  The tables are generic, and
//! the vector backend, where it exists, fills the same three with its own
//! `CachedPoint`; the constructors for that type are beside it, in the
//! `edwards` module of the backend.

#![allow(non_snake_case)]

use core::fmt::Debug;

use subtle::Choice;
use subtle::ConditionallyNegatable;
use subtle::ConditionallySelectable;
use subtle::ConstantTimeEq;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::backend::serial::curve_models::AffineNielsPoint;
use crate::backend::serial::curve_models::ProjectiveNielsPoint;
use crate::constants;
use crate::edwards::EdwardsPoint;
use crate::field::FieldElement;
use crate::traits::Identity;

// ------------------------------------------------------------------------
// The table of the constant-time algorithms
// ------------------------------------------------------------------------

/// The multiples P, 2P, …, 8P of a point P, from which
/// [`LookupTable::select`] produces xP for −8 ≤ x ≤ 8 in constant time.
///
/// The entry at index `j` is (j + 1)·P.  The type has no `Index`: reading
/// an entry by a secret position would leak the position through the
/// cache, and `select` is the access that does not.
#[derive(Copy, Clone)]
pub(crate) struct LookupTable<T>(pub(crate) [T; 8]);

impl<T> LookupTable<T>
where
    T: Identity + ConditionallySelectable + ConditionallyNegatable,
{
    /// Returns xP for −8 ≤ x ≤ 8.
    ///
    /// Every entry of the table is read, and the same operations are done,
    /// whatever x is.
    pub(crate) fn select(&self, x: i8) -> T {
        debug_assert!((-8..=8).contains(&x));

        // |x| without a branch: the mask is all ones exactly when x < 0,
        // and (x + mask) ^ mask is then the two's complement negation.
        let x = i16::from(x);
        let sign_mask = x >> 15;
        let magnitude = ((x + sign_mask) ^ sign_mask) as u16;

        // Start from 0·P and overwrite it with the entry for |x|, if any.
        let mut multiple = T::identity();
        for (entry, j) in self.0.iter().zip(1u16..) {
            multiple.conditional_assign(entry, magnitude.ct_eq(&j));
        }

        let x_is_negative = Choice::from((sign_mask & 1) as u8);
        multiple.conditional_negate(x_is_negative);

        multiple
    }
}

impl<T: Copy + Default> Default for LookupTable<T> {
    fn default() -> LookupTable<T> {
        LookupTable([T::default(); 8])
    }
}

impl<T: Debug> Debug for LookupTable<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LookupTable(")?;
        for entry in self.0.iter() {
            write!(f, "{:?}", entry)?;
        }
        write!(f, ")")
    }
}

impl From<&EdwardsPoint> for LookupTable<ProjectiveNielsPoint> {
    fn from(P: &EdwardsPoint) -> Self {
        // Each entry is the one before it plus P.
        let mut points = [P.as_projective_niels(); 8];
        for j in 0..7 {
            points[j + 1] = (P + &points[j]).as_extended().as_projective_niels();
        }
        LookupTable(points)
    }
}

impl From<&EdwardsPoint> for LookupTable<AffineNielsPoint> {
    fn from(P: &EdwardsPoint) -> Self {
        // One inversion per entry.  The table is built once per point, so
        // sharing the inversion between the entries has not been needed.
        let mut points = [P.as_affine_niels(); 8];
        for j in 0..7 {
            points[j + 1] = (P + &points[j]).as_extended().as_affine_niels();
        }
        LookupTable(points)
    }
}

#[cfg(feature = "zeroize")]
impl<T> Zeroize for LookupTable<T>
where
    T: Copy + Default + Zeroize,
{
    fn zeroize(&mut self) {
        self.0.iter_mut().zeroize();
    }
}

// ------------------------------------------------------------------------
// The tables of the variable-time algorithms
// ------------------------------------------------------------------------

/// Returns the odd multiples A, 3A, 5A, …, (2N−1)·A of a point A.
fn odd_multiples<const N: usize>(A: &EdwardsPoint) -> [EdwardsPoint; N] {
    // Each entry is the one before it plus 2A.
    let A2_cached = A.double().as_projective_niels();
    let mut multiples = [*A; N];
    for i in 1..N {
        multiples[i] = (&multiples[i - 1] + &A2_cached).as_extended();
    }
    multiples
}

/// Converts points to the affine cached form (y+x, y−x, 2d̂xy), with one
/// inversion for all of them.
///
/// Entry by entry the result is what [`EdwardsPoint::as_affine_niels`]
/// gives.  The inversion is shared by Montgomery's trick: the product of
/// all the Z is inverted once, and the inverse of each Z is recovered
/// from it with the products of the Z before and after.  A table of 64
/// points is built about twenty times faster this way than with an
/// inversion for each entry.
fn batch_as_affine_niels<const N: usize>(points: &[EdwardsPoint; N]) -> [AffineNielsPoint; N] {
    // before[i] = Z_0·…·Z_(i-1)
    let mut before = [FieldElement::ONE; N];
    let mut product = FieldElement::ONE;
    for (P, slot) in points.iter().zip(before.iter_mut()) {
        *slot = product;
        product = &product * &P.Z;
    }

    // No point the crate holds has Z = 0, so the product is invertible.
    // From here on `product` is 1/(Z_0·…·Z_i) for the i about to be done.
    product = product.invert();

    let mut converted = [AffineNielsPoint::identity(); N];
    for i in (0..N).rev() {
        let P = &points[i];
        let recip = &product * &before[i];
        product = &product * &P.Z;

        let x = &P.X * &recip;
        let y = &P.Y * &recip;
        converted[i] = AffineNielsPoint {
            y_plus_x: &y + &x,
            y_minus_x: &y - &x,
            xy2d: -&(&x * &y).mul_small(constants::MINUS_TWO_DHAT),
        };
    }

    converted
}

/// The odd multiples A, 3A, 5A, …, 15A of a point A: what a scalar in
/// non-adjacent form of width 5 asks for.
///
/// The entry at index `j` is (2j + 1)·A.
#[derive(Copy, Clone)]
pub(crate) struct NafLookupTable5<T>(pub(crate) [T; 8]);

impl<T: Copy> NafLookupTable5<T> {
    /// Returns xA for an odd x with 0 < x < 16.
    ///
    /// The entry is read by its index, so the access pattern reveals x.
    /// The digits of a public scalar are the only thing to pass here.
    pub(crate) fn select(&self, x: usize) -> T {
        debug_assert_eq!(x & 1, 1);
        debug_assert!(x < 16);

        self.0[x / 2]
    }
}

impl<T: Debug> Debug for NafLookupTable5<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NafLookupTable5({:?})", self.0)
    }
}

impl From<&EdwardsPoint> for NafLookupTable5<ProjectiveNielsPoint> {
    fn from(A: &EdwardsPoint) -> Self {
        NafLookupTable5(odd_multiples::<8>(A).map(|multiple| multiple.as_projective_niels()))
    }
}

impl From<&EdwardsPoint> for NafLookupTable5<AffineNielsPoint> {
    fn from(A: &EdwardsPoint) -> Self {
        NafLookupTable5(batch_as_affine_niels(&odd_multiples::<8>(A)))
    }
}

/// The odd multiples A, 3A, 5A, …, 127A of a point A: what a scalar in
/// non-adjacent form of width 8 asks for.
///
/// The entry at index `j` is (2j + 1)·A.  A table of this size is worth
/// its cost only for a point that is used many times: the generator, whose
/// table is a constant, and the static points of a precomputed multiscalar
/// multiplication, which needs a heap.
#[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
#[derive(Copy, Clone)]
pub(crate) struct NafLookupTable8<T>(pub(crate) [T; 64]);

#[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
impl<T: Copy> NafLookupTable8<T> {
    /// Returns xA for an odd x with 0 < x < 128.
    ///
    /// The entry is read by its index, so the access pattern reveals x.
    /// The digits of a public scalar are the only thing to pass here.
    pub(crate) fn select(&self, x: usize) -> T {
        debug_assert_eq!(x & 1, 1);
        debug_assert!(x < 128);

        self.0[x / 2]
    }
}

#[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
impl<T: Debug> Debug for NafLookupTable8<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "NafLookupTable8([")?;
        for entry in self.0.iter() {
            writeln!(f, "\t{:?},", entry)?;
        }
        write!(f, "])")
    }
}

#[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
impl From<&EdwardsPoint> for NafLookupTable8<ProjectiveNielsPoint> {
    fn from(A: &EdwardsPoint) -> Self {
        NafLookupTable8(odd_multiples::<64>(A).map(|multiple| multiple.as_projective_niels()))
    }
}

#[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
impl From<&EdwardsPoint> for NafLookupTable8<AffineNielsPoint> {
    fn from(A: &EdwardsPoint) -> Self {
        NafLookupTable8(batch_as_affine_niels(&odd_multiples::<64>(A)))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use crate::constants;
    use crate::decaf::DecafPoint;

    /// The multiples −8·P, …, 8·P by repeated addition, at index x + 8.
    fn multiples(P: &EdwardsPoint) -> [EdwardsPoint; 17] {
        let mut out = [EdwardsPoint::identity(); 17];
        for x in 1..=8 {
            out[8 + x] = out[8 + x - 1] + P;
            out[8 - x] = out[8 - x + 1] - P;
        }
        out
    }

    /// A few points: the generator, the identity, and an arbitrary one.
    fn points() -> [EdwardsPoint; 3] {
        [
            constants::TWISTED_BASEPOINT_POINT,
            EdwardsPoint::identity(),
            DecafPoint::from_uniform_bytes(&[0x5a; 112]).0,
        ]
    }

    #[test]
    fn select_returns_every_signed_multiple_projective() {
        for P in points() {
            let table = LookupTable::<ProjectiveNielsPoint>::from(&P);
            let expected = multiples(&P);
            let base = constants::TWISTED_BASEPOINT_POINT.double();
            for x in -8i8..=8 {
                let selected = table.select(x);
                let sum = (&base + &selected).as_extended();
                assert_eq!(sum, base + expected[(x + 8) as usize], "x = {}", x);
            }
        }
    }

    #[test]
    fn select_returns_every_signed_multiple_affine() {
        for P in points() {
            let table = LookupTable::<AffineNielsPoint>::from(&P);
            let expected = multiples(&P);
            for x in -8i8..=8 {
                let selected = table.select(x);
                assert_eq!(
                    selected,
                    expected[(x + 8) as usize].as_affine_niels(),
                    "x = {}",
                    x
                );
            }
        }
    }

    #[test]
    fn select_of_zero_is_the_identity() {
        let P = constants::TWISTED_BASEPOINT_POINT;
        let table = LookupTable::<AffineNielsPoint>::from(&P);
        assert_eq!(table.select(0), AffineNielsPoint::identity());
    }

    #[test]
    fn default_table_holds_identities() {
        let table = LookupTable::<AffineNielsPoint>::default();
        for x in -8i8..=8 {
            assert_eq!(table.select(x), AffineNielsPoint::identity());
        }
    }

    #[test]
    #[cfg(feature = "zeroize")]
    fn zeroize_clears_every_entry() {
        let P = constants::TWISTED_BASEPOINT_POINT;
        let mut table = LookupTable::<ProjectiveNielsPoint>::from(&P);
        table.zeroize();
        for entry in table.0 {
            for coordinate in [entry.Y_plus_X, entry.Y_minus_X, entry.Z, entry.T2d] {
                assert_eq!(coordinate.0, [0u64; 8]);
            }
        }
    }

    #[test]
    fn debug_lists_the_entries() {
        let table = LookupTable::<AffineNielsPoint>::default();
        let text = format!("{:?}", table);
        assert!(text.starts_with("LookupTable("));
        assert_eq!(text.matches("AffineNielsPoint").count(), 8);
    }

    // -- The tables of odd multiples --------------------------------------------------

    /// The odd multiples P, 3P, …, (2n − 1)·P by repeated addition.
    fn odd_multiples_by_addition(P: &EdwardsPoint, n: usize) -> std::vec::Vec<EdwardsPoint> {
        let twice = P + P;
        let mut out = vec![*P];
        while out.len() < n {
            out.push(out[out.len() - 1] + twice);
        }
        out
    }

    /// The points of `points`, and one with coordinates that are not affine.
    fn points_for_naf_tables() -> [EdwardsPoint; 4] {
        let [B, identity, P] = points();
        // Extended coordinates with Z ≠ 1, as arithmetic leaves them.
        let Q = (P + B).double();
        assert_ne!(Q.Z, FieldElement::ONE);
        [B, identity, P, Q]
    }

    #[test]
    fn naf_table_5_holds_the_odd_multiples_projective() {
        let base = constants::TWISTED_BASEPOINT_POINT.double();
        for P in points_for_naf_tables() {
            let table = NafLookupTable5::<ProjectiveNielsPoint>::from(&P);
            let expected = odd_multiples_by_addition(&P, 8);
            for x in (1..16).step_by(2) {
                let sum = (&base + &table.select(x)).as_extended();
                assert_eq!(sum, base + expected[x / 2], "x = {}", x);
                let difference = (&base - &table.select(x)).as_extended();
                assert_eq!(difference, base - expected[x / 2], "x = {}", x);
            }
        }
    }

    #[test]
    fn naf_table_5_holds_the_odd_multiples_affine() {
        for P in points_for_naf_tables() {
            let table = NafLookupTable5::<AffineNielsPoint>::from(&P);
            let expected = odd_multiples_by_addition(&P, 8);
            for x in (1..16).step_by(2) {
                assert_eq!(
                    table.select(x),
                    expected[x / 2].as_affine_niels(),
                    "x = {}",
                    x
                );
            }
        }
    }

    #[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
    #[test]
    fn naf_table_8_holds_the_odd_multiples_projective() {
        let base = constants::TWISTED_BASEPOINT_POINT.double();
        for P in points_for_naf_tables() {
            let table = NafLookupTable8::<ProjectiveNielsPoint>::from(&P);
            let expected = odd_multiples_by_addition(&P, 64);
            for x in (1..128).step_by(2) {
                let sum = (&base + &table.select(x)).as_extended();
                assert_eq!(sum, base + expected[x / 2], "x = {}", x);
            }
        }
    }

    #[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
    #[test]
    fn naf_table_8_holds_the_odd_multiples_affine() {
        for P in points_for_naf_tables() {
            let table = NafLookupTable8::<AffineNielsPoint>::from(&P);
            let expected = odd_multiples_by_addition(&P, 64);
            for x in (1..128).step_by(2) {
                assert_eq!(
                    table.select(x),
                    expected[x / 2].as_affine_niels(),
                    "x = {}",
                    x
                );
            }
        }
    }

    #[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
    #[test]
    fn naf_tables_agree_on_their_common_entries() {
        // The small table is the start of the large one.
        let P = DecafPoint::from_uniform_bytes(&[0xa5; 112]).0;
        let small = NafLookupTable5::<AffineNielsPoint>::from(&P);
        let large = NafLookupTable8::<AffineNielsPoint>::from(&P);
        assert_eq!(small.0[..], large.0[..8]);
    }

    #[test]
    fn shared_inversion_gives_the_entries_of_separate_ones() {
        let [B, identity, P, Q] = points_for_naf_tables();
        let batch = [Q, B, identity, P, Q.double(), -Q, (P + Q).double()];
        let converted = batch_as_affine_niels(&batch);
        for (point, niels) in batch.iter().zip(converted.iter()) {
            assert_eq!(*niels, point.as_affine_niels());
            // The entries are within the bounds that additions rely on.
            for coordinate in [niels.y_plus_x, niels.y_minus_x, niels.xy2d] {
                assert!(coordinate.0.iter().all(|&limb| limb < 1 << 58));
            }
        }

        // One point, and none.
        assert_eq!(batch_as_affine_niels(&[P])[0], P.as_affine_niels());
        assert_eq!(batch_as_affine_niels::<0>(&[]).len(), 0);
    }

    #[test]
    fn odd_multiples_of_the_special_points() {
        // The identity and the point of order two, where every odd multiple is the
        // point itself.
        let identity = EdwardsPoint::identity();
        assert!(odd_multiples::<8>(&identity).iter().all(|P| *P == identity));

        let two_torsion = EdwardsPoint {
            X: FieldElement::ZERO,
            Y: FieldElement::MINUS_ONE,
            Z: FieldElement::ONE,
            T: FieldElement::ZERO,
        };
        assert!(odd_multiples::<8>(&two_torsion)
            .iter()
            .all(|P| *P == two_torsion));
    }

    #[test]
    fn debug_of_the_small_naf_table_lists_the_entries() {
        let P = constants::TWISTED_BASEPOINT_POINT;
        let small = format!("{:?}", NafLookupTable5::<AffineNielsPoint>::from(&P));
        assert!(small.starts_with("NafLookupTable5("));
        assert_eq!(small.matches("AffineNielsPoint").count(), 8);
    }

    #[cfg(any(feature = "precomputed-tables", feature = "alloc"))]
    #[test]
    fn debug_of_the_large_naf_table_lists_the_entries() {
        let P = constants::TWISTED_BASEPOINT_POINT;
        let large = format!("{:?}", NafLookupTable8::<AffineNielsPoint>::from(&P));
        assert!(large.starts_with("NafLookupTable8(["));
        assert_eq!(large.matches("AffineNielsPoint").count(), 64);
    }
}
