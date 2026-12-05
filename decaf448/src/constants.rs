// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/constants.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Constants of the decaf448 group: its canonical generator, a table of
//! the multiples of that generator, and the order.
//!
//! Every element of the group but the identity generates it.  RFC 9496
//! singles one generator out for interoperability, and that is the one
//! this module provides, as a point and in encoded form.
//!
//! ```
//! use decaf448::constants::{DECAF_BASEPOINT_COMPRESSED, DECAF_BASEPOINT_POINT};
//! use decaf448::Scalar;
//!
//! assert_eq!(DECAF_BASEPOINT_POINT.compress(), DECAF_BASEPOINT_COMPRESSED);
//!
//! // A public key for the secret key 42.
//! let public = DECAF_BASEPOINT_POINT * Scalar::from(42u8);
//! # let _ = public;
//! ```
//!
//! With the `precomputed-tables` feature, which is on by default, the
//! module also has `DECAF_BASEPOINT_TABLE`, a table of multiples of the
//! generator that makes the same product several times cheaper:
//!
//! ```
//! # #[cfg(feature = "precomputed-tables")]
//! # {
//! use decaf448::constants::{DECAF_BASEPOINT_POINT, DECAF_BASEPOINT_TABLE};
//! use decaf448::Scalar;
//!
//! let secret = Scalar::from(42u8);
//! let public = DECAF_BASEPOINT_TABLE * &secret;
//! assert_eq!(public, DECAF_BASEPOINT_POINT * secret);
//! # }
//! ```
//!
//! The numbers in this module are printed by
//! `tools/gen_curve_constants.py`, which takes them from RFC 9496, and the
//! table is written by `tools/gen_tables.py`.  The tests below check each
//! constant against its definition.

#[cfg(feature = "precomputed-tables")]
use crate::backend::serial::u64::basepoint_tables::DECAF_BASEPOINT_TABLE_INNER;
#[cfg(feature = "precomputed-tables")]
use crate::decaf::DecafBasepointTable;
use crate::decaf::{CompressedDecaf, DecafPoint};
#[cfg(feature = "precomputed-tables")]
use crate::edwards::EdwardsBasepointTable;

// The constants whose form depends on the limb size live with the backend.
// The rest of the crate reads them through this module.
pub(crate) use crate::backend::serial::u64::constants::*;

/// The odd multiples B, 3B, …, 127B of the generator in affine cached
/// form, for the variable-time computation of a·A + b·B.
#[cfg(feature = "precomputed-tables")]
pub(crate) use crate::backend::serial::u64::basepoint_tables::AFFINE_ODD_MULTIPLES_OF_BASEPOINT;

/// The canonical generator of the decaf448 group, in compressed form.
///
/// This is the encoding that RFC 9496 gives in its section 5: the field element 1/√5.
pub const DECAF_BASEPOINT_COMPRESSED: CompressedDecaf = CompressedDecaf([
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
]);

/// The canonical generator of the decaf448 group, as a `DecafPoint`.
///
/// The name ends in `_POINT` to tell it apart from a table of its
/// multiples, which serves multiplication by many scalars.
pub const DECAF_BASEPOINT_POINT: DecafPoint = DecafPoint(TWISTED_BASEPOINT_POINT);

/// A table of the multiples of the canonical generator, for multiplying it
/// by a scalar in constant time, in a little over a quarter of the time
/// that [`DECAF_BASEPOINT_POINT`]` * scalar` takes.
///
/// The table multiplies with a borrowed scalar on either side:
///
/// ```
/// use decaf448::constants::{DECAF_BASEPOINT_POINT, DECAF_BASEPOINT_TABLE};
/// use decaf448::Scalar;
///
/// let a = Scalar::from(87329482u64);
/// assert_eq!(DECAF_BASEPOINT_TABLE * &a, &a * DECAF_BASEPOINT_TABLE);
/// assert_eq!(DECAF_BASEPOINT_TABLE * &a, DECAF_BASEPOINT_POINT * a);
/// ```
///
/// [`DecafPoint::mul_base`] reads the same table.  The table is a
/// constant of 86 kB, written by `tools/gen_tables.py`; a build without
/// the `precomputed-tables` feature leaves it out.
#[cfg(feature = "precomputed-tables")]
pub static DECAF_BASEPOINT_TABLE: &DecafBasepointTable = &DECAF_BASEPOINT_TABLE_INNER;

/// The table of [`DECAF_BASEPOINT_TABLE`] as a table of points of the
/// twisted curve: the multiples of `TWISTED_BASEPOINT_POINT`.
#[cfg(feature = "precomputed-tables")]
pub(crate) static TWISTED_BASEPOINT_TABLE: &EdwardsBasepointTable = &DECAF_BASEPOINT_TABLE_INNER.0;

/// The order of the decaf448 group, as 56 little-endian bytes:
///
/// ```text
/// ℓ = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885
/// ```
///
/// Multiplying any element by ℓ gives the identity.  The order is given as
/// bytes because it is not a [`Scalar`](crate::Scalar): scalars are the
/// integers below ℓ, and ℓ itself reduces to zero.
pub const BASEPOINT_ORDER: [u8; 56] = [
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
    0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
];

#[cfg(test)]
mod test {
    use super::*;

    use crate::edwards::EdwardsPoint;
    use crate::field::FieldElement;
    use crate::scalar::Scalar;
    use crate::traits::{Identity, IsIdentity, ValidityCheck};

    /// The integer `n` as a field element.
    fn small(n: u64) -> FieldElement {
        FieldElement::from_limbs([n, 0, 0, 0, 0, 0, 0, 0])
    }

    /// `BASEPOINT_ORDER` times a point, one bit of the order at a time.
    fn mul_by_the_order(point: &EdwardsPoint) -> EdwardsPoint {
        let mut acc = EdwardsPoint::identity();
        for i in (0..448).rev() {
            acc = acc.double();
            if (BASEPOINT_ORDER[i / 8] >> (i % 8)) & 1 == 1 {
                acc += point;
            }
        }
        acc
    }

    #[test]
    fn basepoint_is_a_point_of_the_subgroup() {
        let basepoint = TWISTED_BASEPOINT_POINT;
        assert!(basepoint.is_valid());

        // Affine, with canonical limbs.
        assert_eq!(basepoint.Z.0, FieldElement::ONE.0);
        for coordinate in [basepoint.X, basepoint.Y, basepoint.T] {
            let canonical = FieldElement::from_bytes(&coordinate.to_bytes());
            assert_eq!(coordinate.0, canonical.0);
        }
    }

    #[test]
    fn basepoint_coordinates_have_their_closed_forms() {
        // docs/decaf448-twisted.md, section 7: x and y are the non-negative roots of
        // x² = 5/4 and y² = 9/195414.
        let basepoint = TWISTED_BASEPOINT_POINT;
        assert_eq!(&small(4) * &basepoint.X.square(), small(5));
        assert_eq!(&small(195414) * &basepoint.Y.square(), small(9));
        assert!(!bool::from(basepoint.X.is_negative()));
        assert!(!bool::from(basepoint.Y.is_negative()));
        assert_eq!(basepoint.T, &basepoint.X * &basepoint.Y);

        // x = 2^447 - 2^224 - 2^223: twice x is 2^448 - 2^225 - 2^224 = p + 1 - 2^225.
        let two_to_the_225 = FieldElement::from_limbs([0, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(
            &basepoint.X + &basepoint.X,
            &FieldElement::ONE - &two_to_the_225
        );
    }

    #[test]
    fn basepoint_has_order_l() {
        // Exactly the identity: this representative of the generator has order l, and the
        // other one, which differs by the point (0, -1), has order 2l.
        assert_eq!(
            mul_by_the_order(&TWISTED_BASEPOINT_POINT),
            EdwardsPoint::identity()
        );

        let other = TWISTED_BASEPOINT_POINT
            + EdwardsPoint {
                X: FieldElement::ZERO,
                Y: FieldElement::MINUS_ONE,
                Z: FieldElement::ONE,
                T: FieldElement::ZERO,
            };
        let l_times_other = mul_by_the_order(&other);
        assert_ne!(l_times_other, EdwardsPoint::identity());
        assert_eq!(l_times_other.double(), EdwardsPoint::identity());

        // Either way the group element is the identity.
        assert!(DecafPoint(l_times_other).is_identity());
        assert!(!DECAF_BASEPOINT_POINT.is_identity());
    }

    #[test]
    fn basepoint_compresses_to_the_encoding_of_the_rfc() {
        // RFC 9496, section 5: 28 bytes of 0x66 followed by 28 bytes of 0x33.
        let mut expected = [0x66u8; 56];
        expected[28..].fill(0x33);
        assert_eq!(DECAF_BASEPOINT_COMPRESSED.to_bytes(), expected);

        assert_eq!(DECAF_BASEPOINT_POINT.compress(), DECAF_BASEPOINT_COMPRESSED);
    }

    #[test]
    fn basepoint_decompresses_to_the_other_representative() {
        let decoded = DECAF_BASEPOINT_COMPRESSED
            .decompress()
            .expect("the generator decodes");
        assert_eq!(decoded, DECAF_BASEPOINT_POINT);

        // As a curve point it is not the constant: decoding returns (-x, -y).  This is why
        // points are compared as group elements and never by coordinates.
        let basepoint = TWISTED_BASEPOINT_POINT;
        assert_ne!(decoded.0, basepoint);
        assert_eq!(&decoded.0.X * &basepoint.Z, -&(&basepoint.X * &decoded.0.Z));
        assert_eq!(&decoded.0.Y * &basepoint.Z, -&(&basepoint.Y * &decoded.0.Z));
    }

    #[test]
    fn basepoint_order_is_l() {
        // The same number as the limbs the scalar arithmetic reduces by, which are checked
        // against the decimal numeral of the RFC where they are defined.
        assert_eq!(BASEPOINT_ORDER, L.as_bytes());

        // It is the least integer that is not a scalar ...
        assert!(bool::from(
            Scalar::from_canonical_bytes(BASEPOINT_ORDER).is_none()
        ));
        assert_eq!(Scalar::from_bytes_mod_order(BASEPOINT_ORDER), Scalar::ZERO);

        // ... and one more than the largest scalar.
        let mut order_minus_one = BASEPOINT_ORDER;
        order_minus_one[0] -= 1;
        assert_eq!((-Scalar::ONE).to_bytes(), order_minus_one);
    }

    #[test]
    fn multiplying_by_the_order_gives_the_identity() {
        // (l - 1)·P + P through the public arithmetic.
        let p = DECAF_BASEPOINT_POINT * Scalar::from(0x1234_5678u32);
        assert!((p * -Scalar::ONE + p).is_identity());
        assert_eq!(p * -Scalar::ONE, -p);
    }

    // -- The precomputed tables ---------------------------------------------------------

    #[cfg(feature = "precomputed-tables")]
    mod tables {
        use super::*;

        use crate::backend::serial::curve_models::AffineNielsPoint;
        use crate::traits::BasepointTable;
        use crate::window::NafLookupTable8;

        /// Asserts that the coordinates of a table entry are fully reduced, with every
        /// limb below 2^56: the form `tools/gen_tables.py` writes.
        fn assert_canonical(entry: &AffineNielsPoint) {
            for coordinate in [entry.y_plus_x, entry.y_minus_x, entry.xy2d] {
                assert_eq!(
                    coordinate.0,
                    FieldElement::from_bytes(&coordinate.to_bytes()).0
                );
            }
        }

        #[test]
        fn basepoint_table_is_what_create_builds() {
            let built = EdwardsBasepointTable::create(&TWISTED_BASEPOINT_POINT);
            assert_eq!(built.0.len(), TWISTED_BASEPOINT_TABLE.0.len());
            for (built_part, constant_part) in built.0.iter().zip(TWISTED_BASEPOINT_TABLE.0.iter())
            {
                for (built_entry, constant_entry) in built_part.0.iter().zip(constant_part.0.iter())
                {
                    assert_eq!(built_entry, constant_entry);
                    assert_canonical(constant_entry);
                }
            }
        }

        #[test]
        fn odd_multiples_are_what_the_table_constructor_builds() {
            let built = NafLookupTable8::<AffineNielsPoint>::from(&TWISTED_BASEPOINT_POINT);
            for (built_entry, constant_entry) in built
                .0
                .iter()
                .zip(AFFINE_ODD_MULTIPLES_OF_BASEPOINT.0.iter())
            {
                assert_eq!(built_entry, constant_entry);
                assert_canonical(constant_entry);
            }
        }

        #[test]
        fn odd_multiples_are_multiples_of_the_generator() {
            // Entry j against (2j + 1)·B by repeated addition.
            let twice = TWISTED_BASEPOINT_POINT.double();
            let mut multiple = TWISTED_BASEPOINT_POINT;
            for entry in AFFINE_ODD_MULTIPLES_OF_BASEPOINT.0.iter() {
                assert_eq!(*entry, multiple.as_affine_niels());
                multiple += twice;
            }
        }

        #[test]
        fn public_table_is_the_table_of_the_generator() {
            assert_eq!(DECAF_BASEPOINT_TABLE.basepoint(), DECAF_BASEPOINT_POINT);
            // The same curve point, not merely the same element.
            assert_eq!(TWISTED_BASEPOINT_TABLE.basepoint(), TWISTED_BASEPOINT_POINT);

            // Both names are views of one table.
            assert!(core::ptr::eq(
                &DECAF_BASEPOINT_TABLE.0,
                TWISTED_BASEPOINT_TABLE
            ));
        }

        #[test]
        fn public_table_multiplies_the_generator() {
            let mut k = Scalar::from(0x0123_4567_89ab_cdefu64);
            for _ in 0..20 {
                assert_eq!(DECAF_BASEPOINT_TABLE * &k, DECAF_BASEPOINT_POINT * k);
                assert_eq!(&k * DECAF_BASEPOINT_TABLE, DECAF_BASEPOINT_POINT * k);
                k = k * k + Scalar::ONE;
            }
            assert!((DECAF_BASEPOINT_TABLE * &Scalar::ZERO).is_identity());
            assert_eq!(DECAF_BASEPOINT_TABLE * &Scalar::ONE, DECAF_BASEPOINT_POINT);
            assert_eq!(
                DECAF_BASEPOINT_TABLE * &-Scalar::ONE,
                -DECAF_BASEPOINT_POINT
            );
        }

        #[test]
        fn tables_have_their_documented_sizes() {
            assert_eq!(size_of_val(DECAF_BASEPOINT_TABLE), 86_016);
            assert_eq!(size_of_val(&AFFINE_ODD_MULTIPLES_OF_BASEPOINT), 12_288);
        }
    }
}
