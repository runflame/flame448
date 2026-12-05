//! Constant-time multiplication of an arbitrary point by a scalar.

#![allow(non_snake_case)]

use crate::backend::serial::curve_models::ProjectiveNielsPoint;
use crate::edwards::EdwardsPoint;
use crate::scalar::Scalar;
use crate::traits::Identity;
use crate::window::LookupTable;

/// Computes `scalar * point` in constant time.
///
/// The scalar is read in radix 16 with signed digits,
///
/// ```text
/// s = s_0 + s_1·16 + s_2·16² + … + s_111·16^111,    -8 ≤ s_i < 8,
/// ```
///
/// and the product is evaluated by Horner's rule from the top digit down:
///
/// ```text
/// s·P = s_0·P + 16·(s_1·P + 16·(s_2·P + … + 16·s_111·P)).
/// ```
///
/// The top digit starts the sum, and each of the 111 digits below it is a
/// step of four doublings and the addition of one of the multiples
/// −8P, …, 8P, taken from a table of eight points: 444 doublings and 112
/// additions in all, after the seven additions that make the table.  The
/// sequence of field operations is the same for every scalar and every
/// point: the table is read by [`LookupTable::select`], the addition
/// formulas have no special cases on the points this crate holds, and the
/// digit count is fixed.
pub(crate) fn mul(point: &EdwardsPoint, scalar: &Scalar) -> EdwardsPoint {
    // P, 2P, …, 8P in cached form.
    let lookup_table = LookupTable::<ProjectiveNielsPoint>::from(point);

    // A scalar is below ℓ < 2^446, which is what bounds the top digit by 4
    // and lets 112 digits hold it without a carry out of the last.
    #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
    let mut scalar_digits = scalar.as_radix_16();

    // The top digit needs no doublings before it: start from 0 + s_111·P.
    let mut sum = &EdwardsPoint::identity() + &lookup_table.select(scalar_digits[111]);
    for i in (0..111).rev() {
        // 16·(sum so far).  A doubling reads projective coordinates only,
        // so the extended form is computed once, for the addition.
        let mut power = sum.as_projective().double();
        power = power.as_projective().double();
        power = power.as_projective().double();
        power = power.as_projective().double();

        sum = &power.as_extended() + &lookup_table.select(scalar_digits[i]);
    }

    // The digits spell out the scalar.  The table holds multiples of the
    // caller's point and nothing of the scalar, so it is left alone.
    #[cfg(feature = "zeroize")]
    zeroize::Zeroize::zeroize(&mut scalar_digits);

    sum.as_extended()
}

#[cfg(test)]
mod test {
    use super::*;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    use crate::constants;
    use crate::decaf::DecafPoint;
    use crate::traits::ValidityCheck;

    /// `scalar * point` by one doubling per bit and one addition per set bit.
    fn double_and_add(point: &EdwardsPoint, scalar: &Scalar) -> EdwardsPoint {
        let mut acc = EdwardsPoint::identity();
        for bit in scalar.bits_le().rev() {
            acc = acc.double();
            if bit {
                acc += point;
            }
        }
        acc
    }

    /// The scalar whose bytes are all `byte`, but for a top hexadecimal digit of zero, which
    /// keeps it below ℓ.
    fn repeated_byte(byte: u8) -> Scalar {
        let mut bytes = [byte; 56];
        bytes[55] &= 0x0f;
        Scalar::from_canonical_bytes(bytes).expect("below the order")
    }

    /// Scalars that exercise the recoding, then random ones.
    fn scalars(rng: &mut StdRng, random_count: usize) -> Vec<Scalar> {
        let mut out = vec![
            Scalar::ZERO,
            Scalar::ONE,
            Scalar::from(2u8),
            Scalar::from(7u8),
            Scalar::from(8u8),
            Scalar::from(9u8),
            Scalar::from(15u8),
            Scalar::from(16u8),
            Scalar::from(0x88u8),
            Scalar::from(u128::MAX),
            -Scalar::ONE,
            -Scalar::from(2u8),
            -Scalar::from(8u8),
            -Scalar::from(16u8),
        ];
        // Digits that stay as they are (7), digits that become negative and carry into the
        // next (8 and 15), and the two kinds in turn.
        out.extend([0x77, 0x88, 0xff, 0x78, 0x87].map(repeated_byte));
        // 0x2fff…ff: every digit carries, and the top digit becomes 3.
        let mut top = [0xffu8; 56];
        top[55] = 0x2f;
        out.push(Scalar::from_canonical_bytes(top).expect("below the order"));
        for _ in 0..random_count {
            let mut wide = [0u8; 112];
            rng.fill_bytes(&mut wide);
            out.push(Scalar::from_bytes_mod_order_wide(&wide));
        }
        out
    }

    #[test]
    fn matches_double_and_add() {
        let mut rng = StdRng::seed_from_u64(448);
        let mut bytes = [0u8; 112];
        rng.fill_bytes(&mut bytes);
        let points = [
            constants::TWISTED_BASEPOINT_POINT,
            DecafPoint::from_uniform_bytes(&bytes).0,
        ];
        for s in scalars(&mut rng, 20) {
            for P in &points {
                let product = mul(P, &s);
                assert!(product.is_valid());
                assert_eq!(product, double_and_add(P, &s), "{:?}", s);
            }
        }
    }

    #[test]
    fn the_largest_top_digit_occurs() {
        let mut top = [0xffu8; 56];
        top[55] = 0x2f;
        let s = Scalar::from_canonical_bytes(top).expect("below the order");
        assert_eq!(s.as_radix_16()[111], 3);

        // ℓ - 1 has the top digit 4: its top nibble is 3 and the digits below carry into it.
        assert_eq!((-Scalar::ONE).as_radix_16()[111], 4);
    }

    #[test]
    fn small_multiples() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let mut expected = EdwardsPoint::identity();
        for k in 0u8..40 {
            assert_eq!(mul(&B, &Scalar::from(k)), expected, "k = {}", k);
            expected += B;
        }
    }

    #[test]
    fn multiples_of_special_points() {
        let mut rng = StdRng::seed_from_u64(449);
        let identity = EdwardsPoint::identity();
        let two_torsion = EdwardsPoint {
            X: crate::field::FieldElement::ZERO,
            Y: crate::field::FieldElement::MINUS_ONE,
            Z: crate::field::FieldElement::ONE,
            T: crate::field::FieldElement::ZERO,
        };
        for s in scalars(&mut rng, 5) {
            assert_eq!(mul(&identity, &s), identity);

            // The point of order two: its multiples follow the parity of the scalar.
            let odd = s.as_bytes()[0] & 1 == 1;
            let expected = if odd { two_torsion } else { identity };
            assert_eq!(mul(&two_torsion, &s), expected);
        }
    }

    #[test]
    fn multiplication_is_linear() {
        let mut rng = StdRng::seed_from_u64(450);
        let P = constants::TWISTED_BASEPOINT_POINT.double();
        let all = scalars(&mut rng, 6);
        for pair in all.chunks_exact(2) {
            let (a, b) = (pair[0], pair[1]);
            assert_eq!(mul(&P, &(a + b)), mul(&P, &a) + mul(&P, &b));
            assert_eq!(mul(&mul(&P, &a), &b), mul(&P, &(a * b)));
            assert_eq!(mul(&P, &-a), -mul(&P, &a));
        }
    }
}
