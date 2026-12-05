//! Constant-time multiplication of an arbitrary point by a scalar, on the
//! vector backend.

#![allow(non_snake_case)]

/// The implementation, which the attribute compiles for AVX2 under the
/// name `spec_avx2`.
#[curve25519_dalek_derive::unsafe_target_feature_specialize("avx2")]
pub mod spec {
    use crate::backend::vector::avx2::{CachedPoint, ExtendedPoint};
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::Identity;
    use crate::window::LookupTable;

    /// Computes `scalar * point` in constant time.
    ///
    /// The method is that of the serial backend.  The scalar is read in
    /// radix 16 with signed digits,
    ///
    /// ```text
    /// s = s_0 + s_1·16 + s_2·16² + … + s_111·16^111,    -8 ≤ s_i < 8,
    /// ```
    ///
    /// and the product is evaluated from the top digit down, each digit
    /// below the top one being a step of four doublings and the addition
    /// of one of −8P, …, 8P: 444 doublings and 112 additions, after the
    /// seven additions that make the table of P, 2P, …, 8P.
    ///
    /// Nothing depends on the scalar or on the point but the values
    /// computed: the digit count is fixed, the table is read whole by
    /// [`LookupTable::select`], and the doubling and the addition have no
    /// special cases on the points this crate holds.
    pub(crate) fn mul(point: &EdwardsPoint, scalar: &Scalar) -> EdwardsPoint {
        // P, 2P, …, 8P in cached form.
        let lookup_table = LookupTable::<CachedPoint>::from(point);

        // A scalar is below ℓ < 2^446, so the top digit is at most 4 and
        // nothing is carried out of it.
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut scalar_digits = scalar.as_radix_16();

        // The top digit needs no doublings before it: start from
        // 0 + s_111·P.
        let mut Q = &ExtendedPoint::identity() + &lookup_table.select(scalar_digits[111]);
        for i in (0..111).rev() {
            Q = Q.mul_by_pow_2(4);
            Q = &Q + &lookup_table.select(scalar_digits[i]);
        }

        // The digits spell out the scalar.  The table holds multiples of
        // the caller's point and nothing of the scalar.
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(&mut scalar_digits);

        Q.into()
    }
}

// Compiled only in a build that enables AVX2 for the whole crate: the tests
// call the vector code directly.
#[cfg(all(test, target_feature = "avx2"))]
mod test {
    use super::spec_avx2::mul;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::test_support::*;
    use crate::backend::serial::scalar_mul::variable_base as serial;
    use crate::backend::vector::scalar_mul::test_support::*;
    use crate::constants;
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::Identity;

    /// The generator and points related to it, the special points, and a
    /// random point with its translate by the point of order two.
    fn points(rng: &mut StdRng) -> [EdwardsPoint; 7] {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let P = random_point(rng);
        [
            B,
            -B,
            B + two_torsion(),
            EdwardsPoint::identity(),
            two_torsion(),
            P,
            P + two_torsion(),
        ]
    }

    #[test]
    fn edge_scalars_against_the_serial_backend_and_double_and_add() {
        let mut rng = StdRng::seed_from_u64(0xab00);
        let points = points(&mut rng);
        for s in edge_scalars() {
            for P in &points {
                let product = mul(P, &s);
                assert_same_point(&product, &serial::mul(P, &s));
                assert_same_point(&product, &double_and_add(P, &s));
            }
        }
    }

    #[test]
    fn random_scalars_against_the_serial_backend_and_double_and_add() {
        let mut rng = StdRng::seed_from_u64(0xab01);
        for _ in 0..40 {
            let P = random_point(&mut rng);
            let s = random_scalar(&mut rng);
            let product = mul(&P, &s);
            assert_same_point(&product, &serial::mul(&P, &s));
            assert_same_point(&product, &double_and_add(&P, &s));
        }
    }

    #[test]
    fn zero_one_and_the_largest_scalar() {
        let mut rng = StdRng::seed_from_u64(0xab02);
        for P in points(&mut rng) {
            assert_same_point(&mul(&P, &Scalar::ZERO), &EdwardsPoint::identity());
            assert_same_point(&mul(&P, &Scalar::ONE), &P);

            // ℓ − 1, whose top digit is the largest there is.  ℓ·P is the
            // identity or the point of order two, so (ℓ − 1)·P is −P or
            // its translate.
            let largest = -Scalar::ONE;
            assert_eq!(largest.as_radix_16()[111], 4);
            let product = mul(&P, &largest);
            assert_same_point(&product, &double_and_add(&P, &largest));
            assert_same_element(&product, &-P);
        }
    }

    #[test]
    fn small_multiples() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let mut expected = EdwardsPoint::identity();
        for k in 0u8..40 {
            assert_same_point(&mul(&B, &Scalar::from(k)), &expected);
            expected += B;
        }
    }

    #[test]
    fn multiples_of_special_points() {
        let mut rng = StdRng::seed_from_u64(0xab03);
        let identity = EdwardsPoint::identity();
        for s in mixed_scalars(&mut rng, 30) {
            assert_same_point(&mul(&identity, &s), &identity);

            // The point of order two: its multiples follow the parity of
            // the scalar.
            let odd = s.as_bytes()[0] & 1 == 1;
            let expected = if odd { two_torsion() } else { identity };
            assert_same_point(&mul(&two_torsion(), &s), &expected);
        }
    }

    #[test]
    fn multiplication_is_linear() {
        let mut rng = StdRng::seed_from_u64(0xab04);
        let P = constants::TWISTED_BASEPOINT_POINT.double();
        let scalars = mixed_scalars(&mut rng, 12);
        for pair in scalars.chunks_exact(2) {
            let (a, b) = (pair[0], pair[1]);
            assert_eq!(mul(&P, &(a + b)), mul(&P, &a) + mul(&P, &b));
            assert_eq!(mul(&mul(&P, &a), &b), mul(&P, &(a * b)));
            assert_eq!(mul(&P, &-a), -mul(&P, &a));
        }
    }
}
