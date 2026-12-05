// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/vector/scalar_mul/vartime_double_base.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Variable-time computation of a·A + b·B for the generator B, on the
//! vector backend.

#![allow(non_snake_case)]

/// The implementation, which the attribute compiles for AVX2 under the
/// name `spec_avx2`.
#[curve25519_dalek_derive::unsafe_target_feature_specialize("avx2")]
pub mod spec {
    use core::cmp::Ordering;

    #[cfg(feature = "precomputed-tables")]
    use crate::backend::vector::avx2::constants::BASEPOINT_ODD_LOOKUP_TABLE;
    use crate::backend::vector::avx2::{CachedPoint, ExtendedPoint};
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::Identity;
    use crate::window::NafLookupTable5;

    /// Computes a·A + b·B in variable time, where B is the generator
    /// `TWISTED_BASEPOINT_POINT`.
    ///
    /// The method is that of the serial backend.  Both scalars are put in
    /// non-adjacent form and the two products share one chain of
    /// doublings.  The point A gets a table of its odd multiples up to
    /// 15A, built here.  With the `precomputed-tables` feature the odd
    /// multiples of the generator up to 127B are a constant of this
    /// backend, and b is recoded with width 8; without it the generator is
    /// treated like A.
    ///
    /// The chain starts at the highest position where either scalar has a
    /// nonzero digit.  Running time and memory accesses depend on both
    /// scalars.
    pub(crate) fn mul(a: &Scalar, A: &EdwardsPoint, b: &Scalar) -> EdwardsPoint {
        let a_naf = a.non_adjacent_form(5);

        #[cfg(feature = "precomputed-tables")]
        let b_naf = b.non_adjacent_form(8);
        #[cfg(not(feature = "precomputed-tables"))]
        let b_naf = b.non_adjacent_form(5);

        // The highest position with something to add, or 0 if both
        // scalars are zero.
        let top = (0..447)
            .rev()
            .find(|&i| a_naf[i] != 0 || b_naf[i] != 0)
            .unwrap_or(0);

        let table_A = NafLookupTable5::<CachedPoint>::from(A);

        #[cfg(feature = "precomputed-tables")]
        let table_B = &BASEPOINT_ODD_LOOKUP_TABLE;
        #[cfg(not(feature = "precomputed-tables"))]
        let table_B =
            &NafLookupTable5::<CachedPoint>::from(&crate::constants::TWISTED_BASEPOINT_POINT);

        let mut Q = ExtendedPoint::identity();
        for i in (0..=top).rev() {
            Q = Q.double();

            match a_naf[i].cmp(&0) {
                Ordering::Greater => Q = &Q + &table_A.select(a_naf[i] as usize),
                Ordering::Less => Q = &Q - &table_A.select(-a_naf[i] as usize),
                Ordering::Equal => {}
            }

            match b_naf[i].cmp(&0) {
                Ordering::Greater => Q = &Q + &table_B.select(b_naf[i] as usize),
                Ordering::Less => Q = &Q - &table_B.select(-b_naf[i] as usize),
                Ordering::Equal => {}
            }
        }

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
    use crate::backend::serial::scalar_mul::vartime_double_base as serial;
    use crate::backend::vector::scalar_mul::test_support::*;
    use crate::constants;
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::Identity;

    /// Compares one computation with the serial algorithm and with the sum
    /// taken bit by bit.
    #[track_caller]
    fn check(a: &Scalar, A: &EdwardsPoint, b: &Scalar) {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let sum = mul(a, A, b);
        assert_same_point(&sum, &serial::mul(a, A, b));
        assert_same_point(&sum, &naive_sum(&[*a, *b], &[*A, B]));
    }

    #[test]
    fn every_pair_of_edge_scalars() {
        let mut rng = StdRng::seed_from_u64(0xdb10);
        let A = random_point(&mut rng);
        let edges = edge_scalars();
        for a in &edges {
            for b in &edges {
                check(a, &A, b);
            }
        }
    }

    #[test]
    fn random_scalars_and_points() {
        let mut rng = StdRng::seed_from_u64(0xdb11);
        for _ in 0..40 {
            let A = random_point(&mut rng);
            let a = random_scalar(&mut rng);
            let b = random_scalar(&mut rng);
            check(&a, &A, &b);
        }
    }

    #[test]
    fn special_points() {
        let mut rng = StdRng::seed_from_u64(0xdb12);
        let B = constants::TWISTED_BASEPOINT_POINT;
        let points = [
            EdwardsPoint::identity(),
            two_torsion(),
            B,
            -B,
            B + two_torsion(),
            B.double(),
        ];
        let mut scalars = mixed_scalars(&mut rng, 12);
        scalars.push(Scalar::ZERO);
        for A in &points {
            for pair in scalars.windows(2) {
                check(&pair[0], A, &pair[1]);
            }
        }
    }

    #[test]
    fn one_term_at_a_time() {
        let mut rng = StdRng::seed_from_u64(0xdb13);
        let B = constants::TWISTED_BASEPOINT_POINT;
        let A = random_point(&mut rng);
        let zero = Scalar::ZERO;

        // Nothing at all: the chain has no position to start from.
        assert_same_point(&mul(&zero, &A, &zero), &EdwardsPoint::identity());
        assert_same_point(&mul(&Scalar::ONE, &A, &zero), &A);
        assert_same_point(&mul(&zero, &A, &Scalar::ONE), &B);

        for s in mixed_scalars(&mut rng, 30) {
            assert_same_point(&mul(&s, &A, &zero), &double_and_add(&A, &s));
            assert_same_point(&mul(&zero, &A, &s), &double_and_add(&B, &s));
        }
    }

    #[test]
    fn sums_that_cancel() {
        let mut rng = StdRng::seed_from_u64(0xdb14);
        let B = constants::TWISTED_BASEPOINT_POINT;
        for s in mixed_scalars(&mut rng, 12) {
            // s·(−B) + s·B and (−s)·B + s·B.
            assert_same_point(&mul(&s, &-B, &s), &EdwardsPoint::identity());
            assert_same_point(&mul(&-s, &B, &s), &EdwardsPoint::identity());
            // The check of a Schnorr signature: s·B − c·(x·B) for
            // s = r + c·x.
            let (x, r, c) = (
                random_scalar(&mut rng),
                random_scalar(&mut rng),
                random_scalar(&mut rng),
            );
            let X = double_and_add(&B, &x);
            assert_same_point(&mul(&-c, &X, &(r + c * x)), &double_and_add(&B, &r));
        }
    }

    #[test]
    fn digits_of_the_generator_use_the_whole_table() {
        // The largest digit of the recoding of b: 127 with the constant
        // table of 64 odd multiples, 15 with the table of eight that is
        // built otherwise.
        let mut rng = StdRng::seed_from_u64(0xdb15);
        let A = random_point(&mut rng);
        let a = random_scalar(&mut rng);

        for k in [15u16, 17, 127, 129, 255, 257] {
            let b = Scalar::from(k);
            check(&a, &A, &b);
            check(&a, &A, &-b);
            check(&Scalar::ZERO, &A, &b);
        }
    }
}
