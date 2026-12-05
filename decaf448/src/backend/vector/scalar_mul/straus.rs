// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/vector/scalar_mul/straus.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Straus's method for a sum of products, on the vector backend.

#![allow(non_snake_case)]

/// The implementation, which the attribute compiles for AVX2 under the
/// name `spec_avx2`.
#[curve25519_dalek_derive::unsafe_target_feature_specialize("avx2")]
pub mod spec {
    use alloc::vec::Vec;

    use core::borrow::Borrow;
    use core::cmp::Ordering;

    use crate::backend::vector::avx2::{CachedPoint, ExtendedPoint};
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::Identity;
    use crate::traits::MultiscalarMul;
    use crate::traits::VartimeMultiscalarMul;
    use crate::window::{LookupTable, NafLookupTable5};

    /// Multiscalar multiplication by Straus's method: one chain of
    /// doublings for all the products of a sum, and a table of small
    /// multiples for each point.
    ///
    /// The `Straus` of the serial backend describes the method.  This copy
    /// exists because the tables and the running sum are of other types
    /// here: the sum stays an extended point throughout, where the serial
    /// code moves it between curve models, and the tables hold the cached
    /// points of this backend.
    pub(crate) struct Straus {}

    impl MultiscalarMul for Straus {
        type Point = EdwardsPoint;

        /// Constant-time Straus with a fixed window of four bits.
        ///
        /// Each scalar is recoded into 112 signed radix-16 digits and each
        /// point gets a table of its multiples up to 8P.  For every digit
        /// position, from the top down, the sum is doubled four times and
        /// the product of each point and its digit at that position is
        /// added, selected from the table of the point in constant time.
        ///
        /// The sequence of operations depends on the number of points and
        /// on nothing else.  The caller makes sure that there are as many
        /// scalars as points.
        fn multiscalar_mul<I, J>(scalars: I, points: J) -> EdwardsPoint
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator,
            J::Item: Borrow<EdwardsPoint>,
        {
            let lookup_tables: Vec<_> = points
                .into_iter()
                .map(|point| LookupTable::<CachedPoint>::from(point.borrow()))
                .collect();

            // The digits spell out the scalars, and they live on the heap:
            // they are wiped below, once the sum is done.
            #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
            let mut scalar_digits: Vec<_> = scalars
                .into_iter()
                .map(|s| s.borrow().as_radix_16())
                .collect();

            let mut Q = ExtendedPoint::identity();
            for j in (0..112).rev() {
                Q = Q.mul_by_pow_2(4);
                for (s_i, lookup_table_i) in scalar_digits.iter().zip(lookup_tables.iter()) {
                    // Q = Q + s_(i,j)·P_i
                    Q = &Q + &lookup_table_i.select(s_i[j]);
                }
            }

            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(&mut scalar_digits);

            Q.into()
        }
    }

    impl VartimeMultiscalarMul for Straus {
        type Point = EdwardsPoint;

        /// Variable-time Straus with scalars in non-adjacent form of
        /// width 5.
        ///
        /// One doubling per bit position, followed by the additions of
        /// that position: each point has a table of its eight odd
        /// multiples up to 15P, and a nonzero digit adds or subtracts one
        /// of them.
        ///
        /// Zero digits are skipped and tables are indexed by the digits:
        /// the running time and the memory accesses depend on the scalars.
        ///
        /// The caller makes sure that there are as many scalars as points.
        fn optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<EdwardsPoint>
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator<Item = Option<EdwardsPoint>>,
        {
            let nafs: Vec<_> = scalars
                .into_iter()
                .map(|c| c.borrow().non_adjacent_form(5))
                .collect();

            let lookup_tables = points
                .into_iter()
                .map(|P_opt| P_opt.map(|P| NafLookupTable5::<CachedPoint>::from(&P)))
                .collect::<Option<Vec<_>>>()?;

            let mut Q = ExtendedPoint::identity();
            for i in (0..447).rev() {
                Q = Q.double();

                for (naf, lookup_table) in nafs.iter().zip(lookup_tables.iter()) {
                    match naf[i].cmp(&0) {
                        Ordering::Greater => {
                            Q = &Q + &lookup_table.select(naf[i] as usize);
                        }
                        Ordering::Less => {
                            Q = &Q - &lookup_table.select(-naf[i] as usize);
                        }
                        Ordering::Equal => {}
                    }
                }
            }

            Some(Q.into())
        }
    }
}

// Compiled only in a build that enables AVX2 for the whole crate: the tests
// call the vector code directly.
#[cfg(all(test, target_feature = "avx2"))]
mod test {
    use super::spec_avx2::Straus;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::straus::Straus as SerialStraus;
    use crate::backend::serial::scalar_mul::test_support::*;
    use crate::backend::vector::scalar_mul::test_support::*;
    use crate::constants;
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::{Identity, MultiscalarMul, VartimeMultiscalarMul};

    /// The variable-time sum of points that are all present.
    fn vartime(scalars: &[Scalar], points: &[EdwardsPoint]) -> EdwardsPoint {
        Straus::optional_multiscalar_mul(scalars, points.iter().map(|P| Some(*P)))
            .expect("every point is present")
    }

    /// Compares both sums of this module with those of the serial backend
    /// and with the sum taken bit by bit.
    #[track_caller]
    fn check(scalars: &[Scalar], points: &[EdwardsPoint]) {
        let constant_time = Straus::multiscalar_mul(scalars, points);
        let variable_time = vartime(scalars, points);

        assert_same_point(
            &constant_time,
            &SerialStraus::multiscalar_mul(scalars, points),
        );
        assert_same_point(
            &variable_time,
            &SerialStraus::vartime_multiscalar_mul(scalars, points),
        );

        let expected = naive_sum(scalars, points);
        assert_same_point(&constant_time, &expected);
        assert_same_point(&variable_time, &expected);
    }

    #[test]
    fn edge_cases_of_the_sums() {
        let mut rng = StdRng::seed_from_u64(0x57b0);
        for (scalars, points) in edge_cases(&mut rng) {
            check(&scalars, &points);
        }
    }

    #[test]
    fn sums_of_every_small_size() {
        let mut rng = StdRng::seed_from_u64(0x57b1);
        for size in 0..=24 {
            let scalars = mixed_scalars(&mut rng, size);
            let points = mixed_points(&mut rng, size);
            check(&scalars, &points);
        }
    }

    #[test]
    fn sums_of_hundreds_of_products() {
        // Among the sizes are those around the one at which the caller
        // turns to Pippenger's method.
        let mut rng = StdRng::seed_from_u64(0x57b2);
        let scalars = mixed_scalars(&mut rng, 400);
        let points = mixed_points(&mut rng, 400);
        for size in [100, 349, 350, 351, 400] {
            check(&scalars[..size], &points[..size]);
        }
    }

    #[test]
    fn empty_sum_is_the_identity() {
        let no_scalars: [Scalar; 0] = [];
        let no_points: [EdwardsPoint; 0] = [];
        assert_same_point(
            &Straus::multiscalar_mul(no_scalars, no_points),
            &EdwardsPoint::identity(),
        );
        assert_same_point(&vartime(&no_scalars, &no_points), &EdwardsPoint::identity());
    }

    #[test]
    fn single_product_is_the_scalar_multiplication() {
        let mut rng = StdRng::seed_from_u64(0x57b3);
        let P = random_point(&mut rng);
        for s in edge_scalars() {
            let expected = double_and_add(&P, &s);
            assert_same_point(&Straus::multiscalar_mul([s], [P]), &expected);
            assert_same_point(&vartime(&[s], &[P]), &expected);
        }
    }

    #[test]
    fn zero_one_and_the_largest_scalar_on_special_points() {
        let mut rng = StdRng::seed_from_u64(0x57b4);
        let P = random_point(&mut rng);
        let points = [
            EdwardsPoint::identity(),
            two_torsion(),
            constants::TWISTED_BASEPOINT_POINT,
            P,
            P,
            P + two_torsion(),
        ];
        for s in [Scalar::ZERO, Scalar::ONE, -Scalar::ONE] {
            check(&[s; 6], &points);
        }
        check(
            &[
                Scalar::ZERO,
                Scalar::ONE,
                -Scalar::ONE,
                Scalar::ONE,
                -Scalar::ONE,
                Scalar::ZERO,
            ],
            &points,
        );
    }

    #[test]
    fn items_may_be_owned_or_borrowed() {
        let mut rng = StdRng::seed_from_u64(0x57b5);
        let scalars = mixed_scalars(&mut rng, 4);
        let points = mixed_points(&mut rng, 4);
        let expected = naive_sum(&scalars, &points);

        assert_same_point(
            &Straus::multiscalar_mul(scalars.iter(), points.iter()),
            &expected,
        );
        assert_same_point(
            &Straus::multiscalar_mul(scalars.clone(), points.clone()),
            &expected,
        );
        assert_same_point(
            &Straus::vartime_multiscalar_mul(scalars.iter(), points.iter()),
            &expected,
        );
        assert_same_point(
            &Straus::vartime_multiscalar_mul(scalars.clone(), points.clone()),
            &expected,
        );
    }

    #[test]
    fn a_missing_point_gives_none() {
        let mut rng = StdRng::seed_from_u64(0x57b6);
        let scalars = mixed_scalars(&mut rng, 5);
        let points = mixed_points(&mut rng, 5);

        for missing in 0..5 {
            let with_a_gap =
                points
                    .iter()
                    .enumerate()
                    .map(|(i, P)| if i == missing { None } else { Some(*P) });
            assert!(Straus::optional_multiscalar_mul(&scalars, with_a_gap).is_none());
        }
        assert!(Straus::optional_multiscalar_mul([Scalar::ONE], [None]).is_none());

        // Even where the scalar is zero: the point was to be decoded and
        // was not.
        let B = constants::TWISTED_BASEPOINT_POINT;
        assert!(
            Straus::optional_multiscalar_mul([Scalar::ONE, Scalar::ZERO], [Some(B), None])
                .is_none()
        );

        // With every point present the optional form is the sum.
        let all: Vec<Option<EdwardsPoint>> = points.iter().map(|P| Some(*P)).collect();
        assert_same_point(
            &Straus::optional_multiscalar_mul(&scalars, all).expect("every point is present"),
            &naive_sum(&scalars, &points),
        );
    }

    #[test]
    fn linear_combinations_of_the_generator() {
        // 1·B + 2·(2B) + 3·(3B) + … + 10·(10B) = 385·B.
        let B = constants::TWISTED_BASEPOINT_POINT;
        let scalars: Vec<Scalar> = (1u8..=10).map(Scalar::from).collect();
        let mut points = Vec::with_capacity(10);
        let mut multiple = B;
        for _ in 0..10 {
            points.push(multiple);
            multiple += B;
        }
        let expected = double_and_add(&B, &Scalar::from(385u16));

        assert_same_point(&Straus::multiscalar_mul(&scalars, &points), &expected);
        assert_same_point(&vartime(&scalars, &points), &expected);
    }
}
