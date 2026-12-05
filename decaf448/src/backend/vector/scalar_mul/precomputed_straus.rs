// This port is based on work by Henry de Valence
// in curve25519-dalek (src/backend/vector/scalar_mul/precomputed_straus.rs).
// Copyright (c) 2019 Henry de Valence.
// See LICENSE-curve25519-dalek for the upstream license.

//! Straus's method with tables that are prepared ahead of time, on the
//! vector backend.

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
    use crate::traits::VartimePrecomputedMultiscalarMul;
    use crate::window::{NafLookupTable5, NafLookupTable8};

    /// Variable-time Straus for sums in which some points are known in
    /// advance.
    ///
    /// As in the serial backend, a static point gets the 64 odd multiples
    /// up to 127 times itself, which serve scalars in non-adjacent form of
    /// width 8, and a dynamic point gets, in each sum, the eight odd
    /// multiples of width 5.  Both kinds of table hold cached points of
    /// the vector form.  There is no affine variant here: the four
    /// products of an addition are made at once whatever Z is, so a table
    /// with Z = 1 would save nothing.
    ///
    /// A static table takes 64 × 256 bytes, about 16 kB for each point.
    pub(crate) struct VartimePrecomputedStraus {
        static_lookup_tables: Vec<NafLookupTable8<CachedPoint>>,
    }

    impl VartimePrecomputedMultiscalarMul for VartimePrecomputedStraus {
        type Point = EdwardsPoint;

        fn new<I>(static_points: I) -> Self
        where
            I: IntoIterator,
            I::Item: Borrow<EdwardsPoint>,
        {
            Self {
                static_lookup_tables: static_points
                    .into_iter()
                    .map(|P| NafLookupTable8::<CachedPoint>::from(P.borrow()))
                    .collect(),
            }
        }

        fn optional_mixed_multiscalar_mul<I, J, K>(
            &self,
            static_scalars: I,
            dynamic_scalars: J,
            dynamic_points: K,
        ) -> Option<EdwardsPoint>
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator,
            J::Item: Borrow<Scalar>,
            K: IntoIterator<Item = Option<EdwardsPoint>>,
        {
            // The width of each recoding matches the size of the tables
            // it indexes: digits below 128 for the static points, below
            // 16 for the dynamic ones.
            let static_nafs: Vec<_> = static_scalars
                .into_iter()
                .map(|c| c.borrow().non_adjacent_form(8))
                .collect();
            let dynamic_nafs: Vec<_> = dynamic_scalars
                .into_iter()
                .map(|c| c.borrow().non_adjacent_form(5))
                .collect();

            let dynamic_lookup_tables = dynamic_points
                .into_iter()
                .map(|P_opt| P_opt.map(|P| NafLookupTable5::<CachedPoint>::from(&P)))
                .collect::<Option<Vec<_>>>()?;

            // A scalar without its point, or a point without its scalar,
            // is a mistake of the caller that must not pass for a shorter
            // sum.
            assert_eq!(
                self.static_lookup_tables.len(),
                static_nafs.len(),
                "one scalar is needed for each static point"
            );
            assert_eq!(
                dynamic_lookup_tables.len(),
                dynamic_nafs.len(),
                "one scalar is needed for each dynamic point"
            );

            let mut R = ExtendedPoint::identity();
            for j in (0..447).rev() {
                R = R.double();

                for (naf, lookup_table) in dynamic_nafs.iter().zip(dynamic_lookup_tables.iter()) {
                    let t_ij = naf[j];
                    match t_ij.cmp(&0) {
                        Ordering::Greater => {
                            R = &R + &lookup_table.select(t_ij as usize);
                        }
                        Ordering::Less => {
                            R = &R - &lookup_table.select(-t_ij as usize);
                        }
                        Ordering::Equal => {}
                    }
                }

                for (naf, lookup_table) in static_nafs.iter().zip(self.static_lookup_tables.iter())
                {
                    let t_ij = naf[j];
                    match t_ij.cmp(&0) {
                        Ordering::Greater => {
                            R = &R + &lookup_table.select(t_ij as usize);
                        }
                        Ordering::Less => {
                            R = &R - &lookup_table.select(-t_ij as usize);
                        }
                        Ordering::Equal => {}
                    }
                }
            }

            Some(R.into())
        }
    }
}

// Compiled only in a build that enables AVX2 for the whole crate: the tests
// call the vector code directly.
#[cfg(all(test, target_feature = "avx2"))]
mod test {
    use super::spec_avx2::VartimePrecomputedStraus;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::precomputed_straus::VartimePrecomputedStraus as SerialPrecomputedStraus;
    use crate::backend::serial::scalar_mul::test_support::*;
    use crate::backend::vector::scalar_mul::test_support::*;
    use crate::constants;
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::{Identity, VartimePrecomputedMultiscalarMul};

    /// The mixed sum of points that are all present.
    fn mixed(
        precomputation: &VartimePrecomputedStraus,
        static_scalars: &[Scalar],
        dynamic_scalars: &[Scalar],
        dynamic_points: &[EdwardsPoint],
    ) -> EdwardsPoint {
        precomputation
            .optional_mixed_multiscalar_mul(
                static_scalars,
                dynamic_scalars,
                dynamic_points.iter().map(|P| Some(*P)),
            )
            .expect("every point is present")
    }

    /// Compares one mixed sum with that of the serial backend and with the
    /// sum taken bit by bit.
    #[track_caller]
    fn check(
        static_scalars: &[Scalar],
        static_points: &[EdwardsPoint],
        dynamic_scalars: &[Scalar],
        dynamic_points: &[EdwardsPoint],
    ) {
        let precomputation = VartimePrecomputedStraus::new(static_points);
        let sum = mixed(
            &precomputation,
            static_scalars,
            dynamic_scalars,
            dynamic_points,
        );

        let serial = SerialPrecomputedStraus::new(static_points).vartime_mixed_multiscalar_mul(
            static_scalars,
            dynamic_scalars,
            dynamic_points,
        );
        assert_same_point(&sum, &serial);

        let expected =
            naive_sum(static_scalars, static_points) + naive_sum(dynamic_scalars, dynamic_points);
        assert_same_point(&sum, &expected);
    }

    #[test]
    fn static_points_only() {
        let mut rng = StdRng::seed_from_u64(0x57d0);
        for (scalars, points) in edge_cases(&mut rng) {
            check(&scalars, &points, &[], &[]);

            // The provided method for sums without dynamic points.
            let precomputation = VartimePrecomputedStraus::new(&points);
            assert_same_point(
                &precomputation.vartime_multiscalar_mul(&scalars),
                &naive_sum(&scalars, &points),
            );
        }
    }

    #[test]
    fn dynamic_points_only() {
        let mut rng = StdRng::seed_from_u64(0x57d1);
        for (scalars, points) in edge_cases(&mut rng) {
            check(&[], &[], &scalars, &points);
        }
    }

    #[test]
    fn static_and_dynamic_points() {
        let mut rng = StdRng::seed_from_u64(0x57d2);
        let cases = edge_cases(&mut rng);
        // Each case as the static part, with the next one as the dynamic
        // part.
        for (static_case, dynamic_case) in cases.iter().zip(cases.iter().skip(1)) {
            let (static_scalars, static_points) = static_case;
            let (dynamic_scalars, dynamic_points) = dynamic_case;
            check(
                static_scalars,
                static_points,
                dynamic_scalars,
                dynamic_points,
            );

            // The provided method that takes the dynamic points as they
            // are.
            let precomputation = VartimePrecomputedStraus::new(static_points);
            assert_same_point(
                &precomputation.vartime_mixed_multiscalar_mul(
                    static_scalars,
                    dynamic_scalars,
                    dynamic_points,
                ),
                &(naive_sum(static_scalars, static_points)
                    + naive_sum(dynamic_scalars, dynamic_points)),
            );
        }
    }

    #[test]
    fn sums_of_many_sizes() {
        let mut rng = StdRng::seed_from_u64(0x57d3);
        let scalars = mixed_scalars(&mut rng, 320);
        let points = mixed_points(&mut rng, 320);

        for (static_count, dynamic_count) in [
            (0, 0),
            (1, 0),
            (0, 1),
            (1, 1),
            (2, 1),
            (1, 2),
            (3, 3),
            (17, 5),
            (5, 17),
            (120, 200),
            (200, 120),
            (320, 0),
            (0, 320),
        ] {
            let (static_scalars, dynamic_scalars) =
                scalars[..static_count + dynamic_count].split_at(static_count);
            let (static_points, dynamic_points) =
                points[..static_count + dynamic_count].split_at(static_count);
            check(
                static_scalars,
                static_points,
                dynamic_scalars,
                dynamic_points,
            );
        }
    }

    #[test]
    fn one_precomputation_serves_many_sums() {
        let mut rng = StdRng::seed_from_u64(0x57d4);
        let static_points = mixed_points(&mut rng, 6);
        let precomputation = VartimePrecomputedStraus::new(&static_points);

        for dynamic_count in 0..5 {
            let static_scalars = mixed_scalars(&mut rng, 6);
            let dynamic_scalars = mixed_scalars(&mut rng, dynamic_count);
            let dynamic_points = mixed_points(&mut rng, dynamic_count);
            let expected = naive_sum(&static_scalars, &static_points)
                + naive_sum(&dynamic_scalars, &dynamic_points);

            assert_same_point(
                &mixed(
                    &precomputation,
                    &static_scalars,
                    &dynamic_scalars,
                    &dynamic_points,
                ),
                &expected,
            );
        }
    }

    #[test]
    fn static_digits_use_the_whole_table() {
        // In non-adjacent form of width 8 the digits ±127 select the last
        // entry of a static table: 127 itself, and 129 = 256 - 127.
        let mut rng = StdRng::seed_from_u64(0x57d5);
        let P = random_point(&mut rng);
        let precomputation = VartimePrecomputedStraus::new([P]);

        for (k, low_digit) in [(127u16, 127i8), (129, -127), (1, 1), (255, -1)] {
            let s = Scalar::from(k);
            assert_eq!(s.non_adjacent_form(8)[0], low_digit);
            assert_same_point(
                &mixed(&precomputation, &[s], &[], &[]),
                &double_and_add(&P, &s),
            );
            assert_same_point(
                &mixed(&precomputation, &[-s], &[], &[]),
                &double_and_add(&P, &-s),
            );
        }
    }

    #[test]
    fn zero_one_and_the_largest_scalar_on_special_points() {
        let mut rng = StdRng::seed_from_u64(0x57d6);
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
            check(&[s; 6], &points, &[s; 6], &points);
        }
    }

    #[test]
    fn a_missing_dynamic_point_gives_none() {
        let mut rng = StdRng::seed_from_u64(0x57d7);
        let static_points = mixed_points(&mut rng, 2);
        let static_scalars = mixed_scalars(&mut rng, 2);
        let dynamic_points = mixed_points(&mut rng, 3);
        let dynamic_scalars = mixed_scalars(&mut rng, 3);
        let precomputation = VartimePrecomputedStraus::new(&static_points);

        for missing in 0..3 {
            let with_a_gap =
                dynamic_points
                    .iter()
                    .enumerate()
                    .map(|(i, P)| if i == missing { None } else { Some(*P) });
            let sum = precomputation.optional_mixed_multiscalar_mul(
                &static_scalars,
                &dynamic_scalars,
                with_a_gap,
            );
            assert!(sum.is_none());
        }

        // The missing point is found before the lengths are compared.
        let sum = precomputation.optional_mixed_multiscalar_mul(
            &static_scalars[..1],
            &dynamic_scalars,
            [None],
        );
        assert!(sum.is_none());
    }

    #[test]
    #[should_panic(expected = "one scalar is needed for each static point")]
    fn too_few_static_scalars_panic() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let precomputation = VartimePrecomputedStraus::new([B, B.double()]);
        let _ = precomputation.vartime_multiscalar_mul([Scalar::ONE]);
    }

    #[test]
    #[should_panic(expected = "one scalar is needed for each static point")]
    fn too_many_static_scalars_panic() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let precomputation = VartimePrecomputedStraus::new([B]);
        let _ = precomputation.vartime_multiscalar_mul([Scalar::ONE, Scalar::ONE]);
    }

    #[test]
    #[should_panic(expected = "one scalar is needed for each dynamic point")]
    fn too_few_dynamic_scalars_panic() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let precomputation = VartimePrecomputedStraus::new([B]);
        let _ = precomputation.vartime_mixed_multiscalar_mul(
            [Scalar::ONE],
            [Scalar::ONE],
            [B, B.double()],
        );
    }

    #[test]
    #[should_panic(expected = "one scalar is needed for each dynamic point")]
    fn too_many_dynamic_scalars_panic() {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let precomputation = VartimePrecomputedStraus::new([B]);
        let _ = precomputation.vartime_mixed_multiscalar_mul(
            [Scalar::ONE],
            [Scalar::ONE, Scalar::ONE],
            [B],
        );
    }
}
