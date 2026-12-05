// This port is based on work by Henry de Valence
// in curve25519-dalek (src/backend/serial/scalar_mul/precomputed_straus.rs).
// Copyright (c) 2019 Henry de Valence.
// See LICENSE-curve25519-dalek for the upstream license.

//! Straus's method with tables that are prepared ahead of time.

#![allow(non_snake_case)]

use alloc::vec::Vec;

use core::borrow::Borrow;
use core::cmp::Ordering;

use crate::backend::serial::curve_models::{
    AffineNielsPoint, CompletedPoint, ProjectiveNielsPoint, ProjectivePoint,
};
use crate::edwards::EdwardsPoint;
use crate::scalar::Scalar;
use crate::traits::Identity;
use crate::traits::VartimePrecomputedMultiscalarMul;
use crate::window::{NafLookupTable5, NafLookupTable8};

/// Variable-time Straus for sums in which some points are known in
/// advance.
///
/// It is the variable-time method of
/// [`Straus`](super::straus::Straus) with two kinds of tables.  A static
/// point gets the 64 odd multiples up to 127 times itself, in affine
/// cached form: a table that is costly to build and that pays for itself
/// over many sums, since a scalar in non-adjacent form of width 8 has a
/// nonzero digit about once in nine positions and an addition of an
/// affine point saves a multiplication.  A dynamic point gets, in each
/// sum, the table of eight odd multiples that plain Straus gives it.
///
/// A static table takes 64 × 192 bytes, about 12 kB for each point.
pub(crate) struct VartimePrecomputedStraus {
    static_lookup_tables: Vec<NafLookupTable8<AffineNielsPoint>>,
}

impl VartimePrecomputedMultiscalarMul for VartimePrecomputedStraus {
    type Point = EdwardsPoint;

    fn new<I>(static_points: I) -> Self
    where
        I: IntoIterator,
        I::Item: Borrow<Self::Point>,
    {
        Self {
            static_lookup_tables: static_points
                .into_iter()
                .map(|P| NafLookupTable8::<AffineNielsPoint>::from(P.borrow()))
                .collect(),
        }
    }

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
        K: IntoIterator<Item = Option<Self::Point>>,
    {
        // The width of each recoding matches the size of the tables it
        // indexes: digits below 128 for the static points, below 16 for
        // the dynamic ones.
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
            .map(|P_opt| P_opt.map(|P| NafLookupTable5::<ProjectiveNielsPoint>::from(&P)))
            .collect::<Option<Vec<_>>>()?;

        // A scalar without its point, or a point without its scalar, is a
        // mistake of the caller that must not pass for a shorter sum.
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

        let mut S = ProjectivePoint::identity();
        for j in (0..447).rev() {
            let mut R: CompletedPoint = S.double();

            for (naf, lookup_table) in dynamic_nafs.iter().zip(dynamic_lookup_tables.iter()) {
                let t_ij = naf[j];
                match t_ij.cmp(&0) {
                    Ordering::Greater => {
                        R = &R.as_extended() + &lookup_table.select(t_ij as usize);
                    }
                    Ordering::Less => {
                        R = &R.as_extended() - &lookup_table.select(-t_ij as usize);
                    }
                    Ordering::Equal => {}
                }
            }

            for (naf, lookup_table) in static_nafs.iter().zip(self.static_lookup_tables.iter()) {
                let t_ij = naf[j];
                match t_ij.cmp(&0) {
                    Ordering::Greater => {
                        R = &R.as_extended() + &lookup_table.select(t_ij as usize);
                    }
                    Ordering::Less => {
                        R = &R.as_extended() - &lookup_table.select(-t_ij as usize);
                    }
                    Ordering::Equal => {}
                }
            }

            S = R.as_projective();
        }

        Some(S.as_extended())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::test_support::*;
    use crate::constants;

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

    #[test]
    fn static_points_only() {
        let mut rng = StdRng::seed_from_u64(0x57c0);
        for (scalars, points) in edge_cases(&mut rng) {
            let precomputation = VartimePrecomputedStraus::new(&points);
            let expected = sum_of_products(&scalars, &points);

            assert_same_element(&mixed(&precomputation, &scalars, &[], &[]), &expected);
            assert_same_element(&precomputation.vartime_multiscalar_mul(&scalars), &expected);
        }
    }

    #[test]
    fn dynamic_points_only() {
        let mut rng = StdRng::seed_from_u64(0x57c1);
        let no_points: [EdwardsPoint; 0] = [];
        let precomputation = VartimePrecomputedStraus::new(no_points);
        for (scalars, points) in edge_cases(&mut rng) {
            let expected = sum_of_products(&scalars, &points);
            assert_same_element(&mixed(&precomputation, &[], &scalars, &points), &expected);
        }
    }

    #[test]
    fn static_and_dynamic_points() {
        let mut rng = StdRng::seed_from_u64(0x57c2);
        let cases = edge_cases(&mut rng);
        // Each case as the static part, with the next one as the dynamic part.
        for (static_case, dynamic_case) in cases.iter().zip(cases.iter().skip(1)) {
            let (static_scalars, static_points) = static_case;
            let (dynamic_scalars, dynamic_points) = dynamic_case;
            let precomputation = VartimePrecomputedStraus::new(static_points);
            let expected = sum_of_products(static_scalars, static_points)
                + sum_of_products(dynamic_scalars, dynamic_points);

            assert_same_element(
                &mixed(
                    &precomputation,
                    static_scalars,
                    dynamic_scalars,
                    dynamic_points,
                ),
                &expected,
            );
            assert_same_element(
                &precomputation.vartime_mixed_multiscalar_mul(
                    static_scalars,
                    dynamic_scalars,
                    dynamic_points,
                ),
                &expected,
            );
        }
    }

    #[test]
    fn sums_of_many_sizes() {
        let mut rng = StdRng::seed_from_u64(0x57c3);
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
        ] {
            let (static_scalars, dynamic_scalars) =
                scalars[..static_count + dynamic_count].split_at(static_count);
            let (static_points, dynamic_points) =
                points[..static_count + dynamic_count].split_at(static_count);
            let precomputation = VartimePrecomputedStraus::new(static_points);
            let expected = sum_of_products(static_scalars, static_points)
                + sum_of_products(dynamic_scalars, dynamic_points);

            assert_same_element(
                &mixed(
                    &precomputation,
                    static_scalars,
                    dynamic_scalars,
                    dynamic_points,
                ),
                &expected,
            );
        }
    }

    #[test]
    fn one_precomputation_serves_many_sums() {
        let mut rng = StdRng::seed_from_u64(0x57c4);
        let static_points = mixed_points(&mut rng, 6);
        let precomputation = VartimePrecomputedStraus::new(&static_points);

        for dynamic_count in 0..5 {
            let static_scalars = mixed_scalars(&mut rng, 6);
            let dynamic_scalars = mixed_scalars(&mut rng, dynamic_count);
            let dynamic_points = mixed_points(&mut rng, dynamic_count);
            let expected = sum_of_products(&static_scalars, &static_points)
                + sum_of_products(&dynamic_scalars, &dynamic_points);

            assert_same_element(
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
        // In non-adjacent form of width 8 the digits ±127 select the last entry of a
        // static table: 127 itself, and 129 = 256 - 127.
        let mut rng = StdRng::seed_from_u64(0x57c5);
        let P = random_point(&mut rng);
        let precomputation = VartimePrecomputedStraus::new([P]);

        for (k, low_digit) in [(127u16, 127i8), (129, -127), (1, 1), (255, -1)] {
            let s = Scalar::from(k);
            assert_eq!(s.non_adjacent_form(8)[0], low_digit);
            assert_same_element(&mixed(&precomputation, &[s], &[], &[]), &(P * s));
            assert_same_element(&mixed(&precomputation, &[-s], &[], &[]), &(P * -s));
        }
    }

    #[test]
    fn a_missing_dynamic_point_gives_none() {
        let mut rng = StdRng::seed_from_u64(0x57c6);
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
