// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/serial/scalar_mul/vartime_double_base.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Variable-time computation of a·A + b·B for the generator B.

#![allow(non_snake_case)]

use core::cmp::Ordering;

use crate::backend::serial::curve_models::{ProjectiveNielsPoint, ProjectivePoint};
use crate::constants;
use crate::edwards::EdwardsPoint;
use crate::scalar::Scalar;
use crate::traits::Identity;
use crate::window::NafLookupTable5;

/// Computes a·A + b·B in variable time, where B is the generator
/// [`TWISTED_BASEPOINT_POINT`](constants::TWISTED_BASEPOINT_POINT).
///
/// This is the combination that the verification of a Schnorr signature
/// evaluates.  Both scalars are put in non-adjacent form and the two
/// products share one chain of doublings, as in Straus's method.  The
/// point A gets a table of its odd multiples up to 15A, built here.  With
/// the `precomputed-tables` feature the generator has a constant table of
/// its odd multiples up to 127B in affine form, so that b is recoded with
/// width 8: fewer additions, and cheaper ones.  Without the feature the
/// generator is treated like A.
///
/// The chain starts at the highest position where either scalar has a
/// nonzero digit, so small scalars finish early.  Running time and memory
/// accesses depend on both scalars.
pub(crate) fn mul(a: &Scalar, A: &EdwardsPoint, b: &Scalar) -> EdwardsPoint {
    let a_naf = a.non_adjacent_form(5);

    #[cfg(feature = "precomputed-tables")]
    let b_naf = b.non_adjacent_form(8);
    #[cfg(not(feature = "precomputed-tables"))]
    let b_naf = b.non_adjacent_form(5);

    // The highest position with something to add, or 0 if both scalars
    // are zero.
    let top = (0..447)
        .rev()
        .find(|&i| a_naf[i] != 0 || b_naf[i] != 0)
        .unwrap_or(0);

    let table_A = NafLookupTable5::<ProjectiveNielsPoint>::from(A);

    #[cfg(feature = "precomputed-tables")]
    let table_B = &constants::AFFINE_ODD_MULTIPLES_OF_BASEPOINT;
    #[cfg(not(feature = "precomputed-tables"))]
    let table_B =
        &NafLookupTable5::<ProjectiveNielsPoint>::from(&constants::TWISTED_BASEPOINT_POINT);

    let mut r = ProjectivePoint::identity();
    for i in (0..=top).rev() {
        let mut t = r.double();

        match a_naf[i].cmp(&0) {
            Ordering::Greater => t = &t.as_extended() + &table_A.select(a_naf[i] as usize),
            Ordering::Less => t = &t.as_extended() - &table_A.select(-a_naf[i] as usize),
            Ordering::Equal => {}
        }

        match b_naf[i].cmp(&0) {
            Ordering::Greater => t = &t.as_extended() + &table_B.select(b_naf[i] as usize),
            Ordering::Less => t = &t.as_extended() - &table_B.select(-b_naf[i] as usize),
            Ordering::Equal => {}
        }

        r = t.as_projective();
    }

    r.as_extended()
}

#[cfg(test)]
mod test {
    use super::*;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::test_support::*;

    /// a·A + b·B by two constant-time multiplications and an addition.
    fn reference(a: &Scalar, A: &EdwardsPoint, b: &Scalar) -> EdwardsPoint {
        A * a + constants::TWISTED_BASEPOINT_POINT * b
    }

    #[test]
    fn every_pair_of_edge_scalars() {
        let mut rng = StdRng::seed_from_u64(0xdb00);
        let A = random_point(&mut rng);
        let edges = edge_scalars();
        for a in &edges {
            for b in &edges {
                assert_same_element(&mul(a, &A, b), &reference(a, &A, b));
            }
        }
    }

    #[test]
    fn random_scalars_and_points() {
        let mut rng = StdRng::seed_from_u64(0xdb01);
        for _ in 0..40 {
            let A = random_point(&mut rng);
            let a = random_scalar(&mut rng);
            let b = random_scalar(&mut rng);
            assert_same_element(&mul(&a, &A, &b), &reference(&a, &A, &b));
        }
    }

    #[test]
    fn special_points() {
        let mut rng = StdRng::seed_from_u64(0xdb02);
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
                let (a, b) = (&pair[0], &pair[1]);
                assert_same_element(&mul(a, A, b), &reference(a, A, b));
            }
        }
    }

    #[test]
    fn one_term_at_a_time() {
        let mut rng = StdRng::seed_from_u64(0xdb03);
        let B = constants::TWISTED_BASEPOINT_POINT;
        let A = random_point(&mut rng);
        let zero = Scalar::ZERO;

        // Nothing at all: the chain has no position to start from.
        assert_eq!(mul(&zero, &A, &zero), EdwardsPoint::identity());

        for s in mixed_scalars(&mut rng, 30) {
            assert_same_element(&mul(&s, &A, &zero), &(A * s));
            // Multiples of the generator have no component of order two: the curve
            // points themselves are equal.
            assert_eq!(mul(&zero, &A, &s), B * s);
        }
    }

    #[test]
    fn sums_that_cancel() {
        let mut rng = StdRng::seed_from_u64(0xdb04);
        let B = constants::TWISTED_BASEPOINT_POINT;
        for s in mixed_scalars(&mut rng, 12) {
            // s·(−B) + s·B and (−s)·B + s·B.
            assert_eq!(mul(&s, &-B, &s), EdwardsPoint::identity());
            assert_eq!(mul(&-s, &B, &s), EdwardsPoint::identity());
            // The check of a Schnorr signature: s·B − c·(x·B) for s = r + c·x.
            let (x, r, c) = (
                random_scalar(&mut rng),
                random_scalar(&mut rng),
                random_scalar(&mut rng),
            );
            let X = B * x;
            assert_eq!(mul(&-c, &X, &(r + c * x)), B * r);
        }
    }

    #[test]
    fn digits_of_the_generator_use_the_whole_table() {
        // The largest digit of the recoding of b: 127 with the precomputed table of 64
        // odd multiples, 15 with the table of eight that is built otherwise.
        let mut rng = StdRng::seed_from_u64(0xdb05);
        let B = constants::TWISTED_BASEPOINT_POINT;
        let A = random_point(&mut rng);
        let a = random_scalar(&mut rng);

        for k in [15u16, 17, 127, 129, 255, 257] {
            let b = Scalar::from(k);
            assert_same_element(&mul(&a, &A, &b), &reference(&a, &A, &b));
            assert_same_element(&mul(&a, &A, &-b), &reference(&a, &A, &-b));
            assert_eq!(mul(&Scalar::ZERO, &A, &b), B * b);
        }
    }
}
