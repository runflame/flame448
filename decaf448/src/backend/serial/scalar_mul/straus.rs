// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/serial/scalar_mul/straus.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Straus's method for a sum of products: the interleaved window method.

#![allow(non_snake_case)]

use alloc::vec::Vec;

use core::borrow::Borrow;
use core::cmp::Ordering;

use crate::backend::serial::curve_models::{CompletedPoint, ProjectiveNielsPoint, ProjectivePoint};
use crate::edwards::EdwardsPoint;
use crate::scalar::Scalar;
use crate::traits::Identity;
use crate::traits::MultiscalarMul;
use crate::traits::VartimeMultiscalarMul;
use crate::window::{LookupTable, NafLookupTable5};

/// Multiscalar multiplication by Straus's method.
///
/// A sum of products
///
/// ```text
/// Q = s_1·P_1 + … + s_n·P_n
/// ```
///
/// computed product by product repeats the same chain of doublings n
/// times.  Straus's observation, published in 1964 and rediscovered many
/// times since, is that one chain is enough: with every scalar written in
/// the same radix, the sum is a single evaluation by Horner's rule in
/// which each step adds one small multiple of every point.  The doublings
/// are shared, and what remains per point is its table of small multiples
/// and its additions.
///
/// The cost grows linearly with n, about one addition per point for every
/// nonzero digit.  From some 350 points on Pippenger's method does better
/// in variable time, and the caller of this backend switches to it.
///
/// There are two versions, for the two traits the type implements.  The
/// constant-time one uses fixed windows of four bits and reads its tables
/// without revealing the digit.  The variable-time one uses sliding
/// windows, which need fewer additions, and skips the digits that are
/// zero.
pub(crate) struct Straus {}

impl MultiscalarMul for Straus {
    type Point = EdwardsPoint;

    /// Constant-time Straus with a fixed window of four bits.
    ///
    /// Each scalar is recoded in radix 16 with signed digits,
    ///
    /// ```text
    /// s_i = s_(i,0) + s_(i,1)·16 + … + s_(i,111)·16^111,    -8 ≤ s_(i,j) < 8,
    /// ```
    ///
    /// and each point gets a table of P_i, 2P_i, …, 8P_i, from which the
    /// product of the point and a digit is selected in constant time.
    /// Summing over i and collecting the powers of 16 gives
    ///
    /// ```text
    /// Q = C_0 + 16·(C_1 + 16·(C_2 + … + 16·C_111)),
    /// C_j = s_(1,j)·P_1 + … + s_(n,j)·P_n,
    /// ```
    ///
    /// which is evaluated from the inside out: four doublings, then the n
    /// additions of the column C_j.
    ///
    /// The sequence of operations depends on the number of points and on
    /// nothing else.  The caller makes sure that there are as many scalars
    /// as points.
    fn multiscalar_mul<I, J>(scalars: I, points: J) -> EdwardsPoint
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<EdwardsPoint>,
    {
        let lookup_tables: Vec<_> = points
            .into_iter()
            .map(|point| LookupTable::<ProjectiveNielsPoint>::from(point.borrow()))
            .collect();

        // The digits spell out the scalars, and they live on the heap: they
        // are wiped below, once the sum is done.
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut scalar_digits: Vec<_> = scalars
            .into_iter()
            .map(|s| s.borrow().as_radix_16())
            .collect();

        let mut Q = EdwardsPoint::identity();
        for j in (0..112).rev() {
            Q = Q.mul_by_pow_2(4);
            for (s_i, lookup_table_i) in scalar_digits.iter().zip(lookup_tables.iter()) {
                // R_i = s_(i,j)·P_i
                let R_i = lookup_table_i.select(s_i[j]);
                Q = (&Q + &R_i).as_extended();
            }
        }

        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(&mut scalar_digits);

        Q
    }
}

impl VartimeMultiscalarMul for Straus {
    type Point = EdwardsPoint;

    /// Variable-time Straus with scalars in non-adjacent form of width 5.
    ///
    /// The structure is that of the constant-time version with radix 2 in
    /// the place of radix 16: one doubling per bit position, followed by
    /// the additions of that position.  In non-adjacent form at most one
    /// digit in five is nonzero, so a point is added about once every six
    /// doublings, and the nonzero digits are odd, so a table of the eight
    /// odd multiples P_i, 3P_i, …, 15P_i serves them all.
    ///
    /// Zero digits are skipped and tables are indexed by the digits: the
    /// running time and the memory accesses depend on the scalars.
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
            .map(|P_opt| P_opt.map(|P| NafLookupTable5::<ProjectiveNielsPoint>::from(&P)))
            .collect::<Option<Vec<_>>>()?;

        // The running sum stays projective between bit positions: a
        // doubling reads no more, and the extended form is computed only
        // in front of an addition.
        let mut r = ProjectivePoint::identity();
        for i in (0..447).rev() {
            let mut t: CompletedPoint = r.double();

            for (naf, lookup_table) in nafs.iter().zip(lookup_tables.iter()) {
                match naf[i].cmp(&0) {
                    Ordering::Greater => {
                        t = &t.as_extended() + &lookup_table.select(naf[i] as usize);
                    }
                    Ordering::Less => {
                        t = &t.as_extended() - &lookup_table.select(-naf[i] as usize);
                    }
                    Ordering::Equal => {}
                }
            }

            r = t.as_projective();
        }

        Some(r.as_extended())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::test_support::*;
    use crate::constants;

    /// The variable-time sum of points that are all present.
    fn vartime(scalars: &[Scalar], points: &[EdwardsPoint]) -> EdwardsPoint {
        Straus::optional_multiscalar_mul(scalars, points.iter().map(|P| Some(*P)))
            .expect("every point is present")
    }

    #[test]
    fn constant_time_sum_on_edge_cases() {
        let mut rng = StdRng::seed_from_u64(0x57a5);
        for (scalars, points) in edge_cases(&mut rng) {
            let expected = sum_of_products(&scalars, &points);
            assert_same_element(&Straus::multiscalar_mul(&scalars, &points), &expected);
        }
    }

    #[test]
    fn variable_time_sum_on_edge_cases() {
        let mut rng = StdRng::seed_from_u64(0x57a6);
        for (scalars, points) in edge_cases(&mut rng) {
            let expected = sum_of_products(&scalars, &points);
            assert_same_element(&vartime(&scalars, &points), &expected);
        }
    }

    #[test]
    fn sums_of_every_small_size() {
        let mut rng = StdRng::seed_from_u64(0x57a7);
        for size in 0..=24 {
            let scalars = mixed_scalars(&mut rng, size);
            let points = mixed_points(&mut rng, size);
            let expected = sum_of_products(&scalars, &points);
            assert_same_element(&Straus::multiscalar_mul(&scalars, &points), &expected);
            assert_same_element(&vartime(&scalars, &points), &expected);
        }
    }

    #[test]
    fn sums_of_hundreds_of_products() {
        let mut rng = StdRng::seed_from_u64(0x57a8);
        let scalars = mixed_scalars(&mut rng, 400);
        let points = mixed_points(&mut rng, 400);
        for size in [100, 349, 350, 351, 400] {
            let (scalars, points) = (&scalars[..size], &points[..size]);
            let expected = sum_of_products(scalars, points);
            assert_same_element(&Straus::multiscalar_mul(scalars, points), &expected);
            assert_same_element(&vartime(scalars, points), &expected);
        }
    }

    #[test]
    fn empty_sum_is_the_identity() {
        let no_scalars: [Scalar; 0] = [];
        let no_points: [EdwardsPoint; 0] = [];
        assert_eq!(
            Straus::multiscalar_mul(no_scalars, no_points),
            EdwardsPoint::identity()
        );
        assert_eq!(vartime(&no_scalars, &no_points), EdwardsPoint::identity());
    }

    #[test]
    fn single_product_is_the_scalar_multiplication() {
        let mut rng = StdRng::seed_from_u64(0x57a9);
        let P = random_point(&mut rng);
        for s in edge_scalars() {
            assert_same_element(&Straus::multiscalar_mul([s], [P]), &(P * s));
            assert_same_element(&vartime(&[s], &[P]), &(P * s));
        }
    }

    #[test]
    fn items_may_be_owned_or_borrowed() {
        let mut rng = StdRng::seed_from_u64(0x57aa);
        let scalars = mixed_scalars(&mut rng, 4);
        let points = mixed_points(&mut rng, 4);
        let expected = sum_of_products(&scalars, &points);

        assert_same_element(
            &Straus::multiscalar_mul(scalars.iter(), points.iter()),
            &expected,
        );
        assert_same_element(
            &Straus::multiscalar_mul(scalars.clone(), points.clone()),
            &expected,
        );
        assert_same_element(
            &Straus::vartime_multiscalar_mul(scalars.iter(), points.iter()),
            &expected,
        );
        assert_same_element(
            &Straus::vartime_multiscalar_mul(scalars.clone(), points.clone()),
            &expected,
        );
    }

    #[test]
    fn a_missing_point_gives_none() {
        let mut rng = StdRng::seed_from_u64(0x57ab);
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

        // Even where the scalar is zero: the point was to be decoded and was not.
        let B = constants::TWISTED_BASEPOINT_POINT;
        assert!(
            Straus::optional_multiscalar_mul([Scalar::ONE, Scalar::ZERO], [Some(B), None])
                .is_none()
        );
    }

    #[test]
    fn linear_combinations_of_the_generator() {
        // 1·B + 2·(2B) + 3·(3B) + … + 10·(10B) = 385·B.
        let B = constants::TWISTED_BASEPOINT_POINT;
        let scalars: Vec<Scalar> = (1u8..=10).map(Scalar::from).collect();
        let points: Vec<EdwardsPoint> = scalars.iter().map(|k| B * k).collect();
        let expected = B * Scalar::from(385u16);

        assert_eq!(Straus::multiscalar_mul(&scalars, &points), expected);
        assert_eq!(vartime(&scalars, &points), expected);
    }
}
