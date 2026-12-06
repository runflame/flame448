// This port is based on work by Oleg Andreev
// in curve25519-dalek (src/backend/serial/scalar_mul/pippenger.rs).
// Copyright (c) 2019 Oleg Andreev
// See LICENSE-curve25519-dalek for the upstream license.

//! Pippenger's method for a sum of many products: the bucket method.

#![allow(non_snake_case)]

use alloc::vec::Vec;

use core::borrow::Borrow;
use core::cmp::Ordering;

use crate::edwards::EdwardsPoint;
use crate::scalar::Scalar;
use crate::traits::Identity;
use crate::traits::VartimeMultiscalarMul;

/// Multiscalar multiplication by a variant of Pippenger's method, in
/// variable time.
///
/// Straus's method keeps a table of multiples for every point.  Here no
/// point is ever multiplied: the points are sorted by their digits and
/// the multiplication is done once per digit value, on sums of points.
///
/// Let n be the number of pairs and w the digit width in bits, chosen
/// from n (see [`Pippenger::digit_width`]).  Every scalar is recoded in
/// radix 2^w with signed digits between −2^(w−1) and 2^(w−1).  For each
/// digit position, from the top down:
///
/// 1. 2^(w−1) *buckets*, one for each digit magnitude 1, 2, …, 2^(w−1),
///    start as the identity.  A zero digit contributes nothing, so no
///    bucket stands for it.
/// 2. Each point is added to the bucket of the magnitude of its digit at
///    this position, or subtracted from it if the digit is negative.
/// 3. The buckets are combined into S = 1·B_1 + 2·B_2 + … + m·B_m, the
///    contribution of the position.  No multiplication is involved: with
///    the running sums R_k = B_k + B_(k+1) + … + B_m, taken from the last
///    bucket to the first, S = R_m + R_(m−1) + … + R_1.
/// 4. The total so far is doubled w times and S is added to it.
///
/// # Cost
///
/// With A for an addition and D for a doubling, each of the ⌈448/w⌉
/// positions costs
///
/// ```text
/// n·A            sorting the points into the buckets
/// 2^w·A          combining the buckets, two additions for each
/// w·D + A        shifting the total and adding the position to it
/// ```
///
/// For large n the first term dominates and the total is n·448/w
/// additions, where Straus's method needs about n·(447/6 + 8).  A wider
/// digit lowers that term and raises the second one exponentially, so the
/// best width grows slowly with n.
///
/// The method is adapted from section 4 of Bernstein, Doumen, Lange and
/// Oosterwijk, "Faster batch forgery identification".
pub(crate) struct Pippenger;

impl Pippenger {
    /// Chooses the digit width, in bits, for a sum of `size` products.
    ///
    /// The thresholds are the sizes at which the measured running times of
    /// adjacent widths cross on the serial backend, for scalars of full
    /// length:
    ///
    /// | products  | below 70 | below 160 | below 365 | below 950 | more |
    /// |-----------|----------|-----------|-----------|-----------|------|
    /// | width     | 4        | 5         | 6         | 7         | 8    |
    ///
    /// The cost estimate in the documentation of the type puts each
    /// crossing about a quarter lower.  It counts every addition alike,
    /// and the additions that combine the buckets, between two points in
    /// extended coordinates, cost more than those that fill them.
    ///
    /// Below some 350 products Straus's method is faster than any width,
    /// and callers that have the choice use it there.  Digits of more than
    /// 8 bits would pay off from a few thousand products on; the recoding
    /// of scalars stops at 8, the width of the digits it stores.
    fn digit_width(size: usize) -> usize {
        match size {
            0..=69 => 4,
            70..=159 => 5,
            160..=364 => 6,
            365..=949 => 7,
            _ => 8,
        }
    }

    /// Computes the sum with digits of `w` bits, for 4 ≤ `w` ≤ 8, or
    /// returns `None` if a point is `None`.
    fn optional_multiscalar_mul_with_width<I, J>(
        w: usize,
        scalars: I,
        points: J,
    ) -> Option<EdwardsPoint>
    where
        I: Iterator,
        I::Item: Borrow<Scalar>,
        J: Iterator<Item = Option<EdwardsPoint>>,
    {
        let digits_count = Scalar::to_radix_2w_size_hint(w);
        // The largest magnitude of a digit is 2^(w-1).
        let buckets_count = 1usize << (w - 1);

        // Every position scans all the pairs, so the digits and the points
        // are laid out next to each other.  The points are in the cached
        // form that the additions to the buckets take.
        let scalars = scalars.map(|s| s.borrow().as_radix_2w(w));
        let mut points = points.map(|P_opt| P_opt.map(|P| P.as_projective_niels()));
        let scalars_points = scalars
            .map(|digits| {
                points
                    .next()
                    .expect("one scalar is needed for each point")
                    .map(|p| (digits, p))
            })
            .collect::<Option<Vec<_>>>()?;
        assert!(
            points.next().is_none(),
            "one scalar is needed for each point"
        );

        // buckets[k] collects the points whose digit has magnitude k + 1.
        let mut buckets: Vec<EdwardsPoint> = (0..buckets_count)
            .map(|_| EdwardsPoint::identity())
            .collect();

        let mut columns = (0..digits_count).rev().map(|digit_index| {
            for bucket in &mut buckets {
                *bucket = EdwardsPoint::identity();
            }

            for (digits, P) in scalars_points.iter() {
                // For w = 8 the digit -128 has no negation in an i8.
                let digit = i16::from(digits[digit_index]);
                match digit.cmp(&0) {
                    Ordering::Greater => {
                        let k = (digit - 1) as usize;
                        buckets[k] = (&buckets[k] + P).as_extended();
                    }
                    Ordering::Less => {
                        let k = (-digit - 1) as usize;
                        buckets[k] = (&buckets[k] - P).as_extended();
                    }
                    Ordering::Equal => {}
                }
            }

            // The sum of (k + 1)·buckets[k] by two running sums: for three
            // buckets holding A, B and C the result A + 2B + 3C is
            //
            //     C + (C + B) + (C + B + A).
            let mut running_sum = buckets[buckets_count - 1];
            let mut column = buckets[buckets_count - 1];
            for bucket in buckets[..buckets_count - 1].iter().rev() {
                running_sum += bucket;
                column += running_sum;
            }

            column
        });

        // The top position starts the total, which spares w doublings of
        // the identity.
        let top_column = columns.next().expect("a scalar has at least one digit");

        Some(columns.fold(top_column, |total, column| {
            total.mul_by_pow_2(w as u32) + column
        }))
    }
}

impl VartimeMultiscalarMul for Pippenger {
    type Point = EdwardsPoint;

    /// Computes the sum with the digit width that suits the number of
    /// products, as told by the lower bound of the size hint of `scalars`.
    ///
    /// The caller makes sure that there are as many scalars as points.
    fn optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<EdwardsPoint>
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<EdwardsPoint>>,
    {
        let scalars = scalars.into_iter();
        let size = scalars.size_hint().0;
        let w = Pippenger::digit_width(size);

        Pippenger::optional_multiscalar_mul_with_width(w, scalars, points.into_iter())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::test_support::*;
    use crate::constants;

    /// The sum with digits of `w` bits, of points that are all present.
    fn with_width(w: usize, scalars: &[Scalar], points: &[EdwardsPoint]) -> EdwardsPoint {
        Pippenger::optional_multiscalar_mul_with_width(
            w,
            scalars.iter(),
            points.iter().map(|P| Some(*P)),
        )
        .expect("every point is present")
    }

    #[test]
    fn digit_width_follows_the_size() {
        // The table of the documentation, on both sides of each threshold.
        let expected = [
            (0, 4),
            (1, 4),
            (69, 4),
            (70, 5),
            (159, 5),
            (160, 6),
            (364, 6),
            (365, 7),
            (949, 7),
            (950, 8),
            (100_000, 8),
            (usize::MAX, 8),
        ];
        for (size, width) in expected {
            assert_eq!(Pippenger::digit_width(size), width, "size {}", size);
        }

        // The width never shrinks as the sum grows, and stays within what the recoding
        // of scalars supports.
        let mut last = 4;
        for size in 0..2000 {
            let width = Pippenger::digit_width(size);
            assert!((4..=8).contains(&width) && width >= last);
            last = width;
        }
    }

    #[test]
    fn every_width_on_edge_cases() {
        let mut rng = StdRng::seed_from_u64(0x9199);
        for (scalars, points) in edge_cases(&mut rng) {
            let expected = sum_of_products(&scalars, &points);
            for w in 4..=8 {
                assert_same_element(&with_width(w, &scalars, &points), &expected);
            }
        }
    }

    #[test]
    fn every_width_on_sums_of_every_small_size() {
        let mut rng = StdRng::seed_from_u64(0x919a);
        for size in 0..=24 {
            let scalars = mixed_scalars(&mut rng, size);
            let points = mixed_points(&mut rng, size);
            let expected = sum_of_products(&scalars, &points);
            for w in 4..=8 {
                assert_same_element(&with_width(w, &scalars, &points), &expected);
            }
        }
    }

    #[test]
    fn every_width_fills_its_last_bucket() {
        // The digits lie in [-2^(w-1), 2^(w-1)), so the bucket of the largest magnitude
        // is reached by subtraction only: from a window of 2^(w-1), or from one of
        // 2^(w-1) - 1 that receives a carry.  At width 8 that digit is -128, which has
        // no negation in an i8.
        let mut rng = StdRng::seed_from_u64(0x919b);
        let P = random_point(&mut rng);
        let Q = random_point(&mut rng);

        for w in 4..=8 {
            let half = 1u32 << (w - 1);
            let lowest = -(half as i16);

            // The window itself.
            let direct = Scalar::from(half);
            assert_eq!(i16::from(direct.as_radix_2w(w)[0]), lowest, "width {}", w);

            // A window of all ones, which carries, below a window of 2^(w-1) - 1.
            let carried = Scalar::from((2 * half - 1) + ((half - 1) << w));
            let digits = carried.as_radix_2w(w);
            assert_eq!(digits[0], -1, "width {}", w);
            assert_eq!(i16::from(digits[1]), lowest, "width {}", w);

            for s in [direct, carried, -direct, -carried] {
                let expected = sum_of_products(&[s, Scalar::ONE], &[P, Q]);
                assert_same_element(&with_width(w, &[s, Scalar::ONE], &[P, Q]), &expected);
            }
        }
    }

    #[test]
    fn chosen_width_on_both_sides_of_each_threshold() {
        let mut rng = StdRng::seed_from_u64(0x919c);
        let scalars = mixed_scalars(&mut rng, 960);
        let points = mixed_points(&mut rng, 960);

        // Running sums of the reference, so that each size costs one addition more.
        let mut expected = Vec::with_capacity(961);
        let mut sum = EdwardsPoint::identity();
        expected.push(sum);
        for (s, P) in scalars.iter().zip(&points) {
            sum += P * s;
            expected.push(sum);
        }

        for size in [
            0, 1, 2, 3, 69, 70, 159, 160, 349, 350, 351, 364, 365, 600, 949, 950, 960,
        ] {
            let sum = Pippenger::optional_multiscalar_mul(
                &scalars[..size],
                points[..size].iter().map(|P| Some(*P)),
            )
            .expect("every point is present");
            assert_same_element(&sum, &expected[size]);

            // The provided method that takes the points as they are.
            let sum = Pippenger::vartime_multiscalar_mul(&scalars[..size], &points[..size]);
            assert_same_element(&sum, &expected[size]);
        }
    }

    #[test]
    fn empty_sum_is_the_identity() {
        let no_scalars: [Scalar; 0] = [];
        let no_points: [Option<EdwardsPoint>; 0] = [];
        assert_eq!(
            Pippenger::optional_multiscalar_mul(no_scalars, no_points),
            Some(EdwardsPoint::identity())
        );
    }

    #[test]
    fn a_missing_point_gives_none() {
        let mut rng = StdRng::seed_from_u64(0x919d);
        let scalars = mixed_scalars(&mut rng, 5);
        let points = mixed_points(&mut rng, 5);

        for missing in 0..5 {
            let with_a_gap =
                points
                    .iter()
                    .enumerate()
                    .map(|(i, P)| if i == missing { None } else { Some(*P) });
            assert!(Pippenger::optional_multiscalar_mul(&scalars, with_a_gap).is_none());
        }
        assert!(Pippenger::optional_multiscalar_mul([Scalar::ONE], [None]).is_none());

        // Even where the scalar is zero: the point was to be decoded and was not.
        let B = constants::TWISTED_BASEPOINT_POINT;
        assert!(
            Pippenger::optional_multiscalar_mul([Scalar::ONE, Scalar::ZERO], [Some(B), None])
                .is_none()
        );
    }

    #[test]
    fn linear_combinations_of_the_generator() {
        // The sum of k·(k·B) for k = 1, …, n is n(n + 1)(2n + 1)/6 times B.
        let B = constants::TWISTED_BASEPOINT_POINT;
        let n = 400u64;
        let scalars: Vec<Scalar> = (1..=n).map(Scalar::from).collect();
        let mut points = Vec::with_capacity(n as usize);
        let mut multiple = B;
        for _ in 0..n {
            points.push(multiple);
            multiple += B;
        }
        let expected = B * Scalar::from(n * (n + 1) * (2 * n + 1) / 6);

        for w in 4..=8 {
            assert_eq!(with_width(w, &scalars, &points), expected);
        }
    }
}
