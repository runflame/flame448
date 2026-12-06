// This port is based on work by Oleg Andreev
// in curve25519-dalek (src/backend/vector/scalar_mul/pippenger.rs).
// Copyright (c) 2019 Oleg Andreev
// See LICENSE-curve25519-dalek for the upstream license.

//! Pippenger's method for a sum of many products, on the vector backend.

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
    use crate::traits::VartimeMultiscalarMul;

    /// Multiscalar multiplication by a variant of Pippenger's method, in
    /// variable time.
    ///
    /// The `Pippenger` of the serial backend describes the method: the
    /// scalars are recoded in radix 2^w, and for each digit position the
    /// points are sorted into buckets by the magnitude of their digit, the
    /// buckets are combined into the contribution of the position with
    /// running sums, and the total is shifted by w doublings.
    ///
    /// Here the points are kept as cached points, which is what an
    /// addition to a bucket takes, and the buckets as extended points.
    /// Combining the buckets adds extended points to each other, so each
    /// of those additions first prepares its right operand, at the price
    /// of one multiplication by small constants.
    pub(crate) struct Pippenger;

    impl Pippenger {
        /// Chooses the digit width, in bits, for a sum of `size` products.
        ///
        /// | products  | below 70 | below 160 | below 365 | below 950 | more |
        /// |-----------|----------|-----------|-----------|-----------|------|
        /// | width     | 4        | 5         | 6         | 7         | 8    |
        ///
        /// These are the thresholds of the serial backend, where they were
        /// measured.  The relative costs of filling the buckets, combining
        /// them and doubling are not the same on this backend, and the
        /// best thresholds for it have not been measured on a processor
        /// with AVX2.
        pub(super) fn digit_width(size: usize) -> usize {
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
        pub(super) fn optional_multiscalar_mul_with_width<I, J>(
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

            // Every position scans all the pairs, so the digits and the
            // points are laid out next to each other.
            let scalars = scalars.map(|s| s.borrow().as_radix_2w(w));
            let mut points =
                points.map(|P_opt| P_opt.map(|P| CachedPoint::from(ExtendedPoint::from(P))));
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

            // buckets[k] collects the points whose digit has magnitude
            // k + 1.
            let mut buckets: Vec<ExtendedPoint> = (0..buckets_count)
                .map(|_| ExtendedPoint::identity())
                .collect();

            let mut columns = (0..digits_count).rev().map(|digit_index| {
                for bucket in &mut buckets {
                    *bucket = ExtendedPoint::identity();
                }

                for (digits, P) in scalars_points.iter() {
                    // For w = 8 the digit -128 has no negation in an i8.
                    let digit = i16::from(digits[digit_index]);
                    match digit.cmp(&0) {
                        Ordering::Greater => {
                            let k = (digit - 1) as usize;
                            buckets[k] = &buckets[k] + P;
                        }
                        Ordering::Less => {
                            let k = (-digit - 1) as usize;
                            buckets[k] = &buckets[k] - P;
                        }
                        Ordering::Equal => {}
                    }
                }

                // The sum of (k + 1)·buckets[k] by two running sums: for
                // three buckets holding A, B and C the result A + 2B + 3C
                // is
                //
                //     C + (C + B) + (C + B + A).
                let mut running_sum = buckets[buckets_count - 1];
                let mut column = buckets[buckets_count - 1];
                for bucket in buckets[..buckets_count - 1].iter().rev() {
                    running_sum = &running_sum + &CachedPoint::from(*bucket);
                    column = &column + &CachedPoint::from(running_sum);
                }

                column
            });

            // The top position starts the total, which spares w doublings
            // of the identity.
            let top_column = columns.next().expect("a scalar has at least one digit");

            let total = columns.fold(top_column, |total, column| {
                &total.mul_by_pow_2(w as u32) + &CachedPoint::from(column)
            });

            Some(total.into())
        }
    }

    impl VartimeMultiscalarMul for Pippenger {
        type Point = EdwardsPoint;

        /// Computes the sum with the digit width that suits the number of
        /// products, as told by the lower bound of the size hint of
        /// `scalars`.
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
}

// Compiled only in a build that enables AVX2 for the whole crate: the tests
// call the vector code directly.
#[cfg(all(test, target_feature = "avx2"))]
mod test {
    use super::spec_avx2::Pippenger;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::backend::serial::scalar_mul::pippenger::Pippenger as SerialPippenger;
    use crate::backend::serial::scalar_mul::test_support::*;
    use crate::backend::vector::scalar_mul::test_support::*;
    use crate::constants;
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::{Identity, VartimeMultiscalarMul};

    /// The sum with digits of `w` bits, of points that are all present.
    fn with_width(w: usize, scalars: &[Scalar], points: &[EdwardsPoint]) -> EdwardsPoint {
        Pippenger::optional_multiscalar_mul_with_width(
            w,
            scalars.iter(),
            points.iter().map(|P| Some(*P)),
        )
        .expect("every point is present")
    }

    /// Compares the sum at every digit width with the sum taken bit by
    /// bit, and the sum at the chosen width with the serial backend.
    #[track_caller]
    fn check(scalars: &[Scalar], points: &[EdwardsPoint]) {
        let expected = naive_sum(scalars, points);
        for w in 4..=8 {
            assert_same_point(&with_width(w, scalars, points), &expected);
        }
        assert_same_point(
            &Pippenger::vartime_multiscalar_mul(scalars, points),
            &SerialPippenger::vartime_multiscalar_mul(scalars, points),
        );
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

        // The width never shrinks as the sum grows, and stays within what
        // the recoding of scalars supports.
        let mut last = 4;
        for size in 0..2000 {
            let width = Pippenger::digit_width(size);
            assert!((4..=8).contains(&width) && width >= last);
            last = width;
        }
    }

    #[test]
    fn every_width_on_edge_cases() {
        let mut rng = StdRng::seed_from_u64(0x91a0);
        for (scalars, points) in edge_cases(&mut rng) {
            check(&scalars, &points);
        }
    }

    #[test]
    fn every_width_on_sums_of_every_small_size() {
        let mut rng = StdRng::seed_from_u64(0x91a1);
        for size in 0..=24 {
            let scalars = mixed_scalars(&mut rng, size);
            let points = mixed_points(&mut rng, size);
            check(&scalars, &points);
        }
    }

    #[test]
    fn every_width_fills_its_last_bucket() {
        // The digits lie in [-2^(w-1), 2^(w-1)), so the bucket of the
        // largest magnitude is reached by subtraction only: from a window
        // of 2^(w-1), or from one of 2^(w-1) - 1 that receives a carry.
        // At width 8 that digit is -128, which has no negation in an i8.
        let mut rng = StdRng::seed_from_u64(0x91a2);
        let P = random_point(&mut rng);
        let Q = random_point(&mut rng);

        for w in 4..=8 {
            let half = 1u32 << (w - 1);
            let lowest = -(half as i16);

            // The window itself.
            let direct = Scalar::from(half);
            assert_eq!(i16::from(direct.as_radix_2w(w)[0]), lowest, "width {}", w);

            // A window of all ones, which carries, below a window of
            // 2^(w-1) - 1.
            let carried = Scalar::from((2 * half - 1) + ((half - 1) << w));
            let digits = carried.as_radix_2w(w);
            assert_eq!(digits[0], -1, "width {}", w);
            assert_eq!(i16::from(digits[1]), lowest, "width {}", w);

            for s in [direct, carried, -direct, -carried] {
                let expected = naive_sum(&[s, Scalar::ONE], &[P, Q]);
                assert_same_point(&with_width(w, &[s, Scalar::ONE], &[P, Q]), &expected);
            }
        }
    }

    #[test]
    fn zero_one_and_the_largest_scalar_on_special_points() {
        let mut rng = StdRng::seed_from_u64(0x91a3);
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
    }

    #[test]
    fn chosen_width_on_both_sides_of_each_threshold() {
        let mut rng = StdRng::seed_from_u64(0x91a4);
        let scalars = mixed_scalars(&mut rng, 960);
        let points = mixed_points(&mut rng, 960);

        // Running sums of the reference, so that each size costs one
        // product more.
        let mut expected = Vec::with_capacity(961);
        let mut sum = EdwardsPoint::identity();
        expected.push(sum);
        for (s, P) in scalars.iter().zip(&points) {
            sum += double_and_add(P, s);
            expected.push(sum);
        }

        // Around the thresholds of the digit width, and around the size
        // at which the caller turns from Straus's method to this one.
        for size in [
            0, 1, 2, 3, 69, 70, 159, 160, 349, 350, 351, 364, 365, 600, 949, 950, 960,
        ] {
            let (scalars, points) = (&scalars[..size], &points[..size]);

            let sum = Pippenger::optional_multiscalar_mul(scalars, points.iter().map(|P| Some(*P)))
                .expect("every point is present");
            assert_same_point(&sum, &expected[size]);

            // The provided method that takes the points as they are, and
            // the same method of the serial backend.
            let sum = Pippenger::vartime_multiscalar_mul(scalars, points);
            assert_same_point(&sum, &expected[size]);
            assert_same_point(
                &sum,
                &SerialPippenger::vartime_multiscalar_mul(scalars, points),
            );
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
        let mut rng = StdRng::seed_from_u64(0x91a5);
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

        // Even where the scalar is zero: the point was to be decoded and
        // was not.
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
        let expected = double_and_add(&B, &Scalar::from(n * (n + 1) * (2 * n + 1) / 6));

        for w in 4..=8 {
            assert_same_point(&with_width(w, &scalars, &points), &expected);
        }
    }
}
