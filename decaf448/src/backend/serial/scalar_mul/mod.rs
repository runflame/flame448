// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/serial/scalar_mul/mod.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Scalar multiplication on top of the serial point arithmetic.
//!
//! The algorithms here are written against the curve models of
//! [`curve_models`](super::curve_models), which is what ties them to the
//! serial backend: a vector backend has one model of its own and brings
//! its own copy of each algorithm.  `backend` chooses between the copies.
//!
//! | module                  | computes                         | time     |
//! |-------------------------|----------------------------------|----------|
//! | [`variable_base`]       | s·P                              | constant |
//! | [`vartime_double_base`] | a·A + b·B for the generator B    | variable |
//! | `straus`                | s_1·P_1 + … + s_n·P_n            | both     |
//! | `pippenger`             | the same, for large n            | variable |
//! | `precomputed_straus`    | the same, with prepared points   | variable |
//!
//! The multiscalar algorithms keep one table or one set of digits for each
//! input, so they need a heap and exist only with the `alloc` feature.
//! Their names above are not links for that reason: the documentation has
//! to build without the feature too.

pub mod variable_base;

pub mod vartime_double_base;

#[cfg(feature = "alloc")]
pub mod straus;

#[cfg(feature = "alloc")]
pub mod precomputed_straus;

#[cfg(feature = "alloc")]
pub mod pippenger;

/// Inputs and a reference computation shared by the tests of the
/// algorithms of this module and of their callers.
#[cfg(test)]
pub(crate) mod test_support {
    #![allow(non_snake_case)]
    // Each test module uses its own part of this one.
    #![allow(dead_code)]

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::RngCore;

    use crate::constants;
    use crate::decaf::DecafPoint;
    use crate::edwards::EdwardsPoint;
    use crate::field::FieldElement;
    use crate::scalar::Scalar;
    use crate::traits::{Identity, ValidityCheck};

    /// A scalar chosen uniformly at random.
    pub(crate) fn random_scalar(rng: &mut StdRng) -> Scalar {
        let mut wide = [0u8; 112];
        rng.fill_bytes(&mut wide);
        Scalar::from_bytes_mod_order_wide(&wide)
    }

    /// A random point of the subgroup the crate computes in.
    pub(crate) fn random_point(rng: &mut StdRng) -> EdwardsPoint {
        let mut bytes = [0u8; 112];
        rng.fill_bytes(&mut bytes);
        DecafPoint::from_uniform_bytes(&bytes).0
    }

    /// The point (0, −1) of order two.
    pub(crate) fn two_torsion() -> EdwardsPoint {
        EdwardsPoint {
            X: FieldElement::ZERO,
            Y: FieldElement::MINUS_ONE,
            Z: FieldElement::ONE,
            T: FieldElement::ZERO,
        }
    }

    /// The scalar whose hexadecimal digits are all `nibble`, but for a top digit of zero,
    /// which keeps it below ℓ.
    fn repeated_nibble(nibble: u8) -> Scalar {
        let mut bytes = [nibble * 0x11; 56];
        bytes[55] &= 0x0f;
        Scalar::from_canonical_bytes(bytes).expect("below the order")
    }

    /// Scalars at the edges of the recodings: zero, the small ones around the digit
    /// boundaries of every width in use, the largest ones, and digit patterns that carry
    /// everywhere or nowhere.
    pub(crate) fn edge_scalars() -> Vec<Scalar> {
        let mut out = vec![
            Scalar::ZERO,
            Scalar::ONE,
            -Scalar::ONE,
            Scalar::from(2u8),
            -Scalar::from(2u8),
        ];
        out.extend([7u8, 8, 9, 15, 16, 17, 31, 32, 63, 64, 127, 128, 129, 255].map(Scalar::from));
        out.extend([256u16, 257, 0x7fff, 0x8000, 0xffff].map(Scalar::from));
        out.push(Scalar::from(u64::MAX));
        out.push(Scalar::from(u128::MAX));
        out.push(-Scalar::from(8u8));
        out.push(-Scalar::from(128u8));
        // Half the order, rounded both ways.
        let half = Scalar::from(2u8).invert();
        out.push(half);
        out.push(-half);
        out.extend([0x7, 0x8, 0xf].map(repeated_nibble));
        out
    }

    /// `count` scalars: two random ones in three, and the edge cases in turn.
    pub(crate) fn mixed_scalars(rng: &mut StdRng, count: usize) -> Vec<Scalar> {
        let edges = edge_scalars();
        (0..count)
            .map(|i| {
                if i % 3 == 2 {
                    edges[(i / 3) % edges.len()]
                } else {
                    random_scalar(rng)
                }
            })
            .collect()
    }

    /// `count` points: mostly random, with the identity, the point of order two, the
    /// generator, repetitions and negations of earlier points in between.
    pub(crate) fn mixed_points(rng: &mut StdRng, count: usize) -> Vec<EdwardsPoint> {
        let mut out: Vec<EdwardsPoint> = Vec::with_capacity(count);
        for i in 0..count {
            let P = match i % 11 {
                3 => EdwardsPoint::identity(),
                5 => out[i - 1],
                6 => -out[i - 2],
                8 => constants::TWISTED_BASEPOINT_POINT,
                9 => out[i - 9] + two_torsion(),
                10 if i % 22 == 10 => two_torsion(),
                _ => random_point(rng),
            };
            out.push(P);
        }
        out
    }

    /// Small sums chosen to hit the special cases of the algorithms, as pairs of equally
    /// long lists of scalars and points.
    pub(crate) fn edge_cases(rng: &mut StdRng) -> Vec<(Vec<Scalar>, Vec<EdwardsPoint>)> {
        let B = constants::TWISTED_BASEPOINT_POINT;
        let P = random_point(rng);
        let Q = random_point(rng);
        let a = random_scalar(rng);
        let b = random_scalar(rng);
        let edges = edge_scalars();

        let mut cases = vec![
            // Nothing to add.
            (vec![], vec![]),
            // Zero scalars only.
            (
                vec![Scalar::ZERO; 5],
                vec![P, Q, B, P, EdwardsPoint::identity()],
            ),
            // The identity and the point of order two only.
            (vec![a, b, -Scalar::ONE], vec![EdwardsPoint::identity(); 3]),
            (vec![a, b, Scalar::ONE, a], vec![two_torsion(); 4]),
            // One point many times, with equal and with different scalars.
            (vec![a; 6], vec![P; 6]),
            (vec![a, b, a + b, -a, Scalar::ONE, -b], vec![P; 6]),
            // Sums that cancel: a·P + a·(−P), and a·P + (−a)·P.
            (vec![a, a], vec![P, -P]),
            (vec![a, -a], vec![P, P]),
            (vec![a, b, -a, -b], vec![P, Q, P, Q]),
            // Both representatives of one element.
            (vec![a, b], vec![P, P + two_torsion()]),
            // The largest scalar on every point.
            (vec![-Scalar::ONE; 4], vec![B, P, Q, -P]),
        ];
        // Every edge scalar alone, on a random point and on the generator ...
        for s in &edges {
            cases.push((vec![*s], vec![P]));
            cases.push((vec![*s], vec![B]));
        }
        // ... and all of them at once.
        let points: Vec<_> = (0..edges.len()).map(|_| random_point(rng)).collect();
        cases.push((edges, points));
        cases
    }

    /// The sum of the products of the scalars and the points, one constant-time
    /// multiplication and one addition at a time.
    pub(crate) fn sum_of_products(scalars: &[Scalar], points: &[EdwardsPoint]) -> EdwardsPoint {
        assert_eq!(scalars.len(), points.len());
        scalars
            .iter()
            .zip(points)
            .fold(EdwardsPoint::identity(), |sum, (s, P)| sum + P * s)
    }

    /// Asserts that `actual` is a point the crate may hold and that it represents the same
    /// group element as `expected`.
    ///
    /// The comparison is that of the group and not that of the curve: a point with a
    /// component of order two has order 2ℓ, and its multiples by scalars that are equal
    /// modulo ℓ can differ by the point of order two.
    #[track_caller]
    pub(crate) fn assert_same_element(actual: &EdwardsPoint, expected: &EdwardsPoint) {
        assert!(
            actual.is_valid(),
            "not a point of the subgroup: {:?}",
            actual
        );
        assert_eq!(DecafPoint(*actual), DecafPoint(*expected));
    }
}
