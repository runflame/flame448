// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/vector/scalar_mul/mod.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Scalar multiplication on top of the vector point arithmetic.
//!
//! These are the algorithms of the serial backend, module for module,
//! written against the two point types of the vector backend.  The serial
//! copies move a running sum between curve models to save field
//! multiplications; here a doubling and an addition each take and return
//! an extended point, so the loops are plainer, and the tables hold cached
//! points of the vector form.  The recodings of the scalars, the window
//! sizes and the order of the operations are the same, and so are the
//! results: for the same scalars and points both backends compute the same
//! point of the curve.
//!
//! | module                  | computes                         | time     |
//! |-------------------------|----------------------------------|----------|
//! | [`variable_base`]       | s·P                              | constant |
//! | [`vartime_double_base`] | a·A + b·B for the generator B    | variable |
//! | `straus`                | s_1·P_1 + … + s_n·P_n            | both     |
//! | `pippenger`             | the same, for large n            | variable |
//! | `precomputed_straus`    | the same, with prepared points   | variable |
//!
//! The last three need a heap and exist only with the `alloc` feature,
//! which is why their names above are not links.
//!
//! # How the modules are compiled
//!
//! Each module wraps its code in a module `spec`, which the attribute
//! `unsafe_target_feature_specialize` of the `curve25519-dalek-derive`
//! crate turns into a module `spec_avx2` whose functions are all compiled
//! for AVX2, whatever the build as a whole targets.  The functions stay
//! safe to call as far as the compiler is concerned.  They may be called
//! only on a processor that has AVX2, and
//! [`backend`](crate::backend) is the one place that calls them, after it
//! has asked.

pub mod variable_base;

pub mod vartime_double_base;

#[cfg(feature = "alloc")]
pub mod straus;

#[cfg(feature = "alloc")]
pub mod precomputed_straus;

#[cfg(feature = "alloc")]
pub mod pippenger;

/// A reference computation and an assertion shared by the tests of the
/// algorithms of this module.
///
/// Like every test of the vector code, these exist only in a build that
/// enables AVX2 for the whole crate.  In such a build the operator `*` of a
/// point runs the vector code too, so it is no reference here: the tests
/// compare with the serial algorithms called by name, and with the sum
/// below.
#[cfg(all(test, target_feature = "avx2"))]
pub(crate) mod test_support {
    #![allow(non_snake_case)]

    use std::vec::Vec;

    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::{Identity, ValidityCheck};

    /// The sum of the products of the scalars and the points, bit by bit:
    /// one doubling for each bit position and one addition for each bit
    /// that is set.
    ///
    /// The doubling and the addition of an `EdwardsPoint` are those of the
    /// serial backend on every target.  No table, no recoding and no vector
    /// is involved.
    pub(crate) fn naive_sum(scalars: &[Scalar], points: &[EdwardsPoint]) -> EdwardsPoint {
        assert_eq!(scalars.len(), points.len());
        let bits: Vec<Vec<bool>> = scalars.iter().map(|s| s.bits_le().collect()).collect();

        let mut sum = EdwardsPoint::identity();
        for position in (0..448).rev() {
            sum = sum.double();
            for (bits, P) in bits.iter().zip(points) {
                if bits[position] {
                    sum += P;
                }
            }
        }
        sum
    }

    /// `scalar * point` by one doubling per bit and one addition per bit
    /// that is set.
    pub(crate) fn double_and_add(point: &EdwardsPoint, scalar: &Scalar) -> EdwardsPoint {
        naive_sum(&[*scalar], &[*point])
    }

    /// Asserts that `actual` is a point the crate may hold and the very
    /// point `expected` of the curve.
    ///
    /// Each algorithm multiplies a point by the integer below ℓ that the
    /// scalar stands for, whatever its recoding, so two computations of one
    /// sum agree as points of the curve, and not only as elements of the
    /// group, also where the points have a component of order two.
    #[track_caller]
    pub(crate) fn assert_same_point(actual: &EdwardsPoint, expected: &EdwardsPoint) {
        assert!(
            actual.is_valid(),
            "not a point of the subgroup: {:?}",
            actual
        );
        assert_eq!(actual, expected);
    }
}
