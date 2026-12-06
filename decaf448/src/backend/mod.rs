// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/mod.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! The arithmetic underneath the public types, one implementation per
//! strategy.
//!
//! The backend code is split in two parts, in the manner of
//! `curve25519-dalek`.
//!
//! The [`serial`] backend holds the portable arithmetic: scalars modulo the
//! group order, field elements modulo p = 2^448 − 2^224 − 1, the curve
//! models and the scalar multiplication algorithms built on them.
//!
//! The `vector` backend, which exists on x86_64, computes four field
//! operations at once with AVX2 and builds the point operations on the
//! parallel formulas of Hisil, Wong, Carter and Dawson.  It takes scalars,
//! single field elements and everything that is not a scalar multiplication
//! from the serial backend.
//!
//! The two strategies use different curve models, so each brings its own
//! copy of the scalar multiplication algorithms, and this module is where
//! the choice between them is made: every algorithm has a function here
//! that asks [`get_selected_backend`] which copy to call.  The rest of the
//! crate calls scalar multiplications through this module only, never
//! through a backend by name, and does not know which one runs.
//!
//! # Which backend runs
//!
//! * On x86_64 the processor is asked, once, whether it has AVX2 and
//!   whether the operating system has enabled the registers of it.  If
//!   both, the vector backend runs; otherwise the serial one.  A build that
//!   enables AVX2 for the whole crate (`-C target-feature=+avx2`, or a
//!   `target-cpu` that implies it) knows the answer when compiling and
//!   does not ask.
//! * On every other architecture the serial backend runs; the vector code
//!   is not compiled.
//! * A build with `--cfg decaf448_backend="serial"` among the flags of the
//!   compiler runs the serial backend on every architecture; the vector
//!   code is not compiled then either.
//!
//! The choice is made anew by each call, from an answer that is cached, and
//! is the same for the whole life of the process.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use crate::edwards::EdwardsPoint;
use crate::scalar::Scalar;

/// Recode the scalars for constant-time Straus. Reserve from the actual
/// point count so that secret digits never move to a new allocation.
#[cfg(feature = "alloc")]
fn straus_radix16_digits<I>(scalars: I, point_count: usize) -> impl AsRef<[[i8; 112]]>
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<Scalar>,
{
    use core::borrow::Borrow;

    let storage = alloc::vec::Vec::with_capacity(point_count);
    // Install the guard before calling user-supplied iterator or Borrow code.
    #[cfg(feature = "zeroize")]
    let storage = zeroize::Zeroizing::new(storage);
    let mut digits = storage;
    for scalar in scalars {
        assert!(
            digits.len() < point_count,
            "one scalar is needed for each point"
        );
        digits.push(scalar.borrow().as_radix_16());
    }
    assert_eq!(
        digits.len(),
        point_count,
        "one scalar is needed for each point"
    );
    digits
}

pub mod serial;

#[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
pub mod vector;

/// Tells whether the processor this code runs on has AVX2, without which no
/// function of the `vector` backend may be called.
///
/// The processor is asked once and the answer remembered.  In a build that
/// enables AVX2 for the whole crate the answer is known when compiling.
///
/// Having AVX2 takes two things: the processor implements it, and the
/// operating system has enabled the 256-bit registers and keeps them
/// across a context switch.  Without the second a vector instruction
/// faults, whatever CPUID says of the first.  `cpufeatures` asks for both,
/// from its version 0.2.8 on, which is the least one the manifest admits.
#[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
#[inline]
pub(crate) fn avx2_is_available() -> bool {
    cpufeatures::new!(cpuid_avx2, "avx2");
    cpuid_avx2::init().get()
}

/// The implementations a scalar multiplication can be dispatched to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum BackendKind {
    /// The four-way parallel implementation of `vector`, on AVX2.
    #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
    Avx2,
    /// The portable implementation of [`serial`].
    Serial,
}

impl BackendKind {
    /// The name of the backend, by which the tests and the benchmarks of
    /// the crate tell which one they ran on.
    #[cfg(any(test, feature = "__internals"))]
    pub(crate) fn name(self) -> &'static str {
        match self {
            #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
            BackendKind::Avx2 => "avx2",
            BackendKind::Serial => "serial",
        }
    }
}

/// Picks the best backend that the processor this code runs on supports.
///
/// This is the one place that decides whether the vector code may run:
/// `BackendKind::Avx2` is returned only after the processor has been
/// found to have AVX2.
#[inline]
pub(crate) fn get_selected_backend() -> BackendKind {
    #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
    if avx2_is_available() {
        return BackendKind::Avx2;
    }

    BackendKind::Serial
}

/// Computes `scalar * point` in constant time.
pub(crate) fn variable_base_mul(point: &EdwardsPoint, scalar: &Scalar) -> EdwardsPoint {
    match get_selected_backend() {
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        BackendKind::Avx2 => vector::scalar_mul::variable_base::spec_avx2::mul(point, scalar),
        BackendKind::Serial => serial::scalar_mul::variable_base::mul(point, scalar),
    }
}

/// Computes a·A + b·B in variable time, where B is the generator of the
/// group as a point of the twisted curve.
pub(crate) fn vartime_double_base_mul(a: &Scalar, A: &EdwardsPoint, b: &Scalar) -> EdwardsPoint {
    match get_selected_backend() {
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        BackendKind::Avx2 => vector::scalar_mul::vartime_double_base::spec_avx2::mul(a, A, b),
        BackendKind::Serial => serial::scalar_mul::vartime_double_base::mul(a, A, b),
    }
}

/// Computes the sum of the products of `scalars` and `points` in constant
/// time, by Straus's method.
#[cfg(feature = "alloc")]
pub(crate) fn straus_multiscalar_mul<I, J>(scalars: I, points: J) -> EdwardsPoint
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<Scalar>,
    J: IntoIterator,
    J::Item: core::borrow::Borrow<EdwardsPoint>,
{
    use crate::traits::MultiscalarMul;

    match get_selected_backend() {
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        BackendKind::Avx2 => {
            vector::scalar_mul::straus::spec_avx2::Straus::multiscalar_mul::<I, J>(scalars, points)
        }
        BackendKind::Serial => {
            serial::scalar_mul::straus::Straus::multiscalar_mul::<I, J>(scalars, points)
        }
    }
}

/// Computes the sum of the products of `scalars` and `points` in variable
/// time, by Straus's method, or returns `None` if a point is `None`.
#[cfg(feature = "alloc")]
pub(crate) fn straus_optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<EdwardsPoint>
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<Scalar>,
    J: IntoIterator<Item = Option<EdwardsPoint>>,
{
    use crate::traits::VartimeMultiscalarMul;

    match get_selected_backend() {
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        BackendKind::Avx2 => {
            vector::scalar_mul::straus::spec_avx2::Straus::optional_multiscalar_mul::<I, J>(
                scalars, points,
            )
        }
        BackendKind::Serial => {
            serial::scalar_mul::straus::Straus::optional_multiscalar_mul::<I, J>(scalars, points)
        }
    }
}

/// Computes the sum of the products of `scalars` and `points` in variable
/// time, by Pippenger's method, or returns `None` if a point is `None`.
#[cfg(feature = "alloc")]
pub(crate) fn pippenger_optional_multiscalar_mul<I, J>(
    scalars: I,
    points: J,
) -> Option<EdwardsPoint>
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<Scalar>,
    J: IntoIterator<Item = Option<EdwardsPoint>>,
{
    use crate::traits::VartimeMultiscalarMul;

    match get_selected_backend() {
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        BackendKind::Avx2 => {
            vector::scalar_mul::pippenger::spec_avx2::Pippenger::optional_multiscalar_mul::<I, J>(
                scalars, points,
            )
        }
        BackendKind::Serial => {
            serial::scalar_mul::pippenger::Pippenger::optional_multiscalar_mul::<I, J>(
                scalars, points,
            )
        }
    }
}

/// Tables of static points for variable-time sums, in the form of the
/// backend that was selected when they were built.
///
/// A precomputation outlives the call that makes it, so the choice of
/// backend is recorded in the value: each variant wraps the type of one
/// backend, and a sum is computed by the backend that built the tables.
#[cfg(feature = "alloc")]
pub(crate) enum VartimePrecomputedStraus {
    /// Tables of the `vector` backend, for AVX2.
    #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
    Avx2(vector::scalar_mul::precomputed_straus::spec_avx2::VartimePrecomputedStraus),
    /// Tables of the [`serial`] backend.
    Serial(serial::scalar_mul::precomputed_straus::VartimePrecomputedStraus),
}

#[cfg(feature = "alloc")]
impl VartimePrecomputedStraus {
    /// Builds the tables of the static points.
    pub(crate) fn new<I>(static_points: I) -> Self
    where
        I: IntoIterator,
        I::Item: core::borrow::Borrow<EdwardsPoint>,
    {
        use crate::traits::VartimePrecomputedMultiscalarMul;

        match get_selected_backend() {
            #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
            BackendKind::Avx2 => VartimePrecomputedStraus::Avx2(
                vector::scalar_mul::precomputed_straus::spec_avx2::VartimePrecomputedStraus::new(
                    static_points,
                ),
            ),
            BackendKind::Serial => VartimePrecomputedStraus::Serial(
                serial::scalar_mul::precomputed_straus::VartimePrecomputedStraus::new(
                    static_points,
                ),
            ),
        }
    }

    /// Computes the sum of the products of the static scalars and the
    /// static points and of the dynamic scalars and the dynamic points, in
    /// variable time, or returns `None` if a dynamic point is `None`.
    pub(crate) fn optional_mixed_multiscalar_mul<I, J, K>(
        &self,
        static_scalars: I,
        dynamic_scalars: J,
        dynamic_points: K,
    ) -> Option<EdwardsPoint>
    where
        I: IntoIterator,
        I::Item: core::borrow::Borrow<Scalar>,
        J: IntoIterator,
        J::Item: core::borrow::Borrow<Scalar>,
        K: IntoIterator<Item = Option<EdwardsPoint>>,
    {
        use crate::traits::VartimePrecomputedMultiscalarMul;

        match self {
            #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
            VartimePrecomputedStraus::Avx2(inner) => inner.optional_mixed_multiscalar_mul(
                static_scalars,
                dynamic_scalars,
                dynamic_points,
            ),
            VartimePrecomputedStraus::Serial(inner) => inner.optional_mixed_multiscalar_mul(
                static_scalars,
                dynamic_scalars,
                dynamic_points,
            ),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use crate::backend::serial::scalar_mul::test_support::{random_point, random_scalar};

    #[cfg(feature = "alloc")]
    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::SeedableRng;

    /// How many results the vector backend has handed back on this thread.
    ///
    /// Each of its scalar multiplications ends by unpacking one vector
    /// point, and the tests of the crate count those.  Where the vector
    /// backend is not compiled there are none.
    fn vector_results() -> usize {
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        return vector::avx2::edwards::UNPACKED_POINTS.with(|count| count.get());

        #[cfg(not(all(target_arch = "x86_64", not(decaf448_backend = "serial"))))]
        0
    }

    /// Checks one computation made through this module: it gives the point
    /// that the serial backend computes when called by name, and it ran on
    /// the selected backend.
    ///
    /// The second part is what a comparison of results cannot show, since
    /// the backends agree.
    #[track_caller]
    fn assert_dispatched(dispatched: impl FnOnce() -> EdwardsPoint, serial: EdwardsPoint) {
        let before = vector_results();
        let dispatched = dispatched();
        let on_the_vector_backend = vector_results() - before;

        assert_eq!(dispatched, serial);

        match get_selected_backend() {
            #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
            BackendKind::Avx2 => assert_eq!(
                on_the_vector_backend, 1,
                "the vector backend is selected and did not run"
            ),
            BackendKind::Serial => assert_eq!(
                on_the_vector_backend, 0,
                "the serial backend is selected and vector code ran"
            ),
        }
    }

    #[test]
    fn the_selected_backend_is_the_best_one_there_is() {
        let selected = get_selected_backend();

        // A build that enables AVX2 for the whole crate runs the vector
        // backend.  The tests of the vector code rely on this: if the
        // selection fell back to the serial backend, the whole suite would
        // pass without having run a single vector instruction.
        #[cfg(all(
            target_arch = "x86_64",
            target_feature = "avx2",
            not(decaf448_backend = "serial")
        ))]
        assert_eq!(selected, BackendKind::Avx2);

        // Otherwise the processor decides, and the standard library is a
        // second way to ask it.
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        {
            let expected = if std::is_x86_feature_detected!("avx2") {
                BackendKind::Avx2
            } else {
                BackendKind::Serial
            };
            assert_eq!(selected, expected);
            assert_eq!(selected == BackendKind::Avx2, avx2_is_available());
        }

        // Where the vector backend is not compiled there is no choice.
        #[cfg(not(all(target_arch = "x86_64", not(decaf448_backend = "serial"))))]
        assert_eq!(selected, BackendKind::Serial);

        // The answer does not change.
        for _ in 0..3 {
            assert_eq!(get_selected_backend(), selected);
        }
    }

    #[test]
    fn backends_have_names() {
        assert_eq!(BackendKind::Serial.name(), "serial");
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        assert_eq!(BackendKind::Avx2.name(), "avx2");

        #[cfg(all(
            target_arch = "x86_64",
            target_feature = "avx2",
            not(decaf448_backend = "serial")
        ))]
        assert_eq!(get_selected_backend().name(), "avx2");
    }

    #[test]
    fn the_serial_backend_runs_no_vector_code() {
        // The other half of what `assert_dispatched` relies on: called by
        // name, the serial code leaves the count alone on every target.
        let mut rng = StdRng::seed_from_u64(0xbe05);
        let P = random_point(&mut rng);
        let s = random_scalar(&mut rng);

        let before = vector_results();
        let _ = serial::scalar_mul::variable_base::mul(&P, &s);
        let _ = serial::scalar_mul::vartime_double_base::mul(&s, &P, &s);
        let _ = P + P.double();
        assert_eq!(vector_results(), before);
    }

    #[test]
    fn variable_base_mul_runs_the_selected_backend() {
        let mut rng = StdRng::seed_from_u64(0xbe00);
        for _ in 0..4 {
            let P = random_point(&mut rng);
            let s = random_scalar(&mut rng);
            assert_dispatched(
                || variable_base_mul(&P, &s),
                serial::scalar_mul::variable_base::mul(&P, &s),
            );
        }

        // The operator of the points goes through the same function.
        let P = random_point(&mut rng);
        let s = random_scalar(&mut rng);
        assert_dispatched(|| P * s, serial::scalar_mul::variable_base::mul(&P, &s));
    }

    #[test]
    fn vartime_double_base_mul_runs_the_selected_backend() {
        let mut rng = StdRng::seed_from_u64(0xbe01);
        for _ in 0..4 {
            let A = random_point(&mut rng);
            let a = random_scalar(&mut rng);
            let b = random_scalar(&mut rng);
            assert_dispatched(
                || vartime_double_base_mul(&a, &A, &b),
                serial::scalar_mul::vartime_double_base::mul(&a, &A, &b),
            );
        }
    }

    /// Scalars and points for a sum of `size` products.
    #[cfg(feature = "alloc")]
    fn sum(rng: &mut StdRng, size: usize) -> (Vec<Scalar>, Vec<EdwardsPoint>) {
        (
            (0..size).map(|_| random_scalar(rng)).collect(),
            (0..size).map(|_| random_point(rng)).collect(),
        )
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn straus_runs_the_selected_backend() {
        use crate::traits::{MultiscalarMul, VartimeMultiscalarMul};
        use serial::scalar_mul::straus::Straus;

        let mut rng = StdRng::seed_from_u64(0xbe02);
        for size in [0, 1, 2, 5] {
            let (scalars, points) = sum(&mut rng, size);
            let present = || points.iter().map(|P| Some(*P));

            assert_dispatched(
                || straus_multiscalar_mul(&scalars, &points),
                Straus::multiscalar_mul(&scalars, &points),
            );
            assert_dispatched(
                || {
                    straus_optional_multiscalar_mul(&scalars, present())
                        .expect("no point is missing")
                },
                Straus::optional_multiscalar_mul(&scalars, present()).expect("no point is missing"),
            );

            // A missing point is reported by every backend.
            let with_a_gap = present().chain([None]);
            let scalars_and_one = scalars.iter().chain([&Scalar::ONE]);
            assert!(straus_optional_multiscalar_mul(scalars_and_one, with_a_gap).is_none());
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn pippenger_runs_the_selected_backend() {
        use crate::traits::VartimeMultiscalarMul;
        use serial::scalar_mul::pippenger::Pippenger;

        let mut rng = StdRng::seed_from_u64(0xbe03);
        // Sizes with digits of four and of five bits.
        for size in [0, 1, 6, 75] {
            let (scalars, points) = sum(&mut rng, size);
            let present = || points.iter().map(|P| Some(*P));

            assert_dispatched(
                || {
                    pippenger_optional_multiscalar_mul(&scalars, present())
                        .expect("no point is missing")
                },
                Pippenger::optional_multiscalar_mul(&scalars, present())
                    .expect("no point is missing"),
            );

            let with_a_gap = present().chain([None]);
            let scalars_and_one = scalars.iter().chain([&Scalar::ONE]);
            assert!(pippenger_optional_multiscalar_mul(scalars_and_one, with_a_gap).is_none());
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn precomputed_straus_runs_the_selected_backend() {
        use crate::traits::VartimePrecomputedMultiscalarMul;
        use serial::scalar_mul::precomputed_straus::VartimePrecomputedStraus as Serial;

        let mut rng = StdRng::seed_from_u64(0xbe04);
        for (static_count, dynamic_count) in [(0, 0), (1, 0), (0, 1), (3, 2)] {
            let (static_scalars, static_points) = sum(&mut rng, static_count);
            let (dynamic_scalars, dynamic_points) = sum(&mut rng, dynamic_count);
            let present = || dynamic_points.iter().map(|P| Some(*P));

            let precomputation = VartimePrecomputedStraus::new(&static_points);

            // The tables are those of the backend that was selected when
            // they were built.
            match get_selected_backend() {
                #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
                BackendKind::Avx2 => {
                    assert!(matches!(precomputation, VartimePrecomputedStraus::Avx2(_)))
                }
                BackendKind::Serial => {
                    assert!(matches!(
                        precomputation,
                        VartimePrecomputedStraus::Serial(_)
                    ))
                }
            }

            assert_dispatched(
                || {
                    precomputation
                        .optional_mixed_multiscalar_mul(
                            &static_scalars,
                            &dynamic_scalars,
                            present(),
                        )
                        .expect("no point is missing")
                },
                Serial::new(&static_points)
                    .optional_mixed_multiscalar_mul(&static_scalars, &dynamic_scalars, present())
                    .expect("no point is missing"),
            );

            let with_a_gap = present().chain([None]);
            let scalars_and_one = dynamic_scalars.iter().chain([&Scalar::ONE]);
            assert!(precomputation
                .optional_mixed_multiscalar_mul(&static_scalars, scalars_and_one, with_a_gap)
                .is_none());
        }
    }

    // The two tests below hold the documentation to the sizes of the
    // tables, which differ between the backends.  If one fails, the figures
    // to bring in line are in `README.md` (the table of features and the
    // section on backends), in the documentation of the crate and in that
    // of `VartimeDecafPrecomputation`.

    #[cfg(feature = "alloc")]
    #[test]
    fn the_table_of_a_static_point_has_its_documented_size() {
        use crate::window::NafLookupTable8;
        use serial::curve_models::AffineNielsPoint;

        // "12 kB": 64 affine points of three field elements.
        assert_eq!(size_of::<NafLookupTable8<AffineNielsPoint>>(), 12_288);

        // "16 kB": 64 projective points of four field elements, in vectors.
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        {
            use vector::avx2::CachedPoint;

            assert_eq!(size_of::<NafLookupTable8<CachedPoint>>(), 16_384);
            assert_eq!(align_of::<NafLookupTable8<CachedPoint>>(), 32);
        }
    }

    #[cfg(feature = "precomputed-tables")]
    #[test]
    fn the_constant_tables_have_their_documented_size() {
        use crate::constants::{AFFINE_ODD_MULTIPLES_OF_BASEPOINT, TWISTED_BASEPOINT_TABLE};

        // "About 98 kB": the table of the generator and the table of its
        // odd multiples, both of the serial backend and on every target.
        let serial =
            size_of_val(TWISTED_BASEPOINT_TABLE) + size_of_val(&AFFINE_ODD_MULTIPLES_OF_BASEPOINT);
        assert_eq!(serial, 86_016 + 12_288);

        // "About 115 kB on x86_64": the vector backend has the odd
        // multiples once more, in its own form.
        #[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
        {
            let vector = size_of_val(&vector::avx2::constants::BASEPOINT_ODD_LOOKUP_TABLE);
            assert_eq!(vector, 16_384);
            assert_eq!(serial + vector, 114_688);
        }
    }
}
