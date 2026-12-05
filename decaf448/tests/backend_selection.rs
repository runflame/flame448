//! Which backend the scalar multiplications of the crate run on.
//!
//! The crate has two implementations of its scalar multiplications, the
//! portable `serial` one and the `avx2` one for x86_64, which give the same
//! results.  For that very reason a test suite cannot tell from the results
//! which one it has exercised, and a build that was meant to test the
//! vector code could pass on the serial code without anyone noticing.
//!
//! This file closes that gap.  It asserts that the backend in use is the
//! one the build configuration calls for:
//!
//! * with AVX2 enabled for the whole build (`-C target-feature=+avx2`), the
//!   vector backend, whatever the processor says: this is the configuration
//!   in which every other test of the crate exercises the vector code;
//! * on x86_64 otherwise, the vector backend if and only if the processor
//!   has AVX2;
//! * on other architectures, and in a build with
//!   `--cfg decaf448_backend="serial"`, the serial backend.
//!
//! Those rules follow the processor, so on a machine that has no AVX2, or
//! does not own up to it, a build with run-time selection passes them on
//! the serial code.  A run that is meant for one backend therefore says so:
//! with `DECAF448_EXPECT_BACKEND=avx2` or `=serial` in the environment of
//! the tests, the suite fails on any other backend.  The workflow that the
//! workspace keeps for continuous integration, `.github/workflows/decaf448.yml`, sets it
//! in each of its configurations.
//!
//! The name of the backend comes from `decaf448::__internals`, a hidden
//! module compiled under the feature `__internals` only, which the
//! dev-dependency of the crate on itself turns on for its tests.
//!
//! "Has AVX2" means more than a bit of CPUID: the operating system must
//! keep the 256-bit registers across a context switch as well, or the
//! first vector instruction faults.  The crate leaves the question to the
//! `cpufeatures` crate, which has asked both parts since its version 0.2.8
//! only, and the last test of this file holds the manifest to that.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use decaf448::__internals::selected_backend;

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    not(decaf448_backend = "serial")
))]
#[test]
fn a_build_for_avx2_runs_the_vector_backend() {
    assert_eq!(selected_backend(), "avx2");
}

#[cfg(all(target_arch = "x86_64", not(decaf448_backend = "serial")))]
#[test]
fn on_x86_64_the_processor_decides() {
    // The standard library is a second way to ask, and its answer is yes
    // only if the operating system has enabled the 256-bit registers too.
    let expected = if std::is_x86_feature_detected!("avx2") {
        "avx2"
    } else {
        "serial"
    };
    assert_eq!(selected_backend(), expected);
}

#[cfg(not(all(target_arch = "x86_64", not(decaf448_backend = "serial"))))]
#[test]
fn without_the_vector_code_the_serial_backend_runs() {
    assert_eq!(selected_backend(), "serial");
}

#[test]
fn the_backend_is_the_one_the_run_expects() {
    // Unset, the variable asks for nothing.  Set, it must name the backend
    // in use: a misspelt name fails as well, because no backend has it.
    match std::env::var("DECAF448_EXPECT_BACKEND") {
        Ok(expected) => assert_eq!(
            selected_backend(),
            expected,
            "DECAF448_EXPECT_BACKEND names another backend than the one selected"
        ),
        Err(std::env::VarError::NotPresent) => {}
        Err(error) => panic!("DECAF448_EXPECT_BACKEND cannot be read: {error}"),
    }
}

#[test]
fn the_backend_does_not_change() {
    let first = selected_backend();
    assert!(first == "avx2" || first == "serial");
    for _ in 0..3 {
        assert_eq!(selected_backend(), first);
    }
}

#[test]
fn a_product_is_the_same_on_whichever_backend() {
    use decaf448::constants::DECAF_BASEPOINT_POINT;
    use decaf448::traits::Identity;
    use decaf448::{DecafPoint, Scalar};

    // 1000·B through the backend, and by a thousand additions, which no
    // backend has a part in.
    let B = DECAF_BASEPOINT_POINT;
    let mut sum = DecafPoint::identity();
    for _ in 0..1000 {
        sum += B;
    }
    assert_eq!(B * Scalar::from(1000u16), sum);
}

#[test]
fn the_manifest_requires_a_cpufeatures_that_asks_the_operating_system() {
    // Up to 0.2.7 `cpufeatures` took the word of CPUID for AVX2.  On a
    // machine whose processor has it and whose operating system or
    // hypervisor has not enabled the 256-bit registers, the crate would
    // then select the vector backend and fault.  From 0.2.8 on the answer
    // depends on XCR0 as well.  A lock file hides which versions the
    // manifest lets a dependent crate resolve, so this reads the manifest.
    let manifest = include_str!("../Cargo.toml");
    let requirement = manifest
        .lines()
        .find_map(|line| line.strip_prefix("cpufeatures = \""))
        .and_then(|rest| rest.split('"').next())
        .expect("the manifest names cpufeatures and a version on one line");

    // A bare version is a caret requirement: the least version it admits.
    let mut numbers = requirement.split('.').map(|number| {
        number
            .parse::<u32>()
            .expect("the requirement is a bare version")
    });
    let least = [(); 3].map(|_| numbers.next().unwrap_or(0));
    assert!(
        least >= [0, 2, 8],
        "cpufeatures {requirement} admits versions that do not check the operating system"
    );
}
