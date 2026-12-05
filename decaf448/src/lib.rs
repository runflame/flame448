// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/lib.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! The decaf448 prime-order group, in pure Rust.
//!
//! decaf448 is the group that [RFC 9496] builds from edwards448, Mike
//! Hamburg's "Goldilocks" curve, with his Decaf technique.  The curve has
//! cofactor 4; the encoding removes it, so that protocols get a group of
//! prime order in which every element has exactly one 56-byte encoding.
//!
//! This port is based on work by isis agora lovecruft and Henry de Valence
//! on `curve25519-dalek`. Its public group API follows ristretto255 in
//! version 4.1.3. Its building blocks are:
//!
//! * [`decaf`]: the group itself.  [`DecafPoint`] is a group element and
//!   [`CompressedDecaf`] its 56-byte encoding.
//! * [`scalar`]: integers modulo the group order ℓ, a 446-bit prime.
//! * [`constants`]: the canonical generator, as a point, as bytes and as a
//!   precomputed table, and the order.
//! * [`traits`]: what the point types have in common, and the sums of
//!   products s_1·P_1 + … + s_n·P_n.
//!
//! ```
//! use decaf448::constants::DECAF_BASEPOINT_POINT;
//! use decaf448::{CompressedDecaf, DecafPoint, Scalar};
//!
//! // Scalars multiply group elements, in constant time.
//! let secret = Scalar::from(0xdecaf448u32);
//! let public: DecafPoint = DECAF_BASEPOINT_POINT * secret;
//!
//! // An element has one encoding, and only encodings decode.
//! let bytes: [u8; 56] = public.compress().to_bytes();
//! let decoded = CompressedDecaf(bytes).decompress();
//! assert_eq!(decoded, Some(public));
//! ```
//!
//! # Scalar multiplication
//!
//! | Operation | Entry point | Time |
//! |-----------|-------------|------|
//! | s·P | `point * scalar`, `scalar * point` | constant |
//! | s·B for the generator B | [`DecafPoint::mul_base`], `DECAF_BASEPOINT_TABLE * &scalar` | constant |
//! | s·P for one P and many s | `DecafBasepointTable` | constant |
//! | s_1·P_1 + … + s_n·P_n | [`traits::MultiscalarMul`] | constant |
//! | the same, on public data | [`traits::VartimeMultiscalarMul`] | variable |
//! | the same, with some P_i known in advance | `VartimeDecafPrecomputation` | variable |
//! | a·A + b·B | [`DecafPoint::vartime_double_scalar_mul_basepoint`] | variable |
//!
//! Scalar and group arithmetic use constant-time algorithms unless the
//! operation, trait or type is marked `vartime`. Variable-time operations
//! take public inputs, such as the terms of a verification equation.
//! Formatting and error handling can reveal information about their inputs.
//!
//! # Features
//!
//! * `alloc` (default): what needs a heap.  The multiscalar traits for
//!   `DecafPoint`, `VartimeDecafPrecomputation` and `Scalar::batch_invert`.
//! * `precomputed-tables` (default): `DecafBasepointTable`, the table
//!   `DECAF_BASEPOINT_TABLE` of the generator and the table of its odd
//!   multiples, about 98 kB of constants; about 115 kB on x86_64, where
//!   the `avx2` backend has the odd multiples once more in a form of its
//!   own.  Multiples of the generator are then three to four times
//!   faster; without the feature the same functions compute the same
//!   results by the generic route.
//! * `zeroize` (default): `Zeroize` for secret-carrying types, and wiping
//!   of the scalar recodings inside the constant-time multiplications.
//! * `rand_core`: random generation of scalars and group elements.
//! * `digest`: hashing to scalars and to group elements with an
//!   extendable-output function.
//! * `serde`: serialization of the public types as 56 bytes.  A `Scalar`
//!   and a `DecafPoint` are validated when they are read; a
//!   `CompressedDecaf` holds any 56 bytes, and
//!   [`CompressedDecaf::decompress`] is what validates it.
//!
//! The crate is `no_std`; none of its features need `std`.
//!
//! # Backends
//!
//! There are two implementations of the arithmetic, and the crate chooses
//! between them by itself.
//!
//! * `serial`: portable 64-bit code with field elements and scalars in
//!   eight 56-bit limbs.  It runs on every target.
//! * `avx2`: scalar multiplications of every kind on x86_64 processors
//!   that have AVX2, with four field operations computed at a time.  The
//!   processor is asked when the program runs, so one binary serves
//!   machines with and without AVX2; a build with
//!   `-C target-feature=+avx2` skips the question.
//!
//! Both give the same results.  Compiling with
//! `--cfg decaf448_backend="serial"` in `RUSTFLAGS` leaves the vector code
//! out and uses the serial backend everywhere.  `README.md` has the
//! details.
//!
//! # Representation
//!
//! RFC 9496 describes the group with points of edwards448.  This crate
//! holds its elements as points of the twisted Edwards curve
//! -x² + y² = 1 - 39082·x²y², on which the formulas that
//! `curve25519-dalek` uses apply, and produces the same encodings.  The
//! file `docs/decaf448-twisted.md` of the crate specifies the
//! representation and `README.md` says how the constants, the tables and
//! the test vectors are generated.
//!
//! [RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496

#![no_std]
#![warn(
    clippy::unwrap_used,
    missing_docs,
    rust_2018_idioms,
    unused_lifetimes,
    unused_qualifications
)]

#[cfg(feature = "alloc")]
#[allow(unused_imports)]
#[macro_use]
extern crate alloc;

#[cfg(test)]
#[macro_use]
extern crate std;

// Re-exported so that callers name the hash traits of the version this crate uses.
#[cfg(feature = "digest")]
pub use digest;

// Declared before the modules that invoke the macros.
#[macro_use]
pub(crate) mod macros;

// ------------------------------------------------------------------------
// The public modules
// ------------------------------------------------------------------------

// Integers modulo the group order.
pub mod scalar;

// The decaf448 group.
pub mod decaf;

// The generator and the order.
pub mod constants;

// Traits of the point types.
pub mod traits;

// ------------------------------------------------------------------------
// The internal modules
// ------------------------------------------------------------------------

// Field arithmetic modulo p = 2^448 - 2^224 - 1.
pub(crate) mod field;

// Points of the twisted Edwards curve that group elements are held as.
pub(crate) mod edwards;

// Arithmetic backends: limbs, curve models and scalar multiplication.
pub(crate) mod backend;

// Lookup tables of the multiples of a point.
pub(crate) mod window;

pub use crate::decaf::{CompressedDecaf, DecafPoint};
pub use crate::scalar::Scalar;

// Compiles the example of the README as a documentation test.  The example
// uses the sums of products and hashes to the group.
#[cfg(all(doctest, feature = "alloc", feature = "digest"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// Crate internals, for the integration tests and the benchmarks of this
/// crate and nothing else.
///
/// This module is not part of the public API.  It exists only under the
/// feature `__internals`, which the crate turns on for its own tests and
/// benchmarks; an ordinary build does not contain it.  It is hidden from
/// the documentation and may change or disappear in any release.
///
/// Its two functions on points are total: whatever they are given, the
/// `DecafPoint` they return is one the crate may hold.  The field element type is the
/// raw one of the backend.  Its arithmetic has preconditions, the limb
/// bounds that the public types take care of, and outside them it panics
/// under debug assertions and computes a wrong field element without.
/// That is what the limb tests are after; no field element, however
/// obtained, becomes a group element except through
/// [`elligator_decaf_flavor`](__internals::elligator_decaf_flavor).
#[cfg(feature = "__internals")]
#[doc(hidden)]
pub mod __internals {
    pub use crate::field::FieldElement;

    use crate::decaf::DecafPoint;

    /// The function MAP of RFC 9496, section 5.3.4, after the reduction of
    /// its input: one half of `DecafPoint::from_uniform_bytes`.
    ///
    /// Any limbs are accepted.  The crate-internal function wants its input
    /// loose, which a caller from outside cannot be held to, so the limbs
    /// are carried first; the field element they stand for is unchanged.
    pub fn elligator_decaf_flavor(r_0: &FieldElement) -> DecafPoint {
        DecafPoint::elligator_decaf_flavor(&FieldElement::reduce(r_0.0))
    }

    /// The double of an element by the dedicated doubling formulas, which
    /// the public API reaches only through scalar multiplication.
    pub fn double(point: &DecafPoint) -> DecafPoint {
        DecafPoint(point.0.double())
    }

    /// The name of the backend that scalar multiplications run on in this
    /// process: `"avx2"` or `"serial"`.
    ///
    /// A test that is meant to exercise one backend asserts this, so that
    /// it cannot pass on the other one unnoticed.
    pub fn selected_backend() -> &'static str {
        crate::backend::get_selected_backend().name()
    }
}
