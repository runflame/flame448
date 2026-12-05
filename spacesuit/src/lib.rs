//! Spacesuit is a pure-Rust implementation of the Cloak protocol over the
//! `decaf448` group.
//!
//! Cloak is a protocol for confidential assets based on the
//! [Bulletproofs](https://crypto.stanford.edu/bulletproofs/) zero-knowledge
//! proof system.  _Cloaked transactions_ exchange values of different
//! “asset types” (which we call flavors) without showing the quantities or
//! the flavors: both are hidden in Pedersen commitments, which are 56-byte
//! encodings of `decaf448` group elements.
//!
//! The protocol is specified in `spec.md`, in the directory of this crate.
#![deny(missing_docs)]

mod bit_range;
mod cloak;
mod mix;
mod range_proof;
mod shuffle;
mod signed_integer;
mod value;

pub use crate::bit_range::BitRange;
pub use crate::cloak::cloak;
pub use crate::range_proof::range_proof;
pub use crate::signed_integer::SignedInteger;
pub use crate::value::{AllocatedValue, CommittedValue, Value};

// The tests and the benchmarks commit their values through these traits.
pub use crate::value::{ProverCommittable, VerifierCommittable};

// Compiles and runs the example of the README as a documentation test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
