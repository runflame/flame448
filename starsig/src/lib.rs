#![deny(missing_docs)]
#![allow(non_snake_case)]
//! Schnorr signatures on the decaf448 group, with single and batch
//! verification.
//!
//! A [`Signature`] is a pair `(R, s)` of a group element and a scalar, 112
//! bytes on the wire, that proves knowledge of the [`SigningKey`] behind a
//! [`VerificationKey`] in the context of a message. The message is whatever
//! a [Merlin](https://merlin.cool) transcript has absorbed by the time it is
//! handed to [`Signature::sign`]; [`Signature::sign_message`] is a shorthand
//! for a message that is one byte string.
//!
//! [`Signature::verify`] checks one signature.
//! [`Signature::verify_batched`] only describes the check to a
//! [`BatchVerification`] collector, and a [`BatchVerifier`] decides all the
//! checks it has collected with a single multiscalar multiplication.
//!
//! ```
//! use decaf448::Scalar;
//! use merlin::Transcript;
//! use starsig::{BatchVerifier, Signature, VerificationKey};
//!
//! // A key pair.
//! let privkey = Scalar::random(&mut rand::thread_rng());
//! let pubkey = VerificationKey::from_secret(&privkey);
//!
//! // The message is the state of a transcript ...
//! let mut transcript = Transcript::new(b"example protocol");
//! transcript.append_message(b"amount", &100u64.to_le_bytes());
//! let signature = Signature::sign(&mut transcript.clone(), privkey);
//! assert!(signature.verify(&mut transcript.clone(), pubkey).is_ok());
//!
//! // ... or a byte string under a label.
//! let other = Signature::sign_message(b"note", b"hello", privkey);
//! assert!(other.verify_message(b"note", b"hello", pubkey).is_ok());
//! assert!(other.verify_message(b"note", b"bye", pubkey).is_err());
//!
//! // A signature is 112 bytes on the wire.
//! let bytes: [u8; 112] = signature.to_bytes();
//! let decoded = Signature::from_bytes(bytes).expect("a canonical encoding");
//!
//! // Many signatures are cheaper to check together than one by one.
//! let mut batch = BatchVerifier::new(rand::thread_rng());
//! decoded.verify_batched(&mut transcript.clone(), pubkey, &mut batch);
//! other.verify_message_batched(b"note", b"hello", pubkey, &mut batch);
//! assert!(batch.verify().is_ok());
//! ```
//!
//! The protocol is specified in `docs/spec.md`.

mod batch;
mod errors;
mod key;
mod serialization;
mod signature;
mod transcript;

#[cfg(test)]
mod tests;

pub use self::batch::{
    BatchCheckpoint, BatchSnapshot, BatchVerification, BatchVerifier, SingleVerifier,
};
pub use self::errors::StarsigError;
pub use self::key::{SigningKey, VerificationKey};
pub use self::signature::Signature;
pub use self::transcript::TranscriptProtocol;

// Compiles and runs the example of the README with the documentation tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
