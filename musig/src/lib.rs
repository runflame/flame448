#![deny(missing_docs)]
#![allow(non_snake_case)]
//! MuSig on the decaf448 group: key aggregation, multi-party signing and
//! multi-message signatures, on top of the Schnorr signatures of `starsig`.
//!
//! * A [`Multikey`] aggregates several verification keys into one. The
//!   owners of the keys sign together, and the result is an ordinary
//!   [`Signature`] that verifies against the aggregated key with
//!   [`Signature::verify`].
//! * A [`Multimessage`] pairs each key with a message of its own. The
//!   result is one signature of the ordinary size that is verified with
//!   [`Multisignature::verify_multi`].
//! * [`Signer`] is the three-round protocol by which parties that do not
//!   trust each other sign in either of these contexts. A signer who holds
//!   all the keys of a multi-message signature takes the shortcut
//!   [`Multisignature::sign_multi`].
//!
//! ```
//! use decaf448::Scalar;
//! use merlin::Transcript;
//! use musig::{BatchVerifier, Multikey, Multisignature, Signature, Signer, VerificationKey};
//!
//! // Two parties, each with a key pair.
//! let privkey1 = Scalar::random(&mut rand::thread_rng());
//! let privkey2 = Scalar::random(&mut rand::thread_rng());
//! let pubkey1 = VerificationKey::from_secret(&privkey1);
//! let pubkey2 = VerificationKey::from_secret(&privkey2);
//!
//! // The two keys are aggregated into one.
//! let multikey = Multikey::new(vec![pubkey1, pubkey2]).expect("the keys decode");
//!
//! // Each party runs the protocol on its own transcript that holds the
//! // message, and passes on what each step returns.
//! let mut transcript1 = Transcript::new(b"example protocol");
//! let mut transcript2 = Transcript::new(b"example protocol");
//! let (party1, precommitment1) = Signer::start(&mut transcript1, 0, privkey1, multikey.clone());
//! let (party2, precommitment2) = Signer::start(&mut transcript2, 1, privkey2, multikey.clone());
//!
//! let precommitments = vec![precommitment1, precommitment2];
//! let (party1, commitment1) = party1.receive_precommitments(precommitments.clone());
//! let (party2, commitment2) = party2.receive_precommitments(precommitments);
//!
//! let commitments = vec![commitment1, commitment2];
//! let (party1, share1) = party1
//!     .receive_commitments(commitments.clone())
//!     .expect("the commitments match the precommitments");
//! let (party2, share2) = party2
//!     .receive_commitments(commitments)
//!     .expect("the commitments match the precommitments");
//!
//! let signature = party1
//!     .receive_shares(vec![share1, share2])
//!     .expect("the shares are valid");
//! let same_signature = party2
//!     .receive_shares(vec![share1, share2])
//!     .expect("the shares are valid");
//! assert_eq!(signature.to_bytes(), same_signature.to_bytes());
//!
//! // The verifier sees one key and an ordinary 112-byte signature.
//! assert!(signature
//!     .verify(
//!         &mut Transcript::new(b"example protocol"),
//!         multikey.aggregated_key()
//!     )
//!     .is_ok());
//!
//! // A multi-message signature: each key signs a message of its own.
//! let pairs = vec![(pubkey1, "pay 10 to Alice"), (pubkey2, "pay 20 to Bob")];
//! let signature = Signature::sign_multi(
//!     [privkey1, privkey2],
//!     pairs.clone(),
//!     &mut Transcript::new(b"example protocol"),
//! )
//! .expect("one signing key for each message");
//! assert!(signature
//!     .verify_multi(&mut Transcript::new(b"example protocol"), pairs.clone())
//!     .is_ok());
//!
//! // Like any signature, it can be verified in a batch with others.
//! let mut batch = BatchVerifier::new(rand::thread_rng());
//! signature.verify_multi_batched(&mut Transcript::new(b"example protocol"), pairs, &mut batch);
//! assert!(batch.verify().is_ok());
//! ```
//!
//! The design is described in the README of the crate and the protocols are
//! specified in `docs/musig-spec.md`.

mod context;
mod counterparty;
mod multisignature;
mod signer;

mod errors;
mod transcript;

#[cfg(test)]
mod tests;

// Convenience re-exports from `starsig` crate.
pub use starsig::TranscriptProtocol as StarsigTranscriptProtocol;
pub use starsig::{
    BatchCheckpoint, BatchSnapshot, BatchVerification, BatchVerifier, Signature, SingleVerifier,
    StarsigError, VerificationKey,
};

pub use self::context::{Multikey, Multimessage, MusigContext};
pub use self::errors::MusigError;
pub use self::multisignature::Multisignature;
pub use self::signer::{
    Signer, SignerAwaitingCommitments, SignerAwaitingPrecommitments, SignerAwaitingShares,
};
pub use self::transcript::TranscriptProtocol;
