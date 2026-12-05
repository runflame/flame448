//! Errors related to proving and verifying proofs.

extern crate alloc;

#[cfg(feature = "yoloproofs")]
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(feature = "std")]
use thiserror::Error;

/// The ways in which creating, verifying or parsing a proof can fail.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "std", derive(Error))]
pub enum ProofError {
    /// The proof was checked and did not verify.
    #[cfg_attr(feature = "std", error("Proof verification failed."))]
    VerificationError,
    /// The bytes given to a parser are not the encoding of a proof.
    #[cfg_attr(feature = "std", error("Proof data could not be parsed."))]
    FormatError,
    /// The prover was given a number of blinding factors that differs
    /// from the number of values.
    #[cfg_attr(feature = "std", error("Wrong number of blinding factors supplied."))]
    WrongNumBlindingFactors,
    /// A range proof was requested for a bitsize other than \\(8\\),
    /// \\(16\\), \\(32\\) or \\(64\\).
    #[cfg_attr(feature = "std", error("Invalid bitsize, must have n = 8,16,32,64."))]
    InvalidBitsize,
    /// An aggregated proof was requested for a number of values that is
    /// not a power of two.
    #[cfg_attr(
        feature = "std",
        error("Invalid aggregation size, m must be a power of 2.")
    )]
    InvalidAggregation,
    /// The generators at hand are fewer than the proof needs.
    #[cfg_attr(
        feature = "std",
        error("Invalid generators size, too few generators for proof")
    )]
    InvalidGeneratorsLength,
    /// The inputs of the proof do not have the length the proof requires.
    #[cfg_attr(
        feature = "std",
        error("Invalid input size, incorrect input length for proof")
    )]
    InvalidInputLength,
    /// Something went wrong inside the prover.
    ///
    /// A single-party proof is made by running the multiparty protocol
    /// with one party.  That protocol is not visible through the
    /// single-party API, so the errors it reports, other than those with a
    /// counterpart above, are passed on as internal ones.
    #[cfg_attr(feature = "std", error("Internal error during proof creation: {0}"))]
    ProvingError(MPCError),
}

impl From<MPCError> for ProofError {
    fn from(e: MPCError) -> ProofError {
        match e {
            MPCError::InvalidBitsize => ProofError::InvalidBitsize,
            MPCError::InvalidAggregation => ProofError::InvalidAggregation,
            MPCError::InvalidGeneratorsLength => ProofError::InvalidGeneratorsLength,
            _ => ProofError::ProvingError(e),
        }
    }
}

/// The ways in which the multiparty protocol for aggregated range proofs
/// can fail.
///
/// The type is separate from [`ProofError`] so that the API stays
/// layered: the single-party prover uses the multiparty protocol
/// internally, and its callers should not have to know about dealers and
/// parties.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "std", derive(Error))]
pub enum MPCError {
    /// The dealer sent a challenge equal to zero, which would cancel the
    /// blinding factors.
    #[cfg_attr(feature = "std", error("Dealer gave a malicious challenge value."))]
    MaliciousDealer,
    /// A range proof was requested for a bitsize other than \\(8\\),
    /// \\(16\\), \\(32\\) or \\(64\\).
    #[cfg_attr(feature = "std", error("Invalid bitsize, must have n = 8,16,32,64"))]
    InvalidBitsize,
    /// An aggregated proof was requested for a number of parties that is
    /// not a power of two.
    #[cfg_attr(
        feature = "std",
        error("Invalid aggregation size, m must be a power of 2")
    )]
    InvalidAggregation,
    /// The generators at hand are fewer than the proof needs.
    #[cfg_attr(
        feature = "std",
        error("Invalid generators size, too few generators for proof")
    )]
    InvalidGeneratorsLength,
    /// The dealer received a number of bit commitments that differs from
    /// the number of parties.
    #[cfg_attr(feature = "std", error("Wrong number of value commitments"))]
    WrongNumBitCommitments,
    /// The dealer received a number of polynomial commitments that differs
    /// from the number of parties.
    #[cfg_attr(feature = "std", error("Wrong number of value commitments"))]
    WrongNumPolyCommitments,
    /// The dealer received a number of proof shares that differs from the
    /// number of parties.
    #[cfg_attr(feature = "std", error("Wrong number of proof shares"))]
    WrongNumProofShares,
    /// The aggregated proof does not verify, or cannot be put together,
    /// because some parties sent proof shares that are wrong.
    #[cfg_attr(
        feature = "std",
        error("Malformed proof shares from parties {bad_shares:?}")
    )]
    MalformedProofShares {
        /// The indexes of the parties whose shares did not verify.
        ///
        /// The list is empty if the proof does not verify although every
        /// share is right: a sum of the commitments of all the parties
        /// is the identity element.  See
        /// [`receive_shares_with_rng`](crate::range_proof_mpc::dealer::DealerAwaitingProofShares::receive_shares_with_rng).
        bad_shares: Vec<usize>,
    },
}

/// The ways in which building, proving or verifying a constraint system
/// can fail.
#[cfg(feature = "yoloproofs")]
// Reachable only through the `r1cs` module, which needs `std` as well.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "std", derive(Error))]
pub enum R1CSError {
    /// The generators at hand are fewer than the proof needs.
    #[cfg_attr(
        feature = "std",
        error("Invalid generators size, too few generators for proof")
    )]
    InvalidGeneratorsLength,
    /// The bytes given to a parser are not the encoding of a proof.
    #[cfg_attr(feature = "std", error("Proof data could not be parsed."))]
    FormatError,
    /// An [`R1CSProof`](crate::r1cs::R1CSProof) was checked and did not
    /// verify.
    #[cfg_attr(feature = "std", error("R1CSProof did not verify correctly."))]
    VerificationError,

    /// A variable was used that has no value assigned.
    ///
    /// Gadgets return this error when the prover needs the assignment of
    /// a variable and was not given one.
    #[cfg_attr(feature = "std", error("Variable does not have a value assignment."))]
    MissingAssignment,

    /// A gadget was given inputs that are inconsistent.
    #[cfg_attr(feature = "std", error("Gadget error: {description:?}"))]
    GadgetError {
        /// What the gadget found wrong.
        description: String,
    },
}

#[cfg(feature = "yoloproofs")]
impl From<ProofError> for R1CSError {
    fn from(e: ProofError) -> R1CSError {
        match e {
            ProofError::InvalidGeneratorsLength => R1CSError::InvalidGeneratorsLength,
            ProofError::FormatError => R1CSError::FormatError,
            ProofError::VerificationError => R1CSError::VerificationError,
            _ => panic!("unexpected error type in conversion"),
        }
    }
}
