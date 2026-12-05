use thiserror::Error;

/// The ways in which checking or decoding a signature can fail.
#[derive(Error, Clone, Debug, Eq, PartialEq)]
pub enum StarsigError {
    /// A single signature was rejected.
    ///
    /// Either the verification equation does not hold, or the nonce
    /// commitment or the verification key is not the encoding of a decaf448
    /// group element, or the bytes handed to
    /// [`Signature::from_bytes`](crate::Signature::from_bytes) are not 112
    /// bytes that end in a canonical scalar.
    #[error("Signature verification failed")]
    InvalidSignature,

    /// A batch was rejected: at least one of the statements collected by a
    /// [`BatchVerifier`](crate::BatchVerifier) does not hold, or one of
    /// their points failed to decode.
    #[error("Batch signature verification failed")]
    InvalidBatch,
}
