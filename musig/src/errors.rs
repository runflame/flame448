use thiserror::Error;

/// The ways in which key aggregation or signing can fail.
#[derive(Error, Clone, Debug, Eq, PartialEq)]
pub enum MusigError {
    /// A verification key is not the encoding of a decaf448 group element.
    #[error("Point decoding failed")]
    InvalidPoint,

    /// A party of the signing protocol sent a message that does not check
    /// out: a nonce commitment that differs from the one it precommitted
    /// to, or a signature share that does not fit its key and nonce.
    ///
    /// The party named is the first whose message failed a check of the
    /// party that reports the error. It is the party at fault only if all
    /// the parties were given the same messages in every round. A party
    /// that shows different nonce commitments to different parties is not
    /// found out by these checks: the honest parties then name each other.
    /// See [`Signer`](crate::Signer).
    #[error("Share #{pubkey:?} failed to verify correctly")]
    ShareError {
        /// The 56-byte verification key of the party whose message failed
        /// to verify.
        pubkey: [u8; 56],
    },

    /// An operation on a point failed.
    #[error("Point operation failed")]
    PointOperationFailed,

    /// A function was called with arguments it cannot work with, such as an
    /// empty list of keys, a round of protocol messages that does not have
    /// one item for each key or does not have the party's own message at
    /// its own position, or a signing key that does not belong to the key
    /// at the party's position.
    #[error("Bad arguments")]
    BadArguments,
}
