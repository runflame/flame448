use core::fmt;

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use starsig::{TranscriptProtocol, VerificationKey};
use subtle::ConstantTimeEq;

use super::{MusigContext, MusigError};

/// The first message of a party: a 32-byte hash of its nonce commitment,
/// which fixes the commitment without revealing it.
#[derive(Copy, Clone)]
pub struct NoncePrecommitment(pub(super) [u8; 32]);

/// The second message of a party: the nonce commitment `R_i = r_i·B`.
#[derive(Copy, Clone)]
pub struct NonceCommitment(DecafPoint);

/// Prints the commitment as the 56-byte encoding of the point, which is
/// what the other parties learn of it.
///
/// The coordinates the point is held in are not printed. They are the
/// affine point times a factor that the multiplication by the secret nonce
/// left behind, and that factor tells something about the nonce.
impl fmt::Debug for NonceCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NonceCommitment")
            .field(&self.0.compress())
            .finish()
    }
}

impl NonceCommitment {
    pub(super) fn new(commitment: DecafPoint) -> Self {
        NonceCommitment(commitment)
    }

    /// Hashes the commitment into the precommitment that stands for it.
    pub(super) fn precommit(&self) -> NoncePrecommitment {
        let mut h = Transcript::new(b"Musig.nonce-precommit");
        h.append_point(b"R", &self.0.compress());
        let mut precommitment = [0u8; 32];
        h.challenge_bytes(b"precommitment", &mut precommitment);
        NoncePrecommitment(precommitment)
    }

    /// Adds the commitments up into the nonce commitment `R` of the
    /// signature.
    pub(super) fn sum(commitments: &[Self]) -> DecafPoint {
        commitments.iter().map(|R_i| R_i.0).sum()
    }

    /// Tells whether `other` is this very commitment.
    pub(super) fn is(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

/// What a signer knows of a party before any message has arrived from it:
/// its position among the keys of the context, and its key.
pub struct Counterparty {
    position: usize,
    pubkey: VerificationKey,
}

/// A party that has sent its nonce precommitment.
pub struct CounterpartyPrecommitted {
    precommitment: NoncePrecommitment,
    position: usize,
    pubkey: VerificationKey,
}

/// A party whose nonce commitment has arrived and matched its
/// precommitment.
pub struct CounterpartyCommitted {
    commitment: NonceCommitment,
    position: usize,
    pubkey: VerificationKey,
}

impl Counterparty {
    pub(super) fn new(position: usize, pubkey: VerificationKey) -> Self {
        Counterparty { position, pubkey }
    }

    /// Records the precommitment received from the party.
    pub(super) fn precommit_nonce(
        self,
        precommitment: NoncePrecommitment,
    ) -> CounterpartyPrecommitted {
        CounterpartyPrecommitted {
            precommitment,
            position: self.position,
            pubkey: self.pubkey,
        }
    }
}

impl CounterpartyPrecommitted {
    /// Tells whether the precommitment received from the party stands for
    /// the `commitment`.
    pub(super) fn precommitted_to(&self, commitment: &NonceCommitment) -> bool {
        // H(commitment) =? precommitment
        let expected = commitment.precommit();
        self.precommitment.0.ct_eq(&expected.0).unwrap_u8() == 1
    }

    /// Accepts the commitment received from the party if it is the one the
    /// party precommitted to, and blames the party otherwise.
    pub(super) fn verify_nonce(
        self,
        commitment: NonceCommitment,
    ) -> Result<CounterpartyCommitted, MusigError> {
        if !self.precommitted_to(&commitment) {
            return Err(MusigError::ShareError {
                pubkey: self.pubkey.to_bytes(),
            });
        }

        Ok(CounterpartyCommitted {
            commitment,
            position: self.position,
            pubkey: self.pubkey,
        })
    }
}

impl CounterpartyCommitted {
    /// Accepts the signature share received from the party if it is a
    /// valid partial signature, and blames the party otherwise.
    ///
    /// The `transcript` holds the message, the context and the nonce
    /// commitment `R`; it is copied, not advanced.
    pub(super) fn verify_share<C: MusigContext>(
        self,
        share: Scalar,
        context: &C,
        transcript: &Transcript,
    ) -> Result<Scalar, MusigError> {
        // The share is a Schnorr response to the party's own challenge:
        // s_i * B == R_i + c_i * X_i.
        let S_i = share * DECAF_BASEPOINT_POINT;
        let c_i = context.challenge(self.position, &mut transcript.clone());
        let X_i_compressed = self.pubkey.into_point();
        let X_i = X_i_compressed
            .decompress()
            .ok_or(MusigError::InvalidPoint)?;

        if S_i != self.commitment.0 + c_i * X_i {
            return Err(MusigError::ShareError {
                pubkey: X_i_compressed.to_bytes(),
            });
        }

        Ok(share)
    }
}
