use core::fmt;
use core::iter;

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};

use super::batch::{BatchVerification, SingleVerifier};
use super::errors::StarsigError;
use super::key::VerificationKey;
use super::transcript::TranscriptProtocol;

/// A Schnorr signature: the pair `(R, s)`, 112 bytes when serialized.
#[derive(Copy, Clone)]
pub struct Signature {
    /// The response `s = r + c·x`, which ties together the nonce `r`, the
    /// challenge `c` and the signing key `x`.
    pub s: Scalar,
    /// The nonce commitment `R = r·B`, in its 56-byte encoding.
    pub R: CompressedDecaf,
}

impl Signature {
    /// Signs with a single signing key.
    ///
    /// What is signed is the state of the `transcript`: the caller appends
    /// the message to it beforehand, and the verifier must bring a transcript
    /// to the same state.
    pub fn sign(transcript: &mut Transcript, privkey: Scalar) -> Signature {
        Self::sign_with_rng(transcript, privkey, &mut rand::thread_rng())
    }

    /// The signing algorithm, with the source of fresh entropy as a
    /// parameter so that tests can fix it.
    pub(crate) fn sign_with_rng<T: RngCore + CryptoRng>(
        transcript: &mut Transcript,
        privkey: Scalar,
        external_rng: &mut T,
    ) -> Signature {
        let X = VerificationKey::from_secret(&privkey); // pubkey

        // The nonce generator is forked off the transcript, so it depends
        // on the message, and is rekeyed with the signing key and with
        // fresh entropy. A weak system generator alone does not expose the
        // nonce, and different messages get unrelated nonces.
        let mut rng = transcript
            .build_rng()
            .rekey_with_witness_bytes(b"x", privkey.as_bytes())
            .finalize(external_rng);

        // The ephemeral key pair (r, R): r is the secret nonce, R = r·B.
        let r = Scalar::random(&mut rng);
        let R = (DECAF_BASEPOINT_POINT * r).compress();

        let c = {
            transcript.starsig_domain_sep();
            transcript.append_point(b"X", X.as_point());
            transcript.append_point(b"R", &R);
            transcript.challenge_scalar(b"c")
        };

        let s = r + c * privkey;

        Signature { s, R }
    }

    /// Verifies the signature with the given verification key.
    ///
    /// The `transcript` must be in the state it was in when it was handed to
    /// the [`sign`](Signature::sign) call that made the signature.
    ///
    /// No key that decodes is refused, the identity included, and for the
    /// identity anyone can sign: see [`VerificationKey`].
    pub fn verify(
        &self,
        transcript: &mut Transcript,
        pubkey: VerificationKey,
    ) -> Result<(), StarsigError> {
        SingleVerifier::verify(|verifier| self.verify_batched(transcript, pubkey, verifier))
    }

    /// Adds the verification of the signature to a `batch`. Nothing is
    /// decided here: the outcome is that of the batch.
    ///
    /// The `transcript` must be in the state it was in when it was handed to
    /// the [`sign`](Signature::sign) call that made the signature.
    pub fn verify_batched(
        &self,
        transcript: &mut Transcript,
        pubkey: VerificationKey,
        batch: &mut impl BatchVerification,
    ) {
        // c = H(message, X, R): the message is in the transcript already.
        let c = {
            transcript.starsig_domain_sep();
            transcript.append_point(b"X", pubkey.as_point());
            transcript.append_point(b"R", &self.R);
            transcript.challenge_scalar(b"c")
        };

        // The equation s·B = R + c·X, as a sum that must vanish:
        // 0 = (-s)·B + 1·R + c·X.
        batch.append(
            -self.s,
            iter::once(Scalar::ONE).chain(iter::once(c)),
            iter::once(self.R.decompress()).chain(iter::once(pubkey.into_point().decompress())),
        );
    }
}

// Message-oriented API
impl Signature {
    /// Signs a `message` under a domain-separation `label`.
    ///
    /// A byte-oriented shorthand for the transcript API: it signs a
    /// transcript named "Starsig.sign_message" to which the `message` has
    /// been appended under the `label`.
    pub fn sign_message(label: &'static [u8], message: &[u8], privkey: Scalar) -> Signature {
        Self::sign(&mut Self::transcript_for_message(label, message), privkey)
    }

    /// Verifies a signature made by [`sign_message`](Signature::sign_message)
    /// with the same `label` and `message`.
    pub fn verify_message(
        &self,
        label: &'static [u8],
        message: &[u8],
        pubkey: VerificationKey,
    ) -> Result<(), StarsigError> {
        self.verify(&mut Self::transcript_for_message(label, message), pubkey)
    }

    /// Adds to a `batch` the verification of a signature made by
    /// [`sign_message`](Signature::sign_message) with the same `label` and
    /// `message`.
    pub fn verify_message_batched(
        &self,
        label: &'static [u8],
        message: &[u8],
        pubkey: VerificationKey,
        batch: &mut impl BatchVerification,
    ) {
        self.verify_batched(
            &mut Self::transcript_for_message(label, message),
            pubkey,
            batch,
        )
    }

    fn transcript_for_message(label: &'static [u8], message: &[u8]) -> Transcript {
        let mut t = Transcript::new(b"Starsig.sign_message");
        t.append_message(label, message);
        t
    }
}

/// Prints the scalar `s` followed by the bytes of `R`, both in hex. Note
/// that the serialized signature has them in the other order.
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature({}{})",
            hex::encode(self.s.as_bytes()),
            hex::encode(self.R.as_bytes())
        )
    }
}
