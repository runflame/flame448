use core::borrow::Borrow;
use core::iter;
use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::{CryptoRng, RngCore};
use starsig::{
    BatchVerification, Signature, SingleVerifier, StarsigError, TranscriptProtocol, VerificationKey,
};

use super::{Multimessage, MusigContext, MusigError};

/// Multi-message signatures as an extension of `starsig::Signature`.
///
/// One signature `(R, s)`, of the size of an ordinary one, stands for
/// several keys that each sign a message of their own. The messages are
/// given with their keys, as `(key, message)` pairs, and the order of the
/// pairs is part of what is signed.
pub trait Multisignature {
    /// Creates a multi-message signature with all the signing keys in one
    /// place.
    ///
    /// `privkeys` are the signing keys of the keys in `messages`, in the
    /// same order. Whatever all the signers sign in common must already be
    /// in the `transcript`.
    ///
    /// The nonce is drawn from a generator that is bound to the
    /// `transcript`, to every pair, to every signing key and to fresh
    /// entropy from the system.
    ///
    /// Fails with [`MusigError::BadArguments`] if there are no keys, or if
    /// the numbers of signing keys and of messages differ.
    fn sign_multi<P, M>(
        privkeys: P,
        messages: Vec<(VerificationKey, M)>,
        transcript: &mut Transcript,
    ) -> Result<Signature, MusigError>
    where
        M: AsRef<[u8]>,
        P: IntoIterator,
        P::Item: Borrow<Scalar>,
        P::IntoIter: ExactSizeIterator;

    /// Verifies a multi-message signature.
    ///
    /// The `transcript` must be in the state it was in when it was handed
    /// to the signer, and `messages` must be the same pairs in the same
    /// order.
    ///
    /// An empty list of pairs is signed by nobody: anyone can make a
    /// signature that verifies for it, so a caller must not take such a
    /// result for an authorization.
    ///
    /// Likewise a key that is the identity (56 zero bytes, which is
    /// `VerificationKey::default()`) is signed for by nobody. It is the key
    /// of the signing key zero and adds nothing to the equation, so its
    /// pair is covered by a signature that the holders of the other keys,
    /// or anyone if there are none, can make. A caller that takes the
    /// result for the consent of every key in the list must reject such a
    /// key itself.
    fn verify_multi<M: AsRef<[u8]>>(
        &self,
        transcript: &mut Transcript,
        messages: Vec<(VerificationKey, M)>,
    ) -> Result<(), StarsigError>;

    /// Adds the verification of a multi-message signature to a `batch`.
    /// Nothing is decided here: the outcome is that of the batch.
    ///
    /// The `transcript` and the `messages` are as for
    /// [`verify_multi`](Multisignature::verify_multi).
    fn verify_multi_batched<M: AsRef<[u8]>>(
        &self,
        transcript: &mut Transcript,
        messages: Vec<(VerificationKey, M)>,
        batch: &mut impl BatchVerification,
    );
}

impl Multisignature for Signature {
    fn sign_multi<P, M>(
        privkeys: P,
        messages: Vec<(VerificationKey, M)>,
        transcript: &mut Transcript,
    ) -> Result<Signature, MusigError>
    where
        M: AsRef<[u8]>,
        P: IntoIterator,
        P::Item: Borrow<Scalar>,
        P::IntoIter: ExactSizeIterator,
    {
        sign_multi_with_rng(privkeys, messages, transcript, &mut rand::thread_rng())
    }

    fn verify_multi<M: AsRef<[u8]>>(
        &self,
        transcript: &mut Transcript,
        messages: Vec<(VerificationKey, M)>,
    ) -> Result<(), StarsigError> {
        SingleVerifier::verify(|verifier| self.verify_multi_batched(transcript, messages, verifier))
    }

    fn verify_multi_batched<M: AsRef<[u8]>>(
        &self,
        transcript: &mut Transcript,
        messages: Vec<(VerificationKey, M)>,
        batch: &mut impl BatchVerification,
    ) {
        let context = Multimessage::new(messages);
        context.commit(transcript);
        transcript.append_point(b"R", &self.R);

        // The equation s·B = R + sum{c_i·X_i}, as a sum that must vanish:
        // 0 = (-s)·B + 1·R + sum{c_i·X_i}.
        let n = context.len();
        batch.append(
            -self.s,
            iter::once(Scalar::ONE)
                .chain((0..n).map(|i| context.challenge(i, &mut transcript.clone()))),
            iter::once(self.R.decompress())
                .chain((0..n).map(|i| context.key(i).into_point().decompress())),
        );
    }
}

/// The signing algorithm of [`Multisignature::sign_multi`], with the source
/// of fresh entropy as a parameter so that tests can fix it.
pub(crate) fn sign_multi_with_rng<P, M, T>(
    privkeys: P,
    messages: Vec<(VerificationKey, M)>,
    transcript: &mut Transcript,
    external_rng: &mut T,
) -> Result<Signature, MusigError>
where
    M: AsRef<[u8]>,
    P: IntoIterator,
    P::Item: Borrow<Scalar>,
    P::IntoIter: ExactSizeIterator,
    T: RngCore + CryptoRng,
{
    // The keys are gone through twice: for the nonce and for the response.
    let privkeys: Vec<P::Item> = privkeys.into_iter().collect();

    if messages.len() != privkeys.len() {
        return Err(MusigError::BadArguments);
    }
    if privkeys.is_empty() {
        return Err(MusigError::BadArguments);
    }

    let context = Multimessage::new(messages);

    // The transcript takes the context first, so that the nonce below
    // depends on every key and message that a challenge depends on.
    context.commit(transcript);

    // The nonce generator is forked off the transcript and rekeyed with
    // every signing key and with fresh entropy. Should the entropy repeat,
    // the nonce repeats only if nothing else has changed, and it stays
    // unpredictable to anyone who lacks even one of the keys.
    let mut rng_builder = transcript.build_rng();
    for x_i in &privkeys {
        rng_builder = rng_builder.rekey_with_witness_bytes(b"x_i", x_i.borrow().as_bytes());
    }
    let mut rng = rng_builder.finalize(external_rng);

    // The ephemeral key pair (r, R): r is the secret nonce, R = r·B.
    let r = Scalar::random(&mut rng);
    let R = (DECAF_BASEPOINT_POINT * r).compress();

    // The nonce commitment follows the context in the transcript.
    transcript.append_point(b"R", &R);

    // s = r + sum{c_i·x_i}
    let mut s = r;
    for (i, x_i) in privkeys.iter().enumerate() {
        let mut t = transcript.clone();
        let c_i = context.challenge(i, &mut t);
        s += c_i * x_i.borrow();
    }

    Ok(Signature { s, R })
}
