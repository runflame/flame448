use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::{CryptoRng, RngCore};

use starsig::{Signature, TranscriptProtocol, VerificationKey};

use super::counterparty::*;
use super::{MusigContext, MusigError};

/// Entry point to the multi-party signing protocol.
///
/// A party takes four steps. Between two steps it holds a state that the
/// next step consumes, so the steps cannot be skipped, repeated or taken
/// out of order:
///
/// 1. [`Signer::start`] gives the party's nonce precommitment;
/// 2. [`SignerAwaitingPrecommitments::receive_precommitments`] gives its
///    nonce commitment;
/// 3. [`SignerAwaitingCommitments::receive_commitments`] gives its
///    signature share;
/// 4. [`SignerAwaitingShares::receive_shares`] gives the signature.
///
/// Steps 2 to 4 take the messages of all the parties, the party's own
/// included, as a vector with one item for each key of the context, in the
/// order of the keys.
///
/// # What a party checks about its own part
///
/// A vector of any other length is refused with
/// [`MusigError::BadArguments`], before any of its items is looked at and
/// without blaming a party. Step 2 has no way to fail, so the number of
/// precommitments is checked at step 3 along with the number of
/// commitments; step 4 checks the number of shares.
///
/// Step 3 also refuses to go on, with the same error and before it gives
/// out a signature share, unless
///
/// * the party's `position` is that of a key of the context;
/// * that key is the verification key of the party's signing key;
/// * the precommitment and the commitment at that position are the ones
///   the party itself sent.
///
/// The last check keeps the party's nonce in the sum that its share
/// answers for. [`Signer::start`] cannot fail, so a wrong position or key
/// is found only here.
///
/// # What the blame is worth
///
/// [`MusigError::ShareError`] names the party whose message was the first
/// to fail a check of this party. That is the party at fault only if every
/// party was given the same vectors in every round, which the caller has to
/// see to: with a broadcast channel, or by having the parties compare what
/// they received before they go on. A party that shows different
/// commitments, with the precommitments that go with them, to different
/// parties passes every check of step 3. The honest parties then sign for
/// different sums of commitments, each finds the share of another honest
/// party invalid and names it, and nobody names the party that caused it.
/// No signature comes out either way.
pub struct Signer {}

/// The state of a party that has sent its nonce precommitment and awaits
/// the precommitments of all the parties.
pub struct SignerAwaitingPrecommitments<'t, C: MusigContext> {
    transcript: &'t mut Transcript,
    context: C,
    position: usize,
    x_i: Scalar,
    r_i: Scalar,
    R_i: NonceCommitment,
    counterparties: Vec<Counterparty>,
}

/// The state of a party that has revealed its nonce commitment and awaits
/// the commitments of all the parties.
pub struct SignerAwaitingCommitments<'t, C: MusigContext> {
    transcript: &'t mut Transcript,
    context: C,
    position: usize,
    x_i: Scalar,
    r_i: Scalar,
    // The party's own commitment, to be found again at its position among
    // the commitments it is given.
    R_i: NonceCommitment,
    // How many precommitments were received. The pairing below keeps no
    // more of them than there are keys, so the number is kept apart.
    precommitments_len: usize,
    counterparties: Vec<CounterpartyPrecommitted>,
}

/// The state of a party that has sent its signature share and awaits the
/// shares of all the parties.
pub struct SignerAwaitingShares<C: MusigContext> {
    transcript: Transcript,
    context: C,
    R: DecafPoint,
    counterparties: Vec<CounterpartyCommitted>,
}

impl Signer {
    /// Starts the protocol for the party that holds the signing key `x_i`
    /// of the key at `position` in the `context`.
    ///
    /// The message to sign must already be in the `transcript`. Returns the
    /// next state and the nonce precommitment to send to the other parties.
    ///
    /// Nothing is checked here. If `position` is not that of a key of the
    /// `context`, or the key there is not the verification key of `x_i`,
    /// it is
    /// [`receive_commitments`](SignerAwaitingCommitments::receive_commitments)
    /// that refuses to sign.
    pub fn start<'t, C: MusigContext>(
        transcript: &'t mut Transcript,
        position: usize,
        x_i: Scalar,
        context: C,
    ) -> (SignerAwaitingPrecommitments<'t, C>, NoncePrecommitment) {
        Self::start_with_rng(transcript, position, x_i, context, &mut rand::thread_rng())
    }

    /// The first step of the protocol, with the source of fresh entropy as
    /// a parameter so that tests can fix it.
    pub(crate) fn start_with_rng<'t, C: MusigContext, T: RngCore + CryptoRng>(
        transcript: &'t mut Transcript,
        position: usize,
        x_i: Scalar,
        context: C,
        external_rng: &mut T,
    ) -> (SignerAwaitingPrecommitments<'t, C>, NoncePrecommitment) {
        // The nonce generator is forked off the transcript, so it depends
        // on the message, and is rekeyed with the signing key and with
        // fresh entropy.
        let mut rng = transcript
            .build_rng()
            .rekey_with_witness_bytes(b"x_i", &x_i.to_bytes())
            .finalize(external_rng);

        // The ephemeral key pair (r_i, R_i): r_i is the secret nonce,
        // R_i = r_i * B.
        let r_i = Scalar::random(&mut rng);
        let R_i = NonceCommitment::new(DECAF_BASEPOINT_POINT * r_i);
        // H(R_i), which is all the other parties see of R_i at first.
        let precommitment = R_i.precommit();

        let counterparties = (0..context.len())
            .map(|i| Counterparty::new(i, context.key(i)))
            .collect();

        (
            SignerAwaitingPrecommitments {
                transcript,
                context,
                position,
                x_i,
                r_i,
                R_i,
                counterparties,
            },
            precommitment,
        )
    }
}

impl<'t, C: MusigContext> SignerAwaitingPrecommitments<'t, C> {
    /// Takes the nonce precommitments of all the parties and moves to the
    /// next round. Returns the next state and the party's nonce commitment
    /// to send to the other parties.
    ///
    /// This step cannot fail. If there is not one precommitment for each
    /// key of the context, or if the one at the party's own position is not
    /// the one it sent, it is the next step that refuses to go on.
    pub fn receive_precommitments(
        self,
        nonce_precommitments: Vec<NoncePrecommitment>,
    ) -> (SignerAwaitingCommitments<'t, C>, NonceCommitment) {
        let precommitments_len = nonce_precommitments.len();

        // Each party keeps the precommitment it sent, to be held to it in
        // the next round.
        let counterparties = self
            .counterparties
            .into_iter()
            .zip(nonce_precommitments)
            .map(|(counterparty, precommitment)| counterparty.precommit_nonce(precommitment))
            .collect();

        (
            SignerAwaitingCommitments {
                transcript: self.transcript,
                context: self.context,
                position: self.position,
                x_i: self.x_i,
                r_i: self.r_i,
                R_i: self.R_i,
                precommitments_len,
                counterparties,
            },
            self.R_i,
        )
    }
}

impl<'t, C: MusigContext> SignerAwaitingCommitments<'t, C> {
    /// Takes the nonce commitments of all the parties and moves to the
    /// next round if each matches its precommitment. Returns the next state
    /// and the party's signature share to send to the other parties.
    ///
    /// Fails with [`MusigError::BadArguments`], which blames nobody, if
    ///
    /// * the number of commitments, or the number of precommitments
    ///   received in the previous step, is not the number of keys of the
    ///   context;
    /// * the party's position is not that of a key of the context, or the
    ///   key there is not the verification key of its signing key;
    /// * the precommitment or the commitment at the party's position is
    ///   not the one the party sent.
    ///
    /// Fails with [`MusigError::ShareError`], which names the key of the
    /// first party whose commitment is not the one it precommitted to. See
    /// [`Signer`] for what that blame is worth.
    pub fn receive_commitments(
        self,
        nonce_commitments: Vec<NonceCommitment>,
    ) -> Result<(SignerAwaitingShares<C>, Scalar), MusigError> {
        // One precommitment and one commitment for each key. Otherwise a
        // key would go without its check, or a commitment that nobody
        // precommitted to would enter the sum below.
        let n = self.context.len();
        if self.precommitments_len != n || nonce_commitments.len() != n {
            return Err(MusigError::BadArguments);
        }

        // The party signs for the key at its position, which has to be
        // there and has to be the key of x_i.
        if self.position >= n
            || self.context.key(self.position) != VerificationKey::from_secret(&self.x_i)
        {
            return Err(MusigError::BadArguments);
        }

        // The party's own messages have to come back to it at its position.
        // With others in their place, its nonce would be missing from the
        // sum below, and its share would answer a challenge that the nonce
        // had no part in.
        if !self.counterparties[self.position].precommitted_to(&self.R_i)
            || !nonce_commitments[self.position].is(&self.R_i)
        {
            return Err(MusigError::BadArguments);
        }

        // R = sum_i(R_i)
        let R = NonceCommitment::sum(&nonce_commitments);

        // Nobody may have chosen a commitment after seeing the others.
        let counterparties = self
            .counterparties
            .into_iter()
            .zip(nonce_commitments)
            .map(|(counterparty, commitment)| counterparty.verify_nonce(commitment))
            .collect::<Result<_, _>>()?;

        // The transcript takes the context and then the nonce commitment,
        // as it does on the verifier's side.
        self.context.commit(self.transcript);
        self.transcript.append_point(b"R", &R.compress());

        // The next state checks the shares against the challenges of the
        // other parties, so it gets a copy of the transcript as it stands
        // before this party's challenge is read from it.
        let transcript = self.transcript.clone();

        // c_i, the challenge of this party
        let c_i = self.context.challenge(self.position, self.transcript);

        // s_i = r_i + c_i * x_i
        let s_i = self.r_i + c_i * self.x_i;

        Ok((
            SignerAwaitingShares {
                transcript,
                context: self.context,
                R,
                counterparties,
            },
            s_i,
        ))
    }
}

impl<C: MusigContext> SignerAwaitingShares<C> {
    /// Assembles the signature from shares that need no checking, as when
    /// one signer holds all the keys.
    ///
    /// Nothing about the shares is checked, not even their number: the
    /// signature is made of their sum, whatever they are.
    pub fn receive_trusted_shares(self, shares: Vec<Scalar>) -> Signature {
        // s = sum_i(s_i)
        let s: Scalar = shares.into_iter().sum();
        Signature {
            s,
            R: self.R.compress(),
        }
    }

    /// Takes the signature shares of all the parties, verifies each one and
    /// assembles the signature.
    ///
    /// Fails with [`MusigError::BadArguments`] if the number of shares is
    /// not the number of keys of the context, with
    /// [`MusigError::ShareError`], which names the key of the first party
    /// whose share is not a valid partial signature, and with
    /// [`MusigError::InvalidPoint`] if a key of the context does not decode.
    ///
    /// The party's own share is checked like the others, so if the item at
    /// its position is not the share it sent, the key named is its own.
    /// See [`Signer`] for what the blame is worth when the parties were
    /// not all given the same messages.
    pub fn receive_shares(self, shares: Vec<Scalar>) -> Result<Signature, MusigError> {
        // One share for each key: a share that is missing would be missing
        // from the sum, and one too many would be left out of it.
        if shares.len() != self.context.len() {
            return Err(MusigError::BadArguments);
        }

        // Borrowed apart, so that the closure below does not hold on to
        // `self` while `self.counterparties` is being consumed.
        let context = &self.context;
        let transcript = self.transcript;

        // s = sum_i(s_i), over shares that are all valid
        let s = self
            .counterparties
            .into_iter()
            .zip(shares)
            .map(|(counterparty, share)| counterparty.verify_share(share, context, &transcript))
            .sum::<Result<_, _>>()?;

        Ok(Signature {
            s,
            R: self.R.compress(),
        })
    }
}
