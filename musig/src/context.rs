use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use starsig::{SigningKey, TranscriptProtocol as StarsigTranscriptProtocol, VerificationKey};

use super::{MusigError, TranscriptProtocol};

/// What a signature is made for: either one aggregated key ([`Multikey`]) or
/// a list of keys with a message for each ([`Multimessage`]).
///
/// The signing protocol is the same for both. The context tells it which
/// keys take part, what goes into the transcript before the nonce
/// commitment, and which challenge belongs to each key.
pub trait MusigContext {
    /// Appends the context to the `transcript`.
    fn commit(&self, transcript: &mut Transcript);

    /// Returns the challenge for the key at `index`.
    ///
    /// The `transcript` must already hold the message, the context (see
    /// [`commit`](MusigContext::commit)) and the nonce commitment `R`.
    ///
    /// The call leaves the `transcript` in the state in which a verifier of
    /// the finished signature leaves its own: a [`Multikey`] reads a
    /// challenge from it, a [`Multimessage`] does not touch it. To get the
    /// challenges of several keys from one state, pass a copy each time.
    ///
    /// The `index` is not checked against [`len`](MusigContext::len):
    /// neither [`Multikey`] nor [`Multimessage`] refuses an index that is
    /// not the position of a key, and both return a scalar for it that is
    /// the challenge of no key.
    fn challenge(&self, index: usize, transcript: &mut Transcript) -> Scalar;

    /// The number of keys in the context.
    fn len(&self) -> usize;

    /// Tells whether the context has no keys at all.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the key at `index`.
    ///
    /// # Panics
    ///
    /// [`Multikey`] and [`Multimessage`] panic if `index` is not below
    /// [`len`](MusigContext::len). A caller that takes the index from
    /// somebody else must check it first.
    fn key(&self, index: usize) -> VerificationKey;
}

/// The context of a signature under an aggregated key: several keys
/// combined into one, for which their owners can only sign together.
///
/// The result of the signing protocol is an ordinary Schnorr signature that
/// verifies against [`aggregated_key`](Multikey::aggregated_key).
#[derive(Clone)]
pub struct Multikey {
    // The transcript that has absorbed the list of keys, from which the
    // factor of each key is read. `None` for a single key, which is used
    // as it is.
    prf: Option<Transcript>,
    aggregated_key: VerificationKey,
    public_keys: Vec<VerificationKey>,
}

/// The context of a multi-message signature: a list of keys, each signing a
/// message of its own.
///
/// The keys are taken as they are. An empty list and a key that is the
/// identity are not refused, and neither stands for anybody: see
/// [`Multisignature::verify_multi`](crate::Multisignature::verify_multi).
#[derive(Clone)]
pub struct Multimessage<M: AsRef<[u8]>> {
    pairs: Vec<(VerificationKey, M)>,
}

impl Multikey {
    /// Aggregates the `pubkeys` into one key.
    ///
    /// Fails with [`MusigError::BadArguments`] if the list is empty, and
    /// with [`MusigError::InvalidPoint`] if there are several keys and one
    /// of them is not the encoding of a group element. A single key becomes
    /// the aggregated key unchanged and is not decoded.
    ///
    /// The identity (56 zero bytes, which is `VerificationKey::default()`)
    /// is taken as a key like any other. It is the key of the signing key
    /// zero, so it adds nothing to the aggregated key and anyone can play
    /// the party that holds it. A caller for whom every key of the list
    /// must stand for somebody has to reject it first.
    pub fn new(pubkeys: Vec<VerificationKey>) -> Result<Self, MusigError> {
        match pubkeys.len() {
            0 => {
                return Err(MusigError::BadArguments);
            }
            1 => {
                // A lone key needs no factor: nobody else is there to
                // choose a key against it.
                return Ok(Multikey {
                    prf: None,
                    aggregated_key: pubkeys[0],
                    public_keys: pubkeys,
                });
            }
            _ => {}
        }

        // <L> = H(n, X_1, ..., X_n): the whole list goes into a transcript
        // that every factor is then derived from.
        let mut prf = Transcript::new(b"Musig.aggregated-key");
        prf.append_u64(b"n", pubkeys.len() as u64);
        for X in &pubkeys {
            prf.append_point(b"X", X.as_point());
        }

        // X = sum_i ( a_i * X_i )
        let mut aggregated_key = DecafPoint::default();
        for (i, X) in pubkeys.iter().enumerate() {
            let a = Multikey::compute_factor(&prf, i);
            let X = X.as_point().decompress().ok_or(MusigError::InvalidPoint)?;
            aggregated_key += a * X;
        }

        Ok(Multikey {
            prf: Some(prf),
            aggregated_key: VerificationKey::from(aggregated_key),
            public_keys: pubkeys,
        })
    }

    /// Returns the factor `a_i = H(<L>, i)` of the key at position `i`.
    /// `prf` is the transcript that already holds the list of keys `<L>`.
    fn compute_factor(prf: &Transcript, i: usize) -> Scalar {
        let mut a_i_prf = prf.clone();
        a_i_prf.append_u64(b"i", i as u64);
        a_i_prf.challenge_scalar(b"a_i")
    }

    /// Returns the aggregated key.
    pub fn aggregated_key(&self) -> VerificationKey {
        self.aggregated_key
    }

    /// Aggregates signing keys the way [`Multikey::new`] aggregates their
    /// verification keys, so that the result is the signing key of the
    /// aggregated key.
    ///
    /// Real parties never hold each other's signing keys, so this is of no
    /// use to them. It is convenient in tests. An empty list gives zero.
    pub fn aggregated_signing_key(privkeys: &[SigningKey]) -> SigningKey {
        match privkeys.len() {
            0 => {
                return Scalar::ZERO;
            }
            1 => {
                // As with verification keys, a lone key stays as it is.
                return privkeys[0];
            }
            _ => {}
        }

        // The same transcript as in `new`, over the verification keys.
        let mut prf = Transcript::new(b"Musig.aggregated-key");
        prf.append_u64(b"n", privkeys.len() as u64);
        for x in privkeys.iter() {
            let X = VerificationKey::from_secret(x);
            prf.append_point(b"X", X.as_point());
        }

        // x = sum_i ( a_i * x_i )
        let mut aggregated_key = Scalar::ZERO;
        for (i, x) in privkeys.iter().enumerate() {
            let a = Multikey::compute_factor(&prf, i);
            aggregated_key += a * x;
        }

        aggregated_key
    }
}

impl MusigContext for Multikey {
    fn commit(&self, transcript: &mut Transcript) {
        // Exactly what a single-key signature appends for its key, so that
        // the result verifies as one.
        transcript.starsig_domain_sep();
        transcript.append_point(b"X", self.aggregated_key.as_point());
    }

    fn challenge(&self, i: usize, transcript: &mut Transcript) -> Scalar {
        // c = H(m, X, R): the message, the aggregated key and the nonce
        // commitment are in the transcript by now.
        let c = transcript.challenge_scalar(b"c");

        // a_i = H(<L>, i), or one if the key stands alone.
        let a_i = match &self.prf {
            Some(t) => Multikey::compute_factor(t, i),
            None => Scalar::ONE,
        };

        c * a_i
    }

    fn len(&self) -> usize {
        self.public_keys.len()
    }

    fn key(&self, index: usize) -> VerificationKey {
        self.public_keys[index]
    }
}

impl<M: AsRef<[u8]>> Multimessage<M> {
    /// Makes a context out of pairs of a key and the message it signs.
    pub fn new(pairs: Vec<(VerificationKey, M)>) -> Self {
        Self { pairs }
    }
}

impl<M: AsRef<[u8]>> MusigContext for Multimessage<M> {
    fn commit(&self, transcript: &mut Transcript) {
        transcript.musig_multimessage_domain_sep(self.pairs.len());
        for (key, msg) in &self.pairs {
            transcript.append_point(b"X", key.as_point());
            transcript.append_message(b"m", msg.as_ref());
        }
    }

    fn challenge(&self, i: usize, transcript: &mut Transcript) -> Scalar {
        // c_i = H(m, <S>, R, i): every key gets a challenge of its own from
        // a copy of the transcript, which itself is left as it was.
        let mut transcript_i = transcript.clone();
        transcript_i.append_u64(b"i", i as u64);
        transcript_i.challenge_scalar(b"c")
    }

    fn len(&self) -> usize {
        self.pairs.len()
    }

    fn key(&self, index: usize) -> VerificationKey {
        self.pairs[index].0
    }
}
