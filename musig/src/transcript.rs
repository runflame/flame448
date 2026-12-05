//! The additions of the multi-message protocol to the transcript API of
//! `starsig`.
use merlin::Transcript;
use starsig::TranscriptProtocol as StarsigTranscriptProtocol;

/// Extends the transcript protocol of `starsig` (scalars and points as
/// inputs, scalars as challenges) with the domain separator of the
/// multi-message signature protocol.
pub trait TranscriptProtocol: StarsigTranscriptProtocol {
    /// Appends the domain separator of the multi-message signature protocol
    /// for `n` keys.
    fn musig_multimessage_domain_sep(&mut self, n: usize);
}

impl TranscriptProtocol for Transcript {
    fn musig_multimessage_domain_sep(&mut self, n: usize) {
        self.append_message(b"dom-sep", b"musig-multimessage v1");
        self.append_u64(b"n", n as u64);
    }
}
