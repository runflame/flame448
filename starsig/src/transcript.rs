use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;

/// What the signature protocol needs from a Merlin transcript beyond byte
/// strings: its domain separator, scalars and group elements as inputs, and
/// scalars as challenges.
pub trait TranscriptProtocol {
    /// Appends the domain separator of the single-message signature
    /// protocol.
    fn starsig_domain_sep(&mut self);
    /// Appends a `scalar` under the given `label`, as its 56-byte canonical
    /// encoding.
    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar);
    /// Appends a `point` under the given `label`, as its 56-byte encoding.
    fn append_point(&mut self, label: &'static [u8], point: &CompressedDecaf);
    /// Draws a challenge scalar under the given `label`: 112 challenge bytes
    /// reduced modulo the group order.
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar;
}

impl TranscriptProtocol for Transcript {
    fn starsig_domain_sep(&mut self) {
        self.append_message(b"dom-sep", b"starsig v1");
    }

    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar) {
        self.append_message(label, scalar.as_bytes());
    }

    fn append_point(&mut self, label: &'static [u8], point: &CompressedDecaf) {
        self.append_message(label, point.as_bytes());
    }

    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar {
        // Twice the size of a scalar, so that the reduction leaves no
        // noticeable bias.
        let mut buf = [0u8; 112];
        self.challenge_bytes(label, &mut buf);
        Scalar::from_bytes_mod_order_wide(&buf)
    }
}
