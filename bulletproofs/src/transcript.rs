//! The `TranscriptProtocol` trait: how the proofs use a Merlin transcript.

use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;

use crate::errors::ProofError;

/// What the proofs of this crate write to and read from a Merlin
/// transcript.
///
/// Group elements enter the transcript as their 56-byte encodings and
/// scalars as their 56-byte canonical encodings.  A challenge is 112 bytes
/// of transcript output reduced modulo the group order.
pub trait TranscriptProtocol {
    /// Appends the domain separator of a range proof for `m` parties
    /// with `n` bits each.
    fn rangeproof_domain_sep(&mut self, n: u64, m: u64);

    /// Appends the domain separator of an inner product proof for
    /// vectors of length `n`.
    fn innerproduct_domain_sep(&mut self, n: u64);

    /// Appends the domain separator of a constraint system proof.
    // Used by the `r1cs` module only.
    #[cfg_attr(not(all(feature = "std", feature = "yoloproofs")), allow(dead_code))]
    fn r1cs_domain_sep(&mut self);

    /// Appends the domain separator that marks a constraint system
    /// without randomized constraints.
    // Used by the `r1cs` module only.
    #[cfg_attr(not(all(feature = "std", feature = "yoloproofs")), allow(dead_code))]
    fn r1cs_1phase_domain_sep(&mut self);

    /// Appends the domain separator that marks a constraint system with
    /// randomized constraints.
    // Used by the `r1cs` module only.
    #[cfg_attr(not(all(feature = "std", feature = "yoloproofs")), allow(dead_code))]
    fn r1cs_2phase_domain_sep(&mut self);

    /// Appends the 56-byte canonical encoding of `scalar` under `label`.
    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar);

    /// Appends the 56 bytes of `point` under `label`.  The bytes are not
    /// checked to be the encoding of a group element.
    fn append_point(&mut self, label: &'static [u8], point: &CompressedDecaf);

    /// Appends the 56 bytes of `point` under `label`, unless they are the
    /// encoding of the identity: then nothing is appended and the result
    /// is [`ProofError::VerificationError`].
    fn validate_and_append_point(
        &mut self,
        label: &'static [u8],
        point: &CompressedDecaf,
    ) -> Result<(), ProofError>;

    /// Reads a challenge scalar under `label`: 112 bytes of transcript
    /// output, reduced modulo the group order.
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar;
}

impl TranscriptProtocol for Transcript {
    fn rangeproof_domain_sep(&mut self, n: u64, m: u64) {
        self.append_message(b"dom-sep", b"rangeproof v1");
        self.append_u64(b"n", n);
        self.append_u64(b"m", m);
    }

    fn innerproduct_domain_sep(&mut self, n: u64) {
        self.append_message(b"dom-sep", b"ipp v1");
        self.append_u64(b"n", n);
    }

    fn r1cs_domain_sep(&mut self) {
        self.append_message(b"dom-sep", b"r1cs v1");
    }

    fn r1cs_1phase_domain_sep(&mut self) {
        self.append_message(b"dom-sep", b"r1cs-1phase");
    }

    fn r1cs_2phase_domain_sep(&mut self) {
        self.append_message(b"dom-sep", b"r1cs-2phase");
    }

    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar) {
        self.append_message(label, scalar.as_bytes());
    }

    fn append_point(&mut self, label: &'static [u8], point: &CompressedDecaf) {
        self.append_message(label, point.as_bytes());
    }

    fn validate_and_append_point(
        &mut self,
        label: &'static [u8],
        point: &CompressedDecaf,
    ) -> Result<(), ProofError> {
        use decaf448::traits::IsIdentity;

        if point.is_identity() {
            Err(ProofError::VerificationError)
        } else {
            self.append_message(label, point.as_bytes());
            Ok(())
        }
    }

    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar {
        // Twice the size of a scalar, so that the reduction is unbiased.
        let mut buf = [0u8; 112];
        self.challenge_bytes(label, &mut buf);

        Scalar::from_bytes_mod_order_wide(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use decaf448::constants::DECAF_BASEPOINT_COMPRESSED;
    use decaf448::traits::Identity;

    /// The next 32 bytes a transcript would produce: two transcripts agree
    /// on them exactly when they absorbed the same messages.
    fn fingerprint(transcript: &mut Transcript) -> [u8; 32] {
        let mut buf = [0u8; 32];
        transcript.challenge_bytes(b"fingerprint", &mut buf);
        buf
    }

    #[test]
    fn domain_separators_are_the_documented_messages() {
        let mut a = Transcript::new(b"test");
        a.rangeproof_domain_sep(64, 4);
        let mut b = Transcript::new(b"test");
        b.append_message(b"dom-sep", b"rangeproof v1");
        b.append_message(b"n", &64u64.to_le_bytes());
        b.append_message(b"m", &4u64.to_le_bytes());
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));

        let mut a = Transcript::new(b"test");
        a.innerproduct_domain_sep(1024);
        let mut b = Transcript::new(b"test");
        b.append_message(b"dom-sep", b"ipp v1");
        b.append_message(b"n", &1024u64.to_le_bytes());
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));

        let mut a = Transcript::new(b"test");
        a.r1cs_domain_sep();
        let mut b = Transcript::new(b"test");
        b.append_message(b"dom-sep", b"r1cs v1");
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));

        let mut a = Transcript::new(b"test");
        a.r1cs_1phase_domain_sep();
        let mut b = Transcript::new(b"test");
        b.append_message(b"dom-sep", b"r1cs-1phase");
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));

        let mut a = Transcript::new(b"test");
        a.r1cs_2phase_domain_sep();
        let mut b = Transcript::new(b"test");
        b.append_message(b"dom-sep", b"r1cs-2phase");
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));
    }

    #[test]
    fn scalars_and_points_are_appended_as_56_bytes() {
        let scalar = Scalar::from(0x0123_4567_89ab_cdefu64);
        let mut expected = [0u8; 56];
        expected[..8].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());

        let mut a = Transcript::new(b"test");
        a.append_scalar(b"s", &scalar);
        let mut b = Transcript::new(b"test");
        b.append_message(b"s", &expected);
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));

        let mut a = Transcript::new(b"test");
        a.append_point(b"P", &DECAF_BASEPOINT_COMPRESSED);
        let mut b = Transcript::new(b"test");
        b.append_message(b"P", &DECAF_BASEPOINT_COMPRESSED.to_bytes());
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));
    }

    #[test]
    fn validate_and_append_point_appends_what_append_point_does() {
        let mut a = Transcript::new(b"test");
        assert_eq!(
            a.validate_and_append_point(b"P", &DECAF_BASEPOINT_COMPRESSED),
            Ok(())
        );
        let mut b = Transcript::new(b"test");
        b.append_point(b"P", &DECAF_BASEPOINT_COMPRESSED);
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));
    }

    #[test]
    fn validate_and_append_point_rejects_the_identity() {
        let mut a = Transcript::new(b"test");
        assert_eq!(
            a.validate_and_append_point(b"P", &CompressedDecaf::identity()),
            Err(ProofError::VerificationError)
        );
        assert_eq!(
            a.validate_and_append_point(b"P", &CompressedDecaf([0u8; 56])),
            Err(ProofError::VerificationError)
        );

        // The rejected point has left no trace.
        let mut b = Transcript::new(b"test");
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));
    }

    #[test]
    fn challenge_scalar_reduces_112_transcript_bytes() {
        let mut a = Transcript::new(b"test");
        a.append_message(b"msg", b"some data");
        let mut b = a.clone();

        let challenge = a.challenge_scalar(b"c");

        let mut wide = [0u8; 112];
        b.challenge_bytes(b"c", &mut wide);
        assert_eq!(challenge, Scalar::from_bytes_mod_order_wide(&wide));

        // Both consumed the same amount of output.
        assert_eq!(fingerprint(&mut a), fingerprint(&mut b));

        // The next challenge is a different one.
        assert_ne!(a.challenge_scalar(b"c"), challenge);
    }
}
