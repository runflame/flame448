use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use serde::{Deserialize, Serialize};

/// Signing key (the "private key"): a scalar of the decaf448 group, 56
/// bytes in its canonical encoding.
pub type SigningKey = Scalar;

/// Verification key (the "public key"): the group element `x·B` for a
/// signing key `x`, which is all a verifier needs to check a signature.
///
/// The key is held as the 56-byte encoding of that element, the form in
/// which it enters transcripts and travels on the wire. The bytes are not
/// validated when a key is built from them: a key whose bytes do not decode
/// simply fails every verification.
///
/// The default value is the encoding of the identity, 56 zero bytes. The
/// identity is a key like any other to the verifier, but it is the key of
/// the signing key zero, which is no secret: anyone can make a signature
/// that verifies against it, for any message. A caller that takes a valid
/// signature for an authorization must reject this key itself, and must
/// not leave a key at its default value.
///
/// With serde the key is written as its 56 bytes.
#[derive(Copy, Clone, PartialEq, Eq, Default, Debug, Serialize, Deserialize)]
#[serde(from = "CompressedDecaf", into = "CompressedDecaf")]
pub struct VerificationKey {
    point: CompressedDecaf,
}

impl VerificationKey {
    /// Computes the verification key that belongs to a signing key.
    pub fn from_secret(privkey: &Scalar) -> Self {
        Self::from_secret_decompressed(privkey).into()
    }

    /// Computes the group element `privkey·B` of a verification key without
    /// compressing it, for callers that go on to do arithmetic with it.
    pub fn from_secret_decompressed(privkey: &Scalar) -> DecafPoint {
        privkey * DECAF_BASEPOINT_POINT
    }

    /// Wraps an encoded group element as a key. The encoding is kept as it
    /// is and is not checked.
    pub fn from_compressed(p: CompressedDecaf) -> Self {
        VerificationKey { point: p }
    }

    /// Turns the key into its encoded group element.
    pub fn into_point(self) -> CompressedDecaf {
        self.point
    }

    /// Borrows the encoded group element of the key.
    pub fn as_point(&self) -> &CompressedDecaf {
        &self.point
    }

    /// Borrows the 56 bytes of the key.
    pub fn as_bytes(&self) -> &[u8; 56] {
        self.point.as_bytes()
    }

    /// Returns the 56 bytes of the key.
    pub fn to_bytes(&self) -> [u8; 56] {
        self.point.to_bytes()
    }
}

impl From<DecafPoint> for VerificationKey {
    fn from(p: DecafPoint) -> Self {
        VerificationKey {
            point: p.compress(),
        }
    }
}

impl From<CompressedDecaf> for VerificationKey {
    fn from(p: CompressedDecaf) -> Self {
        VerificationKey { point: p }
    }
}

impl From<VerificationKey> for CompressedDecaf {
    fn from(key: VerificationKey) -> CompressedDecaf {
        key.into_point()
    }
}
