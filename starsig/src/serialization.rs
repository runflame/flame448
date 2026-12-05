use core::fmt;

use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use serde::de::{self, Deserializer, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use super::Signature;
use super::StarsigError;

impl Signature {
    /// Decodes a signature from 112 bytes: the encoding of `R` followed by
    /// the scalar `s`.
    ///
    /// Fails if the length is not 112 or if `s` is not in canonical
    /// (reduced) form. `R` is not decoded here: whether it is a group
    /// element is found out during verification.
    pub fn from_bytes(sig: impl AsRefExt) -> Result<Self, StarsigError> {
        let sig = sig.as_ref_ext();
        if sig.len() != 112 {
            return Err(StarsigError::InvalidSignature);
        }
        let (R_half, s_half) = sig.split_at(56);

        let mut R = [0u8; 56];
        R.copy_from_slice(R_half);
        let mut s = [0u8; 56];
        s.copy_from_slice(s_half);

        let s =
            Option::from(Scalar::from_canonical_bytes(s)).ok_or(StarsigError::InvalidSignature)?;

        Ok(Signature {
            s,
            R: CompressedDecaf(R),
        })
    }

    /// Encodes the signature as 112 bytes: the encoding of `R` followed by
    /// the scalar `s`.
    pub fn to_bytes(&self) -> [u8; 112] {
        let mut buf = [0u8; 112];
        buf[..56].copy_from_slice(self.R.as_bytes());
        buf[56..].copy_from_slice(self.s.as_bytes());
        buf
    }
}

/// `AsRef<[u8]>` for the inputs of [`Signature::from_bytes`]: byte slices,
/// and the 112-byte array, which the standard trait does not cover.
pub trait AsRefExt {
    /// Views the value as a byte slice.
    fn as_ref_ext(&self) -> &[u8];
}

impl AsRefExt for [u8] {
    fn as_ref_ext(&self) -> &[u8] {
        self
    }
}

impl AsRefExt for &[u8] {
    fn as_ref_ext(&self) -> &[u8] {
        self
    }
}

impl AsRefExt for [u8; 112] {
    fn as_ref_ext(&self) -> &[u8] {
        &self[..]
    }
}

// With serde a signature is one byte string of 112 bytes, whatever the
// format.
impl Serialize for Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(&self.to_bytes()[..])
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SigVisitor;

        impl<'de> Visitor<'de> for SigVisitor {
            type Value = Signature;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a valid schnorr signature")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Signature, E>
            where
                E: de::Error,
            {
                Signature::from_bytes(v).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_bytes(SigVisitor)
    }
}
