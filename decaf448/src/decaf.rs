// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/ristretto.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2020 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! The decaf448 group: a group of prime order built from edwards448.
//!
//! edwards448, Mike Hamburg's "Goldilocks" curve, has 4ℓ points for a
//! 446-bit prime ℓ.  Protocols want a group of prime order: with a cofactor
//! around, a point can hide a component of small order, and proofs that
//! were written for a prime-order group stop applying.  Decaf removes the
//! cofactor by construction instead of by checks scattered through each
//! protocol.  [RFC 9496] specifies the result, decaf448, and this module
//! implements it.
//!
//! What a caller sees is an abstract group:
//!
//! * [`DecafPoint`] is an element of a group of order ℓ.  Elements are
//!   added, subtracted, negated, compared and multiplied by
//!   [`Scalar`]s, and nothing else can be done to them.  There are no
//!   elements of small order to look out for and no cofactor to clear.
//! * [`CompressedDecaf`] is the encoding of an element: 56 bytes.  Each
//!   element has exactly one encoding, and
//!   [`CompressedDecaf::decompress`] accepts exactly the byte strings that
//!   are the encoding of some element.
//!
//! ```
//! use decaf448::constants::DECAF_BASEPOINT_POINT;
//! use decaf448::{CompressedDecaf, DecafPoint, Scalar};
//!
//! // A Diffie-Hellman exchange.
//! let alice_secret = Scalar::from(0x1234_5678_9abc_def0u64);
//! let bob_secret = Scalar::from(0x0fed_cba9_8765_4321u64);
//! let alice_public: DecafPoint = DECAF_BASEPOINT_POINT * alice_secret;
//! let bob_public: DecafPoint = DECAF_BASEPOINT_POINT * bob_secret;
//!
//! // Elements travel as their 56-byte encodings ...
//! let wire: [u8; 56] = alice_public.compress().to_bytes();
//!
//! // ... and decoding checks what arrives.
//! let received = CompressedDecaf(wire)
//!     .decompress()
//!     .expect("the encoding of a group element");
//! assert_eq!(received * bob_secret, bob_public * alice_secret);
//!
//! // Most byte strings are not encodings, and are refused.
//! assert!(CompressedDecaf([0xff; 56]).decompress().is_none());
//! ```
//!
//! # Equality
//!
//! Two `DecafPoint`s are equal when they are the same group element, and
//! the comparison takes time that does not depend on them.  Comparing the
//! encodings gives the same answer at the price of two compressions.
//!
//! # Scalar multiplication
//!
//! The product of a `DecafPoint` and a [`Scalar`], with either one on the
//! left, is computed in constant time: the sequence of operations and of
//! memory accesses does not depend on the scalar or on the point.
//!
//! Some products have a faster route:
//!
//! * A multiple of the generator comes from [`DecafPoint::mul_base`],
//!   which reads a precomputed table when the `precomputed-tables` feature
//!   is on.  `DecafBasepointTable` is the type of that table, and makes
//!   one for any other point that is multiplied by many scalars.  Both are
//!   constant time.
//! * A sum of products s_1·P_1 + … + s_n·P_n comes from the traits of
//!   [`traits`](crate::traits), which `DecafPoint` implements when the
//!   `alloc` feature is on:
//!   [`traits::MultiscalarMul`](crate::traits::MultiscalarMul) in
//!   constant time, and
//!   [`traits::VartimeMultiscalarMul`](crate::traits::VartimeMultiscalarMul)
//!   in variable time, for public data.
//! * A sum in which some of the points are the same every time comes from
//!   `VartimeDecafPrecomputation`, in variable time.
//! * The combination a·A + b·B with the generator B, which the
//!   verification of a signature computes, comes from
//!   [`DecafPoint::vartime_double_scalar_mul_basepoint`], in variable
//!   time.
//!
//! The functions that run in variable time say so in their names, or
//! belong to a trait that does.  They are for scalars and points that are
//! public.
//!
//! # Hashing to the group
//!
//! [`DecafPoint::from_uniform_bytes`] is the element derivation function of
//! the RFC.  It turns 112 uniformly random bytes into a group element that
//! is uniformly distributed, up to a negligible statistical distance, and
//! whose discrete logarithm nobody knows.  `DecafPoint::hash_from_bytes`
//! and `DecafPoint::from_hash` feed it from an extendable-output hash
//! function, which makes a hash of arbitrary data to the group, and
//! `DecafPoint::random` feeds it from a random number generator.
//!
//! # Implementation
//!
//! The RFC describes the group with internal points on edwards448.  This
//! crate keeps its points on another curve, the twisted Edwards curve
//! −x² + y² = 1 − 39082·x²·y².  Both curves are images of one Jacobi
//! quartic, of which an encoding is a point, and that makes the two
//! descriptions the same group with the same encodings.  The twisted
//! curve has the faster arithmetic.  `docs/decaf448-twisted.md` has the
//! formulas used here and the argument for the equivalence; the test
//! vectors of the RFC and a reference model of both descriptions back it.
//!
//! A group element is a pair of points of that curve, P and P + (0, −1),
//! and a `DecafPoint` holds either one of them.  Which one is never
//! visible: encoding and comparison give the same result for both.
//!
//! [RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496

// The coordinates of a point are written in upper case, as in the formulas.
#![allow(non_snake_case)]

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use core::array::TryFromSliceError;
use core::borrow::Borrow;
use core::fmt::Debug;
use core::iter::Sum;
use core::ops::{Add, Neg, Sub};
use core::ops::{AddAssign, SubAssign};
use core::ops::{Mul, MulAssign};

#[cfg(any(test, feature = "rand_core"))]
use rand_core::CryptoRngCore;

#[cfg(feature = "digest")]
use digest::{ExtendableOutput, Update};

use subtle::Choice;
use subtle::ConditionallyNegatable;
use subtle::ConditionallySelectable;
use subtle::ConstantTimeEq;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::constants;
#[cfg(feature = "precomputed-tables")]
use crate::edwards::EdwardsBasepointTable;
use crate::edwards::EdwardsPoint;
use crate::field::FieldElement;
use crate::scalar::Scalar;
#[cfg(feature = "precomputed-tables")]
use crate::traits::BasepointTable;
use crate::traits::Identity;
#[cfg(feature = "alloc")]
use crate::traits::{MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul};

// ------------------------------------------------------------------------
// Compressed points
// ------------------------------------------------------------------------

/// A decaf448 group element in its wire format: 56 bytes.
///
/// The bytes are the little-endian encoding of a field element, the
/// coordinate s of RFC 9496.  A `CompressedDecaf` can hold any 56 bytes;
/// whether they are the encoding of an element is found out by
/// [`CompressedDecaf::decompress`].  No constructor checks them, and
/// neither does deserialization with `serde`, unlike that of a
/// [`DecafPoint`].
///
/// Two values are equal when their bytes are, and the comparison is done
/// in constant time.
#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Copy, Clone, Hash)]
pub struct CompressedDecaf(pub [u8; 56]);

impl ConstantTimeEq for CompressedDecaf {
    fn ct_eq(&self, other: &CompressedDecaf) -> Choice {
        self.as_bytes().ct_eq(other.as_bytes())
    }
}

impl PartialEq for CompressedDecaf {
    fn eq(&self, other: &CompressedDecaf) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for CompressedDecaf {}

impl CompressedDecaf {
    /// Returns the 56 bytes of the encoding.
    pub const fn to_bytes(&self) -> [u8; 56] {
        self.0
    }

    /// Borrows the 56 bytes of the encoding.
    pub const fn as_bytes(&self) -> &[u8; 56] {
        &self.0
    }

    /// Makes a `CompressedDecaf` from a slice of 56 bytes.
    ///
    /// The bytes are not examined; that is left to
    /// [`CompressedDecaf::decompress`].
    ///
    /// # Errors
    ///
    /// Returns a [`TryFromSliceError`] if the slice is not 56 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<CompressedDecaf, TryFromSliceError> {
        bytes.try_into().map(CompressedDecaf)
    }

    /// Decodes the group element that these bytes are the encoding of.
    ///
    /// This is the function Decode of RFC 9496, section 5.3.1.
    ///
    /// # Return
    ///
    /// * `Some(DecafPoint)` if the bytes are the encoding of an element;
    /// * `None` otherwise.  Three things can be wrong: the bytes are not the
    ///   canonical encoding of a field element, the field element is
    ///   negative, or no element has it as its encoding.
    ///
    /// Compressing the element again gives back the same bytes.
    ///
    /// The computation is the same for every input.  Only its outcome,
    /// whether the bytes were an encoding, is revealed.
    pub fn decompress(&self) -> Option<DecafPoint> {
        let (is_an_encoding, point) = decode(&self.0);

        if bool::from(is_an_encoding) {
            Some(DecafPoint(point))
        } else {
            None
        }
    }
}

/// Runs the decoding of `docs/decaf448-twisted.md`, section 6.1, to its
/// end and returns whether `bytes` was an encoding, with the decoded
/// point.
///
/// When the flag is clear the point is not one the crate may hold, and
/// the caller must drop it.
fn decode(bytes: &[u8; 56]) -> (Choice, EdwardsPoint) {
    // Step 1.  Reading reduces modulo p, so the bytes are the canonical
    // encoding of s exactly when writing s gives them back.
    let s = FieldElement::from_bytes(bytes);
    let s_bytes = s.to_bytes();
    let s_encoding_is_canonical = s_bytes.ct_eq(bytes);

    // Step 2.  The sign is the low bit of the canonical encoding.
    let s_is_negative = Choice::from(s_bytes[0] & 1);

    // Step 3.  u2 is the right-hand side of the Jacobi quartic at s, which
    // has to be a square, and the root t of it enters as 1/t.
    let ss = s.square();
    let u1 = &FieldElement::ONE - &ss; //                           1 - s²
    let u2 = &u1.square() + &(&constants::MINUS_FOUR_DHAT * &ss); // (1 - s²)² - 4·d̂·s²

    let (was_square, invsqrt) = (&u2 * &u1.square()).invsqrt(); //  ±1/(t·(1 - s²))

    let u3 = &invsqrt * &u1; //                                     ±1/t
    let u4 = &(&s + &s) * &u3; //                                   ±2s/t

    let x = &(&u4 * &invsqrt) * &u2; //                             2s/(1 - s²)
    let mut y = &(&FieldElement::ONE + &ss) * &u3; //               ±(1 + s²)/t

    // Of the two roots t, the decoded point belongs to the one that makes
    // 2s·SQRT_MINUS_D/t non-negative.
    let y_has_the_other_sign = (&u4 * &constants::SQRT_MINUS_D).is_negative();
    y.conditional_negate(y_has_the_other_sign);

    let t = &x * &y;

    // Step 4.
    let is_an_encoding = s_encoding_is_canonical & !s_is_negative & was_square;
    let point = EdwardsPoint {
        X: x,
        Y: y,
        Z: FieldElement::ONE,
        T: t,
    };

    (is_an_encoding, point)
}

impl Identity for CompressedDecaf {
    /// The encoding of the identity: 56 zero bytes.
    fn identity() -> CompressedDecaf {
        CompressedDecaf([0u8; 56])
    }
}

impl Default for CompressedDecaf {
    fn default() -> CompressedDecaf {
        CompressedDecaf::identity()
    }
}

impl TryFrom<&[u8]> for CompressedDecaf {
    type Error = TryFromSliceError;

    fn try_from(slice: &[u8]) -> Result<CompressedDecaf, TryFromSliceError> {
        Self::from_slice(slice)
    }
}

// ------------------------------------------------------------------------
// Serde support
// ------------------------------------------------------------------------

// Both types are written as a tuple of 56 bytes, which compact formats
// store as those bytes and nothing else.  A `DecafPoint` is compressed on
// the way out and decompressed, and so validated, on the way in.

/// Reads the 56 bytes that both types are serialized as.
#[cfg(feature = "serde")]
fn deserialize_56_bytes<'de, D>(
    deserializer: D,
    expecting: &'static str,
) -> Result<[u8; 56], D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BytesVisitor(&'static str);

    impl<'de> serde::de::Visitor<'de> for BytesVisitor {
        type Value = [u8; 56];

        fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            formatter.write_str(self.0)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<[u8; 56], A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            use serde::de::Error;

            let mut bytes = [0u8; 56];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(i, &self))?;
            }
            Ok(bytes)
        }
    }

    deserializer.deserialize_tuple(56, BytesVisitor(expecting))
}

/// Writes 56 bytes as a tuple.
#[cfg(feature = "serde")]
fn serialize_56_bytes<S>(bytes: &[u8; 56], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeTuple;

    let mut tuple = serializer.serialize_tuple(56)?;
    for byte in bytes.iter() {
        tuple.serialize_element(byte)?;
    }
    tuple.end()
}

/// A group element is serialized as its 56-byte encoding.
#[cfg(feature = "serde")]
impl serde::Serialize for DecafPoint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serialize_56_bytes(self.compress().as_bytes(), serializer)
    }
}

/// The 56 bytes are serialized as they are.
#[cfg(feature = "serde")]
impl serde::Serialize for CompressedDecaf {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serialize_56_bytes(self.as_bytes(), serializer)
    }
}

/// Deserialization decodes the bytes and fails unless they are the
/// encoding of a group element, like [`CompressedDecaf::decompress`].
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DecafPoint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        let bytes = deserialize_56_bytes(
            deserializer,
            "56 bytes: the encoding of a decaf448 group element",
        )?;
        CompressedDecaf(bytes)
            .decompress()
            .ok_or_else(|| D::Error::custom("the bytes are not the encoding of a group element"))
    }
}

/// Deserialization accepts any 56 bytes; decompressing is what validates
/// them.
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for CompressedDecaf {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserialize_56_bytes(deserializer, "56 bytes").map(CompressedDecaf)
    }
}

// ------------------------------------------------------------------------
// Internal point representations
// ------------------------------------------------------------------------

/// An element of the decaf448 group.
///
/// The group has the prime order ℓ, the order of the [`Scalar`]s.  Its
/// elements support the usual operators:
///
/// * `+`, `-`, `+=`, `-=` and unary `-` between elements,
/// * `*` and `*=` with a [`Scalar`], on either side,
/// * `==`, which compares group elements in constant time,
///
/// each for owned and for borrowed operands, and they can be summed with
/// [`Iterator::sum`].
///
/// An element is made from the generator
/// [`DECAF_BASEPOINT_POINT`](crate::constants::DECAF_BASEPOINT_POINT), by
/// [`CompressedDecaf::decompress`] from its encoding, or by
/// [`DecafPoint::from_uniform_bytes`] and its relatives from uniformly
/// random bytes.  See the [module documentation](self) for an overview.
///
/// A `DecafPoint` holds a curve point that represents the element.  The
/// representation is not unique and is not exposed: use
/// [`DecafPoint::compress`] for a canonical form.
#[derive(Copy, Clone)]
pub struct DecafPoint(pub(crate) EdwardsPoint);

impl DecafPoint {
    /// Encodes the element as 56 bytes.
    ///
    /// This is the function Encode of RFC 9496, section 5.3.2.  Every
    /// representation of an element gives the same bytes, and
    /// [`CompressedDecaf::decompress`] gives the element back.
    ///
    /// The cost is that of one inversion.
    pub fn compress(&self) -> CompressedDecaf {
        // docs/decaf448-twisted.md, section 6.2.
        let X = &self.0.X;
        let Z = &self.0.Z;
        let T = &self.0.T;

        let u1 = &(X + T) * &(X - T);

        // u1·X² is X⁴·(1 - y²), a square for the points the crate holds;
        // it is zero, and the root with it, exactly for the identity.
        let (_, invsqrt) = (&u1 * &X.square()).invsqrt();

        let mut ratio = &invsqrt * &u1;
        let ratio_is_negative = ratio.is_negative();
        ratio.conditional_negate(ratio_is_negative);

        let u2 = &(&ratio * Z) - &(&constants::SQRT_MINUS_D * T);

        let mut s = &(&invsqrt * X) * &u2;
        let s_is_negative = s.is_negative();
        s.conditional_negate(s_is_negative);

        CompressedDecaf(s.to_bytes())
    }

    /// Encodes the double of each input element, in input order, using one
    /// field inversion for the batch. An empty iterator gives an empty vector.
    #[cfg(feature = "alloc")]
    pub fn double_and_compress_batch<'a, I>(points: I) -> Vec<CompressedDecaf>
    where
        I: IntoIterator<Item = &'a DecafPoint>,
    {
        // See docs/decaf448-twisted.md, section 6.2. For a double the
        // quartic coordinate s is ±X/Y or ±Y/X. One batch inversion
        // supplies both ratios and the sign test that chooses between them.
        // Collect references first so neither scratch buffer reallocates
        // with point coordinates still in its old allocation.
        let points: Vec<_> = points.into_iter().collect();
        if points.is_empty() {
            return Vec::new();
        }
        let mut denominators = Vec::with_capacity(points.len());
        let mut numerators = Vec::with_capacity(points.len());
        for point in points {
            let p = &point.0;
            let xx = p.X.square();
            let yy = p.Y.square();
            let xy = &p.X * &p.Y;
            let h = &p.Z.square2() - &(&yy - &xx);
            denominators.push(&xy * &h);

            let xy2 = xy.square();
            let sign = &constants::SQRT_MINUS_D * &(&xy2 + &xy2);
            numerators.push([&xx * &h, &yy * &h, sign]);
        }
        FieldElement::batch_invert(&mut denominators);

        let encodings = numerators
            .iter()
            .zip(&denominators)
            .map(|([direct, reciprocal, sign], inv)| {
                // inv = 1/(XY·h), or zero for either identity representative.
                let flip = (sign * inv).is_negative();
                let mut s = &FieldElement::conditional_select(direct, reciprocal, flip) * inv;
                s.conditional_negate(s.is_negative());
                CompressedDecaf(s.to_bytes())
            })
            .collect();
        #[cfg(feature = "zeroize")]
        {
            numerators.zeroize();
            denominators.zeroize();
        }
        encodings
    }

    /// Maps a field element to a group element: the function MAP of
    /// RFC 9496, section 5.3.4, after the reduction of its input.
    ///
    /// The map is Elligator 2 on the Jacobi quartic, followed by the
    /// isogeny to the twisted curve.  It is not injective and it does not
    /// reach every element, which is why
    /// [`DecafPoint::from_uniform_bytes`] adds two of its values.
    ///
    /// The element must be loose, in the sense of the field backend; one
    /// read from bytes is.
    pub(crate) fn elligator_decaf_flavor(r_0: &FieldElement) -> DecafPoint {
        // docs/decaf448-twisted.md, section 6.4.  The names are the RFC's,
        // where the input is called t.
        let one = FieldElement::ONE;
        let t = r_0;

        let r = -&t.square();
        let r_minus_1 = &r - &one;
        let r_plus_1 = &r + &one;
        let u0 = &constants::D * &r_minus_1;
        let u1 = &(&u0 + &one) * &(&u0 - &r);

        let (was_square, v) =
            FieldElement::sqrt_ratio(&constants::ONE_MINUS_TWO_D, &(&r_plus_1 * &u1));
        let v_prime = FieldElement::conditional_select(&(t * &v), &v, was_square);
        let sgn = FieldElement::conditional_select(&FieldElement::MINUS_ONE, &one, was_square);
        let s = &v_prime * &r_plus_1;

        let mut s_abs = s;
        let s_is_negative = s.is_negative();
        s_abs.conditional_negate(s_is_negative);

        let ss = s.square();
        let w0 = &s_abs + &s_abs;
        let w1 = &ss + &one;
        let w2 = &ss - &one;
        let w3 = &(&(&(&v_prime * &s) * &r_minus_1) * &constants::ONE_MINUS_TWO_D) + &sgn;

        // (|s|, -w3) is a point of the Jacobi quartic, and this is its
        // image on the twisted curve, moved by the point of order two.
        // The RFC's (w0·w3, w2·w1, w1·w3, w0·w2) is the image of the same
        // point on edwards448.
        DecafPoint(EdwardsPoint {
            X: &w0 * &w3,
            Y: &w2 * &w1,
            Z: &w2 * &w3,
            T: &w0 * &w1,
        })
    }

    /// Draws a uniformly distributed group element from a random number
    /// generator.
    ///
    /// The generator must be cryptographically secure, which is what the
    /// `CryptoRngCore` bound (`CryptoRng` + `RngCore`) asks for.  It
    /// supplies 112 bytes, which go to [`DecafPoint::from_uniform_bytes`].
    /// Nobody learns the discrete logarithm of the result, the caller
    /// included.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::DecafPoint;
    /// use rand_core::OsRng;
    ///
    /// let mut csprng = OsRng;
    /// let p: DecafPoint = DecafPoint::random(&mut csprng);
    /// # let _ = p;
    /// ```
    #[cfg(any(test, feature = "rand_core"))]
    pub fn random<R: CryptoRngCore + ?Sized>(rng: &mut R) -> Self {
        let mut uniform_bytes = [0u8; 112];
        rng.fill_bytes(&mut uniform_bytes);

        DecafPoint::from_uniform_bytes(&uniform_bytes)
    }

    /// Derives a group element from a byte string by hashing it.
    ///
    /// The type parameter `D` is an extendable-output function from the
    /// `digest` crate, such as `Shake256`.  The input is absorbed and the
    /// element is made by [`DecafPoint::from_hash`].  Nobody knows the
    /// discrete logarithm of the result with respect to any other
    /// element, which makes this the way to obtain independent
    /// generators.
    ///
    /// Distinct uses of the same hash function need distinct domain
    /// separation; that is the business of the caller.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::DecafPoint;
    /// use sha3::Shake256;
    ///
    /// // A second generator, independent of the canonical one.
    /// let h = DecafPoint::hash_from_bytes::<Shake256>(b"example protocol: generator H");
    /// # let _ = h;
    /// ```
    #[cfg(feature = "digest")]
    pub fn hash_from_bytes<D>(input: &[u8]) -> DecafPoint
    where
        D: Default + Update + ExtendableOutput,
    {
        let mut hash = D::default();
        hash.update(input);
        DecafPoint::from_hash(hash)
    }

    /// Makes a group element from the output of an extendable-output
    /// function that has absorbed its input: the first 112 bytes of the
    /// output go to [`DecafPoint::from_uniform_bytes`].
    ///
    /// Use this instead of [`DecafPoint::hash_from_bytes`] when the input
    /// comes in pieces.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::digest::Update;
    /// use decaf448::DecafPoint;
    /// use sha3::Shake256;
    ///
    /// let mut hasher = Shake256::default();
    /// hasher.update(b"an example ");
    /// hasher.update(b"input");
    /// let p = DecafPoint::from_hash(hasher);
    ///
    /// assert_eq!(p, DecafPoint::hash_from_bytes::<Shake256>(b"an example input"));
    /// ```
    #[cfg(feature = "digest")]
    pub fn from_hash<D>(hash: D) -> DecafPoint
    where
        D: ExtendableOutput,
    {
        let mut output = [0u8; 112];
        hash.finalize_xof_into(&mut output);

        DecafPoint::from_uniform_bytes(&output)
    }

    /// Makes a group element from 112 uniformly random bytes.
    ///
    /// This is the element derivation function of RFC 9496, section 5.3.4.
    /// Each half of the input is read as a little-endian integer, reduced
    /// modulo p and mapped to an element; the result is the sum of the
    /// two.  If the bytes are uniformly distributed, so is the element, up
    /// to a negligible bias, and its discrete logarithm is unknown.
    ///
    /// The function is not a hash of arbitrary data: bytes that are not
    /// uniform, such as a message, must be hashed to 112 bytes first, which
    /// is what `DecafPoint::hash_from_bytes` does.
    ///
    /// # Inputs that give the identity
    ///
    /// A constant is not a substitute for uniform bytes either.  The map
    /// that each half goes through sends seven field elements to the
    /// identity, 0, 1 and −1 among them.  The string of 112 zero bytes
    /// therefore derives the identity, and so does every input whose
    /// halves are each 0, 1 or −1 modulo p.  That is what the formulas of
    /// RFC 9496 give, which treat no input apart; uniform bytes meet such
    /// an input with negligible probability.  A fixed element with an
    /// unknown logarithm, such as a second generator, is better taken from
    /// `DecafPoint::hash_from_bytes` on a label.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::traits::IsIdentity;
    /// use decaf448::DecafPoint;
    ///
    /// let p = DecafPoint::from_uniform_bytes(&[0x2a; 112]);
    /// let q = DecafPoint::from_uniform_bytes(&[0x2b; 112]);
    /// assert_ne!(p, q);
    ///
    /// // The string of zeros is no generator.
    /// assert!(DecafPoint::from_uniform_bytes(&[0; 112]).is_identity());
    /// ```
    pub fn from_uniform_bytes(bytes: &[u8; 112]) -> DecafPoint {
        let mut half = [0u8; 56];

        half.copy_from_slice(&bytes[..56]);
        let r_1 = FieldElement::from_bytes(&half);
        let R_1 = DecafPoint::elligator_decaf_flavor(&r_1);

        half.copy_from_slice(&bytes[56..]);
        let r_2 = FieldElement::from_bytes(&half);
        let R_2 = DecafPoint::elligator_decaf_flavor(&r_2);

        // The halves may be equal or opposite: the addition has no special
        // cases.
        R_1 + R_2
    }
}

impl Identity for DecafPoint {
    fn identity() -> DecafPoint {
        DecafPoint(EdwardsPoint::identity())
    }
}

impl Default for DecafPoint {
    fn default() -> DecafPoint {
        DecafPoint::identity()
    }
}

// ------------------------------------------------------------------------
// Equality
// ------------------------------------------------------------------------

impl PartialEq for DecafPoint {
    fn eq(&self, other: &DecafPoint) -> bool {
        self.ct_eq(other).into()
    }
}

impl ConstantTimeEq for DecafPoint {
    /// Tests whether two `DecafPoint`s are the same group element.
    ///
    /// This is the function Equals of RFC 9496, section 5.3.3.  It is
    /// cheaper than comparing encodings and gives the same answer.
    fn ct_eq(&self, other: &DecafPoint) -> Choice {
        // X1·Y2 = Y1·X2 says that the points have the same x/y, which is
        // the same for the two representatives of an element and differs
        // between elements.
        let X1Y2 = &self.0.X * &other.0.Y;
        let Y1X2 = &self.0.Y * &other.0.X;

        X1Y2.ct_eq(&Y1X2)
    }
}

impl Eq for DecafPoint {}

// ------------------------------------------------------------------------
// Arithmetic
// ------------------------------------------------------------------------

impl Add<&DecafPoint> for &DecafPoint {
    type Output = DecafPoint;

    fn add(self, other: &DecafPoint) -> DecafPoint {
        DecafPoint(self.0 + other.0)
    }
}

define_add_variants!(LHS = DecafPoint, RHS = DecafPoint, Output = DecafPoint);

impl AddAssign<&DecafPoint> for DecafPoint {
    fn add_assign(&mut self, rhs: &DecafPoint) {
        *self = (self as &DecafPoint) + rhs;
    }
}

define_add_assign_variants!(LHS = DecafPoint, RHS = DecafPoint);

impl Sub<&DecafPoint> for &DecafPoint {
    type Output = DecafPoint;

    fn sub(self, other: &DecafPoint) -> DecafPoint {
        DecafPoint(self.0 - other.0)
    }
}

define_sub_variants!(LHS = DecafPoint, RHS = DecafPoint, Output = DecafPoint);

impl SubAssign<&DecafPoint> for DecafPoint {
    fn sub_assign(&mut self, rhs: &DecafPoint) {
        *self = (self as &DecafPoint) - rhs;
    }
}

define_sub_assign_variants!(LHS = DecafPoint, RHS = DecafPoint);

impl<T> Sum<T> for DecafPoint
where
    T: Borrow<DecafPoint>,
{
    fn sum<I>(iter: I) -> Self
    where
        I: Iterator<Item = T>,
    {
        iter.fold(DecafPoint::identity(), |acc, item| acc + item.borrow())
    }
}

impl Neg for &DecafPoint {
    type Output = DecafPoint;

    fn neg(self) -> DecafPoint {
        DecafPoint(-&self.0)
    }
}

impl Neg for DecafPoint {
    type Output = DecafPoint;

    fn neg(self) -> DecafPoint {
        -&self
    }
}

impl MulAssign<&Scalar> for DecafPoint {
    fn mul_assign(&mut self, scalar: &Scalar) {
        *self = (self as &DecafPoint) * scalar;
    }
}

impl Mul<&Scalar> for &DecafPoint {
    type Output = DecafPoint;

    /// Multiplies the element by a scalar, in constant time.
    fn mul(self, scalar: &Scalar) -> DecafPoint {
        DecafPoint(self.0 * scalar)
    }
}

impl Mul<&DecafPoint> for &Scalar {
    type Output = DecafPoint;

    /// Multiplies the element by a scalar, in constant time.
    fn mul(self, point: &DecafPoint) -> DecafPoint {
        DecafPoint(self * point.0)
    }
}

impl DecafPoint {
    /// Multiplies the generator of the group by a scalar, in constant
    /// time.
    ///
    /// The result is that of
    /// `scalar * `[`DECAF_BASEPOINT_POINT`](crate::constants::DECAF_BASEPOINT_POINT).
    /// With the `precomputed-tables` feature it is read from the table
    /// `DECAF_BASEPOINT_TABLE` of the [`crate::constants`] module, in a
    /// little over a quarter of the time of the generic multiplication.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::{DecafPoint, Scalar};
    ///
    /// let secret = Scalar::from(0xdecaf448u32);
    /// assert_eq!(DecafPoint::mul_base(&secret), DECAF_BASEPOINT_POINT * secret);
    /// ```
    pub fn mul_base(scalar: &Scalar) -> Self {
        DecafPoint(EdwardsPoint::mul_base(scalar))
    }
}

define_mul_assign_variants!(LHS = DecafPoint, RHS = Scalar);

define_mul_variants!(LHS = DecafPoint, RHS = Scalar, Output = DecafPoint);
define_mul_variants!(LHS = Scalar, RHS = DecafPoint, Output = DecafPoint);

// ------------------------------------------------------------------------
// Multiscalar multiplication
// ------------------------------------------------------------------------

// A `DecafPoint` wraps a curve point, and the sums are computed on the
// curve: the iterators are unwrapped item by item and handed on.

#[cfg(feature = "alloc")]
impl MultiscalarMul for DecafPoint {
    type Point = DecafPoint;

    fn multiscalar_mul<I, J>(scalars: I, points: J) -> DecafPoint
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<DecafPoint>,
    {
        let extended_points = points.into_iter().map(|P| P.borrow().0);
        DecafPoint(EdwardsPoint::multiscalar_mul(scalars, extended_points))
    }
}

#[cfg(feature = "alloc")]
impl VartimeMultiscalarMul for DecafPoint {
    type Point = DecafPoint;

    fn optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<DecafPoint>
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator<Item = Option<DecafPoint>>,
    {
        let extended_points = points.into_iter().map(|P_opt| P_opt.map(|P| P.0));

        EdwardsPoint::optional_multiscalar_mul(scalars, extended_points).map(DecafPoint)
    }
}

/// Tables of the multiples of a fixed set of elements, for variable-time
/// sums of products that involve them.
///
/// This is the implementation of [`VartimePrecomputedMultiscalarMul`] for
/// [`DecafPoint`]; the trait documents the methods.  The value is made
/// once from the *static* elements and then computes any number of sums
/// of the form
///
/// ```text
/// a_1·A_1 + … + a_n·A_n + b_1·B_1 + … + b_m·B_m
/// ```
///
/// where the B_j are the static elements and the A_i, the *dynamic* ones,
/// change from sum to sum.
///
/// Preparing a static element takes about a third of the time of one
/// scalar multiplication, and heap for a table of its multiples: 12 kB on
/// the serial backend and 16 kB on the AVX2 backend, whose table entries
/// are larger.  In each sum it then costs about half of what a dynamic
/// element does.  The dynamic elements are handled as
/// [`VartimeMultiscalarMul`] handles a small sum, whatever their number:
/// for sums with several hundred of them that trait, which changes its
/// method with the size, can be the faster one even though it knows
/// nothing in advance.
///
/// Everything here runs in variable time and is for public data.
///
/// # Example
///
/// ```
/// # #[cfg(feature = "digest")]
/// # {
/// use decaf448::constants::DECAF_BASEPOINT_POINT;
/// use decaf448::decaf::VartimeDecafPrecomputation;
/// use decaf448::traits::VartimePrecomputedMultiscalarMul;
/// use decaf448::{DecafPoint, Scalar};
/// use sha3::Shake256;
///
/// // Two generators that every proof of some system is checked against.
/// // The second is the hash of a label, which takes the `digest` feature.
/// let G = DECAF_BASEPOINT_POINT;
/// let H = DecafPoint::hash_from_bytes::<Shake256>(b"example system: generator H");
/// let generators = VartimeDecafPrecomputation::new(&[G, H]);
///
/// // A check that involves a commitment C, which differs from proof to proof.
/// let (v, r) = (Scalar::from(1000u32), Scalar::from(0xdecafu32));
/// let C = v * G + r * H;
/// let check = generators.vartime_mixed_multiscalar_mul(&[v, r], &[-Scalar::ONE], &[C]);
/// assert_eq!(check, DecafPoint::default());
/// # }
/// ```
// The type of the backend is wrapped so that it can change without
// changing this one.
#[cfg(feature = "alloc")]
pub struct VartimeDecafPrecomputation(crate::backend::VartimePrecomputedStraus);

#[cfg(feature = "alloc")]
impl VartimePrecomputedMultiscalarMul for VartimeDecafPrecomputation {
    type Point = DecafPoint;

    fn new<I>(static_points: I) -> Self
    where
        I: IntoIterator,
        I::Item: Borrow<Self::Point>,
    {
        Self(crate::backend::VartimePrecomputedStraus::new(
            static_points.into_iter().map(|P| P.borrow().0),
        ))
    }

    fn optional_mixed_multiscalar_mul<I, J, K>(
        &self,
        static_scalars: I,
        dynamic_scalars: J,
        dynamic_points: K,
    ) -> Option<Self::Point>
    where
        I: IntoIterator,
        I::Item: Borrow<Scalar>,
        J: IntoIterator,
        J::Item: Borrow<Scalar>,
        K: IntoIterator<Item = Option<Self::Point>>,
    {
        self.0
            .optional_mixed_multiscalar_mul(
                static_scalars,
                dynamic_scalars,
                dynamic_points.into_iter().map(|P_opt| P_opt.map(|P| P.0)),
            )
            .map(DecafPoint)
    }
}

impl DecafPoint {
    /// Computes a·A + b·B in variable time, where B is the generator of
    /// the group.
    ///
    /// This is the combination that the verification of a Schnorr
    /// signature evaluates, and it costs little more than one
    /// variable-time multiplication.  The running time depends on both
    /// scalars: they must be public.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::{DecafPoint, Scalar};
    ///
    /// let A = DecafPoint::from_uniform_bytes(&[0x17; 112]);
    /// let a = Scalar::from(0xdecafu32);
    /// let b = -Scalar::from(448u16);
    ///
    /// let combination = DecafPoint::vartime_double_scalar_mul_basepoint(&a, &A, &b);
    /// assert_eq!(combination, a * A + b * DECAF_BASEPOINT_POINT);
    /// ```
    pub fn vartime_double_scalar_mul_basepoint(
        a: &Scalar,
        A: &DecafPoint,
        b: &Scalar,
    ) -> DecafPoint {
        DecafPoint(EdwardsPoint::vartime_double_scalar_mul_basepoint(
            a, &A.0, b,
        ))
    }
}

// ------------------------------------------------------------------------
// Basepoint table
// ------------------------------------------------------------------------

/// A table of the multiples of a group element, for multiplying that
/// element by many scalars in constant time.
///
/// A multiplication through the table takes a little over a quarter of
/// the time of the generic one.  The table holds 448 points in 86 kB, so
/// it is better kept in a `static` or on the heap than moved around by
/// value.
///
/// The table of the generator is a constant of the crate,
/// [`DECAF_BASEPOINT_TABLE`](crate::constants::DECAF_BASEPOINT_TABLE):
///
/// ```
/// use decaf448::constants::{DECAF_BASEPOINT_POINT, DECAF_BASEPOINT_TABLE};
/// use decaf448::Scalar;
///
/// let a = Scalar::from(87329482u64);
/// let P = &a * DECAF_BASEPOINT_TABLE;
/// assert_eq!(P, a * DECAF_BASEPOINT_POINT);
/// ```
///
/// A table for another element is made by
/// [`create`](BasepointTable::create).  That is slow, about as slow as
/// fifty generic multiplications, because each of the 448 points is
/// brought to affine form with an inversion of its own: a table pays for
/// itself after some seventy multiplications.
///
/// ```
/// # #[cfg(feature = "digest")]
/// # {
/// use decaf448::decaf::DecafBasepointTable;
/// use decaf448::traits::BasepointTable;
/// use decaf448::{DecafPoint, Scalar};
/// use sha3::Shake256;
///
/// // A second generator, the hash of a label (the `digest` feature).
/// let H = DecafPoint::hash_from_bytes::<Shake256>(b"example system: generator H");
/// let table = DecafBasepointTable::create(&H);
///
/// let a = Scalar::from(87329482u64);
/// assert_eq!(&table * &a, H * a);
/// assert_eq!(table.mul_base(&a), H * a);
/// assert_eq!(table.basepoint(), H);
/// # }
/// ```
#[cfg(feature = "precomputed-tables")]
#[derive(Clone)]
#[repr(transparent)]
pub struct DecafBasepointTable(pub(crate) EdwardsBasepointTable);

#[cfg(feature = "precomputed-tables")]
impl DecafBasepointTable {
    /// Builds the table of the multiples of `basepoint`.
    pub fn create(basepoint: &DecafPoint) -> DecafBasepointTable {
        DecafBasepointTable(EdwardsBasepointTable::create(&basepoint.0))
    }

    /// Returns the element the table was built for.
    pub fn basepoint(&self) -> DecafPoint {
        DecafPoint(self.0.basepoint())
    }
}

#[cfg(feature = "precomputed-tables")]
impl BasepointTable for DecafBasepointTable {
    type Point = DecafPoint;

    fn create(basepoint: &DecafPoint) -> Self {
        Self::create(basepoint)
    }

    fn basepoint(&self) -> DecafPoint {
        self.basepoint()
    }

    /// Multiplies the basepoint by `scalar`, in constant time.
    fn mul_base(&self, scalar: &Scalar) -> DecafPoint {
        DecafPoint(self.0.mul_base(scalar))
    }
}

#[cfg(feature = "precomputed-tables")]
impl Mul<&Scalar> for &DecafBasepointTable {
    type Output = DecafPoint;

    /// Multiplies the basepoint of the table by a scalar, in constant
    /// time.
    fn mul(self, scalar: &Scalar) -> DecafPoint {
        DecafPoint(&self.0 * scalar)
    }
}

#[cfg(feature = "precomputed-tables")]
impl Mul<&DecafBasepointTable> for &Scalar {
    type Output = DecafPoint;

    /// Multiplies the basepoint of the table by a scalar, in constant
    /// time.
    fn mul(self, basepoint_table: &DecafBasepointTable) -> DecafPoint {
        DecafPoint(self * &basepoint_table.0)
    }
}

// ------------------------------------------------------------------------
// Constant-time conditional selection
// ------------------------------------------------------------------------

impl ConditionallySelectable for DecafPoint {
    /// Returns `a` if `choice` is 0 and `b` if it is 1, without revealing
    /// which.
    ///
    /// # Example
    ///
    /// ```
    /// use subtle::{Choice, ConditionallySelectable};
    ///
    /// use decaf448::constants::DECAF_BASEPOINT_POINT;
    /// use decaf448::traits::Identity;
    /// use decaf448::DecafPoint;
    ///
    /// let a = DecafPoint::identity();
    /// let b = DECAF_BASEPOINT_POINT;
    ///
    /// let mut p = a;
    /// p.conditional_assign(&b, Choice::from(0));
    /// assert_eq!(p, a);
    /// p.conditional_assign(&b, Choice::from(1));
    /// assert_eq!(p, b);
    /// ```
    fn conditional_select(a: &DecafPoint, b: &DecafPoint, choice: Choice) -> DecafPoint {
        DecafPoint(EdwardsPoint::conditional_select(&a.0, &b.0, choice))
    }
}

// ------------------------------------------------------------------------
// Debug traits
// ------------------------------------------------------------------------

impl Debug for CompressedDecaf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompressedDecaf: {:?}", self.as_bytes())
    }
}

impl Debug for DecafPoint {
    /// Prints the canonical encoding, independent of the curve representative.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("DecafPoint")
            .field(self.compress().as_bytes())
            .finish()
    }
}

#[cfg(feature = "precomputed-tables")]
impl Debug for DecafBasepointTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("DecafBasepointTable")
            .field(&self.basepoint())
            .finish()
    }
}

// ------------------------------------------------------------------------
// Zeroize traits
// ------------------------------------------------------------------------

#[cfg(feature = "zeroize")]
impl Zeroize for CompressedDecaf {
    /// Overwrites the bytes with the encoding of the identity.
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl Zeroize for DecafPoint {
    /// Overwrites the element with the identity.
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// ------------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------------

#[cfg(test)]
mod test {
    use super::*;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    use crate::traits::{IsIdentity, ValidityCheck};

    /// The generator.
    const G: DecafPoint = constants::DECAF_BASEPOINT_POINT;

    /// The same group element, held as the other of its two curve points.
    fn other_representative(P: &DecafPoint) -> DecafPoint {
        // Adding the point (0, −1) negates x and y and preserves their product.
        DecafPoint(EdwardsPoint {
            X: -&P.0.X,
            Y: -&P.0.Y,
            Z: P.0.Z,
            T: P.0.T,
        })
    }

    /// A random scalar.
    fn random_scalar(rng: &mut StdRng) -> Scalar {
        Scalar::random(rng)
    }

    /// Elements on the edges, then random ones in both representations.
    fn samples(seed: u64, random_count: usize) -> Vec<DecafPoint> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut out = vec![
            DecafPoint::identity(),
            other_representative(&DecafPoint::identity()),
            G,
            other_representative(&G),
            -G,
            G + G,
        ];
        for i in 0..random_count {
            let P = DecafPoint::random(&mut rng);
            out.push(if i % 2 == 0 {
                P
            } else {
                other_representative(&P)
            });
        }
        out
    }

    // -- The identity ---------------------------------------------------------

    #[test]
    fn identity_compresses_to_zeros() {
        assert_eq!(DecafPoint::identity().compress(), CompressedDecaf([0; 56]));
        assert_eq!(
            DecafPoint::identity().compress(),
            CompressedDecaf::identity()
        );
        assert_eq!(DecafPoint::default(), DecafPoint::identity());
        assert_eq!(CompressedDecaf::default(), CompressedDecaf::identity());
    }

    #[test]
    fn zeros_decompress_to_the_identity() {
        let id = CompressedDecaf::identity()
            .decompress()
            .expect("the identity decodes");
        assert_eq!(id, DecafPoint::identity());
        assert!(id.is_identity());
        assert!(id.0.is_valid());
        assert!(CompressedDecaf::identity().is_identity());
    }

    #[test]
    fn identity_is_recognised_in_both_representations() {
        let id = DecafPoint::identity();
        let other = other_representative(&id);
        assert!(id.is_identity());
        assert!(other.is_identity());
        assert_ne!(id.0, other.0);
        assert_eq!(other.compress(), CompressedDecaf::identity());

        assert!(!G.is_identity());
        assert!(!other_representative(&G).is_identity());
        assert!(!G.compress().is_identity());
    }

    #[test]
    fn identity_is_neutral() {
        let id = DecafPoint::identity();
        for P in samples(1, 6) {
            assert_eq!(P + id, P);
            assert_eq!(id + P, P);
            assert_eq!(P - id, P);
            assert_eq!(id - P, -P);
            assert_eq!(P - P, id);
        }
    }

    // -- Encoding -------------------------------------------------------------

    #[test]
    fn generator_round_trips() {
        let compressed = G.compress();
        assert_eq!(compressed, constants::DECAF_BASEPOINT_COMPRESSED);
        let decoded = compressed.decompress().expect("the generator decodes");
        assert_eq!(decoded, G);
        assert_eq!(decoded.compress(), compressed);
    }

    #[test]
    fn random_elements_round_trip() {
        let mut rng = StdRng::seed_from_u64(2);
        for _ in 0..100 {
            let P = DecafPoint::random(&mut rng);
            assert!(P.0.is_valid());

            let compressed = P.compress();
            let Q = compressed.decompress().expect("an encoding decodes");
            assert!(Q.0.is_valid());
            assert_eq!(P, Q);
            assert_eq!(Q.compress(), compressed);

            // What decoding returns is affine.
            assert_eq!(Q.0.Z, FieldElement::ONE);
        }
    }

    #[test]
    fn multiples_of_the_generator_round_trip() {
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..30 {
            let P = G * random_scalar(&mut rng);
            let compressed = P.compress();
            let Q = compressed.decompress().expect("an encoding decodes");
            assert_eq!(P, Q);
            assert_eq!(Q.compress(), compressed);
        }
    }

    #[test]
    fn representatives_are_equal_and_encode_alike() {
        for P in samples(4, 20) {
            let Q = other_representative(&P);
            assert!(Q.0.is_valid());

            // Different curve points, one group element.
            assert_ne!(P.0, Q.0);
            assert_eq!(P, Q);
            assert!(bool::from(P.ct_eq(&Q)));
            assert_eq!(P.compress(), Q.compress());

            // The other representative is the translate by (0, -1), by the addition law too.
            let two_torsion = other_representative(&DecafPoint::identity());
            assert_eq!((P + two_torsion).0, Q.0);
            assert_eq!(other_representative(&Q).0, P.0);
        }
    }

    #[test]
    fn encoding_does_not_depend_on_the_coordinates() {
        let mut rng = StdRng::seed_from_u64(5);
        for P in samples(5, 10) {
            // The same curve point with other projective coordinates.
            let mut bytes = [0u8; 56];
            rng.fill_bytes(&mut bytes);
            bytes[0] |= 1;
            let factor = FieldElement::from_bytes(&bytes);
            let scaled = DecafPoint(EdwardsPoint {
                X: &P.0.X * &factor,
                Y: &P.0.Y * &factor,
                Z: &P.0.Z * &factor,
                T: &P.0.T * &factor,
            });
            assert_eq!(scaled, P);
            assert_eq!(scaled.compress(), P.compress());
        }
    }

    #[test]
    fn distinct_elements_are_unequal_and_encode_differently() {
        let points = samples(6, 8);
        // In `samples` the first two entries are the identity and the next two the generator.
        let class = |i: usize| if i < 4 { i / 2 } else { i };
        for (i, P) in points.iter().enumerate() {
            for (j, Q) in points.iter().enumerate() {
                let same = class(i) == class(j);
                assert_eq!(P == Q, same, "{} {}", i, j);
                assert_eq!(P.compress() == Q.compress(), same, "{} {}", i, j);
            }
        }
    }

    #[test]
    fn decompress_rejects_negative_s() {
        // -s for the s of the generator: the field element p - s, which is odd.
        let s = FieldElement::from_bytes(constants::DECAF_BASEPOINT_COMPRESSED.as_bytes());
        let negated = CompressedDecaf((-&s).to_bytes());
        assert_eq!(negated.as_bytes()[0] & 1, 1);
        assert!(negated.decompress().is_none());
    }

    #[test]
    fn decompress_rejects_non_canonical_s() {
        // p itself, a second way to write the identity's s = 0, and p + 2.
        let mut p = [0xffu8; 56];
        p[28] = 0xfe;
        assert!(CompressedDecaf(p).decompress().is_none());
        let mut p_plus_2 = p;
        p_plus_2[0] = 0x01;
        p_plus_2[1..28].fill(0);
        p_plus_2[28] = 0xff;
        assert_eq!(
            FieldElement::from_bytes(&p_plus_2),
            FieldElement::from_limbs([2, 0, 0, 0, 0, 0, 0, 0])
        );
        assert!(CompressedDecaf(p_plus_2).decompress().is_none());
        assert!(CompressedDecaf([0xff; 56]).decompress().is_none());
    }

    #[test]
    fn decompress_rejects_s_with_no_point() {
        // s = p - 1, where the twisted formulas would divide by 1 - s² = 0.
        let p_minus_1 = CompressedDecaf(FieldElement::MINUS_ONE.to_bytes());
        assert_eq!(p_minus_1.as_bytes()[0] & 1, 0);
        assert!(p_minus_1.decompress().is_none());

        // s = 4: canonical and even, and the quartic has no point there.  It has one at
        // s = 2.  (Both facts are from the reference model, tools/decaf448_ref.py.)
        let mut small = [0u8; 56];
        small[0] = 4;
        assert!(CompressedDecaf(small).decompress().is_none());
        small[0] = 2;
        let P = CompressedDecaf(small)
            .decompress()
            .expect("2 is an encoding");
        assert!(P.0.is_valid());
        assert_eq!(P.compress().0, small);
    }

    #[test]
    fn compressed_from_slice() {
        let bytes = G.compress().to_bytes();
        let compressed = CompressedDecaf::from_slice(&bytes).expect("56 bytes");
        assert_eq!(compressed, G.compress());
        assert_eq!(
            CompressedDecaf::try_from(&bytes[..]).expect("56 bytes"),
            compressed
        );

        assert!(CompressedDecaf::from_slice(&bytes[..55]).is_err());
        assert!(CompressedDecaf::from_slice(&[0u8; 57]).is_err());
        assert!(CompressedDecaf::from_slice(&[]).is_err());
        assert!(CompressedDecaf::try_from(&bytes[1..]).is_err());
        assert!(CompressedDecaf::try_from(&[0u8; 57][..]).is_err());
    }

    #[test]
    fn compressed_accessors_and_equality() {
        let a = G.compress();
        let b = (G + G).compress();
        assert_eq!(a.to_bytes(), a.0);
        assert_eq!(a.as_bytes(), &a.0);
        assert!(bool::from(a.ct_eq(&a)));
        assert!(!bool::from(a.ct_eq(&b)));
        assert_ne!(a, b);

        // Equal values hash alike.
        use core::hash::{Hash, Hasher};
        use std::collections::hash_map::DefaultHasher;
        let digest = |c: &CompressedDecaf| {
            let mut hasher = DefaultHasher::new();
            c.hash(&mut hasher);
            hasher.finish()
        };
        assert_eq!(digest(&a), digest(&CompressedDecaf(a.to_bytes())));
        assert_ne!(digest(&a), digest(&b));
    }

    // -- The group law --------------------------------------------------------

    #[test]
    fn order_times_an_element_is_the_identity() {
        // The order as a number: one bit at a time on the curve point.
        let l_times = |P: &DecafPoint| {
            let mut acc = EdwardsPoint::identity();
            for i in (0..448).rev() {
                acc = acc.double();
                if (constants::BASEPOINT_ORDER[i / 8] >> (i % 8)) & 1 == 1 {
                    acc += P.0;
                }
            }
            DecafPoint(acc)
        };
        for P in samples(7, 10) {
            assert!(l_times(&P).is_identity());

            // And through the scalars: (l - 1)·P + P.
            assert!((P * -Scalar::ONE + P).is_identity());
        }
        assert!(!(G * -Scalar::ONE).is_identity());
    }

    #[test]
    fn scalar_multiplication_distributes_over_scalar_addition() {
        let mut rng = StdRng::seed_from_u64(8);
        for P in samples(8, 6) {
            let a = random_scalar(&mut rng);
            let b = random_scalar(&mut rng);
            assert_eq!(P * (a + b), P * a + P * b);
            assert_eq!(P * (a - b), P * a - P * b);
        }
    }

    #[test]
    fn scalar_multiplication_distributes_over_point_addition() {
        let mut rng = StdRng::seed_from_u64(9);
        let points = samples(9, 6);
        for pair in points.windows(2) {
            let a = random_scalar(&mut rng);
            assert_eq!((pair[0] + pair[1]) * a, pair[0] * a + pair[1] * a);
        }
    }

    #[test]
    fn scalar_multiplication_composes() {
        let mut rng = StdRng::seed_from_u64(10);
        for P in samples(10, 6) {
            let a = random_scalar(&mut rng);
            let b = random_scalar(&mut rng);
            assert_eq!((P * b) * a, P * (a * b));
            assert_eq!(a * (b * P), (a * b) * P);
        }
    }

    #[test]
    fn scalar_multiplication_by_small_scalars() {
        for P in samples(11, 4) {
            assert!((P * Scalar::ZERO).is_identity());
            assert_eq!(P * Scalar::ONE, P);
            assert_eq!(P * Scalar::from(2u8), P + P);
            assert_eq!(P * Scalar::from(3u8), P + P + P);
            assert_eq!(P * -Scalar::ONE, -P);
        }
    }

    #[test]
    fn scalar_multiplication_does_not_depend_on_the_representative() {
        let mut rng = StdRng::seed_from_u64(12);
        for P in samples(12, 6) {
            let a = random_scalar(&mut rng);
            let product = P * a;
            assert!(product.0.is_valid());
            assert_eq!(other_representative(&P) * a, product);
            assert_eq!(
                (other_representative(&P) * a).compress(),
                product.compress()
            );
        }
    }

    #[test]
    #[allow(clippy::op_ref)]
    fn scalar_multiplication_works_both_ways() {
        let P = G + G;
        let s = Scalar::from(999u64);

        let product = &P * &s;
        assert_eq!(P * s, product);
        assert_eq!(P * &s, product);
        assert_eq!(&P * s, product);
        assert_eq!(&s * &P, product);
        assert_eq!(s * P, product);
        assert_eq!(s * &P, product);
        assert_eq!(&s * P, product);

        let mut Q = P;
        Q *= s;
        assert_eq!(Q, product);
        let mut Q = P;
        Q *= &s;
        assert_eq!(Q, product);
    }

    #[test]
    #[allow(clippy::op_ref)]
    fn addition_and_subtraction_in_every_form() {
        let P = G * Scalar::from(5u8);
        let Q = G * Scalar::from(11u8);

        let sum = &P + &Q;
        assert_eq!(sum, G * Scalar::from(16u8));
        assert_eq!(P + Q, sum);
        assert_eq!(P + &Q, sum);
        assert_eq!(&P + Q, sum);
        let mut R = P;
        R += Q;
        assert_eq!(R, sum);
        let mut R = P;
        R += &Q;
        assert_eq!(R, sum);

        let difference = &Q - &P;
        assert_eq!(difference, G * Scalar::from(6u8));
        assert_eq!(Q - P, difference);
        assert_eq!(Q - &P, difference);
        assert_eq!(&Q - P, difference);
        let mut R = Q;
        R -= P;
        assert_eq!(R, difference);
        let mut R = Q;
        R -= &P;
        assert_eq!(R, difference);

        assert_eq!(-&P, G * -Scalar::from(5u8));
        assert_eq!(-P, -&P);
    }

    #[test]
    fn mul_base_multiplies_the_generator() {
        let mut rng = StdRng::seed_from_u64(13);
        assert!(DecafPoint::mul_base(&Scalar::ZERO).is_identity());
        assert_eq!(DecafPoint::mul_base(&Scalar::ONE), G);
        for _ in 0..10 {
            let a = random_scalar(&mut rng);
            assert_eq!(DecafPoint::mul_base(&a), G * a);
        }
    }

    #[test]
    fn sum_of_elements() {
        // Borrowed and owned items, checked against scalar arithmetic.
        let s1 = Scalar::from(999u64);
        let s2 = Scalar::from(333u64);
        let P1 = G * s1;
        let P2 = G * s2;

        let borrowed: DecafPoint = [P1, P2].iter().sum();
        assert_eq!(borrowed, G * (s1 + s2));
        let owned: DecafPoint = [P1, P2].into_iter().sum();
        assert_eq!(owned, borrowed);

        // A mapped iterator.
        let scalars = [s1, s2, Scalar::from(7u8)];
        let mapped: DecafPoint = scalars.iter().map(|s| G * s).sum();
        assert_eq!(mapped, G * scalars.iter().sum::<Scalar>());

        // The empty sum is the identity.
        let empty: [DecafPoint; 0] = [];
        let nothing: DecafPoint = empty.iter().sum();
        assert!(nothing.is_identity());
    }

    // -- Selection, wiping, printing ------------------------------------------

    #[test]
    fn conditional_selection() {
        let P = G;
        let Q = G + G;

        assert_eq!(DecafPoint::conditional_select(&P, &Q, Choice::from(0)), P);
        assert_eq!(DecafPoint::conditional_select(&P, &Q, Choice::from(1)), Q);

        let mut R = P;
        R.conditional_assign(&Q, Choice::from(0));
        assert_eq!(R, P);
        R.conditional_assign(&Q, Choice::from(1));
        assert_eq!(R, Q);

        let (mut A, mut B) = (P, Q);
        DecafPoint::conditional_swap(&mut A, &mut B, Choice::from(0));
        assert_eq!((A, B), (P, Q));
        DecafPoint::conditional_swap(&mut A, &mut B, Choice::from(1));
        assert_eq!((A, B), (Q, P));
    }

    #[test]
    #[cfg(feature = "zeroize")]
    fn zeroize_leaves_the_identity() {
        let mut P = G * Scalar::from(77u8);
        P.zeroize();
        assert!(P.is_identity());
        assert_eq!(P.0, EdwardsPoint::identity());

        let mut compressed = G.compress();
        compressed.zeroize();
        assert_eq!(compressed, CompressedDecaf::identity());
        assert_eq!(compressed.0, [0u8; 56]);
    }

    #[test]
    fn debug_output() {
        for p in [DecafPoint::identity(), G, G + G] {
            let expected = format!("DecafPoint({:?})", p.compress().as_bytes());
            assert_eq!(format!("{p:?}"), expected);
            assert_eq!(format!("{:?}", other_representative(&p)), expected);
            assert_eq!(
                format!("{:?}", p.compress().decompress().unwrap()),
                expected
            );
        }

        let text = format!("{:?}", CompressedDecaf::identity());
        assert!(text.starts_with("CompressedDecaf: [0, 0, "));
    }

    // -- The map to the group -------------------------------------------------

    #[test]
    fn map_gives_valid_points() {
        let mut rng = StdRng::seed_from_u64(14);
        for _ in 0..50 {
            let mut bytes = [0u8; 56];
            rng.fill_bytes(&mut bytes);
            let r = FieldElement::from_bytes(&bytes);
            let P = DecafPoint::elligator_decaf_flavor(&r);
            assert!(P.0.is_valid());

            // The map does not see the sign of its input.
            assert_eq!(DecafPoint::elligator_decaf_flavor(&-&r), P);
        }
    }

    #[test]
    fn map_of_degenerate_inputs() {
        // 0 and ±1 go to the identity with no special case in the code.
        for r in [
            FieldElement::ZERO,
            FieldElement::ONE,
            FieldElement::MINUS_ONE,
        ] {
            let P = DecafPoint::elligator_decaf_flavor(&r);
            assert!(P.0.is_valid());
            assert!(P.is_identity());
        }
    }

    #[test]
    fn from_uniform_bytes_adds_two_maps() {
        let mut rng = StdRng::seed_from_u64(15);
        for _ in 0..20 {
            let mut bytes = [0u8; 112];
            rng.fill_bytes(&mut bytes);
            let mut low = [0u8; 56];
            let mut high = [0u8; 56];
            low.copy_from_slice(&bytes[..56]);
            high.copy_from_slice(&bytes[56..]);

            let P = DecafPoint::from_uniform_bytes(&bytes);
            assert!(P.0.is_valid());
            let P1 = DecafPoint::elligator_decaf_flavor(&FieldElement::from_bytes(&low));
            let P2 = DecafPoint::elligator_decaf_flavor(&FieldElement::from_bytes(&high));
            assert_eq!(P, P1 + P2);

            // Equal halves: the sum is a doubling, through the same addition.
            let mut twice = [0u8; 112];
            twice[..56].copy_from_slice(&low);
            twice[56..].copy_from_slice(&low);
            let doubled = DecafPoint::from_uniform_bytes(&twice);
            assert!(doubled.0.is_valid());
            assert_eq!(doubled, P1 + P1);
            assert_eq!(doubled.0, P1.0.double());
        }
    }

    #[test]
    fn from_uniform_bytes_reduces_its_halves() {
        // p + 5 in both halves is the same input as 5 in both halves.
        let mut small = [0u8; 112];
        small[0] = 5;
        small[56] = 5;
        let mut large = [0xffu8; 112];
        for half in [0, 56] {
            large[half] = 0x04;
            large[half + 1..half + 28].fill(0);
            large[half + 28] = 0xff;
        }
        let mut half = [0u8; 56];
        half.copy_from_slice(&large[..56]);
        assert_eq!(
            FieldElement::from_bytes(&half),
            FieldElement::from_limbs([5, 0, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            DecafPoint::from_uniform_bytes(&large),
            DecafPoint::from_uniform_bytes(&small)
        );
    }

    #[test]
    fn random_draws_112_bytes() {
        let mut rng = StdRng::seed_from_u64(18);
        let mut reference = rng.clone();

        let P = DecafPoint::random(&mut rng);
        let mut bytes = [0u8; 112];
        reference.fill_bytes(&mut bytes);
        assert_eq!(P, DecafPoint::from_uniform_bytes(&bytes));

        // The generator has moved on by those bytes and no more.
        assert_eq!(rng.next_u64(), reference.next_u64());
    }

    #[test]
    fn random_elements_are_distinct_and_valid() {
        let mut rng = StdRng::seed_from_u64(16);
        let points: Vec<DecafPoint> = (0..20).map(|_| DecafPoint::random(&mut rng)).collect();
        for (i, P) in points.iter().enumerate() {
            assert!(P.0.is_valid());
            assert!(!P.is_identity());
            let decoded = P.compress().decompress().expect("an encoding decodes");
            assert_eq!(decoded, *P);
            for Q in &points[..i] {
                assert_ne!(P, Q);
            }
        }
    }

    #[test]
    #[cfg(feature = "digest")]
    fn hash_reads_112_bytes_of_output() {
        use digest::{ExtendableOutput, Update, XofReader};
        use sha3::{Shake128, Shake256};

        let input = b"decaf448 hash to group";

        let mut hasher = Shake256::default();
        hasher.update(input);
        let mut output = [0u8; 112];
        hasher.finalize_xof().read(&mut output);
        let expected = DecafPoint::from_uniform_bytes(&output);

        assert_eq!(DecafPoint::hash_from_bytes::<Shake256>(input), expected);

        // The same input in two pieces.
        let mut hasher = Shake256::default();
        hasher.update(&input[..9]);
        hasher.update(&input[9..]);
        assert_eq!(DecafPoint::from_hash(hasher), expected);

        // Other inputs and other functions give other elements.
        assert_ne!(
            DecafPoint::hash_from_bytes::<Shake256>(b"decaf448 hash to groups"),
            expected
        );
        assert_ne!(DecafPoint::hash_from_bytes::<Shake128>(input), expected);
    }

    // -- Serde ----------------------------------------------------------------

    #[test]
    #[cfg(feature = "serde")]
    fn serde_bincode_generator_round_trip() {
        let encoded = bincode::serialize(&G).expect("serializes");
        let enc_compressed =
            bincode::serialize(&constants::DECAF_BASEPOINT_COMPRESSED).expect("serializes");
        assert_eq!(encoded, enc_compressed);

        // The format is the 56 bytes of the encoding and nothing else.
        assert_eq!(encoded.len(), 56);
        assert_eq!(
            encoded,
            constants::DECAF_BASEPOINT_COMPRESSED.as_bytes().to_vec()
        );

        let dec_uncompressed: DecafPoint = bincode::deserialize(&encoded).expect("deserializes");
        let dec_compressed: CompressedDecaf = bincode::deserialize(&encoded).expect("deserializes");
        assert_eq!(dec_uncompressed, G);
        assert_eq!(dec_compressed, constants::DECAF_BASEPOINT_COMPRESSED);

        // The raw bytes of an encoding deserialize too.
        let raw_bytes = constants::DECAF_BASEPOINT_COMPRESSED.as_bytes();
        let bp: DecafPoint = bincode::deserialize(raw_bytes).expect("deserializes");
        assert_eq!(bp, G);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_round_trip_of_random_elements() {
        let mut rng = StdRng::seed_from_u64(17);
        for _ in 0..20 {
            let P = DecafPoint::random(&mut rng);
            let encoded = bincode::serialize(&P).expect("serializes");
            assert_eq!(encoded, P.compress().as_bytes().to_vec());
            let decoded: DecafPoint = bincode::deserialize(&encoded).expect("deserializes");
            assert_eq!(decoded, P);
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_validates_points_and_not_compressed_points() {
        // Not an encoding: 4 is even and canonical, but no element has it.
        let mut invalid = [0u8; 56];
        invalid[0] = 4;
        assert!(bincode::deserialize::<DecafPoint>(&invalid).is_err());
        let compressed: CompressedDecaf = bincode::deserialize(&invalid).expect("any 56 bytes");
        assert_eq!(compressed.0, invalid);
        assert!(compressed.decompress().is_none());

        // Too short for either.
        let valid = G.compress().to_bytes();
        assert!(bincode::deserialize::<DecafPoint>(&valid[..55]).is_err());
        assert!(bincode::deserialize::<CompressedDecaf>(&valid[..55]).is_err());
    }

    // -- Sums of products ---------------------------------------------------------------

    #[cfg(feature = "alloc")]
    /// The sum of the products of the scalars and the elements, one multiplication at a time.
    fn sum_of_products(scalars: &[Scalar], points: &[DecafPoint]) -> DecafPoint {
        assert_eq!(scalars.len(), points.len());
        scalars.iter().zip(points).map(|(s, P)| s * P).sum()
    }

    /// `count` scalars: random ones, with zero, one and ℓ − 1 among them.
    fn scalars_for_sums(rng: &mut StdRng, count: usize) -> Vec<Scalar> {
        (0..count)
            .map(|i| match i % 7 {
                2 => Scalar::ZERO,
                4 => -Scalar::ONE,
                5 => Scalar::from(i as u64),
                _ => random_scalar(rng),
            })
            .collect()
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn multiscalar_mul_matches_the_sum_of_products() {
        let mut rng = StdRng::seed_from_u64(0xdc00);
        for size in [0, 1, 2, 3, 4, 8, 33, 100] {
            let scalars = scalars_for_sums(&mut rng, size);
            let points = samples(0xdc01 + size as u64, size);
            let points = &points[..size];
            let expected = sum_of_products(&scalars, points);

            assert_eq!(DecafPoint::multiscalar_mul(&scalars, points), expected);
            assert_eq!(
                DecafPoint::vartime_multiscalar_mul(&scalars, points),
                expected
            );
            assert_eq!(
                DecafPoint::optional_multiscalar_mul(&scalars, points.iter().map(|P| Some(*P))),
                Some(expected)
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn multiscalar_mul_of_hundreds_of_products() {
        // Sizes on both sides of the switch from Straus's method to Pippenger's.
        let mut rng = StdRng::seed_from_u64(0xdc02);
        let all_scalars = scalars_for_sums(&mut rng, 520);
        let all_points = samples(0xdc03, 520);
        for size in [349, 350, 351, 520] {
            let (scalars, points) = (&all_scalars[..size], &all_points[..size]);
            let expected = sum_of_products(scalars, points);

            assert_eq!(
                DecafPoint::vartime_multiscalar_mul(scalars, points),
                expected,
                "size {}",
                size
            );
            assert_eq!(
                DecafPoint::multiscalar_mul(scalars, points),
                expected,
                "size {}",
                size
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn multiscalar_mul_does_not_depend_on_the_representatives() {
        let mut rng = StdRng::seed_from_u64(0xdc04);
        let scalars = scalars_for_sums(&mut rng, 9);
        let points = samples(0xdc05, 9);
        let others: Vec<DecafPoint> = points.iter().map(other_representative).collect();

        let sum = DecafPoint::multiscalar_mul(&scalars, &points[..9]);
        assert_eq!(DecafPoint::multiscalar_mul(&scalars, &others[..9]), sum);
        assert_eq!(
            DecafPoint::vartime_multiscalar_mul(&scalars, &others[..9]),
            sum
        );
        assert_eq!(
            DecafPoint::multiscalar_mul(&scalars, &others[..9]).compress(),
            sum.compress()
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn optional_multiscalar_mul_decodes_as_it_goes() {
        let mut rng = StdRng::seed_from_u64(0xdc06);
        let scalars = scalars_for_sums(&mut rng, 6);
        let points = samples(0xdc07, 6);
        let mut encodings: Vec<CompressedDecaf> =
            points[..6].iter().map(|P| P.compress()).collect();

        let sum = DecafPoint::optional_multiscalar_mul(
            &scalars,
            encodings.iter().map(|encoding| encoding.decompress()),
        );
        assert_eq!(sum, Some(sum_of_products(&scalars, &points[..6])));

        // A string that is not an encoding, in any position, spoils the sum.
        for bad in 0..6 {
            let good = encodings[bad];
            encodings[bad] = CompressedDecaf([0xff; 56]);
            let sum = DecafPoint::optional_multiscalar_mul(
                &scalars,
                encodings.iter().map(|encoding| encoding.decompress()),
            );
            assert_eq!(sum, None, "position {}", bad);
            encodings[bad] = good;
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each point")]
    fn multiscalar_mul_panics_on_mismatched_lengths() {
        let _ = DecafPoint::multiscalar_mul([Scalar::ONE, Scalar::ONE], [G]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each point")]
    fn vartime_multiscalar_mul_panics_on_mismatched_lengths() {
        let _ = DecafPoint::vartime_multiscalar_mul([Scalar::ONE], [G, G]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn precomputation_with_static_dynamic_and_mixed_points() {
        let mut rng = StdRng::seed_from_u64(0xdc08);
        let points = samples(0xdc09, 14);
        let (static_points, dynamic_points) = points[..14].split_at(8);
        let precomputation = VartimeDecafPrecomputation::new(static_points);
        let nothing = VartimeDecafPrecomputation::new([G; 0]);

        for _ in 0..3 {
            let static_scalars = scalars_for_sums(&mut rng, 8);
            let dynamic_scalars = scalars_for_sums(&mut rng, 6);
            let static_sum = sum_of_products(&static_scalars, static_points);
            let dynamic_sum = sum_of_products(&dynamic_scalars, dynamic_points);

            // Static points only.
            assert_eq!(
                precomputation.vartime_multiscalar_mul(&static_scalars),
                static_sum
            );
            // Dynamic points only.
            assert_eq!(
                nothing.vartime_mixed_multiscalar_mul(
                    [Scalar::ONE; 0],
                    &dynamic_scalars,
                    dynamic_points
                ),
                dynamic_sum
            );
            // Both.
            assert_eq!(
                precomputation.vartime_mixed_multiscalar_mul(
                    &static_scalars,
                    &dynamic_scalars,
                    dynamic_points
                ),
                static_sum + dynamic_sum
            );
            assert_eq!(
                precomputation.optional_mixed_multiscalar_mul(
                    &static_scalars,
                    &dynamic_scalars,
                    dynamic_points.iter().map(|P| Some(*P))
                ),
                Some(static_sum + dynamic_sum)
            );
            // The same sum without the precomputation.
            assert_eq!(
                DecafPoint::vartime_multiscalar_mul(
                    static_scalars.iter().chain(dynamic_scalars.iter()),
                    static_points.iter().chain(dynamic_points.iter())
                ),
                static_sum + dynamic_sum
            );
        }

        // Nothing at all.
        assert!(nothing
            .vartime_multiscalar_mul([Scalar::ONE; 0])
            .is_identity());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn precomputation_with_a_missing_dynamic_point() {
        let precomputation = VartimeDecafPrecomputation::new([G]);
        let sum = precomputation.optional_mixed_multiscalar_mul(
            [Scalar::ONE],
            [Scalar::ONE, Scalar::ONE],
            [Some(G), None],
        );
        assert_eq!(sum, None);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each static point")]
    fn precomputation_panics_on_a_missing_static_scalar() {
        let precomputation = VartimeDecafPrecomputation::new([G, G + G]);
        let _ = precomputation.vartime_multiscalar_mul([Scalar::ONE]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "one scalar is needed for each dynamic point")]
    fn precomputation_panics_on_a_missing_dynamic_scalar() {
        let precomputation = VartimeDecafPrecomputation::new([G]);
        let _ = precomputation.vartime_mixed_multiscalar_mul([Scalar::ONE], [Scalar::ONE], [G, G]);
    }

    #[test]
    fn vartime_double_scalar_mul_basepoint_matches_the_two_products() {
        let mut rng = StdRng::seed_from_u64(0xdc0a);
        for A in samples(0xdc0b, 10) {
            let scalars = scalars_for_sums(&mut rng, 8);
            for pair in scalars.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                let expected = a * A + b * G;
                assert_eq!(
                    DecafPoint::vartime_double_scalar_mul_basepoint(&a, &A, &b),
                    expected
                );
                // The other representative of A gives the same element.
                assert_eq!(
                    DecafPoint::vartime_double_scalar_mul_basepoint(
                        &a,
                        &other_representative(&A),
                        &b
                    ),
                    expected
                );
            }
        }
    }

    // -- Basepoint tables -----------------------------------------------------------------

    #[cfg(feature = "precomputed-tables")]
    #[test]
    fn basepoint_table_of_the_generator() {
        let mut rng = StdRng::seed_from_u64(0xdc0c);
        let table = DecafBasepointTable::create(&G);
        assert_eq!(table.basepoint(), G);

        let mut scalars = scalars_for_sums(&mut rng, 30);
        scalars.extend([Scalar::ONE, Scalar::from(16u8), -Scalar::from(8u8)]);
        for s in scalars {
            let expected = G * s;
            assert_eq!(table.mul_base(&s), expected);
            assert_eq!(&table * &s, expected);
            assert_eq!(&s * &table, expected);
            assert_eq!(constants::DECAF_BASEPOINT_TABLE * &s, expected);
            assert_eq!(&s * constants::DECAF_BASEPOINT_TABLE, expected);
            assert_eq!(DecafPoint::mul_base(&s), expected);
            // What goes over the wire is the same too.
            assert_eq!(table.mul_base(&s).compress(), expected.compress());
        }
    }

    #[cfg(feature = "precomputed-tables")]
    #[test]
    fn basepoint_tables_of_other_elements() {
        let mut rng = StdRng::seed_from_u64(0xdc0d);
        for P in samples(0xdc0e, 4) {
            let table = DecafBasepointTable::create(&P);
            assert_eq!(table.basepoint(), P);
            assert!(table.basepoint().0.is_valid());

            // Either representative gives a table of the same element.
            let other = DecafBasepointTable::create(&other_representative(&P));
            assert_eq!(other.basepoint(), P);

            for s in scalars_for_sums(&mut rng, 8) {
                assert_eq!(&table * &s, P * s);
                assert_eq!(&other * &s, P * s);
            }
        }
    }

    #[cfg(feature = "precomputed-tables")]
    #[test]
    fn basepoint_table_clone_and_debug() {
        let table = DecafBasepointTable::create(&G);
        let copy = table.clone();
        let s = Scalar::from(448u16);
        assert_eq!(&copy * &s, &table * &s);
        let expected = format!("DecafBasepointTable({G:?})");
        assert_eq!(format!("{table:?}"), expected);
        let other = DecafBasepointTable::create(&other_representative(&G));
        assert_eq!(format!("{other:?}"), expected);
    }
}
