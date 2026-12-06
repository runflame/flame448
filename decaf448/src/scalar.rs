// This port is based on work by isis agora lovecruft, Henry de Valence, and Brian Smith
// in curve25519-dalek (src/scalar.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// Portions Copyright 2017 Brian Smith
// See LICENSE-curve25519-dalek for the upstream license.

//! Scalars: integers modulo the order of the decaf448 group.
//!
//! The decaf448 group has the prime order
//!
//! ```text
//! ℓ = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885
//! ```
//!
//! which is also the order of the prime-order subgroup of edwards448.  A
//! [`Scalar`] is an element of the field of integers modulo ℓ.  Scalars are
//! what group elements are multiplied by, which makes them the type of
//! secret keys, blinding factors, challenges and responses.
//!
//! # Representation
//!
//! A `Scalar` holds the canonical encoding of its value: the 56 bytes of the
//! little-endian representative in [0, ℓ).  No other bytes can be put into
//! one.  Two scalars are equal exactly when their bytes are, encoding a
//! scalar costs nothing, and decoding one is a range check.
//!
//! In particular there is no counterpart of `Scalar::from_bits`, the legacy
//! constructor of `curve25519-dalek` that stores its argument unreduced.
//! Code ported from there reduces with [`Scalar::from_bytes_mod_order`] or
//! checks with [`Scalar::from_canonical_bytes`].
//!
//! # Creating scalars
//!
//! * From an integer: `Scalar::from` takes `u8`, `u16`, `u32`, `u64` and
//!   `u128`.
//! * From an encoding: [`Scalar::from_canonical_bytes`] accepts the 56-byte
//!   encodings of the integers below ℓ and rejects every other input.  This
//!   is the function for bytes that come from outside.
//! * From 56 arbitrary bytes: [`Scalar::from_bytes_mod_order`] reads an
//!   integer below 2^448 and reduces it.
//! * From 112 uniformly random bytes: [`Scalar::from_bytes_mod_order_wide`]
//!   reads an integer below 2^896 and reduces it, giving a scalar within
//!   negligible statistical distance of uniform.  Challenges derived from a transcript or a hash
//!   are made this way.
//! * From a random number generator: `Scalar::random`, with the `rand_core`
//!   feature.
//! * From an extendable-output hash function: `Scalar::hash_from_bytes` and
//!   `Scalar::from_hash`, with the `digest` feature.
//!
//! ```
//! use decaf448::Scalar;
//!
//! // Integers convert directly, and arithmetic wraps modulo ℓ.
//! let six = Scalar::from(6u64);
//! let seven = Scalar::from(7u64);
//! assert_eq!(six * seven, Scalar::from(42u64));
//! assert_eq!(six - seven, -Scalar::ONE);
//!
//! // -1 is ℓ - 1: the largest scalar, with the last canonical encoding.
//! let largest: [u8; 56] = (-Scalar::ONE).to_bytes();
//! assert!(bool::from(Scalar::from_canonical_bytes(largest).is_some()));
//!
//! // One more is ℓ itself.  As an encoding it is rejected; reduced, it is 0.
//! let mut order = largest;
//! order[0] += 1;
//! assert!(bool::from(Scalar::from_canonical_bytes(order).is_none()));
//! assert_eq!(Scalar::from_bytes_mod_order(order), Scalar::ZERO);
//! ```
//!
//! # Timing
//!
//! Arithmetic, negation, inversion, comparison, selection, encoding and
//! decoding take time that does not depend on the scalars involved.  `==`
//! is the constant-time comparison of [`ConstantTimeEq`] converted to a
//! `bool`.  The exceptions are the crate-internal recodings that scalar
//! multiplication with public scalars uses, which say so.

use core::borrow::Borrow;
use core::fmt::Debug;
use core::iter::{Product, Sum};
use core::ops::Index;
use core::ops::Neg;
use core::ops::{Add, AddAssign};
use core::ops::{Mul, MulAssign};
use core::ops::{Sub, SubAssign};

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(any(test, feature = "rand_core"))]
use rand_core::CryptoRngCore;

#[cfg(feature = "digest")]
use digest::{ExtendableOutput, Update};

use subtle::Choice;
use subtle::ConditionallySelectable;
use subtle::ConstantTimeEq;
use subtle::CtOption;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::backend;
use crate::backend::serial::u64::constants;

/// The limb representation of a scalar, in which the arithmetic is done.
///
/// An alias, so that this module does not name the limb size of the backend.
type UnpackedScalar = backend::serial::u64::scalar::Scalar56;

/// An integer modulo the group order ℓ.
///
/// See the [module documentation](self) for the ways to make one.
#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Copy, Clone, Hash)]
pub struct Scalar {
    /// The canonical encoding of the scalar: the little-endian bytes of its
    /// representative in [0, ℓ).
    ///
    /// # Invariant
    ///
    /// The integer that `bytes` encodes is below ℓ.  As ℓ < 2^446, the two
    /// most significant bits of `bytes[55]` are zero.
    ///
    /// Every constructor establishes the invariant and every operation
    /// preserves it.  The arithmetic depends on it for correct results, and
    /// the digit recodings used by scalar multiplication
    /// ([`Self::non_adjacent_form`], [`Self::as_radix_16`],
    /// [`Self::as_radix_2w`]) depend on it for the sizes of their outputs.
    /// Code inside the crate that writes this field directly must keep it.
    pub(crate) bytes: [u8; 56],
}

impl Scalar {
    /// The scalar 0.
    pub const ZERO: Self = Self { bytes: [0u8; 56] };

    /// The scalar 1.
    pub const ONE: Self = Self {
        bytes: {
            let mut bytes = [0u8; 56];
            bytes[0] = 1;
            bytes
        },
    };

    /// Reduces a 448-bit little-endian integer modulo the group order ℓ.
    ///
    /// Every input is accepted.  An input that is uniformly distributed
    /// does *not* give a uniformly distributed scalar, because 2^448 is only
    /// about four times ℓ; use [`Scalar::from_bytes_mod_order_wide`] for
    /// that.
    pub fn from_bytes_mod_order(bytes: [u8; 56]) -> Scalar {
        let s = Scalar::reduce(&bytes);
        debug_assert!(s.bytes[55] >> 6 == 0);
        s
    }

    /// Reduces an 896-bit little-endian integer modulo the group order ℓ.
    ///
    /// The input is twice as long as the order, so if it is uniformly
    /// distributed the scalar is too, up to a bias below 2^-448.
    ///
    /// RFC 9496 describes the same reduction for a 64-byte input.  Such an
    /// input gives the same scalar here once it is padded with 48 zero
    /// bytes at the end.
    pub fn from_bytes_mod_order_wide(input: &[u8; 112]) -> Scalar {
        UnpackedScalar::from_bytes_wide(input).pack()
    }

    /// Decodes a scalar, accepting only its canonical encoding.
    ///
    /// # Return
    ///
    /// - `Some(s)`, if `bytes` is the little-endian encoding of an integer
    ///   below ℓ, where `s` is the scalar with that value;
    /// - `None` otherwise.
    ///
    /// The decision is returned as a [`CtOption`], so that it can be acted
    /// on without branching.
    pub fn from_canonical_bytes(bytes: [u8; 56]) -> CtOption<Scalar> {
        // The canonical encodings are the fixed points of the reduction.
        // The option carries the reduced scalar rather than the input, so
        // that a rejected input does not put a non-canonical value into a
        // `Scalar`, not even one that is out of reach.
        let reduced = Scalar::reduce(&bytes);
        let is_canonical = bytes.ct_eq(&reduced.bytes);
        CtOption::new(reduced, is_canonical)
    }

    /// Reduces an integer below 2^448: the one place where bytes that are
    /// not canonical are turned into a `Scalar`.
    #[allow(non_snake_case)]
    fn reduce(bytes: &[u8; 56]) -> Scalar {
        // x * (R mod l) / R = x (mod l).  The first factor is limb-bounded
        // and the second reduced, as `montgomery_reduce` requires.
        let x = UnpackedScalar::from_bytes(bytes);
        let xR = UnpackedScalar::mul_internal(&x, &constants::R);
        UnpackedScalar::montgomery_reduce(&xR).pack()
    }

    /// Draws a scalar within negligible statistical distance of uniform.
    ///
    /// The generator must be cryptographically secure, which is what the
    /// `CryptoRngCore` bound (`CryptoRng` + `RngCore`) asks for.  It
    /// supplies 112 bytes, which are reduced modulo ℓ.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::Scalar;
    /// use rand_core::OsRng;
    ///
    /// let mut csprng = OsRng;
    /// let a: Scalar = Scalar::random(&mut csprng);
    /// # let _ = a;
    /// ```
    #[cfg(any(test, feature = "rand_core"))]
    pub fn random<R: CryptoRngCore + ?Sized>(rng: &mut R) -> Self {
        let mut scalar_bytes = [0u8; 112];
        rng.fill_bytes(&mut scalar_bytes);
        Scalar::from_bytes_mod_order_wide(&scalar_bytes)
    }

    /// Derives a scalar from a byte string by hashing it.
    ///
    /// The type parameter `D` is an extendable-output function from the
    /// `digest` crate, such as `Shake256`.  The input is absorbed and the
    /// scalar is made by [`Scalar::from_hash`].
    ///
    /// Distinct uses of the same hash function need distinct domain
    /// separation; that is the business of the caller.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::Scalar;
    /// use sha3::Shake256;
    ///
    /// let s = Scalar::hash_from_bytes::<Shake256>(b"an example input");
    /// # let _ = s;
    /// ```
    #[cfg(feature = "digest")]
    pub fn hash_from_bytes<D>(input: &[u8]) -> Scalar
    where
        D: Default + Update + ExtendableOutput,
    {
        let mut hash = D::default();
        hash.update(input);
        Scalar::from_hash(hash)
    }

    /// Makes a scalar from the output of an extendable-output function that
    /// has absorbed its input: the first 112 bytes of the output are read as
    /// a little-endian integer and reduced modulo ℓ.
    ///
    /// Use this instead of [`Scalar::hash_from_bytes`] when the input comes
    /// in pieces.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::digest::Update;
    /// use decaf448::Scalar;
    /// use sha3::Shake256;
    ///
    /// let mut hasher = Shake256::default();
    /// hasher.update(b"an example ");
    /// hasher.update(b"input");
    /// let s = Scalar::from_hash(hasher);
    ///
    /// assert_eq!(s, Scalar::hash_from_bytes::<Shake256>(b"an example input"));
    /// ```
    #[cfg(feature = "digest")]
    pub fn from_hash<D>(hash: D) -> Scalar
    where
        D: ExtendableOutput,
    {
        let mut output = [0u8; 112];
        hash.finalize_xof_into(&mut output);
        Scalar::from_bytes_mod_order_wide(&output)
    }

    /// Returns the canonical encoding of this scalar: 56 little-endian
    /// bytes.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::Scalar;
    ///
    /// let bytes = Scalar::from(0x0201u16).to_bytes();
    ///
    /// assert_eq!(bytes[..3], [1, 2, 0]);
    /// ```
    pub const fn to_bytes(&self) -> [u8; 56] {
        self.bytes
    }

    /// Borrows the canonical encoding of this scalar: 56 little-endian
    /// bytes.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::Scalar;
    ///
    /// assert_eq!(Scalar::ZERO.as_bytes(), &[0u8; 56]);
    /// ```
    pub const fn as_bytes(&self) -> &[u8; 56] {
        &self.bytes
    }

    /// Computes the multiplicative inverse of a nonzero scalar.
    ///
    /// # Zero
    ///
    /// Zero has no inverse.  This function does not panic or fail on it: it
    /// raises its input to the power ℓ − 2, in constant time, and that maps
    /// zero to zero.  A caller that cannot rule zero out must test for it,
    /// before or after the call.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::Scalar;
    ///
    /// let x = Scalar::from(1_000_003u64);
    /// let inv_x = x.invert();
    ///
    /// assert_eq!(x * inv_x, Scalar::ONE);
    /// assert_eq!(Scalar::ZERO.invert(), Scalar::ZERO);
    /// ```
    pub fn invert(&self) -> Scalar {
        self.unpack().invert().pack()
    }

    /// Inverts all the scalars of a slice in place, at the price of a single
    /// inversion and a few multiplications per scalar.
    ///
    /// # Return
    ///
    /// Each element of `inputs` is replaced by its inverse.  The product of
    /// all the inverses is returned; for an empty slice that is one.
    ///
    /// # Zero
    ///
    /// All the inputs **MUST** be nonzero.  The inversion is applied to
    /// their product, so a single zero spoils the whole batch:
    ///
    /// * with debug assertions enabled, the function panics and leaves
    ///   `inputs` as it found them;
    /// * with debug assertions disabled, it sets *every* element of
    ///   `inputs` to zero and returns zero.
    ///
    /// Use [`Scalar::invert`] on each scalar if zeros cannot be ruled out.
    ///
    /// # Example
    ///
    /// ```
    /// use decaf448::Scalar;
    ///
    /// let mut scalars = [Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64)];
    /// let all_inverted = Scalar::batch_invert(&mut scalars);
    ///
    /// assert_eq!(scalars[0], Scalar::from(2u64).invert());
    /// assert_eq!(scalars[1], Scalar::from(3u64).invert());
    /// assert_eq!(scalars[2], Scalar::from(5u64).invert());
    /// assert_eq!(all_inverted, Scalar::from(30u64).invert());
    /// ```
    // Dalek’s optimized batch inversion is based on work by Sean Bowe and Daira Hopwood.
    #[cfg(feature = "alloc")]
    pub fn batch_invert(inputs: &mut [Scalar]) -> Scalar {
        // Montgomery's trick.  With p_i = x_0 * ... * x_(i-1), the inverse
        // of x_i is p_i / p_(i+1), so one inversion of the full product p_n
        // yields every inverse by walking back down the prefix products.
        //
        // In the code below a capital letter marks Montgomery form, X = x * R.
        // A Montgomery product of two such values is again in Montgomery
        // form, and a Montgomery product of a plain value with one in
        // Montgomery form is plain.

        // Check before modifying the slice. Scan the entire batch even on error.
        debug_assert!(
            bool::from(
                inputs
                    .iter()
                    .fold(Choice::from(1), |ok, x| ok & !x.ct_eq(&Scalar::ZERO))
            ),
            "batch inversion requires nonzero scalars"
        );

        // Keep P_i in scratch and X_i in the caller's slot, as in Dalek.
        let mut scratch = Vec::with_capacity(inputs.len());
        let mut acc = constants::R; // P_0, the number 1
        for input in inputs.iter_mut() {
            scratch.push(acc);
            let x = input.unpack().as_montgomery();
            *input = x.pack();
            acc = UnpackedScalar::montgomery_mul(&acc, &x);
        }

        // 1 / p_n, as a plain value.
        let mut acc = acc.montgomery_invert().from_montgomery();
        let ret = acc.pack();

        // Second pass, from the last input down: acc is 1 / p_(i+1).
        for (input, prefix) in inputs.iter_mut().zip(scratch.iter()).rev() {
            let next = UnpackedScalar::montgomery_mul(&acc, &input.unpack());
            *input = UnpackedScalar::montgomery_mul(&acc, prefix).pack(); // p_i / p_(i+1)
            acc = next; // x_i / p_(i+1) = 1 / p_i
        }

        // The scratch space holds products of possibly secret scalars.
        #[cfg(feature = "zeroize")]
        scratch.zeroize();

        ret
    }

    /// Returns the bits of the encoding of this scalar, least significant
    /// first.
    ///
    /// All 448 bits are produced; the top two are always zero.
    #[cfg(test)] // the reference multiplication of the tests reads the scalar bit by bit
    pub(crate) fn bits_le(&self) -> impl DoubleEndedIterator<Item = bool> + '_ {
        (0..448).map(|i| (self.bytes[i / 8] >> (i % 8)) & 1 == 1)
    }

    /// Returns the scalar as seven little-endian 64-bit words and an eighth
    /// word of zeros, the layout that [`window`] reads.
    fn to_u64_words(self) -> [u64; 8] {
        let mut words = [0u64; 8];
        for (word, eight_bytes) in words.iter_mut().zip(self.bytes.chunks_exact(8)) {
            let mut le = [0u8; 8];
            le.copy_from_slice(eight_bytes);
            *word = u64::from_le_bytes(le);
        }
        words
    }

    /// Recodes this scalar in non-adjacent form (NAF) of width `w`, for
    /// 2 ≤ `w` ≤ 8.
    ///
    /// The result is a sequence of signed digits n_i with
    ///
    /// ```text
    /// scalar = n_0 + n_1 * 2 + n_2 * 2^2 + ... + n_446 * 2^446
    /// ```
    ///
    /// in which every nonzero digit is odd and smaller than 2^(w-1) in
    /// absolute value, and any `w` consecutive digits include at most one
    /// that is not zero.  A scalar multiplication that follows the digits
    /// needs a table of the odd multiples of the point below 2^(w-1) only,
    /// and on average does one addition per `w + 1` doublings.
    ///
    /// The recoding branches on the scalar.  It is meant for public scalars
    /// in variable-time code.
    ///
    /// # Algorithm
    ///
    /// The scalar is scanned from its least significant bit.  At each
    /// position the `w` bits starting there, plus a carry of 0 or 1, form a
    /// number u.
    ///
    /// * If u is even, the digit at this position is 0 and the scan moves on
    ///   by one bit.  The carry is left alone: with no carry the bit just
    ///   passed was 0, and with a carry it was 1, so that bit and the carry
    ///   add up to a new carry.
    /// * If u is odd, the digit is the residue of u modulo 2^w that lies
    ///   between −2^(w-1) and 2^(w-1): u itself if it is small enough and
    ///   u − 2^w otherwise, in which case the 2^w that was taken away is
    ///   carried into the next window.  The digit accounts for all `w` bits,
    ///   so the scan moves on by `w` positions, and the `w − 1` digits it
    ///   skips are the zeros that the form promises.
    ///
    /// # Length
    ///
    /// 447 digits, one more than ℓ has bits, are always enough.  A scalar
    /// is below 2^446, so a window that reaches up to bit 446 or beyond has
    /// its top bit clear.  Its value is at most 2^(w-1) − 1, or 2^(w-1) with
    /// a carry, and that is an even number: such a window never produces a
    /// negative digit.  Negative digits, which are the only source of a
    /// carry, therefore occur at positions up to 446 − `w`, and a carry
    /// never enters a window above position 446.  At position 446 the
    /// window holds nothing but the carry, and gives the digit 0 or 1.
    pub(crate) fn non_adjacent_form(&self, w: usize) -> [i8; 447] {
        // Below 2 there is no such form, and above 8 a digit outgrows an i8.
        debug_assert!((2..=8).contains(&w));
        debug_assert!(self.bytes[55] >> 6 == 0);

        let words = self.to_u64_words();
        let half = 1u64 << (w - 1);

        let mut naf = [0i8; 447];
        let mut pos = 0;
        let mut carry = 0u64;
        while pos < 447 {
            let u = carry + window(&words, pos, w);
            if u & 1 == 0 {
                pos += 1;
            } else {
                // u is odd and at most 2^w - 1, so u / 2^(w-1) is 0 or 1.
                carry = u / half;
                naf[pos] = (u as i64 - ((carry << w) as i64)) as i8;
                pos += w;
            }
        }
        debug_assert!(carry == 0);

        naf
    }

    /// Writes this scalar in radix 16 with signed digits: computes a_i with
    ///
    /// ```text
    /// scalar = a_0 + a_1 * 16 + a_2 * 16^2 + ... + a_111 * 16^111
    /// ```
    ///
    /// and −8 ≤ a_i < 8 for every i.  The top digit a_111 is between 0 and 4.
    ///
    /// This is [`Self::as_radix_2w`] for `w = 4`, the recoding that the
    /// constant-time scalar multiplications use.
    pub(crate) fn as_radix_16(&self) -> [i8; 112] {
        self.as_radix_2w(4)
    }

    /// Returns the number of digits that [`Self::as_radix_2w`] produces for
    /// the width `w`, which is ⌈448 / w⌉: the entries of its result from
    /// this index on are zero.
    pub(crate) fn to_radix_2w_size_hint(w: usize) -> usize {
        debug_assert!((4..=8).contains(&w));

        448_usize.div_ceil(w)
    }

    /// Writes this scalar in radix 2^w with signed digits, for 4 ≤ `w` ≤ 8:
    /// computes a_i with
    ///
    /// ```text
    /// scalar = a_0 + a_1 * 2^w + a_2 * 2^(2w) + ... + a_(n-1) * 2^(w(n-1))
    /// ```
    ///
    /// and −2^(w-1) ≤ a_i < 2^(w-1) for every i, where n = ⌈448 / w⌉ is the
    /// value of [`Self::to_radix_2w_size_hint`].  The digits are returned in
    /// an array sized for the smallest width; its entries from n on are
    /// zero.
    ///
    /// The recoding takes the same steps for every scalar, and is used by
    /// constant-time and variable-time code alike: with tables of the
    /// multiples of a point up to 2^(w-1), by the fixed-base and
    /// variable-base multiplications and by Pippenger's algorithm.
    ///
    /// # The top digit
    ///
    /// The digits come from the `w`-bit windows of the scalar, each
    /// recentred by moving 2^w to the next window when it is 2^(w-1) or
    /// more.  The top window cannot overflow in this way.  The n windows
    /// cover at least 448 bits, so the top one includes bits 446 and 447,
    /// which are zero in every scalar.  Its value is below 2^(w-2), and at
    /// most 2^(w-2) with a carry from the window below.  Hence
    /// 0 ≤ a_(n-1) ≤ 2^(w-2): the top digit is in range, it is never
    /// negative, and nothing is carried out of it.
    pub(crate) fn as_radix_2w(&self, w: usize) -> [i8; 112] {
        debug_assert!((4..=8).contains(&w));
        debug_assert!(self.bytes[55] >> 6 == 0);

        let words = self.to_u64_words();
        let half = 1u64 << (w - 1);

        let mut digits = [0i8; 112];
        let mut carry = 0u64;
        let digits_count = Scalar::to_radix_2w_size_hint(w);
        for (i, digit) in digits.iter_mut().take(digits_count).enumerate() {
            // The window and the carry: a coefficient in [0, 2^w].
            let coefficient = carry + window(&words, i * w, w);

            // From 2^(w-1) on, the coefficient gives up 2^w to the next
            // window, which leaves a digit in [-2^(w-1), 2^(w-1)).
            carry = (coefficient + half) >> w;
            *digit = (coefficient as i64 - ((carry << w) as i64)) as i8;
        }
        debug_assert!(carry == 0);

        digits
    }

    /// Splits the encoding into limbs, the form that arithmetic is done in.
    pub(crate) fn unpack(&self) -> UnpackedScalar {
        UnpackedScalar::from_bytes(&self.bytes)
    }
}

/// Reads the `w` bits that start at bit `pos` of `words`, for `w` ≤ 8 and
/// `pos` < 448.
///
/// The window may run past bit 447: `words` is a scalar followed by a word
/// of zeros (see [`Scalar::to_u64_words`]), and the bits beyond the scalar
/// read as zero.  Which words are read depends on `pos` and `w` only.
#[inline]
fn window(words: &[u64; 8], pos: usize, w: usize) -> u64 {
    let word = pos / 64;
    let shift = pos % 64;

    let mut bits = words[word] >> shift;
    if shift + w > 64 {
        // The window continues in the next word, which exists because
        // pos < 448 puts `word` at 6 or below.
        bits |= words[word + 1] << (64 - shift);
    }
    bits & ((1u64 << w) - 1)
}

impl Debug for Scalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Scalar{{\n\tbytes: {:?},\n}}", &self.bytes)
    }
}

impl Eq for Scalar {}
impl PartialEq for Scalar {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl ConstantTimeEq for Scalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        // Canonical encodings are equal exactly when the scalars are.
        self.bytes.ct_eq(&other.bytes)
    }
}

impl ConditionallySelectable for Scalar {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut bytes = [0u8; 56];
        for (byte, (a_byte, b_byte)) in bytes.iter_mut().zip(a.bytes.iter().zip(b.bytes.iter())) {
            *byte = u8::conditional_select(a_byte, b_byte, choice);
        }
        Scalar { bytes }
    }
}

impl Index<usize> for Scalar {
    type Output = u8;

    /// Reads one byte of the canonical encoding.
    ///
    /// There is no `IndexMut`: writing a byte could break the invariant of
    /// the type.
    fn index(&self, index: usize) -> &u8 {
        &self.bytes[index]
    }
}

impl Add<&Scalar> for &Scalar {
    type Output = Scalar;
    fn add(self, rhs: &Scalar) -> Scalar {
        // Scalars are reduced, which is what the unpacked arithmetic needs.
        UnpackedScalar::add(&self.unpack(), &rhs.unpack()).pack()
    }
}

define_add_variants!(LHS = Scalar, RHS = Scalar, Output = Scalar);

impl AddAssign<&Scalar> for Scalar {
    fn add_assign(&mut self, rhs: &Scalar) {
        *self = *self + rhs;
    }
}

define_add_assign_variants!(LHS = Scalar, RHS = Scalar);

impl Sub<&Scalar> for &Scalar {
    type Output = Scalar;
    fn sub(self, rhs: &Scalar) -> Scalar {
        UnpackedScalar::sub(&self.unpack(), &rhs.unpack()).pack()
    }
}

define_sub_variants!(LHS = Scalar, RHS = Scalar, Output = Scalar);

impl SubAssign<&Scalar> for Scalar {
    fn sub_assign(&mut self, rhs: &Scalar) {
        *self = *self - rhs;
    }
}

define_sub_assign_variants!(LHS = Scalar, RHS = Scalar);

impl Mul<&Scalar> for &Scalar {
    type Output = Scalar;
    fn mul(self, rhs: &Scalar) -> Scalar {
        UnpackedScalar::mul(&self.unpack(), &rhs.unpack()).pack()
    }
}

define_mul_variants!(LHS = Scalar, RHS = Scalar, Output = Scalar);

impl MulAssign<&Scalar> for Scalar {
    fn mul_assign(&mut self, rhs: &Scalar) {
        *self = *self * rhs;
    }
}

define_mul_assign_variants!(LHS = Scalar, RHS = Scalar);

impl Neg for &Scalar {
    type Output = Scalar;
    fn neg(self) -> Scalar {
        // 0 - x, which is l - x for a nonzero x.
        UnpackedScalar::sub(&UnpackedScalar::ZERO, &self.unpack()).pack()
    }
}

impl Neg for Scalar {
    type Output = Scalar;
    fn neg(self) -> Scalar {
        -&self
    }
}

impl<T> Sum<T> for Scalar
where
    T: Borrow<Scalar>,
{
    fn sum<I>(iter: I) -> Self
    where
        I: Iterator<Item = T>,
    {
        iter.fold(Scalar::ZERO, |acc, item| acc + item.borrow())
    }
}

impl<T> Product<T> for Scalar
where
    T: Borrow<Scalar>,
{
    fn product<I>(iter: I) -> Self
    where
        I: Iterator<Item = T>,
    {
        iter.fold(Scalar::ONE, |acc, item| acc * item.borrow())
    }
}

impl Default for Scalar {
    fn default() -> Scalar {
        Scalar::ZERO
    }
}

/// Implements `From` for unsigned integer types, all of which are far below
/// the group order: their little-endian bytes are the low bytes of the
/// canonical encoding.
macro_rules! impl_from_unsigned {
    ($($uint:ty),+) => {
        $(
            impl From<$uint> for Scalar {
                fn from(x: $uint) -> Scalar {
                    let mut bytes = [0u8; 56];
                    let x_bytes = x.to_le_bytes();
                    bytes[..x_bytes.len()].copy_from_slice(&x_bytes);
                    Scalar { bytes }
                }
            }
        )+
    };
}

impl_from_unsigned!(u8, u16, u32, u64, u128);

#[cfg(feature = "zeroize")]
impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

/// A scalar is serialized as a tuple of the 56 bytes of its canonical
/// encoding, which compact formats write as those 56 bytes and nothing else.
#[cfg(feature = "serde")]
impl serde::Serialize for Scalar {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeTuple;

        let mut tuple = serializer.serialize_tuple(56)?;
        for byte in self.bytes.iter() {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }
}

/// Deserialization accepts canonical encodings only, like
/// [`Scalar::from_canonical_bytes`].
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Scalar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct CanonicalBytes;

        impl<'de> serde::de::Visitor<'de> for CanonicalBytes {
            type Value = Scalar;

            fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str(
                    "56 bytes: the little-endian encoding of an integer below the group order ℓ",
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Scalar, A::Error>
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
                Option::from(Scalar::from_canonical_bytes(bytes))
                    .ok_or_else(|| A::Error::custom("the scalar encoding is not canonical"))
            }
        }

        deserializer.deserialize_tuple(56, CanonicalBytes)
    }
}

impl UnpackedScalar {
    /// Joins the limbs back into the encoding of a `Scalar`.
    ///
    /// The value must be reduced, as the results of the arithmetic routines
    /// are: this is what keeps the invariant of `Scalar`.
    fn pack(&self) -> Scalar {
        Scalar {
            bytes: self.as_bytes(),
        }
    }

    /// The inverse of a value in Montgomery form, itself in Montgomery
    /// form.
    ///
    /// The input must be reduced; the result is reduced.  Zero is mapped to
    /// zero.
    #[rustfmt::skip] // the chain is laid out in columns
    #[allow(clippy::just_underscores_and_digits)]
    pub fn montgomery_invert(&self) -> UnpackedScalar {
        /// Computes `x^(2^squarings) * y`.
        #[inline]
        fn square_multiply(x: &UnpackedScalar, squarings: usize, y: &UnpackedScalar) -> UnpackedScalar {
            let mut z = *x;
            for _ in 0..squarings {
                z = z.montgomery_square();
            }
            UnpackedScalar::montgomery_mul(&z, y)
        }

        // By Fermat's little theorem the inverse is the power l - 2.  The
        // exponent is public, so the sequence of operations may follow its
        // bits: 222 ones (bits 445..224) and then 224 bits without a pattern.
        //
        // The addition chain below takes 444 squarings and 64
        // multiplications.  Its two long parts, the leading run and the low
        // 224 bits, are printed by `tools/gen_scalar_vectors.py --chain`,
        // which replays the whole chain on exponents to check that it
        // arrives at l - 2.  A name such as _1011 is the power with that
        // exponent in binary.

        // Odd powers up to 15, for the windows of the irregular part.
        let    _1 = *self;
        let   _10 = _1.montgomery_square();
        let   _11 = UnpackedScalar::montgomery_mul(&_10,    &_1);
        let  _101 = UnpackedScalar::montgomery_mul(&_10,   &_11);
        let  _111 = UnpackedScalar::montgomery_mul(&_10,  &_101);
        let _1001 = UnpackedScalar::montgomery_mul(&_10,  &_111);
        let _1011 = UnpackedScalar::montgomery_mul(&_10, &_1001);
        let _1101 = UnpackedScalar::montgomery_mul(&_10, &_1011);
        let _1111 = UnpackedScalar::montgomery_mul(&_10, &_1101);

        // The leading run: x<k> is the power 2^k - 1, up to k = 222.
        let x3   = _111;
        let x6   = square_multiply(&x3, 3, &x3);
        let x12  = square_multiply(&x6, 6, &x6);
        let x13  = square_multiply(&x12, 1, &_1);
        let x26  = square_multiply(&x13, 13, &x13);
        let x27  = square_multiply(&x26, 1, &_1);
        let x54  = square_multiply(&x27, 27, &x27);
        let x55  = square_multiply(&x54, 1, &_1);
        let x110 = square_multiply(&x55, 55, &x55);
        let x111 = square_multiply(&x110, 1, &_1);
        let x222 = square_multiply(&x111, 111, &x111);

        // The low 224 bits: each step shifts in (zeros + window width) bits and
        // multiplies by the odd power that the window spells.
        let mut y = x222;
        y = square_multiply(&y, 1 + 4, &_1111);
        y = square_multiply(&y,     4, &_1001);
        y = square_multiply(&y,     4, &_1001);
        y = square_multiply(&y, 1 + 1, &_1);
        y = square_multiply(&y, 3 + 1, &_1);
        y = square_multiply(&y, 3 + 4, &_1111);
        y = square_multiply(&y,     3, &_101);
        y = square_multiply(&y, 2 + 3, &_111);
        y = square_multiply(&y, 3 + 1, &_1);
        y = square_multiply(&y, 3 + 4, &_1001);
        y = square_multiply(&y,     4, &_1101);
        y = square_multiply(&y,     4, &_1011);
        y = square_multiply(&y, 1 + 4, &_1101);
        y = square_multiply(&y, 2 + 4, &_1001);
        y = square_multiply(&y,     3, &_101);
        y = square_multiply(&y, 1 + 3, &_111);
        y = square_multiply(&y, 1 + 4, &_1101);
        y = square_multiply(&y, 1 + 2, &_11);
        y = square_multiply(&y, 3 + 4, &_1101);
        y = square_multiply(&y,     3, &_101);
        y = square_multiply(&y, 2 + 1, &_1);
        y = square_multiply(&y, 6 + 1, &_1);
        y = square_multiply(&y, 4 + 4, &_1011);
        y = square_multiply(&y, 1 + 2, &_11);
        y = square_multiply(&y, 2 + 2, &_11);
        y = square_multiply(&y, 4 + 4, &_1001);
        y = square_multiply(&y,     2, &_11);
        y = square_multiply(&y, 2 + 3, &_101);
        y = square_multiply(&y, 3 + 4, &_1101);
        y = square_multiply(&y,     2, &_11);
        y = square_multiply(&y, 3 + 4, &_1011);
        y = square_multiply(&y, 3 + 4, &_1111);
        y = square_multiply(&y, 1 + 3, &_101);
        y = square_multiply(&y, 1 + 3, &_101);
        y = square_multiply(&y, 2 + 1, &_1);
        y = square_multiply(&y, 3 + 4, &_1101);
        y = square_multiply(&y,     3, &_111);
        y = square_multiply(&y, 3 + 2, &_11);
        y = square_multiply(&y, 4 + 3, &_101);
        y = square_multiply(&y, 2 + 4, &_1001);
        y = square_multiply(&y, 1 + 3, &_101);
        y = square_multiply(&y, 1 + 4, &_1011);
        y = square_multiply(&y, 1 + 4, &_1011);
        y = square_multiply(&y, 4 + 1, &_1);
        y = square_multiply(&y, 3 + 4, &_1001);
        y = square_multiply(&y,     3, &_111);
        y = square_multiply(&y, 3 + 1, &_1);

        y
    }

    /// The inverse of a plain value, one that is not in Montgomery form.
    ///
    /// The input must be limb-bounded; the result is reduced.  Zero is
    /// mapped to zero.
    pub fn invert(&self) -> UnpackedScalar {
        self.as_montgomery().montgomery_invert().from_montgomery()
    }
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    /// The encoding of the group order, the smallest integer that is not a scalar.
    fn order_bytes() -> [u8; 56] {
        constants::L.as_bytes()
    }

    /// l - 1, the largest scalar.
    fn minus_one() -> Scalar {
        -Scalar::ONE
    }

    /// 2^k mod l by k doublings: a reference that needs nothing but addition.
    fn pow2(k: usize) -> Scalar {
        let mut x = Scalar::ONE;
        for _ in 0..k {
            x = x + x;
        }
        x
    }

    /// The encoding of 2^k, for k < 448.
    fn pow2_bytes(k: usize) -> [u8; 56] {
        let mut bytes = [0u8; 56];
        bytes[k / 8] = 1 << (k % 8);
        bytes
    }

    /// A signed digit as a scalar.
    fn signed(digit: i8) -> Scalar {
        let magnitude = Scalar::from(digit.unsigned_abs());
        if digit < 0 {
            -magnitude
        } else {
            magnitude
        }
    }

    /// Scalars from the edges of the range, followed by `count` pseudorandom ones.
    fn samples(seed: u64, count: usize) -> Vec<Scalar> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut scalars = vec![
            Scalar::ZERO,
            Scalar::ONE,
            Scalar::from(2u8),
            Scalar::from(u64::MAX),
            Scalar::from(u128::MAX),
            pow2(223),
            pow2(224),
            pow2(445) - Scalar::ONE,
            pow2(445),
            Scalar::from(2u8).invert(),
            minus_one() - Scalar::ONE,
            minus_one(),
        ];
        for _ in 0..count {
            scalars.push(Scalar::random(&mut rng));
        }
        scalars
    }

    #[test]
    fn zero_and_one() {
        assert_eq!(Scalar::ZERO.to_bytes(), [0u8; 56]);
        assert_eq!(Scalar::ONE.to_bytes(), pow2_bytes(0));
        assert_eq!(Scalar::default(), Scalar::ZERO);
        assert_ne!(Scalar::ONE, Scalar::ZERO);
        assert_eq!(Scalar::ONE + Scalar::ZERO, Scalar::ONE);
        assert_eq!(Scalar::ONE * Scalar::ONE, Scalar::ONE);
    }

    #[test]
    fn from_unsigned_integers() {
        // The integer occupies the low bytes, least significant first.
        let s = Scalar::from(0x0807_0605_0403_0201u64);
        assert_eq!(s.as_bytes()[..8], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(s.as_bytes()[8..].iter().all(|byte| *byte == 0));

        let s = Scalar::from(0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201u128);
        for i in 0..16 {
            assert_eq!(s[i], i as u8 + 1);
        }
        assert!(s.as_bytes()[16..].iter().all(|byte| *byte == 0));

        // The same number gives the same scalar whatever its type.
        let expected = Scalar::from(201u8);
        assert_eq!(Scalar::from(201u16), expected);
        assert_eq!(Scalar::from(201u32), expected);
        assert_eq!(Scalar::from(201u64), expected);
        assert_eq!(Scalar::from(201u128), expected);

        // The largest value of each type is one short of a power of two.
        assert_eq!(Scalar::from(u8::MAX) + Scalar::ONE, pow2(8));
        assert_eq!(Scalar::from(u16::MAX) + Scalar::ONE, pow2(16));
        assert_eq!(Scalar::from(u32::MAX) + Scalar::ONE, pow2(32));
        assert_eq!(Scalar::from(u64::MAX) + Scalar::ONE, pow2(64));
        assert_eq!(Scalar::from(u128::MAX) + Scalar::ONE, pow2(128));
    }

    #[test]
    fn field_laws() {
        let scalars = samples(1, 20);
        let zero = Scalar::ZERO;
        let one = Scalar::ONE;
        for x in &scalars {
            assert_eq!(x + zero, *x);
            assert_eq!(x - zero, *x);
            assert_eq!(x * one, *x);
            assert_eq!(x * zero, zero);
            assert_eq!(x - x, zero);
            assert_eq!(x + (-x), zero);
            assert_eq!(-(-x), *x);
            assert_eq!(zero - x, -x);
            assert_eq!(x + x, x * Scalar::from(2u8));
            assert_eq!(x * (-one), -x);
        }
        for (i, x) in scalars.iter().enumerate() {
            let y = &scalars[(i + 5) % scalars.len()];
            let z = &scalars[(i + 11) % scalars.len()];
            assert_eq!(x + y, y + x);
            assert_eq!(x * y, y * x);
            assert_eq!((x + y) + z, x + (y + z));
            assert_eq!((x * y) * z, x * (y * z));
            assert_eq!(x * (y + z), x * y + x * z);
            assert_eq!(x - y, x + (-y));
            assert_eq!(-(x - y), y - x);
        }
    }

    // The borrowed and the owned forms of each operator are separate impls.
    #[allow(clippy::op_ref)]
    #[test]
    fn operator_forms_agree() {
        let x = Scalar::from(1234567u32).invert();
        let y = minus_one() - Scalar::from(89u8);

        let sum = &x + &y;
        assert_eq!(x + y, sum);
        assert_eq!(&x + y, sum);
        assert_eq!(x + &y, sum);
        let mut t = x;
        t += y;
        assert_eq!(t, sum);
        let mut t = x;
        t += &y;
        assert_eq!(t, sum);

        let difference = &x - &y;
        assert_eq!(x - y, difference);
        assert_eq!(&x - y, difference);
        assert_eq!(x - &y, difference);
        let mut t = x;
        t -= y;
        assert_eq!(t, difference);
        let mut t = x;
        t -= &y;
        assert_eq!(t, difference);

        let product = &x * &y;
        assert_eq!(x * y, product);
        assert_eq!(&x * y, product);
        assert_eq!(x * &y, product);
        let mut t = x;
        t *= y;
        assert_eq!(t, product);
        let mut t = x;
        t *= &y;
        assert_eq!(t, product);

        assert_eq!(-x, -&x);

        // Assignment with both sides the same scalar.
        let mut t = x;
        t += t;
        assert_eq!(t, x + x);
        t *= t;
        assert_eq!(t, (x + x) * (x + x));
        t -= t;
        assert_eq!(t, Scalar::ZERO);
    }

    #[test]
    fn arithmetic_wraps_at_the_order() {
        // The encoding of l - 1 is that of l with the lowest byte one less.
        let mut largest = order_bytes();
        largest[0] -= 1;
        assert_eq!(minus_one().to_bytes(), largest);
        assert_eq!((Scalar::ZERO - Scalar::ONE).to_bytes(), largest);

        assert_eq!(minus_one() + Scalar::ONE, Scalar::ZERO);
        assert_eq!(minus_one() + minus_one(), minus_one() - Scalar::ONE);
        assert_eq!(Scalar::ONE - minus_one(), Scalar::from(2u8));

        assert_eq!(-Scalar::ZERO, Scalar::ZERO);
        assert_eq!(-minus_one(), Scalar::ONE);
    }

    #[test]
    fn known_products() {
        assert_eq!(Scalar::from(6u8) * Scalar::from(7u8), Scalar::from(42u8));
        assert_eq!(
            Scalar::from(u64::MAX) * Scalar::from(u64::MAX),
            Scalar::from(u64::MAX as u128 * u64::MAX as u128)
        );
        // (-1)^2 = 1
        assert_eq!(minus_one() * minus_one(), Scalar::ONE);
        // Products of powers of two that stay below l, reach just past it, and wrap many times.
        assert_eq!(pow2(200) * pow2(245), pow2(445));
        assert_eq!(pow2(223) * pow2(223), pow2(446));
        assert_eq!(pow2(445) * pow2(445), pow2(890));
    }

    #[test]
    fn sum_and_product() {
        let values = [Scalar::from(3u8), Scalar::from(5u8), Scalar::from(11u8)];

        // Items by reference and by value.
        assert_eq!(values.iter().sum::<Scalar>(), Scalar::from(19u8));
        assert_eq!(values.iter().product::<Scalar>(), Scalar::from(165u8));
        assert_eq!(
            values.iter().map(|x| x + x).sum::<Scalar>(),
            Scalar::from(38u8)
        );
        assert_eq!(
            values.iter().map(|x| x * x).product::<Scalar>(),
            Scalar::from(165u32 * 165)
        );

        // The empty sum is 0 and the empty product is 1.
        let nothing: [Scalar; 0] = [];
        assert_eq!(nothing.iter().sum::<Scalar>(), Scalar::ZERO);
        assert_eq!(nothing.iter().product::<Scalar>(), Scalar::ONE);

        // Both reduce as they go.
        let wrapping = [minus_one(), minus_one(), Scalar::from(3u8)];
        assert_eq!(wrapping.iter().sum::<Scalar>(), Scalar::ONE);
        assert_eq!(wrapping.iter().product::<Scalar>(), Scalar::from(3u8));
    }

    #[test]
    fn unpacked_square_matches_mul() {
        for x in &samples(2, 20) {
            assert_eq!(x.unpack().square().pack(), x * x);
        }
    }

    #[test]
    fn reduction_at_the_order() {
        let order = order_bytes();

        // l - 1 is the last integer that is left alone.
        let mut bytes = order;
        bytes[0] -= 1;
        assert_eq!(Scalar::from_bytes_mod_order(bytes).to_bytes(), bytes);

        // l, l + 1 and l + 2 wrap to 0, 1 and 2.
        assert_eq!(Scalar::from_bytes_mod_order(order), Scalar::ZERO);
        bytes = order;
        bytes[0] += 1;
        assert_eq!(Scalar::from_bytes_mod_order(bytes), Scalar::ONE);
        bytes[0] += 1;
        assert_eq!(Scalar::from_bytes_mod_order(bytes), Scalar::from(2u8));
    }

    #[test]
    fn reduction_at_powers_of_two() {
        // 2^445 is a scalar; 2^446 is the first power of two that is not.
        assert_eq!(
            Scalar::from_bytes_mod_order(pow2_bytes(445)).to_bytes(),
            pow2_bytes(445)
        );
        assert_eq!(Scalar::from_bytes_mod_order(pow2_bytes(446)), pow2(446));
        assert_eq!(Scalar::from_bytes_mod_order(pow2_bytes(447)), pow2(447));
        assert_ne!(pow2(446).to_bytes(), pow2_bytes(446));

        // 2^446 - 1: all the bits that a scalar can have.
        let mut bytes = [0xffu8; 56];
        bytes[55] = 0x3f;
        assert_eq!(Scalar::from_bytes_mod_order(bytes), pow2(446) - Scalar::ONE);

        // 2^448 - 1: the largest input.
        let largest = Scalar::from_bytes_mod_order([0xff; 56]);
        assert_eq!(largest, pow2(448) - Scalar::ONE);
        assert_eq!(largest[55] >> 6, 0);
    }

    #[test]
    fn narrow_reduction_matches_wide() {
        let mut rng = StdRng::seed_from_u64(3);
        let mut inputs = vec![[0u8; 56], [0xff; 56], order_bytes(), pow2_bytes(446)];
        for _ in 0..50 {
            let mut bytes = [0u8; 56];
            rng.fill_bytes(&mut bytes);
            inputs.push(bytes);
        }
        for bytes in &inputs {
            let mut wide = [0u8; 112];
            wide[..56].copy_from_slice(bytes);
            assert_eq!(
                Scalar::from_bytes_mod_order(*bytes),
                Scalar::from_bytes_mod_order_wide(&wide)
            );
        }
    }

    #[test]
    fn wide_reduction() {
        // 2^896 - 1: the largest input.
        assert_eq!(
            Scalar::from_bytes_mod_order_wide(&[0xff; 112]),
            pow2(896) - Scalar::ONE
        );

        // 2^448: the lowest bit of the high half.
        let mut wide = [0u8; 112];
        wide[56] = 1;
        assert_eq!(Scalar::from_bytes_mod_order_wide(&wide), pow2(448));

        // In general the input is lo + 2^448 * hi, for halves that are not reduced.
        let mut rng = StdRng::seed_from_u64(4);
        for _ in 0..50 {
            rng.fill_bytes(&mut wide);
            let mut lo = [0u8; 56];
            let mut hi = [0u8; 56];
            lo.copy_from_slice(&wide[..56]);
            hi.copy_from_slice(&wide[56..]);
            let expected =
                Scalar::from_bytes_mod_order(lo) + Scalar::from_bytes_mod_order(hi) * pow2(448);
            assert_eq!(Scalar::from_bytes_mod_order_wide(&wide), expected);
        }
    }

    #[test]
    fn montgomery_form_round_trip() {
        for x in &samples(5, 20) {
            let unpacked = x.unpack();
            assert_eq!(unpacked.as_montgomery().from_montgomery().pack(), *x);
            assert_eq!(unpacked.from_montgomery().as_montgomery().pack(), *x);
            // Montgomery form is x * 2^448, here computed without Montgomery arithmetic...
            assert_eq!(unpacked.as_montgomery().pack(), x * pow2(448));
            // ...and a Montgomery product divides by 2^448 once.
            let y = (x + Scalar::ONE).unpack();
            assert_eq!(
                UnpackedScalar::montgomery_mul(&unpacked, &y).pack() * pow2(448),
                x * (x + Scalar::ONE)
            );
        }
    }

    #[test]
    fn pack_unpack_round_trip() {
        for x in &samples(6, 20) {
            let unpacked = x.unpack();
            assert_eq!(unpacked.pack(), *x);
            assert_eq!(unpacked.as_bytes(), x.to_bytes());
            assert_eq!(&unpacked.as_bytes(), x.as_bytes());
        }
    }

    #[test]
    fn inverses() {
        for x in &samples(7, 20) {
            if *x == Scalar::ZERO {
                continue;
            }
            let inverse = x.invert();
            assert_eq!(inverse * x, Scalar::ONE);
            assert_eq!(inverse.invert(), *x);
        }
        assert_eq!(Scalar::ONE.invert(), Scalar::ONE);
        // 1/(-1) = -1
        assert_eq!(minus_one().invert(), minus_one());
        // Two halves make one.
        let half = Scalar::from(2u8).invert();
        assert_eq!(half + half, Scalar::ONE);
        // 1/2^k is 1/2 taken k times.
        assert_eq!(pow2(5).invert(), half * half * half * half * half);
    }

    #[test]
    fn inverse_of_zero_is_zero() {
        assert_eq!(Scalar::ZERO.invert(), Scalar::ZERO);
    }

    #[test]
    fn inverse_matches_binary_exponentiation() {
        // The power l - 2 by plain square-and-multiply over the bits of the constant L,
        // independent of the addition chain.
        let mut exponent = order_bytes();
        exponent[0] -= 2;
        for x in &samples(8, 5) {
            let mut power = Scalar::ONE;
            for i in (0..448).rev() {
                power *= power;
                if (exponent[i / 8] >> (i % 8)) & 1 == 1 {
                    power *= x;
                }
            }
            assert_eq!(x.invert(), power);
        }
    }

    #[test]
    fn canonical_decoding() {
        fn decode(bytes: [u8; 56]) -> Option<Scalar> {
            let decoded: Option<Scalar> = Scalar::from_canonical_bytes(bytes).into();
            if let Some(scalar) = decoded {
                assert_eq!(scalar.to_bytes(), bytes);
            }
            decoded
        }

        assert_eq!(decode([0u8; 56]), Some(Scalar::ZERO));
        assert_eq!(decode(pow2_bytes(0)), Some(Scalar::ONE));
        assert_eq!(decode(pow2_bytes(445)), Some(pow2(445)));

        // The boundary: l - 1 is accepted, l and l + 1 are not.
        let mut bytes = order_bytes();
        assert_eq!(decode(bytes), None);
        bytes[0] += 1;
        assert_eq!(decode(bytes), None);
        bytes[0] -= 2;
        assert_eq!(decode(bytes), Some(minus_one()));

        // Integers of 446 bits and more.
        assert_eq!(decode(pow2_bytes(446)), None);
        assert_eq!(decode(pow2_bytes(447)), None);
        assert_eq!(decode([0xff; 56]), None);

        // A small value with one of the two top bits set: the decoder must not mask them off.
        for top in [0x40u8, 0x80, 0xc0] {
            let mut bytes = pow2_bytes(0);
            bytes[55] = top;
            assert_eq!(decode(bytes), None);
        }
    }

    #[test]
    fn equality_and_selection() {
        let x = Scalar::from(42u8);
        let y = minus_one();
        assert!(bool::from(x.ct_eq(&x)));
        assert!(!bool::from(x.ct_eq(&y)));
        assert!(x == Scalar::from(6u8) * Scalar::from(7u8));
        assert!(x != y);

        assert_eq!(Scalar::conditional_select(&x, &y, Choice::from(0)), x);
        assert_eq!(Scalar::conditional_select(&x, &y, Choice::from(1)), y);

        let (mut a, mut b) = (x, y);
        Scalar::conditional_swap(&mut a, &mut b, Choice::from(0));
        assert_eq!((a, b), (x, y));
        Scalar::conditional_swap(&mut a, &mut b, Choice::from(1));
        assert_eq!((a, b), (y, x));
        a.conditional_assign(&Scalar::ZERO, Choice::from(0));
        assert_eq!(a, y);
        a.conditional_assign(&Scalar::ZERO, Choice::from(1));
        assert_eq!(a, Scalar::ZERO);
    }

    #[test]
    fn hash_agrees_with_equality() {
        use core::hash::{Hash, Hasher};
        use std::collections::hash_map::DefaultHasher;

        fn hash(s: &Scalar) -> u64 {
            let mut hasher = DefaultHasher::new();
            s.hash(&mut hasher);
            hasher.finish()
        }

        let x = Scalar::from(42u8);
        assert_eq!(hash(&x), hash(&(Scalar::from(6u8) * Scalar::from(7u8))));
        assert_ne!(hash(&x), hash(&-x));
    }

    #[test]
    fn index_reads_the_encoding() {
        let x = Scalar::from(3u8).invert();
        let bytes = x.to_bytes();
        for i in 0..56 {
            assert_eq!(x[i], bytes[i]);
        }
    }

    #[test]
    fn bits_le() {
        for x in &samples(9, 10) {
            assert_eq!(x.bits_le().count(), 448);
            assert!(x.bits_le().skip(446).all(|bit| !bit));

            // Horner's rule from the most significant bit down.
            let mut y = Scalar::ZERO;
            for bit in x.bits_le().rev() {
                y += y;
                if bit {
                    y += Scalar::ONE;
                }
            }
            assert_eq!(*x, y);
        }
        assert!(Scalar::ONE.bits_le().next() == Some(true));
    }

    /// Checks one NAF: its value and the three properties of its digits.
    fn check_naf(x: &Scalar, w: usize) {
        let naf = x.non_adjacent_form(w);

        let mut value = Scalar::ZERO;
        for digit in naf.iter().rev() {
            value += value;
            value += signed(*digit);
        }
        assert_eq!(value, *x, "width {}", w);

        let bound = 1i16 << (w - 1);
        let mut previous: Option<usize> = None;
        for (i, digit) in naf.iter().enumerate() {
            if *digit == 0 {
                continue;
            }
            assert_eq!(digit & 1, 1, "width {}: even digit at {}", w, i);
            assert!(
                i16::from(*digit).abs() < bound,
                "width {}: large digit at {}",
                w,
                i
            );
            if let Some(previous) = previous {
                assert!(
                    i - previous >= w,
                    "width {}: digits at {} and {}",
                    w,
                    previous,
                    i
                );
            }
            previous = Some(i);
        }

        // The leading digit of a nonnegative number is positive.
        if let Some(leading) = previous {
            assert!(naf[leading] > 0);
        }
    }

    #[test]
    fn non_adjacent_form_of_samples() {
        for x in &samples(10, 200) {
            for w in 2..=8 {
                check_naf(x, w);
            }
        }
    }

    #[test]
    fn non_adjacent_form_of_small_values() {
        assert_eq!(Scalar::ZERO.non_adjacent_form(5), [0i8; 447]);

        // 7 is 8 - 1 for the narrow forms and a single digit for the wide ones.
        let seven = Scalar::from(7u8);
        assert_eq!(seven.non_adjacent_form(2)[..5], [-1, 0, 0, 1, 0]);
        assert_eq!(seven.non_adjacent_form(3)[..5], [-1, 0, 0, 1, 0]);
        assert_eq!(seven.non_adjacent_form(4)[..5], [7, 0, 0, 0, 0]);

        // 0b1011_0111 = 183 = 11 * 16 + 7 = 3 * 64 - 9.
        let x = Scalar::from(183u8);
        assert_eq!(x.non_adjacent_form(4)[..9], [7, 0, 0, 0, -5, 0, 0, 0, 1]);
        assert_eq!(x.non_adjacent_form(5)[..9], [-9, 0, 0, 0, 0, 0, 3, 0, 0]);
    }

    #[test]
    fn non_adjacent_form_reaches_the_last_digit() {
        for w in 2..=8 {
            // l - 1 begins with 222 one bits; every width rounds them up to 2^446.
            let naf = minus_one().non_adjacent_form(w);
            assert_eq!(naf[446], 1, "width {}", w);

            // 2^445 is a single digit, one place lower.
            let naf = pow2(445).non_adjacent_form(w);
            assert_eq!(naf[445..], [1, 0], "width {}", w);
            assert!(naf[..445].iter().all(|digit| *digit == 0));
        }
    }

    /// Checks one radix-2^w recoding: its value and the ranges of its digits.
    fn check_radix_2w(x: &Scalar, w: usize) {
        let digits = x.as_radix_2w(w);
        let digits_count = Scalar::to_radix_2w_size_hint(w);

        let radix = Scalar::from(1u16 << w);
        let mut value = Scalar::ZERO;
        for digit in digits[..digits_count].iter().rev() {
            value *= radix;
            value += signed(*digit);
        }
        assert_eq!(value, *x, "width {}", w);

        let half = 1i16 << (w - 1);
        for digit in &digits[..digits_count] {
            assert!((-half..half).contains(&i16::from(*digit)), "width {}", w);
        }
        let top = i16::from(digits[digits_count - 1]);
        assert!((0..=half / 2).contains(&top), "width {}", w);
        assert!(digits[digits_count..].iter().all(|digit| *digit == 0));
    }

    #[test]
    fn radix_2w_of_samples() {
        let small_inverses = (2..100u8).map(|k| Scalar::from(k).invert());
        for x in small_inverses.chain(samples(11, 200)) {
            for w in 4..=8 {
                check_radix_2w(&x, w);
            }
        }
    }

    #[test]
    fn radix_2w_digit_counts() {
        assert_eq!(Scalar::to_radix_2w_size_hint(4), 112);
        assert_eq!(Scalar::to_radix_2w_size_hint(5), 90);
        assert_eq!(Scalar::to_radix_2w_size_hint(6), 75);
        assert_eq!(Scalar::to_radix_2w_size_hint(7), 64);
        assert_eq!(Scalar::to_radix_2w_size_hint(8), 56);
    }

    #[test]
    fn radix_2w_top_digit_bound_is_attained() {
        // For widths that divide 448 the top window holds w - 2 bits of the scalar, all of
        // them ones in l - 1, and a carry arrives from below: the digit is 2^(w-2).
        assert_eq!(minus_one().as_radix_2w(4)[111], 4);
        assert_eq!(minus_one().as_radix_2w(7)[63], 32);
        assert_eq!(minus_one().as_radix_2w(8)[55], 64);
    }

    #[test]
    fn radix_16() {
        for x in &samples(12, 50) {
            assert_eq!(x.as_radix_16(), x.as_radix_2w(4));
        }

        // 0x7f8 = 4096 - 8 * 256 + 0 * 16 - 8: each 8 is recentred to -8, and the carry
        // out of the nibble 0xf wraps it to 0.
        let digits = Scalar::from(0x7f8u16).as_radix_16();
        assert_eq!(digits[..5], [-8, 0, -8, 1, 0]);
        // 0x2a9 = 3 * 256 - 5 * 16 - 7
        let digits = Scalar::from(0x2a9u16).as_radix_16();
        assert_eq!(digits[..4], [-7, -5, 3, 0]);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_round_trip() {
        for x in &samples(13, 10) {
            let encoded = bincode::serialize(x).expect("serialization");
            // A tuple of 56 bytes has no length prefix: the encoding is the canonical one.
            assert_eq!(encoded, x.as_bytes());
            let decoded: Scalar = bincode::deserialize(&encoded).expect("deserialization");
            assert_eq!(decoded, *x);
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_rejects_what_is_not_canonical() {
        assert!(bincode::deserialize::<Scalar>(&order_bytes()).is_err());
        assert!(bincode::deserialize::<Scalar>(&[0xff; 56]).is_err());
        assert!(bincode::deserialize::<Scalar>(&pow2_bytes(447)).is_err());

        let mut largest = order_bytes();
        largest[0] -= 1;
        let decoded: Scalar = bincode::deserialize(&largest).expect("l - 1 is canonical");
        assert_eq!(decoded, minus_one());

        // An input that is too short is an error, not a scalar padded with zeros.
        assert!(bincode::deserialize::<Scalar>(&[1u8; 55]).is_err());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn batch_invert_matches_invert() {
        let mut scalars: Vec<Scalar> = samples(14, 30)
            .into_iter()
            .filter(|x| *x != Scalar::ZERO)
            .collect();
        let originals = scalars.clone();

        let all_inverted = Scalar::batch_invert(&mut scalars);

        for (inverse, original) in scalars.iter().zip(originals.iter()) {
            assert_eq!(*inverse, original.invert());
        }
        assert_eq!(all_inverted, originals.iter().product::<Scalar>().invert());
        assert_eq!(all_inverted, scalars.iter().product::<Scalar>());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn batch_invert_of_short_slices() {
        // Nothing to invert: the empty product.
        assert_eq!(Scalar::batch_invert(&mut []), Scalar::ONE);

        let five = Scalar::from(5u8);
        let mut one_scalar = [five];
        assert_eq!(Scalar::batch_invert(&mut one_scalar), five.invert());
        assert_eq!(one_scalar, [five.invert()]);

        let mut two_scalars = [five, minus_one()];
        assert_eq!(Scalar::batch_invert(&mut two_scalars), -five.invert());
        assert_eq!(two_scalars, [five.invert(), minus_one()]);
    }

    #[cfg(all(debug_assertions, feature = "alloc"))]
    #[test]
    fn batch_invert_with_a_zero_input_panics() {
        let mut scalars = vec![Scalar::from(3u8); 16];
        scalars[3] = Scalar::ZERO;
        let before = scalars.clone();

        let outcome = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            Scalar::batch_invert(&mut scalars)
        }));

        // With debug assertions the call panics, before it has written anything.
        assert!(outcome.is_err());
        assert_eq!(scalars, before);
    }

    #[cfg(all(not(debug_assertions), feature = "alloc"))]
    #[test]
    fn batch_invert_with_a_zero_input_zeroes_everything() {
        let mut scalars = vec![Scalar::from(3u8); 16];
        scalars[3] = Scalar::ZERO;

        // Without debug assertions the whole batch collapses to zero.
        assert_eq!(Scalar::batch_invert(&mut scalars), Scalar::ZERO);
        assert!(scalars.iter().all(|x| *x == Scalar::ZERO));
    }

    #[test]
    fn random_scalars() {
        let mut rng = StdRng::seed_from_u64(15);
        let a = Scalar::random(&mut rng);
        let b = Scalar::random(&mut rng);
        assert_ne!(a, b);
        for s in [a, b] {
            let decoded: Option<Scalar> = Scalar::from_canonical_bytes(s.to_bytes()).into();
            assert_eq!(decoded, Some(s));
        }

        // The same seed gives the same scalar: 112 bytes are drawn and reduced.
        let mut rng = StdRng::seed_from_u64(15);
        let mut wide = [0u8; 112];
        rng.fill_bytes(&mut wide);
        assert_eq!(a, Scalar::from_bytes_mod_order_wide(&wide));

        // Unsized generators are accepted.
        let unsized_rng: &mut dyn CryptoRngCore = &mut rng;
        assert_eq!(Scalar::random(unsized_rng), b);
    }

    #[test]
    #[cfg(feature = "digest")]
    fn hash_reads_112_bytes_of_output() {
        use sha3::Shake256;

        let message = b"decaf448 scalar from a hash";

        let mut hasher = Shake256::default();
        hasher.update(message);
        let mut wide = [0u8; 112];
        hasher.clone().finalize_xof_into(&mut wide);
        let expected = Scalar::from_bytes_mod_order_wide(&wide);

        assert_eq!(Scalar::hash_from_bytes::<Shake256>(message), expected);
        assert_eq!(Scalar::from_hash(hasher), expected);

        // Feeding the input in pieces changes nothing; changing the input does.
        let mut pieces = Shake256::default();
        pieces.update(&message[..5]);
        pieces.update(&message[5..]);
        assert_eq!(Scalar::from_hash(pieces), expected);
        assert_ne!(Scalar::hash_from_bytes::<Shake256>(b"another"), expected);
    }

    #[test]
    #[cfg(feature = "zeroize")]
    fn zeroize_clears_the_scalar() {
        let mut x = minus_one();
        x.zeroize();
        assert_eq!(x.to_bytes(), [0u8; 56]);
    }

    #[test]
    fn debug_shows_the_bytes() {
        let text = format!("{:?}", Scalar::ONE);
        assert!(text.starts_with("Scalar{"));
        assert!(text.contains("bytes: [1, 0, 0,"));
    }
}
