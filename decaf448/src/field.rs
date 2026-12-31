// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/field.rs).
// Copyright (c) 2016-2021 isis agora lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Field arithmetic modulo p = 2^448 − 2^224 − 1.
//!
//! [`FieldElement`] names the field element type of the arithmetic backend,
//! `FieldElement56`.  What is defined by machine operations on limbs, such
//! as multiplication, squaring and the encoding, lives with that type in
//! `backend`.  What is defined by other field operations lives here, written
//! once for whatever the backend is: comparison, sign, inversion and the
//! square root of a ratio.
//!
//! # Representations and bounds
//!
//! An element has many limb representations, so everything here that
//! inspects a value, as opposed to computing with it, first brings it to
//! its canonical encoding: equality, [`FieldElement::is_zero`] and
//! [`FieldElement::is_negative`] accept any limbs at all.  The routines that
//! compute, namely inversion, [`FieldElement::sqrt_ratio`] and
//! [`FieldElement::invsqrt`], multiply their operands and so want them
//! *loose*, in the sense of the backend's documentation; their results are
//! *tight*.
//!
//! # Square roots
//!
//! Since p ≡ 3 (mod 4), −1 is not a square, and exactly one of x and −x is
//! a square for every nonzero x.  A single exponentiation, by (p − 3)/4,
//! serves both inversion and the square root of a ratio that the group
//! encoding is built on; see [`FieldElement::sqrt_ratio`].

use subtle::Choice;
use subtle::ConditionallyNegatable;
#[cfg(feature = "alloc")]
use subtle::ConditionallySelectable;
use subtle::ConstantTimeEq;

use crate::backend;

/// An element of the field of integers modulo p = 2^448 − 2^224 − 1.
///
/// The type is the field element of the serial 64-bit backend.
///
/// Field elements are internal to the crate.  The alias and its methods are
/// `pub` only because the hidden module `crate::__internals`, which exists
/// under the feature of the same name, hands them to the integration tests;
/// this module itself is private.
pub type FieldElement = backend::serial::u64::field::FieldElement56;

impl Eq for FieldElement {}

impl PartialEq for FieldElement {
    fn eq(&self, other: &FieldElement) -> bool {
        self.ct_eq(other).into()
    }
}

impl ConstantTimeEq for FieldElement {
    /// Tests whether two elements are equal.
    ///
    /// The limbs of equal elements can differ, so it is the canonical
    /// encodings that are compared.
    fn ct_eq(&self, other: &FieldElement) -> Choice {
        self.to_bytes().ct_eq(&other.to_bytes())
    }
}

impl FieldElement {
    /// Tells whether the element is negative, in the sense of RFC 9496: the
    /// least non-negative integer that represents it is odd.
    ///
    /// The parity is read off the canonical encoding.  The low bit of the
    /// limbs would not do: p is odd, so the parity of a representative
    /// changes with every multiple of p it carries.
    pub fn is_negative(&self) -> Choice {
        let bytes = self.to_bytes();
        (bytes[0] & 1).into()
    }

    /// Tells whether the element is zero.
    pub fn is_zero(&self) -> Choice {
        let zero = [0u8; 56];
        let bytes = self.to_bytes();

        bytes.ct_eq(&zero)
    }

    /// Raises the element to the power (p − 3)/4 = 2^446 − 2^222 − 1.
    ///
    /// The exponent is 223 one bits, a zero bit and 222 one bits.  With
    /// `x<k>` for the power 2^k − 1, a run of k ones, two rules build runs:
    /// squaring `x<k>` k times and multiplying by `x<k>` doubles a run, and
    /// squaring once and multiplying by the element extends it by one.
    /// Doubling at each bit of 222 = 11011110₂ after the first, and
    /// extending at each of its one bits, reaches `x222`.
    ///
    /// The chain is 445 squarings and 14 multiplications.  It is printed,
    /// and checked against the exponent, by
    /// `tools/gen_field_constants.py --chain`.
    #[rustfmt::skip] // keep the chain in columns
    fn pow_p34(&self) -> FieldElement {
        //                                       bits of the exponent that are set
        let x1   = self;                      // 0
        let x2   = &x1.square()     * x1;     // 1..0
        let x3   = &x2.square()     * x1;     // 2..0
        let x6   = &x3.pow2k(3)     * &x3;    // 5..0
        let x12  = &x6.pow2k(6)     * &x6;    // 11..0
        let x13  = &x12.square()    * x1;     // 12..0
        let x26  = &x13.pow2k(13)   * &x13;   // 25..0
        let x27  = &x26.square()    * x1;     // 26..0
        let x54  = &x27.pow2k(27)   * &x27;   // 53..0
        let x55  = &x54.square()    * x1;     // 54..0
        let x110 = &x55.pow2k(55)   * &x55;   // 109..0
        let x111 = &x110.square()   * x1;     // 110..0
        let x222 = &x111.pow2k(111) * &x111;  // 221..0
        let x223 = &x222.square()   * x1;     // 222..0

        &x223.pow2k(223) * &x222              // 445..223, 221..0
    }

    /// Computes the inverse of a nonzero element; the inverse of zero is
    /// taken to be zero.
    ///
    /// The inverse is the power p − 2 = 4·(p − 3)/4 + 1, because
    /// x^(p − 1) = 1 for every nonzero x.
    pub fn invert(&self) -> FieldElement {
        &self.pow_p34().pow2k(2) * self
    }

    /// Replaces every element of a slice by its inverse, with a single
    /// inversion for the whole slice and three multiplications per element.
    ///
    /// Elements that are zero are left as they are, like
    /// [`FieldElement::invert`] leaves zero.  Which elements are zero is not
    /// revealed by timing.
    #[cfg(feature = "alloc")]
    pub fn batch_invert(inputs: &mut [FieldElement]) {
        // Montgomery's trick.  Zero inputs are stepped over by conditional
        // assignment, so that the running product never becomes zero.

        // before[i] is the product of the nonzero inputs that precede i.
        let mut before = vec![FieldElement::ONE; inputs.len()];
        let mut product = FieldElement::ONE;
        for (input, slot) in inputs.iter().zip(before.iter_mut()) {
            *slot = product;
            product.conditional_assign(&(&product * input), !input.is_zero());
        }

        // Walking back, `inverse` is the inverse of the product of the
        // nonzero inputs up to and including the current one.
        let mut inverse = product.invert();
        for (input, slot) in inputs.iter_mut().zip(before.iter()).rev() {
            let nonzero = !input.is_zero();
            let without_input = &inverse * input;
            input.conditional_assign(&(&inverse * slot), nonzero);
            inverse.conditional_assign(&without_input, nonzero);
        }

        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(&mut before);
    }

    /// Computes the square root of `u/v` or of `−u/v`, whichever exists:
    /// the function `SQRT_RATIO_M1` of RFC 9496, section 5.2.
    ///
    /// Returns
    ///
    /// * `(Choice(1), +sqrt(u/v))` if `u` and `v` are nonzero and `u/v` is a
    ///   square;
    /// * `(Choice(1), zero)` if `u` is zero;
    /// * `(Choice(0), zero)` if `v` is zero and `u` is not;
    /// * `(Choice(0), +sqrt(−u/v))` if `u` and `v` are nonzero and `u/v` is
    ///   not a square, so that `−u/v` is.
    ///
    /// Here `+sqrt` is the root that is not negative in the sense of
    /// [`FieldElement::is_negative`].
    ///
    /// The cases are not told apart by branches: the computation is the same
    /// exponentiation and the same handful of multiplications for all inputs.
    pub fn sqrt_ratio(u: &FieldElement, v: &FieldElement) -> (Choice, FieldElement) {
        // With e = (p - 3)/4 and r = u·(u·v)^e,
        //
        //    v·r² = u²·v·(u·v)^(2e) = u·(u·v)^(2e + 1) = u·(u·v)^((p - 1)/2).
        //
        // The last factor is 1 if u·v is a nonzero square, -1 if it is not
        // a square and 0 if it is zero, and u·v is a square exactly when
        // u/v is.  So v·r² is u, and r a root of u/v, in the first case;
        // v·r² is -u, and r a root of -u/v, in the second.  If u or v is
        // zero then r is zero, and v·r² = 0 equals u only if u is zero.
        let mut r = u * &(u * v).pow_p34();
        let check = v * &r.square();
        let was_square = check.ct_eq(u);

        // Of the two roots, return the one that is not negative.
        let r_is_negative = r.is_negative();
        r.conditional_negate(r_is_negative);

        (was_square, r)
    }

    /// Computes the inverse square root of the element, or that of its
    /// negation: [`FieldElement::sqrt_ratio`] of 1 and the element.
    ///
    /// Returns
    ///
    /// * `(Choice(1), +sqrt(1/self))` if the element is a nonzero square;
    /// * `(Choice(0), zero)` if it is zero;
    /// * `(Choice(0), +sqrt(−1/self))` if it is not a square.
    pub fn invsqrt(&self) -> (Choice, FieldElement) {
        FieldElement::sqrt_ratio(&FieldElement::ONE, self)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    /// A field element with nothing special about it.
    const A_BYTES: [u8; 56] = [
        0xd1, 0x58, 0xee, 0x1a, 0x87, 0xda, 0x3f, 0x75, 0xdf, 0x5a, 0x75, 0x7c, 0x50, 0x80, 0x9d,
        0x2f, 0xcf, 0xa4, 0x65, 0x2b, 0x37, 0xc7, 0x03, 0x49, 0x5c, 0x8c, 0xd5, 0xae, 0x46, 0x6d,
        0xb9, 0xe6, 0xae, 0xd6, 0xa9, 0xcc, 0x7b, 0x7f, 0xbd, 0xd6, 0x16, 0x64, 0x6f, 0xa7, 0xa1,
        0xfa, 0xba, 0xd7, 0x0b, 0x85, 0xb0, 0x70, 0xfa, 0x3c, 0x17, 0x23,
    ];

    /// `A_BYTES` squared.
    const ASQ_BYTES: [u8; 56] = [
        0xdb, 0xef, 0xa8, 0xdc, 0x60, 0xcc, 0x47, 0x50, 0x13, 0x0a, 0x0c, 0xa2, 0x8b, 0x57, 0x27,
        0x6f, 0xe6, 0xff, 0xc4, 0x58, 0x51, 0x43, 0xe2, 0x46, 0x0b, 0x0b, 0x78, 0x5b, 0xf6, 0x4c,
        0xa2, 0xe6, 0x21, 0x55, 0x19, 0x48, 0xd5, 0x91, 0x63, 0xb0, 0x25, 0xc3, 0x6f, 0x39, 0x3b,
        0xbe, 0x9e, 0xb2, 0xe3, 0x71, 0xbf, 0x9b, 0x60, 0xfe, 0xb9, 0xa3,
    ];

    /// The inverse of `A_BYTES`.
    const AINV_BYTES: [u8; 56] = [
        0x95, 0xc7, 0x29, 0x05, 0x16, 0xb2, 0x1f, 0x64, 0xf0, 0x6f, 0x6c, 0x6a, 0x80, 0x6c, 0xa3,
        0x68, 0x69, 0x03, 0x24, 0xab, 0x4b, 0x31, 0xa0, 0x74, 0xdc, 0xb7, 0x3c, 0x64, 0x6c, 0x7c,
        0x90, 0x6e, 0xcb, 0x75, 0x2b, 0xb8, 0xd6, 0xb6, 0x26, 0x71, 0x30, 0xf8, 0xbb, 0x78, 0xba,
        0x46, 0xfb, 0xf3, 0x38, 0xbc, 0xcf, 0x18, 0x17, 0x0d, 0x29, 0xc5,
    ];

    /// `A_BYTES` to the power (p − 3)/4.
    const AP34_BYTES: [u8; 56] = [
        0x47, 0x62, 0x5b, 0xb1, 0x94, 0x64, 0x35, 0x46, 0xc0, 0xcb, 0x66, 0xd9, 0x5f, 0xbc, 0xed,
        0xb3, 0x93, 0xde, 0xbb, 0x86, 0x58, 0x54, 0xba, 0x1f, 0x9d, 0x3a, 0x92, 0xa4, 0xd7, 0x5a,
        0x42, 0xd5, 0x58, 0x5b, 0x25, 0xad, 0x51, 0x73, 0x54, 0x38, 0x8e, 0x10, 0xe9, 0x26, 0xfc,
        0xf0, 0x70, 0xd5, 0x65, 0xa2, 0x4b, 0xc4, 0x8b, 0x71, 0x4b, 0x71,
    ];

    /// The digits of p in radix 2^56.
    const P: [u64; 8] = {
        let mask = (1u64 << 56) - 1;
        [mask, mask, mask, mask, mask - 1, mask, mask, mask]
    };

    /// The integer `n` as a field element.
    fn small(n: u64) -> FieldElement {
        assert!(n < 1 << 56);
        FieldElement::from_limbs([n, 0, 0, 0, 0, 0, 0, 0])
    }

    /// A random element, from 56 random bytes.
    fn random(rng: &mut StdRng) -> FieldElement {
        let mut bytes = [0u8; 56];
        rng.fill_bytes(&mut bytes);
        FieldElement::from_bytes(&bytes)
    }

    /// The same element in another representation: `multiple`·p added limb by limb.
    fn shifted_by_p(x: &FieldElement, multiple: u64) -> FieldElement {
        let mut limbs = x.0;
        for (limb, p_limb) in limbs.iter_mut().zip(P) {
            *limb += multiple * p_limb;
        }
        FieldElement::from_limbs(limbs)
    }

    /// Elements that sit on the edges of the range, then random ones.
    fn samples(rng: &mut StdRng, random_count: usize) -> Vec<FieldElement> {
        let mut out = vec![
            FieldElement::ZERO,
            FieldElement::ONE,
            small(2),
            FieldElement::MINUS_ONE,
            -&small(2),
            FieldElement::from_limbs([0, 0, 0, 0, 1, 0, 0, 0]),
            FieldElement::from_limbs([P[0], P[1], P[2], P[3], 0, 0, 0, 0]),
            FieldElement::from_bytes(&[0xff; 56]),
        ];
        out.extend((0..random_count).map(|_| random(rng)));
        out
    }

    /// x^((p − 3)/4) by square-and-multiply over the bits of 2^446 − 2^222 − 1, one at a time.
    fn pow_p34_bit_by_bit(x: &FieldElement) -> FieldElement {
        let mut power = FieldElement::ONE;
        for bit in (0..446).rev() {
            power = power.square();
            if bit != 222 {
                power = &power * x;
            }
        }
        power
    }

    // -- The fixed element ----------------------------------------------------

    #[test]
    fn a_times_a_is_asq() {
        let a = FieldElement::from_bytes(&A_BYTES);
        let asq = FieldElement::from_bytes(&ASQ_BYTES);
        assert_eq!(asq, &a * &a);
        assert_eq!((&a * &a).to_bytes(), ASQ_BYTES);
    }

    #[test]
    fn a_squared_is_asq() {
        let a = FieldElement::from_bytes(&A_BYTES);
        let asq = FieldElement::from_bytes(&ASQ_BYTES);
        assert_eq!(asq, a.square());
        assert_eq!(asq, a.pow2k(1));
    }

    #[test]
    fn a_square2_is_twice_asq() {
        let a = FieldElement::from_bytes(&A_BYTES);
        let asq = FieldElement::from_bytes(&ASQ_BYTES);
        assert_eq!(a.square2(), &asq + &asq);
    }

    #[test]
    fn a_inverted_is_ainv() {
        let a = FieldElement::from_bytes(&A_BYTES);
        let ainv = FieldElement::from_bytes(&AINV_BYTES);
        let should_be_inverse = a.invert();
        assert_eq!(ainv, should_be_inverse);
        assert_eq!(should_be_inverse.to_bytes(), AINV_BYTES);
        assert_eq!(FieldElement::ONE, &a * &should_be_inverse);
    }

    #[test]
    fn a_to_the_p34_is_ap34() {
        let a = FieldElement::from_bytes(&A_BYTES);
        let ap34 = FieldElement::from_bytes(&AP34_BYTES);
        assert_eq!(ap34, a.pow_p34());
        assert_eq!(a.pow_p34().to_bytes(), AP34_BYTES);
        assert_eq!(ap34, pow_p34_bit_by_bit(&a));
    }

    // -- The exponentiation chain ---------------------------------------------

    #[test]
    fn pow_p34_matches_the_exponent_bit_by_bit() {
        let mut rng = StdRng::seed_from_u64(1);
        for x in samples(&mut rng, 40) {
            assert_eq!(x.pow_p34(), pow_p34_bit_by_bit(&x), "{:?}", x);
        }
    }

    #[test]
    fn pow_p34_of_small_elements() {
        assert_eq!(FieldElement::ZERO.pow_p34(), FieldElement::ZERO);
        assert_eq!(FieldElement::ONE.pow_p34(), FieldElement::ONE);
        // (p - 3)/4 is odd, so (-1)^((p - 3)/4) = -1.
        assert_eq!(FieldElement::MINUS_ONE.pow_p34(), FieldElement::MINUS_ONE);
    }

    // -- Inversion ------------------------------------------------------------

    #[test]
    fn invert_gives_the_inverse() {
        let mut rng = StdRng::seed_from_u64(2);
        for x in samples(&mut rng, 200) {
            let inverse = x.invert();
            if bool::from(x.is_zero()) {
                assert_eq!(inverse, FieldElement::ZERO);
            } else {
                assert_eq!(&x * &inverse, FieldElement::ONE, "{:?}", x);
                assert_eq!(inverse.invert(), x);
            }
        }
        assert_eq!(FieldElement::ONE.invert(), FieldElement::ONE);
        assert_eq!(FieldElement::MINUS_ONE.invert(), FieldElement::MINUS_ONE);
        // 2·(p + 1)/2 = p + 1 = 1.
        let half = small(2).invert();
        assert_eq!(&half + &half, FieldElement::ONE);
    }

    #[test]
    fn invert_of_a_product_is_the_product_of_inverses() {
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..100 {
            let (a, b) = (random(&mut rng), random(&mut rng));
            assert_eq!((&a * &b).invert(), &a.invert() * &b.invert());
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn batch_invert_matches_invert() {
        let mut rng = StdRng::seed_from_u64(4);
        for len in [0usize, 1, 2, 3, 16, 33] {
            let inputs: Vec<FieldElement> = (0..len).map(|_| random(&mut rng)).collect();
            let mut batch = inputs.clone();
            FieldElement::batch_invert(&mut batch);
            assert_eq!(batch.len(), len);
            for (input, inverse) in inputs.iter().zip(&batch) {
                assert_eq!(*inverse, input.invert());
                assert_eq!(input * inverse, FieldElement::ONE);
            }
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn batch_invert_leaves_zeros_alone() {
        let mut rng = StdRng::seed_from_u64(5);
        // Zeros in every position, including in representations that are not all-zero limbs.
        for zeros in 0u32..32 {
            let inputs: Vec<FieldElement> = (0..5)
                .map(|i| match (zeros >> i) & 1 {
                    1 if i % 2 == 0 => FieldElement::ZERO,
                    1 => FieldElement::from_limbs(P),
                    _ => random(&mut rng),
                })
                .collect();
            let mut batch = inputs.clone();
            FieldElement::batch_invert(&mut batch);
            for (input, inverse) in inputs.iter().zip(&batch) {
                assert_eq!(*inverse, input.invert());
                if bool::from(input.is_zero()) {
                    assert_eq!(inverse.0, input.0);
                }
            }
        }
    }

    // -- Square roots ---------------------------------------------------------

    #[test]
    fn sqrt_ratio_cases() {
        let zero = FieldElement::ZERO;
        let one = FieldElement::ONE;
        let two = small(2);
        let four = small(4);
        let minus_four = -&four;

        // 0/0 counts as the square of 0.
        let (was_square, r) = FieldElement::sqrt_ratio(&zero, &zero);
        assert!(bool::from(was_square));
        assert_eq!(r, zero);

        // 0/1 is the square of 0.
        let (was_square, r) = FieldElement::sqrt_ratio(&zero, &one);
        assert!(bool::from(was_square));
        assert_eq!(r, zero);

        // 1/0 is not a square, and the root is reported as 0.
        let (was_square, r) = FieldElement::sqrt_ratio(&one, &zero);
        assert!(!bool::from(was_square));
        assert_eq!(r, zero);

        // 4/1 is the square of 2, which is not negative.
        let (was_square, r) = FieldElement::sqrt_ratio(&four, &one);
        assert!(bool::from(was_square));
        assert_eq!(r, two);
        assert!(!bool::from(r.is_negative()));

        // 1/4 is the square of 1/2 = (p + 1)/2 and of -1/2 = (p - 1)/2; which is even?
        let (was_square, r) = FieldElement::sqrt_ratio(&one, &four);
        assert!(bool::from(was_square));
        assert_eq!(&r.square() * &four, one);
        assert!(!bool::from(r.is_negative()));

        // -4/1 is not a square, since -1 is not; the root returned is that of 4.
        let (was_square, r) = FieldElement::sqrt_ratio(&minus_four, &one);
        assert!(!bool::from(was_square));
        assert_eq!(r, two);

        // The roots of 1 are 1 and p - 1, and it is 1 that is odd: +sqrt(1) = -1.
        let (was_square, r) = FieldElement::sqrt_ratio(&one, &one);
        assert!(bool::from(was_square));
        assert_eq!(r, FieldElement::MINUS_ONE);

        // -1 is not a square; the root returned is that of 1.
        let (was_square, r) = FieldElement::sqrt_ratio(&FieldElement::MINUS_ONE, &one);
        assert!(!bool::from(was_square));
        assert_eq!(r, FieldElement::MINUS_ONE);
    }

    #[test]
    fn sqrt_ratio_round_trips() {
        let mut rng = StdRng::seed_from_u64(6);
        for _ in 0..300 {
            let a = random(&mut rng);
            let v = random(&mut rng);
            if bool::from(a.is_zero() | v.is_zero()) {
                continue;
            }
            // |a| is the root that has to come back.
            let mut abs_a = a;
            abs_a.conditional_negate(a.is_negative());
            assert!(!bool::from(abs_a.is_negative()));

            // u/v = a² is a square.
            let u = &a.square() * &v;
            let (was_square, r) = FieldElement::sqrt_ratio(&u, &v);
            assert!(bool::from(was_square));
            assert_eq!(r, abs_a);
            assert_eq!(&r.square() * &v, u);

            // u/v = -a² is not, and the root of a² is returned with the flag down.
            let minus_u = -&u;
            let (was_square, r) = FieldElement::sqrt_ratio(&minus_u, &v);
            assert!(!bool::from(was_square));
            assert_eq!(r, abs_a);
            assert_eq!(&r.square() * &v, u);
        }
    }

    #[test]
    fn sqrt_ratio_of_arbitrary_ratios() {
        let mut rng = StdRng::seed_from_u64(7);
        let (mut squares, mut nonsquares) = (0, 0);
        for _ in 0..300 {
            let (u, v) = (random(&mut rng), random(&mut rng));
            let (was_square, r) = FieldElement::sqrt_ratio(&u, &v);
            assert!(!bool::from(r.is_negative()));

            // v·r² is u or -u, and the flag says which.
            let check = &v * &r.square();
            if bool::from(was_square) {
                assert_eq!(check, u);
                squares += 1;
            } else {
                assert_eq!(check, -&u);
                nonsquares += 1;
            }

            // The flag is Euler's criterion for u·v.
            let uv = &u * &v;
            let legendre = &uv.pow_p34().square() * &uv;
            let expected = if bool::from(was_square) {
                FieldElement::ONE
            } else {
                FieldElement::MINUS_ONE
            };
            assert_eq!(legendre, expected);
        }
        // Half of all ratios are squares.
        assert!(squares > 100 && nonsquares > 100);
    }

    #[test]
    fn invsqrt_cases() {
        let (was_square, r) = FieldElement::ZERO.invsqrt();
        assert!(!bool::from(was_square));
        assert_eq!(r, FieldElement::ZERO);

        // +sqrt(1) is p - 1, the even one of the two roots.
        let (was_square, r) = FieldElement::ONE.invsqrt();
        assert!(bool::from(was_square));
        assert_eq!(r, FieldElement::MINUS_ONE);

        let mut rng = StdRng::seed_from_u64(8);
        for _ in 0..100 {
            let x = random(&mut rng);
            let square = x.square();
            let (was_square, r) = square.invsqrt();
            assert!(bool::from(was_square));
            assert!(!bool::from(r.is_negative()));
            assert_eq!(&r.square() * &square, FieldElement::ONE);

            let (was_square, r) = (-&square).invsqrt();
            assert!(!bool::from(was_square));
            assert_eq!(&r.square() * &square, FieldElement::ONE);
        }
    }

    // -- Algebra --------------------------------------------------------------

    #[test]
    fn ring_laws() {
        let mut rng = StdRng::seed_from_u64(9);
        for _ in 0..300 {
            let (a, b, c) = (random(&mut rng), random(&mut rng), random(&mut rng));

            assert_eq!(&a + &b, &b + &a);
            assert_eq!(&a * &b, &b * &a);
            assert_eq!(&(&a + &b) + &c, &a + &(&b + &c));
            assert_eq!(&(&a * &b) * &c, &a * &(&b * &c));

            // Distributivity, with the sums fed to the multiplication unreduced.
            assert_eq!(&a * &(&b + &c), &(&a * &b) + &(&a * &c));
            assert_eq!(&(&a - &b) * &c, &(&a * &c) - &(&b * &c));

            assert_eq!(&(&a - &b) + &b, a);
            assert_eq!(&a + &(-&a), FieldElement::ZERO);
            assert_eq!(-&(-&a), a);
            assert_eq!(&a - &b, -&(&b - &a));

            assert_eq!(&a * &FieldElement::ONE, a);
            assert_eq!(&a * &FieldElement::ZERO, FieldElement::ZERO);
            assert_eq!(&a * &FieldElement::MINUS_ONE, -&a);
        }
    }

    #[test]
    fn square_matches_mul() {
        let mut rng = StdRng::seed_from_u64(10);
        for a in samples(&mut rng, 500) {
            assert_eq!(a.square(), &a * &a, "{:?}", a);
            assert_eq!(a.square2(), &(&a * &a) + &(&a * &a));
            assert_eq!(a.pow2k(3), a.square().square().square());
        }
        let (a, b) = (random(&mut rng), random(&mut rng));
        // (a + b)² = a² + 2ab + b²
        let ab = &a * &b;
        assert_eq!(
            (&a + &b).square(),
            &(&a.square() + &b.square()) + &(&ab + &ab)
        );
    }

    #[test]
    fn mul_small_matches_mul() {
        let mut rng = StdRng::seed_from_u64(11);
        for a in samples(&mut rng, 100) {
            let c = rng.next_u32();
            assert_eq!(a.mul_small(c), &a * &small(u64::from(c)));
            assert_eq!(a.mul_small(0), FieldElement::ZERO);
            assert_eq!(a.mul_small(1), a);
        }
    }

    // -- Comparison and sign ---------------------------------------------------

    #[test]
    fn equality_is_of_values_not_limbs() {
        let mut rng = StdRng::seed_from_u64(12);
        for a in samples(&mut rng, 100) {
            let b = &a + &FieldElement::ONE;
            assert_ne!(a, b);
            assert!(!bool::from(a.ct_eq(&b)));

            // The same value with multiples of p in its limbs.
            for multiple in [1, 2, 15, 31] {
                let shifted = shifted_by_p(&a, multiple);
                assert_ne!(shifted.0, a.0);
                assert_eq!(shifted, a);
                assert!(bool::from(shifted.ct_eq(&a)));
                assert!(!bool::from(shifted.ct_eq(&b)));
                assert_eq!(shifted.is_zero().unwrap_u8(), a.is_zero().unwrap_u8());
                assert_eq!(
                    shifted.is_negative().unwrap_u8(),
                    a.is_negative().unwrap_u8()
                );
            }
        }
    }

    #[test]
    fn comparison_of_unreduced_values() {
        // Sums and differences at the loose bound and beyond: equality, zero test and sign
        // must agree with the reduced value whatever the limbs are.
        let mut rng = StdRng::seed_from_u64(13);
        for _ in 0..300 {
            let terms: Vec<FieldElement> = (0..8)
                .map(|_| {
                    let x = random(&mut rng);
                    // A tight representation with large limbs.
                    shifted_by_p(&x, rng.random_range(0..2))
                })
                .collect();
            let mut unreduced = terms[0];
            let mut reduced = FieldElement::from_bytes(&terms[0].to_bytes());
            for term in &terms[1..] {
                unreduced += term;
                reduced = FieldElement::from_bytes(&(&reduced + term).to_bytes());
            }

            assert_eq!(unreduced, reduced);
            assert_eq!(unreduced.to_bytes(), reduced.to_bytes());
            assert_eq!(unreduced.is_negative().unwrap_u8(), reduced.0[0] as u8 & 1);
            assert!(bool::from((&unreduced - &reduced).is_zero()));
            assert!(bool::from((&unreduced - &unreduced).is_zero()));
            assert_eq!(
                (&unreduced - &unreduced).is_negative().unwrap_u8(),
                0,
                "zero is not negative"
            );

            // Arbitrary limbs, far past any bound.
            let wild = FieldElement::from_limbs(core::array::from_fn(|_| rng.next_u64()));
            let tamed = FieldElement::from_bytes(&wild.to_bytes());
            assert_eq!(wild, tamed);
            assert_eq!(wild.is_negative().unwrap_u8(), tamed.0[0] as u8 & 1);
            assert_eq!(wild.is_zero().unwrap_u8(), tamed.is_zero().unwrap_u8());
        }
    }

    #[test]
    fn zero_has_many_faces() {
        let zero = FieldElement::ZERO;
        assert!(bool::from(zero.is_zero()));
        assert!(!bool::from(zero.is_negative()));
        assert!(!bool::from(FieldElement::ONE.is_zero()));
        assert!(!bool::from(FieldElement::MINUS_ONE.is_zero()));

        for multiple in [1, 2, 32, 255] {
            let face = shifted_by_p(&zero, multiple);
            assert!(bool::from(face.is_zero()), "{} p", multiple);
            assert!(!bool::from(face.is_negative()), "{} p", multiple);
            assert_eq!(face, zero);
        }
        assert!(bool::from((-&zero).is_zero()));
        assert!(bool::from((&zero - &zero).is_zero()));
    }

    #[test]
    fn is_negative_is_the_parity_of_the_residue() {
        assert!(!bool::from(FieldElement::ZERO.is_negative()));
        assert!(bool::from(FieldElement::ONE.is_negative()));
        assert!(!bool::from(small(2).is_negative()));
        // p - 1 is even, p - 2 is odd.
        assert!(!bool::from(FieldElement::MINUS_ONE.is_negative()));
        assert!(bool::from((-&small(2)).is_negative()));

        // p + 1 has an even low limb and an odd residue.
        let p_plus_one = shifted_by_p(&FieldElement::ONE, 1);
        assert_eq!(p_plus_one.0[0] & 1, 0);
        assert!(bool::from(p_plus_one.is_negative()));

        // Exactly one of x and -x is negative, unless x is zero.
        let mut rng = StdRng::seed_from_u64(14);
        for _ in 0..200 {
            let x = random(&mut rng);
            if !bool::from(x.is_zero()) {
                assert_ne!(x.is_negative().unwrap_u8(), (-&x).is_negative().unwrap_u8());
            }
        }
    }

    #[test]
    fn conditional_negate_negates_on_choice() {
        let one = FieldElement::ONE;
        let minus_one = FieldElement::MINUS_ONE;

        let mut x = one;
        x.conditional_negate(Choice::from(1));
        assert_eq!(x, minus_one);
        x.conditional_negate(Choice::from(0));
        assert_eq!(x, minus_one);
        x.conditional_negate(Choice::from(1));
        assert_eq!(x, one);
    }

    // -- Encoding ---------------------------------------------------------------

    #[test]
    fn encoding_of_p_and_its_neighbours() {
        let mut p = [0xffu8; 56];
        p[28] = 0xfe;

        // p = 0
        assert_eq!(FieldElement::from_bytes(&p).to_bytes(), [0u8; 56]);
        assert_eq!(FieldElement::from_bytes(&p), FieldElement::ZERO);

        // p + 1 = 1
        let mut p_plus_one = [0xffu8; 56];
        p_plus_one[..28].fill(0);
        assert_eq!(
            FieldElement::from_bytes(&p_plus_one).to_bytes(),
            FieldElement::ONE.to_bytes()
        );
        assert_eq!(FieldElement::from_bytes(&p_plus_one), FieldElement::ONE);

        // p - 1 stays
        let mut p_minus_one = p;
        p_minus_one[0] = 0xfe;
        assert_eq!(
            FieldElement::from_bytes(&p_minus_one).to_bytes(),
            p_minus_one
        );
        assert_eq!(
            FieldElement::from_bytes(&p_minus_one),
            FieldElement::MINUS_ONE
        );

        // 2^448 - 1 = 2^224
        let mut two_224 = [0u8; 56];
        two_224[28] = 1;
        assert_eq!(FieldElement::from_bytes(&[0xff; 56]).to_bytes(), two_224);
    }

    #[test]
    fn encoding_round_trips_for_canonical_values() {
        let mut rng = StdRng::seed_from_u64(15);
        for _ in 0..500 {
            let x = random(&mut rng);
            let bytes = x.to_bytes();
            // Every operation returns a value whose encoding decodes to itself.
            for y in [x, x.square(), -&x, &x - &x, x.invert()] {
                let encoded = y.to_bytes();
                assert_eq!(FieldElement::from_bytes(&encoded).to_bytes(), encoded);
                assert_eq!(FieldElement::from_bytes(&encoded), y);
            }
            assert_eq!(FieldElement::from_bytes(&bytes).to_bytes(), bytes);
        }
    }
}
