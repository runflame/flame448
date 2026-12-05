//! Signed integers whose absolute value fits in 64 bits, with arithmetic
//! that never leaves that range.
use core::ops::{Add, Mul, Neg};
use decaf448::scalar::Scalar;
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConditionallySelectable};

/// A signed integer in the range `[-(2^64 - 1), 2^64 - 1]`.
///
/// Quantities of the Cloak protocol are integers of this kind.  Addition
/// and multiplication return `None` when the result would leave the range,
/// so a value of this type always converts to a [`Scalar`] without wrapping
/// around the order of the group: a non-negative integer `x` becomes the
/// scalar `x`, and a negative integer `-x` becomes `l - x`, where `l` is the
/// order of the decaf448 group, a little below `2^446`.
///
/// With serde an integer is written as its `i128`.  Reading one checks the
/// range and fails for an `i128` outside it, so that the range holds for
/// every value of the type, wherever it came from.
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "Unchecked")]
pub struct SignedInteger(i128);

/// What a `SignedInteger` looks like to serde: the same newtype of an
/// `i128`, before its range has been checked.
#[derive(Deserialize)]
#[serde(rename = "SignedInteger")]
struct Unchecked(i128);

impl TryFrom<Unchecked> for SignedInteger {
    type Error = &'static str;

    fn try_from(x: Unchecked) -> Result<SignedInteger, Self::Error> {
        SignedInteger::in_range(x.0).ok_or("an integer outside the range of a SignedInteger")
    }
}

/// The largest absolute value a `SignedInteger` can have.
const MAX_MAGNITUDE: i128 = u64::MAX as i128;

impl SignedInteger {
    /// Returns `Some(x)` if the integer is not negative, and `None`
    /// otherwise.
    pub fn to_u64(&self) -> Option<u64> {
        u64::try_from(self.0).ok()
    }

    /// Converts the integer to a [`Scalar`].
    pub fn to_scalar(self) -> Scalar {
        self.into()
    }

    /// Wraps `x` if it lies in the range of the type.
    fn in_range(x: i128) -> Option<SignedInteger> {
        if (-MAX_MAGNITUDE..=MAX_MAGNITUDE).contains(&x) {
            Some(SignedInteger(x))
        } else {
            None
        }
    }
}

impl From<u64> for SignedInteger {
    fn from(u: u64) -> SignedInteger {
        SignedInteger(u as i128)
    }
}

impl From<SignedInteger> for Scalar {
    fn from(value: SignedInteger) -> Scalar {
        // The absolute value is far below the order of the group, so
        // negating it in the scalar field loses nothing: the two signs of
        // one magnitude give two different scalars, `x` and `l - x`.
        let magnitude = Scalar::from(value.0.unsigned_abs());
        if value.0 < 0 {
            -magnitude
        } else {
            magnitude
        }
    }
}

impl Add for SignedInteger {
    type Output = Option<SignedInteger>;

    /// Returns the sum, or `None` if it is out of range.
    fn add(self, rhs: SignedInteger) -> Option<SignedInteger> {
        self.0.checked_add(rhs.0).and_then(SignedInteger::in_range)
    }
}

impl Mul for SignedInteger {
    type Output = Option<SignedInteger>;

    /// Returns the product, or `None` if it is out of range.
    fn mul(self, rhs: SignedInteger) -> Option<SignedInteger> {
        // The product of two magnitudes just below 2^64 does not fit in an
        // `i128`, hence the checked multiplication.
        self.0.checked_mul(rhs.0).and_then(SignedInteger::in_range)
    }
}

impl ConditionallySelectable for SignedInteger {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        SignedInteger(i128::conditional_select(&a.0, &b.0, choice))
    }
}

impl Neg for SignedInteger {
    type Output = SignedInteger;

    fn neg(self) -> SignedInteger {
        // Every value of the type lies in the range: the conversions, the
        // arithmetic and the reading with serde all see to it.  The range
        // is symmetric, so the negative lies in it too.  In particular
        // the integer is never `i128::MIN`, the one `i128` that cannot be
        // negated.
        SignedInteger(-self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use decaf448::constants::BASEPOINT_ORDER;

    fn int(x: u64) -> SignedInteger {
        SignedInteger::from(x)
    }

    /// The little-endian bytes of `l - x`, computed on bytes alone.
    fn order_minus(x: u64) -> [u8; 56] {
        let mut bytes = BASEPOINT_ORDER;
        let mut borrow = 0i16;
        for (i, byte) in bytes.iter_mut().enumerate() {
            let x_byte = if i < 8 { (x >> (8 * i)) as u8 } else { 0 };
            let diff = *byte as i16 - x_byte as i16 - borrow;
            borrow = (diff < 0) as i16;
            *byte = (diff + 256 * borrow) as u8;
        }
        assert_eq!(borrow, 0);
        bytes
    }

    #[test]
    fn add_overflow() {
        let max = int(u64::MAX);

        assert_eq!(max + int(0), Some(max));
        assert_eq!(max + int(1), None);
        assert_eq!(max + max, None);

        // The lower end of the range mirrors the upper one.
        assert_eq!(-max + int(0), Some(-max));
        assert_eq!(-max + -int(1), None);
        assert_eq!(-max + -max, None);

        // Opposite signs cancel and never overflow.
        assert_eq!(max + -max, Some(int(0)));
        assert_eq!(max + -int(1), Some(int(u64::MAX - 1)));
        assert_eq!(-max + int(1), Some(-int(u64::MAX - 1)));
        assert_eq!(int(u64::MAX - 1) + int(1), Some(max));
    }

    #[test]
    fn mul_overflow() {
        let max = int(u64::MAX);

        assert_eq!(max * int(1), Some(max));
        assert_eq!(max * -int(1), Some(-max));
        assert_eq!(-max * -int(1), Some(max));
        assert_eq!(max * int(0), Some(int(0)));

        assert_eq!(max * int(2), None);
        assert_eq!(max * -int(2), None);
        assert_eq!(max * max, None);
        assert_eq!(max * -max, None);
        assert_eq!(-max * -max, None);

        // 2^32 * 2^32 is the smallest power of two out of range.
        assert_eq!(int(1 << 32) * int(1 << 32), None);
        assert_eq!(int((1 << 32) - 1) * int((1 << 32) + 1), Some(int(u64::MAX)));
    }

    #[test]
    fn to_u64_is_defined_for_non_negative_integers() {
        assert_eq!(int(0).to_u64(), Some(0));
        assert_eq!((-int(0)).to_u64(), Some(0));
        assert_eq!(int(7).to_u64(), Some(7));
        assert_eq!(int(u64::MAX).to_u64(), Some(u64::MAX));

        assert_eq!((-int(1)).to_u64(), None);
        assert_eq!((-int(u64::MAX)).to_u64(), None);
    }

    #[test]
    fn negation() {
        assert_eq!(-int(0), int(0));
        assert_ne!(-int(1), int(1));
        assert_eq!(-(-int(5)), int(5));
        assert_eq!(-(-int(u64::MAX)), int(u64::MAX));
        assert!(-int(1) < int(0));
        assert!(-int(u64::MAX) < -int(1));
        assert!(int(1) < int(u64::MAX));
    }

    #[test]
    fn non_negative_integers_become_the_same_scalars() {
        for x in [0, 1, 2, 255, 256, 1 << 32, u64::MAX - 1, u64::MAX] {
            assert_eq!(int(x).to_scalar(), Scalar::from(x));
            assert_eq!(Scalar::from(int(x)), Scalar::from(x));

            // The 64-bit value fills the low eight bytes of the 56.
            let bytes = int(x).to_scalar().to_bytes();
            assert_eq!(bytes[..8], x.to_le_bytes());
            assert_eq!(bytes[8..], [0u8; 48]);
        }
    }

    #[test]
    fn negative_integers_become_the_order_minus_the_magnitude() {
        for x in [1, 2, 255, 256, 1 << 32, u64::MAX - 1, u64::MAX] {
            let scalar = (-int(x)).to_scalar();

            assert_eq!(scalar.to_bytes(), order_minus(x));
            assert_eq!(scalar + Scalar::from(x), Scalar::ZERO);
            assert_eq!(scalar, -Scalar::from(x));

            // The order has 446 bits and the magnitude at most 64, so the
            // difference is nowhere near the 64-bit range: its top byte
            // is still that of the order.
            assert_ne!(scalar.to_bytes()[8..], [0u8; 48]);
            assert_eq!(scalar.to_bytes()[55], BASEPOINT_ORDER[55]);
            assert_eq!(BASEPOINT_ORDER[55], 0x3f);
        }
    }

    #[test]
    fn conversion_to_scalar_respects_arithmetic() {
        let cases = [
            (int(5), int(7)),
            (int(5), -int(7)),
            (-int(5), -int(7)),
            (int(u64::MAX), -int(u64::MAX)),
            (int(u64::MAX - 5), int(5)),
            (-int(1 << 63), -int((1 << 63) - 1)),
        ];
        for (a, b) in cases {
            let sum = (a + b).expect("the sum is in range");
            assert_eq!(sum.to_scalar(), a.to_scalar() + b.to_scalar());
            assert_eq!((-a).to_scalar(), -a.to_scalar());
        }

        let cases = [
            (int(5), int(7)),
            (int(5), -int(7)),
            (-int(5), -int(7)),
            (int(1 << 31), -int(1 << 32)),
        ];
        for (a, b) in cases {
            let product = (a * b).expect("the product is in range");
            assert_eq!(product.to_scalar(), a.to_scalar() * b.to_scalar());
        }
    }

    #[test]
    fn conditional_selection() {
        let (a, b) = (int(3), -int(u64::MAX));

        assert_eq!(SignedInteger::conditional_select(&a, &b, 0.into()), a);
        assert_eq!(SignedInteger::conditional_select(&a, &b, 1.into()), b);

        let (mut x, mut y) = (a, b);
        SignedInteger::conditional_swap(&mut x, &mut y, 0.into());
        assert_eq!((x, y), (a, b));
        SignedInteger::conditional_swap(&mut x, &mut y, 1.into());
        assert_eq!((x, y), (b, a));

        let mut z = a;
        z.conditional_assign(&b, 0.into());
        assert_eq!(z, a);
        z.conditional_assign(&b, 1.into());
        assert_eq!(z, b);
    }

    #[test]
    fn serde_roundtrip() {
        for value in [int(0), int(1), -int(1), int(u64::MAX), -int(u64::MAX)] {
            let bytes = bincode::serialize(&value).expect("serialization");
            // Written as an i128.
            assert_eq!(bytes.len(), 16);
            let back: SignedInteger = bincode::deserialize(&bytes).expect("deserialization");
            assert_eq!(back, value);
        }

        let bytes = bincode::serialize(&-int(2)).expect("serialization");
        assert_eq!(bytes, (-2i128).to_le_bytes());
    }

    // Reading an integer checks its range.  The bytes of an integer that
    // no arithmetic of this type could have produced are refused; among
    // them is `i128::MIN`, which has no negative.
    #[test]
    fn integers_out_of_range_are_not_read() {
        let read = |x: i128| bincode::deserialize::<SignedInteger>(&x.to_le_bytes());
        let max = i128::from(u64::MAX);

        // Both ends of the range are read, and what lies between them.
        assert_eq!(read(max).expect("in range"), int(u64::MAX));
        assert_eq!(read(-max).expect("in range"), -int(u64::MAX));
        assert_eq!(read(0).expect("in range"), int(0));
        assert_eq!(read(-1).expect("in range"), -int(1));

        // Nothing beyond them is.
        let beyond = [
            max + 1,
            -max - 1,
            max + 5,
            1 << 100,
            -(1 << 100),
            i128::MAX,
            i128::MIN + 1,
            i128::MIN,
        ];
        for x in beyond {
            assert!(read(x).is_err(), "{x} was read");
        }
    }

    // Whatever is read can be negated, and the negative converts to the
    // negated scalar.  When integers were read without a check, the
    // negation of `i128::MIN` overflowed.
    #[test]
    fn integers_that_are_read_can_be_negated() {
        let max = i128::from(u64::MAX);
        let candidates = [
            i128::MIN,
            i128::MIN + 1,
            -max - 1,
            -max,
            -1,
            0,
            max,
            max + 1,
            i128::MAX,
        ];
        let mut read = 0;
        for x in candidates {
            if let Ok(value) = bincode::deserialize::<SignedInteger>(&x.to_le_bytes()) {
                assert_eq!(-(-value), value);
                assert_eq!((-value).to_scalar(), -value.to_scalar());
                read += 1;
            }
        }
        assert_eq!(read, 4);
    }

    // No value of the type lies outside its range: reading one is
    // refused, and the arithmetic does not leave the range.  The
    // arithmetic does not rely on that, though.  An integer outside the
    // range, which only code of this module can make, is not cut down to
    // 64 bits: it becomes the scalar of the same value and has no `u64`
    // form, and sums and products are checked against the range as
    // always.
    #[test]
    fn integers_out_of_range_are_not_truncated() {
        let raw = SignedInteger;
        let two_to_64 = 1i128 << 64;

        assert_eq!(raw(two_to_64).to_u64(), None);
        assert_eq!(raw(two_to_64 + 5).to_u64(), None);
        assert_eq!(raw(two_to_64).to_scalar(), Scalar::from(1u128 << 64));
        assert_eq!(raw(-two_to_64).to_scalar(), -Scalar::from(1u128 << 64));
        assert_eq!(
            raw(i128::MAX).to_scalar(),
            Scalar::from(i128::MAX.unsigned_abs())
        );
        assert_eq!(
            raw(i128::MIN).to_scalar(),
            -Scalar::from(i128::MIN.unsigned_abs())
        );

        assert_eq!(raw(two_to_64) + int(0), None);
        assert_eq!(raw(two_to_64) + -int(1), Some(int(u64::MAX)));
        assert_eq!(raw(two_to_64) * int(1), None);
        assert_eq!(raw(i128::MAX) + int(1), None);
        assert_eq!(raw(i128::MAX) * int(2), None);
        assert_eq!(raw(i128::MIN) + int(0), None);
        assert_eq!(raw(i128::MIN) + -int(1), None);
        assert_eq!(raw(i128::MIN) * -int(1), None);
        assert_eq!(raw(i128::MIN).to_u64(), None);
    }
}
