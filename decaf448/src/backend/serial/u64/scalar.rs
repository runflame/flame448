// This module is based on work by Andrew Moon on scalar arithmetic in
// curve25519-dalek. The modulus, radix and reduction bounds here are for decaf448.

//! Scalars modulo the group order, unpacked into eight 56-bit limbs.
//!
//! The order of the decaf448 group is the 446-bit prime
//!
//! ```text
//! ℓ = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885
//! ```
//!
//! and [`Scalar56`] is the form in which integers are added and multiplied
//! modulo ℓ: eight `u64` limbs, least significant first, in radix 2^56.
//!
//! # Why 56 bits
//!
//! Eight limbs of 56 bits are 448 bits, the size of the 56-byte encoding of
//! a scalar.  A limb is therefore seven whole bytes of the encoding, and
//! packing never moves bits from one limb to another.  A wide input of 112
//! bytes is two such halves.
//!
//! The limbs also suit the reduction.  Products are reduced by Montgomery's
//! method with the radix R = 2^448, one limb at a time, and R exceeds ℓ by
//! two bits: enough for the result of a reduction, which is below 2ℓ, to fit
//! in the eight limbs before the final subtraction.
//!
//! # Bounds
//!
//! The routines below state their requirements with two terms.
//!
//! * A value is *limb-bounded* if each of its limbs is below 2^56, so that
//!   the value is below 2^448.  [`Scalar56::from_bytes`] returns exactly the
//!   limb-bounded values.
//! * A value is *reduced* if it is limb-bounded and below ℓ.  Its top limb
//!   is then below 2^54.  Every arithmetic routine returns a reduced value.
//!
//! No intermediate result overflows.  A column of the schoolbook product of
//! two limb-bounded values is a sum of at most eight products below 2^112,
//! so it is below 2^115.  The reduction adds to a column at most eight more
//! products of that size and a carry below 2^61, which stays below 2^117
//! and far inside a `u128`.
//!
//! # Constant time
//!
//! Nothing in this module branches on, or indexes memory by, the value of a
//! scalar.  The one conditional step, adding ℓ back after a subtraction
//! that went negative, selects its addend through `subtle`.

use core::fmt::Debug;
use core::ops::{Index, IndexMut};

use subtle::Choice;
use subtle::ConditionallySelectable;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use super::constants;

/// The 56 bits of a limb.
const MASK: u64 = (1u64 << 56) - 1;

/// An integer modulo the group order ℓ, as eight 56-bit limbs in
/// little-endian order.
///
/// See the [module documentation](self) for the bounds that the limbs obey.
#[derive(Copy, Clone)]
pub struct Scalar56(pub [u64; 8]);

impl Debug for Scalar56 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Scalar56({:x?})", self.0)
    }
}

#[cfg(feature = "zeroize")]
impl Zeroize for Scalar56 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Index<usize> for Scalar56 {
    type Output = u64;
    fn index(&self, index: usize) -> &u64 {
        &self.0[index]
    }
}

impl IndexMut<usize> for Scalar56 {
    fn index_mut(&mut self, index: usize) -> &mut u64 {
        &mut self.0[index]
    }
}

/// The full 128-bit product of two limbs.
#[inline(always)]
fn m(x: u64, y: u64) -> u128 {
    (x as u128) * (y as u128)
}

impl Scalar56 {
    /// The scalar 0.
    pub const ZERO: Scalar56 = Scalar56([0; 8]);

    /// Unpacks 56 little-endian bytes, a 448-bit integer, into limbs.
    ///
    /// The integer is not reduced: the result is limb-bounded, and it is
    /// reduced only if the integer was below ℓ to begin with.
    pub fn from_bytes(bytes: &[u8; 56]) -> Scalar56 {
        let mut limbs = [0u64; 8];
        for (limb, seven_bytes) in limbs.iter_mut().zip(bytes.chunks_exact(7)) {
            for (j, byte) in seven_bytes.iter().enumerate() {
                *limb |= u64::from(*byte) << (8 * j);
            }
        }
        Scalar56(limbs)
    }

    /// Reduces 112 little-endian bytes, an 896-bit integer, modulo ℓ.
    ///
    /// Every input is accepted and the result is reduced.
    pub fn from_bytes_wide(bytes: &[u8; 112]) -> Scalar56 {
        let mut lo = [0u8; 56];
        let mut hi = [0u8; 56];
        lo.copy_from_slice(&bytes[..56]);
        hi.copy_from_slice(&bytes[56..]);

        // The input is lo + hi * R with R = 2^448.  A Montgomery product
        // divides by R once, so multiplying lo by (R mod l) leaves lo, and
        // multiplying hi by (R^2 mod l) leaves hi * R; both come out reduced.
        let lo = Scalar56::montgomery_mul(&Scalar56::from_bytes(&lo), &constants::R);
        let hi = Scalar56::montgomery_mul(&Scalar56::from_bytes(&hi), &constants::RR);

        Scalar56::add(&lo, &hi)
    }

    /// Packs the limbs into 56 little-endian bytes.
    ///
    /// The value must be limb-bounded: bits above the 56th of a limb are
    /// dropped.  The bytes are a canonical scalar encoding exactly when the
    /// value is reduced.
    pub fn as_bytes(&self) -> [u8; 56] {
        let mut bytes = [0u8; 56];
        for (limb, seven_bytes) in self.0.iter().zip(bytes.chunks_exact_mut(7)) {
            for (j, byte) in seven_bytes.iter_mut().enumerate() {
                *byte = (*limb >> (8 * j)) as u8;
            }
        }
        bytes
    }

    /// Computes `a + b` (mod ℓ).
    ///
    /// Both inputs must be reduced; the result is reduced.
    pub fn add(a: &Scalar56, b: &Scalar56) -> Scalar56 {
        // a + b < 2l < 2^447, so the top limb absorbs the last carry.
        let mut sum = Scalar56::ZERO;
        let mut carry = 0u64;
        for i in 0..8 {
            let t = a[i] + b[i] + carry;
            sum[i] = t & MASK;
            carry = t >> 56;
        }

        // The sum is in [0, 2l): subtracting l leaves it in [-l, l), which
        // `sub` brings back into [0, l).
        Scalar56::sub(&sum, &constants::L)
    }

    /// Computes `a - b` (mod ℓ).
    ///
    /// The inputs must be limb-bounded with −ℓ ≤ `a - b` < ℓ, as they are when
    /// both are reduced; the result is reduced.
    pub fn sub(a: &Scalar56, b: &Scalar56) -> Scalar56 {
        // Subtract limb by limb in wrapping arithmetic.  The operands of a
        // limb subtraction are below 2^57, so a negative result is the only
        // way for bit 63 to be set: that bit is the borrow.
        let mut difference = Scalar56::ZERO;
        let mut borrow = 0u64;
        for i in 0..8 {
            let t = a[i].wrapping_sub(b[i] + borrow);
            difference[i] = t & MASK;
            borrow = t >> 63;
        }

        // A final borrow means that the limbs hold a - b + 2^448.  Adding l
        // and dropping the carry out of the top limb turns that into
        // a - b + l.  The addend is l or 0, selected without a branch.
        let negative = Choice::from(borrow as u8);
        let mut carry = 0u64;
        for i in 0..8 {
            let addend = u64::conditional_select(&0, &constants::L[i], negative);
            let t = difference[i] + addend + carry;
            difference[i] = t & MASK;
            carry = t >> 56;
        }

        difference
    }

    /// Computes the 15 columns of the product `a * b`, without reducing or
    /// carrying.
    ///
    /// The inputs must be limb-bounded; each column is below 2^115.
    #[inline(always)]
    pub(crate) fn mul_internal(a: &Scalar56, b: &Scalar56) -> [u128; 15] {
        let mut z = [0u128; 15];
        for i in 0..8 {
            for j in 0..8 {
                z[i + j] += m(a[i], b[j]);
            }
        }
        z
    }

    /// Computes the 15 columns of the square `a * a`, without reducing or
    /// carrying.
    ///
    /// The input must be limb-bounded; each column is below 2^115.
    #[inline(always)]
    fn square_internal(a: &Scalar56) -> [u128; 15] {
        let mut z = [0u128; 15];
        for i in 0..8 {
            z[2 * i] += m(a[i], a[i]);
            // The products a[i] * a[j] and a[j] * a[i] are computed once and
            // counted twice.  The doubled limb is below 2^57.
            let doubled = 2 * a[i];
            for j in (i + 1)..8 {
                z[i + j] += m(doubled, a[j]);
            }
        }
        z
    }

    /// Computes `T / R` (mod ℓ), where `T` is the integer whose columns are
    /// `limbs` and `R` = 2^448 is the Montgomery radix.
    ///
    /// The columns must be below 2^115 and `T` below `R`·ℓ.  The product of a
    /// limb-bounded value and a reduced one satisfies both.
    /// The result is reduced.
    #[inline(always)]
    pub(crate) fn montgomery_reduce(limbs: &[u128; 15]) -> Scalar56 {
        let l = &constants::L;

        // First half: find the multiple n * l, n < R, that makes T + n * l
        // divisible by R.  The limbs of n are fixed from the bottom up: once
        // n[0..i] are known, column i of T + n * l is known except for the
        // term n[i] * l[0], and n[i] is the value that makes the column
        // vanish modulo 2^56.  What is left of the column is its carry.
        let mut n = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let mut column = carry + limbs[i];
            for j in 0..i {
                column += m(n[j], l[i - j]);
            }
            n[i] = (column as u64).wrapping_mul(constants::LFACTOR) & MASK;
            carry = (column + m(n[i], l[0])) >> 56;
        }

        // Second half: the low eight columns are zero now, and the remaining
        // ones, with their carries propagated, are (T + n * l) / R.
        let mut r = Scalar56::ZERO;
        for i in 0..7 {
            let mut column = carry + limbs[8 + i];
            for j in (i + 1)..8 {
                column += m(n[j], l[8 + i - j]);
            }
            r[i] = (column as u64) & MASK;
            carry = column >> 56;
        }
        r[7] = carry as u64;

        // (T + n * l) / R < (R * l + R * l) / R = 2l < 2^447.  The quotient
        // fits with a bit to spare, and it is congruent to T / R; a single
        // conditional subtraction of l reduces it.
        debug_assert!(r[7] >> 55 == 0);
        Scalar56::sub(&r, l)
    }

    /// Computes `a * b` (mod ℓ).
    ///
    /// One input must be reduced; the other only has to be limb-bounded.
    /// The result is reduced.
    #[inline(never)]
    pub fn mul(a: &Scalar56, b: &Scalar56) -> Scalar56 {
        // The first reduction leaves a * b / R; multiplying by R^2 and
        // reducing again restores the factor R.
        let ab = Scalar56::montgomery_reduce(&Scalar56::mul_internal(a, b));
        Scalar56::montgomery_reduce(&Scalar56::mul_internal(&ab, &constants::RR))
    }

    /// Computes `a^2` (mod ℓ).
    ///
    /// The input must be reduced; the result is reduced.
    #[inline(never)]
    #[allow(dead_code)] // the public API has no squaring of its own
    pub fn square(&self) -> Scalar56 {
        let aa = Scalar56::montgomery_reduce(&Scalar56::square_internal(self));
        Scalar56::montgomery_reduce(&Scalar56::mul_internal(&aa, &constants::RR))
    }

    /// Computes `(a * b) / R` (mod ℓ), where `R` = 2^448: the product of two
    /// values in Montgomery form, in Montgomery form.
    ///
    /// One input must be reduced; the other only has to be limb-bounded.
    /// The result is reduced.
    #[inline(never)]
    pub fn montgomery_mul(a: &Scalar56, b: &Scalar56) -> Scalar56 {
        Scalar56::montgomery_reduce(&Scalar56::mul_internal(a, b))
    }

    /// Computes `(a^2) / R` (mod ℓ), where `R` = 2^448: the square of a value
    /// in Montgomery form, in Montgomery form.
    ///
    /// The input must be reduced; the result is reduced.
    #[inline(never)]
    pub fn montgomery_square(&self) -> Scalar56 {
        Scalar56::montgomery_reduce(&Scalar56::square_internal(self))
    }

    /// Converts to Montgomery form: computes `a * R` (mod ℓ).
    ///
    /// The input must be limb-bounded; the result is reduced.
    #[inline(never)]
    pub fn as_montgomery(&self) -> Scalar56 {
        Scalar56::montgomery_mul(self, &constants::RR)
    }

    /// Converts from Montgomery form: computes `a / R` (mod ℓ).
    ///
    /// The input must be limb-bounded; the result is reduced.
    #[allow(clippy::wrong_self_convention)]
    #[inline(never)]
    pub fn from_montgomery(&self) -> Scalar56 {
        // The value itself is the low half of the 15 columns to reduce.
        let mut limbs = [0u128; 15];
        for (column, limb) in limbs.iter_mut().zip(self.0.iter()) {
            *column = u128::from(*limb);
        }
        Scalar56::montgomery_reduce(&limbs)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    /// The largest limb-bounded value, 2^448 - 1.
    const MAX: Scalar56 = Scalar56([MASK; 8]);

    const ONE: Scalar56 = Scalar56([1, 0, 0, 0, 0, 0, 0, 0]);

    /// l - 1, the largest reduced value.
    fn l_minus_one() -> Scalar56 {
        let mut x = constants::L;
        x[0] -= 1;
        x
    }

    /// (l - 1) / 2, by shifting l right by one bit.
    fn half_l() -> Scalar56 {
        let l = constants::L;
        let mut x = Scalar56::ZERO;
        for i in 0..8 {
            let next = if i < 7 { l[i + 1] } else { 0 };
            x[i] = ((l[i] >> 1) | (next << 55)) & MASK;
        }
        x
    }

    fn random_reduced(rng: &mut StdRng) -> Scalar56 {
        let mut bytes = [0u8; 112];
        rng.fill_bytes(&mut bytes);
        Scalar56::from_bytes_wide(&bytes)
    }

    fn random_limb_bounded(rng: &mut StdRng) -> Scalar56 {
        let mut bytes = [0u8; 56];
        rng.fill_bytes(&mut bytes);
        Scalar56::from_bytes(&bytes)
    }

    fn assert_reduced(x: &Scalar56) {
        // x - l must borrow.
        let mut borrow = 0u64;
        for i in 0..8 {
            assert_eq!(x[i] >> 56, 0);
            borrow = x[i].wrapping_sub(constants::L[i] + (borrow >> 63));
        }
        assert_eq!(borrow >> 63, 1, "{:?} is not below l", x);
    }

    /// Reference reduction of a limb-bounded value: at most 2^448 / l < 5 subtractions of l,
    /// written with nothing but limb comparisons.
    fn reduce_ref(x: &Scalar56) -> Scalar56 {
        let mut x = *x;
        loop {
            let mut borrow = 0u64;
            let mut d = Scalar56::ZERO;
            for i in 0..8 {
                borrow = x[i].wrapping_sub(constants::L[i] + (borrow >> 63));
                d[i] = borrow & MASK;
            }
            if borrow >> 63 == 1 {
                return x;
            }
            x = d;
        }
    }

    /// Reference multiplication: double-and-add over the bits of `b`, using only `add`.
    /// `a` must be reduced; `b` is any limb-bounded value.
    fn mul_ref(a: &Scalar56, b: &Scalar56) -> Scalar56 {
        let mut acc = Scalar56::ZERO;
        for i in (0..8).rev() {
            for bit in (0..56).rev() {
                acc = Scalar56::add(&acc, &acc);
                if (b[i] >> bit) & 1 == 1 {
                    acc = Scalar56::add(&acc, a);
                }
            }
        }
        acc
    }

    /// Operands that sit on the edges of the reduced and of the limb-bounded range.
    fn reduced_edges() -> [Scalar56; 6] {
        let two = Scalar56([2, 0, 0, 0, 0, 0, 0, 0]);
        [
            Scalar56::ZERO,
            ONE,
            two,
            half_l(),
            Scalar56::sub(&l_minus_one(), &ONE),
            l_minus_one(),
        ]
    }

    #[test]
    fn from_bytes_places_seven_bytes_per_limb() {
        let mut bytes = [0u8; 56];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = i as u8 + 1;
        }
        let s = Scalar56::from_bytes(&bytes);
        assert_eq!(s[0], 0x0007_0605_0403_0201);
        assert_eq!(s[1], 0x000e_0d0c_0b0a_0908);
        assert_eq!(s[7], 0x0038_3736_3534_3332);
        assert_eq!(s.as_bytes(), bytes);
    }

    #[test]
    fn bytes_roundtrip() {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..100 {
            let mut bytes = [0u8; 56];
            rng.fill_bytes(&mut bytes);
            let s = Scalar56::from_bytes(&bytes);
            for i in 0..8 {
                assert_eq!(s[i] >> 56, 0);
            }
            assert_eq!(s.as_bytes(), bytes);
        }
        assert_eq!(Scalar56::from_bytes(&[0xff; 56]).0, MAX.0);
    }

    #[test]
    fn add_wraps_at_l() {
        assert_eq!(Scalar56::add(&l_minus_one(), &ONE).0, Scalar56::ZERO.0);

        // (l - 1) + (l - 1) = l - 2
        let l_minus_two = Scalar56::sub(&l_minus_one(), &ONE);
        assert_eq!(
            Scalar56::add(&l_minus_one(), &l_minus_one()).0,
            l_minus_two.0
        );

        // (l - 1)/2 + (l - 1)/2 = l - 1
        assert_eq!(Scalar56::add(&half_l(), &half_l()).0, l_minus_one().0);
    }

    #[test]
    fn sub_wraps_at_zero() {
        assert_eq!(Scalar56::sub(&Scalar56::ZERO, &ONE).0, l_minus_one().0);
        assert_eq!(Scalar56::sub(&Scalar56::ZERO, &l_minus_one()).0, ONE.0);
        assert_eq!(
            Scalar56::sub(&l_minus_one(), &l_minus_one()).0,
            Scalar56::ZERO.0
        );
    }

    #[test]
    fn sub_covers_the_range_montgomery_reduce_needs() {
        // `montgomery_reduce` subtracts l from a value in [0, 2l): the differences run
        // from -l to l - 1.
        let l = constants::L;
        let mut two_l_minus_one = Scalar56::ZERO;
        let mut carry = 0u64;
        for i in 0..8 {
            carry = 2 * l[i] + (carry >> 56);
            two_l_minus_one[i] = carry & MASK;
        }
        assert_eq!(carry >> 56, 0);
        two_l_minus_one[0] -= 1;

        assert_eq!(Scalar56::sub(&Scalar56::ZERO, &l).0, Scalar56::ZERO.0);
        assert_eq!(Scalar56::sub(&l_minus_one(), &l).0, l_minus_one().0);
        assert_eq!(Scalar56::sub(&l, &l).0, Scalar56::ZERO.0);
        assert_eq!(Scalar56::sub(&two_l_minus_one, &l).0, l_minus_one().0);
    }

    #[test]
    fn add_sub_are_inverse() {
        let mut rng = StdRng::seed_from_u64(2);
        for _ in 0..200 {
            let a = random_reduced(&mut rng);
            let b = random_reduced(&mut rng);
            let sum = Scalar56::add(&a, &b);
            assert_reduced(&sum);
            assert_eq!(Scalar56::sub(&sum, &b).0, a.0);
            assert_eq!(Scalar56::sub(&sum, &a).0, b.0);
            let difference = Scalar56::sub(&a, &b);
            assert_reduced(&difference);
            assert_eq!(Scalar56::add(&difference, &b).0, a.0);
        }
    }

    #[test]
    fn mul_matches_double_and_add() {
        let mut rng = StdRng::seed_from_u64(3);
        let edges = reduced_edges();
        for a in &edges {
            for b in &edges {
                assert_eq!(Scalar56::mul(a, b).0, mul_ref(a, b).0);
            }
            // The second operand does not have to be reduced.
            assert_eq!(Scalar56::mul(a, &MAX).0, mul_ref(a, &MAX).0);
            assert_eq!(Scalar56::mul(&MAX, a).0, mul_ref(a, &MAX).0);
            assert_eq!(
                Scalar56::mul(a, &constants::L).0,
                Scalar56::ZERO.0,
                "a * l = 0"
            );
        }
        for _ in 0..100 {
            let a = random_reduced(&mut rng);
            let b = random_reduced(&mut rng);
            let c = random_limb_bounded(&mut rng);
            let ab = Scalar56::mul(&a, &b);
            assert_reduced(&ab);
            assert_eq!(ab.0, mul_ref(&a, &b).0);
            assert_eq!(Scalar56::mul(&a, &c).0, mul_ref(&a, &c).0);
            assert_eq!(Scalar56::mul(&c, &a).0, mul_ref(&a, &c).0);
        }
    }

    #[test]
    fn mul_max() {
        // The largest product `montgomery_reduce` is specified for: (2^448 - 1) * (l - 1).
        // With overflow checks on, this also exercises the column bounds.
        let res = Scalar56::mul(&MAX, &l_minus_one());
        assert_reduced(&res);
        assert_eq!(res.0, mul_ref(&l_minus_one(), &MAX).0);

        // (l - 1)^2 = 1
        let res = Scalar56::mul(&l_minus_one(), &l_minus_one());
        assert_eq!(res.0, ONE.0);
    }

    #[test]
    fn square_matches_mul() {
        let mut rng = StdRng::seed_from_u64(4);
        for a in &reduced_edges() {
            assert_eq!(a.square().0, Scalar56::mul(a, a).0);
            assert_eq!(a.montgomery_square().0, Scalar56::montgomery_mul(a, a).0);
        }
        for _ in 0..200 {
            let a = random_reduced(&mut rng);
            assert_eq!(a.square().0, Scalar56::mul(&a, &a).0);
            assert_eq!(a.montgomery_square().0, Scalar56::montgomery_mul(&a, &a).0);
        }
    }

    #[test]
    fn square_internal_matches_mul_internal() {
        let mut rng = StdRng::seed_from_u64(5);
        assert_eq!(
            Scalar56::square_internal(&MAX),
            Scalar56::mul_internal(&MAX, &MAX)
        );
        for _ in 0..200 {
            let a = random_limb_bounded(&mut rng);
            assert_eq!(
                Scalar56::square_internal(&a),
                Scalar56::mul_internal(&a, &a)
            );
        }
    }

    #[test]
    fn product_columns_stay_below_2_115() {
        for column in Scalar56::mul_internal(&MAX, &MAX) {
            assert_eq!(column >> 115, 0);
        }
    }

    #[test]
    fn montgomery_mul_divides_by_r() {
        let mut rng = StdRng::seed_from_u64(6);
        for _ in 0..100 {
            let a = random_reduced(&mut rng);
            let b = random_reduced(&mut rng);
            // (a * b / R) * R = a * b
            let ab_over_r = Scalar56::montgomery_mul(&a, &b);
            assert_reduced(&ab_over_r);
            assert_eq!(
                mul_ref(&ab_over_r, &constants::R).0,
                mul_ref(&a, &b).0,
                "montgomery_mul"
            );
        }
    }

    #[test]
    fn montgomery_form_roundtrip() {
        let mut rng = StdRng::seed_from_u64(7);
        let mut cases = reduced_edges().to_vec();
        for _ in 0..100 {
            cases.push(random_reduced(&mut rng));
        }
        for a in &cases {
            let a_mont = a.as_montgomery();
            assert_reduced(&a_mont);
            assert_eq!(a_mont.0, mul_ref(a, &constants::R).0);
            assert_eq!(a_mont.from_montgomery().0, a.0);
            assert_eq!(a.from_montgomery().as_montgomery().0, a.0);
        }
        // 1 in Montgomery form is R, and R taken out of it is 1.
        assert_eq!(ONE.as_montgomery().0, constants::R.0);
        assert_eq!(constants::R.from_montgomery().0, ONE.0);
        assert_eq!(constants::R.as_montgomery().0, constants::RR.0);
    }

    #[test]
    fn montgomery_conversions_reduce_unreduced_inputs() {
        // Both conversions accept any limb-bounded value.
        let mut rng = StdRng::seed_from_u64(8);
        let mut cases = vec![MAX, constants::L];
        for _ in 0..50 {
            cases.push(random_limb_bounded(&mut rng));
        }
        for a in &cases {
            let reduced = reduce_ref(a);
            assert_eq!(a.as_montgomery().0, reduced.as_montgomery().0);
            assert_eq!(a.from_montgomery().0, reduced.from_montgomery().0);
            assert_eq!(a.as_montgomery().from_montgomery().0, reduced.0);
        }
    }

    #[test]
    fn from_bytes_wide_matches_definition() {
        let mut rng = StdRng::seed_from_u64(9);
        let mut cases = vec![[0u8; 112], [0xff; 112]];
        let mut low_ones = [0u8; 112];
        low_ones[..56].fill(0xff);
        cases.push(low_ones);
        let mut high_ones = [0u8; 112];
        high_ones[56..].fill(0xff);
        cases.push(high_ones);
        for _ in 0..100 {
            let mut bytes = [0u8; 112];
            rng.fill_bytes(&mut bytes);
            cases.push(bytes);
        }

        for bytes in &cases {
            let mut lo = [0u8; 56];
            let mut hi = [0u8; 56];
            lo.copy_from_slice(&bytes[..56]);
            hi.copy_from_slice(&bytes[56..]);
            // lo + hi * 2^448, with 2^448 = R (mod l)
            let lo = reduce_ref(&Scalar56::from_bytes(&lo));
            let hi = Scalar56::from_bytes(&hi);
            let expected = Scalar56::add(&lo, &mul_ref(&constants::R, &hi));

            let reduced = Scalar56::from_bytes_wide(bytes);
            assert_reduced(&reduced);
            assert_eq!(reduced.0, expected.0);
        }
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn zeroize_clears_limbs() {
        let mut x = l_minus_one();
        x.zeroize();
        assert_eq!(x.0, [0u64; 8]);
    }
}
