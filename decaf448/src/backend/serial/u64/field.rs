// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/serial/u64/field.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Field elements modulo p = 2^448 − 2^224 − 1, in eight 56-bit limbs.
//!
//! The field of edwards448 is the integers modulo the prime
//!
//! ```text
//! p = 2^448 - 2^224 - 1
//! ```
//!
//! and [`FieldElement56`] is the form in which they are added and
//! multiplied: eight `u64` limbs, least significant first, in radix 2^56.
//!
//! # Why 56 bits
//!
//! Eight limbs of 56 bits are 448 bits, so a limb is seven whole bytes of
//! the 56-byte encoding.  More to the point, the middle term of the prime
//! falls on a limb boundary: with φ = 2^224, four limbs,
//!
//! ```text
//! p = φ² - φ - 1,    so    φ² ≡ φ + 1  (mod p).
//! ```
//!
//! Reducing a product is therefore a matter of adding its upper columns
//! back in at two places, with no multiplication by a constant, and the
//! split of an element into a low and a high half of four limbs each is
//! exactly the split that Karatsuba's method wants.
//!
//! # Bounds
//!
//! A limb has eight spare bits, and the arithmetic uses them to put off
//! carrying.  The limbs of an element are in general *not* below 2^56, and
//! the same element has many representations.  Two bounds describe what
//! each routine accepts and returns:
//!
//! * a value is *tight* if every limb is below 2^57;
//! * a value is *loose* if every limb is below 2^60.
//!
//! | routine                    | accepts            | returns              |
//! |----------------------------|--------------------|----------------------|
//! | `from_bytes`               | any 56 bytes       | limbs below 2^56     |
//! | `a + b`                    | sums below 2^64    | the sum of the limbs |
//! | `a - b`, `-a`, `negate`    | loose              | tight                |
//! | `a * b`, `square`, `pow2k` | loose              | tight                |
//! | `square2`                  | loose              | limbs below 2^58     |
//! | `mul_small`                | loose              | tight                |
//! | `reduce`                   | any limbs          | tight                |
//! | `to_bytes`                 | any limbs          | the canonical bytes  |
//!
//! Addition does not carry: it adds limb to limb, and it is the caller who
//! keeps a sum within the bound of the routine that consumes it.  The sum of
//! eight tight values is loose, so sums of up to eight products, differences
//! or constants can be multiplied or subtracted directly.
//!
//! That is more room than the point arithmetic asks for.  The formulas of
//! `docs/decaf448-twisted.md`, section 5, multiply and subtract three kinds
//! of operands: a product, difference, negation or constant, which is
//! tight; the sum of two of those, such as `Y + X` or `2·Z1·Z2`, with limbs
//! below 2^58; and the sum of three, `2·Z1·Z2 + T1·T2d`, with limbs below
//! 2^58 + 2^57.  All are loose, so no formula reduces by hand.
//!
//! Under debug assertions the routines that want loose operands check for
//! them.  The comments in each routine show that no intermediate value
//! overflows at these bounds; `tools/gen_field_constants.py --bounds`
//! replays the same arithmetic on exact integers and prints the largest
//! value each intermediate reaches.
//!
//! # Constant time
//!
//! Nothing in this module branches on, or indexes memory by, the value of a
//! field element.  The canonical encoding is computed by a fixed sequence
//! of additions, shifts and masks.

use core::array;
use core::fmt::Debug;
use core::ops::Neg;
use core::ops::{Add, AddAssign};
use core::ops::{Mul, MulAssign};
use core::ops::{Sub, SubAssign};

use subtle::Choice;
use subtle::ConditionallySelectable;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

/// The 56 bits of a limb.
const MASK: u64 = (1u64 << 56) - 1;

/// The bound on the limbs of a loose value.
const LOOSE_BOUND: u64 = 1u64 << 60;

/// 32·p, limb by limb: 2^61 − 32 everywhere but in limb 4, which is 2^61 − 64.
///
/// Subtraction adds it to the minuend first.  Each limb exceeds every limb
/// of a loose value, so no limb of the difference goes below zero.
const P32: [u64; 8] = [
    0x1fff_ffff_ffff_ffe0,
    0x1fff_ffff_ffff_ffe0,
    0x1fff_ffff_ffff_ffe0,
    0x1fff_ffff_ffff_ffe0,
    0x1fff_ffff_ffff_ffc0,
    0x1fff_ffff_ffff_ffe0,
    0x1fff_ffff_ffff_ffe0,
    0x1fff_ffff_ffff_ffe0,
];

/// An element of the field of integers modulo p = 2^448 − 2^224 − 1, as
/// eight limbs in radix 2^56, least significant first.
///
/// The limbs may exceed 56 bits; the [module documentation](self) states the
/// bounds that each operation accepts and returns.
///
/// The rest of the crate refers to this type through the alias
/// `crate::field::FieldElement`, which also carries the operations that do
/// not depend on the limb size.
#[derive(Copy, Clone)]
pub struct FieldElement56(pub(crate) [u64; 8]);

impl Debug for FieldElement56 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FieldElement56({:x?})", self.0)
    }
}

#[cfg(feature = "zeroize")]
impl Zeroize for FieldElement56 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl AddAssign<&FieldElement56> for FieldElement56 {
    fn add_assign(&mut self, rhs: &FieldElement56) {
        for (limb, addend) in self.0.iter_mut().zip(rhs.0.iter()) {
            *limb += addend;
        }
    }
}

impl Add<&FieldElement56> for &FieldElement56 {
    type Output = FieldElement56;

    /// Adds limb to limb, without carrying.
    ///
    /// The limbs of the result are the sums of the limbs of the operands.
    fn add(self, rhs: &FieldElement56) -> FieldElement56 {
        let mut sum = *self;
        sum += rhs;
        sum
    }
}

impl SubAssign<&FieldElement56> for FieldElement56 {
    fn sub_assign(&mut self, rhs: &FieldElement56) {
        *self = &*self - rhs;
    }
}

impl Sub<&FieldElement56> for &FieldElement56 {
    type Output = FieldElement56;

    /// Computes `self - rhs`.
    ///
    /// Both operands must be loose; the result is tight.
    fn sub(self, rhs: &FieldElement56) -> FieldElement56 {
        debug_assert!(self.is_loose() && rhs.is_loose());

        // (self + 32p) - rhs, limb by limb.  A limb of 32p is at least
        // 2^61 - 64, more than any limb of rhs, so nothing goes negative;
        // and a limb of self + 32p is below 2^60 + 2^61 < 2^62.
        FieldElement56::reduce(array::from_fn(|i| (self.0[i] + P32[i]) - rhs.0[i]))
    }
}

impl MulAssign<&FieldElement56> for FieldElement56 {
    fn mul_assign(&mut self, rhs: &FieldElement56) {
        *self = &*self * rhs;
    }
}

/// The full 128-bit product of two limbs.
#[inline(always)]
fn m(x: u64, y: u64) -> u128 {
    u128::from(x) * u128::from(y)
}

/// The seven columns of the product of two four-limb numbers, uncarried.
#[inline(always)]
fn mul4(a: &[u64; 4], b: &[u64; 4]) -> [u128; 7] {
    [
        m(a[0], b[0]),
        m(a[0], b[1]) + m(a[1], b[0]),
        m(a[0], b[2]) + m(a[1], b[1]) + m(a[2], b[0]),
        m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]),
        m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]),
        m(a[2], b[3]) + m(a[3], b[2]),
        m(a[3], b[3]),
    ]
}

/// The seven columns of the square of a four-limb number, uncarried.
///
/// Each cross product is computed once, from a doubled limb, so the limbs
/// must be below 2^63.
#[inline(always)]
fn square4(a: &[u64; 4]) -> [u128; 7] {
    let a0_2 = 2 * a[0];
    let a1_2 = 2 * a[1];
    let a2_2 = 2 * a[2];
    [
        m(a[0], a[0]),
        m(a0_2, a[1]),
        m(a0_2, a[2]) + m(a[1], a[1]),
        m(a0_2, a[3]) + m(a1_2, a[2]),
        m(a1_2, a[3]) + m(a[2], a[2]),
        m(a2_2, a[3]),
        m(a[3], a[3]),
    ]
}

/// The low half, the high half and the sum of the halves of an element.
#[inline(always)]
fn halves(a: &[u64; 8]) -> ([u64; 4], [u64; 4], [u64; 4]) {
    (
        [a[0], a[1], a[2], a[3]],
        [a[4], a[5], a[6], a[7]],
        [a[0] + a[4], a[1] + a[5], a[2] + a[6], a[3] + a[7]],
    )
}

/// Puts the three half-size products of Karatsuba's method together modulo
/// p, and carries.
///
/// For a = a0 + a1·φ and b = b0 + b1·φ the arguments are the columns of
/// `low` = a0·b0, `high` = a1·b1 and `mid` = (a0 + a1)·(b0 + b1).  Because
/// φ² ≡ φ + 1,
///
/// ```text
/// a·b ≡ (a0·b0 + a1·b1) + (a0·b1 + a1·b0 + a1·b1)·φ
///     = (low + high) + (mid - low)·φ.
/// ```
///
/// A half-size product has seven columns.  Its columns 4, 5, 6 overlap the
/// next power of φ; in the term that already carries a factor φ they stand
/// at φ² and are counted once at φ and once at 1.  Collecting what lands on
/// each limb, for k = 0, 1, 2, 3 and with column 7 of a product read as 0:
///
/// ```text
/// column k     = low[k] + high[k] + (mid[k + 4] - low[k + 4])
/// column 4 + k = (mid[k] - low[k]) + mid[k + 4] + high[k + 4]
/// ```
///
/// The operands of the products must be the halves of loose values; the
/// result is tight.
#[inline(always)]
fn recombine(low: [u128; 7], high: [u128; 7], mid: [u128; 7]) -> FieldElement56 {
    // No overflow.  The limbs of a loose value are below 2^60, so a
    // product of two of them is below 2^120; the limbs of the sum of its
    // halves are below 2^61, with products below 2^122.  Column k < 4 holds
    // 2(k + 1) products of the first kind and at most 3 - k of the second:
    // less than 14·2^120 < 2^124.  Column 4 + k holds four products of the
    // second kind and 3 - k of the first: less than 2^124 + 2^122 < 2^125.
    //
    // No underflow.  Term by term, a product in `mid[j]` is
    // (a[i] + a[i + 4])·(b[j - i] + b[j - i + 4]), which is at least the
    // product a[i]·b[j - i] in `low[j]`.
    let columns = [
        low[0] + high[0] + (mid[4] - low[4]),
        low[1] + high[1] + (mid[5] - low[5]),
        low[2] + high[2] + (mid[6] - low[6]),
        low[3] + high[3],
        (mid[0] - low[0]) + mid[4] + high[4],
        (mid[1] - low[1]) + mid[5] + high[5],
        (mid[2] - low[2]) + mid[6] + high[6],
        mid[3] - low[3],
    ];

    // Even after adding the incoming carry, a column is below 2^126,
    // so its outgoing carry is below 2^70.
    let mut limbs = [0u64; 8];
    let (middle, top) = if cfg!(all(target_arch = "aarch64", target_vendor = "apple")) {
        // Carry the two 224-bit halves independently on Apple Silicon.
        let (mut lo, mut hi) = (0u128, 0u128);
        for i in 0..4 {
            let x = columns[i] + lo;
            let y = columns[i + 4] + hi;
            limbs[i] = x as u64 & MASK;
            limbs[i + 4] = y as u64 & MASK;
            lo = x >> 56;
            hi = y >> 56;
        }
        (lo, hi)
    } else {
        let mut carry = 0u128;
        for (limb, column) in limbs.iter_mut().zip(columns) {
            let t = column + carry;
            *limb = t as u64 & MASK;
            carry = t >> 56;
        }
        (0, carry)
    };

    // The middle carry has weight φ, and the top carry has weight φ² ≡ 1+φ.
    // Columns 3 and 7 are below 2^123 and 2^124 respectively. Even after
    // their incoming carries and the masked limb are included, t4 < 2^69.
    // Thus only limbs 1 and 5 can exceed MASK, each by less than 2^13.
    let t0 = u128::from(limbs[0]) + top;
    let t4 = u128::from(limbs[4]) + top + middle;
    limbs[0] = (t0 as u64) & MASK;
    limbs[1] += (t0 >> 56) as u64;
    limbs[4] = (t4 as u64) & MASK;
    limbs[5] += (t4 >> 56) as u64;

    FieldElement56(limbs)
}

impl Mul<&FieldElement56> for &FieldElement56 {
    type Output = FieldElement56;

    /// Computes `self * rhs`.
    ///
    /// Both operands must be loose; the result is tight.
    fn mul(self, rhs: &FieldElement56) -> FieldElement56 {
        debug_assert!(self.is_loose() && rhs.is_loose());

        let (a_low, a_high, a_sum) = halves(&self.0);
        let (b_low, b_high, b_sum) = halves(&rhs.0);

        recombine(
            mul4(&a_low, &b_low),
            mul4(&a_high, &b_high),
            mul4(&a_sum, &b_sum),
        )
    }
}

impl Neg for &FieldElement56 {
    type Output = FieldElement56;

    /// Computes `-self`.
    ///
    /// The operand must be loose; the result is tight.
    fn neg(self) -> FieldElement56 {
        let mut negation = *self;
        negation.negate();
        negation
    }
}

impl ConditionallySelectable for FieldElement56 {
    fn conditional_select(
        a: &FieldElement56,
        b: &FieldElement56,
        choice: Choice,
    ) -> FieldElement56 {
        FieldElement56(array::from_fn(|i| {
            u64::conditional_select(&a.0[i], &b.0[i], choice)
        }))
    }

    fn conditional_assign(&mut self, other: &FieldElement56, choice: Choice) {
        for (limb, other_limb) in self.0.iter_mut().zip(other.0.iter()) {
            limb.conditional_assign(other_limb, choice);
        }
    }

    fn conditional_swap(a: &mut FieldElement56, b: &mut FieldElement56, choice: Choice) {
        for (a_limb, b_limb) in a.0.iter_mut().zip(b.0.iter_mut()) {
            u64::conditional_swap(a_limb, b_limb, choice);
        }
    }
}

impl FieldElement56 {
    /// Builds an element from its limbs, which are taken as they are.
    pub(crate) const fn from_limbs(limbs: [u64; 8]) -> FieldElement56 {
        FieldElement56(limbs)
    }

    /// The field element 0.
    pub const ZERO: FieldElement56 = FieldElement56::from_limbs([0, 0, 0, 0, 0, 0, 0, 0]);

    /// The field element 1.
    pub const ONE: FieldElement56 = FieldElement56::from_limbs([1, 0, 0, 0, 0, 0, 0, 0]);

    /// The field element −1, that is p − 1.
    pub const MINUS_ONE: FieldElement56 = FieldElement56::from_limbs([
        0x00ff_ffff_ffff_fffe,
        0x00ff_ffff_ffff_ffff,
        0x00ff_ffff_ffff_ffff,
        0x00ff_ffff_ffff_ffff,
        0x00ff_ffff_ffff_fffe,
        0x00ff_ffff_ffff_ffff,
        0x00ff_ffff_ffff_ffff,
        0x00ff_ffff_ffff_ffff,
    ]);

    /// Whether every limb is below the loose bound.  For debug assertions.
    #[inline(always)]
    fn is_loose(&self) -> bool {
        // The bound is a power of two, so the limbs can be tested together.
        self.0.iter().fold(0, |any, &limb| any | limb) < LOOSE_BOUND
    }

    /// Replaces the element by its negation.
    ///
    /// The element must be loose; the result is tight.
    pub fn negate(&mut self) {
        debug_assert!(self.is_loose());

        // 32p - self: see the subtraction.
        *self = FieldElement56::reduce(array::from_fn(|i| P32[i] - self.0[i]));
    }

    /// Carries once, bringing limbs of any size below 2^56 + 2^9.
    ///
    /// The value is unchanged modulo p, and the result is tight whatever the
    /// limbs were.  It is not canonical: see [`FieldElement56::to_bytes`].
    #[inline(always)]
    pub(crate) fn reduce(limbs: [u64; 8]) -> FieldElement56 {
        // Every limb gives up what it has above 56 bits, less than 2^8, to
        // the limb above it, all at once.  What the top limb gives up counts
        // multiples of 2^448 = φ², which is φ + 1: it goes to limbs 4 and 0.
        // Limb 4 receives two carries and ends below 2^56 + 2^9; the others
        // receive one and end below 2^56 + 2^8.
        let carry: [u64; 8] = array::from_fn(|i| limbs[i] >> 56);
        FieldElement56([
            (limbs[0] & MASK) + carry[7],
            (limbs[1] & MASK) + carry[0],
            (limbs[2] & MASK) + carry[1],
            (limbs[3] & MASK) + carry[2],
            (limbs[4] & MASK) + carry[3] + carry[7],
            (limbs[5] & MASK) + carry[4],
            (limbs[6] & MASK) + carry[5],
            (limbs[7] & MASK) + carry[6],
        ])
    }

    /// Reads 56 little-endian bytes as a field element.
    ///
    /// Every 448-bit integer is accepted and stands for its residue modulo
    /// p; the integers from p to 2^448 − 1 are not rejected.  A caller that
    /// has to refuse them compares the input with the output of
    /// [`FieldElement56::to_bytes`].
    ///
    /// The limbs of the result are below 2^56.
    pub fn from_bytes(bytes: &[u8; 56]) -> FieldElement56 {
        // A limb is seven bytes of the encoding.
        FieldElement56(array::from_fn(|i| {
            let mut word = [0u8; 8];
            word[..7].copy_from_slice(&bytes[7 * i..7 * i + 7]);
            u64::from_le_bytes(word)
        }))
    }

    /// Writes the element as 56 little-endian bytes.
    ///
    /// The encoding is canonical: the bytes are those of the one
    /// representative below p, whatever the limbs were.  Every array of
    /// limbs is accepted, and the computation is the same sequence of
    /// operations for all of them.
    pub fn to_bytes(self) -> [u8; 56] {
        // One carry step leaves limbs below 2^56 + 2^9, hence a value v
        // below 2^448 + 2^403, which is less than 2p.
        let mut limbs = FieldElement56::reduce(self.0).0;

        // v >= p exactly when v + 2^224 + 1 >= 2^448.  Add the 1 to limb 0
        // and the 2^224 to limb 4, and follow the carry to the top: what
        // comes out is q = 1 if v >= p and q = 0 if not.  It cannot be more,
        // since v + 2^224 + 1 < 2p + 2^224 + 1 < 2^449.
        let mut q = (limbs[0] + 1) >> 56;
        q = (limbs[1] + q) >> 56;
        q = (limbs[2] + q) >> 56;
        q = (limbs[3] + q) >> 56;
        q = (limbs[4] + q + 1) >> 56;
        q = (limbs[5] + q) >> 56;
        q = (limbs[6] + q) >> 56;
        q = (limbs[7] + q) >> 56;

        // v - q·p = v + q·(2^224 + 1) - q·2^448: add q at limbs 0 and 4,
        // carry, and let the carry out of the top limb, which is q, drop.
        limbs[0] += q;
        limbs[4] += q;
        let mut carry = 0u64;
        for limb in limbs.iter_mut() {
            let t = *limb + carry;
            *limb = t & MASK;
            carry = t >> 56;
        }

        let mut bytes = [0u8; 56];
        for (seven_bytes, limb) in bytes.chunks_exact_mut(7).zip(limbs) {
            seven_bytes.copy_from_slice(&limb.to_le_bytes()[..7]);
        }
        bytes
    }

    /// Computes `self^2`.
    ///
    /// The element must be loose; the result is tight.
    pub fn square(&self) -> FieldElement56 {
        debug_assert!(self.is_loose());

        // Karatsuba, as in the multiplication, with three half-size
        // squares.  The limbs of the sum of the halves are below 2^61, and
        // doubled, inside `square4`, below 2^62.
        let (low, high, sum) = halves(&self.0);

        recombine(square4(&low), square4(&high), square4(&sum))
    }

    /// Computes `2 * self^2`.
    ///
    /// The element must be loose.  The limbs of the result are below 2^58:
    /// it is a tight square added to itself, not reduced again.
    pub fn square2(&self) -> FieldElement56 {
        let mut square = self.square();
        for limb in square.0.iter_mut() {
            *limb *= 2;
        }
        square
    }

    /// Computes `self^(2^k)` by squaring `k` times; `k` must not be zero.
    ///
    /// The element must be loose; the result is tight.
    pub fn pow2k(&self, k: u32) -> FieldElement56 {
        debug_assert!(k > 0);

        let mut power = self.square();
        for _ in 1..k {
            power = power.square();
        }
        power
    }

    /// Computes `self * c` for a constant `c` that fits a machine word.
    ///
    /// It replaces a full multiplication where a formula multiplies by a
    /// small integer, such as a curve constant.  The element must be loose;
    /// the result is tight.
    pub fn mul_small(&self, c: u32) -> FieldElement56 {
        debug_assert!(self.is_loose());

        // A limb times c is below 2^92, and a carry below 2^37.
        let c = u64::from(c);
        let mut limbs = [0u64; 8];
        let mut carry = 0u128;
        for (limb, a) in limbs.iter_mut().zip(self.0) {
            let t = m(a, c) + carry;
            *limb = (t as u64) & MASK;
            carry = t >> 56;
        }

        // The last carry counts multiples of 2^448 = φ², which is φ + 1.
        // It is below 2^37, so limbs 0 and 4 stay below 2^56 + 2^37.
        let carry = carry as u64;
        limbs[0] += carry;
        limbs[4] += carry;

        FieldElement56(limbs)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    /// The bound on the limbs of a tight value.
    const TIGHT_BOUND: u64 = 1u64 << 57;

    /// The largest loose limb and the largest tight limb.
    const LOOSE_MAX: u64 = LOOSE_BOUND - 1;
    const TIGHT_MAX: u64 = TIGHT_BOUND - 1;

    /// The digits of p in radix 2^56.
    const P: [u64; 8] = [MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK];

    // -- An independent reference ------------------------------------------

    /// The canonical bytes of the integer whose base-2^56 columns are
    /// `columns`, modulo p.  Any number of columns of any size up to 2^120.
    ///
    /// This is schoolbook work on digits with plain comparisons and loops; it
    /// shares nothing with the code under test but the definition of p.
    fn reference_bytes(columns: &[u128]) -> [u8; 56] {
        let mut d = [0u128; 9];
        // Columns past the eighth stand at 2^448·w^j = (2^224 + 1)·w^j.
        let mut folded = columns.to_vec();
        for i in (8..folded.len()).rev() {
            let top = folded[i];
            folded[i - 8] += top;
            folded[i - 4] += top;
        }
        d[..folded.len().min(8)].copy_from_slice(&folded[..folded.len().min(8)]);

        // Carry into exact digits; fold the ninth digit back until it is zero.
        loop {
            for i in 0..8 {
                d[i + 1] += d[i] >> 56;
                d[i] &= u128::from(MASK);
            }
            if d[8] == 0 {
                break;
            }
            let top = d[8];
            d[8] = 0;
            d[0] += top;
            d[4] += top;
        }

        // The value is below 2^448 < 2p: subtract p at most once.
        let digits: [u64; 8] = array::from_fn(|i| d[i] as u64);
        let digits = if digits.iter().rev().ge(P.iter().rev()) {
            let mut borrow = 0u64;
            array::from_fn(|i| {
                let t = digits[i].wrapping_sub(P[i] + borrow);
                borrow = t >> 63;
                t & MASK
            })
        } else {
            digits
        };

        let mut bytes = [0u8; 56];
        for (seven_bytes, digit) in bytes.chunks_exact_mut(7).zip(digits) {
            seven_bytes.copy_from_slice(&digit.to_le_bytes()[..7]);
        }
        bytes
    }

    /// The canonical bytes of the element with these limbs.
    fn reference(x: &FieldElement56) -> [u8; 56] {
        let columns: [u128; 8] = array::from_fn(|i| u128::from(x.0[i]));
        reference_bytes(&columns)
    }

    /// The canonical digits of the element with these limbs.
    fn reference_digits(x: &FieldElement56) -> [u64; 8] {
        FieldElement56::from_bytes(&reference(x)).0
    }

    /// The canonical bytes of the product, by schoolbook multiplication of
    /// canonical digits.
    fn reference_mul(a: &FieldElement56, b: &FieldElement56) -> [u8; 56] {
        let (a, b) = (reference_digits(a), reference_digits(b));
        let mut columns = [0u128; 15];
        for i in 0..8 {
            for j in 0..8 {
                columns[i + j] += u128::from(a[i]) * u128::from(b[j]);
            }
        }
        reference_bytes(&columns)
    }

    /// The canonical bytes of the sum.
    fn reference_add(a: &FieldElement56, b: &FieldElement56) -> [u8; 56] {
        let (a, b) = (reference_digits(a), reference_digits(b));
        let columns: [u128; 8] = array::from_fn(|i| u128::from(a[i]) + u128::from(b[i]));
        reference_bytes(&columns)
    }

    /// The canonical bytes of the difference: a + (p - b) on canonical digits.
    fn reference_sub(a: &FieldElement56, b: &FieldElement56) -> [u8; 56] {
        let (a, b) = (reference_digits(a), reference_digits(b));
        let mut borrow = 0u64;
        let p_minus_b: [u64; 8] = array::from_fn(|i| {
            let t = P[i].wrapping_sub(b[i] + borrow);
            borrow = t >> 63;
            t & MASK
        });
        assert_eq!(borrow, 0);
        let columns: [u128; 8] = array::from_fn(|i| u128::from(a[i]) + u128::from(p_minus_b[i]));
        reference_bytes(&columns)
    }

    // -- Operands -----------------------------------------------------------

    /// Limb patterns that put `top` everywhere, in one half, in alternate
    /// limbs and in each single limb.
    fn patterns(top: u64) -> Vec<FieldElement56> {
        let mut out = vec![
            FieldElement56([top; 8]),
            FieldElement56([top, top, top, top, 0, 0, 0, 0]),
            FieldElement56([0, 0, 0, 0, top, top, top, top]),
            FieldElement56([top, 0, top, 0, top, 0, top, 0]),
            FieldElement56([0, top, 0, top, 0, top, 0, top]),
            FieldElement56::ZERO,
            FieldElement56::ONE,
            FieldElement56::MINUS_ONE,
            FieldElement56(P),
        ];
        for i in 0..8 {
            let mut limbs = [0u64; 8];
            limbs[i] = top;
            out.push(FieldElement56(limbs));
        }
        out
    }

    /// Random limbs below `bound`, with some limbs pushed to the ends of the range.
    fn random_limbs(rng: &mut StdRng, bound: u64) -> FieldElement56 {
        FieldElement56(array::from_fn(|_| match rng.random_range(0..8) {
            0 => bound - 1,
            1 => 0,
            _ => rng.random_range(0..bound),
        }))
    }

    /// Loose operands: the patterns at the loose bound, then random ones.
    fn loose_operands(rng: &mut StdRng, random: usize) -> Vec<FieldElement56> {
        let mut out = patterns(LOOSE_MAX);
        out.extend((0..random).map(|_| random_limbs(rng, LOOSE_BOUND)));
        out
    }

    /// Operands with arbitrary limbs: the patterns at `u64::MAX`, then random ones.
    fn arbitrary_operands(rng: &mut StdRng, random: usize) -> Vec<FieldElement56> {
        let mut out = patterns(u64::MAX);
        out.extend((0..random).map(|_| FieldElement56(array::from_fn(|_| rng.next_u64()))));
        out
    }

    /// The same element, carried all the way: limbs below 2^56 and value below p.
    fn canonical(x: &FieldElement56) -> FieldElement56 {
        FieldElement56::from_bytes(&x.to_bytes())
    }

    fn assert_tight(x: &FieldElement56) {
        assert!(
            x.0.iter().all(|&limb| limb < TIGHT_BOUND),
            "{:?} is not tight",
            x
        );
    }

    // -- Constants ----------------------------------------------------------

    #[test]
    fn p32_is_a_multiple_of_p_above_the_loose_bound() {
        for i in 0..8 {
            assert_eq!(P32[i], 32 * P[i]);
            assert!(P32[i] >= LOOSE_BOUND);
        }
        assert_eq!(reference(&FieldElement56(P32)), [0u8; 56]);
        assert_eq!(FieldElement56(P32).to_bytes(), [0u8; 56]);
    }

    #[test]
    fn minus_one_is_p_minus_one() {
        let mut p_minus_one = P;
        p_minus_one[0] -= 1;
        assert_eq!(FieldElement56::MINUS_ONE.0, p_minus_one);

        let sum = &FieldElement56::MINUS_ONE + &FieldElement56::ONE;
        assert_eq!(sum.0, P);
        assert_eq!(sum.to_bytes(), [0u8; 56]);
        assert_eq!(
            (-&FieldElement56::ONE).to_bytes(),
            FieldElement56::MINUS_ONE.to_bytes()
        );
    }

    // -- Encoding -----------------------------------------------------------

    #[test]
    fn from_bytes_places_seven_bytes_per_limb() {
        let bytes: [u8; 56] = array::from_fn(|i| i as u8 + 1);
        let x = FieldElement56::from_bytes(&bytes);
        assert_eq!(x.0[0], 0x0007_0605_0403_0201);
        assert_eq!(x.0[1], 0x000e_0d0c_0b0a_0908);
        assert_eq!(x.0[7], 0x0038_3736_3534_3332);
        assert_eq!(x.to_bytes(), bytes);
    }

    #[test]
    fn from_bytes_accepts_all_448_bits() {
        let x = FieldElement56::from_bytes(&[0xff; 56]);
        assert_eq!(x.0, [MASK; 8]);

        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..200 {
            let mut bytes = [0u8; 56];
            rng.fill_bytes(&mut bytes);
            let x = FieldElement56::from_bytes(&bytes);
            assert!(x.0.iter().all(|&limb| limb <= MASK));
            let columns: [u128; 8] = array::from_fn(|i| u128::from(x.0[i]));
            assert_eq!(x.to_bytes(), reference_bytes(&columns));
        }
    }

    #[test]
    fn to_bytes_is_canonical_around_p() {
        let mut one = [0u8; 56];
        one[0] = 1;
        let mut two_224 = [0u8; 56];
        two_224[28] = 1;

        // p itself, as bytes and as limbs.
        let p = FieldElement56(P);
        let mut p_bytes = [0xffu8; 56];
        p_bytes[28] = 0xfe;
        assert_eq!(FieldElement56::from_bytes(&p_bytes).0, P);
        assert_eq!(p.to_bytes(), [0u8; 56]);

        // p - 1 is the largest canonical value and comes back unchanged.
        let mut p_minus_one_bytes = p_bytes;
        p_minus_one_bytes[0] = 0xfe;
        assert_eq!(FieldElement56::MINUS_ONE.to_bytes(), p_minus_one_bytes);
        assert_eq!(
            FieldElement56::from_bytes(&p_minus_one_bytes).to_bytes(),
            p_minus_one_bytes
        );

        // p + 1 = 1.
        let mut p_plus_one_bytes = p_bytes;
        p_plus_one_bytes[0] = 0;
        p_plus_one_bytes[1..28].fill(0);
        p_plus_one_bytes[28] = 0xff;
        assert_eq!(
            FieldElement56::from_bytes(&p_plus_one_bytes).0,
            [0, 0, 0, 0, MASK, MASK, MASK, MASK]
        );
        assert_eq!(
            FieldElement56::from_bytes(&p_plus_one_bytes).to_bytes(),
            one
        );
        assert_eq!((&p + &FieldElement56::ONE).to_bytes(), one);

        // 2^448 - 1 = p + 2^224, the largest input of from_bytes.
        assert_eq!(FieldElement56::from_bytes(&[0xff; 56]).to_bytes(), two_224);

        // 2^448 = 2^224 + 1, which no byte string holds but limbs can.
        let mut two_224_plus_one = two_224;
        two_224_plus_one[0] = 1;
        let two_448 = FieldElement56([0, 0, 0, 0, 0, 0, 0, 1 << 56]);
        assert_eq!(two_448.to_bytes(), two_224_plus_one);

        // 2p - 1 = p - 1, the largest value that needs exactly one subtraction of p.
        let two_p_minus_one = &p + &FieldElement56::MINUS_ONE;
        assert_eq!(two_p_minus_one.to_bytes(), p_minus_one_bytes);
    }

    #[test]
    fn to_bytes_accepts_any_limbs() {
        let mut rng = StdRng::seed_from_u64(2);
        for x in arbitrary_operands(&mut rng, 2000) {
            let bytes = x.to_bytes();
            assert_eq!(bytes, reference(&x), "{:?}", x);
            // The output is a fixed point.
            assert_eq!(FieldElement56::from_bytes(&bytes).to_bytes(), bytes);
        }
        for x in loose_operands(&mut rng, 2000) {
            assert_eq!(x.to_bytes(), reference(&x), "{:?}", x);
        }
    }

    #[test]
    fn to_bytes_near_multiples_of_p() {
        // k·p + e for small k and e, written as k times the digits of p with e added to
        // limb 0: the values on either side of the points where the quotient changes.
        let mut p_bytes = [0xffu8; 56];
        p_bytes[28] = 0xfe;

        for multiple in 0u64..=4 {
            for offset in -3i64..=3 {
                if multiple == 0 && offset < 0 {
                    continue;
                }
                let mut limbs: [u64; 8] = array::from_fn(|i| multiple * P[i]);
                limbs[0] = limbs[0].wrapping_add(offset as u64);
                let x = FieldElement56(limbs);

                // e if e >= 0, and p + e if not.
                let mut expected = [0u8; 56];
                if offset >= 0 {
                    expected[0] = offset as u8;
                } else {
                    expected = p_bytes;
                    expected[0] = (0xff + offset) as u8;
                }
                assert_eq!(x.to_bytes(), expected, "{} p + {}", multiple, offset);
                assert_eq!(reference(&x), expected, "{} p + {}", multiple, offset);
            }
        }
    }

    #[test]
    fn reduce_keeps_the_value_and_tightens() {
        let mut rng = StdRng::seed_from_u64(3);
        for x in arbitrary_operands(&mut rng, 2000) {
            let reduced = FieldElement56::reduce(x.0);
            assert_tight(&reduced);
            assert!(reduced.0.iter().all(|&limb| limb < (1 << 56) + (1 << 9)));
            assert_eq!(reference(&reduced), reference(&x), "{:?}", x);
        }
    }

    // -- Arithmetic at the bounds --------------------------------------------

    #[test]
    fn add_adds_limbs() {
        let mut rng = StdRng::seed_from_u64(4);
        let operands = loose_operands(&mut rng, 40);
        for a in &operands {
            for b in &operands {
                let sum = a + b;
                for i in 0..8 {
                    assert_eq!(sum.0[i], a.0[i] + b.0[i]);
                }
                assert_eq!(sum.to_bytes(), reference_add(a, b));

                let mut assigned = *a;
                assigned += b;
                assert_eq!(assigned.0, sum.0);
            }
        }
    }

    #[test]
    fn sub_and_neg_of_loose_operands() {
        let mut rng = StdRng::seed_from_u64(5);
        let operands = loose_operands(&mut rng, 60);
        let zero = FieldElement56::ZERO;
        for a in &operands {
            let negation = -a;
            assert_tight(&negation);
            assert_eq!(negation.to_bytes(), reference_sub(&zero, a), "{:?}", a);

            let mut negated = *a;
            negated.negate();
            assert_eq!(negated.0, negation.0);

            for b in &operands {
                let difference = a - b;
                assert_tight(&difference);
                assert_eq!(
                    difference.to_bytes(),
                    reference_sub(a, b),
                    "{:?} - {:?}",
                    a,
                    b
                );
                assert_eq!(
                    difference.to_bytes(),
                    (&canonical(a) - &canonical(b)).to_bytes()
                );

                let mut assigned = *a;
                assigned -= b;
                assert_eq!(assigned.0, difference.0);
            }
        }
    }

    #[test]
    fn mul_of_loose_operands() {
        let mut rng = StdRng::seed_from_u64(6);
        let operands = loose_operands(&mut rng, 80);
        for a in &operands {
            for b in &operands {
                let product = a * b;
                assert_tight(&product);
                assert_eq!(product.to_bytes(), reference_mul(a, b), "{:?} * {:?}", a, b);
                // The same product from fully reduced operands.
                assert_eq!(
                    product.to_bytes(),
                    (&canonical(a) * &canonical(b)).to_bytes()
                );

                let mut assigned = *a;
                assigned *= b;
                assert_eq!(assigned.0, product.0);
            }
        }
    }

    #[test]
    fn square_of_loose_operands() {
        let mut rng = StdRng::seed_from_u64(7);
        for a in loose_operands(&mut rng, 3000) {
            let square = a.square();
            assert_tight(&square);
            assert_eq!(square.to_bytes(), reference_mul(&a, &a), "{:?}", a);
            assert_eq!(square.to_bytes(), (&a * &a).to_bytes());
            assert_eq!(square.to_bytes(), canonical(&a).square().to_bytes());

            let square2 = a.square2();
            assert!(square2.0.iter().all(|&limb| limb < 2 * TIGHT_BOUND));
            assert_eq!(square2.to_bytes(), (&square + &square).to_bytes());
        }
    }

    #[test]
    fn pow2k_is_repeated_squaring() {
        let mut rng = StdRng::seed_from_u64(8);
        for a in loose_operands(&mut rng, 20) {
            let mut expected = a;
            for k in 1..=10 {
                expected = expected.square();
                let power = a.pow2k(k);
                assert_tight(&power);
                assert_eq!(power.to_bytes(), expected.to_bytes());
            }
        }
    }

    #[test]
    fn mul_small_of_loose_operands() {
        let mut rng = StdRng::seed_from_u64(9);
        let constants = [0u32, 1, 2, 39081, 39082, 78163, 78164, 156328, u32::MAX];
        for a in loose_operands(&mut rng, 500) {
            for c in constants.into_iter().chain([rng.next_u32()]) {
                let product = a.mul_small(c);
                assert_tight(&product);

                let mut c_limbs = [0u64; 8];
                c_limbs[0] = u64::from(c);
                let c_element = FieldElement56(c_limbs);
                assert_eq!(
                    product.to_bytes(),
                    reference_mul(&a, &c_element),
                    "{:?} * {}",
                    a,
                    c
                );
                assert_eq!(product.to_bytes(), (&a * &c_element).to_bytes());
            }
        }
    }

    #[test]
    fn worst_case_operands() {
        // Every intermediate of every routine grows with each input limb, so
        // the operand with all limbs at the bound is the worst case.  With
        // overflow checks on, this test is the proof by execution that
        // nothing overflows; the stated bounds on the results are checked too.
        let top = FieldElement56([LOOSE_MAX; 8]);
        let zero = FieldElement56::ZERO;

        let product = &top * &top;
        assert_eq!(product.to_bytes(), reference_mul(&top, &top));
        // Limbs 1 and 5 take the carry of the wrapped carry; the rest are below 2^56.
        for (i, &limb) in product.0.iter().enumerate() {
            let bound = if i == 1 || i == 5 {
                (1 << 56) + (1 << 13)
            } else {
                1 << 56
            };
            assert!(limb < bound, "limb {} of {:?}", i, product);
        }

        let square = top.square();
        assert_eq!(square.0, product.0);

        let scaled = top.mul_small(u32::MAX);
        assert!(scaled.0.iter().all(|&limb| limb < (1 << 56) + (1 << 37)));

        // The largest and the smallest limbs a subtraction has to carry.
        let high = &top - &zero;
        let low = &zero - &top;
        for difference in [high, low] {
            assert!(difference.0.iter().all(|&limb| limb < (1 << 56) + (1 << 7)));
        }
        assert_eq!(high.to_bytes(), reference(&top));
        assert_eq!(low.to_bytes(), reference_sub(&zero, &top));
        assert_eq!((&top - &top).to_bytes(), [0u8; 56]);
    }

    #[test]
    fn chains_of_unreduced_sums_and_differences() {
        // Sums of eight tight values are loose.  Build them from tight values with limbs at
        // and near the tight bound, the way the curve formulas chain additions, and feed
        // them to every consumer without reducing in between.
        let mut rng = StdRng::seed_from_u64(10);
        for round in 0..300 {
            let terms: [FieldElement56; 16] = array::from_fn(|_| {
                if round == 0 {
                    FieldElement56([TIGHT_MAX; 8])
                } else {
                    random_limbs(&mut rng, TIGHT_BOUND)
                }
            });
            let reduced: [FieldElement56; 16] = array::from_fn(|i| canonical(&terms[i]));

            // s = t0 + ... + t7 and u = t8 + ... + t15, with and without reduction.
            let sum = |t: &[FieldElement56]| {
                let mut acc = t[0];
                for term in &t[1..] {
                    acc += term;
                }
                acc
            };
            let (s, u) = (sum(&terms[..8]), sum(&terms[8..]));
            assert!(s.is_loose() && u.is_loose());
            let reduce_sum = |t: &[FieldElement56]| {
                let mut acc = t[0];
                for term in &t[1..] {
                    acc = canonical(&(&acc + term));
                }
                acc
            };
            let (s_reduced, u_reduced) = (reduce_sum(&reduced[..8]), reduce_sum(&reduced[8..]));

            assert_eq!(s.to_bytes(), s_reduced.to_bytes());
            assert_eq!(s.to_bytes(), reference(&s));

            let product = &s * &u;
            assert_tight(&product);
            assert_eq!(product.to_bytes(), (&s_reduced * &u_reduced).to_bytes());
            assert_eq!(product.to_bytes(), reference_mul(&s, &u));

            let square = s.square();
            assert_tight(&square);
            assert_eq!(square.to_bytes(), s_reduced.square().to_bytes());

            let difference = &s - &u;
            assert_tight(&difference);
            assert_eq!(difference.to_bytes(), (&s_reduced - &u_reduced).to_bytes());

            // Differences are tight, so eight of them can be summed again:
            // (s - u) + (u - s) + ... is zero, with limbs far from zero.
            let mut alternating = difference;
            for i in 1..8 {
                let next = if i % 2 == 1 { &u - &s } else { &s - &u };
                alternating += &next;
            }
            assert!(alternating.is_loose());
            assert_eq!(alternating.to_bytes(), [0u8; 56]);
            assert_eq!((&alternating * &s).to_bytes(), [0u8; 56]);
            assert_eq!(alternating.square().to_bytes(), [0u8; 56]);

            // (s + u)·(s - u) = s² - u², where s + u needs a reduction first.
            let s_plus_u = FieldElement56::reduce((&s + &u).0);
            assert_eq!(
                (&s_plus_u * &difference).to_bytes(),
                (&s.square() - &u.square()).to_bytes()
            );

            let scaled = s.mul_small(78164);
            assert_tight(&scaled);
            assert_eq!(scaled.to_bytes(), s_reduced.mul_small(78164).to_bytes());

            assert_eq!((-&s).to_bytes(), (-&s_reduced).to_bytes());
        }
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "overflow")]
    fn limb_overflow_panics_in_this_build() {
        // The tests at the bounds count on the overflow checks of the build
        // to catch an intermediate that outgrows its type.  This one fails
        // if a profile ever turns them off while leaving debug assertions on.
        let top = core::hint::black_box(FieldElement56([u64::MAX; 8]));
        let _ = &top + &FieldElement56::ONE;
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic]
    fn mul_checks_the_loose_bound() {
        let mut limbs = [0u64; 8];
        limbs[3] = LOOSE_BOUND;
        let _ = &FieldElement56(limbs) * &FieldElement56::ONE;
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic]
    fn sub_checks_the_loose_bound() {
        let mut limbs = [0u64; 8];
        limbs[7] = LOOSE_BOUND;
        let _ = &FieldElement56::ONE - &FieldElement56(limbs);
    }

    // -- Selection ----------------------------------------------------------

    #[test]
    fn conditional_operations() {
        let mut rng = StdRng::seed_from_u64(11);
        let a = random_limbs(&mut rng, LOOSE_BOUND);
        let b = random_limbs(&mut rng, LOOSE_BOUND);
        let (no, yes) = (Choice::from(0), Choice::from(1));

        assert_eq!(FieldElement56::conditional_select(&a, &b, no).0, a.0);
        assert_eq!(FieldElement56::conditional_select(&a, &b, yes).0, b.0);

        let mut x = a;
        x.conditional_assign(&b, no);
        assert_eq!(x.0, a.0);
        x.conditional_assign(&b, yes);
        assert_eq!(x.0, b.0);

        let (mut x, mut y) = (a, b);
        FieldElement56::conditional_swap(&mut x, &mut y, no);
        assert_eq!((x.0, y.0), (a.0, b.0));
        FieldElement56::conditional_swap(&mut x, &mut y, yes);
        assert_eq!((x.0, y.0), (b.0, a.0));
    }

    #[test]
    #[cfg(feature = "zeroize")]
    fn zeroize_clears_the_limbs() {
        let mut x = FieldElement56([LOOSE_MAX; 8]);
        x.zeroize();
        assert_eq!(x.0, [0u64; 8]);
    }

    #[test]
    fn debug_prints_the_limbs() {
        let text = format!("{:?}", FieldElement56::ONE);
        assert_eq!(text, "FieldElement56([1, 0, 0, 0, 0, 0, 0, 0])");
    }
}
