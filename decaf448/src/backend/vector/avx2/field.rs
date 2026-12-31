// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/vector/avx2/field.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Four field elements side by side, on AVX2.
//!
//! A [`FieldElement28x4`] holds four elements of the field of integers modulo
//! p = 2^448 − 2^224 − 1 and applies every operation to the four at once.
//! The point arithmetic of the vector backend is written in terms of this
//! type alone, without a view of the instructions underneath.
//!
//! The notes of the parent module (`docs/avx2-notes.md`) explain the
//! representation and argue the bounds at length.  This is the summary.
//!
//! # Representation
//!
//! An element is sixteen limbs in radix 2^28, each of the eight 56-bit limbs
//! of the serial backend cut in two.  With the four elements named A, B, C
//! and D, vector `i` of the eight is
//!
//! ```text
//! (a_i, a_{i+8}, b_i, b_{i+8}, c_i, c_{i+8}, d_i, d_{i+8})
//! ```
//!
//! so each element owns one 64-bit lane of every vector, with limb `i` in
//! the low 32 bits and limb `i + 8` in the high 32 bits.
//!
//! # Bounds
//!
//! Nothing here reduces unless it says so, and nothing checks for overflow
//! in a release build: the caller chains operations within the bounds
//! below.  A vector is *bounded with b* if every limb is below 2^(28 + b),
//! and *reduced* if every limb is below 2^28 + 2^10, that is, bounded with
//! b < 0.00001.
//!
//! | routine                    | accepts                         | returns                           |
//! |----------------------------|---------------------------------|-----------------------------------|
//! | `new`, `splat`             | loose serial elements           | reduced                           |
//! | `split`                    | any limbs                       | tight if b < 0.99, loose if b < 3.99 |
//! | `blend`, `shuffle`, select | any limbs                       | the limbs, moved                  |
//! | `a + b`                    | sums below 2^32                 | the sum of the limbs              |
//! | `negate_lazy`              | limbs up to 2^29 − 4, b < 0.999 | b < 1                             |
//! | `diff_sum`                 | limbs up to 2^29 − 4, b < 0.999 | b < 1.59 from a reduced operand   |
//! | `-a`                       | limbs up to 2^32 − 32, b < 3.999 | reduced                          |
//! | `reduce`                   | any limbs                       | reduced                           |
//! | `a * b`                    | b_a + b_b ≤ 2.75                | reduced                           |
//! | `square`                   | b ≤ 1.375                       | reduced                           |
//! | `square_and_negate_D`      | b ≤ 1.375                       | A, B, C reduced; D with b < 1     |
//! | `a * (c0, c1, c2, c3)`     | any limbs, constants below 2^31 | reduced                           |
//!
//! "Tight" and "loose" are the bounds of the serial field, limbs below 2^57
//! and below 2^60.
//!
//! In whole numbers: the sum of n reduced values has limbs below
//! n·(2^28 + 2^10), which fits a lane for n up to 15, and a lazy negation
//! counts as two.  A sum of m reduced values may be multiplied by a sum of n
//! if m·n ≤ 6, and squared if m ≤ 2.  The parallel formulas of the point
//! arithmetic want products beyond that in one place: the sums of a
//! doubling are of up to five values, and the doubling calls `reduce` on
//! them before it multiplies.  An addition does not reduce.  Each of its
//! last four products is of a difference by a sum, three values' worth by
//! two, which is the whole budget with nothing to spare: at m·n = 7 a
//! column of the product can wrap.  The notes go through both formulas
//! step by step.
//!
//! Under debug assertions each routine checks the limbs it is given against
//! its own bound.  Vector arithmetic wraps without a trace, so this is the
//! only place where a formula that outgrows its budget is caught on ordinary
//! inputs and not just on the rare ones that happen to overflow.

// The elements of a vector are named A, B, C and D, in upper case.
#![allow(non_snake_case)]

use core::arch::x86_64::{
    __m256i, _mm256_blend_epi32, _mm256_permute4x64_epi64, _mm256_shuffle_epi32,
};
use core::ops::{Add, Mul, Neg};

use curve25519_dalek_derive::unsafe_target_feature;
use subtle::Choice;
use subtle::ConditionallySelectable;

use crate::backend::serial::u64::field::FieldElement56;
use crate::backend::vector::avx2::constants::{
    P_TIMES_16_HI, P_TIMES_16_LO, P_TIMES_2_HI, P_TIMES_2_LO,
};
use crate::backend::vector::packed_simd::{u32x8, u64x4};

/// The 28 bits of a limb.
const LOW_28_BITS: u32 = (1 << 28) - 1;

/// The largest limb that `negate_lazy` accepts: the smallest limb of 2p.
const NEGATE_LAZY_MAX: u32 = (1 << 29) - 4;

/// The largest limb that the reducing negation accepts: the smallest limb
/// of 16p.
const NEG_MAX: u32 = u32::MAX - 31;

/// The weight of the heaviest column of a product: column 8 holds at most
/// 38 times the product of the largest limbs of the operands.  See
/// [`recombine`].
const HEAVIEST_COLUMN: u128 = 38;

/// What a column may hold when the carry chain starts, 2^64 − 2^37: room
/// for one carry from the column below, which is below 2^36.
const COLUMN_MAX: u128 = (1 << 64) - (1 << 37);

// The two 32-bit lanes of each element, as masks for `vpblendd`.
const A_LANES: i32 = 0b0000_0011;
const B_LANES: i32 = 0b0000_1100;
const C_LANES: i32 = 0b0011_0000;
const D_LANES: i32 = 0b1100_0000;

/// A subset of the four elements A, B, C, D of a [`FieldElement28x4`].
///
/// It tells [`FieldElement28x4::blend`] which elements to replace, without
/// the caller having to know where they sit in the vectors.
#[allow(clippy::upper_case_acronyms)]
#[derive(Copy, Clone, Debug)]
pub enum Lanes {
    /// The element C.
    C,
    /// The element D.
    D,
    /// The elements A and B.
    AB,
    /// The elements A and C.
    AC,
    /// The elements C and D.
    CD,
    /// The elements A and D.
    AD,
    /// The elements B and C.
    BC,
    /// All four elements.
    ABCD,
}

/// A rearrangement of the four elements of a [`FieldElement28x4`].
///
/// A variant is named by what it makes of (A, B, C, D): `Shuffle::BADC`
/// turns it into (B, A, D, C).
#[allow(clippy::upper_case_acronyms)]
#[derive(Copy, Clone, Debug)]
pub enum Shuffle {
    /// (A, B, C, D) becomes (A, A, A, A).
    AAAA,
    /// (A, B, C, D) becomes (B, B, B, B).
    BBBB,
    /// (A, B, C, D) becomes (C, A, C, A).
    CACA,
    /// (A, B, C, D) becomes (D, B, B, D).
    DBBD,
    /// (A, B, C, D) becomes (A, C, C, A).
    ACCA,
    /// (A, B, C, D) becomes (D, B, D, B).
    DBDB,
    /// (A, B, C, D) becomes (A, B, A, B).
    ABAB,
    /// (A, B, C, D) becomes (B, A, D, C).
    BADC,
    /// (A, B, C, D) becomes (B, A, C, D).
    BACD,
    /// (A, B, C, D) becomes (A, B, D, C).
    ABDC,
}

/// The immediate operand of `vpermq` for the vector whose 64-bit lanes
/// 0, 1, 2, 3 are the lanes `first`, `second`, `third`, `fourth` of the
/// source.
const fn lanes_from(first: i32, second: i32, third: i32, fourth: i32) -> i32 {
    first | (second << 2) | (third << 4) | (fourth << 6)
}

/// Brings the high half of each element down into the even lanes.
///
/// Vector `i` of the argument has limb `i` in the even lanes and limb
/// `i + 8` in the odd ones; vector `i` of the result has limb `i + 8` in
/// the even lanes and zero in the odd ones.
#[unsafe_target_feature("avx2")]
#[inline(always)]
fn high_halves(x: &[u32x8; 8]) -> [u32x8; 8] {
    let down = |v: u32x8| -> u32x8 { u64x4::from(v).shr::<32>().into() };
    [
        down(x[0]),
        down(x[1]),
        down(x[2]),
        down(x[3]),
        down(x[4]),
        down(x[5]),
        down(x[6]),
        down(x[7]),
    ]
}

/// Adds the halves of each element: the even lanes of vector `i` of the
/// result hold limb `i` plus limb `i + 8`.
///
/// The arguments are an element and its [`high_halves`].  The limbs must be
/// below 2^31 for the sums to fit.  The odd lanes of the result are not
/// meaningful; the multiplications do not read them.
#[unsafe_target_feature("avx2")]
#[inline(always)]
fn half_sums(low: &[u32x8; 8], high: &[u32x8; 8]) -> [u32x8; 8] {
    [
        low[0] + high[0],
        low[1] + high[1],
        low[2] + high[2],
        low[3] + high[3],
        low[4] + high[4],
        low[5] + high[5],
        low[6] + high[6],
        low[7] + high[7],
    ]
}

/// The fifteen columns of the product of two eight-limb numbers, not
/// carried: column `k` is the sum of the products `x[i]·y[j]` with
/// `i + j = k`.
///
/// The limbs are read from the even lanes.  Column `k` has `k + 1` terms
/// for `k ≤ 7` and `15 − k` terms above.
#[unsafe_target_feature("avx2")]
#[inline(always)]
#[rustfmt::skip] // one column per line
fn mul8(x: &[u32x8; 8], y: &[u32x8; 8]) -> [u64x4; 15] {
    let m = |i: usize, j: usize| -> u64x4 { x[i].mul32(y[j]) };
    [
        m(0, 0),
        m(0, 1) + m(1, 0),
        m(0, 2) + m(1, 1) + m(2, 0),
        m(0, 3) + m(1, 2) + m(2, 1) + m(3, 0),
        m(0, 4) + m(1, 3) + m(2, 2) + m(3, 1) + m(4, 0),
        m(0, 5) + m(1, 4) + m(2, 3) + m(3, 2) + m(4, 1) + m(5, 0),
        m(0, 6) + m(1, 5) + m(2, 4) + m(3, 3) + m(4, 2) + m(5, 1) + m(6, 0),
        m(0, 7) + m(1, 6) + m(2, 5) + m(3, 4) + m(4, 3) + m(5, 2) + m(6, 1) + m(7, 0),
                  m(1, 7) + m(2, 6) + m(3, 5) + m(4, 4) + m(5, 3) + m(6, 2) + m(7, 1),
                            m(2, 7) + m(3, 6) + m(4, 5) + m(5, 4) + m(6, 3) + m(7, 2),
                                      m(3, 7) + m(4, 6) + m(5, 5) + m(6, 4) + m(7, 3),
                                                m(4, 7) + m(5, 6) + m(6, 5) + m(7, 4),
                                                          m(5, 7) + m(6, 6) + m(7, 5),
                                                                    m(6, 7) + m(7, 6),
                                                                              m(7, 7),
    ]
}

/// The fifteen columns of the square of an eight-limb number, not carried.
///
/// The columns are those of [`mul8`] with both operands equal.  A product
/// of two different limbs is computed once, from a doubled limb, so the
/// limbs must be below 2^31.
#[unsafe_target_feature("avx2")]
#[inline(always)]
#[rustfmt::skip] // one column per line
fn square8(x: &[u32x8; 8]) -> [u64x4; 15] {
    let m = |a: u32x8, b: u32x8| -> u64x4 { a.mul32(b) };

    let x0_2 = x[0] + x[0];
    let x1_2 = x[1] + x[1];
    let x2_2 = x[2] + x[2];
    let x3_2 = x[3] + x[3];
    let x4_2 = x[4] + x[4];
    let x5_2 = x[5] + x[5];
    let x6_2 = x[6] + x[6];

    [
        m(x[0], x[0]),
        m(x0_2, x[1]),
        m(x0_2, x[2]) + m(x[1], x[1]),
        m(x0_2, x[3]) + m(x1_2, x[2]),
        m(x0_2, x[4]) + m(x1_2, x[3]) + m(x[2], x[2]),
        m(x0_2, x[5]) + m(x1_2, x[4]) + m(x2_2, x[3]),
        m(x0_2, x[6]) + m(x1_2, x[5]) + m(x2_2, x[4]) + m(x[3], x[3]),
        m(x0_2, x[7]) + m(x1_2, x[6]) + m(x2_2, x[5]) + m(x3_2, x[4]),
                        m(x1_2, x[7]) + m(x2_2, x[6]) + m(x3_2, x[5]) + m(x[4], x[4]),
                                        m(x2_2, x[7]) + m(x3_2, x[6]) + m(x4_2, x[5]),
                                                        m(x3_2, x[7]) + m(x4_2, x[6]) + m(x[5], x[5]),
                                                                        m(x4_2, x[7]) + m(x5_2, x[6]),
                                                                        m(x5_2, x[7]) + m(x[6], x[6]),
                                                                        m(x6_2, x[7]),
                                                                        m(x[7], x[7]),
    ]
}

/// Puts the three half-size products of Karatsuba's method together modulo
/// p, as sixteen columns that are not yet carried.
///
/// Write φ = 2^224, eight limbs, and split the operands as x = x0 + x1·φ
/// and y = y0 + y1·φ.  The arguments are the columns of `low` = x0·y0, of
/// `high` = x1·y1 and of `mid` = (x0 + x1)·(y0 + y1).  Since p = φ² − φ − 1,
/// φ² ≡ φ + 1 and
///
/// ```text
/// x·y = low + (mid - low - high)·φ + high·φ²
///     ≡ (low + high) + (mid - low)·φ.
/// ```
///
/// A half-size product has fifteen columns, 0 to 14.  Columns 8 to 14 of
/// `low + high` simply land on limbs 8 to 14.  Columns 8 to 14 of
/// `mid − low` stand at φ² and above, and are counted once at φ and once at
/// 1.  Collecting what lands on each limb, for k = 0, …, 7 and with column
/// 15 of a product read as zero:
///
/// ```text
/// z[k]     = low[k] + high[k] + (mid[k + 8] - low[k + 8])
/// z[8 + k] = (mid[k] - low[k]) + mid[k + 8] + high[k + 8]
/// ```
///
/// (in the second line `low[k + 8]` appears twice with opposite signs and
/// is gone).
///
/// # Bounds
///
/// Let X and Y be the largest limbs of the two operands.  A term of `low`
/// or `high` is at most X·Y.  A term of `mid` is
/// `(x[i] + x[i + 8])·(y[j] + y[j + 8])`, at most 4·X·Y, and it is at least
/// the term `x[i]·y[j]` of `low` in the same column: the difference of the
/// two is `x[i]·y[j + 8] + x[i + 8]·y[j] + x[i + 8]·y[j + 8]`, between 0
/// and 3·X·Y.  So no subtraction below goes under zero, and with n(j) the
/// number of terms of column j, which is j + 1 up to j = 7 and 15 − j from
/// there,
///
/// ```text
/// z[k]     ≤ (2·n(k) + 3·n(k + 8))·X·Y = (23 - k)·X·Y        k = 0, …, 6
/// z[7]     ≤  2·n(7)·X·Y               = 16·X·Y
/// z[8 + k] ≤ (3·n(k) + 5·n(k + 8))·X·Y = (38 - 2k)·X·Y       k = 0, …, 6
/// z[15]    ≤  3·n(7)·X·Y               = 24·X·Y
/// ```
///
/// The heaviest column is `z[8]`, with 38·X·Y.  Every expression below adds
/// non-negative quantities, a difference `mid − low` being formed first, so
/// every partial sum is bounded by its total: when 38·X·Y fits 64 bits,
/// nothing wraps on the way.  The columns of `mid` themselves, at most
/// 8·4·X·Y = 32·X·Y, fit as well.
#[unsafe_target_feature("avx2")]
#[inline(always)]
fn recombine(low: &[u64x4; 15], high: &[u64x4; 15], mid: &[u64x4; 15]) -> [u64x4; 16] {
    [
        low[0] + high[0] + (mid[8] - low[8]),
        low[1] + high[1] + (mid[9] - low[9]),
        low[2] + high[2] + (mid[10] - low[10]),
        low[3] + high[3] + (mid[11] - low[11]),
        low[4] + high[4] + (mid[12] - low[12]),
        low[5] + high[5] + (mid[13] - low[13]),
        low[6] + high[6] + (mid[14] - low[14]),
        low[7] + high[7],
        (mid[0] - low[0]) + mid[8] + high[8],
        (mid[1] - low[1]) + mid[9] + high[9],
        (mid[2] - low[2]) + mid[10] + high[10],
        (mid[3] - low[3]) + mid[11] + high[11],
        (mid[4] - low[4]) + mid[12] + high[12],
        (mid[5] - low[5]) + mid[13] + high[13],
        (mid[6] - low[6]) + mid[14] + high[14],
        mid[7] - low[7],
    ]
}

/// Four field elements, on which every operation acts at once.
///
/// The limbs of an element are in general not below 2^28, and no operation
/// reduces unless its documentation says so.  Each one states the bounds it
/// accepts and the bounds it returns; keeping the second of one operation
/// within the first of the next is the caller's part.  The
/// [module documentation](self) has the table.
#[derive(Clone, Copy, Debug)]
pub struct FieldElement28x4(pub(crate) [u32x8; 8]);

#[unsafe_target_feature("avx2")]
impl ConditionallySelectable for FieldElement28x4 {
    /// Returns `a` if `choice` is 0 and `b` if it is 1, limbs and all, in
    /// constant time.
    fn conditional_select(
        a: &FieldElement28x4,
        b: &FieldElement28x4,
        choice: Choice,
    ) -> FieldElement28x4 {
        // All ones if the choice is 1, all zeros if it is 0.
        let mask = u32x8::splat((-(choice.unwrap_u8() as i32)) as u32);
        let select = |x: u32x8, y: u32x8| -> u32x8 { x ^ (mask & (x ^ y)) };
        FieldElement28x4([
            select(a.0[0], b.0[0]),
            select(a.0[1], b.0[1]),
            select(a.0[2], b.0[2]),
            select(a.0[3], b.0[3]),
            select(a.0[4], b.0[4]),
            select(a.0[5], b.0[5]),
            select(a.0[6], b.0[6]),
            select(a.0[7], b.0[7]),
        ])
    }
}

#[unsafe_target_feature("avx2")]
impl FieldElement28x4 {
    /// Four times the field element 0.
    pub const ZERO: FieldElement28x4 = FieldElement28x4([u32x8::splat_const::<0>(); 8]);

    /// Packs four serial field elements into a vector.
    ///
    /// # Preconditions
    ///
    /// The elements must be loose: limbs below 2^60.
    ///
    /// # Postconditions
    ///
    /// The result is reduced; its limbs are below 2^28 + 2^5.
    pub fn new(
        x0: &FieldElement56,
        x1: &FieldElement56,
        x2: &FieldElement56,
        x3: &FieldElement56,
    ) -> FieldElement28x4 {
        debug_assert!(
            [x0, x1, x2, x3]
                .iter()
                .all(|x| x.0.iter().all(|&limb| limb < 1 << 60)),
            "serial limbs too large to pack"
        );

        // A serial limb is two limbs here: its low 28 bits, and the rest,
        // which is below 2^32 because the limb is below 2^60.
        let low = |limb: u64| -> u32 { (limb as u32) & LOW_28_BITS };
        let high = |limb: u64| -> u32 { (limb >> 28) as u32 };

        // Serial limb j holds limbs 2j and 2j + 1, and serial limb j + 4
        // the limbs eight places up, which share their vectors.
        let mut buf = [u32x8::splat(0); 8];
        for j in 0..4 {
            let (a, b, c, d) = (x0.0[j], x1.0[j], x2.0[j], x3.0[j]);
            let (a8, b8, c8, d8) = (x0.0[j + 4], x1.0[j + 4], x2.0[j + 4], x3.0[j + 4]);
            buf[2 * j] = u32x8::new(
                low(a),
                low(a8),
                low(b),
                low(b8),
                low(c),
                low(c8),
                low(d),
                low(d8),
            );
            buf[2 * j + 1] = u32x8::new(
                high(a),
                high(a8),
                high(b),
                high(b8),
                high(c),
                high(c8),
                high(d),
                high(d8),
            );
        }

        // The odd limbs can be anything below 2^32.
        FieldElement28x4(buf).reduce()
    }

    /// Packs four copies of one serial field element: `new(x, x, x, x)`.
    pub fn splat(x: &FieldElement56) -> FieldElement28x4 {
        FieldElement28x4::new(x, x, x, x)
    }

    /// Unpacks the vector into four serial field elements.
    ///
    /// Nothing is carried: serial limb `j` is limb `2j` plus 2^28 times limb
    /// `2j + 1`.
    ///
    /// # Postconditions
    ///
    /// If the vector is bounded with b, the serial limbs are below
    /// 2^(56 + b) + 2^(28 + b).  The elements are tight (limbs below 2^57)
    /// if b < 0.99, as for a reduced vector, and loose (limbs below 2^60)
    /// if b < 3.99.  For still larger limbs the serial elements are correct
    /// but need `FieldElement56::reduce` before any serial arithmetic.
    pub fn split(&self) -> [FieldElement56; 4] {
        let join = |low: u32, high: u32| -> u64 { u64::from(low) + (u64::from(high) << 28) };

        let mut out = [FieldElement56::ZERO; 4];
        for j in 0..4 {
            // The even lanes of these two vectors hold limbs 2j and 2j + 1,
            // the odd lanes limbs 2j + 8 and 2j + 9.
            let (low, high) = (self.0[2 * j], self.0[2 * j + 1]);

            out[0].0[j] = join(low.extract::<0>(), high.extract::<0>());
            out[0].0[j + 4] = join(low.extract::<1>(), high.extract::<1>());
            out[1].0[j] = join(low.extract::<2>(), high.extract::<2>());
            out[1].0[j + 4] = join(low.extract::<3>(), high.extract::<3>());
            out[2].0[j] = join(low.extract::<4>(), high.extract::<4>());
            out[2].0[j + 4] = join(low.extract::<5>(), high.extract::<5>());
            out[3].0[j] = join(low.extract::<6>(), high.extract::<6>());
            out[3].0[j + 4] = join(low.extract::<7>(), high.extract::<7>());
        }
        out
    }

    /// Rearranges the four elements as `control` says.
    ///
    /// `control` should be a constant where the function is called, so that
    /// after inlining a single shuffle with an immediate operand is left.
    #[inline]
    pub fn shuffle(&self, control: Shuffle) -> FieldElement28x4 {
        // The positions of the elements, which are the 64-bit lanes.
        const A: i32 = 0;
        const B: i32 = 1;
        const C: i32 = 2;
        const D: i32 = 3;

        let shuffle_lanes = |x: u32x8| -> u32x8 {
            let x = __m256i::from(x);
            let shuffled = match control {
                Shuffle::AAAA => _mm256_permute4x64_epi64::<{ lanes_from(A, A, A, A) }>(x),
                Shuffle::BBBB => _mm256_permute4x64_epi64::<{ lanes_from(B, B, B, B) }>(x),
                Shuffle::CACA => _mm256_permute4x64_epi64::<{ lanes_from(C, A, C, A) }>(x),
                Shuffle::DBBD => _mm256_permute4x64_epi64::<{ lanes_from(D, B, B, D) }>(x),
                Shuffle::ACCA => _mm256_permute4x64_epi64::<{ lanes_from(A, C, C, A) }>(x),
                Shuffle::DBDB => _mm256_permute4x64_epi64::<{ lanes_from(D, B, D, B) }>(x),
                Shuffle::ABAB => _mm256_permute4x64_epi64::<{ lanes_from(A, B, A, B) }>(x),
                Shuffle::BADC => _mm256_permute4x64_epi64::<{ lanes_from(B, A, D, C) }>(x),
                Shuffle::BACD => _mm256_permute4x64_epi64::<{ lanes_from(B, A, C, D) }>(x),
                Shuffle::ABDC => _mm256_permute4x64_epi64::<{ lanes_from(A, B, D, C) }>(x),
            };
            shuffled.into()
        };

        FieldElement28x4([
            shuffle_lanes(self.0[0]),
            shuffle_lanes(self.0[1]),
            shuffle_lanes(self.0[2]),
            shuffle_lanes(self.0[3]),
            shuffle_lanes(self.0[4]),
            shuffle_lanes(self.0[5]),
            shuffle_lanes(self.0[6]),
            shuffle_lanes(self.0[7]),
        ])
    }

    /// Replaces the elements named by `control` with those of `other`, and
    /// keeps the rest of `self`.
    ///
    /// `control` should be a constant where the function is called, so that
    /// after inlining a single blend with an immediate operand is left.
    #[inline]
    pub fn blend(&self, other: FieldElement28x4, control: Lanes) -> FieldElement28x4 {
        let blend_lanes = |x: u32x8, y: u32x8| -> u32x8 {
            let (x, y) = (__m256i::from(x), __m256i::from(y));
            let blended = match control {
                Lanes::C => _mm256_blend_epi32::<{ C_LANES }>(x, y),
                Lanes::D => _mm256_blend_epi32::<{ D_LANES }>(x, y),
                Lanes::AB => _mm256_blend_epi32::<{ A_LANES | B_LANES }>(x, y),
                Lanes::AC => _mm256_blend_epi32::<{ A_LANES | C_LANES }>(x, y),
                Lanes::CD => _mm256_blend_epi32::<{ C_LANES | D_LANES }>(x, y),
                Lanes::AD => _mm256_blend_epi32::<{ A_LANES | D_LANES }>(x, y),
                Lanes::BC => _mm256_blend_epi32::<{ B_LANES | C_LANES }>(x, y),
                Lanes::ABCD => {
                    _mm256_blend_epi32::<{ A_LANES | B_LANES | C_LANES | D_LANES }>(x, y)
                }
            };
            blended.into()
        };

        FieldElement28x4([
            blend_lanes(self.0[0], other.0[0]),
            blend_lanes(self.0[1], other.0[1]),
            blend_lanes(self.0[2], other.0[2]),
            blend_lanes(self.0[3], other.0[3]),
            blend_lanes(self.0[4], other.0[4]),
            blend_lanes(self.0[5], other.0[5]),
            blend_lanes(self.0[6], other.0[6]),
            blend_lanes(self.0[7], other.0[7]),
        ])
    }

    /// The largest limb of each of the four elements.  For debug
    /// assertions.
    fn max_limbs(&self) -> [u32; 4] {
        let v = &self.0;
        let max = v[0]
            .max(v[1])
            .max(v[2])
            .max(v[3])
            .max(v[4])
            .max(v[5])
            .max(v[6])
            .max(v[7]);
        [
            max.extract::<0>().max(max.extract::<1>()),
            max.extract::<2>().max(max.extract::<3>()),
            max.extract::<4>().max(max.extract::<5>()),
            max.extract::<6>().max(max.extract::<7>()),
        ]
    }

    /// Whether the product of `self` and `rhs` is within the bounds of the
    /// multiplication, element by element.  For debug assertions.
    fn product_fits(&self, rhs: &FieldElement28x4) -> bool {
        let (x, y) = (self.max_limbs(), rhs.max_limbs());
        (0..4).all(|k| {
            x[k] < 1 << 31
                && y[k] < 1 << 31
                && HEAVIEST_COLUMN * u128::from(x[k]) * u128::from(y[k]) <= COLUMN_MAX
        })
    }

    /// Computes (−A, −B, −C, −D) without reducing.
    ///
    /// # Preconditions
    ///
    /// The limbs of `self` must not exceed 2^29 − 4, the smallest limb of
    /// 2p; any vector bounded with b < 0.999 will do.
    ///
    /// # Postconditions
    ///
    /// The limbs of the result are at most 2^29 − 2: it is bounded with
    /// b < 1.
    #[inline]
    pub fn negate_lazy(&self) -> FieldElement28x4 {
        debug_assert!(
            self.max_limbs().iter().all(|&limb| limb <= NEGATE_LAZY_MAX),
            "limbs too large to negate lazily"
        );

        // 2p - x, limb by limb.  No limb of x exceeds the limb of 2p it is
        // subtracted from, so no lane goes below zero.
        FieldElement28x4([
            P_TIMES_2_LO - self.0[0],
            P_TIMES_2_HI - self.0[1],
            P_TIMES_2_HI - self.0[2],
            P_TIMES_2_HI - self.0[3],
            P_TIMES_2_HI - self.0[4],
            P_TIMES_2_HI - self.0[5],
            P_TIMES_2_HI - self.0[6],
            P_TIMES_2_HI - self.0[7],
        ])
    }

    /// Computes (B − A, B + A, D − C, D + C) without reducing.
    ///
    /// # Preconditions
    ///
    /// Those of [`negate_lazy`](Self::negate_lazy), for all four elements:
    /// limbs up to 2^29 − 4, as of any vector bounded with b < 0.999.
    ///
    /// # Postconditions
    ///
    /// The limbs of a difference are below 2^29 plus the bound of the
    /// operand, and those of a sum below twice that bound.  If `self` is
    /// reduced, or bounded with b < 0.01, the result is bounded with
    /// b < 1.59: three limbs' worth.
    #[inline]
    pub fn diff_sum(&self) -> FieldElement28x4 {
        // (B, A, D, C)
        let swapped = self.shuffle(Shuffle::BADC);
        // (-A, B, -C, D)
        let signed = self.blend(self.negate_lazy(), Lanes::AC);
        // (B - A, A + B, D - C, C + D)
        swapped + signed
    }

    /// Carries once, without changing the four values modulo p.
    ///
    /// # Preconditions
    ///
    /// None: any limbs are accepted.
    ///
    /// # Postconditions
    ///
    /// The result is reduced; its limbs are below 2^28 + 2^5.
    #[inline]
    pub fn reduce(&self) -> FieldElement28x4 {
        let low_28_bits = u32x8::splat(LOW_28_BITS);
        let v = &self.0;

        // What each limb has above 28 bits, below 2^4, all at once.  Vector
        // i of these carries belongs to limbs i and i + 8, and is wanted by
        // limbs i + 1 and i + 9: by vector i + 1, in the same lanes.
        let c0 = v[0].shr::<28>();
        let c1 = v[1].shr::<28>();
        let c2 = v[2].shr::<28>();
        let c3 = v[3].shr::<28>();
        let c4 = v[4].shr::<28>();
        let c5 = v[5].shr::<28>();
        let c6 = v[6].shr::<28>();
        let c7 = v[7].shr::<28>();

        // The last vector of carries is the exception.  It holds the carry
        // of limb 7 in the even lanes and that of limb 15 in the odd ones.
        // The first goes to limb 8, across to the odd lanes of vector 0.
        // The second counts multiples of 2^448, which is 2^224 + 1 modulo
        // p: it goes to limb 8 and to limb 0, in both lanes of vector 0.
        let c7 = __m256i::from(c7);
        // (c_15, c_7) for each element: the neighbours exchanged.
        let exchanged: u32x8 = _mm256_shuffle_epi32::<0b10_11_00_01>(c7).into();
        // (0, c_15) for each element: the odd lanes kept.
        let zero = __m256i::from(u32x8::splat(0));
        let odd: u32x8 = _mm256_blend_epi32::<0b1010_1010>(zero, c7).into();

        // A limb keeps its low 28 bits and receives one carry, limb 8 two:
        // below 2^28 + 2^4, and 2^28 + 2^5 for limb 8.
        FieldElement28x4([
            (v[0] & low_28_bits) + exchanged + odd,
            (v[1] & low_28_bits) + c0,
            (v[2] & low_28_bits) + c1,
            (v[3] & low_28_bits) + c2,
            (v[4] & low_28_bits) + c3,
            (v[5] & low_28_bits) + c4,
            (v[6] & low_28_bits) + c5,
            (v[7] & low_28_bits) + c6,
        ])
    }

    /// Carries sixteen wide columns into a vector of field elements.
    ///
    /// Column `i` has weight 2^(28·i), and each 64-bit lane is the column
    /// of one of the four elements.
    ///
    /// # Preconditions
    ///
    /// Every column must be at most 2^64 − 2^37.
    ///
    /// # Postconditions
    ///
    /// The result is reduced: limbs 1, 5, 9 and 13 are below 2^28 + 2^10
    /// and the others below 2^28.
    #[inline]
    #[rustfmt::skip] // one round of carries per line
    fn reduce64(mut z: [u64x4; 16]) -> FieldElement28x4 {
        let low_28_bits = u64x4::splat(LOW_28_BITS as u64);

        // Moves what column i has above 28 bits to column i + 1.
        let carry = |z: &mut [u64x4; 16], i: usize| {
            debug_assert!(i < 15);
            z[i + 1] += z[i].shr::<28>();
            z[i] &= low_28_bits;
        };

        // Four chains of four columns, side by side.  A column is below
        // 2^64, so a carry is below 2^36; each column receives one carry
        // before its own is taken, and 2^64 - 2^37 + 2^36 does not wrap.
        carry(&mut z, 0); carry(&mut z, 4); carry(&mut z, 8);  carry(&mut z, 12);
        carry(&mut z, 1); carry(&mut z, 5); carry(&mut z, 9);  carry(&mut z, 13);
        carry(&mut z, 2); carry(&mut z, 6); carry(&mut z, 10); carry(&mut z, 14);

        // The last column of each chain hands over to the first column of
        // the next, which was cut to 28 bits in the first round.  What
        // column 15 hands over counts multiples of 2^448, which is
        // 2^224 + 1 modulo p: it goes to column 8 and to column 0.
        carry(&mut z, 3); carry(&mut z, 7); carry(&mut z, 11);
        let top = z[15].shr::<28>();
        z[15] &= low_28_bits;
        z[0] += top;
        z[8] += top;

        // Columns 0, 4 and 12 are now below 2^28 + 2^36 and column 8, which
        // received two carries, below 2^28 + 2^37.  One more step leaves
        // them below 2^28, with at most 2^8 added to columns 1, 5 and 13
        // and at most 2^9 to column 9, all four of which were below 2^28.
        carry(&mut z, 0); carry(&mut z, 4); carry(&mut z, 8);  carry(&mut z, 12);

        // Every column fits 32 bits: column i + 8 moves up beside column i.
        let pack = |low: u64x4, high: u64x4| -> u32x8 { (low + high.shl::<32>()).into() };
        FieldElement28x4([
            pack(z[0], z[8]),
            pack(z[1], z[9]),
            pack(z[2], z[10]),
            pack(z[3], z[11]),
            pack(z[4], z[12]),
            pack(z[5], z[13]),
            pack(z[6], z[14]),
            pack(z[7], z[15]),
        ])
    }

    /// Computes (A², B², C², D²).
    ///
    /// # Preconditions
    ///
    /// With X the largest limb of an element, 38·X² must be at most
    /// 2^64 − 2^37.  Any vector bounded with b ≤ 1.375 will do, such as the
    /// sum of two reduced ones.
    ///
    /// # Postconditions
    ///
    /// The result is reduced.
    pub fn square(&self) -> FieldElement28x4 {
        debug_assert!(self.product_fits(self), "limbs too large to square");

        // Karatsuba's method as in the multiplication, with three half-size
        // squares.  The limbs are below 2^29.38, so the sums of the halves
        // are below 2^30.38 and what `square8` doubles stays below 2^31.38.
        let low = &self.0;
        let high = high_halves(low);
        let sum = half_sums(low, &high);

        FieldElement28x4::reduce64(recombine(&square8(low), &square8(&high), &square8(&sum)))
    }

    /// Computes (A², B², C², −D²).
    ///
    /// The doubling formulas subtract the fourth square from a sum.  With
    /// the sign turned here, that step is an addition.
    ///
    /// # Preconditions
    ///
    /// Those of [`square`](Self::square): b ≤ 1.375.
    ///
    /// # Postconditions
    ///
    /// The elements A, B and C of the result are reduced.  The element D is
    /// negated lazily, after the reduction, and is bounded with b < 1.
    pub fn square_and_negate_D(&self) -> FieldElement28x4 {
        // The columns of a square may fill their 64 bits, which leaves no
        // multiple of p to subtract them from before the carry.  A reduced
        // square, on the other hand, is far within what `negate_lazy` takes.
        let square = self.square();
        square.blend(square.negate_lazy(), Lanes::D)
    }
}

#[unsafe_target_feature("avx2")]
impl Neg for FieldElement28x4 {
    type Output = FieldElement28x4;

    /// Computes (−A, −B, −C, −D) and reduces.
    ///
    /// For small limbs [`negate_lazy`](FieldElement28x4::negate_lazy) does
    /// without the reduction.
    ///
    /// # Preconditions
    ///
    /// The limbs of `self` must not exceed 2^32 − 32, the smallest limb of
    /// 16p; any vector bounded with b < 3.999 will do.
    ///
    /// # Postconditions
    ///
    /// The result is reduced; its limbs are below 2^28 + 2^5.
    #[inline]
    fn neg(self) -> FieldElement28x4 {
        debug_assert!(
            self.max_limbs().iter().all(|&limb| limb <= NEG_MAX),
            "limbs too large to negate"
        );

        // 16p - x, limb by limb, as in `negate_lazy`.
        FieldElement28x4([
            P_TIMES_16_LO - self.0[0],
            P_TIMES_16_HI - self.0[1],
            P_TIMES_16_HI - self.0[2],
            P_TIMES_16_HI - self.0[3],
            P_TIMES_16_HI - self.0[4],
            P_TIMES_16_HI - self.0[5],
            P_TIMES_16_HI - self.0[6],
            P_TIMES_16_HI - self.0[7],
        ])
        .reduce()
    }
}

#[unsafe_target_feature("avx2")]
impl Add<FieldElement28x4> for FieldElement28x4 {
    type Output = FieldElement28x4;

    /// Adds limb to limb, without carrying.
    ///
    /// # Preconditions
    ///
    /// The sums of the limbs must fit 32 bits: if the operands are bounded
    /// with b_1 and b_2, 2^(28 + b_1) + 2^(28 + b_2) must not exceed 2^32.
    ///
    /// # Postconditions
    ///
    /// The limbs of the result are the sums of the limbs of the operands.
    #[inline]
    fn add(self, rhs: FieldElement28x4) -> FieldElement28x4 {
        debug_assert!(
            self.max_limbs()
                .iter()
                .zip(rhs.max_limbs())
                .all(|(&x, y)| x.checked_add(y).is_some()),
            "limbs too large to add"
        );

        FieldElement28x4([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
            self.0[5] + rhs.0[5],
            self.0[6] + rhs.0[6],
            self.0[7] + rhs.0[7],
        ])
    }
}

#[unsafe_target_feature("avx2")]
impl Mul<(u32, u32, u32, u32)> for FieldElement28x4 {
    type Output = FieldElement28x4;

    /// Multiplies each element by its own small constant: computes
    /// (c_0·A, c_1·B, c_2·C, c_3·D).
    ///
    /// # Preconditions
    ///
    /// The constants must be below 2^31.  Any limbs are accepted.
    ///
    /// # Postconditions
    ///
    /// The result is reduced.
    #[inline]
    fn mul(self, scalars: (u32, u32, u32, u32)) -> FieldElement28x4 {
        debug_assert!(
            [scalars.0, scalars.1, scalars.2, scalars.3]
                .iter()
                .all(|&c| c < 1 << 31),
            "constants too large to multiply by"
        );

        // The constant of each element, where `mul32` reads it.
        let consts = u32x8::new(scalars.0, 0, scalars.1, 0, scalars.2, 0, scalars.3, 0);

        // Column i is limb i times the constant: below 2^32·2^31 = 2^63,
        // within what the carry chain accepts.
        let low = &self.0;
        let high = high_halves(low);
        FieldElement28x4::reduce64([
            low[0].mul32(consts),
            low[1].mul32(consts),
            low[2].mul32(consts),
            low[3].mul32(consts),
            low[4].mul32(consts),
            low[5].mul32(consts),
            low[6].mul32(consts),
            low[7].mul32(consts),
            high[0].mul32(consts),
            high[1].mul32(consts),
            high[2].mul32(consts),
            high[3].mul32(consts),
            high[4].mul32(consts),
            high[5].mul32(consts),
            high[6].mul32(consts),
            high[7].mul32(consts),
        ])
    }
}

#[unsafe_target_feature("avx2")]
impl Mul<&FieldElement28x4> for &FieldElement28x4 {
    type Output = FieldElement28x4;

    /// Computes (A·A', B·B', C·C', D·D').
    ///
    /// # Preconditions
    ///
    /// For each of the four pairs, with X and Y the largest limbs of the
    /// two elements: X and Y must be below 2^31, and 38·X·Y must be at most
    /// 2^64 − 2^37.
    ///
    /// Operands bounded with b_1 and b_2 satisfy this whenever
    /// b_1 + b_2 ≤ 2.75, since 38·2^58.75 < 2^63.999.  It does not matter
    /// which operand has the larger limbs.
    ///
    /// # Postconditions
    ///
    /// The result is reduced.
    #[inline]
    fn mul(self, rhs: &FieldElement28x4) -> FieldElement28x4 {
        debug_assert!(self.product_fits(rhs), "limbs too large to multiply");

        // Karatsuba's method over φ = 2^224: three products of eight limbs
        // by eight in place of four.  The low halves are read where they
        // are, in the even lanes; a 64-bit shift brings the high halves
        // there; one addition makes the sums of the halves, which fit 32
        // bits because the limbs are below 2^31.
        let (x_low, y_low) = (&self.0, &rhs.0);
        let (x_high, y_high) = (high_halves(x_low), high_halves(y_low));
        let (x_sum, y_sum) = (half_sums(x_low, &x_high), half_sums(y_low, &y_high));

        // No column of the recombination exceeds 38·X·Y: see `recombine`.
        FieldElement28x4::reduce64(recombine(
            &mul8(x_low, y_low),
            &mul8(&x_high, &y_high),
            &mul8(&x_sum, &y_sum),
        ))
    }
}

// Compiled only in a build that enables AVX2 for the whole crate: the tests
// call the vector code directly, with no run-time check to hide behind.
#[cfg(all(test, target_feature = "avx2"))]
#[allow(clippy::needless_range_loop)] // limbs and elements are addressed by index
mod test {
    use super::*;

    use core::array;
    use std::string::String;
    use std::vec::Vec;

    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    use crate::backend::serial::u64::constants::TWISTED_BASEPOINT_POINT;
    use crate::backend::vector::avx2::constants::{
        P_TIMES_16_HI, P_TIMES_16_LO, P_TIMES_2_HI, P_TIMES_2_LO,
    };
    use crate::backend::vector::avx2::edwards::{CachedPoint, ExtendedPoint};
    use crate::edwards::EdwardsPoint;
    use crate::scalar::Scalar;
    use crate::traits::{Identity, ValidityCheck};

    // The serial field is the oracle throughout: a vector is taken apart
    // into its limbs by `limbs`, which states the layout independently of
    // the code under test, each element is rebuilt as a serial field element
    // by `serial`, and the expected values are computed with the serial
    // arithmetic.

    /// The limbs of four elements: `[k][i]` is limb `i` of element `k`.
    type Limbs = [[u32; 16]; 4];

    /// The bound on the limbs of a reduced vector.
    const REDUCED_BOUND: u32 = (1 << 28) + (1 << 10);

    /// The largest limb of a reduced vector: one unit of the budget.
    const UNIT: u32 = REDUCED_BOUND - 1;

    /// The bound that `new`, `reduce` and the reducing negation keep.
    const CARRIED_BOUND: u32 = (1 << 28) + (1 << 5);

    /// The 56 bits of a serial limb, and the serial digits of p.
    const MASK56: u64 = (1 << 56) - 1;
    const P56: [u64; 8] = [
        MASK56,
        MASK56,
        MASK56,
        MASK56,
        MASK56 - 1,
        MASK56,
        MASK56,
        MASK56,
    ];

    // -- Taking vectors apart and putting them together ---------------------

    fn lanes(vector: u32x8) -> [u32; 8] {
        [
            vector.extract::<0>(),
            vector.extract::<1>(),
            vector.extract::<2>(),
            vector.extract::<3>(),
            vector.extract::<4>(),
            vector.extract::<5>(),
            vector.extract::<6>(),
            vector.extract::<7>(),
        ]
    }

    /// The limbs of the four elements, from where the layout puts them:
    /// limb `i` of element `k` in lane `2k` of vector `i`, limb `i + 8` in
    /// lane `2k + 1`.
    fn limbs(x: &FieldElement28x4) -> Limbs {
        let mut out = [[0u32; 16]; 4];
        for i in 0..8 {
            let lanes = lanes(x.0[i]);
            for k in 0..4 {
                out[k][i] = lanes[2 * k];
                out[k][i + 8] = lanes[2 * k + 1];
            }
        }
        out
    }

    /// The vector with exactly these limbs.
    fn from_limbs(limbs: &Limbs) -> FieldElement28x4 {
        FieldElement28x4(array::from_fn(|i| {
            u32x8::new(
                limbs[0][i],
                limbs[0][i + 8],
                limbs[1][i],
                limbs[1][i + 8],
                limbs[2][i],
                limbs[2][i + 8],
                limbs[3][i],
                limbs[3][i + 8],
            )
        }))
    }

    /// The serial element with the value of these limbs, the sum of
    /// `limbs[i]·2^(28·i)`, carried so that the serial arithmetic takes it.
    fn serial(limbs: &[u32; 16]) -> FieldElement56 {
        FieldElement56::reduce(array::from_fn(|j| {
            u64::from(limbs[2 * j]) + (u64::from(limbs[2 * j + 1]) << 28)
        }))
    }

    /// The values of the four elements, as the oracle sees them.
    fn values(x: &FieldElement28x4) -> [FieldElement56; 4] {
        limbs(x).map(|element| serial(&element))
    }

    fn pack(x: &[FieldElement56; 4]) -> FieldElement28x4 {
        FieldElement28x4::new(&x[0], &x[1], &x[2], &x[3])
    }

    #[track_caller]
    fn assert_values(x: &FieldElement28x4, expected: &[FieldElement56; 4]) {
        let actual = values(x);
        for k in 0..4 {
            assert_eq!(
                actual[k].to_bytes(),
                expected[k].to_bytes(),
                "element {} of {:?}",
                k,
                limbs(x)
            );
        }
    }

    #[track_caller]
    fn assert_limbs_below(x: &FieldElement28x4, bound: u32) {
        for (k, element) in limbs(x).iter().enumerate() {
            for (i, &limb) in element.iter().enumerate() {
                assert!(
                    limb < bound,
                    "limb {} of element {} is {:#x}, not below {:#x}",
                    i,
                    k,
                    limb,
                    bound
                );
            }
        }
    }

    /// Checks the bounds that the carry chain of the products promises:
    /// limbs 1, 5, 9 and 13 below 2^28 + 2^10 and the others below 2^28.
    #[track_caller]
    fn assert_carried_product(x: &FieldElement28x4) {
        for (k, element) in limbs(x).iter().enumerate() {
            for (i, &limb) in element.iter().enumerate() {
                let bound = if i % 4 == 1 { REDUCED_BOUND } else { 1 << 28 };
                assert!(limb < bound, "limb {} of element {} is {:#x}", i, k, limb);
            }
        }
    }

    // -- Operands -----------------------------------------------------------

    /// Field elements at the edges of the range and of the representation.
    fn edge_values() -> Vec<FieldElement56> {
        let one = FieldElement56::ONE;
        let two_224 = FieldElement56([0, 0, 0, 0, 1, 0, 0, 0]);
        let mut top_bit = [0u8; 56];
        top_bit[55] = 0x80;
        vec![
            FieldElement56::ZERO,
            one,
            // p - 1
            FieldElement56::MINUS_ONE,
            two_224,
            &two_224 + &one,
            &two_224 - &one,
            // All limbs all ones: 2^448 - 1, which is 2^224 modulo p.
            FieldElement56([MASK56; 8]),
            // p itself, a second way to write zero.
            FieldElement56(P56),
            // p - 2^224, the element with the low half all ones.
            -&two_224,
            &one + &one,
            // 2^447
            FieldElement56::from_bytes(&top_bit),
            FieldElement56::from_bytes(&[0x55; 56]),
            FieldElement56::from_bytes(&[0xaa; 56]),
        ]
    }

    fn random_element(rng: &mut StdRng) -> FieldElement56 {
        let mut bytes = [0u8; 56];
        rng.fill_bytes(&mut bytes);
        FieldElement56::from_bytes(&bytes)
    }

    /// Operands with a different value in each of the four elements: the
    /// edge values in every rotation, then `random` random quadruples.
    fn quadruples(rng: &mut StdRng, random: usize) -> Vec<[FieldElement56; 4]> {
        let edges = edge_values();
        let n = edges.len();
        let mut out: Vec<[FieldElement56; 4]> = (0..n)
            .map(|r| array::from_fn(|k| edges[(r + k) % n]))
            .collect();
        out.extend((0..random).map(|_| array::from_fn(|_| random_element(rng))));
        out
    }

    /// Pairs of quadruples in which every pair of edge values meets in the
    /// first element, and other pairs in the other three; then `random`
    /// random pairs.
    fn pairs_of_quadruples(
        rng: &mut StdRng,
        random: usize,
    ) -> Vec<([FieldElement56; 4], [FieldElement56; 4])> {
        let edges = edge_values();
        let n = edges.len();
        let mut out = Vec::new();
        for i in 0..n {
            for j in 0..n {
                out.push((
                    array::from_fn(|k| edges[(i + k) % n]),
                    array::from_fn(|k| edges[(j + 3 * k) % n]),
                ));
            }
        }
        for _ in 0..random {
            out.push((
                array::from_fn(|_| random_element(rng)),
                array::from_fn(|_| random_element(rng)),
            ));
        }
        out
    }

    /// Limbs that put `max` everywhere, in one half, in alternate limbs and
    /// in each single limb.
    fn limb_patterns(max: u32) -> Vec<[u32; 16]> {
        let mut out = vec![
            [max; 16],
            [0; 16],
            array::from_fn(|i| if i < 8 { max } else { 0 }),
            array::from_fn(|i| if i < 8 { 0 } else { max }),
            array::from_fn(|i| if i % 2 == 0 { max } else { 0 }),
            array::from_fn(|i| if i % 2 == 0 { 0 } else { max }),
        ];
        for i in 0..16 {
            let mut limbs = [0u32; 16];
            limbs[i] = max;
            out.push(limbs);
        }
        out
    }

    /// Random limbs up to `max`, with some pushed to the ends of the range.
    fn random_limbs(rng: &mut StdRng, max: u32) -> [u32; 16] {
        array::from_fn(|_| match rng.random_range(0..8) {
            0 => max,
            1 => 0,
            _ => rng.random_range(0..=max),
        })
    }

    /// Four elements with limbs up to `max`: the patterns in every rotation,
    /// then `random` random ones.
    fn limb_operands(rng: &mut StdRng, max: u32, random: usize) -> Vec<Limbs> {
        let patterns = limb_patterns(max);
        let n = patterns.len();
        let mut out: Vec<Limbs> = (0..n)
            .map(|r| array::from_fn(|k| patterns[(r + 5 * k) % n]))
            .collect();
        out.push([[max; 16]; 4]);
        out.extend((0..random).map(|_| array::from_fn(|_| random_limbs(rng, max))));
        out
    }

    // -- Constants ----------------------------------------------------------

    #[test]
    fn the_multiples_of_p_are_what_their_names_say() {
        for (multiple, lo, hi, smallest) in [
            (2u64, P_TIMES_2_LO, P_TIMES_2_HI, NEGATE_LAZY_MAX),
            (16u64, P_TIMES_16_LO, P_TIMES_16_HI, NEG_MAX),
        ] {
            let vector = FieldElement28x4([lo, hi, hi, hi, hi, hi, hi, hi]);

            // Limb by limb, the multiple of the digits of p.
            for element in vector.split() {
                for j in 0..8 {
                    assert_eq!(element.0[j], multiple * P56[j]);
                }
                assert_eq!(element.to_bytes(), [0u8; 56]);
            }

            // The bound the negations check is the smallest limb, limb 8.
            for element in limbs(&vector) {
                assert_eq!(element.iter().min(), Some(&smallest));
                assert_eq!(element[8], smallest);
                assert!(element
                    .iter()
                    .all(|&limb| limb <= smallest + multiple as u32));
            }
        }
    }

    // A reduced value can be negated lazily, and its lazy negation is within
    // two units.  Both are relations between constants, checked when the
    // tests are compiled.
    const _: () = assert!(UNIT <= NEGATE_LAZY_MAX && NEGATE_LAZY_MAX + 2 <= 2 * UNIT);

    #[test]
    fn the_test_bounds_are_the_documented_ones() {
        // Fifteen reduced values can be summed in a lane and sixteen cannot.
        assert!(15 * u64::from(UNIT) <= u64::from(u32::MAX));
        assert!(16 * u64::from(UNIT) > u64::from(u32::MAX));
        // Products of m and n units fit exactly when m·n <= 6.
        let fits = |m: u128, n: u128| {
            HEAVIEST_COLUMN * m * n * u128::from(UNIT) * u128::from(UNIT) <= COLUMN_MAX
        };
        assert!(fits(6, 1) && fits(3, 2) && fits(2, 2));
        assert!(!fits(7, 1) && !fits(3, 3) && !fits(4, 2));
        // What the point formulas multiply.  An addition: a difference, a
        // sum and two coordinates by the elements of a cached point, the
        // last of which may be a lazy negation, and then differences by
        // sums.  None of it is reduced first, and the last step has nothing
        // to spare.
        assert!(fits(3, 1) && fits(2, 1) && fits(1, 1) && fits(1, 2));
        assert!(fits(3, 2) && !fits(3, 3));
        // A doubling: its sums S5, S6, S8 and S9 are of 2, 3, 5 and 4
        // values' worth.  Of its four products only S5·S6 would fit as it
        // is; S8·S9, S8·S6 and S5·S9 would not, which is why the doubling
        // reduces the sums first.
        assert!(fits(2, 3));
        assert!(!fits(5, 4) && !fits(5, 3) && !fits(2, 4));
        // The bit bounds of the documentation are within the exact ones.
        let bound = |b: f64| (2f64.powf(28.0 + b)).ceil() as u128;
        assert!(HEAVIEST_COLUMN * bound(2.75) * bound(0.0) <= COLUMN_MAX);
        assert!(HEAVIEST_COLUMN * bound(1.375) * bound(1.375) <= COLUMN_MAX);
        assert!(HEAVIEST_COLUMN * bound(1.59) * bound(1.0) <= COLUMN_MAX);
        assert!(bound(0.999) - 1 <= u128::from(NEGATE_LAZY_MAX));
        assert!(bound(3.999) - 1 <= u128::from(NEG_MAX));
        assert!(u128::from(REDUCED_BOUND) <= bound(0.00001));
        assert!(3 * u128::from(REDUCED_BOUND) <= bound(1.59));
    }

    #[test]
    fn the_processor_is_reported_to_have_avx2() {
        // These tests exist only in a build for AVX2, where the query that
        // the dispatch will use must agree.
        assert!(crate::backend::avx2_is_available());
    }

    // -- Packing and unpacking ----------------------------------------------

    #[test]
    fn new_puts_limb_i_beside_limb_i_plus_8() {
        // Element k has the limbs 100·(k + 1) + i, small enough to stay put.
        let limb = |k: usize, i: usize| 100 * (k as u64 + 1) + i as u64;
        let x: [FieldElement56; 4] = array::from_fn(|k| {
            FieldElement56(array::from_fn(|j| {
                limb(k, 2 * j) + (limb(k, 2 * j + 1) << 28)
            }))
        });
        let vector = pack(&x);

        for i in 0..8 {
            let lanes = lanes(vector.0[i]);
            for k in 0..4 {
                assert_eq!(u64::from(lanes[2 * k]), limb(k, i));
                assert_eq!(u64::from(lanes[2 * k + 1]), limb(k, i + 8));
            }
        }
        // The helpers of these tests agree with that layout.
        let expected: Limbs = array::from_fn(|k| array::from_fn(|i| limb(k, i) as u32));
        assert_eq!(limbs(&vector), expected);
        assert_eq!(limbs(&from_limbs(&expected)), expected);
    }

    #[test]
    fn new_and_split_round_trip() {
        let mut rng = StdRng::seed_from_u64(0x2801);
        let mut operands = quadruples(&mut rng, 500);
        // Loose serial limbs: the largest, and random ones.
        operands.push([FieldElement56([(1 << 60) - 1; 8]); 4]);
        for _ in 0..500 {
            operands.push(array::from_fn(|_| {
                FieldElement56(array::from_fn(|_| match rng.random_range(0..4) {
                    0 => (1 << 60) - 1,
                    _ => rng.random_range(0..1u64 << 60),
                }))
            }));
        }

        for x in &operands {
            let vector = pack(x);
            assert_limbs_below(&vector, CARRIED_BOUND);
            assert_values(&vector, x);

            let split = vector.split();
            for k in 0..4 {
                assert_eq!(split[k], x[k]);
                // Reduced limbs come out tight.
                assert!(split[k].0.iter().all(|&limb| limb < 1 << 57));
            }
        }
    }

    #[test]
    fn splat_copies_and_zero_is_zero() {
        let mut rng = StdRng::seed_from_u64(0x2802);
        for x in edge_values()
            .into_iter()
            .chain((0..50).map(|_| random_element(&mut rng)))
        {
            let vector = FieldElement28x4::splat(&x);
            assert_eq!(limbs(&vector), limbs(&pack(&[x; 4])));
            assert_values(&vector, &[x; 4]);
        }
        assert_eq!(limbs(&FieldElement28x4::ZERO), [[0u32; 16]; 4]);
        assert_values(&FieldElement28x4::ZERO, &[FieldElement56::ZERO; 4]);
    }

    #[test]
    fn split_joins_limbs_without_carrying() {
        let mut rng = StdRng::seed_from_u64(0x2803);
        for x in limb_operands(&mut rng, u32::MAX, 500) {
            let split = from_limbs(&x).split();
            for k in 0..4 {
                for j in 0..8 {
                    assert_eq!(
                        split[k].0[j],
                        u64::from(x[k][2 * j]) + (u64::from(x[k][2 * j + 1]) << 28)
                    );
                }
                // The limbs may be past the loose bound here.
                assert_eq!(FieldElement56::reduce(split[k].0), serial(&x[k]));
            }
        }
        // Where the documentation says the result is tight, and loose.
        let tight = (2f64.powf(28.99)) as u32;
        let loose = (2f64.powf(31.99)) as u32;
        for (max, serial_bound) in [(tight, 1u64 << 57), (loose, 1u64 << 60)] {
            for element in from_limbs(&[[max; 16]; 4]).split() {
                assert!(element.0.iter().all(|&limb| limb < serial_bound));
            }
        }
    }

    // -- Moving elements around ---------------------------------------------

    const ALL_SHUFFLES: [Shuffle; 10] = [
        Shuffle::AAAA,
        Shuffle::BBBB,
        Shuffle::CACA,
        Shuffle::DBBD,
        Shuffle::ACCA,
        Shuffle::DBDB,
        Shuffle::ABAB,
        Shuffle::BADC,
        Shuffle::BACD,
        Shuffle::ABDC,
    ];

    const ALL_LANES: [Lanes; 8] = [
        Lanes::C,
        Lanes::D,
        Lanes::AB,
        Lanes::AC,
        Lanes::CD,
        Lanes::AD,
        Lanes::BC,
        Lanes::ABCD,
    ];

    // The position of a selector in the lists above.  A new variant does
    // not compile until it is given one, and with it a place in the lists.
    fn shuffle_number(control: Shuffle) -> usize {
        match control {
            Shuffle::AAAA => 0,
            Shuffle::BBBB => 1,
            Shuffle::CACA => 2,
            Shuffle::DBBD => 3,
            Shuffle::ACCA => 4,
            Shuffle::DBDB => 5,
            Shuffle::ABAB => 6,
            Shuffle::BADC => 7,
            Shuffle::BACD => 8,
            Shuffle::ABDC => 9,
        }
    }

    fn lanes_number(control: Lanes) -> usize {
        match control {
            Lanes::C => 0,
            Lanes::D => 1,
            Lanes::AB => 2,
            Lanes::AC => 3,
            Lanes::CD => 4,
            Lanes::AD => 5,
            Lanes::BC => 6,
            Lanes::ABCD => 7,
        }
    }

    /// The elements that the name of a selector spells out, as indices.
    fn elements_named(name: &str) -> Vec<usize> {
        name.chars()
            .map(|letter| match letter {
                'A' => 0,
                'B' => 1,
                'C' => 2,
                'D' => 3,
                _ => panic!("{} is not an element", letter),
            })
            .collect()
    }

    /// Two vectors of unrelated 32-bit limbs.
    fn arbitrary_vectors(rng: &mut StdRng) -> (Limbs, Limbs) {
        (
            array::from_fn(|_| array::from_fn(|_| rng.next_u32())),
            array::from_fn(|_| array::from_fn(|_| rng.next_u32())),
        )
    }

    #[test]
    fn shuffle_does_what_the_name_of_each_selector_says() {
        for (i, &control) in ALL_SHUFFLES.iter().enumerate() {
            assert_eq!(shuffle_number(control), i);
        }

        let mut rng = StdRng::seed_from_u64(0x2804);
        for _ in 0..20 {
            let (x, _) = arbitrary_vectors(&mut rng);
            for control in ALL_SHUFFLES {
                let name: String = format!("{:?}", control);
                let sources = elements_named(&name);
                assert_eq!(sources.len(), 4);

                let shuffled = limbs(&from_limbs(&x).shuffle(control));
                for k in 0..4 {
                    assert_eq!(shuffled[k], x[sources[k]], "{} element {}", name, k);
                }
            }
        }
    }

    #[test]
    fn blend_replaces_the_elements_each_selector_names() {
        for (i, &control) in ALL_LANES.iter().enumerate() {
            assert_eq!(lanes_number(control), i);
        }

        let mut rng = StdRng::seed_from_u64(0x2805);
        for _ in 0..20 {
            let (x, y) = arbitrary_vectors(&mut rng);
            for control in ALL_LANES {
                let name: String = format!("{:?}", control);
                let replaced = elements_named(&name);

                let blended = limbs(&from_limbs(&x).blend(from_limbs(&y), control));
                for k in 0..4 {
                    let expected = if replaced.contains(&k) { y[k] } else { x[k] };
                    assert_eq!(blended[k], expected, "{} element {}", name, k);
                }
            }
        }
    }

    #[test]
    fn conditional_select_takes_one_operand_whole() {
        let mut rng = StdRng::seed_from_u64(0x2806);
        for _ in 0..20 {
            let (x, y) = arbitrary_vectors(&mut rng);
            let (a, b) = (from_limbs(&x), from_limbs(&y));
            let (no, yes) = (Choice::from(0), Choice::from(1));

            assert_eq!(limbs(&FieldElement28x4::conditional_select(&a, &b, no)), x);
            assert_eq!(limbs(&FieldElement28x4::conditional_select(&a, &b, yes)), y);

            let mut assigned = a;
            assigned.conditional_assign(&b, no);
            assert_eq!(limbs(&assigned), x);
            assigned.conditional_assign(&b, yes);
            assert_eq!(limbs(&assigned), y);

            let (mut left, mut right) = (a, b);
            FieldElement28x4::conditional_swap(&mut left, &mut right, no);
            assert_eq!((limbs(&left), limbs(&right)), (x, y));
            FieldElement28x4::conditional_swap(&mut left, &mut right, yes);
            assert_eq!((limbs(&left), limbs(&right)), (y, x));
        }
    }

    // -- Carrying, adding and negating --------------------------------------

    #[test]
    fn reduce_carries_any_limbs() {
        let mut rng = StdRng::seed_from_u64(0x2807);
        let mut operands = limb_operands(&mut rng, u32::MAX, 2000);
        operands.extend(limb_operands(&mut rng, UNIT, 200));
        operands.extend(limb_operands(&mut rng, LOW_28_BITS, 200));
        for _ in 0..2000 {
            operands.push(array::from_fn(|_| array::from_fn(|_| rng.next_u32())));
        }

        for x in &operands {
            let reduced = from_limbs(x).reduce();
            assert_limbs_below(&reduced, CARRIED_BOUND);
            assert_values(&reduced, &x.map(|element| serial(&element)));

            // Limbs that are already below 2^28 are left alone.
            if x.iter().flatten().all(|&limb| limb <= LOW_28_BITS) {
                assert_eq!(limbs(&reduced), *x);
            }
        }
    }

    #[test]
    fn reduce_wraps_the_top_carry_to_limbs_0_and_8() {
        // One element with 2^448 + 2^224 in limbs 15 and 7: both carries
        // cross from the last vector to the first.
        let mut x = [[0u32; 16]; 4];
        x[1][15] = 5 << 28;
        x[1][7] = 3 << 28;
        let reduced = limbs(&from_limbs(&x).reduce());

        let mut expected = [[0u32; 16]; 4];
        expected[1][0] = 5;
        expected[1][8] = 5 + 3;
        assert_eq!(reduced, expected);
    }

    #[test]
    fn add_adds_limbs() {
        let mut rng = StdRng::seed_from_u64(0x2808);
        // Sums up to the very top of a lane.
        let half = u32::MAX / 2;
        let xs = limb_operands(&mut rng, half, 300);
        let ys = limb_operands(&mut rng, half + 1, 300);
        for (x, y) in xs.iter().zip(&ys) {
            let sum = from_limbs(x) + from_limbs(y);
            let expected: Limbs = array::from_fn(|k| array::from_fn(|i| x[k][i] + y[k][i]));
            assert_eq!(limbs(&sum), expected);
        }
        assert_eq!(
            limbs(&(from_limbs(&[[half; 16]; 4]) + from_limbs(&[[half + 1; 16]; 4]))),
            [[u32::MAX; 16]; 4]
        );

        for (x, y) in pairs_of_quadruples(&mut rng, 300) {
            let sum = pack(&x) + pack(&y);
            assert_values(&sum, &array::from_fn(|k| &x[k] + &y[k]));
        }
    }

    #[test]
    fn negate_lazy_subtracts_from_2p() {
        let mut rng = StdRng::seed_from_u64(0x2809);
        let mut operands = limb_operands(&mut rng, NEGATE_LAZY_MAX, 1000);
        operands.extend(limb_operands(&mut rng, UNIT, 300));
        operands.extend(quadruples(&mut rng, 300).iter().map(|x| limbs(&pack(x))));

        let two_p = limbs(&FieldElement28x4([
            P_TIMES_2_LO,
            P_TIMES_2_HI,
            P_TIMES_2_HI,
            P_TIMES_2_HI,
            P_TIMES_2_HI,
            P_TIMES_2_HI,
            P_TIMES_2_HI,
            P_TIMES_2_HI,
        ]));
        for x in &operands {
            let negated = from_limbs(x).negate_lazy();
            assert_limbs_below(&negated, 1 << 29);
            assert_values(&negated, &x.map(|element| -&serial(&element)));

            let expected: Limbs = array::from_fn(|k| array::from_fn(|i| two_p[k][i] - x[k][i]));
            assert_eq!(limbs(&negated), expected);
        }
    }

    #[test]
    fn neg_negates_and_reduces() {
        let mut rng = StdRng::seed_from_u64(0x280a);
        let mut operands = limb_operands(&mut rng, NEG_MAX, 1000);
        operands.extend(limb_operands(&mut rng, UNIT, 300));
        operands.extend(quadruples(&mut rng, 300).iter().map(|x| limbs(&pack(x))));

        for x in &operands {
            let negated = -from_limbs(x);
            assert_limbs_below(&negated, CARRIED_BOUND);
            assert_values(&negated, &x.map(|element| -&serial(&element)));
        }
    }

    #[test]
    fn diff_sum_makes_differences_and_sums() {
        let mut rng = StdRng::seed_from_u64(0x280b);
        let mut operands = limb_operands(&mut rng, NEGATE_LAZY_MAX, 1000);
        operands.extend(limb_operands(&mut rng, UNIT, 500));
        operands.extend(quadruples(&mut rng, 500).iter().map(|x| limbs(&pack(x))));

        for x in &operands {
            let [a, b, c, d] = x.map(|element| serial(&element));
            let result = from_limbs(x).diff_sum();
            assert_values(&result, &[&b - &a, &b + &a, &d - &c, &d + &c]);

            // A difference is below 2^29 plus the bound of the operand, and
            // a sum below twice that bound.
            let max = *x.iter().flatten().max().expect("sixty-four limbs");
            assert_limbs_below(&result, (1 << 29) + max + 1);
            if max <= UNIT {
                assert_limbs_below(&result, 3 * REDUCED_BOUND);
            }
        }
    }

    // -- Multiplying --------------------------------------------------------

    #[test]
    fn mul_of_reduced_operands() {
        let mut rng = StdRng::seed_from_u64(0x280c);
        for (x, y) in pairs_of_quadruples(&mut rng, 3000) {
            let product = &pack(&x) * &pack(&y);
            assert_carried_product(&product);
            assert_values(&product, &array::from_fn(|k| &x[k] * &y[k]));

            let split = product.split();
            for k in 0..4 {
                assert_eq!(split[k], &x[k] * &y[k]);
            }
        }
    }

    #[test]
    fn square_of_reduced_operands() {
        let mut rng = StdRng::seed_from_u64(0x280d);
        for x in quadruples(&mut rng, 3000) {
            let vector = pack(&x);
            let squares: [FieldElement56; 4] = array::from_fn(|k| x[k].square());

            let square = vector.square();
            assert_carried_product(&square);
            assert_values(&square, &squares);
            // The same limbs as the multiplication by itself.
            assert_eq!(limbs(&square), limbs(&(&vector * &vector)));

            let negated = vector.square_and_negate_D();
            assert_values(
                &negated,
                &[squares[0], squares[1], squares[2], -&squares[3]],
            );
            // A, B and C exactly as `square` leaves them; D below 2^29.
            let (plain, signed) = (limbs(&square), limbs(&negated));
            assert_eq!(signed[..3], plain[..3]);
            assert!(signed[3].iter().all(|&limb| limb < 1 << 29));
        }
    }

    /// Constants for `Mul<(u32, u32, u32, u32)>`: those of the curve, the
    /// extremes, and random ones.
    fn small_constants(rng: &mut StdRng, random: usize) -> Vec<(u32, u32, u32, u32)> {
        let top = (1u32 << 31) - 1;
        let mut out = vec![
            (1, 1, 2, 78164),
            (0, 1, 2, 3),
            (39081, 39082, 78163, 156328),
            (top, top, top, top),
            (top, 0, 1, top - 1),
        ];
        out.extend((0..random).map(|_| {
            (
                rng.random_range(0..=top),
                rng.random_range(0..=top),
                rng.random_range(0..=top),
                rng.random_range(0..=top),
            )
        }));
        out
    }

    /// The serial product of an element and a small constant.
    fn scaled(x: &FieldElement56, c: u32) -> FieldElement56 {
        x.mul_small(c)
    }

    #[test]
    fn mul_by_small_constants() {
        let mut rng = StdRng::seed_from_u64(0x280e);
        let constants = small_constants(&mut rng, 20);
        for x in quadruples(&mut rng, 300) {
            for &c in &constants {
                let product = pack(&x) * c;
                assert_carried_product(&product);
                assert_values(
                    &product,
                    &[
                        scaled(&x[0], c.0),
                        scaled(&x[1], c.1),
                        scaled(&x[2], c.2),
                        scaled(&x[3], c.3),
                    ],
                );
            }
        }

        // The example the caching of a point will use: (1, 1, 2, -2·d̂).
        let ones = FieldElement28x4::splat(&FieldElement56::ONE) * (1, 1, 2, 78164);
        let expected: Limbs = array::from_fn(|k| {
            let mut element = [0u32; 16];
            element[0] = [1, 1, 2, 78164][k];
            element
        });
        assert_eq!(limbs(&ones), expected);
    }

    // -- Each element by itself ---------------------------------------------

    /// Checks that `f` treats each element by itself: with one element of
    /// the operand replaced, that element of the result changes to what `f`
    /// makes of the replacement in that position, and no other limb moves.
    #[track_caller]
    fn assert_elementwise(
        f: impl Fn(&FieldElement28x4) -> FieldElement28x4,
        x: &Limbs,
        replacement: &[u32; 16],
    ) {
        let base = limbs(&f(&from_limbs(x)));
        let alone = limbs(&f(&from_limbs(&[*replacement; 4])));
        for k in 0..4 {
            let mut changed = *x;
            changed[k] = *replacement;
            let result = limbs(&f(&from_limbs(&changed)));
            for j in 0..4 {
                let expected = if j == k { alone[j] } else { base[j] };
                assert_eq!(result[j], expected, "element {} after replacing {}", j, k);
            }
        }
    }

    #[test]
    fn operations_keep_the_four_elements_apart() {
        let mut rng = StdRng::seed_from_u64(0x280f);
        for round in 0..60 {
            // Reduced operands, at the bound in the first round.
            let reduced = |rng: &mut StdRng| -> [u32; 16] {
                if round == 0 {
                    [UNIT; 16]
                } else {
                    random_limbs(rng, UNIT)
                }
            };
            let x: Limbs = array::from_fn(|_| reduced(&mut rng));
            let y: Limbs = array::from_fn(|_| reduced(&mut rng));
            let other = random_limbs(&mut rng, UNIT);
            let fixed = from_limbs(&y);

            assert_elementwise(|v| v.reduce(), &x, &other);
            assert_elementwise(|v| -*v, &x, &other);
            assert_elementwise(|v| v.negate_lazy(), &x, &other);
            assert_elementwise(|v| v.square(), &x, &other);
            assert_elementwise(|v| v.square_and_negate_D(), &x, &other);
            assert_elementwise(|v| *v * (1, 1, 2, 78164), &x, &other);
            assert_elementwise(|v| *v + fixed, &x, &other);
            assert_elementwise(|v| fixed + *v, &x, &other);
            assert_elementwise(|v| v * &fixed, &x, &other);
            assert_elementwise(|v| &fixed * v, &x, &other);
            assert_elementwise(
                |v| FieldElement28x4::conditional_select(&fixed, v, Choice::from(1)),
                &x,
                &other,
            );
            assert_elementwise(|v| v.blend(fixed, Lanes::AD), &x, &other);
            assert_elementwise(|v| fixed.blend(*v, Lanes::BC), &x, &other);

            // `new` and `split` as well, through the serial elements.
            let serial_x = x.map(|element| serial(&element));
            let serial_other = serial(&other);
            let base = limbs(&pack(&serial_x));
            for k in 0..4 {
                let mut changed = serial_x;
                changed[k] = serial_other;
                let packed = pack(&changed);
                let result = limbs(&packed);
                for j in 0..4 {
                    if j != k {
                        assert_eq!(result[j], base[j]);
                    }
                }
                assert_eq!(packed.split()[k], serial_other);
            }

            // `diff_sum` works on the pairs (A, B) and (C, D): a change in
            // one pair leaves the other alone.
            let base = limbs(&from_limbs(&x).diff_sum());
            for k in 0..4 {
                let mut changed = x;
                changed[k] = other;
                let result = limbs(&from_limbs(&changed).diff_sum());
                let untouched = if k < 2 { 2..4 } else { 0..2 };
                for j in untouched {
                    assert_eq!(result[j], base[j]);
                }
            }
        }
    }

    // -- At the bounds ------------------------------------------------------

    /// The largest y with 38·x·y within what the carry chain accepts, as
    /// long as it is a limb the multiplication takes.
    fn largest_partner(x: u32) -> u32 {
        let y = COLUMN_MAX / (HEAVIEST_COLUMN * u128::from(x));
        y.min((1 << 31) - 1) as u32
    }

    /// Pairs of largest limbs on the edge of what the multiplication
    /// accepts, the larger limbs on either side.
    fn extreme_limb_pairs() -> Vec<(u32, u32)> {
        // The largest limb whose square fits.
        let mut root = ((COLUMN_MAX / HEAVIEST_COLUMN) as f64).sqrt() as u128;
        while HEAVIEST_COLUMN * root * root > COLUMN_MAX {
            root -= 1;
        }
        while HEAVIEST_COLUMN * (root + 1) * (root + 1) <= COLUMN_MAX {
            root += 1;
        }
        let root = root as u32;
        // It may meet itself, and the next limb up may not.
        assert!(largest_partner(root) >= root);
        assert!(largest_partner(root + 1) < root + 1);

        let mut out = vec![(root, root)];
        for x in [
            LOW_28_BITS,
            UNIT,
            2 * UNIT,
            3 * UNIT,
            6 * UNIT,
            NEGATE_LAZY_MAX + 2,
            (2f64.powf(28.0 + 1.59)) as u32,
            (2f64.powf(28.0 + 2.33)) as u32,
            (2f64.powf(28.0 + 2.75)) as u32,
            1 << 30,
            (1 << 31) - 1,
        ] {
            let y = largest_partner(x);
            // On the edge: one more and the product would be refused.
            assert!(HEAVIEST_COLUMN * u128::from(x) * u128::from(y) <= COLUMN_MAX);
            assert!(
                y == (1 << 31) - 1
                    || HEAVIEST_COLUMN * u128::from(x) * u128::from(y + 1) > COLUMN_MAX
            );
            out.push((x, y));
            out.push((y, x));
        }
        out
    }

    /// Multiplies, and checks the product against the oracle and its limbs
    /// against the promise.
    #[track_caller]
    fn check_mul(x: &Limbs, y: &Limbs) {
        let product = &from_limbs(x) * &from_limbs(y);
        assert_carried_product(&product);
        assert_values(
            &product,
            &array::from_fn(|k| &serial(&x[k]) * &serial(&y[k])),
        );
    }

    #[test]
    fn mul_at_the_edge_of_its_bounds() {
        let mut rng = StdRng::seed_from_u64(0x2810);
        for (max_x, max_y) in extreme_limb_pairs() {
            // Every limb of both operands at its largest.  A column is a
            // sum of products of limbs, so this is the worst case.
            let (top_x, top_y) = ([[max_x; 16]; 4], [[max_y; 16]; 4]);
            check_mul(&top_x, &top_y);

            let xs = limb_operands(&mut rng, max_x, 60);
            let ys = limb_operands(&mut rng, max_y, 60);
            for (x, y) in xs.iter().zip(&ys) {
                check_mul(x, y);
                check_mul(x, &top_y);
                check_mul(&top_x, y);
            }
        }
    }

    #[test]
    fn square_at_the_edge_of_its_bounds() {
        let mut rng = StdRng::seed_from_u64(0x2811);
        // The largest limb whose square fits, and the sum of two reduced
        // values, which is what the doubling squares.
        let root = extreme_limb_pairs()[0].0;
        assert!(2 * UNIT <= root && (2f64.powf(28.0 + 1.375)) as u32 <= root);

        for max in [root, 2 * UNIT] {
            for x in limb_operands(&mut rng, max, 400) {
                let vector = from_limbs(&x);
                let squares = x.map(|element| serial(&element).square());

                let square = vector.square();
                assert_carried_product(&square);
                assert_values(&square, &squares);
                assert_eq!(limbs(&square), limbs(&(&vector * &vector)));

                let negated = vector.square_and_negate_D();
                assert_values(
                    &negated,
                    &[squares[0], squares[1], squares[2], -&squares[3]],
                );
                assert_limbs_below(&negated, 1 << 29);
            }
        }
    }

    #[test]
    fn mul_by_small_constants_of_any_limbs() {
        let mut rng = StdRng::seed_from_u64(0x2812);
        let constants = small_constants(&mut rng, 10);
        for x in limb_operands(&mut rng, u32::MAX, 200) {
            for &c in &constants {
                let product = from_limbs(&x) * c;
                assert_carried_product(&product);
                assert_values(
                    &product,
                    &[
                        scaled(&serial(&x[0]), c.0),
                        scaled(&serial(&x[1]), c.1),
                        scaled(&serial(&x[2]), c.2),
                        scaled(&serial(&x[3]), c.3),
                    ],
                );
            }
        }
    }

    // -- The column analysis, on exact integers -----------------------------

    /// The fifteen columns of a product of eight limbs by eight, exactly.
    fn exact_mul8(x: &[u128], y: &[u128]) -> [u128; 15] {
        let mut columns = [0u128; 15];
        for i in 0..8 {
            for j in 0..8 {
                columns[i + j] += x[i] * y[j];
            }
        }
        columns
    }

    /// The sixteen columns that the multiplication hands to its carry
    /// chain, formed as `recombine` forms them but in integers that cannot
    /// wrap.
    fn exact_columns(x: &[u32; 16], y: &[u32; 16]) -> [u128; 16] {
        let wide = |limbs: &[u32]| -> Vec<u128> { limbs.iter().map(|&l| u128::from(l)).collect() };
        let sums = |limbs: &[u32; 16]| -> Vec<u128> {
            (0..8)
                .map(|i| u128::from(limbs[i]) + u128::from(limbs[i + 8]))
                .collect()
        };
        let low = exact_mul8(&wide(&x[..8]), &wide(&y[..8]));
        let high = exact_mul8(&wide(&x[8..]), &wide(&y[8..]));
        let mid = exact_mul8(&sums(x), &sums(y));

        array::from_fn(|i| {
            let k = i % 8;
            match (i < 8, k < 7) {
                (true, true) => low[k] + high[k] + (mid[k + 8] - low[k + 8]),
                (true, false) => low[k] + high[k],
                (false, true) => (mid[k] - low[k]) + mid[k + 8] + high[k + 8],
                (false, false) => mid[k] - low[k],
            }
        })
    }

    /// The same sixteen columns by another route: the thirty-one columns of
    /// the plain product, folded from the top with 2^448 = 2^224 + 1.
    fn schoolbook_columns(x: &[u32; 16], y: &[u32; 16]) -> [u128; 16] {
        let mut columns = [0u128; 31];
        for i in 0..16 {
            for j in 0..16 {
                columns[i + j] += u128::from(x[i]) * u128::from(y[j]);
            }
        }
        // Column 16 + m stands at 2^448·2^(28·m): it is added to columns
        // m + 8 and m.  From the top down, so that what lands on a column
        // above 15 is folded again.
        for m in (0..15).rev() {
            let top = columns[16 + m];
            columns[m + 8] += top;
            columns[m] += top;
        }
        array::from_fn(|i| columns[i])
    }

    #[test]
    fn the_columns_weigh_what_the_analysis_says() {
        // With every limb at its largest, column i is its weight times the
        // product of the two limbs.
        let weights: [u128; 16] = [
            23, 22, 21, 20, 19, 18, 17, 16, 38, 36, 34, 32, 30, 28, 26, 24,
        ];
        assert_eq!(weights.iter().max(), Some(&HEAVIEST_COLUMN));

        let mut rng = StdRng::seed_from_u64(0x2813);
        for (max_x, max_y) in extreme_limb_pairs() {
            let unit = u128::from(max_x) * u128::from(max_y);
            let top = exact_columns(&[max_x; 16], &[max_y; 16]);
            for i in 0..16 {
                assert_eq!(top[i], weights[i] * unit);
                // The bound of the multiplication is the bound of the carry chain.
                assert!(top[i] <= COLUMN_MAX);
            }

            // No smaller limbs make a larger column, and the two routes to
            // the columns agree.
            for _ in 0..200 {
                let (x, y) = (random_limbs(&mut rng, max_x), random_limbs(&mut rng, max_y));
                let columns = exact_columns(&x, &y);
                assert_eq!(columns, schoolbook_columns(&x, &y));
                for i in 0..16 {
                    assert!(columns[i] <= top[i]);
                }
            }
        }

        // The multiplication by a constant: a limb times a constant below 2^31.
        assert!(u128::from(u32::MAX) * ((1 << 31) - 1) <= COLUMN_MAX);
    }

    /// The four 64-bit lanes of a vector of columns.
    fn wide_lanes(vector: u64x4) -> [u64; 4] {
        let halves = lanes(vector.into());
        array::from_fn(|k| u64::from(halves[2 * k]) | (u64::from(halves[2 * k + 1]) << 32))
    }

    #[test]
    fn the_halves_of_an_element_come_apart() {
        let mut rng = StdRng::seed_from_u64(0x2816);
        // Limbs below 2^31, the largest that the sums of the halves take.
        for x in limb_operands(&mut rng, (1 << 31) - 1, 50) {
            let low = from_limbs(&x).0;
            let high = high_halves(&low);
            let sums = half_sums(&low, &high);
            for i in 0..8 {
                let (high, sums) = (lanes(high[i]), lanes(sums[i]));
                for k in 0..4 {
                    assert_eq!(high[2 * k], x[k][i + 8]);
                    assert_eq!(high[2 * k + 1], 0);
                    assert_eq!(sums[2 * k], x[k][i] + x[k][i + 8]);
                }
            }
        }
    }

    #[test]
    fn the_columns_in_the_lanes_are_the_exact_ones() {
        // What the vectors hold before the carry chain is, lane for lane,
        // the column computed in integers that cannot wrap: nothing wrapped
        // on the way, not even to wrap back.
        let mut rng = StdRng::seed_from_u64(0x2817);
        for (max_x, max_y) in extreme_limb_pairs() {
            let mut operands = vec![([[max_x; 16]; 4], [[max_y; 16]; 4])];
            let xs = limb_operands(&mut rng, max_x, 20);
            let ys = limb_operands(&mut rng, max_y, 20);
            operands.extend(xs.into_iter().zip(ys));

            for (x, y) in &operands {
                let (x_low, y_low) = (from_limbs(x).0, from_limbs(y).0);
                let (x_high, y_high) = (high_halves(&x_low), high_halves(&y_low));
                let (x_sum, y_sum) = (half_sums(&x_low, &x_high), half_sums(&y_low, &y_high));
                let columns = recombine(
                    &mul8(&x_low, &y_low),
                    &mul8(&x_high, &y_high),
                    &mul8(&x_sum, &y_sum),
                );
                for k in 0..4 {
                    let exact = exact_columns(&x[k], &y[k]);
                    for i in 0..16 {
                        assert_eq!(u128::from(wide_lanes(columns[i])[k]), exact[i]);
                    }
                }
            }
        }

        // The same for a square, whose columns are those of the product of
        // the operand with itself.
        let root = extreme_limb_pairs()[0].0;
        for x in limb_operands(&mut rng, root, 100) {
            let low = from_limbs(&x).0;
            let high = high_halves(&low);
            let sum = half_sums(&low, &high);
            let columns = recombine(&square8(&low), &square8(&high), &square8(&sum));
            for k in 0..4 {
                let exact = exact_columns(&x[k], &x[k]);
                for i in 0..16 {
                    assert_eq!(u128::from(wide_lanes(columns[i])[k]), exact[i]);
                }
            }
        }
    }

    /// Sixteen columns of each of four elements: `[k][i]` is column `i` of
    /// element `k`.
    type Columns = [[u64; 16]; 4];

    /// The vectors that hold exactly these columns.
    fn from_columns(columns: &Columns) -> [u64x4; 16] {
        array::from_fn(|i| {
            let halves = |k: usize| (columns[k][i] as u32, (columns[k][i] >> 32) as u32);
            let (a, b, c, d) = (halves(0), halves(1), halves(2), halves(3));
            u32x8::new(a.0, a.1, b.0, b.1, c.0, c.1, d.0, d.1).into()
        })
    }

    /// The value of sixteen columns, the sum of `columns[i]·2^(28·i)`.
    fn column_value(columns: &[u64; 16]) -> FieldElement56 {
        // A column is three pieces of at most 28 bits, 28 bits apart, and
        // each of the three sets of pieces is the limbs of an element.
        let pieces = |shift: u32| -> FieldElement56 {
            serial(&array::from_fn(|i| {
                (columns[i] >> shift) as u32 & LOW_28_BITS
            }))
        };
        let two_28 = FieldElement56([1 << 28, 0, 0, 0, 0, 0, 0, 0]);
        let two_56 = FieldElement56([0, 1, 0, 0, 0, 0, 0, 0]);
        let upper = &(&pieces(28) * &two_28) + &(&pieces(56) * &two_56);
        FieldElement56::reduce((&pieces(0) + &upper).0)
    }

    #[test]
    fn reduce64_carries_columns_up_to_its_bound() {
        let max = COLUMN_MAX as u64;
        assert_eq!(u128::from(max), COLUMN_MAX);

        let mut rng = StdRng::seed_from_u64(0x2818);
        // Every column at the bound, which no product reaches: there only
        // column 8 can be that heavy.
        let mut operands: Vec<Columns> = vec![[[max; 16]; 4], [[0; 16]; 4]];
        // The bound in a single column, and in all columns but one.
        for i in 0..16 {
            let mut single = [0u64; 16];
            single[i] = max;
            let mut others = [max; 16];
            others[i] = 0;
            operands.push([single, others, others, single]);
        }
        for _ in 0..3000 {
            operands.push(array::from_fn(|_| {
                array::from_fn(|_| match rng.random_range(0..4) {
                    0 => max,
                    1 => rng.random_range(0..1 << 28),
                    _ => rng.random_range(0..=max),
                })
            }));
        }

        for columns in &operands {
            let reduced = FieldElement28x4::reduce64(from_columns(columns));
            assert_carried_product(&reduced);
            assert_values(&reduced, &columns.map(|element| column_value(&element)));
        }
    }

    // -- Chains of lazy operations ------------------------------------------

    /// The sums of the first one, two, … of `terms`, added without
    /// carrying, each with the values the oracle expects of it.
    fn partial_sums(terms: &[Limbs]) -> Vec<(FieldElement28x4, [FieldElement56; 4])> {
        let mut sums: Vec<(FieldElement28x4, [FieldElement56; 4])> = Vec::new();
        for term in terms {
            let (vector, values) = (from_limbs(term), term.map(|element| serial(&element)));
            let next = match sums.last() {
                None => (vector, values),
                Some((sum, sum_values)) => (
                    *sum + vector,
                    array::from_fn(|k| FieldElement56::reduce((&sum_values[k] + &values[k]).0)),
                ),
            };
            sums.push(next);
        }
        sums
    }

    #[test]
    fn sums_of_reduced_values_up_to_the_budget() {
        let mut rng = StdRng::seed_from_u64(0x2814);
        for round in 0..150 {
            // Thirty reduced terms, all at the bound in the first round.
            let terms: Vec<Limbs> = (0..30)
                .map(|_| {
                    if round == 0 {
                        [[UNIT; 16]; 4]
                    } else {
                        array::from_fn(|_| random_limbs(&mut rng, UNIT))
                    }
                })
                .collect();
            let (first, second) = terms.split_at(15);
            let (xs, ys) = (partial_sums(first), partial_sums(second));

            // A sum of up to fifteen fits a lane, and can be reduced,
            // negated, scaled and unpacked as it is.
            for (n, (sum, expected)) in xs.iter().enumerate() {
                let n = n as u32 + 1;
                assert_limbs_below(sum, n * UNIT + 1);
                assert_values(sum, expected);

                let reduced = sum.reduce();
                assert_limbs_below(&reduced, CARRIED_BOUND);
                assert_values(&reduced, expected);

                let negated = -*sum;
                assert_limbs_below(&negated, CARRIED_BOUND);
                assert_values(&negated, &expected.map(|value| -&value));

                let scaled_sum = *sum * (1, 1, 2, 78164);
                assert_carried_product(&scaled_sum);
                assert_values(
                    &scaled_sum,
                    &[
                        scaled(&expected[0], 1),
                        scaled(&expected[1], 1),
                        scaled(&expected[2], 2),
                        scaled(&expected[3], 78164),
                    ],
                );

                let split = sum.split();
                for k in 0..4 {
                    assert_eq!(FieldElement56::reduce(split[k].0), expected[k]);
                }

                // A sum of two can be squared.
                if n <= 2 {
                    let square = sum.square();
                    assert_carried_product(&square);
                    assert_values(&square, &expected.map(|value| value.square()));
                }
            }

            // A sum of m can be multiplied by a sum of n when m·n <= 6.
            for (m, (x, x_values)) in xs.iter().enumerate() {
                for (n, (y, y_values)) in ys.iter().enumerate() {
                    if (m + 1) * (n + 1) <= 6 {
                        let product = x * y;
                        assert_carried_product(&product);
                        assert_values(&product, &array::from_fn(|k| &x_values[k] * &y_values[k]));
                    }
                }
            }

            // A lazy negation counts as two: (-a + b)·(-c) is three by two.
            let (a, b, c) = (
                from_limbs(&terms[0]),
                from_limbs(&terms[1]),
                from_limbs(&terms[2]),
            );
            let [a_values, b_values, c_values] =
                [0, 1, 2].map(|i| terms[i].map(|element| serial(&element)));
            let product = &(a.negate_lazy() + b) * &c.negate_lazy();
            assert_values(
                &product,
                &array::from_fn(|k| &(&b_values[k] - &a_values[k]) * &(-&c_values[k])),
            );
        }
    }

    #[test]
    fn sums_with_lazy_negations_up_to_the_budget() {
        let mut rng = StdRng::seed_from_u64(0x2819);
        for round in 0..300 {
            // In the first rounds every term is as large as it can be: a
            // reduced value at the bound, or the lazy negation of zero,
            // which is 2p itself.
            let largest = round < 3;
            let term = |rng: &mut StdRng, negated: bool| -> Limbs {
                match (largest, negated) {
                    (true, true) => [[0; 16]; 4],
                    (true, false) => [[UNIT; 16]; 4],
                    (false, _) => array::from_fn(|_| random_limbs(rng, UNIT)),
                }
            };

            // Two multipliers: a reduced one, and a lazy negation.
            let one = term(&mut rng, false);
            let one_values = one.map(|element| serial(&element));
            let two = term(&mut rng, true);
            let two_values = two.map(|element| -&serial(&element));
            let (one, two) = (from_limbs(&one), from_limbs(&two).negate_lazy());

            // A sum of terms, each added as it is or negated lazily, for as
            // long as it fits a lane: a term counts one unit, a negated one
            // two.
            let mut sum = FieldElement28x4::ZERO;
            let mut sum_values = [FieldElement56::ZERO; 4];
            let mut units = 0u32;
            loop {
                let negated = match round {
                    0 => true,
                    1 => units.is_multiple_of(3),
                    _ => rng.random(),
                };
                let cost = if negated { 2 } else { 1 };
                if units + cost > 15 {
                    break;
                }
                units += cost;

                let limbs = term(&mut rng, negated);
                let values = limbs.map(|element| serial(&element));
                let (vector, values) = if negated {
                    (from_limbs(&limbs).negate_lazy(), values.map(|v| -&v))
                } else {
                    (from_limbs(&limbs), values)
                };
                sum = sum + vector;
                sum_values =
                    array::from_fn(|k| FieldElement56::reduce((&sum_values[k] + &values[k]).0));

                assert_limbs_below(&sum, units * UNIT + 1);
                assert_values(&sum, &sum_values);
                assert_values(&sum.reduce(), &sum_values);
                assert_values(&-sum, &sum_values.map(|v| -&v));
                for (k, element) in sum.split().iter().enumerate() {
                    assert_eq!(FieldElement56::reduce(element.0), sum_values[k]);
                }

                // Products within six units, and squares within two.
                if units <= 6 {
                    let product = &sum * &one;
                    assert_carried_product(&product);
                    assert_values(
                        &product,
                        &array::from_fn(|k| &sum_values[k] * &one_values[k]),
                    );
                }
                if units <= 3 {
                    let product = &two * &sum;
                    assert_carried_product(&product);
                    assert_values(
                        &product,
                        &array::from_fn(|k| &sum_values[k] * &two_values[k]),
                    );
                }
                if units <= 2 {
                    let square = sum.square();
                    assert_carried_product(&square);
                    assert_values(&square, &sum_values.map(|v| v.square()));
                }
            }
            assert!(units >= 14);
        }
    }

    // The computations that the point arithmetic of `edwards` makes of these
    // operations, and the same computations in the serial field.  The
    // vectors given to them here are arbitrary limbs within the bounds of a
    // point, not the coordinates of one: what is under test is that no step
    // leaves the bounds of the next, at the largest limbs a point may have.

    /// From (X, Y, Z, T) to (S8·S9, S5·S6, S8·S6, S5·S9), where
    /// S5 = X² + Y², S6 = X² − Y², S8 = X² − Y² + 2Z², S9 = X² + Y² − (X + Y)²:
    /// the doubling.
    fn doubling(P: FieldElement28x4) -> FieldElement28x4 {
        ExtendedPoint(P).double().0
    }

    fn serial_doubling(P: &[FieldElement56; 4]) -> [FieldElement56; 4] {
        let [X, Y, Z, _] = P;
        let (S1, S2, S3, S4) = (X.square(), Y.square(), Z.square(), (X + Y).square());
        let S5 = &S1 + &S2;
        let S6 = &S1 - &S2;
        let S8 = &S6 + &(&S3 + &S3);
        let S9 = &S5 - &S4;
        [&S8 * &S9, &S5 * &S6, &S8 * &S6, &S5 * &S9]
    }

    /// From (X, Y, Z, T) to (Y − X, Y + X, 2·Z, 78164·T): the caching of a
    /// point, −2·d̂ being 78164.
    fn caching(P: FieldElement28x4) -> FieldElement28x4 {
        CachedPoint::from(ExtendedPoint(P)).0
    }

    fn serial_caching(P: &[FieldElement56; 4]) -> [FieldElement56; 4] {
        let [X, Y, Z, T] = P;
        [Y - X, Y + X, Z + Z, T.mul_small(78164)]
    }

    /// The lazy negation of a cached point: its first two elements change
    /// places and the last is subtracted from 2p.
    fn negated_cache(Q: FieldElement28x4) -> FieldElement28x4 {
        (-&CachedPoint(Q)).0
    }

    fn serial_negated_cache(Q: &[FieldElement56; 4]) -> [FieldElement56; 4] {
        [Q[1], Q[0], Q[2], -&Q[3]]
    }

    /// From (X, Y, Z, T) and a cached (Q0, Q1, Q2, Q3) to
    /// (S12·S14, S15·S13, S15·S14, S12·S13), where S8 = (Y − X)·Q0,
    /// S9 = (Y + X)·Q1, S10 = Z·Q2, S11 = T·Q3, S12 = S9 − S8, S13 = S9 + S8,
    /// S14 = S10 + S11 and S15 = S10 − S11: the addition.
    fn readdition(P: FieldElement28x4, Q: FieldElement28x4) -> FieldElement28x4 {
        (&ExtendedPoint(P) + &CachedPoint(Q)).0
    }

    fn serial_readdition(P: &[FieldElement56; 4], Q: &[FieldElement56; 4]) -> [FieldElement56; 4] {
        let [X, Y, Z, T] = P;
        let (S8, S9) = (&(Y - X) * &Q[0], &(Y + X) * &Q[1]);
        let (S10, S11) = (Z * &Q[2], T * &Q[3]);
        let (S12, S13) = (&S9 - &S8, &S9 + &S8);
        let (S14, S15) = (&S10 + &S11, &S10 - &S11);
        [&S12 * &S14, &S15 * &S13, &S15 * &S14, &S12 * &S13]
    }

    #[test]
    fn the_formulas_of_the_point_arithmetic_stay_within_the_bounds() {
        let mut rng = StdRng::seed_from_u64(0x2815);
        let bottom = [0u32; 16];
        let top = [UNIT; 16];
        // The largest limbs a cached point may have after a lazy negation.
        let lazy_top = [(1u32 << 29) - 1; 16];

        for round in 0..400 {
            // Reduced operands.  The first rounds put the limbs where each
            // lazy step is largest: everything at the bound, then X at zero
            // under Y at the bound, for the largest Y - X + 2p, and back.
            let (p, q): (Limbs, Limbs) = match round {
                0 => ([top; 4], [top; 4]),
                1 => ([bottom, top, top, top], [bottom, top, top, top]),
                2 => ([top, bottom, top, top], [top, bottom, bottom, top]),
                _ => (
                    array::from_fn(|_| random_limbs(&mut rng, UNIT)),
                    array::from_fn(|_| random_limbs(&mut rng, UNIT)),
                ),
            };
            let (P, P_values) = (from_limbs(&p), p.map(|element| serial(&element)));
            let (Q, Q_values) = (from_limbs(&q), q.map(|element| serial(&element)));

            let doubled = doubling(P);
            assert_carried_product(&doubled);
            assert_values(&doubled, &serial_doubling(&P_values));

            let cached = caching(Q);
            assert_limbs_below(&cached, REDUCED_BOUND);
            let cached_values = serial_caching(&Q_values);
            assert_values(&cached, &cached_values);

            let sum = readdition(P, cached);
            assert_carried_product(&sum);
            assert_values(&sum, &serial_readdition(&P_values, &cached_values));

            let negated = negated_cache(cached);
            assert_limbs_below(&negated, 1 << 29);
            let negated_values = serial_negated_cache(&cached_values);
            assert_values(&negated, &negated_values);

            let difference = readdition(P, negated);
            assert_carried_product(&difference);
            assert_values(&difference, &serial_readdition(&P_values, &negated_values));

            // Any second operand bounded with b < 1 will do, not only a
            // cached point with one lazy element.
            let lazy: Limbs = if round < 3 {
                [lazy_top; 4]
            } else {
                array::from_fn(|_| random_limbs(&mut rng, lazy_top[0]))
            };
            let lazy_values = lazy.map(|element| serial(&element));
            assert_values(
                &readdition(P, from_limbs(&lazy)),
                &serial_readdition(&P_values, &lazy_values),
            );

            // The results are operands again: a run of doublings and
            // additions, the two computations side by side.
            let (mut R, mut R_values) = (sum, serial_readdition(&P_values, &cached_values));
            for step in 0..6 {
                if step % 3 == 2 {
                    let operand = if step == 2 { cached } else { negated };
                    let operand_values = if step == 2 {
                        cached_values
                    } else {
                        negated_values
                    };
                    R = readdition(R, operand);
                    R_values = serial_readdition(&R_values, &operand_values);
                } else {
                    R = doubling(R);
                    R_values = serial_doubling(&R_values);
                }
                assert_carried_product(&R);
                assert_values(&R, &R_values);
            }
        }
    }

    /// The point whose coordinates are the four elements of a vector.
    fn point_of(coordinates: &FieldElement28x4) -> EdwardsPoint {
        let [X, Y, Z, T] = coordinates.split();
        EdwardsPoint { X, Y, Z, T }
    }

    #[test]
    fn the_formulas_of_the_point_arithmetic_are_those_of_the_curve() {
        // The computations above are the doubling and the addition of the
        // twisted curve: on points, they agree with the serial backend.
        let B = TWISTED_BASEPOINT_POINT;
        let torsion = EdwardsPoint {
            X: FieldElement56::ZERO,
            Y: FieldElement56::MINUS_ONE,
            Z: FieldElement56::ONE,
            T: FieldElement56::ZERO,
        };
        let mut points = vec![EdwardsPoint::identity(), torsion, B, -&B, B.double()];
        let mut rng = StdRng::seed_from_u64(0x281a);
        for _ in 0..12 {
            let mut wide = [0u8; 112];
            rng.fill_bytes(&mut wide);
            points.push(B * Scalar::from_bytes_mod_order_wide(&wide));
        }

        for P in &points {
            assert!(P.is_valid());
            let P_vector = FieldElement28x4::new(&P.X, &P.Y, &P.Z, &P.T);

            let doubled = point_of(&doubling(P_vector));
            assert!(doubled.is_valid());
            assert_eq!(doubled, P.double());

            for Q in &points {
                let cached = caching(FieldElement28x4::new(&Q.X, &Q.Y, &Q.Z, &Q.T));

                let sum = point_of(&readdition(P_vector, cached));
                assert!(sum.is_valid());
                assert_eq!(sum, P + Q);

                let difference = point_of(&readdition(P_vector, negated_cache(cached)));
                assert!(difference.is_valid());
                assert_eq!(difference, P - Q);
            }
        }
    }

    // -- Outside the bounds -------------------------------------------------

    // Under debug assertions the routines refuse operands outside their
    // bounds.  Each test below is one step past a bound that a test above
    // reaches.

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "limbs too large to multiply")]
    fn mul_checks_the_product_of_the_limbs() {
        // One past the largest partner of three reduced values' worth.
        let max_x = 3 * UNIT;
        let max_y = largest_partner(max_x) + 1;
        let _ = &from_limbs(&[[max_x; 16]; 4]) * &from_limbs(&[[max_y; 16]; 4]);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "limbs too large to multiply")]
    fn mul_checks_each_element_and_each_limb() {
        // One limb of one element is too large for the sums of the halves,
        // although the other operand is zero.
        let mut x = [[0u32; 16]; 4];
        x[2][11] = 1 << 31;
        let _ = &from_limbs(&x) * &FieldElement28x4::ZERO;
    }

    #[test]
    #[cfg(debug_assertions)]
    fn mul_checks_every_limb_of_both_operands() {
        // The same in every place a limb can be in, on either side.
        for element in 0..4 {
            for limb in 0..16 {
                let mut x = [[0u32; 16]; 4];
                x[element][limb] = 1 << 31;
                let on_the_left =
                    std::panic::catch_unwind(|| &from_limbs(&x) * &FieldElement28x4::ZERO);
                let on_the_right =
                    std::panic::catch_unwind(|| &FieldElement28x4::ZERO * &from_limbs(&x));
                assert!(
                    on_the_left.is_err() && on_the_right.is_err(),
                    "accepted in limb {limb} of element {element}"
                );
            }
        }
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "limbs too large to square")]
    fn square_checks_its_bound() {
        // The sum of three reduced values.
        let _ = from_limbs(&[[3 * UNIT; 16]; 4]).square();
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "limbs too large to negate lazily")]
    fn negate_lazy_checks_its_bound() {
        let mut x = [[0u32; 16]; 4];
        x[3][8] = NEGATE_LAZY_MAX + 1;
        let _ = from_limbs(&x).negate_lazy();
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "limbs too large to negate lazily")]
    fn diff_sum_checks_its_bound() {
        // The sum of two reduced values.
        let _ = from_limbs(&[[2 * UNIT; 16]; 4]).diff_sum();
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "limbs too large to negate")]
    fn neg_checks_its_bound() {
        let mut x = [[0u32; 16]; 4];
        x[0][8] = NEG_MAX + 1;
        let _ = -from_limbs(&x);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "limbs too large to add")]
    fn add_checks_for_a_sum_past_32_bits() {
        // The sixteenth reduced value.
        let fifteen = from_limbs(&[[15 * UNIT; 16]; 4]);
        let _ = fifteen + from_limbs(&[[UNIT; 16]; 4]);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "constants too large to multiply by")]
    fn mul_by_constants_checks_the_constants() {
        let _ = FieldElement28x4::ZERO * (1, 1, 1 << 31, 1);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "serial limbs too large to pack")]
    fn new_checks_the_loose_bound() {
        let mut limbs = [0u64; 8];
        limbs[5] = 1 << 60;
        let _ = FieldElement28x4::splat(&FieldElement56(limbs));
    }

    #[test]
    #[cfg(not(debug_assertions))]
    fn outside_its_bounds_the_multiplication_is_wrong() {
        // Without debug assertions nothing stops a product whose columns do
        // not fit, and the lanes wrap silently.  Half a bit past the bound
        // the result is no longer the product, which is what the tests at
        // the edge would see if the bound were not the right one.
        let max = (2f64.powf(29.5)) as u32;
        let x = [[max; 16]; 4];
        assert!(HEAVIEST_COLUMN * u128::from(max) * u128::from(max) > 1 << 64);

        let product = &from_limbs(&x) * &from_limbs(&x);
        let expected = serial(&x[0]).square();
        for value in values(&product) {
            assert_ne!(value, expected);
        }
    }
}
