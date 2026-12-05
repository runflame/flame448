//! Typed 256-bit integer vectors over `core::arch::x86_64`.
//!
//! The platform type `__m256i` is 256 bits with no lane width attached:
//! whether an instruction sees it as eight 32-bit lanes or as four 64-bit
//! lanes is the choice of the instruction.  [`u32x8`] and [`u64x4`] put that
//! choice in the type, so that `a + b` is the addition of the right width
//! and a vector of products cannot be mistaken for a vector of limbs.  A
//! conversion between the two is a reinterpretation of the same bits.
//!
//! Lanes are numbered from the least significant: lane 0 of a [`u64x4`]
//! consists of lanes 0 and 1 of the [`u32x8`] with the same bits, of which
//! lane 0 is the low half.
//!
//! Only the operations that the field arithmetic uses are wrapped.
//!
//! # Safety
//!
//! Apart from the `const` constructors, every function of this module
//! executes AVX2 instructions.  The functions are safe to *call*, which is
//! what makes the arithmetic built on them readable, but a caller must have
//! established that the processor supports AVX2, as everywhere in the vector
//! backend.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_extract_epi32,
    _mm256_max_epu32, _mm256_mul_epu32, _mm256_set1_epi32, _mm256_set1_epi64x, _mm256_setr_epi32,
    _mm256_slli_epi64, _mm256_srli_epi32, _mm256_srli_epi64, _mm256_sub_epi32, _mm256_sub_epi64,
    _mm256_xor_si256,
};
use core::ops::{Add, AddAssign, BitAnd, BitAndAssign, BitXor, Sub};

use curve25519_dalek_derive::unsafe_target_feature;

/// Eight 32-bit unsigned lanes.
#[allow(non_camel_case_types)]
#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub struct u32x8(__m256i);

/// Four 64-bit unsigned lanes.
#[allow(non_camel_case_types)]
#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub struct u64x4(__m256i);

// The intrinsics are declared on signed lanes.  Addition, subtraction and
// the bitwise operations do not depend on the sign in two's complement, the
// shifts used are the logical ones, and the product and the maximum are the
// unsigned variants; values are cast between `u` and `i` types of the same
// width on the way in and out, which keeps every bit.

/// The operations that have the same shape for both lane widths.
macro_rules! lanewise_operations {
    ($vector:ident, $add:ident, $sub:ident) => {
        #[unsafe_target_feature("avx2")]
        impl From<$vector> for __m256i {
            #[inline]
            fn from(vector: $vector) -> __m256i {
                vector.0
            }
        }

        #[unsafe_target_feature("avx2")]
        impl From<__m256i> for $vector {
            #[inline]
            fn from(bits: __m256i) -> $vector {
                $vector(bits)
            }
        }

        #[unsafe_target_feature("avx2")]
        impl Add for $vector {
            type Output = $vector;

            /// Adds lane to lane, wrapping around in each lane.
            #[inline]
            fn add(self, rhs: $vector) -> $vector {
                $vector($add(self.0, rhs.0))
            }
        }

        #[unsafe_target_feature("avx2")]
        impl Sub for $vector {
            type Output = $vector;

            /// Subtracts lane from lane, wrapping around in each lane.
            #[inline]
            fn sub(self, rhs: $vector) -> $vector {
                $vector($sub(self.0, rhs.0))
            }
        }

        #[unsafe_target_feature("avx2")]
        impl BitAnd for $vector {
            type Output = $vector;

            #[inline]
            fn bitand(self, rhs: $vector) -> $vector {
                $vector(_mm256_and_si256(self.0, rhs.0))
            }
        }
    };
}

lanewise_operations!(u32x8, _mm256_add_epi32, _mm256_sub_epi32);
lanewise_operations!(u64x4, _mm256_add_epi64, _mm256_sub_epi64);

#[unsafe_target_feature("avx2")]
impl From<u64x4> for u32x8 {
    /// The same 256 bits, read as 32-bit lanes.
    #[inline]
    fn from(vector: u64x4) -> u32x8 {
        u32x8(vector.0)
    }
}

#[unsafe_target_feature("avx2")]
impl From<u32x8> for u64x4 {
    /// The same 256 bits, read as 64-bit lanes.
    #[inline]
    fn from(vector: u32x8) -> u64x4 {
        u64x4(vector.0)
    }
}

#[unsafe_target_feature("avx2")]
impl BitXor for u32x8 {
    type Output = u32x8;

    #[inline]
    fn bitxor(self, rhs: u32x8) -> u32x8 {
        u32x8(_mm256_xor_si256(self.0, rhs.0))
    }
}

#[unsafe_target_feature("avx2")]
impl AddAssign for u64x4 {
    #[inline]
    fn add_assign(&mut self, rhs: u64x4) {
        self.0 = _mm256_add_epi64(self.0, rhs.0);
    }
}

#[unsafe_target_feature("avx2")]
impl BitAndAssign for u64x4 {
    #[inline]
    fn bitand_assign(&mut self, rhs: u64x4) {
        self.0 = _mm256_and_si256(self.0, rhs.0);
    }
}

impl u32x8 {
    /// Builds a vector from its lanes, lane 0 first, in a `const` context.
    ///
    /// At run time [`u32x8::new`] is the one to use.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn new_const(
        x0: u32,
        x1: u32,
        x2: u32,
        x3: u32,
        x4: u32,
        x5: u32,
        x6: u32,
        x7: u32,
    ) -> u32x8 {
        // SAFETY: an array of eight `u32` and a `__m256i` are both 32 bytes
        // without padding in which every bit pattern is a value, and the
        // first element of the array is lane 0.
        unsafe {
            u32x8(core::mem::transmute::<[u32; 8], __m256i>([
                x0, x1, x2, x3, x4, x5, x6, x7,
            ]))
        }
    }

    /// Builds a vector with `N` in every lane, in a `const` context.
    ///
    /// At run time [`u32x8::splat`] is the one to use.
    #[inline]
    pub const fn splat_const<const N: u32>() -> u32x8 {
        u32x8::new_const(N, N, N, N, N, N, N, N)
    }
}

#[unsafe_target_feature("avx2")]
impl u32x8 {
    /// Builds a vector from its lanes, lane 0 first.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn new(x0: u32, x1: u32, x2: u32, x3: u32, x4: u32, x5: u32, x6: u32, x7: u32) -> u32x8 {
        u32x8(_mm256_setr_epi32(
            x0 as i32, x1 as i32, x2 as i32, x3 as i32, x4 as i32, x5 as i32, x6 as i32, x7 as i32,
        ))
    }

    /// Builds a vector with `x` in every lane.
    #[inline]
    pub fn splat(x: u32) -> u32x8 {
        u32x8(_mm256_set1_epi32(x as i32))
    }

    /// Shifts every lane right by `N` bits, filling with zeros.
    #[inline]
    pub fn shr<const N: i32>(self) -> u32x8 {
        u32x8(_mm256_srli_epi32::<N>(self.0))
    }

    /// Reads lane `N`.
    #[inline]
    pub fn extract<const N: i32>(self) -> u32 {
        _mm256_extract_epi32::<N>(self.0) as u32
    }

    /// The larger of the two values in each lane.
    #[inline]
    pub fn max(self, rhs: u32x8) -> u32x8 {
        u32x8(_mm256_max_epu32(self.0, rhs.0))
    }

    /// Multiplies the even lanes of `self` by the even lanes of `rhs`:
    /// lane `i` of the result is the full 64-bit product of lanes `2i`.
    ///
    /// The odd lanes of both operands are ignored, whatever they hold.
    #[inline]
    pub fn mul32(self, rhs: u32x8) -> u64x4 {
        u64x4(_mm256_mul_epu32(self.0, rhs.0))
    }
}

#[unsafe_target_feature("avx2")]
impl u64x4 {
    /// Builds a vector with `x` in every lane.
    #[inline]
    pub fn splat(x: u64) -> u64x4 {
        u64x4(_mm256_set1_epi64x(x as i64))
    }

    /// Shifts every lane left by `N` bits, filling with zeros.
    #[inline]
    pub fn shl<const N: i32>(self) -> u64x4 {
        u64x4(_mm256_slli_epi64::<N>(self.0))
    }

    /// Shifts every lane right by `N` bits, filling with zeros.
    #[inline]
    pub fn shr<const N: i32>(self) -> u64x4 {
        u64x4(_mm256_srli_epi64::<N>(self.0))
    }
}

// Compiled only in a build that enables AVX2 for the whole crate: the tests
// call the vector code directly, with no run-time check to hide behind.
#[cfg(all(test, target_feature = "avx2"))]
mod test {
    use super::*;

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

    /// The 64-bit lanes, read through the 32-bit ones.
    fn wide_lanes(vector: u64x4) -> [u64; 4] {
        let halves = lanes(vector.into());
        core::array::from_fn(|i| u64::from(halves[2 * i]) | (u64::from(halves[2 * i + 1]) << 32))
    }

    const X: [u32; 8] = [
        0xffff_ffff,
        0x8000_0000,
        0x0fff_ffff,
        0x1000_0000,
        0x0000_0001,
        0x0000_0000,
        0xdeca_f448,
        0x7fff_ffff,
    ];
    const Y: [u32; 8] = [
        0xffff_ffff,
        0x8000_0001,
        0xf000_0001,
        0x0000_0003,
        0x0000_0000,
        0xffff_fffe,
        0x0000_9496,
        0x8000_0000,
    ];

    fn vector(x: [u32; 8]) -> u32x8 {
        u32x8::new(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7])
    }

    #[test]
    fn constructors_agree_on_the_order_of_lanes() {
        assert_eq!(lanes(vector(X)), X);
        assert_eq!(
            lanes(u32x8::new_const(
                X[0], X[1], X[2], X[3], X[4], X[5], X[6], X[7]
            )),
            X
        );
        assert_eq!(lanes(u32x8::splat(0xdeca_f448)), [0xdeca_f448; 8]);
        assert_eq!(lanes(u32x8::splat_const::<0xdeca_f448>()), [0xdeca_f448; 8]);
        assert_eq!(
            wide_lanes(u64x4::splat(0x0123_4567_89ab_cdef)),
            [0x0123_4567_89ab_cdef; 4]
        );
    }

    #[test]
    fn conversions_keep_the_bits() {
        let wide = u64x4::from(vector(X));
        assert_eq!(
            wide_lanes(wide),
            core::array::from_fn(|i| u64::from(X[2 * i]) | (u64::from(X[2 * i + 1]) << 32))
        );
        assert_eq!(lanes(u32x8::from(wide)), X);
        assert_eq!(lanes(u32x8::from(__m256i::from(vector(X)))), X);
    }

    #[test]
    fn narrow_operations_work_lane_by_lane() {
        let (x, y) = (vector(X), vector(Y));
        assert_eq!(
            lanes(x + y),
            core::array::from_fn(|i| X[i].wrapping_add(Y[i]))
        );
        assert_eq!(
            lanes(x - y),
            core::array::from_fn(|i| X[i].wrapping_sub(Y[i]))
        );
        assert_eq!(lanes(x & y), core::array::from_fn(|i| X[i] & Y[i]));
        assert_eq!(lanes(x ^ y), core::array::from_fn(|i| X[i] ^ Y[i]));
        assert_eq!(lanes(x.max(y)), core::array::from_fn(|i| X[i].max(Y[i])));
        assert_eq!(lanes(x.shr::<28>()), core::array::from_fn(|i| X[i] >> 28));
        assert_eq!(lanes(x.shr::<1>()), core::array::from_fn(|i| X[i] >> 1));
    }

    #[test]
    fn mul32_multiplies_the_even_lanes_only() {
        let product = vector(X).mul32(vector(Y));
        assert_eq!(
            wide_lanes(product),
            core::array::from_fn(|i| u64::from(X[2 * i]) * u64::from(Y[2 * i]))
        );
        // The largest product, which a signed multiplication would get wrong.
        assert_eq!(wide_lanes(product)[0], 0xffff_fffe_0000_0001);
    }

    #[test]
    fn wide_operations_work_lane_by_lane() {
        let (x, y) = (u64x4::from(vector(X)), u64x4::from(vector(Y)));
        let (xs, ys) = (wide_lanes(x), wide_lanes(y));
        assert_eq!(
            wide_lanes(x + y),
            core::array::from_fn(|i| xs[i].wrapping_add(ys[i]))
        );
        assert_eq!(
            wide_lanes(x - y),
            core::array::from_fn(|i| xs[i].wrapping_sub(ys[i]))
        );
        assert_eq!(wide_lanes(x & y), core::array::from_fn(|i| xs[i] & ys[i]));
        assert_eq!(
            wide_lanes(x.shr::<28>()),
            core::array::from_fn(|i| xs[i] >> 28)
        );
        assert_eq!(
            wide_lanes(x.shr::<32>()),
            core::array::from_fn(|i| xs[i] >> 32)
        );
        assert_eq!(
            wide_lanes(x.shl::<32>()),
            core::array::from_fn(|i| xs[i] << 32)
        );

        let mut sum = x;
        sum += y;
        assert_eq!(wide_lanes(sum), wide_lanes(x + y));
        let mut masked = x;
        masked &= y;
        assert_eq!(wide_lanes(masked), wide_lanes(x & y));
    }
}
