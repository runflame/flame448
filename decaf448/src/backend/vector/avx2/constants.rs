// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/vector/avx2/constants.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Constants of the AVX2 backend.
//!
//! # Multiples of p
//!
//! The field arithmetic subtracts from (2p, 2p, 2p, 2p) for the lazy
//! negation and from (16p, 16p, 16p, 16p) for the one that reduces.  Both
//! are written with all sixteen limbs of a multiple of p scaled alike, not
//! carried: in radix 2^28,
//!
//! ```text
//! p = 2^448 - 2^224 - 1
//!   = (2^28 - 1)·(1 + 2^28 + … + 2^(28·15)) - 2^(28·8),
//! ```
//!
//! so every limb of p is 2^28 − 1 except limb 8, which is 2^28 − 2.
//!
//! In the layout of [`FieldElement28x4`], vector 0 carries limbs 0 and 8
//! and is the only one that sees the smaller limb.  Each multiple is
//! therefore given by two vectors: `_LO` is vector 0 and `_HI` is each of
//! the vectors 1 to 7.
//!
//! # Points
//!
//! The identity in both forms of the point arithmetic, and, with the
//! `precomputed-tables` feature, the table `BASEPOINT_ODD_LOOKUP_TABLE` of
//! the odd multiples of the generator.  The table is generated: it lives
//! in the `basepoint_tables` module beside this one, and is named here so
//! that the constants of the backend are found in one place.

use crate::backend::vector::avx2::edwards::{CachedPoint, ExtendedPoint};
use crate::backend::vector::avx2::field::FieldElement28x4;
use crate::backend::vector::packed_simd::u32x8;

#[cfg(feature = "precomputed-tables")]
pub(crate) use super::basepoint_tables::BASEPOINT_ODD_LOOKUP_TABLE;

/// A limb of p other than limb 8.
const P_LIMB: u32 = (1 << 28) - 1;

/// Limb 8 of p, which the term −2^224 makes smaller by one.
const P_LIMB_8: u32 = (1 << 28) - 2;

/// Vector 0 of (k·p, k·p, k·p, k·p): limb 0 in the even lanes and limb 8 in
/// the odd ones.
const fn p_times_lo(k: u32) -> u32x8 {
    let (limb, limb_8) = (k * P_LIMB, k * P_LIMB_8);
    u32x8::new_const(limb, limb_8, limb, limb_8, limb, limb_8, limb, limb_8)
}

/// Each of the vectors 1 to 7 of (k·p, k·p, k·p, k·p).
const fn p_times_hi(k: u32) -> u32x8 {
    let limb = k * P_LIMB;
    u32x8::new_const(limb, limb, limb, limb, limb, limb, limb, limb)
}

/// Vector 0 of (2p, 2p, 2p, 2p), so that
///
/// ```text
/// (2p, 2p, 2p, 2p) = [P_TIMES_2_LO, P_TIMES_2_HI, …, P_TIMES_2_HI]
/// ```
///
/// Its limbs are 2^29 − 2 and, for limb 8, 2^29 − 4.
pub(crate) static P_TIMES_2_LO: u32x8 = p_times_lo(2);

/// Each of the vectors 1 to 7 of (2p, 2p, 2p, 2p): 2^29 − 2 in every lane.
pub(crate) static P_TIMES_2_HI: u32x8 = p_times_hi(2);

/// Vector 0 of (16p, 16p, 16p, 16p), so that
///
/// ```text
/// (16p, 16p, 16p, 16p) = [P_TIMES_16_LO, P_TIMES_16_HI, …, P_TIMES_16_HI]
/// ```
///
/// Its limbs are 2^32 − 16 and, for limb 8, 2^32 − 32: the largest multiple
/// of p that can be written this way in 32-bit lanes.
pub(crate) static P_TIMES_16_LO: u32x8 = p_times_lo(16);

/// Each of the vectors 1 to 7 of (16p, 16p, 16p, 16p): 2^32 − 16 in every
/// lane.
pub(crate) static P_TIMES_16_HI: u32x8 = p_times_hi(16);

/// A vector of zeros: limbs i and i + 8 of four elements that are zero
/// there.
const ZEROS: u32x8 = u32x8::splat_const::<0>();

/// The identity (0 : 1 : 1 : 0) as an [`ExtendedPoint`].
///
/// Vector 0 holds limbs 0 and 8 of X, Y, Z and T in turn; every other
/// limb of the four coordinates is zero.
pub(crate) static EXTENDEDPOINT_IDENTITY: ExtendedPoint = ExtendedPoint(FieldElement28x4([
    u32x8::new_const(0, 0, 1, 0, 1, 0, 0, 0),
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
]));

/// The identity as a [`CachedPoint`]: (Y − X, Y + X, 2·Z, −2d̂·T) is
/// (1, 1, 2, 0).
pub(crate) static CACHEDPOINT_IDENTITY: CachedPoint = CachedPoint(FieldElement28x4([
    u32x8::new_const(1, 0, 1, 0, 2, 0, 0, 0),
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
    ZEROS,
]));
