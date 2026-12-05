//! Portable arithmetic that works on one value at a time.
//!
//! Only the 64-bit implementation of the field and of the scalars exists:
//! limbs are `u64`s and products are `u128`s.  The code is portable, but
//! it is written for targets where a 64-bit multiplier with a 128-bit
//! result is cheap.
//!
//! On top of the field sit the [`curve_models`], between which the point
//! arithmetic moves, and the [`scalar_mul`] algorithms written for them.

pub mod u64;

pub mod curve_models;

pub mod scalar_mul;
