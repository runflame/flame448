// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/macros.rs).
// Copyright (c) 2016-2021 isis agora lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Internal macros.
//!
//! Each arithmetic operator is implemented by hand exactly once, for
//! operands that are both borrowed (`&a + &b`) or, for the assigning form,
//! for a borrowed right-hand side (`a += &b`).  The macros in this module
//! derive every other combination of owned and borrowed operands from that
//! one implementation, so that callers never have to think about which
//! combinations exist.
//!
//! The `define_*_variants` macros are the interface; they are invoked as
//!
//! ```text
//! define_add_variants!(LHS = Scalar, RHS = Scalar, Output = Scalar);
//! define_add_assign_variants!(LHS = Scalar, RHS = Scalar);
//! ```
//!
//! with the operator traits in scope at the call site.

/// Forwards the three operand combinations `owned op &borrowed`,
/// `&borrowed op owned` and `owned op owned` of a binary operator to the
/// existing implementation for `&borrowed op &borrowed`.
macro_rules! forward_binary_operator {
    ($operator:ident, $method:ident, $lhs:ty, $rhs:ty, $out:ty) => {
        impl<'b> $operator<&'b $rhs> for $lhs {
            type Output = $out;
            fn $method(self, rhs: &'b $rhs) -> $out {
                $operator::$method(&self, rhs)
            }
        }

        impl<'a> $operator<$rhs> for &'a $lhs {
            type Output = $out;
            fn $method(self, rhs: $rhs) -> $out {
                $operator::$method(self, &rhs)
            }
        }

        impl $operator<$rhs> for $lhs {
            type Output = $out;
            fn $method(self, rhs: $rhs) -> $out {
                $operator::$method(&self, &rhs)
            }
        }
    };
}

/// Forwards the assigning form of an operator with an owned right-hand side
/// to the existing implementation for a borrowed one.
macro_rules! forward_assign_operator {
    ($operator:ident, $method:ident, $lhs:ty, $rhs:ty) => {
        impl $operator<$rhs> for $lhs {
            fn $method(&mut self, rhs: $rhs) {
                $operator::$method(self, &rhs);
            }
        }
    };
}

/// Implements `Add` for the operand combinations that involve an owned value.
macro_rules! define_add_variants {
    (LHS = $lhs:ty, RHS = $rhs:ty, Output = $out:ty) => {
        forward_binary_operator!(Add, add, $lhs, $rhs, $out);
    };
}

/// Implements `AddAssign` for an owned right-hand side.
macro_rules! define_add_assign_variants {
    (LHS = $lhs:ty, RHS = $rhs:ty) => {
        forward_assign_operator!(AddAssign, add_assign, $lhs, $rhs);
    };
}

/// Implements `Sub` for the operand combinations that involve an owned value.
macro_rules! define_sub_variants {
    (LHS = $lhs:ty, RHS = $rhs:ty, Output = $out:ty) => {
        forward_binary_operator!(Sub, sub, $lhs, $rhs, $out);
    };
}

/// Implements `SubAssign` for an owned right-hand side.
macro_rules! define_sub_assign_variants {
    (LHS = $lhs:ty, RHS = $rhs:ty) => {
        forward_assign_operator!(SubAssign, sub_assign, $lhs, $rhs);
    };
}

/// Implements `Mul` for the operand combinations that involve an owned value.
macro_rules! define_mul_variants {
    (LHS = $lhs:ty, RHS = $rhs:ty, Output = $out:ty) => {
        forward_binary_operator!(Mul, mul, $lhs, $rhs, $out);
    };
}

/// Implements `MulAssign` for an owned right-hand side.
macro_rules! define_mul_assign_variants {
    (LHS = $lhs:ty, RHS = $rhs:ty) => {
        forward_assign_operator!(MulAssign, mul_assign, $lhs, $rhs);
    };
}
