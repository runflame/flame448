// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/serial/curve_models/mod.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! The coordinate systems that the serial point arithmetic moves between.
//!
//! Points are kept on the twisted Edwards curve
//!
//! ```text
//! Ê :  -x² + y² = 1 + d̂·x²·y²,    d̂ = -39082,
//! ```
//!
//! which `docs/decaf448-twisted.md` relates to the curve of RFC 9496.  This
//! module follows section 5 of that note.  The curve has a = −1, the shape
//! for which Hisil, Wong, Carter and Dawson found their fast formulas, and
//! the organisation of the arithmetic around several models of one curve
//! is the one `curve25519-dalek` uses.
//!
//! # The models
//!
//! No single coordinate system is the cheapest for every operation, so a
//! computation passes its points through four of them.
//!
//! * [`EdwardsPoint`], *extended* coordinates (X : Y : Z : T) with x = X/Z,
//!   y = Y/Z and X·Y = Z·T.  This is the form points are stored in, and
//!   the left operand of every addition.
//! * [`ProjectivePoint`], (X : Y : Z) with the same x and y.  Doubling
//!   does not read T, so a run of doublings stays in this model and saves
//!   the multiplication that would compute T each time.
//! * [`CompletedPoint`], ((X : Z), (Y : T)) with x = X/Z and y = Y/T.
//!   Every addition and doubling produces its result here, as two
//!   fractions that have not been brought to a common denominator.
//!   Converting costs three multiplications for a [`ProjectivePoint`] and
//!   four for an [`EdwardsPoint`], so the caller pays only for the
//!   coordinates the next step needs.
//! * [`ProjectiveNielsPoint`] and [`AffineNielsPoint`], the *cached* forms
//!   (Y+X, Y−X, Z, 2d̂T) and (y+x, y−x, 2d̂xy) of a right operand.  They
//!   hold what the addition formulas need of a point that is added many
//!   times, such as an entry of a lookup table.  The affine form saves the
//!   multiplication by Z and costs an inversion to make.
//!
//! # Costs
//!
//! With M for a multiplication and S for a squaring, and additions not
//! counted:
//!
//! | operation                                      | cost    |
//! |------------------------------------------------|---------|
//! | extended + projective cached → completed       | 4M      |
//! | extended + affine cached → completed           | 3M      |
//! | projective doubled → completed                 | 4S      |
//! | completed → projective                         | 3M      |
//! | completed → extended                           | 4M      |
//! | extended → projective cached                   | 1 small |
//! | extended → affine cached                       | 1 inversion, 3M, 1 small |
//!
//! "Small" is the multiplication by 2d̂ = −78164, which is done by
//! [`FieldElement::mul_small`] and a negation in place of a full
//! multiplication.
//!
//! # Completeness
//!
//! On edwards25519, where these formulas come from, they are complete: no
//! pair of curve points makes a denominator vanish.  On Ê they are not,
//! because a = −1 is not a square modulo p.  They are complete on the
//! subgroup of doubles, which is the only part of the curve the crate ever
//! holds a point of; `docs/decaf448-twisted.md`, section 4, has the
//! argument.  Nothing in this module can check that, and nothing in it
//! needs a special case: identity, equal operands and opposite operands
//! all go through the same formulas.
//!
//! # Bounds
//!
//! The limb bounds are those of the field backend.  The coordinates of an
//! [`EdwardsPoint`] and of a [`ProjectivePoint`] are *tight*.  Those of a
//! [`CompletedPoint`] and of the cached forms are sums of at most three
//! tight values, which is *loose* and can be multiplied directly.  The
//! documentation of each type says which coordinate has which bound.

#![allow(non_snake_case)]

use core::fmt::Debug;
use core::ops::{Add, Neg, Sub};

use subtle::Choice;
use subtle::ConditionallySelectable;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::constants;
use crate::edwards::EdwardsPoint;
use crate::field::FieldElement;
use crate::traits::{Identity, ValidityCheck};

// ------------------------------------------------------------------------
// Internal point representations
// ------------------------------------------------------------------------

/// A point (X : Y : Z) in projective coordinates: x = X/Z and y = Y/Z.
///
/// The coordinates are tight.
#[derive(Copy, Clone)]
pub(crate) struct ProjectivePoint {
    pub(crate) X: FieldElement,
    pub(crate) Y: FieldElement,
    pub(crate) Z: FieldElement,
}

/// A point ((X : Z), (Y : T)) as two separate fractions: x = X/Z and
/// y = Y/T.
///
/// This is what additions and doublings return.  `Z` and `T` are the two
/// denominators of the affine addition law.
///
/// `X` is tight and `Y` is the sum of two tight values.  Of `Z` and `T`,
/// one is tight and the other the sum of at most three tight values:
/// which is which depends on the operation.  All four are loose.
#[derive(Copy, Clone)]
pub(crate) struct CompletedPoint {
    pub(crate) X: FieldElement,
    pub(crate) Y: FieldElement,
    pub(crate) Z: FieldElement,
    pub(crate) T: FieldElement,
}

/// A point with Z = 1 prepared for being added: (y+x, y−x, 2d̂xy).
///
/// `y_plus_x` is the sum of two tight values; the other entries are tight.
/// Negation exchanges the first two, so either may be the unreduced one.
// The derived comparison is sound: the coordinates are affine, so equal
// points have equal entries, and field elements compare by value.
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) struct AffineNielsPoint {
    pub(crate) y_plus_x: FieldElement,
    pub(crate) y_minus_x: FieldElement,
    pub(crate) xy2d: FieldElement,
}

#[cfg(feature = "zeroize")]
impl Zeroize for AffineNielsPoint {
    fn zeroize(&mut self) {
        self.y_plus_x.zeroize();
        self.y_minus_x.zeroize();
        self.xy2d.zeroize();
    }
}

/// A point prepared for being added: (Y+X, Y−X, Z, 2d̂T).
///
/// `Y_plus_X` is the sum of two tight values; the other entries are tight.
/// Negation exchanges the first two, so either may be the unreduced one.
#[derive(Copy, Clone)]
pub(crate) struct ProjectiveNielsPoint {
    pub(crate) Y_plus_X: FieldElement,
    pub(crate) Y_minus_X: FieldElement,
    pub(crate) Z: FieldElement,
    pub(crate) T2d: FieldElement,
}

#[cfg(feature = "zeroize")]
impl Zeroize for ProjectiveNielsPoint {
    fn zeroize(&mut self) {
        self.Y_plus_X.zeroize();
        self.Y_minus_X.zeroize();
        self.Z.zeroize();
        self.T2d.zeroize();
    }
}

// ------------------------------------------------------------------------
// Constructors
// ------------------------------------------------------------------------

impl Identity for ProjectivePoint {
    fn identity() -> ProjectivePoint {
        ProjectivePoint {
            X: FieldElement::ZERO,
            Y: FieldElement::ONE,
            Z: FieldElement::ONE,
        }
    }
}

impl Identity for ProjectiveNielsPoint {
    fn identity() -> ProjectiveNielsPoint {
        ProjectiveNielsPoint {
            Y_plus_X: FieldElement::ONE,
            Y_minus_X: FieldElement::ONE,
            Z: FieldElement::ONE,
            T2d: FieldElement::ZERO,
        }
    }
}

impl Default for ProjectiveNielsPoint {
    fn default() -> ProjectiveNielsPoint {
        ProjectiveNielsPoint::identity()
    }
}

impl Identity for AffineNielsPoint {
    fn identity() -> AffineNielsPoint {
        AffineNielsPoint {
            y_plus_x: FieldElement::ONE,
            y_minus_x: FieldElement::ONE,
            xy2d: FieldElement::ZERO,
        }
    }
}

impl Default for AffineNielsPoint {
    fn default() -> AffineNielsPoint {
        AffineNielsPoint::identity()
    }
}

// ------------------------------------------------------------------------
// Validity checks (for debugging, not constant time)
// ------------------------------------------------------------------------

impl ValidityCheck for ProjectivePoint {
    /// Tells whether the point is an affine point of the curve: Z ≠ 0 and
    /// the coordinates satisfy the curve equation.
    ///
    /// It does not tell whether the point lies in the subgroup the
    /// formulas are complete on; the check on [`EdwardsPoint`] does.
    fn is_valid(&self) -> bool {
        // The equation -x² + y² = 1 + d̂·x²·y², cleared of denominators:
        //
        //    (Y² - X²)·Z² = Z⁴ + d̂·X²·Y².
        let XX = self.X.square();
        let YY = self.Y.square();
        let ZZ = self.Z.square();
        let ZZZZ = ZZ.square();
        let lhs = &(&YY - &XX) * &ZZ;
        let rhs = &ZZZZ + &(&constants::DHAT * &(&XX * &YY));

        lhs == rhs && !bool::from(self.Z.is_zero())
    }
}

// ------------------------------------------------------------------------
// Constant-time assignment
// ------------------------------------------------------------------------

impl ConditionallySelectable for ProjectiveNielsPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        ProjectiveNielsPoint {
            Y_plus_X: FieldElement::conditional_select(&a.Y_plus_X, &b.Y_plus_X, choice),
            Y_minus_X: FieldElement::conditional_select(&a.Y_minus_X, &b.Y_minus_X, choice),
            Z: FieldElement::conditional_select(&a.Z, &b.Z, choice),
            T2d: FieldElement::conditional_select(&a.T2d, &b.T2d, choice),
        }
    }

    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.Y_plus_X.conditional_assign(&other.Y_plus_X, choice);
        self.Y_minus_X.conditional_assign(&other.Y_minus_X, choice);
        self.Z.conditional_assign(&other.Z, choice);
        self.T2d.conditional_assign(&other.T2d, choice);
    }
}

impl ConditionallySelectable for AffineNielsPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        AffineNielsPoint {
            y_plus_x: FieldElement::conditional_select(&a.y_plus_x, &b.y_plus_x, choice),
            y_minus_x: FieldElement::conditional_select(&a.y_minus_x, &b.y_minus_x, choice),
            xy2d: FieldElement::conditional_select(&a.xy2d, &b.xy2d, choice),
        }
    }

    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.y_plus_x.conditional_assign(&other.y_plus_x, choice);
        self.y_minus_x.conditional_assign(&other.y_minus_x, choice);
        self.xy2d.conditional_assign(&other.xy2d, choice);
    }
}

// ------------------------------------------------------------------------
// Point conversions
// ------------------------------------------------------------------------

impl ProjectivePoint {
    /// Converts to extended coordinates: (X·Z : Y·Z : Z² : X·Y).
    ///
    /// This costs three multiplications and a squaring.
    pub(crate) fn as_extended(&self) -> EdwardsPoint {
        EdwardsPoint {
            X: &self.X * &self.Z,
            Y: &self.Y * &self.Z,
            Z: self.Z.square(),
            T: &self.X * &self.Y,
        }
    }
}

impl CompletedPoint {
    /// Converts to projective coordinates: (X·T : Y·Z : Z·T).
    ///
    /// This costs three multiplications.
    pub(crate) fn as_projective(&self) -> ProjectivePoint {
        ProjectivePoint {
            X: &self.X * &self.T,
            Y: &self.Y * &self.Z,
            Z: &self.Z * &self.T,
        }
    }

    /// Converts to extended coordinates: (X·T : Y·Z : Z·T : X·Y).
    ///
    /// This costs four multiplications.
    pub(crate) fn as_extended(&self) -> EdwardsPoint {
        EdwardsPoint {
            X: &self.X * &self.T,
            Y: &self.Y * &self.Z,
            Z: &self.Z * &self.T,
            T: &self.X * &self.Y,
        }
    }
}

// ------------------------------------------------------------------------
// Doubling
// ------------------------------------------------------------------------

impl ProjectivePoint {
    /// Doubles the point.
    pub(crate) fn double(&self) -> CompletedPoint {
        let XX = self.X.square();
        let YY = self.Y.square();
        let ZZ2 = self.Z.square2();
        let X_plus_Y = &self.X + &self.Y;
        let X_plus_Y_sq = X_plus_Y.square();
        let YY_plus_XX = &YY + &XX;
        let YY_minus_XX = &YY - &XX;

        // 2·X·Y over Y² - X² is x of the double, and Y² + X² over
        // 2·Z² - (Y² - X²) its y.  Y² - X² stands in for 1 + d̂·x²·y²
        // through the curve equation, which is why no constant appears.
        CompletedPoint {
            X: &X_plus_Y_sq - &YY_plus_XX,
            Y: YY_plus_XX,
            Z: YY_minus_XX,
            T: &ZZ2 - &YY_minus_XX,
        }
    }
}

// ------------------------------------------------------------------------
// Addition and subtraction
// ------------------------------------------------------------------------

// In all four routines the left operand has tight coordinates, so Y + X
// has limbs below 2^58, and Z·Z added to itself likewise.  The entries of a
// cached point are below 2^58 too.  Every operand of a multiplication or a
// subtraction is therefore loose, and the result has the bounds stated on
// `CompletedPoint`.

impl Add<&ProjectiveNielsPoint> for &EdwardsPoint {
    type Output = CompletedPoint;

    fn add(self, other: &ProjectiveNielsPoint) -> CompletedPoint {
        let Y_plus_X = &self.Y + &self.X;
        let Y_minus_X = &self.Y - &self.X;
        let PP = &Y_plus_X * &other.Y_plus_X;
        let MM = &Y_minus_X * &other.Y_minus_X;
        let TT2d = &self.T * &other.T2d;
        let ZZ = &self.Z * &other.Z;
        let ZZ2 = &ZZ + &ZZ;

        CompletedPoint {
            X: &PP - &MM,
            Y: &PP + &MM,
            Z: &ZZ2 + &TT2d,
            T: &ZZ2 - &TT2d,
        }
    }
}

impl Sub<&ProjectiveNielsPoint> for &EdwardsPoint {
    type Output = CompletedPoint;

    fn sub(self, other: &ProjectiveNielsPoint) -> CompletedPoint {
        // The addition of the negated operand, with the negation worked
        // into the formulas: its first two entries change places and the
        // sign of its last entry moves to where the product is used.
        let Y_plus_X = &self.Y + &self.X;
        let Y_minus_X = &self.Y - &self.X;
        let PM = &Y_plus_X * &other.Y_minus_X;
        let MP = &Y_minus_X * &other.Y_plus_X;
        let TT2d = &self.T * &other.T2d;
        let ZZ = &self.Z * &other.Z;
        let ZZ2 = &ZZ + &ZZ;

        CompletedPoint {
            X: &PM - &MP,
            Y: &PM + &MP,
            Z: &ZZ2 - &TT2d,
            T: &ZZ2 + &TT2d,
        }
    }
}

impl Add<&AffineNielsPoint> for &EdwardsPoint {
    type Output = CompletedPoint;

    fn add(self, other: &AffineNielsPoint) -> CompletedPoint {
        let Y_plus_X = &self.Y + &self.X;
        let Y_minus_X = &self.Y - &self.X;
        let PP = &Y_plus_X * &other.y_plus_x;
        let MM = &Y_minus_X * &other.y_minus_x;
        let Txy2d = &self.T * &other.xy2d;
        // The right operand has Z = 1.
        let Z2 = &self.Z + &self.Z;

        CompletedPoint {
            X: &PP - &MM,
            Y: &PP + &MM,
            Z: &Z2 + &Txy2d,
            T: &Z2 - &Txy2d,
        }
    }
}

impl Sub<&AffineNielsPoint> for &EdwardsPoint {
    type Output = CompletedPoint;

    fn sub(self, other: &AffineNielsPoint) -> CompletedPoint {
        let Y_plus_X = &self.Y + &self.X;
        let Y_minus_X = &self.Y - &self.X;
        let PM = &Y_plus_X * &other.y_minus_x;
        let MP = &Y_minus_X * &other.y_plus_x;
        let Txy2d = &self.T * &other.xy2d;
        let Z2 = &self.Z + &self.Z;

        CompletedPoint {
            X: &PM - &MP,
            Y: &PM + &MP,
            Z: &Z2 - &Txy2d,
            T: &Z2 + &Txy2d,
        }
    }
}

// ------------------------------------------------------------------------
// Negation
// ------------------------------------------------------------------------

// Negating a point negates x and keeps y, which exchanges y + x with y - x
// and negates the product x·y.

impl Neg for &ProjectiveNielsPoint {
    type Output = ProjectiveNielsPoint;

    fn neg(self) -> ProjectiveNielsPoint {
        ProjectiveNielsPoint {
            Y_plus_X: self.Y_minus_X,
            Y_minus_X: self.Y_plus_X,
            Z: self.Z,
            T2d: -&self.T2d,
        }
    }
}

impl Neg for &AffineNielsPoint {
    type Output = AffineNielsPoint;

    fn neg(self) -> AffineNielsPoint {
        AffineNielsPoint {
            y_plus_x: self.y_minus_x,
            y_minus_x: self.y_plus_x,
            xy2d: -&self.xy2d,
        }
    }
}

// ------------------------------------------------------------------------
// Debug traits
// ------------------------------------------------------------------------

impl Debug for ProjectivePoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ProjectivePoint{{\n\tX: {:?},\n\tY: {:?},\n\tZ: {:?}\n}}",
            &self.X, &self.Y, &self.Z
        )
    }
}

impl Debug for CompletedPoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "CompletedPoint{{\n\tX: {:?},\n\tY: {:?},\n\tZ: {:?},\n\tT: {:?}\n}}",
            &self.X, &self.Y, &self.Z, &self.T
        )
    }
}

impl Debug for AffineNielsPoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AffineNielsPoint{{\n\ty_plus_x: {:?},\n\ty_minus_x: {:?},\n\txy2d: {:?}\n}}",
            &self.y_plus_x, &self.y_minus_x, &self.xy2d
        )
    }
}

impl Debug for ProjectiveNielsPoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ProjectiveNielsPoint{{\n\tY_plus_X: {:?},\n\tY_minus_X: {:?},\n\tZ: {:?},\n\tT2d: {:?}\n}}",
            &self.Y_plus_X, &self.Y_minus_X, &self.Z, &self.T2d
        )
    }
}
