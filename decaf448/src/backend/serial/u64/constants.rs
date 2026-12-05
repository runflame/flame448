// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/serial/u64/constants.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

//! Constants of the 64-bit backend: numbers that depend on the limb size.
//!
//! The scalar constants are printed by `tools/gen_scalar_vectors.py --constants`, the field
//! constants by `tools/gen_field_constants.py` and the generator by
//! `tools/gen_curve_constants.py`.  The tests at the bottom of this file check each of them
//! against its definition.

use super::field::FieldElement56;
use super::scalar::Scalar56;
use crate::edwards::EdwardsPoint;

/// The order of the decaf448 group, ℓ = 2^446 −
/// 13818066809895115352007386748515426880336692474882178609894547503885.
pub(crate) const L: Scalar56 = Scalar56([
    0x0078_c292_ab58_44f3,
    0x00c2_728d_c58f_5523,
    0x0049_aed6_3690_216c,
    0x007c_ca23_e9c4_4edb,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x003f_ffff_ffff_ffff,
]);

/// The Montgomery factor −ℓ⁻¹ mod 2^56 for one limb: `LFACTOR * L[0]` is −1 modulo 2^56.
pub(crate) const LFACTOR: u64 = 0x00bd_440f_ae91_8bc5;

/// R mod ℓ, where R = 2^448 is the Montgomery radix: the number 1 in Montgomery form.
pub(crate) const R: Scalar56 = Scalar56([
    0x001c_f5b5_529e_ec34,
    0x00f6_35c8_e9c2_ab72,
    0x00d9_44a7_25bf_7a4c,
    0x000c_d770_58ee_c492,
    0x0000_0000_0000_0002,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
]);

/// R² mod ℓ, where R = 2^448.  A Montgomery product with it multiplies by R, which
/// converts a number to Montgomery form.
pub(crate) const RR: Scalar56 = Scalar56([
    0x0053_9257_049b_9b60,
    0x002c_4bc1_b195_d9e3,
    0x0023_88ea_1859_7af3,
    0x005e_e4d8_380d_66de,
    0x00c4_7c44_ae17_cf72,
    0x0070_af1a_9cc1_4ba3,
    0x0029_2052_bcb7_e4d0,
    0x0034_02a9_39f8_23b7,
]);

// ------------------------------------------------------------------------
// Field constants
//
// Negative numbers stand for their residues modulo p = 2^448 - 2^224 - 1,
// in canonical limbs.  The names are those of docs/decaf448-twisted.md.
// ------------------------------------------------------------------------

/// The `d` of edwards448, −39081: the curve of RFC 9496, which the element derivation
/// function is written for.
pub(crate) const D: FieldElement56 = FieldElement56::from_limbs([
    0x00ff_ffff_ffff_6756,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_fffe,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
]);

/// The `d` of the twisted curve −x² + y² = 1 + `DHAT`·x²·y² that points are kept on:
/// `D` − 1 = −39082.
// The formulas use its multiples; the constant itself serves the validity checks.
#[allow(dead_code)]
pub(crate) const DHAT: FieldElement56 = FieldElement56::from_limbs([
    0x00ff_ffff_ffff_6755,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_fffe,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
]);

/// 2·`DHAT` = −78164, the factor on `T` in the cached form of a point.
// The serial arithmetic multiplies by the word `MINUS_TWO_DHAT` and negates; this is the
// factor itself, for the tests and for a backend without a multiplication by a word.
#[allow(dead_code)]
pub(crate) const TWO_DHAT: FieldElement56 = FieldElement56::from_limbs([
    0x00ff_ffff_fffe_ceab,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_fffe,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
]);

/// −2·`DHAT` = 78164 as a machine word, for `FieldElement56::mul_small`: the product
/// with `TWO_DHAT` is the negation of the product with this.
pub(crate) const MINUS_TWO_DHAT: u32 = 78164;

/// −4·`DHAT` = 156328, which decoding multiplies s² by.
pub(crate) const MINUS_FOUR_DHAT: FieldElement56 = FieldElement56::from_limbs([
    0x0000_0000_0002_62a8,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
]);

/// 1 − 2·`D` = 78163, a constant of the element derivation function.
pub(crate) const ONE_MINUS_TWO_D: FieldElement56 = FieldElement56::from_limbs([
    0x0000_0000_0001_3153,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
]);

/// The non-negative square root of −`D` = 39081, used by decoding and encoding.
/// It is the one field constant that is not a small integer.
pub(crate) const SQRT_MINUS_D: FieldElement56 = FieldElement56::from_limbs([
    0x0042_ef0f_4557_2736,
    0x007b_f6aa_20ce_5296,
    0x00f4_fd6e_ded2_6033,
    0x0096_8c14_ba83_9a66,
    0x00b8_d54b_64a2_d780,
    0x006a_a0a1_f1a7_b8a5,
    0x0068_3bf6_8d72_2fa2,
    0x0022_d962_fbeb_24f7,
]);

// ------------------------------------------------------------------------
// Curve constants
// ------------------------------------------------------------------------

/// The generator of decaf448 as a point of the twisted curve: of its two representatives,
/// the one of order ℓ, so that its multiples are the points of order ℓ.
///
/// Its x = 2^447 − 2^224 − 2^223 and its y are the non-negative roots of x² = 5/4 and
/// y² = 9/195414; Z = 1 and T = x·y.
pub(crate) const TWISTED_BASEPOINT_POINT: EdwardsPoint = EdwardsPoint {
    X: FieldElement56::from_limbs([
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0080_0000_0000_0000,
        0x00ff_ffff_ffff_fffe,
        0x00ff_ffff_ffff_ffff,
        0x00ff_ffff_ffff_ffff,
        0x007f_ffff_ffff_ffff,
    ]),
    Y: FieldElement56::from_limbs([
        0x0060_79b4_dfdd_4a64,
        0x000c_1e3a_b470_a1c8,
        0x0044_d73f_48e5_199b,
        0x0050_4527_1414_1818,
        0x004c_74c3_93d5_242c,
        0x0024_0805_2643_7050,
        0x00d4_8d06_c130_78ca,
        0x0085_08de_14f0_4286,
    ]),
    Z: FieldElement56::from_limbs([
        0x0000_0000_0000_0001,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
    ]),
    T: FieldElement56::from_limbs([
        0x00e3_c816_dc19_8105,
        0x0062_0718_33f4_e093,
        0x004d_de98_e342_1403,
        0x00a3_19b5_7519_c985,
        0x0079_4be9_5638_2384,
        0x00e1_ddc2_b86d_a60f,
        0x0050_e23d_5682_a9ff,
        0x006d_3669_e173_c6a4,
    ]),
};

#[cfg(test)]
mod test {
    use super::*;

    /// The amount by which the group order falls short of 2^446, as RFC 9496 section 5 prints it.
    const TWO_446_MINUS_L: &str =
        "13818066809895115352007386748515426880336692474882178609894547503885";

    /// Little-endian bytes of a decimal numeral, by schoolbook multiply-and-add.
    fn decimal_to_le_bytes(numeral: &str) -> [u8; 56] {
        let mut bytes = [0u8; 56];
        for digit in numeral.bytes() {
            assert!(digit.is_ascii_digit());
            let mut carry = u32::from(digit - b'0');
            for byte in bytes.iter_mut() {
                let v = u32::from(*byte) * 10 + carry;
                *byte = v as u8;
                carry = v >> 8;
            }
            assert_eq!(carry, 0);
        }
        bytes
    }

    /// 2^k mod l by k doublings: needs `Scalar56::add` and so `L`, but none of the Montgomery
    /// constants that it is used to check.
    fn two_to_the(k: usize) -> Scalar56 {
        let mut x = Scalar56::ZERO;
        x[0] = 1;
        for _ in 0..k {
            x = Scalar56::add(&x, &x);
        }
        x
    }

    #[test]
    fn l_is_the_group_order() {
        // l + (2^446 - l) = 2^446, in plain byte arithmetic.
        let l = L.as_bytes();
        let c = decimal_to_le_bytes(TWO_446_MINUS_L);
        let mut sum = [0u8; 56];
        let mut carry = 0u16;
        for i in 0..56 {
            let v = u16::from(l[i]) + u16::from(c[i]) + carry;
            sum[i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);

        let mut two_446 = [0u8; 56];
        two_446[55] = 0x40;
        assert_eq!(sum, two_446);
    }

    #[test]
    fn l_limbs_are_56_bits() {
        for i in 0..8 {
            assert_eq!(L[i] >> 56, 0);
        }
        // l < 2^446 leaves the top two bits of the top limb clear.
        assert_eq!(L[7] >> 54, 0);
    }

    #[test]
    fn lfactor_is_minus_l_inverse() {
        let mask = (1u64 << 56) - 1;
        assert_eq!(LFACTOR >> 56, 0);
        assert_eq!(L[0].wrapping_mul(LFACTOR) & mask, mask);
    }

    #[test]
    fn r_is_two_to_the_448() {
        assert_eq!(R.0, two_to_the(448).0);
    }

    #[test]
    fn rr_is_two_to_the_896() {
        assert_eq!(RR.0, two_to_the(896).0);
    }

    // -- Field constants -------------------------------------------------------

    /// `D`, as RFC 9496 section 5.1 prints it.
    const D_DECIMAL: &str = "\
        7268387242956068905493238078880045343536413606873180602814901991\
        8061232816673077268639638369867654593008888446184363736105349801\
        8326358";

    /// `SQRT_MINUS_D`, as RFC 9496 section 5.1 prints it.
    const SQRT_MINUS_D_DECIMAL: &str = "\
        9894423364773221976917700487692901912841757629552990107409988959\
        8043702116001257856802131563896515373927712232092845883226922417\
        596214";

    /// The integer `n` as a field element.
    fn small(n: u64) -> FieldElement56 {
        FieldElement56::from_limbs([n, 0, 0, 0, 0, 0, 0, 0])
    }

    #[test]
    fn field_constants_have_canonical_limbs() {
        let constants = [
            D,
            DHAT,
            TWO_DHAT,
            MINUS_FOUR_DHAT,
            ONE_MINUS_TWO_D,
            SQRT_MINUS_D,
        ];
        for constant in constants {
            let canonical = FieldElement56::from_bytes(&constant.to_bytes());
            assert_eq!(constant.0, canonical.0);
        }
    }

    #[test]
    fn d_is_minus_39081() {
        assert_eq!(&D + &small(39081), FieldElement56::ZERO);
        assert_eq!(D, -&small(39081));
        assert_eq!(D.to_bytes(), decimal_to_le_bytes(D_DECIMAL));
    }

    #[test]
    fn dhat_is_d_minus_one() {
        assert_eq!(DHAT, &D - &FieldElement56::ONE);
        assert_eq!(&DHAT + &small(39082), FieldElement56::ZERO);
    }

    #[test]
    fn two_dhat_is_twice_dhat() {
        assert_eq!(TWO_DHAT, &DHAT + &DHAT);
        assert_eq!(&TWO_DHAT + &small(78164), FieldElement56::ZERO);
    }

    #[test]
    fn minus_two_dhat_is_the_magnitude_of_two_dhat() {
        assert_eq!(MINUS_TWO_DHAT, 78164);
        assert_eq!(small(u64::from(MINUS_TWO_DHAT)), -&TWO_DHAT);

        // The use it is meant for: 2·DHAT·x as the negation of a small multiple.
        for x in [
            FieldElement56::ONE,
            D,
            SQRT_MINUS_D,
            FieldElement56::MINUS_ONE,
        ] {
            assert_eq!(-&x.mul_small(MINUS_TWO_DHAT), &x * &TWO_DHAT);
        }
    }

    #[test]
    fn minus_four_dhat_is_156328() {
        assert_eq!(MINUS_FOUR_DHAT, -&(&TWO_DHAT + &TWO_DHAT));
        assert_eq!(MINUS_FOUR_DHAT, small(4).mul_small(39082));
        assert_eq!(MINUS_FOUR_DHAT.0, small(156328).0);
    }

    #[test]
    fn one_minus_two_d_is_78163() {
        assert_eq!(ONE_MINUS_TWO_D, &FieldElement56::ONE - &(&D + &D));
        assert_eq!(ONE_MINUS_TWO_D.0, small(78163).0);
    }

    #[test]
    fn sqrt_minus_d_is_the_non_negative_root_of_minus_d() {
        let minus_d = -&D;
        assert_eq!(minus_d, small(39081));
        assert_eq!(SQRT_MINUS_D.square(), minus_d);
        assert!(!bool::from(SQRT_MINUS_D.is_negative()));
        assert_eq!(
            SQRT_MINUS_D.to_bytes(),
            decimal_to_le_bytes(SQRT_MINUS_D_DECIMAL)
        );

        // The square root routine finds the same root.
        let (was_square, root) = FieldElement56::sqrt_ratio(&minus_d, &FieldElement56::ONE);
        assert!(bool::from(was_square));
        assert_eq!(root.0, SQRT_MINUS_D.0);
    }

    #[test]
    fn squareness_of_the_curve_constants() {
        // docs/decaf448-twisted.md, section 3: -1, D and 1 - D are not squares; -D and DHAT are.
        let one = FieldElement56::ONE;
        let is_square = |x: &FieldElement56| bool::from(FieldElement56::sqrt_ratio(x, &one).0);
        assert!(!is_square(&FieldElement56::MINUS_ONE));
        assert!(!is_square(&D));
        assert!(!is_square(&(&one - &D)));
        assert!(is_square(&(-&D)));
        assert!(is_square(&DHAT));
    }
}
