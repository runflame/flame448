//! Scalar multiplication on the bit patterns that strain the recodings of
//! scalars, through every multiplication of the public API.
//!
//! No multiplication in the crate reads a scalar bit by bit.  Each first
//! rewrites it in signed digits, and each in its own way:
//!
//! | multiplication                         | recoding                         |
//! |----------------------------------------|----------------------------------|
//! | `point * scalar`                       | radix 16                         |
//! | `mul_base`, `DECAF_BASEPOINT_TABLE`    | radix 16, split by parity        |
//! | `multiscalar_mul`                      | radix 16                         |
//! | `vartime_multiscalar_mul`, small       | non-adjacent form of width 5     |
//! | `vartime_multiscalar_mul`, large       | radix 2^w for w = 6, 7, 8        |
//! | `vartime_double_scalar_mul_basepoint`  | non-adjacent forms, widths 5, 8  |
//! | `VartimeDecafPrecomputation`           | non-adjacent forms, widths 8, 5  |
//!
//! A recoding is exact when its digits add up to the scalar again, and its
//! hard cases are patterns of bits, not sizes: runs of ones that carry from
//! one digit into the next for the whole length of the scalar, windows that
//! sit on the largest digit, a single bit at every position, and the
//! scalars next to the order, whose top digits are the largest there are.
//!
//! The recodings are internal, so the tests reach them through the
//! products they are used for.  The expected product is computed from the
//! bits of the scalar by doubling and adding with the group addition, which
//! involves no recoding and no table.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

mod arithmetic_common;

use arithmetic_common::{group_order, Nat, Rng};
use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::traits::Identity;
use decaf448::{DecafPoint, Scalar};

/// The scalar with the value `n`, which must be below ℓ.
fn scalar(n: &Nat) -> Scalar {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(n.to_le_bytes()))
        .expect("an integer below the order")
}

/// n·P from the bits of the integer n: doubling and adding, most
/// significant bit first, with the addition of the group and nothing else.
fn reference_product(n: &Nat, P: &DecafPoint) -> DecafPoint {
    let mut product = DecafPoint::identity();
    for i in (0..n.bit_len()).rev() {
        product = product + product;
        if n.bit(i) {
            product += P;
        }
    }
    product
}

/// Checks that two elements are equal, by the equality of the group and by
/// their encodings.
fn assert_same(actual: &DecafPoint, expected: &DecafPoint, what: &str, n: &Nat) {
    assert!(
        actual == expected && actual.compress() == expected.compress(),
        "{} of the scalar {:02x?}",
        what,
        n.to_le_bytes::<56>()
    );
}

/// The integer below 2^445 whose bits, from bit 0 up, repeat the `w` bits
/// of `window`: every digit of a radix-2^w recoding starts from the same
/// window.
fn repeated_window(window: u64, w: usize) -> Nat {
    assert!(window < 1 << w);
    let mut n = Nat::ZERO;
    let mut position = 0;
    while position + w <= 445 {
        n = n.add(&Nat::from_u64(window).shl(position));
        position += w;
    }
    n
}

/// Scalars whose bits follow the patterns that are hard for a recoding.
fn pattern_scalars() -> Vec<Nat> {
    let l = group_order();
    let one = Nat::from_u64(1);

    let mut out = vec![
        Nat::ZERO,
        one,
        Nat::from_u64(2),
        // The largest scalars, and the ones in the middle.
        l.sub(&one),
        l.sub(&Nat::from_u64(2)),
        l.shr(1),
        l.shr(1).add(&one),
    ];

    // For every digit width in use: the window that is the most negative
    // digit, the largest window that stays positive, the window of ones,
    // which becomes -1 and carries, and their neighbours.
    for w in 4..=8usize {
        let half = 1u64 << (w - 1);
        for window in [1, half - 1, half, half + 1, 2 * half - 1] {
            let n = repeated_window(window, w);
            out.push(n);
            // The same above a lowest window of ones, which sends a carry
            // into the first of the repeated windows.
            let low_ones = Nat::from_u64(2 * half - 1);
            out.push(n.sub(&Nat::from_u64(window)).add(&low_ones));
            // And as the negation, ℓ - n, with the top bits of ℓ on top.
            out.push(l.sub(&n));
        }
    }

    // Bytes that repeat, cut off below 2^445.
    for byte in [
        0x55u8, 0xaa, 0xff, 0x80, 0x7f, 0x01, 0xfe, 0x0f, 0xf0, 0x88, 0x77,
    ] {
        let mut bytes = [byte; 56];
        bytes[55] &= 0x1f;
        out.push(Nat::from_le_bytes(&bytes));
    }

    for n in &out {
        assert!(*n < l);
    }
    out
}

/// Scalars with a single bit, a run of ones from bit 0, and their
/// negations, for every length: 2^k, 2^k − 1, ℓ − 2^k and ℓ − 2^k + 1.
fn single_bits_and_runs() -> Vec<Nat> {
    let l = group_order();
    let one = Nat::from_u64(1);

    let mut out = Vec::new();
    for k in 0..=445 {
        let bit = Nat::pow2(k);
        out.push(bit);
        out.push(bit.sub(&one));
        out.push(l.sub(&bit));
        out.push(l.sub(&bit).add(&one));
    }
    // ℓ - 2^0 + 1 is ℓ itself, which is not a scalar.
    out.retain(|n| *n < l);
    out
}

/// An element with nothing special about it.
fn some_element(seed: u64) -> DecafPoint {
    DecafPoint::from_uniform_bytes(&Rng(seed).bytes())
}

#[test]
fn the_reference_multiplies() {
    let l = group_order();
    let B = DECAF_BASEPOINT_POINT;
    let P = some_element(0x2ec0);

    // Small multiples by repeated addition.
    let mut multiple = DecafPoint::identity();
    for k in 0..40u64 {
        assert!(reference_product(&Nat::from_u64(k), &P) == multiple);
        multiple += P;
    }

    // The order of the group takes every element to the identity, and the
    // generator and the element are not the identity themselves.
    for point in [B, P] {
        assert!(point != DecafPoint::identity());
        assert!(reference_product(&l, &point) == DecafPoint::identity());
        assert!(reference_product(&l.sub(&Nat::from_u64(1)), &point) == -point);
    }
}

#[test]
fn variable_base_products_of_pattern_scalars() {
    let P = some_element(0x2ec1);

    for n in pattern_scalars().iter().chain(&single_bits_and_runs()) {
        let s = scalar(n);
        let expected = reference_product(n, &P);

        assert_same(&(P * s), &expected, "point * scalar", n);
        assert_same(&(s * P), &expected, "scalar * point", n);
    }
}

#[test]
fn products_of_the_generator_by_pattern_scalars() {
    let B = DECAF_BASEPOINT_POINT;

    for n in pattern_scalars().iter().chain(&single_bits_and_runs()) {
        let s = scalar(n);
        let expected = reference_product(n, &B);

        assert_same(&DecafPoint::mul_base(&s), &expected, "mul_base", n);

        #[cfg(feature = "precomputed-tables")]
        {
            use decaf448::constants::DECAF_BASEPOINT_TABLE;
            use decaf448::traits::BasepointTable;

            assert_same(
                &(DECAF_BASEPOINT_TABLE * &s),
                &expected,
                "table * scalar",
                n,
            );
            assert_same(
                &DECAF_BASEPOINT_TABLE.mul_base(&s),
                &expected,
                "table.mul_base",
                n,
            );
        }
    }
}

#[test]
fn double_base_products_of_pattern_scalars() {
    let B = DECAF_BASEPOINT_POINT;
    let A = some_element(0x2ec2);
    let scalars = pattern_scalars();

    // a·A + b·B with every pattern in each place: next to itself, and next
    // to the pattern that follows it.
    for (i, n) in scalars.iter().enumerate() {
        let other = &scalars[(i + 1) % scalars.len()];
        let n_A = reference_product(n, &A);
        let n_B = reference_product(n, &B);
        let other_B = reference_product(other, &B);

        let (a, b) = (scalar(n), scalar(other));
        assert_same(
            &DecafPoint::vartime_double_scalar_mul_basepoint(&a, &A, &a),
            &(n_A + n_B),
            "a A + a B",
            n,
        );
        assert_same(
            &DecafPoint::vartime_double_scalar_mul_basepoint(&a, &A, &b),
            &(n_A + other_B),
            "a A + b B",
            n,
        );
    }

    // A single bit and a run of ones at every position, in both places.
    for n in &single_bits_and_runs() {
        let s = scalar(n);
        let expected = reference_product(n, &A) + reference_product(n, &B);
        assert_same(
            &DecafPoint::vartime_double_scalar_mul_basepoint(&s, &A, &s),
            &expected,
            "s A + s B",
            n,
        );
    }
}

#[cfg(feature = "alloc")]
mod sums {
    use super::*;

    use decaf448::decaf::VartimeDecafPrecomputation;
    use decaf448::traits::{
        MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
    };

    #[test]
    fn sums_of_one_product_by_pattern_scalars() {
        let P = some_element(0x2ec3);
        let Q = some_element(0x2ec4);
        let precomputation = VartimeDecafPrecomputation::new([P]);

        for n in pattern_scalars().iter().chain(&single_bits_and_runs()) {
            let s = scalar(n);
            let n_P = reference_product(n, &P);

            assert_same(
                &DecafPoint::multiscalar_mul([s], [P]),
                &n_P,
                "multiscalar_mul",
                n,
            );
            assert_same(
                &DecafPoint::vartime_multiscalar_mul([s], [P]),
                &n_P,
                "vartime_multiscalar_mul",
                n,
            );
            assert_same(
                &precomputation.vartime_multiscalar_mul([s]),
                &n_P,
                "precomputed vartime_multiscalar_mul",
                n,
            );
            // The same pattern for a static and for a dynamic point.
            assert_same(
                &precomputation.vartime_mixed_multiscalar_mul([s], [s], [Q]),
                &(n_P + reference_product(n, &Q)),
                "vartime_mixed_multiscalar_mul",
                n,
            );
        }
    }

    #[test]
    fn large_sums_of_products_by_pattern_scalars() {
        // The variable-time sum changes its method and its digit width with
        // the number of products: Straus's below 350, then Pippenger's with
        // digits of 6 bits, of 7 bits from 365 on and of 8 bits from 950 on.
        // Every scalar of every sum is a pattern.
        let patterns = pattern_scalars();
        let count = 960;

        let scalars: Vec<Nat> = (0..count).map(|i| patterns[i % patterns.len()]).collect();
        let points: Vec<DecafPoint> = (0..count)
            .map(|i| some_element(0x2ec5_0000 + i as u64))
            .collect();

        // expected[n] is the sum of the first n products.
        let mut expected = vec![DecafPoint::identity()];
        for (n, P) in scalars.iter().zip(&points) {
            let last = expected[expected.len() - 1];
            expected.push(last + reference_product(n, P));
        }

        let scalars: Vec<Scalar> = scalars.iter().map(scalar).collect();
        for size in [1, 70, 160, 349, 350, 364, 365, 949, 950, 960] {
            let sum = DecafPoint::vartime_multiscalar_mul(&scalars[..size], &points[..size]);
            assert!(
                sum == expected[size] && sum.compress() == expected[size].compress(),
                "the variable-time sum of {} products",
                size
            );
        }
        for size in [1, 70, 160] {
            let sum = DecafPoint::multiscalar_mul(&scalars[..size], &points[..size]);
            assert!(
                sum == expected[size],
                "the constant-time sum of {} products",
                size
            );
        }

        // The same scalar, a window of the most negative digit, for every
        // point: all the points of a digit position land in one bucket.
        for w in [6usize, 7, 8] {
            let n = repeated_window(1 << (w - 1), w);
            let size = match w {
                6 => 350,
                7 => 365,
                _ => 950,
            };
            let total: DecafPoint = points[..size].iter().sum();
            let sum = DecafPoint::vartime_multiscalar_mul(
                core::iter::repeat_n(scalar(&n), size),
                &points[..size],
            );
            assert_same(
                &sum,
                &reference_product(&n, &total),
                "one scalar for all",
                &n,
            );
        }
    }
}
