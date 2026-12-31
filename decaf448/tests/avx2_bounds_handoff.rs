//! Points handed back and forth between the vector backend and the serial
//! arithmetic.
//!
//! The scalar multiplications of the crate run on the selected backend;
//! the addition and the doubling of group elements are always those of the
//! serial code.  A point that leaves the vector backend is unpacked into
//! serial limbs that are not canonical, and one that enters it is packed
//! from whatever limbs the serial code left.  The limb bounds of the two
//! representations have to fit each other at both crossings, and the unit
//! tests of each backend, which start from freshly made points, see little
//! of that.
//!
//! The tests below keep one running element and send it through both
//! kinds of operation in turn, hundreds of times, so that every
//! multiplication is given the output of an earlier one.  A second
//! element follows the same path by additions and doublings alone, with
//! no table, no recoding and no vector, and the two are compared after
//! every step.  The scalars are chosen to make the multiplications
//! subtract as often as they can, since a subtraction is where the vector
//! backend negates a table entry without reducing it.
//!
//! The dev profile of the workspace keeps debug assertions on for this
//! crate, so the bound checks of both field implementations run here.
//!
//! In a build for AVX2 the tests assert that the vector backend is the one
//! in use.  In every other build they run all the same, on whichever
//! backend is selected, and compare it with the same reference.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use decaf448::__internals;
use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::traits::{Identity, IsIdentity};
use decaf448::{DecafPoint, Scalar};

use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};

/// Fails in a build for AVX2 that is not running the vector backend, where
/// everything below would pass without having tested it.
fn assert_the_backend() {
    #[cfg(all(
        target_arch = "x86_64",
        target_feature = "avx2",
        not(decaf448_backend = "serial")
    ))]
    assert_eq!(__internals::selected_backend(), "avx2");
}

/// k·P by one doubling for each bit of k and one addition for each bit that
/// is set.  Both operations are serial on every backend.
fn reference_mul(k: &Scalar, P: &DecafPoint) -> DecafPoint {
    let bytes = k.to_bytes();
    let mut product = DecafPoint::identity();
    for position in (0..448).rev() {
        product = __internals::double(&product);
        if (bytes[position / 8] >> (position % 8)) & 1 == 1 {
            product += P;
        }
    }
    product
}

/// 2^k·P by k doublings.
fn doubled(P: &DecafPoint, k: u32) -> DecafPoint {
    let mut power = *P;
    for _ in 0..k {
        power = __internals::double(&power);
    }
    power
}

/// The sum of the products k_i·P_i, each by [`reference_mul`].
#[cfg(feature = "alloc")]
fn reference_sum(scalars: &[Scalar], points: &[DecafPoint]) -> DecafPoint {
    assert_eq!(scalars.len(), points.len());
    let mut sum = DecafPoint::identity();
    for (k, P) in scalars.iter().zip(points) {
        sum += reference_mul(k, P);
    }
    sum
}

#[track_caller]
fn assert_same(actual: &DecafPoint, expected: &DecafPoint, what: &str, step: usize) {
    assert_eq!(actual, expected, "{} at step {}", what, step);
    assert_eq!(
        actual.compress(),
        expected.compress(),
        "encoding after {} at step {}",
        what,
        step
    );
}

fn random_scalar(rng: &mut StdRng) -> Scalar {
    let mut wide = [0u8; 112];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn random_point(rng: &mut StdRng) -> DecafPoint {
    let mut uniform = [0u8; 112];
    rng.fill_bytes(&mut uniform);
    DecafPoint::from_uniform_bytes(&uniform)
}

/// The scalar whose hexadecimal digits are all `nibble`, but for a top
/// digit of zero, which keeps it below the group order.
fn repeated_nibble(nibble: u8) -> Scalar {
    let mut bytes = [nibble * 0x11; 56];
    bytes[55] &= 0x0f;
    Option::from(Scalar::from_canonical_bytes(bytes)).expect("below the order")
}

/// Scalars whose recodings are full of negative digits, among others.
///
/// With every hexadecimal digit between 8 and 14, each signed radix-16
/// digit below the top one is negative, and the wider recodings and the
/// non-adjacent forms are full of negative digits too.  The opposites of
/// small and of sparse scalars are there for the same reason.
fn subtracting_scalars() -> Vec<Scalar> {
    let mut out = vec![
        Scalar::ZERO,
        Scalar::ONE,
        -Scalar::ONE,
        -Scalar::from(8u8),
        -Scalar::from(127u8),
        -Scalar::from(129u8),
    ];
    out.extend([0x7, 0x8, 0x9, 0xc, 0xe, 0xf].map(repeated_nibble));
    out.extend([0x8, 0xe].map(|nibble| -repeated_nibble(nibble)));

    // One bit in nine, and the opposite of that.
    let mut sparse = [0u8; 56];
    for position in (4..440).step_by(9) {
        sparse[position / 8] |= 1 << (position % 8);
    }
    let sparse = Scalar::from_bytes_mod_order(sparse);
    out.extend([sparse, -sparse]);
    out
}

/// A scalar for step `step` of a walk: two in three from the list above.
fn walk_scalar(rng: &mut StdRng, step: usize, special: &[Scalar]) -> Scalar {
    if step % 3 == 2 {
        random_scalar(rng)
    } else {
        special[rng.random_range(0..special.len())]
    }
}

// ------------------------------------------------------------------------
// One element through both kinds of arithmetic
// ------------------------------------------------------------------------

#[test]
fn a_walk_through_both_kinds_of_arithmetic() {
    assert_the_backend();

    let mut rng = StdRng::seed_from_u64(0x0448_b0d5_0001);
    let B = DECAF_BASEPOINT_POINT;
    let special = subtracting_scalars();
    let others: Vec<DecafPoint> = (0..6).map(|_| random_point(&mut rng)).collect();

    // `walker` is multiplied by the backend, `shadow` by additions and
    // doublings.  They are never copied into each other, so `walker` keeps
    // the limbs that the backend gave it.
    let mut walker = B;
    let mut shadow = B;
    let mut multiplications = 0;

    for step in 0..360 {
        let Q = others[rng.random_range(0..others.len())];
        match rng.random_range(0..7) {
            0 | 1 => {
                let k = walk_scalar(&mut rng, step, &special);
                walker *= k;
                shadow = reference_mul(&k, &shadow);
                multiplications += 1;
            }
            2 => {
                let (a, b) = (
                    walk_scalar(&mut rng, step, &special),
                    walk_scalar(&mut rng, step + 1, &special),
                );
                walker = DecafPoint::vartime_double_scalar_mul_basepoint(&a, &walker, &b);
                shadow = reference_mul(&a, &shadow) + reference_mul(&b, &B);
                multiplications += 1;
            }
            3 => {
                // The serial addition, on limbs that came out of the
                // backend.
                walker += Q;
                shadow += Q;
            }
            4 => {
                walker = __internals::double(&walker) - Q;
                shadow = __internals::double(&shadow) - Q;
            }
            5 => {
                // The backend, on the sum of two of its own results.
                let (a, b) = (
                    walk_scalar(&mut rng, step, &special),
                    walk_scalar(&mut rng, step + 2, &special),
                );
                walker = walker * a + Q * b;
                shadow = reference_mul(&a, &shadow) + reference_mul(&b, &Q);
                multiplications += 2;
            }
            _ => {
                walker = -walker;
                shadow = -shadow;
            }
        }
        assert_same(&walker, &shadow, "the walk", step);

        // A zero scalar ends a walk at the identity: start again from
        // somewhere else.
        if walker.is_identity() {
            walker = Q + B;
            shadow = Q + B;
        }
    }
    assert!(multiplications > 100);
}

#[cfg(feature = "alloc")]
#[test]
fn sums_of_products_of_earlier_results() {
    use decaf448::decaf::VartimeDecafPrecomputation;
    use decaf448::traits::{
        MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
    };

    assert_the_backend();

    let mut rng = StdRng::seed_from_u64(0x0448_b0d5_0002);
    let B = DECAF_BASEPOINT_POINT;
    let special = subtracting_scalars();

    // Operands for the sums: results of the backend, the identity and the
    // generator.  `points` and `shadows` hold the same elements, the first
    // as the backend left them.
    let mut points = vec![B, DecafPoint::identity()];
    let mut shadows = points.clone();
    for step in 0..10 {
        let (P, k) = (
            random_point(&mut rng),
            walk_scalar(&mut rng, step, &special),
        );
        points.push(P * k);
        shadows.push(reference_mul(&k, &P));
    }

    for round in 0..40 {
        let size = 1 + round % 9;
        let scalars: Vec<Scalar> = (0..size)
            .map(|i| walk_scalar(&mut rng, round + i, &special))
            .collect();
        let chosen: Vec<usize> = (0..size)
            .map(|_| rng.random_range(0..points.len()))
            .collect();
        let operands: Vec<DecafPoint> = chosen.iter().map(|&i| points[i]).collect();
        let references: Vec<DecafPoint> = chosen.iter().map(|&i| shadows[i]).collect();
        let expected = reference_sum(&scalars, &references);

        let constant_time = DecafPoint::multiscalar_mul(&scalars, &operands);
        assert_same(&constant_time, &expected, "the constant-time sum", round);

        let variable_time = DecafPoint::vartime_multiscalar_mul(&scalars, &operands);
        assert_same(&variable_time, &expected, "the variable-time sum", round);

        // The same sum with its first half prepared in advance.
        let half = size / 2;
        let precomputation = VartimeDecafPrecomputation::new(&operands[..half]);
        let mixed = precomputation.vartime_mixed_multiscalar_mul(
            &scalars[..half],
            &scalars[half..],
            &operands[half..],
        );
        assert_same(&mixed, &expected, "the precomputed sum", round);

        // The sums become operands in their turn.
        let slot = 2 + round % (points.len() - 2);
        points[slot] = match round % 3 {
            0 => constant_time,
            1 => variable_time,
            _ => mixed,
        };
        shadows[slot] = expected;
    }
}

#[cfg(feature = "alloc")]
#[test]
fn large_sums_full_of_subtractions() {
    use decaf448::traits::VartimeMultiscalarMul;

    assert_the_backend();

    // 349 products stay with Straus's method; 351 and 400 go to
    // Pippenger's, with digits of six and of seven bits.  Most scalars
    // have their hexadecimal digits at 8 or above, which makes most digits
    // of their recodings negative.
    let mut rng = StdRng::seed_from_u64(0x0448_b0d5_0003);
    let special = [0x8, 0x9, 0xc, 0xe].map(repeated_nibble);
    let bases: Vec<DecafPoint> = (0..8).map(|_| random_point(&mut rng)).collect();

    for size in [349usize, 351, 400] {
        let mut scalars = Vec::with_capacity(size);
        let mut points = Vec::with_capacity(size);
        let mut expected = DecafPoint::identity();
        for i in 0..size {
            let k = if i % 5 == 4 {
                random_scalar(&mut rng)
            } else {
                special[i % special.len()] + Scalar::from(i as u64)
            };
            // An operand that is itself a small multiple from the backend.
            let P = bases[i % bases.len()] * Scalar::from((i % 7 + 1) as u64);
            expected += reference_mul(&k, &P);
            scalars.push(k);
            points.push(P);
        }
        let sum = DecafPoint::vartime_multiscalar_mul(&scalars, &points);
        assert_same(&sum, &expected, "the large sum", size);
    }
}

// ------------------------------------------------------------------------
// The table of the generator
// ------------------------------------------------------------------------

#[test]
fn every_odd_multiple_of_the_generator_added_and_subtracted() {
    assert_the_backend();

    // a·A + b·B reads b in non-adjacent form, of width 8 when the odd
    // multiples B, 3B, …, 127B are a constant of the backend.  An odd b
    // below 128 is then a single digit, which adds one entry of that
    // table, and 256 − b is the digit −b under a digit 1, which subtracts
    // the same entry.  Every entry is used alone, with either sign.
    let B = DECAF_BASEPOINT_POINT;
    let zero = Scalar::ZERO;
    let two_to_the_8 = doubled(&B, 8);

    let mut multiple = B;
    let twice = B + B;
    for b in (1u16..128).step_by(2) {
        let added = DecafPoint::vartime_double_scalar_mul_basepoint(&zero, &B, &Scalar::from(b));
        assert_same(&added, &multiple, "adding an entry", b as usize);

        let subtracted =
            DecafPoint::vartime_double_scalar_mul_basepoint(&zero, &B, &Scalar::from(256 - b));
        assert_same(
            &subtracted,
            &(two_to_the_8 - multiple),
            "subtracting an entry",
            b as usize,
        );

        // The same entry beside a product of another point.
        let A = multiple + twice;
        let both =
            DecafPoint::vartime_double_scalar_mul_basepoint(&-Scalar::ONE, &A, &Scalar::from(b));
        assert_same(
            &both,
            &(multiple - A),
            "an entry beside a product",
            b as usize,
        );

        multiple += twice;
    }
}
