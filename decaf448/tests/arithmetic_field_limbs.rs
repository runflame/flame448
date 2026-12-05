//! Field arithmetic at its limb bounds, against big-integer arithmetic.
//!
//! The field backend puts off carrying: the limbs of an element may exceed
//! 56 bits, and each routine states the bound it accepts (*loose*, limbs
//! below 2^60) and the bound it returns (*tight*, limbs below 2^57).  The
//! tests here drive every routine with operands whose limbs sit on those
//! bounds and compare the results with the integers they stand for, computed
//! by the reference in `arithmetic_common`.
//!
//! # Every vertex of the loose box
//!
//! Each intermediate value of a multiplication, a squaring or a subtraction
//! is a polynomial in the limbs of the operands that is of degree at most
//! one in each limb.  Over the box of loose operands such a polynomial takes
//! its extreme values at the vertices, where every limb is either zero or
//! the largest loose limb.  There are 256 vertices, and the tests go through
//! all of them, in all 65536 pairs for the operations with two operands.
//! Debug assertions and overflow checks are on in the test profile, so an
//! intermediate that outgrew its type at any vertex would stop the test.
//!
//! # How the operands are made
//!
//! Field elements are not part of the public API; the tests reach them
//! through `decaf448::__internals`, which is compiled under the feature
//! `__internals` only: the dev-dependency of the crate on itself turns it
//! on for its tests.  That module gives no access to limbs, but two
//! documented properties do: reading 56 bytes gives limbs below 2^56 that
//! are the seven-byte groups of the input, and addition adds limb to limb
//! without carrying.  A sum of byte strings therefore has any limbs one
//! wants.  The `Debug` output of an element shows its limbs, which is how
//! the tests confirm the operands they built and check the bound on the
//! limbs of every result.

mod arithmetic_common;

use std::array;

use arithmetic_common::{field_prime, Modulus, Nat, Rng};
use decaf448::__internals::FieldElement;

/// The largest limb that reading bytes produces: 2^56 − 1.
const LIMB_MAX: u64 = (1 << 56) - 1;

/// The largest limb of a loose value.
const LOOSE_MAX: u64 = (1 << 60) - 1;

/// The bound on the limbs of a tight value.
const TIGHT_BOUND: u64 = 1 << 57;

/// The digits of p = 2^448 − 2^224 − 1 in radix 2^56.
const P_LIMBS: [u64; 8] = [
    LIMB_MAX,
    LIMB_MAX,
    LIMB_MAX,
    LIMB_MAX,
    LIMB_MAX - 1,
    LIMB_MAX,
    LIMB_MAX,
    LIMB_MAX,
];

// ------------------------------------------------------------------------
// Operands with chosen limbs
// ------------------------------------------------------------------------

/// The 56 bytes whose seven-byte groups are `limbs`, each below 2^56.
fn limb_bytes(limbs: &[u64; 8]) -> [u8; 56] {
    let mut bytes = [0u8; 56];
    for (seven_bytes, limb) in bytes.chunks_exact_mut(7).zip(limbs) {
        assert!(*limb <= LIMB_MAX);
        seven_bytes.copy_from_slice(&limb.to_le_bytes()[..7]);
    }
    bytes
}

/// The field element whose limbs are exactly `limbs`, whatever their size.
///
/// A limb read from bytes is at most 2^56 − 1, so the element is a sum of
/// byte strings: 17 of them for a loose limb, 257 for a full word.
fn element(limbs: &[u64; 8]) -> FieldElement {
    let mut rest = *limbs;
    let mut sum = FieldElement::ZERO;
    while rest != [0u64; 8] {
        let part: [u64; 8] = array::from_fn(|i| rest[i].min(LIMB_MAX));
        for (r, p) in rest.iter_mut().zip(part) {
            *r -= p;
        }
        sum += &FieldElement::from_bytes(&limb_bytes(&part));
    }
    sum
}

/// The limbs of an element, read off its `Debug` output.
fn limbs_of(x: &FieldElement) -> [u64; 8] {
    let text = format!("{:?}", x);
    let inner = text
        .strip_prefix("FieldElement56([")
        .and_then(|rest| rest.strip_suffix("])"))
        .unwrap_or_else(|| panic!("the Debug output of a field element changed: {}", text));
    let limbs: Vec<u64> = inner
        .split(", ")
        .map(|limb| u64::from_str_radix(limb, 16).expect("a limb in hexadecimal"))
        .collect();
    limbs.try_into().expect("eight limbs")
}

/// A field element together with its limbs and the integer they stand for.
struct Operand {
    limbs: [u64; 8],
    element: FieldElement,
    value: Nat,
}

fn operand(limbs: [u64; 8]) -> Operand {
    Operand {
        limbs,
        element: element(&limbs),
        value: Nat::from_limbs56(&limbs),
    }
}

/// The vertex of the box [0, top]^8 that has `top` in the limbs selected by
/// the bits of `mask`.
fn vertex(mask: usize, top: u64) -> [u64; 8] {
    array::from_fn(|i| if (mask >> i) & 1 == 1 { top } else { 0 })
}

/// All 256 vertices of the box [0, top]^8.
fn vertices(top: u64) -> Vec<Operand> {
    (0..256).map(|mask| operand(vertex(mask, top))).collect()
}

/// A limb in [0, top], for a `top` of the form 2^k − 1: often at an end of
/// the range or next to the 56-bit and 57-bit boundaries.
fn extreme_limb(rng: &mut Rng, top: u64) -> u64 {
    let limb = match rng.below(12) {
        0 => 0,
        1 | 2 => top,
        3 => top - 1,
        4 => 1,
        5 => LIMB_MAX,
        6 => LIMB_MAX + 1,
        7 => TIGHT_BOUND - 1,
        _ => rng.next_u64(),
    };
    limb & top
}

/// An operand with limbs in [0, top], many of them extreme.
fn extreme_operand(rng: &mut Rng, top: u64) -> Operand {
    operand(array::from_fn(|_| extreme_limb(rng, top)))
}

/// The limbs of k·p + e, as k times the digits of p with e added to limb 0.
fn near_multiple_of_p(k: u64, e: i64) -> [u64; 8] {
    assert!(k > 0 || e >= 0);
    let mut limbs: [u64; 8] = array::from_fn(|i| k * P_LIMBS[i]);
    limbs[0] = limbs[0].checked_add_signed(e).expect("no overflow");
    limbs
}

// ------------------------------------------------------------------------
// Checks
// ------------------------------------------------------------------------

/// The canonical encoding of an integer as a field element.
fn canonical_bytes(field: &Modulus, value: &Nat) -> [u8; 56] {
    field.reduce(value).to_le_bytes()
}

/// The integer below p that an element encodes to.
fn value_of(x: &FieldElement) -> Nat {
    Nat::from_le_bytes(&x.to_bytes())
}

fn assert_limbs_below(x: &FieldElement, bound: u64, what: &str) {
    let limbs = limbs_of(x);
    assert!(
        limbs.iter().all(|limb| *limb < bound),
        "{}: limbs {:x?} are not below {:#x}",
        what,
        limbs,
        bound
    );
}

fn assert_tight(x: &FieldElement, what: &str) {
    assert_limbs_below(x, TIGHT_BOUND, what);
}

// ------------------------------------------------------------------------
// The reference and the operands, before anything is concluded from them
// ------------------------------------------------------------------------

#[test]
fn the_reference_reduces_correctly() {
    let p = field_prime();
    let field = Modulus::new(p);
    let one = Nat::from_u64(1);

    // p in bytes: all ones, but for bit 224.
    let mut p_bytes = [0xffu8; 56];
    p_bytes[28] = 0xfe;
    assert_eq!(p.to_le_bytes::<56>(), p_bytes);
    assert_eq!(Nat::from_limbs56(&P_LIMBS), p);
    assert_eq!(Nat::from_decimal("18446744073709551616"), Nat::pow2(64));

    // 2^448 = 2^224 + 1, (p - 1)² = 1, and 2^(p - 1) = 1.
    assert_eq!(field.reduce(&Nat::pow2(448)), Nat::pow2(224).add(&one));
    let minus_one = p.sub(&one);
    assert_eq!(field.mul(&minus_one, &minus_one), one);
    assert_eq!(field.pow(&Nat::from_u64(2), &minus_one), one);
    assert_eq!(field.reduce(&p), Nat::ZERO);
    assert_eq!(field.reduce(&p.add(&p).sub(&one)), minus_one);

    // (2^64 - 1)² = 2^128 - 2^65 + 1.
    let word = Nat::from_u64(u64::MAX);
    assert_eq!(
        word.mul(&word),
        Nat::pow2(128).sub(&Nat::pow2(65)).add(&one)
    );

    // The fast reduction against long division, for p and for a modulus
    // with nothing special about it.
    let mut rng = Rng(0xa11);
    let plain = Modulus::new(Nat::from_le_bytes(&rng.bytes::<39>()).add(&Nat::pow2(311)));
    for round in 0..600 {
        let mut bytes = rng.bytes::<128>();
        let length = 1 + (round * 5) % 128;
        bytes[length..].fill(0);
        if round % 7 == 0 {
            bytes[..length].fill(0xff);
        }
        let x = Nat::from_le_bytes(&bytes);
        assert_eq!(field.reduce(&x), field.reduce_slowly(&x));
        assert_eq!(plain.reduce(&x), plain.reduce_slowly(&x));

        // x = q·m + r with r < m: adding a multiple of m changes nothing.
        let shifted = x.add(&p.mul_u64(rng.next_u64()));
        assert_eq!(field.reduce(&shifted), field.reduce(&x));
    }
}

#[test]
fn operands_have_the_limbs_they_were_built_for() {
    let mut rng = Rng(0xa12);

    for top in [LIMB_MAX, TIGHT_BOUND - 1, LOOSE_MAX, u64::MAX] {
        for mask in 0..256 {
            let limbs = vertex(mask, top);
            assert_eq!(limbs_of(&element(&limbs)), limbs);
        }
        for _ in 0..200 {
            let x = extreme_operand(&mut rng, top);
            assert_eq!(limbs_of(&x.element), x.limbs);
        }
    }

    // Reading bytes gives the seven-byte groups, with nothing reduced.
    assert_eq!(
        limbs_of(&FieldElement::from_bytes(&[0xff; 56])),
        [LIMB_MAX; 8]
    );
    assert_eq!(limbs_of(&FieldElement::ZERO), [0u64; 8]);
    assert_eq!(limbs_of(&FieldElement::ONE), [1, 0, 0, 0, 0, 0, 0, 0]);
    let minus_one = field_prime().sub(&Nat::from_u64(1));
    assert_eq!(
        Nat::from_limbs56(&limbs_of(&FieldElement::MINUS_ONE)),
        minus_one
    );
}

// ------------------------------------------------------------------------
// Every vertex of the loose box
// ------------------------------------------------------------------------

#[test]
fn mul_at_every_vertex_of_the_loose_box() {
    let field = Modulus::new(field_prime());
    let corners = vertices(LOOSE_MAX);

    for a in &corners {
        for b in &corners {
            let product = &a.element * &b.element;
            assert_eq!(
                product.to_bytes(),
                canonical_bytes(&field, &a.value.mul(&b.value)),
                "{:x?} * {:x?}",
                a.limbs,
                b.limbs
            );
            assert_tight(&product, "product");
        }
    }
}

#[test]
fn square_at_every_vertex_of_the_loose_box() {
    let field = Modulus::new(field_prime());

    for a in &vertices(LOOSE_MAX) {
        let expected = field.mul(&a.value, &a.value);

        let square = a.element.square();
        assert_eq!(value_of(&square), expected, "{:x?} squared", a.limbs);
        assert_tight(&square, "square");

        // Twice the square, with limbs that are twice those of a tight value.
        let square2 = a.element.square2();
        assert_eq!(value_of(&square2), field.add(&expected, &expected));
        assert_limbs_below(&square2, 2 * TIGHT_BOUND, "square2");

        // x^(2^k) for k = 1, 2, 3, 4.
        let mut power = expected;
        assert_eq!(value_of(&a.element.pow2k(1)), power);
        for k in 2..=4 {
            power = field.mul(&power, &power);
            let result = a.element.pow2k(k);
            assert_eq!(value_of(&result), power, "{:x?} to the 2^{}", a.limbs, k);
            assert_tight(&result, "pow2k");
        }
    }
}

#[test]
fn sub_and_neg_at_every_vertex_of_the_loose_box() {
    let field = Modulus::new(field_prime());
    let corners = vertices(LOOSE_MAX);

    for a in &corners {
        let negation = -&a.element;
        assert_eq!(value_of(&negation), field.neg(&a.value), "-{:x?}", a.limbs);
        assert_tight(&negation, "negation");

        let mut negated = a.element;
        negated.negate();
        assert_eq!(limbs_of(&negated), limbs_of(&negation));

        for b in &corners {
            let difference = &a.element - &b.element;
            assert_eq!(
                value_of(&difference),
                field.sub(&a.value, &b.value),
                "{:x?} - {:x?}",
                a.limbs,
                b.limbs
            );
            assert_tight(&difference, "difference");
        }
    }
}

#[test]
fn mul_small_at_every_vertex_of_the_loose_box() {
    let field = Modulus::new(field_prime());
    let mut rng = Rng(0xa13);

    for a in &vertices(LOOSE_MAX) {
        let constants = [0u32, 1, 2, 39081, 78164, 156328, u32::MAX - 1, u32::MAX];
        for c in constants.into_iter().chain([rng.next_u64() as u32]) {
            let product = a.element.mul_small(c);
            assert_eq!(
                value_of(&product),
                field.reduce(&a.value.mul_u64(u64::from(c))),
                "{:x?} * {}",
                a.limbs,
                c
            );
            assert_tight(&product, "small multiple");
        }
    }
}

// ------------------------------------------------------------------------
// Encoding of every kind of limbs
// ------------------------------------------------------------------------

/// Checks the canonical encoding of an operand and what is read off it.
fn check_encoding(field: &Modulus, x: &Operand) {
    let expected = field.reduce(&x.value);
    assert_eq!(
        x.element.to_bytes(),
        expected.to_le_bytes::<56>(),
        "{:x?}",
        x.limbs
    );
    assert_eq!(
        bool::from(x.element.is_negative()),
        expected.is_odd(),
        "sign of {:x?}",
        x.limbs
    );
    assert_eq!(
        bool::from(x.element.is_zero()),
        expected.is_zero(),
        "zero test of {:x?}",
        x.limbs
    );
}

#[test]
fn to_bytes_is_canonical_for_any_limbs() {
    let field = Modulus::new(field_prime());
    let mut rng = Rng(0xa14);

    // Vertices of the box of all limbs, and of the boxes of the two bounds.
    for top in [u64::MAX, LOOSE_MAX, TIGHT_BOUND - 1, LIMB_MAX] {
        for x in &vertices(top) {
            check_encoding(&field, x);
        }
        for _ in 0..3000 {
            check_encoding(&field, &extreme_operand(&mut rng, top));
        }
    }
}

#[test]
fn to_bytes_on_both_sides_of_every_multiple_of_p() {
    let field = Modulus::new(field_prime());
    let p = field_prime();

    // k·p + e for every k that limbs can hold: the values on either side of
    // each point where the number of multiples of p to take away changes.
    for k in 0..=255u64 {
        for e in -3i64..=3 {
            if k == 0 && e < 0 {
                continue;
            }
            let x = operand(near_multiple_of_p(k, e));
            check_encoding(&field, &x);

            // e if e >= 0, and p + e if not.
            let expected = if e >= 0 {
                Nat::from_u64(e as u64)
            } else {
                p.sub(&Nat::from_u64(e.unsigned_abs()))
            };
            assert_eq!(value_of(&x.element), expected, "{} p + {}", k, e);
        }
    }

    // The integers from p to 2^448 - 1, which bytes can hold and which are
    // read without being reduced: p + e encodes as e.
    let mut p_bytes = [0xffu8; 56];
    p_bytes[28] = 0xfe;
    assert_eq!(FieldElement::from_bytes(&p_bytes).to_bytes(), [0u8; 56]);
    let top = FieldElement::from_bytes(&[0xff; 56]);
    assert_eq!(value_of(&top), Nat::pow2(224));
    let mut rng = Rng(0xa15);
    for _ in 0..2000 {
        // p + e with e < 2^224 + 1 is below 2^448.
        let mut e_bytes = [0u8; 56];
        e_bytes[..28].copy_from_slice(&rng.bytes::<28>());
        let e = Nat::from_le_bytes(&e_bytes);
        let bytes: [u8; 56] = p.add(&e).to_le_bytes();
        let x = FieldElement::from_bytes(&bytes);
        assert_eq!(x.to_bytes(), e_bytes);
        assert_ne!(x.to_bytes(), bytes);
    }
}

#[test]
fn equality_sees_through_the_representation() {
    let mut rng = Rng(0xa16);

    for round in 0..2000u64 {
        let x = extreme_operand(&mut rng, LIMB_MAX);
        // The same value with k multiples of p left in the limbs.
        let k = 1 + rng.below(255);
        let mut shifted: [u64; 8] = array::from_fn(|i| x.limbs[i] + k * P_LIMBS[i]);
        assert!(x.element == element(&shifted), "{:x?} + {} p", x.limbs, k);

        // And another value: one bit of one limb flipped.  A change of
        // less than 2^448 that is not zero is not a multiple of p.
        shifted[(round % 8) as usize] ^= 1 << rng.below(56);
        assert!(x.element != element(&shifted), "{:x?} + {} p", x.limbs, k);
    }
}

// ------------------------------------------------------------------------
// Loose operands that are not vertices
// ------------------------------------------------------------------------

#[test]
fn arithmetic_on_loose_operands_with_extreme_limbs() {
    let field = Modulus::new(field_prime());
    let mut rng = Rng(0xa17);

    for _ in 0..20000 {
        let a = extreme_operand(&mut rng, LOOSE_MAX);
        let b = extreme_operand(&mut rng, LOOSE_MAX);
        let what = format!("{:x?} and {:x?}", a.limbs, b.limbs);

        let product = &a.element * &b.element;
        assert_eq!(
            value_of(&product),
            field.mul(&a.value, &b.value),
            "{}",
            what
        );
        assert_tight(&product, "product");

        let square = a.element.square();
        assert_eq!(value_of(&square), field.mul(&a.value, &a.value), "{}", what);
        assert_tight(&square, "square");

        let difference = &a.element - &b.element;
        assert_eq!(
            value_of(&difference),
            field.sub(&a.value, &b.value),
            "{}",
            what
        );
        assert_tight(&difference, "difference");

        let negation = -&b.element;
        assert_eq!(value_of(&negation), field.neg(&b.value), "{}", what);
        assert_tight(&negation, "negation");

        let c = rng.next_u64() as u32;
        let scaled = b.element.mul_small(c);
        assert_eq!(
            value_of(&scaled),
            field.reduce(&b.value.mul_u64(u64::from(c))),
            "{} times {}",
            what,
            c
        );
        assert_tight(&scaled, "small multiple");

        // Addition adds the limbs and carries nothing.
        let sum = &a.element + &b.element;
        let limb_sums: [u64; 8] = array::from_fn(|i| a.limbs[i] + b.limbs[i]);
        assert_eq!(limbs_of(&sum), limb_sums);
        assert_eq!(value_of(&sum), field.add(&a.value, &b.value), "{}", what);
    }
}

// ------------------------------------------------------------------------
// The routines built on the exponentiation
// ------------------------------------------------------------------------

/// Loose operands for the inversion and the square root: vertices, zero in
/// several representations, the units, and extreme limbs.
fn loose_operands_with_zeros(rng: &mut Rng, count: usize) -> Vec<Operand> {
    let mut operands: Vec<Operand> = [0usize, 1, 16, 128, 0x0f, 0xf0, 0x55, 0xaa, 0xff]
        .into_iter()
        .map(|mask| operand(vertex(mask, LOOSE_MAX)))
        .collect();
    // k·p for the k that leave the limbs loose, and the values next to them.
    for k in [1u64, 2, 3, 8, 15, 16] {
        for e in [0i64, 1, -1] {
            operands.push(operand(near_multiple_of_p(k, e)));
        }
    }
    operands.push(operand([1, 0, 0, 0, 0, 0, 0, 0]));
    operands.push(operand([2, 0, 0, 0, 0, 0, 0, 0]));
    while operands.len() < count {
        operands.push(extreme_operand(rng, LOOSE_MAX));
    }
    operands
}

#[test]
fn invert_of_loose_operands() {
    let field = Modulus::new(field_prime());
    let one = Nat::from_u64(1);
    let mut rng = Rng(0xa18);

    let mut zeros = 0;
    for x in &loose_operands_with_zeros(&mut rng, 300) {
        let inverse = x.element.invert();
        assert_tight(&inverse, "inverse");

        if field.reduce(&x.value).is_zero() {
            zeros += 1;
            assert_eq!(value_of(&inverse), Nat::ZERO, "{:x?}", x.limbs);
        } else {
            // The inverse is the one value whose product with x is 1.
            assert_eq!(
                field.mul(&x.value, &value_of(&inverse)),
                one,
                "{:x?}",
                x.limbs
            );
        }
    }
    assert!(zeros >= 7);
}

#[test]
#[cfg(feature = "alloc")]
fn batch_invert_of_loose_operands() {
    let field = Modulus::new(field_prime());
    let one = Nat::from_u64(1);
    let mut rng = Rng(0xa19);
    let operands = loose_operands_with_zeros(&mut rng, 120);

    for length in [0usize, 1, 2, 7, 40, 120] {
        let mut batch: Vec<FieldElement> = operands[..length].iter().map(|x| x.element).collect();
        FieldElement::batch_invert(&mut batch);

        for (x, inverse) in operands.iter().zip(&batch) {
            if field.reduce(&x.value).is_zero() {
                // Zeros are left as they are.
                assert_eq!(value_of(inverse), Nat::ZERO, "{:x?}", x.limbs);
            } else {
                assert_eq!(
                    field.mul(&x.value, &value_of(inverse)),
                    one,
                    "{:x?}",
                    x.limbs
                );
            }
        }
    }
}

#[test]
fn sqrt_ratio_of_loose_operands() {
    let field = Modulus::new(field_prime());
    let mut rng = Rng(0xa1a);
    let operands = loose_operands_with_zeros(&mut rng, 60);

    // (was_square, u = 0, v = 0) tallies, to see that every case occurred.
    let (mut squares, mut non_squares, mut zero_u, mut zero_v) = (0, 0, 0, 0);

    for (i, u) in operands.iter().enumerate() {
        for v in operands.iter().skip(i % 3).step_by(3) {
            let (was_square, root) = FieldElement::sqrt_ratio(&u.element, &v.element);
            let was_square = bool::from(was_square);
            let what = format!("u = {:x?}, v = {:x?}", u.limbs, v.limbs);

            assert_tight(&root, "root");
            let r = value_of(&root);
            // The root returned is the one that is not negative.
            assert!(!r.is_odd(), "{}", what);

            let u_value = field.reduce(&u.value);
            let v_value = field.reduce(&v.value);
            // v·r², which is u for a root of u/v and -u for a root of -u/v.
            let check = field.mul(&v_value, &field.mul(&r, &r));

            if u_value.is_zero() {
                zero_u += 1;
                assert!(was_square && r.is_zero(), "{}", what);
            } else if v_value.is_zero() {
                zero_v += 1;
                assert!(!was_square && r.is_zero(), "{}", what);
            } else if was_square {
                squares += 1;
                assert_eq!(check, u_value, "{}", what);
            } else {
                // -1 is not a square, so exactly one of u/v and -u/v has a
                // root: this branch is right only if the other check fails.
                non_squares += 1;
                assert_eq!(check, field.neg(&u_value), "{}", what);
            }
        }
    }
    assert!(squares > 100 && non_squares > 100 && zero_u > 50 && zero_v > 50);

    // invsqrt is the same function with u = 1.
    for x in &operands {
        let (was_square, root) = x.element.invsqrt();
        let (expected_flag, expected_root) =
            FieldElement::sqrt_ratio(&FieldElement::ONE, &x.element);
        assert_eq!(bool::from(was_square), bool::from(expected_flag));
        assert_eq!(value_of(&root), value_of(&expected_root));
    }
}
