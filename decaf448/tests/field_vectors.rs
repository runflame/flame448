//! Field arithmetic against the vectors in `tests/vectors/field_*.txt`.
//!
//! The vectors are written by `tools/gen_vectors.py`, which computes every
//! expected value with Python's integers.  Each test checks every case of
//! its file, and insists on the number of cases, so that an empty or
//! truncated file cannot pass.
//!
//! Field elements are not part of the public API of the crate.  The tests
//! reach them through `decaf448::__internals`, a hidden module that exists
//! for this purpose.  It is compiled under the feature `__internals` only,
//! which the dev-dependency of the crate on itself turns on for its tests.
//!
//! Every operation is checked twice: on operands read straight from the
//! file, whose limbs are below 2^56, and on the same values with multiples
//! of p left in their limbs, the way the results of additions reach an
//! operation inside the crate.

mod common;

use decaf448::__internals::FieldElement;

use subtle::ConditionallyNegatable;

/// The cases of a file, after checking that there are `count` of them with `fields` fields each.
fn load(text: &str, fields: usize, count: usize) -> Vec<common::Case<'_>> {
    let cases: Vec<_> = common::cases(text).collect();
    assert_eq!(cases.len(), count, "unexpected number of cases");
    for case in &cases {
        case.expect_fields(fields);
    }
    cases
}

/// A field element from a field holding its canonical encoding.
fn canonical(case: &common::Case<'_>, index: usize) -> FieldElement {
    let bytes: [u8; 56] = case.bytes(index);
    let element = FieldElement::from_bytes(&bytes);
    assert_eq!(
        element.to_bytes(),
        bytes,
        "line {}: field {} is not a canonical field element",
        case.line(),
        index
    );
    element
}

/// A field holding `true` or `false`.
fn flag(case: &common::Case<'_>, index: usize) -> bool {
    match case.tag(index) {
        "true" => true,
        "false" => false,
        other => panic!("line {}: {} is not true or false", case.line(), other),
    }
}

/// The prime p as an element: zero, in limbs that are far from zero.
fn p() -> FieldElement {
    let mut bytes = [0xffu8; 56];
    bytes[28] = 0xfe;
    FieldElement::from_bytes(&bytes)
}

/// The same value as `x` with 3p added limb by limb and not carried.
fn unreduced(x: &FieldElement) -> FieldElement {
    let p = p();
    &(&(x + &p) + &p) + &p
}

#[test]
fn from_bytes() {
    for case in load(include_str!("vectors/field_from_bytes.txt"), 2, 230) {
        let bytes: [u8; 56] = case.bytes(0);
        let expected: [u8; 56] = case.bytes(1);
        let element = FieldElement::from_bytes(&bytes);

        assert_eq!(element.to_bytes(), expected, "line {}", case.line());
        assert_eq!(element, canonical(&case, 1), "line {}", case.line());
        assert_eq!(
            unreduced(&element).to_bytes(),
            expected,
            "line {}",
            case.line()
        );

        // The canonical encoding is a fixed point.
        assert_eq!(
            FieldElement::from_bytes(&expected).to_bytes(),
            expected,
            "line {}",
            case.line()
        );
    }
}

#[test]
fn is_negative() {
    for case in load(include_str!("vectors/field_is_negative.txt"), 2, 240) {
        let element = FieldElement::from_bytes(&case.bytes(0));
        let expected = flag(&case, 1);

        assert_eq!(
            bool::from(element.is_negative()),
            expected,
            "line {}",
            case.line()
        );
        assert_eq!(
            bool::from(unreduced(&element).is_negative()),
            expected,
            "line {}",
            case.line()
        );

        // Zero apart, an element and its negation have opposite signs.
        let negation = -&element;
        if !bool::from(element.is_zero()) {
            assert_eq!(
                bool::from(negation.is_negative()),
                !expected,
                "line {}",
                case.line()
            );
        }

        // Negating a negative element is how the non-negative one of a pair is chosen.
        let mut absolute = element;
        absolute.conditional_negate(element.is_negative());
        assert!(!bool::from(absolute.is_negative()), "line {}", case.line());
    }
}

#[test]
fn add() {
    for case in load(include_str!("vectors/field_add.txt"), 3, 260) {
        let (a, b) = (canonical(&case, 0), canonical(&case, 1));
        let sum = canonical(&case, 2);

        assert_eq!(
            (&a + &b).to_bytes(),
            case.bytes::<56>(2),
            "line {}",
            case.line()
        );
        assert_eq!(&b + &a, sum, "line {}", case.line());
        assert_eq!(&unreduced(&a) + &unreduced(&b), sum, "line {}", case.line());

        let mut acc = a;
        acc += &b;
        assert_eq!(acc, sum, "line {}", case.line());
    }
}

#[test]
fn sub() {
    for case in load(include_str!("vectors/field_sub.txt"), 3, 260) {
        let (a, b) = (canonical(&case, 0), canonical(&case, 1));
        let difference = canonical(&case, 2);

        assert_eq!(
            (&a - &b).to_bytes(),
            case.bytes::<56>(2),
            "line {}",
            case.line()
        );
        assert_eq!(-&(&b - &a), difference, "line {}", case.line());
        assert_eq!(&a + &(-&b), difference, "line {}", case.line());
        assert_eq!(
            &unreduced(&a) - &unreduced(&b),
            difference,
            "line {}",
            case.line()
        );

        let mut acc = a;
        acc -= &b;
        assert_eq!(acc, difference, "line {}", case.line());
    }
}

#[test]
fn mul() {
    for case in load(include_str!("vectors/field_mul.txt"), 3, 260) {
        let (a, b) = (canonical(&case, 0), canonical(&case, 1));
        let product = canonical(&case, 2);

        assert_eq!(
            (&a * &b).to_bytes(),
            case.bytes::<56>(2),
            "line {}",
            case.line()
        );
        assert_eq!(&b * &a, product, "line {}", case.line());
        assert_eq!(
            &unreduced(&a) * &unreduced(&b),
            product,
            "line {}",
            case.line()
        );

        let mut acc = a;
        acc *= &b;
        assert_eq!(acc, product, "line {}", case.line());
    }
}

#[test]
fn neg() {
    for case in load(include_str!("vectors/field_neg.txt"), 2, 240) {
        let a = canonical(&case, 0);
        let negation = canonical(&case, 1);

        assert_eq!(
            (-&a).to_bytes(),
            case.bytes::<56>(1),
            "line {}",
            case.line()
        );
        assert_eq!(-&unreduced(&a), negation, "line {}", case.line());
        assert_eq!(-&negation, a, "line {}", case.line());
        assert!(
            bool::from((&a + &negation).is_zero()),
            "line {}",
            case.line()
        );

        let mut acc = a;
        acc.negate();
        assert_eq!(acc, negation, "line {}", case.line());
    }
}

#[test]
fn square() {
    for case in load(include_str!("vectors/field_square.txt"), 2, 240) {
        let a = canonical(&case, 0);
        let square = canonical(&case, 1);

        assert_eq!(
            a.square().to_bytes(),
            case.bytes::<56>(1),
            "line {}",
            case.line()
        );
        assert_eq!(unreduced(&a).square(), square, "line {}", case.line());
        assert_eq!(&a * &a, square, "line {}", case.line());
        assert_eq!(a.pow2k(1), square, "line {}", case.line());
        assert_eq!(a.square2(), &square + &square, "line {}", case.line());
        assert_eq!((-&a).square(), square, "line {}", case.line());
    }
}

#[test]
fn invert() {
    for case in load(include_str!("vectors/field_invert.txt"), 2, 240) {
        let a = canonical(&case, 0);
        let inverse = canonical(&case, 1);

        assert_eq!(
            a.invert().to_bytes(),
            case.bytes::<56>(1),
            "line {}",
            case.line()
        );
        assert_eq!(unreduced(&a).invert(), inverse, "line {}", case.line());
        assert_eq!(inverse.invert(), a, "line {}", case.line());

        // Zero is its own "inverse"; for everything else the product is one.
        if bool::from(a.is_zero()) {
            assert!(bool::from(inverse.is_zero()), "line {}", case.line());
        } else {
            assert_eq!(&a * &inverse, FieldElement::ONE, "line {}", case.line());
        }
    }
}

#[test]
#[cfg(feature = "alloc")]
fn batch_invert() {
    let cases = load(include_str!("vectors/field_invert.txt"), 2, 240);

    // The whole file in one batch, zeros included; again with unreduced limbs; and again
    // back to front, so that the zeros are met at either end of both passes.
    let mut batch: Vec<FieldElement> = cases.iter().map(|case| canonical(case, 0)).collect();
    FieldElement::batch_invert(&mut batch);
    let mut loose: Vec<FieldElement> = cases
        .iter()
        .map(|case| unreduced(&canonical(case, 0)))
        .collect();
    FieldElement::batch_invert(&mut loose);
    let mut reversed: Vec<FieldElement> =
        cases.iter().rev().map(|case| canonical(case, 0)).collect();
    FieldElement::batch_invert(&mut reversed);
    reversed.reverse();

    let mut zeros = 0;
    for (i, case) in cases.iter().enumerate() {
        let expected: [u8; 56] = case.bytes(1);
        assert_eq!(batch[i].to_bytes(), expected, "line {}", case.line());
        assert_eq!(loose[i].to_bytes(), expected, "line {}", case.line());
        assert_eq!(reversed[i].to_bytes(), expected, "line {}", case.line());
        zeros += usize::from(bool::from(batch[i].is_zero()));
    }
    assert!(zeros > 0, "the file should exercise the zero case");

    // No elements, and one.
    FieldElement::batch_invert(&mut []);
    let mut single = [canonical(&cases[cases.len() - 1], 0)];
    FieldElement::batch_invert(&mut single);
    assert_eq!(single[0], canonical(&cases[cases.len() - 1], 1));
}

#[test]
fn sqrt_ratio() {
    let (mut squares, mut nonsquares, mut zero_u, mut zero_v) = (0, 0, 0, 0);

    for case in load(include_str!("vectors/field_sqrt_ratio.txt"), 4, 267) {
        let (u, v) = (canonical(&case, 0), canonical(&case, 1));
        let expected_square = flag(&case, 2);
        let expected_root = canonical(&case, 3);

        let (was_square, root) = FieldElement::sqrt_ratio(&u, &v);
        assert_eq!(
            bool::from(was_square),
            expected_square,
            "line {}",
            case.line()
        );
        assert_eq!(root.to_bytes(), case.bytes::<56>(3), "line {}", case.line());
        assert!(!bool::from(root.is_negative()), "line {}", case.line());

        let (was_square, root) = FieldElement::sqrt_ratio(&unreduced(&u), &unreduced(&v));
        assert_eq!(
            bool::from(was_square),
            expected_square,
            "line {}",
            case.line()
        );
        assert_eq!(root, expected_root, "line {}", case.line());

        // The four cases of RFC 9496, section 5.2, each as its definition states it.
        let check = &v * &expected_root.square();
        match (bool::from(u.is_zero()), bool::from(v.is_zero())) {
            (true, _) => {
                assert!(expected_square, "line {}", case.line());
                assert!(bool::from(expected_root.is_zero()), "line {}", case.line());
                zero_u += 1;
            }
            (false, true) => {
                assert!(!expected_square, "line {}", case.line());
                assert!(bool::from(expected_root.is_zero()), "line {}", case.line());
                zero_v += 1;
            }
            (false, false) if expected_square => {
                assert_eq!(check, u, "line {}", case.line());
                squares += 1;
            }
            (false, false) => {
                assert_eq!(check, -&u, "line {}", case.line());
                nonsquares += 1;
            }
        }

        // With u = 1 the function is the inverse square root.
        if u == FieldElement::ONE {
            let (was_square, root) = v.invsqrt();
            assert_eq!(
                bool::from(was_square),
                expected_square,
                "line {}",
                case.line()
            );
            assert_eq!(root, expected_root, "line {}", case.line());
        }
    }

    // The file covers every case of the definition.
    assert!(squares > 50 && nonsquares > 50, "{squares} {nonsquares}");
    assert!(zero_u > 0 && zero_v > 0, "{zero_u} {zero_v}");
}
