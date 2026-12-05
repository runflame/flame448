//! Scalar arithmetic against the vectors in `tests/vectors/scalar_*.txt`.
//!
//! The vectors are written by `tools/gen_scalar_vectors.py`, which computes
//! every expected value with Python's integers.  Each test checks every case
//! of its file through the public API alone, and insists on the number of
//! cases, so that an empty or truncated file cannot pass.

// The borrowed forms of the operators are separate impls and get their own checks.
#![allow(clippy::op_ref)]

mod common;

use decaf448::Scalar;

/// The cases of a file, after checking that there are `count` of them with `fields` fields each.
fn load(text: &str, fields: usize, count: usize) -> Vec<common::Case<'_>> {
    let cases: Vec<_> = common::cases(text).collect();
    assert_eq!(cases.len(), count, "unexpected number of cases");
    for case in &cases {
        case.expect_fields(fields);
    }
    cases
}

/// A scalar from a field holding its canonical encoding.
fn canonical(case: &common::Case<'_>, index: usize) -> Scalar {
    let bytes: [u8; 56] = case.bytes(index);
    let scalar: Option<Scalar> = Scalar::from_canonical_bytes(bytes).into();
    match scalar {
        Some(scalar) => scalar,
        None => panic!(
            "line {}: field {} is not a canonical scalar",
            case.line(),
            index
        ),
    }
}

/// A scalar from a field holding any 448-bit integer.
fn operand(case: &common::Case<'_>, index: usize) -> Scalar {
    Scalar::from_bytes_mod_order(case.bytes(index))
}

#[test]
fn reduce() {
    for case in load(include_str!("vectors/scalar_reduce.txt"), 2, 200) {
        let reduced = Scalar::from_bytes_mod_order(case.bytes(0));
        assert_eq!(
            reduced.to_bytes(),
            case.bytes::<56>(1),
            "line {}",
            case.line()
        );
        assert_eq!(reduced, canonical(&case, 1), "line {}", case.line());

        // Reduction is idempotent.
        assert_eq!(
            Scalar::from_bytes_mod_order(reduced.to_bytes()),
            reduced,
            "line {}",
            case.line()
        );
    }
}

#[test]
fn reduce_wide() {
    for case in load(include_str!("vectors/scalar_reduce_wide.txt"), 2, 200) {
        let reduced = Scalar::from_bytes_mod_order_wide(&case.bytes(0));
        assert_eq!(
            reduced.to_bytes(),
            case.bytes::<56>(1),
            "line {}",
            case.line()
        );
        assert_eq!(reduced, canonical(&case, 1), "line {}", case.line());
    }
}

#[test]
fn add() {
    for case in load(include_str!("vectors/scalar_add.txt"), 3, 200) {
        let (a, b) = (operand(&case, 0), operand(&case, 1));
        let sum = canonical(&case, 2);

        assert_eq!(
            (a + b).to_bytes(),
            case.bytes::<56>(2),
            "line {}",
            case.line()
        );
        assert_eq!(&a + &b, sum, "line {}", case.line());
        assert_eq!(b + a, sum, "line {}", case.line());
        let mut acc = a;
        acc += b;
        assert_eq!(acc, sum, "line {}", case.line());
        assert_eq!([a, b].iter().sum::<Scalar>(), sum, "line {}", case.line());
    }
}

#[test]
fn sub() {
    for case in load(include_str!("vectors/scalar_sub.txt"), 3, 200) {
        let (a, b) = (operand(&case, 0), operand(&case, 1));
        let difference = canonical(&case, 2);

        assert_eq!(
            (a - b).to_bytes(),
            case.bytes::<56>(2),
            "line {}",
            case.line()
        );
        assert_eq!(&a - &b, difference, "line {}", case.line());
        assert_eq!(-(b - a), difference, "line {}", case.line());
        assert_eq!(a + (-b), difference, "line {}", case.line());
        let mut acc = a;
        acc -= b;
        assert_eq!(acc, difference, "line {}", case.line());
    }
}

#[test]
fn mul() {
    for case in load(include_str!("vectors/scalar_mul.txt"), 3, 200) {
        let (a, b) = (operand(&case, 0), operand(&case, 1));
        let product = canonical(&case, 2);

        assert_eq!(
            (a * b).to_bytes(),
            case.bytes::<56>(2),
            "line {}",
            case.line()
        );
        assert_eq!(&a * &b, product, "line {}", case.line());
        assert_eq!(b * a, product, "line {}", case.line());
        let mut acc = a;
        acc *= b;
        assert_eq!(acc, product, "line {}", case.line());
        assert_eq!(
            [a, b].iter().product::<Scalar>(),
            product,
            "line {}",
            case.line()
        );
    }
}

#[test]
fn neg() {
    for case in load(include_str!("vectors/scalar_neg.txt"), 2, 200) {
        let a = operand(&case, 0);
        let negation = canonical(&case, 1);

        assert_eq!((-a).to_bytes(), case.bytes::<56>(1), "line {}", case.line());
        assert_eq!(-&a, negation, "line {}", case.line());
        assert_eq!(Scalar::ZERO - a, negation, "line {}", case.line());
        assert_eq!(a + negation, Scalar::ZERO, "line {}", case.line());
    }
}

#[test]
fn invert() {
    for case in load(include_str!("vectors/scalar_invert.txt"), 2, 200) {
        let a = operand(&case, 0);
        let inverse = canonical(&case, 1);

        assert_eq!(
            a.invert().to_bytes(),
            case.bytes::<56>(1),
            "line {}",
            case.line()
        );
        // The inverse of zero is defined to be zero.
        let expected_product = if a == Scalar::ZERO {
            Scalar::ZERO
        } else {
            Scalar::ONE
        };
        assert_eq!(a * inverse, expected_product, "line {}", case.line());
    }
}

#[cfg(feature = "alloc")]
#[test]
fn batch_invert() {
    // The cases of `invert` in one batch, which cannot take the zeros.
    let cases = load(include_str!("vectors/scalar_invert.txt"), 2, 200);
    let mut batch: Vec<Scalar> = Vec::new();
    let mut inverses: Vec<Scalar> = Vec::new();
    for case in &cases {
        let a = operand(case, 0);
        if a != Scalar::ZERO {
            batch.push(a);
            inverses.push(canonical(case, 1));
        }
    }
    assert!(batch.len() > 190);
    let all_inverses = Scalar::batch_invert(&mut batch);
    assert_eq!(batch, inverses);
    assert_eq!(all_inverses, inverses.iter().product::<Scalar>());
}

#[test]
fn canonical_encodings() {
    let (mut accepted, mut rejected) = (0, 0);
    for case in load(include_str!("vectors/scalar_canonical.txt"), 2, 200) {
        let bytes: [u8; 56] = case.bytes(1);
        let scalar: Option<Scalar> = Scalar::from_canonical_bytes(bytes).into();
        match case.tag(0) {
            "ok" => {
                accepted += 1;
                let scalar = scalar.unwrap_or_else(|| panic!("line {}: rejected", case.line()));
                assert_eq!(scalar.to_bytes(), bytes, "line {}", case.line());
                assert_eq!(scalar.as_bytes(), &bytes, "line {}", case.line());
                assert_eq!(
                    Scalar::from_bytes_mod_order(bytes),
                    scalar,
                    "line {}",
                    case.line()
                );
            }
            "bad" => {
                rejected += 1;
                assert!(scalar.is_none(), "line {}: accepted", case.line());
                // The reduction still accepts it, and changes it.
                assert_ne!(
                    Scalar::from_bytes_mod_order(bytes).to_bytes(),
                    bytes,
                    "line {}",
                    case.line()
                );
            }
            other => panic!("line {}: unknown verdict {:?}", case.line(), other),
        }
    }
    assert!(accepted >= 50 && rejected >= 50);
}

#[cfg(feature = "serde")]
#[test]
fn canonical_encodings_through_serde() {
    for case in load(include_str!("vectors/scalar_canonical.txt"), 2, 200) {
        let bytes: [u8; 56] = case.bytes(1);
        let parsed: Result<Scalar, _> = bincode::deserialize(&bytes);
        match (case.tag(0), parsed) {
            ("ok", Ok(scalar)) => {
                assert_eq!(scalar.to_bytes(), bytes, "line {}", case.line());
                let encoded = bincode::serialize(&scalar).expect("serialization");
                assert_eq!(encoded, bytes, "line {}", case.line());
            }
            ("bad", Err(_)) => {}
            (verdict, parsed) => panic!(
                "line {}: verdict {} but deserialization gave {:?}",
                case.line(),
                verdict,
                parsed
            ),
        }
    }
}

#[cfg(feature = "digest")]
#[test]
fn hash() {
    use decaf448::digest::Update;
    use sha3::Shake256;

    for case in load(include_str!("vectors/scalar_hash.txt"), 2, 32) {
        let message = case.bytes_vec(0);
        let scalar = canonical(&case, 1);

        assert_eq!(
            Scalar::hash_from_bytes::<Shake256>(&message),
            scalar,
            "line {}",
            case.line()
        );

        // The same message in two pieces.
        let (head, tail) = message.split_at(message.len() / 2);
        let mut hasher = Shake256::default();
        hasher.update(head);
        hasher.update(tail);
        assert_eq!(Scalar::from_hash(hasher), scalar, "line {}", case.line());
    }
}
