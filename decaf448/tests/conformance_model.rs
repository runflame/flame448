//! The public API against `tests/vectors/conformance_rfc9496_model.txt`.
//!
//! The expected values in that file come from `tests/conformance_rfc9496_model.py`,
//! a model of RFC 9496, section 5, written from the text of the RFC alone.  It
//! works on edwards448 as the RFC does, shares nothing with the reference model
//! in `tools/`, and knows nothing of the curve the crate computes on.  The cases
//! lean on what random inputs seldom reach: the smallest and the largest values
//! of s, with the aliases p + s and p − s of those that decode, scalars at both
//! ends of their range, and inputs of the element derivation function whose two
//! halves have the same image or opposite images.
//!
//! The aliases p + s matter more than their number suggests.  The non-canonical
//! strings of the RFC's Appendix B.2 all have an odd residue, so a decoder that
//! reads the sign after reducing rejects them whether or not it checks that the
//! string is canonical; p + s for an encoding s is rejected by that check alone.
//!
//! Every operand is also used in its other internal representation.  Decoding
//! 56 zero bytes gives the identity as the point of order two, and adding that
//! to an element changes the point that represents it, never the element.

mod common;

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::traits::{Identity, IsIdentity};
use decaf448::{CompressedDecaf, DecafPoint, Scalar};

const VECTORS: &str = include_str!("vectors/conformance_rfc9496_model.txt");

/// The cases with the given tag, after checking that there are `count` of them.
fn cases_tagged(tag: &str, count: usize) -> Vec<common::Case<'static>> {
    let cases: Vec<_> = common::cases(VECTORS)
        .filter(|case| case.tag(0) == tag)
        .collect();
    assert_eq!(cases.len(), count, "unexpected number of {} cases", tag);
    cases
}

/// The group element whose encoding is the field at `index`.
fn element(case: &common::Case<'_>, index: usize) -> DecafPoint {
    match CompressedDecaf(case.bytes(index)).decompress() {
        Some(point) => point,
        None => panic!("line {}: field {} does not decode", case.line(), index),
    }
}

/// The same element as `point`, held as the other of its two curve points.
fn other_representative(point: &DecafPoint) -> DecafPoint {
    let identity_as_the_point_of_order_two = CompressedDecaf([0u8; 56])
        .decompress()
        .expect("zeros are the encoding of the identity");
    point + identity_as_the_point_of_order_two
}

/// The element whose encoding is the field at `index`, in both representations.
fn representatives(case: &common::Case<'_>, index: usize) -> [DecafPoint; 2] {
    let point = element(case, index);
    [point, other_representative(&point)]
}

/// The scalar whose canonical encoding is the field at `index`.
fn scalar(case: &common::Case<'_>, index: usize) -> Scalar {
    match Option::<Scalar>::from(Scalar::from_canonical_bytes(case.bytes(index))) {
        Some(scalar) => scalar,
        None => panic!(
            "line {}: field {} is not a canonical scalar",
            case.line(),
            index
        ),
    }
}

/// Asserts that `point` is the element whose encoding is the field at `index`.
#[track_caller]
fn assert_is(point: &DecafPoint, case: &common::Case<'_>, index: usize) {
    let expected = CompressedDecaf(case.bytes(index));
    assert_eq!(point.compress(), expected, "line {}", case.line());
    assert_eq!(*point, element(case, index), "line {}", case.line());
}

// ------------------------------------------------------------------------
// Decode and Encode
// ------------------------------------------------------------------------

#[test]
fn every_tag_is_known() {
    let known = [
        "valid",
        "invalid",
        "add",
        "sub",
        "neg",
        "double",
        "mul",
        "basemul",
        "uniform",
        "sum",
        "double_base",
    ];
    let mut total = 0;
    for case in common::cases(VECTORS) {
        assert!(known.contains(&case.tag(0)), "line {}", case.line());
        total += 1;
    }
    assert_eq!(total, 1000);
}

#[test]
fn encodings_decode_and_round_trip() {
    for case in cases_tagged("valid", 205) {
        case.expect_fields(2);
        let bytes: [u8; 56] = case.bytes(1);
        let compressed = CompressedDecaf(bytes);

        let point = match compressed.decompress() {
            Some(point) => point,
            None => panic!("line {}: an encoding is rejected", case.line()),
        };
        assert_eq!(point.compress(), compressed, "line {}", case.line());
        assert_eq!(
            other_representative(&point).compress(),
            compressed,
            "line {}",
            case.line()
        );
        assert_eq!(
            point.is_identity(),
            bytes == [0u8; 56],
            "line {}",
            case.line()
        );

        let from_slice = CompressedDecaf::from_slice(&bytes).expect("56 bytes");
        assert_eq!(from_slice.decompress(), Some(point));

        #[cfg(feature = "serde")]
        {
            let decoded: DecafPoint = bincode::deserialize(&bytes).expect("an encoding");
            assert_eq!(decoded, point, "line {}", case.line());
            assert_eq!(bincode::serialize(&point).expect("bytes"), bytes.to_vec());
        }
    }
}

#[test]
fn everything_else_is_rejected() {
    for case in cases_tagged("invalid", 370) {
        case.expect_fields(2);
        let bytes: [u8; 56] = case.bytes(1);

        assert!(
            CompressedDecaf(bytes).decompress().is_none(),
            "line {}: decoded what is not an encoding",
            case.line()
        );

        #[cfg(feature = "serde")]
        assert!(
            bincode::deserialize::<DecafPoint>(&bytes).is_err(),
            "line {}: deserialized what is not an encoding",
            case.line()
        );
    }
}

// ------------------------------------------------------------------------
// Addition, subtraction, negation, doubling
// ------------------------------------------------------------------------

#[test]
fn sums() {
    for case in cases_tagged("add", 32) {
        case.expect_fields(4);
        for a in representatives(&case, 1) {
            for b in representatives(&case, 2) {
                assert_is(&(a + b), &case, 3);
                assert_is(&(b + a), &case, 3);

                let mut assigned = a;
                assigned += b;
                assert_is(&assigned, &case, 3);

                assert_is(&[a, b].iter().sum::<DecafPoint>(), &case, 3);
                assert_is(&(a - (-b)), &case, 3);
            }
        }
    }
}

#[test]
fn differences() {
    for case in cases_tagged("sub", 32) {
        case.expect_fields(4);
        for a in representatives(&case, 1) {
            for b in representatives(&case, 2) {
                assert_is(&(a - b), &case, 3);
                assert_is(&(-(b - a)), &case, 3);

                let mut assigned = a;
                assigned -= b;
                assert_is(&assigned, &case, 3);

                assert_is(&(a + (-b)), &case, 3);
            }
        }
    }
}

#[test]
fn negations() {
    for case in cases_tagged("neg", 32) {
        case.expect_fields(3);
        for a in representatives(&case, 1) {
            assert_is(&(-a), &case, 2);
            assert_is(&(-&a), &case, 2);
            assert_is(&(DecafPoint::identity() - a), &case, 2);
            assert_is(&(a * -Scalar::ONE), &case, 2);
        }
    }
}

#[test]
fn doubles() {
    for case in cases_tagged("double", 32) {
        case.expect_fields(3);
        let [a, other] = representatives(&case, 1);
        assert_is(&(a + a), &case, 2);
        assert_is(&(other + other), &case, 2);
        // The sum of the two representatives is the double moved by the
        // point of order two.
        assert_is(&(a + other), &case, 2);
        assert_is(&(a * Scalar::from(2u8)), &case, 2);
        assert_is(&(other * Scalar::from(2u8)), &case, 2);
    }
}

// ------------------------------------------------------------------------
// Multiplication by scalars
// ------------------------------------------------------------------------

#[test]
fn scalar_multiples() {
    for case in cases_tagged("mul", 53) {
        case.expect_fields(4);
        let k = scalar(&case, 1);
        for a in representatives(&case, 2) {
            assert_is(&(a * k), &case, 3);
            assert_is(&(k * a), &case, 3);

            let mut assigned = a;
            assigned *= k;
            assert_is(&assigned, &case, 3);

            assert_is(
                &DecafPoint::vartime_double_scalar_mul_basepoint(&k, &a, &Scalar::ZERO),
                &case,
                3,
            );

            #[cfg(feature = "alloc")]
            {
                use decaf448::traits::{MultiscalarMul, VartimeMultiscalarMul};

                assert_is(&DecafPoint::multiscalar_mul([k], [a]), &case, 3);
                assert_is(&DecafPoint::vartime_multiscalar_mul([k], [a]), &case, 3);
            }

            #[cfg(feature = "precomputed-tables")]
            {
                use decaf448::decaf::DecafBasepointTable;
                use decaf448::traits::BasepointTable;

                // A table costs fifty multiplications to make: a few cases suffice.
                if case.line() % 8 == 0 {
                    let table = DecafBasepointTable::create(&a);
                    assert_is(&(&table * &k), &case, 3);
                    assert_is(&table.mul_base(&k), &case, 3);
                    assert_is(&table.basepoint(), &case, 2);
                }
            }
        }
    }
}

#[test]
fn multiples_of_the_generator() {
    let generator_decoded = decaf448::constants::DECAF_BASEPOINT_COMPRESSED
        .decompress()
        .expect("the generator decodes");

    for case in cases_tagged("basemul", 62) {
        case.expect_fields(3);
        let k = scalar(&case, 1);

        assert_is(&DecafPoint::mul_base(&k), &case, 2);
        assert_is(&(DECAF_BASEPOINT_POINT * k), &case, 2);
        assert_is(&(k * generator_decoded), &case, 2);
        assert_is(
            &DecafPoint::vartime_double_scalar_mul_basepoint(
                &Scalar::ZERO,
                &DecafPoint::identity(),
                &k,
            ),
            &case,
            2,
        );
        // k·G = (k − 1)·G + 1·G, with the generator as the variable point.
        assert_is(
            &DecafPoint::vartime_double_scalar_mul_basepoint(
                &Scalar::ONE,
                &generator_decoded,
                &(k - Scalar::ONE),
            ),
            &case,
            2,
        );

        #[cfg(feature = "precomputed-tables")]
        {
            use decaf448::constants::DECAF_BASEPOINT_TABLE;

            assert_is(&(DECAF_BASEPOINT_TABLE * &k), &case, 2);
            assert_is(&(&k * DECAF_BASEPOINT_TABLE), &case, 2);
        }
    }
}

// ------------------------------------------------------------------------
// Element derivation
// ------------------------------------------------------------------------

#[test]
fn derived_elements() {
    for case in cases_tagged("uniform", 146) {
        case.expect_fields(3);
        let input: [u8; 112] = case.bytes(1);
        assert_is(&DecafPoint::from_uniform_bytes(&input), &case, 2);

        // The function is symmetric in its halves.
        let mut swapped = [0u8; 112];
        swapped[..56].copy_from_slice(&input[56..]);
        swapped[56..].copy_from_slice(&input[..56]);
        assert_is(&DecafPoint::from_uniform_bytes(&swapped), &case, 2);
    }
}

// ------------------------------------------------------------------------
// Sums of products
// ------------------------------------------------------------------------

#[test]
#[cfg(feature = "alloc")]
fn sums_of_products() {
    use decaf448::decaf::VartimeDecafPrecomputation;
    use decaf448::traits::{
        MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
    };

    for case in cases_tagged("sum", 16) {
        assert!(
            case.len() >= 4 && case.len() % 2 == 0,
            "line {}",
            case.line()
        );
        let n = (case.len() - 2) / 2;

        let scalars: Vec<Scalar> = (0..n).map(|i| scalar(&case, 2 + 2 * i)).collect();
        let points: Vec<DecafPoint> = (0..n)
            .map(|i| {
                let [point, other] = representatives(&case, 3 + 2 * i);
                if i % 2 == 0 {
                    point
                } else {
                    other
                }
            })
            .collect();

        assert_is(&DecafPoint::multiscalar_mul(&scalars, &points), &case, 1);
        assert_is(
            &DecafPoint::vartime_multiscalar_mul(&scalars, &points),
            &case,
            1,
        );
        let optional =
            DecafPoint::optional_multiscalar_mul(&scalars, points.iter().map(|point| Some(*point)));
        assert_is(&optional.expect("every point is there"), &case, 1);

        for split in 0..=n {
            let precomputation = VartimeDecafPrecomputation::new(&points[..split]);
            let mixed = precomputation.vartime_mixed_multiscalar_mul(
                &scalars[..split],
                &scalars[split..],
                &points[split..],
            );
            assert_is(&mixed, &case, 1);
        }

        let plain: DecafPoint = scalars
            .iter()
            .zip(points.iter())
            .map(|(k, point)| k * point)
            .sum();
        assert_is(&plain, &case, 1);
    }
}

#[test]
fn double_base_products() {
    for case in cases_tagged("double_base", 20) {
        case.expect_fields(5);
        let a = scalar(&case, 1);
        let b = scalar(&case, 3);
        for point in representatives(&case, 2) {
            assert_is(
                &DecafPoint::vartime_double_scalar_mul_basepoint(&a, &point, &b),
                &case,
                4,
            );
            assert_is(&(a * point + DecafPoint::mul_base(&b)), &case, 4);
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn batch_double_encodings_match_edwards448_model() {
    let mut points = Vec::new();
    let mut expected = Vec::new();
    for case in cases_tagged("double", 32) {
        for point in representatives(&case, 1) {
            points.push(point);
            expected.push(CompressedDecaf(case.bytes(2)));
        }
    }
    for n in [0, 1, points.len()] {
        assert_eq!(
            DecafPoint::double_and_compress_batch(&points[..n]),
            expected[..n]
        );
    }
}
