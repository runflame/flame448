//! The decaf448 group against the vectors in `tests/vectors/decaf_*.txt`.
//!
//! The vectors are written by `tools/gen_vectors.py`.  Their expected
//! values come from a Python model of RFC 9496 as the RFC states it, with
//! points on edwards448; the crate computes on another curve, so every
//! agreement below is an agreement between two independent descriptions of
//! the group.
//!
//! Each test checks every case of its file, and insists on the number of
//! cases, so that an empty or truncated file cannot pass.  Elements are
//! compared through their encodings as well as with `==`: the first is
//! what goes over the wire, the second what protocols compute with.
//!
//! Two crate-internal functions have vectors of their own, the function
//! MAP behind `from_uniform_bytes` and the dedicated doubling.  The tests reach
//! them through `decaf448::__internals`, a hidden module that exists for
//! this purpose.  It is compiled under the feature `__internals` only, which
//! the dev-dependency of the crate on itself turns on for its tests.

mod common;

use decaf448::__internals;
use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::traits::{Identity, IsIdentity};
use decaf448::{CompressedDecaf, DecafPoint, Scalar};

/// The cases of a file, after checking that there are `count` of them with `fields` fields each.
fn load(text: &str, fields: usize, count: usize) -> Vec<common::Case<'_>> {
    let cases: Vec<_> = common::cases(text).collect();
    assert_eq!(cases.len(), count, "unexpected number of cases");
    for case in &cases {
        case.expect_fields(fields);
    }
    cases
}

/// The group element whose encoding is the field at `index`.
fn element(case: &common::Case<'_>, index: usize) -> DecafPoint {
    let compressed = CompressedDecaf(case.bytes(index));
    match compressed.decompress() {
        Some(point) => {
            // Decoding and encoding again gives the same string.
            assert_eq!(
                point.compress(),
                compressed,
                "line {}: field {} does not round-trip",
                case.line(),
                index
            );
            point
        }
        None => panic!(
            "line {}: field {} is not the encoding of an element",
            case.line(),
            index
        ),
    }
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

/// `scalar * point` in every way the public API offers.
#[allow(clippy::op_ref)]
fn products(scalar: &Scalar, point: &DecafPoint) -> Vec<DecafPoint> {
    let mut assigned = *point;
    assigned *= scalar;
    let mut assigned_owned = *point;
    assigned_owned *= *scalar;
    vec![
        point * scalar,
        *point * scalar,
        point * *scalar,
        *point * *scalar,
        scalar * point,
        *scalar * point,
        scalar * *point,
        *scalar * *point,
        assigned,
        assigned_owned,
    ]
}

// ------------------------------------------------------------------------
// Multiples of the generator
// ------------------------------------------------------------------------

#[test]
fn basepoint_multiples() {
    let cases = load(include_str!("vectors/decaf_basepoint_multiples.txt"), 2, 16);

    let mut running = DecafPoint::identity();
    for (k, case) in cases.iter().enumerate() {
        let scalar = scalar(case, 0);
        assert_eq!(scalar, Scalar::from(k as u64), "line {}", case.line());

        // By repeated addition, as RFC 9496 Appendix B.1 defines the list.
        assert_is(&running, case, 1);
        running += DECAF_BASEPOINT_POINT;

        // By scalar multiplication.
        for product in products(&scalar, &DECAF_BASEPOINT_POINT) {
            assert_is(&product, case, 1);
        }
        assert_is(&DecafPoint::mul_base(&scalar), case, 1);

        assert_eq!(element(case, 1).is_identity(), k == 0);
    }
}

// OpenSSL computes these products on edwards448. The fixture generator
// converts its public keys to decaf448 encodings without multiplying a point.
#[test]
fn generator_products_from_openssl_ed448_keys() {
    let cases = load(include_str!("vectors/openssl_ed448_products.txt"), 2, 16);
    for case in cases {
        let k = scalar(&case, 0);
        assert_is(&DecafPoint::mul_base(&k), &case, 1);
        assert_is(&(DECAF_BASEPOINT_POINT * k), &case, 1);
    }
}

#[test]
fn basepoint_mul() {
    for case in load(include_str!("vectors/decaf_basepoint_mul.txt"), 2, 200) {
        let scalar = scalar(&case, 0);

        assert_is(&DecafPoint::mul_base(&scalar), &case, 1);
        assert_is(&(DECAF_BASEPOINT_POINT * scalar), &case, 1);
        assert_is(&(scalar * DECAF_BASEPOINT_POINT), &case, 1);

        // The negated scalar gives the negated element.
        assert_eq!(
            DecafPoint::mul_base(&-scalar),
            -element(&case, 1),
            "line {}",
            case.line()
        );
    }
}

// ------------------------------------------------------------------------
// Scalar multiplication
// ------------------------------------------------------------------------

#[test]
fn scalar_mul() {
    for case in load(include_str!("vectors/decaf_scalar_mul.txt"), 3, 100) {
        let scalar = scalar(&case, 0);
        let point = element(&case, 1);

        for product in products(&scalar, &point) {
            assert_is(&product, &case, 2);
        }

        // The element decoded from the product's encoding is a multiple too: of the
        // inverse scalar, back to the point, unless the scalar is zero.
        if scalar != Scalar::ZERO {
            let product = element(&case, 2);
            assert_is(&(product * scalar.invert()), &case, 1);
        } else {
            assert!(element(&case, 2).is_identity(), "line {}", case.line());
        }
    }
}

// ------------------------------------------------------------------------
// Addition, subtraction, doubling, negation
// ------------------------------------------------------------------------

#[test]
#[allow(clippy::op_ref)]
fn add() {
    for case in load(include_str!("vectors/decaf_add.txt"), 3, 200) {
        let a = element(&case, 0);
        let b = element(&case, 1);

        assert_is(&(&a + &b), &case, 2);
        assert_is(&(a + b), &case, 2);
        assert_is(&(a + &b), &case, 2);
        assert_is(&(&a + b), &case, 2);
        assert_is(&(b + a), &case, 2);

        let mut sum = a;
        sum += b;
        assert_is(&sum, &case, 2);
        let mut sum = a;
        sum += &b;
        assert_is(&sum, &case, 2);

        assert_is(&[a, b].iter().sum(), &case, 2);
        assert_is(&[a, b].into_iter().sum(), &case, 2);

        // Taking b away again.
        assert_eq!(element(&case, 2) - b, a, "line {}", case.line());
    }
}

#[test]
#[allow(clippy::op_ref)]
fn sub() {
    for case in load(include_str!("vectors/decaf_sub.txt"), 3, 200) {
        let a = element(&case, 0);
        let b = element(&case, 1);

        assert_is(&(&a - &b), &case, 2);
        assert_is(&(a - b), &case, 2);
        assert_is(&(a - &b), &case, 2);
        assert_is(&(&a - b), &case, 2);
        assert_is(&(a + -b), &case, 2);
        assert_is(&-(b - a), &case, 2);

        let mut difference = a;
        difference -= b;
        assert_is(&difference, &case, 2);
        let mut difference = a;
        difference -= &b;
        assert_is(&difference, &case, 2);

        // Putting b back.
        assert_eq!(element(&case, 2) + b, a, "line {}", case.line());
    }
}

#[test]
fn double() {
    for case in load(include_str!("vectors/decaf_double.txt"), 2, 200) {
        let a = element(&case, 0);

        // By the addition formulas, by the doubling formulas, and as a multiple.
        assert_is(&(a + a), &case, 1);
        assert_is(&__internals::double(&a), &case, 1);
        assert_is(&(a * Scalar::from(2u8)), &case, 1);
    }
}

#[test]
fn neg() {
    for case in load(include_str!("vectors/decaf_neg.txt"), 2, 200) {
        let a = element(&case, 0);

        assert_is(&-a, &case, 1);
        assert_is(&-&a, &case, 1);
        assert_is(&(DecafPoint::identity() - a), &case, 1);
        assert_is(&(a * -Scalar::ONE), &case, 1);

        assert!(
            (a + element(&case, 1)).is_identity(),
            "line {}",
            case.line()
        );
        assert_eq!(-element(&case, 1), a, "line {}", case.line());
    }
}

// ------------------------------------------------------------------------
// MAP and the element derivation function
// ------------------------------------------------------------------------

#[test]
fn map() {
    for case in load(include_str!("vectors/decaf_map.txt"), 2, 100) {
        // MAP reduces its input modulo p, which reading a field element does.
        let input = __internals::FieldElement::from_bytes(&case.bytes(0));
        let point = __internals::elligator_decaf_flavor(&input);
        assert_is(&point, &case, 1);

        // The same input with multiples of p left in its limbs.
        let p = __internals::FieldElement::from_bytes(&P_BYTES);
        let unreduced = &(&(&input + &p) + &p) + &p;
        assert_is(&__internals::elligator_decaf_flavor(&unreduced), &case, 1);
    }
}

/// The 56 bytes of p = 2^448 − 2^224 − 1, which read as the field element zero.
const P_BYTES: [u8; 56] = {
    let mut p = [0xff; 56];
    p[28] = 0xfe;
    p
};

/// Asserts that `point` behaves as an element of the group: it survives a round trip
/// through its encoding, and the addition formulas agree with themselves on it.
fn assert_is_a_group_element(point: &DecafPoint, context: &str) {
    assert_eq!(
        point.compress().decompress(),
        Some(*point),
        "{}: round trip",
        context
    );
    assert_eq!((point + point) - point, *point, "{}: 2P - P", context);
    assert_eq!(
        __internals::double(point),
        point + point,
        "{}: doubling",
        context
    );
    assert!((point + -point).is_identity(), "{}: P - P", context);
}

#[test]
fn map_takes_limbs_of_any_size() {
    // The wrapper of the hidden module is called from outside the crate, where nothing
    // holds a field element to the limb bounds of the backend.  It carries its argument
    // itself, so that whatever comes in, what goes out is an element of the group.
    //
    // 2^k·p is zero with limbs of 56 + k bits.  Adding it leaves the input what it was
    // and takes the limbs past the bound of the multiplication, 2^60, by k = 5.
    let p = __internals::FieldElement::from_bytes(&P_BYTES);
    for case in load(include_str!("vectors/decaf_map.txt"), 2, 100) {
        let input = __internals::FieldElement::from_bytes(&case.bytes(0));

        let mut zero = p;
        for k in 1..=7 {
            zero = &zero + &zero;
            let unreduced = &input + &zero;
            assert_eq!(unreduced, input, "line {}, k = {}", case.line(), k);

            let point = __internals::elligator_decaf_flavor(&unreduced);
            assert_is(&point, &case, 1);
            assert_is_a_group_element(&point, &format!("line {}, k = {}", case.line(), k));
        }
    }

    // A value doubled until its limbs fill 63 bits: a different field element at each
    // step, and the map of it is the map of the same element read from its bytes.
    for fill in [0xffu8, 0x55, 0x01] {
        let mut grown = __internals::FieldElement::from_bytes(&[fill; 56]);
        for k in 1..=7 {
            grown = &grown + &grown;
            let reduced = __internals::FieldElement::from_bytes(&grown.to_bytes());

            let point = __internals::elligator_decaf_flavor(&grown);
            let context = format!("fill {:#04x}, k = {}", fill, k);
            assert_is_a_group_element(&point, &context);
            assert_eq!(
                point,
                __internals::elligator_decaf_flavor(&reduced),
                "{}",
                context
            );
        }
    }
}

#[test]
fn map_sends_seven_inputs_to_the_identity() {
    use __internals::FieldElement;

    // docs/decaf448-twisted.md, section 6.4.  MAP ends with s = 0 for t = 0, for t = ±1
    // and for the roots of u1 = (u0 + 1)·(u0 − r), which are the square roots of
    // (1 − D)/D and of D/(1 − D), with D = −39081.
    let small = |n: u32| {
        let mut bytes = [0u8; 56];
        bytes[..4].copy_from_slice(&n.to_le_bytes());
        FieldElement::from_bytes(&bytes)
    };
    let one = small(1);
    let d = -&small(39081);
    let one_minus_d = small(39082);
    assert_eq!(&one - &d, one_minus_d);

    let (first_is_square, first) = FieldElement::sqrt_ratio(&one_minus_d, &d);
    let (second_is_square, second) = FieldElement::sqrt_ratio(&d, &one_minus_d);
    assert!(bool::from(first_is_square & second_is_square));
    assert_eq!(&first.square() * &d, one_minus_d);
    assert_eq!(&second.square() * &one_minus_d, d);

    let to_identity = [small(0), one, -&one, first, -&first, second, -&second];
    for (i, t) in to_identity.iter().enumerate() {
        assert!(!to_identity[..i].contains(t), "input {} repeats", i);

        let point = __internals::elligator_decaf_flavor(t);
        assert!(point.is_identity(), "input {}", i);
        assert_eq!(point.compress(), CompressedDecaf::identity(), "input {}", i);
    }

    // The file has five of the seven, some of them twice as values of p or more, and
    // among its hundred inputs they are the only ones with the identity as their image.
    let mut identities = 0;
    for case in load(include_str!("vectors/decaf_map.txt"), 2, 100) {
        let input = FieldElement::from_bytes(&case.bytes(0));
        let is_identity = case.bytes::<56>(1) == [0u8; 56];
        assert_eq!(
            to_identity.contains(&input),
            is_identity,
            "line {}",
            case.line()
        );
        identities += usize::from(is_identity);
    }
    assert_eq!(identities, 8);
}

#[test]
fn from_uniform_bytes() {
    for case in load(include_str!("vectors/decaf_from_uniform_bytes.txt"), 2, 150) {
        let input: [u8; 112] = case.bytes(0);
        let point = DecafPoint::from_uniform_bytes(&input);
        assert_is(&point, &case, 1);

        // The two halves are mapped separately and added, so their order does not matter.
        let mut swapped = [0u8; 112];
        swapped[..56].copy_from_slice(&input[56..]);
        swapped[56..].copy_from_slice(&input[..56]);
        assert_is(&DecafPoint::from_uniform_bytes(&swapped), &case, 1);
    }
}

// ------------------------------------------------------------------------
// Decoding
// ------------------------------------------------------------------------

#[test]
fn invalid_encodings() {
    let mut counts = [0usize; 3];
    for case in load(include_str!("vectors/decaf_invalid_encodings.txt"), 2, 137) {
        let bytes: [u8; 56] = case.bytes(1);
        let compressed = CompressedDecaf(bytes);
        assert!(compressed.decompress().is_none(), "line {}", case.line());

        // The slice constructors do not validate; only decompression does.
        let from_slice = CompressedDecaf::from_slice(&bytes).expect("56 bytes");
        assert_eq!(from_slice, compressed);
        assert!(from_slice.decompress().is_none(), "line {}", case.line());

        // The reason the file gives is the first check that fails.
        let s = __internals::FieldElement::from_bytes(&bytes);
        let canonical = s.to_bytes() == bytes;
        let negative = bool::from(s.is_negative());
        match case.tag(0) {
            "noncanonical" => {
                assert!(!canonical, "line {}", case.line());
                counts[0] += 1;
            }
            "negative" => {
                assert!(canonical && negative, "line {}", case.line());
                counts[1] += 1;
            }
            "nonsquare" => {
                assert!(canonical && !negative, "line {}", case.line());
                counts[2] += 1;
            }
            other => panic!("line {}: unknown reason {}", case.line(), other),
        }
    }
    assert_eq!(counts, [48, 46, 43]);
}

#[test]
fn random_encodings() {
    let mut valid = 0;
    for case in load(include_str!("vectors/decaf_random_encodings.txt"), 2, 300) {
        let compressed = CompressedDecaf(case.bytes(1));
        let decoded = compressed.decompress();
        match case.tag(0) {
            "valid" => {
                let point =
                    decoded.unwrap_or_else(|| panic!("line {}: a valid encoding", case.line()));
                assert_eq!(point.compress(), compressed, "line {}", case.line());
                valid += 1;
            }
            "invalid" => assert!(decoded.is_none(), "line {}", case.line()),
            other => panic!("line {}: unknown verdict {}", case.line(), other),
        }
    }
    assert_eq!(valid, 125);
}

#[test]
#[cfg(feature = "serde")]
fn encodings_through_serde() {
    for case in load(include_str!("vectors/decaf_invalid_encodings.txt"), 2, 137) {
        let bytes: [u8; 56] = case.bytes(1);
        assert!(
            bincode::deserialize::<DecafPoint>(&bytes).is_err(),
            "line {}",
            case.line()
        );
        let compressed: CompressedDecaf = bincode::deserialize(&bytes).expect("any 56 bytes");
        assert_eq!(compressed.to_bytes(), bytes, "line {}", case.line());
    }

    for case in load(include_str!("vectors/decaf_random_encodings.txt"), 2, 300) {
        let bytes: [u8; 56] = case.bytes(1);
        let decoded = bincode::deserialize::<DecafPoint>(&bytes);
        match case.tag(0) {
            "valid" => {
                let point =
                    decoded.unwrap_or_else(|_| panic!("line {}: a valid encoding", case.line()));
                let encoded = bincode::serialize(&point).expect("serializes");
                assert_eq!(encoded, bytes, "line {}", case.line());
            }
            _ => assert!(decoded.is_err(), "line {}", case.line()),
        }
    }
}
