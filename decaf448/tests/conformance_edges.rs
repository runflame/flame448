//! Edge cases of RFC 9496 through the public API.
//!
//! Nothing here needs a table of expected values: each assertion follows from
//! the text of the RFC or from the group laws.  The cases are the ones that a
//! uniform choice of inputs does not reach: field elements next to 0 and to p,
//! the identity as an operand of everything, scalars at both ends of their
//! range, degenerate inputs of the element derivation function, and elements
//! held as either of their two internal points.

use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

use decaf448::constants::{BASEPOINT_ORDER, DECAF_BASEPOINT_COMPRESSED, DECAF_BASEPOINT_POINT};
use decaf448::traits::{Identity, IsIdentity};
use decaf448::{CompressedDecaf, DecafPoint, Scalar};

// ------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------

/// The field prime p = 2^448 − 2^224 − 1 as 56 little-endian bytes.
fn p_bytes() -> [u8; 56] {
    let mut bytes = [0xff; 56];
    bytes[28] = 0xfe;
    bytes
}

/// `bytes + small`, as integers of 56 little-endian bytes.
fn plus(bytes: [u8; 56], small: u8) -> [u8; 56] {
    let mut out = bytes;
    let mut carry = u16::from(small);
    for byte in out.iter_mut() {
        let sum = u16::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "the sum does not fit in 56 bytes");
    out
}

/// `bytes - small`, as integers of 56 little-endian bytes.
fn minus(bytes: [u8; 56], small: u8) -> [u8; 56] {
    let mut out = bytes;
    let mut borrow = u16::from(small);
    for byte in out.iter_mut() {
        let difference = 0x100 + u16::from(*byte) - borrow;
        *byte = difference as u8;
        borrow = 1 - (difference >> 8);
    }
    assert_eq!(borrow, 0, "the difference is negative");
    out
}

/// The integer `small` as 56 little-endian bytes.
fn small_bytes(small: u8) -> [u8; 56] {
    plus([0u8; 56], small)
}

fn decode(bytes: [u8; 56]) -> Option<DecafPoint> {
    CompressedDecaf(bytes).decompress()
}

/// The identity, held as the point (0, −1) of order two: what decoding 56
/// zero bytes returns.  Adding it to an element changes the curve point
/// that represents the element and nothing else.
fn identity_as_the_point_of_order_two() -> DecafPoint {
    decode([0u8; 56]).expect("zeros are the encoding of the identity")
}

/// The same element as `point`, held as the other of its two curve points.
fn other_representative(point: &DecafPoint) -> DecafPoint {
    point + identity_as_the_point_of_order_two()
}

fn random_element(rng: &mut StdRng) -> DecafPoint {
    let mut bytes = [0u8; 112];
    rng.fill_bytes(&mut bytes);
    DecafPoint::from_uniform_bytes(&bytes)
}

fn random_scalar(rng: &mut StdRng) -> Scalar {
    let mut bytes = [0u8; 112];
    rng.fill_bytes(&mut bytes);
    Scalar::from_bytes_mod_order_wide(&bytes)
}

/// Two 56-byte halves as one input of the element derivation function.
fn halves(first: [u8; 56], second: [u8; 56]) -> [u8; 112] {
    let mut bytes = [0u8; 112];
    bytes[..56].copy_from_slice(&first);
    bytes[56..].copy_from_slice(&second);
    bytes
}

/// MAP of section 5.3.4 on one string.  MAP sends 1 to the identity, so the
/// element derived from `t || 1` is MAP(t).
fn map(t: [u8; 56]) -> DecafPoint {
    DecafPoint::from_uniform_bytes(&halves(t, small_bytes(1)))
}

/// Elements on the edges, then random ones, each in both representations.
fn sample_elements(seed: u64, random_count: usize) -> Vec<DecafPoint> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut elements = vec![
        DecafPoint::identity(),
        DECAF_BASEPOINT_POINT,
        -DECAF_BASEPOINT_POINT,
        DECAF_BASEPOINT_COMPRESSED
            .decompress()
            .expect("the generator decodes"),
    ];
    for _ in 0..random_count {
        elements.push(random_element(&mut rng));
    }
    let others: Vec<DecafPoint> = elements.iter().map(other_representative).collect();
    elements.extend(others);
    elements
}

/// Scalars at the ends of the range and around the digit boundaries of the
/// recodings, then random ones.
fn sample_scalars(seed: u64, random_count: usize) -> Vec<Scalar> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut scalars = vec![
        Scalar::ZERO,
        Scalar::ONE,
        -Scalar::ONE,
        Scalar::from(2u8),
        -Scalar::from(2u8),
        Scalar::from(8u8),
        Scalar::from(16u8),
        Scalar::from(255u8),
        Scalar::from(u128::MAX),
        Scalar::from_bytes_mod_order([0x88; 56]),
        Scalar::from_bytes_mod_order([0x77; 56]),
        Scalar::from_bytes_mod_order([0xff; 56]),
    ];
    for _ in 0..random_count {
        scalars.push(random_scalar(&mut rng));
    }
    scalars
}

// ------------------------------------------------------------------------
// Decode: field elements next to 0 and to p
// ------------------------------------------------------------------------

#[test]
fn zero_is_the_encoding_of_the_identity() {
    let identity = decode([0u8; 56]).expect("s = 0 decodes");
    assert!(identity.is_identity());
    assert_eq!(identity, DecafPoint::identity());
    assert_eq!(identity.compress(), CompressedDecaf([0u8; 56]));
    assert_eq!(
        DecafPoint::identity().compress(),
        CompressedDecaf([0u8; 56])
    );
    assert_eq!(CompressedDecaf::identity(), CompressedDecaf([0u8; 56]));
}

#[test]
fn one_is_negative() {
    // Section 5.3.1, step 2: s = 1 is odd.
    assert!(decode(small_bytes(1)).is_none());
}

#[test]
fn p_minus_one_is_not_an_encoding() {
    // s = p − 1 is canonical and even.  It is −1, where the RFC's u1 is 2 and
    // u2 is 4·(1 − D), which is not a square: step 4 rejects it.  On the
    // crate's curve the same s makes 1 − s² vanish.
    let p_minus_one = minus(p_bytes(), 1);
    assert_eq!(p_minus_one[0] & 1, 0);
    assert!(decode(p_minus_one).is_none());
}

#[test]
fn p_and_above_are_not_canonical() {
    // Section 5.3.1, step 1.  p + 0 is an alias of the identity's s, p + 1
    // of s = 1, and 2^448 − 1 is the largest string there is.
    assert!(decode(p_bytes()).is_none());
    assert!(decode(plus(p_bytes(), 1)).is_none());
    assert!(decode([0xff; 56]).is_none());

    // The largest and smallest strings whose top half is all ones.
    let mut top_half = [0u8; 56];
    top_half[28..].fill(0xff);
    assert_eq!(top_half, plus(p_bytes(), 1));
    let mut below = [0xff; 56];
    below[0] = 0xfe;
    assert!(decode(below).is_none());
}

#[test]
fn aliases_of_small_encodings_are_rejected() {
    // For every even s below 256 that decodes, p + s is the same field
    // element written non-canonically, and p − s is its negation, which is
    // odd.  A decoder that reduced before checking, or skipped the sign
    // check, would accept them.
    let mut decoded = 0;
    for s in (0..=254u8).step_by(2) {
        let Some(point) = decode(small_bytes(s)) else {
            continue;
        };
        decoded += 1;

        assert_eq!(point.compress().to_bytes(), small_bytes(s), "s = {}", s);
        assert!(
            decode(plus(p_bytes(), s)).is_none(),
            "p + {} was accepted",
            s
        );
        if s != 0 {
            assert!(
                decode(minus(p_bytes(), s)).is_none(),
                "p - {} was accepted",
                s
            );
        }
    }
    // About half of the even field elements are encodings.
    assert!(decoded > 32, "only {} small encodings", decoded);

    // Every odd s is negative.
    for s in (1..=255u8).step_by(2) {
        assert!(decode(small_bytes(s)).is_none(), "s = {} was accepted", s);
    }
}

#[test]
fn accepted_strings_are_exactly_the_encodings() {
    // "Decoding and then re-encoding a valid group element will yield an
    // identical byte string": whatever decodes is canonical.
    let mut rng = StdRng::seed_from_u64(0x9496_0531);
    let mut accepted = 0;
    for i in 0..3000 {
        let mut bytes = [0u8; 56];
        rng.fill_bytes(&mut bytes);
        if i % 2 == 0 {
            bytes[0] &= 0xfe;
        }
        if i % 8 == 1 {
            // Small values, where an unreduced intermediate would show.
            bytes[8..].fill(0);
            bytes[0] &= 0xfe;
        }
        if i % 8 == 3 {
            // Values just below p.
            bytes[8..].fill(0xff);
            bytes[28] = 0xfe;
            bytes[0] &= 0xfe;
        }

        if let Some(point) = decode(bytes) {
            accepted += 1;
            assert_eq!(point.compress().to_bytes(), bytes);
            assert_eq!(other_representative(&point).compress().to_bytes(), bytes);
            assert_eq!(bytes[0] & 1, 0);
        }
    }
    assert!(accepted > 500, "only {} strings decoded", accepted);
}

#[test]
fn compress_after_decompress_on_random_elements() {
    let mut rng = StdRng::seed_from_u64(0x9496_0532);
    for _ in 0..500 {
        let point = random_element(&mut rng) * random_scalar(&mut rng);
        let encoding = point.compress();

        let decoded = encoding.decompress().expect("an encoding decodes");
        assert_eq!(decoded, point);
        assert_eq!(decoded.compress(), encoding);
        assert_eq!(other_representative(&decoded).compress(), encoding);

        // A non-negative s: the low bit of the first byte is clear.
        assert_eq!(encoding.as_bytes()[0] & 1, 0);

        // Distinct elements have distinct encodings.
        assert_ne!((-point).compress(), encoding);
        assert_ne!((point + DECAF_BASEPOINT_POINT).compress(), encoding);
    }
}

// ------------------------------------------------------------------------
// The identity in every operation
// ------------------------------------------------------------------------

#[test]
fn identity_in_every_operation() {
    let identities = [
        DecafPoint::identity(),
        DecafPoint::default(),
        identity_as_the_point_of_order_two(),
        DECAF_BASEPOINT_POINT - DECAF_BASEPOINT_POINT,
        DECAF_BASEPOINT_POINT * Scalar::ZERO,
        DecafPoint::mul_base(&Scalar::ZERO),
        core::iter::empty::<DecafPoint>().sum(),
        map(small_bytes(1)),
    ];
    let zeros = CompressedDecaf([0u8; 56]);

    for (i, id) in identities.iter().enumerate() {
        assert!(id.is_identity(), "identity {}", i);
        assert_eq!(id.compress(), zeros, "identity {}", i);
        assert_eq!(*id, DecafPoint::identity(), "identity {}", i);

        assert_eq!((-id).compress(), zeros);
        assert_eq!((id + id).compress(), zeros);
        assert_eq!((id - id).compress(), zeros);
        for other in &identities {
            assert_eq!(id, other);
            assert_eq!((id + other).compress(), zeros);
            assert_eq!((id - other).compress(), zeros);
        }

        for k in sample_scalars(11, 3) {
            assert_eq!((id * k).compress(), zeros, "identity {}", i);
            assert_eq!((k * id).compress(), zeros, "identity {}", i);
            assert_eq!(
                DecafPoint::vartime_double_scalar_mul_basepoint(&k, id, &Scalar::ZERO).compress(),
                zeros
            );
            assert_eq!(
                DecafPoint::vartime_double_scalar_mul_basepoint(&k, id, &k),
                DecafPoint::mul_base(&k)
            );
        }

        for point in sample_elements(12, 4) {
            assert_eq!(point + id, point, "identity {}", i);
            assert_eq!(id + point, point, "identity {}", i);
            assert_eq!(point - id, point, "identity {}", i);
            assert_eq!(id - point, -point, "identity {}", i);
            assert_eq!((point + id).compress(), point.compress());
            assert_eq!(point.is_identity(), point.compress() == zeros);
        }
    }
}

// ------------------------------------------------------------------------
// Scalars 0, 1 and ℓ − 1
// ------------------------------------------------------------------------

#[test]
fn the_group_order_is_not_a_scalar() {
    // ℓ reduces to zero, and is refused as a canonical encoding.
    assert_eq!(Scalar::from_bytes_mod_order(BASEPOINT_ORDER), Scalar::ZERO);
    assert!(bool::from(
        Scalar::from_canonical_bytes(BASEPOINT_ORDER).is_none()
    ));
    assert!(bool::from(
        Scalar::from_canonical_bytes(plus(BASEPOINT_ORDER, 1)).is_none()
    ));

    // ℓ − 1 is the largest scalar, and it is −1.
    let l_minus_one = minus(BASEPOINT_ORDER, 1);
    let largest = Option::<Scalar>::from(Scalar::from_canonical_bytes(l_minus_one))
        .expect("l - 1 is canonical");
    assert_eq!(largest, -Scalar::ONE);
    assert_eq!(largest.to_bytes(), l_minus_one);
    assert_eq!(largest + Scalar::ONE, Scalar::ZERO);

    // The wide reduction agrees: ℓ and ℓ − 1, zero-padded to 112 bytes.
    let mut wide = [0u8; 112];
    wide[..56].copy_from_slice(&BASEPOINT_ORDER);
    assert_eq!(Scalar::from_bytes_mod_order_wide(&wide), Scalar::ZERO);
    wide[..56].copy_from_slice(&l_minus_one);
    assert_eq!(Scalar::from_bytes_mod_order_wide(&wide), largest);
}

/// `k * point` by every route the public API has.
fn products(k: &Scalar, point: &DecafPoint) -> Vec<DecafPoint> {
    let mut assigned = *point;
    assigned *= k;

    // The sums of products below need `alloc`.
    #[cfg_attr(not(feature = "alloc"), allow(unused_mut))]
    let mut out = vec![
        point * k,
        k * point,
        assigned,
        DecafPoint::vartime_double_scalar_mul_basepoint(k, point, &Scalar::ZERO),
    ];

    #[cfg(feature = "alloc")]
    {
        use decaf448::decaf::VartimeDecafPrecomputation;
        use decaf448::traits::{
            MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
        };

        out.push(DecafPoint::multiscalar_mul([k], [point]));
        out.push(DecafPoint::vartime_multiscalar_mul([k], [point]));
        let precomputation = VartimeDecafPrecomputation::new([point]);
        out.push(precomputation.vartime_multiscalar_mul([k]));
        let nothing = VartimeDecafPrecomputation::new(core::iter::empty::<DecafPoint>());
        out.push(nothing.vartime_mixed_multiscalar_mul(
            core::iter::empty::<Scalar>(),
            [k],
            [point],
        ));
    }

    out
}

#[test]
fn scalars_zero_one_and_minus_one() {
    let zeros = CompressedDecaf([0u8; 56]);
    let largest = -Scalar::ONE;

    for point in sample_elements(21, 6) {
        for product in products(&Scalar::ZERO, &point) {
            assert!(product.is_identity());
            assert_eq!(product.compress(), zeros);
        }
        for product in products(&Scalar::ONE, &point) {
            assert_eq!(product, point);
            assert_eq!(product.compress(), point.compress());
        }
        for product in products(&largest, &point) {
            assert_eq!(product, -point);
            assert_eq!(product.compress(), (-point).compress());
            assert!((product + point).is_identity());
        }
        // ℓ·P = (ℓ − 1)·P + P is the identity: the group has order ℓ.
        assert_eq!((point * largest + point).compress(), zeros);
    }

    // The same through the routes that are for the generator.
    assert!(DecafPoint::mul_base(&Scalar::ZERO).is_identity());
    assert_eq!(DecafPoint::mul_base(&Scalar::ONE), DECAF_BASEPOINT_POINT);
    assert_eq!(
        DecafPoint::mul_base(&Scalar::ONE).compress(),
        DECAF_BASEPOINT_COMPRESSED
    );
    assert_eq!(DecafPoint::mul_base(&largest), -DECAF_BASEPOINT_POINT);
    assert_eq!(
        DecafPoint::vartime_double_scalar_mul_basepoint(
            &largest,
            &DECAF_BASEPOINT_POINT,
            &Scalar::ONE
        )
        .compress(),
        zeros
    );
}

// ------------------------------------------------------------------------
// Element derivation
// ------------------------------------------------------------------------

#[test]
fn map_reduces_its_input_modulo_p() {
    // Section 5.3.4: "non-canonical values are accepted".  p + t and t are
    // the same field element for every t that leaves p + t in 56 bytes.
    for t in [0u8, 1, 2, 3, 100, 255] {
        assert_eq!(
            map(plus(p_bytes(), t)).compress(),
            map(small_bytes(t)).compress(),
            "t = {}",
            t
        );
    }

    // 2^448 − 1 is p + 2^224.
    let mut two_to_the_224 = [0u8; 56];
    two_to_the_224[28] = 1;
    assert_eq!(map([0xff; 56]).compress(), map(two_to_the_224).compress());

    // MAP squares its input first: t and −t have one image.
    for t in [1u8, 2, 3, 100, 255] {
        assert_eq!(
            map(minus(p_bytes(), t)).compress(),
            map(small_bytes(t)).compress(),
            "t = {}",
            t
        );
    }
}

#[test]
fn map_sends_plus_and_minus_one_to_the_identity() {
    // t = ±1 gives r = −1, and the ratio whose root MAP takes has a zero
    // denominator: SQRT_RATIO_M1 returns (FALSE, 0), s is 0, and the result
    // is the identity.  Nothing in the RFC treats the case apart.
    let zeros = CompressedDecaf([0u8; 56]);
    let one = small_bytes(1);
    let minus_one = minus(p_bytes(), 1);
    let one_unreduced = plus(p_bytes(), 1);

    for first in [one, minus_one, one_unreduced] {
        for second in [one, minus_one, one_unreduced] {
            let derived = DecafPoint::from_uniform_bytes(&halves(first, second));
            assert!(derived.is_identity());
            assert_eq!(derived.compress(), zeros);
        }
    }
}

#[test]
fn map_sends_zero_to_the_identity() {
    // t = 0 gives r = 0, and the ratio whose root MAP takes,
    // 78163/(39081·39082), is not a square: v_prime is t·v = 0, s is 0 and
    // the result is the identity.  A string of zeros, the first constant
    // anyone reaches for, therefore derives the identity and not some
    // generator, and so does every pairing of the halves 0, 1 and −1.
    let zeros = CompressedDecaf([0u8; 56]);
    let derived = DecafPoint::from_uniform_bytes(&[0u8; 112]);
    assert!(derived.is_identity());
    assert_eq!(derived, DecafPoint::identity());
    assert_eq!(derived.compress(), zeros);

    let to_identity = [
        small_bytes(0),
        p_bytes(), // 0 again, unreduced
        small_bytes(1),
        minus(p_bytes(), 1),
        plus(p_bytes(), 1), // 1 again, unreduced
    ];
    for first in to_identity {
        // `map` pairs its argument with 1.
        assert!(map(first).is_identity());
        for second in to_identity {
            let derived = DecafPoint::from_uniform_bytes(&halves(first, second));
            assert!(derived.is_identity());
            assert_eq!(derived.compress(), zeros);
        }
    }

    // The neighbours of those inputs are ordinary: nothing but the seven
    // inputs of the specification ends there.
    for t in [2u8, 3, 4, 100, 255] {
        assert!(!map(small_bytes(t)).is_identity(), "t = {}", t);
        assert!(!map(minus(p_bytes(), t)).is_identity(), "t = -{}", t);
        let derived = DecafPoint::from_uniform_bytes(&halves(small_bytes(0), small_bytes(t)));
        assert_eq!(derived, map(small_bytes(t)), "t = {}", t);
    }
}

#[test]
fn derivation_adds_the_images_of_the_halves() {
    let mut rng = StdRng::seed_from_u64(0x9496_0534);
    let mut strings: Vec<[u8; 56]> = vec![
        [0u8; 56],
        [0xff; 56],
        small_bytes(1),
        small_bytes(2),
        p_bytes(),
        minus(p_bytes(), 1),
        plus(p_bytes(), 1),
    ];
    for _ in 0..6 {
        let mut bytes = [0u8; 56];
        rng.fill_bytes(&mut bytes);
        strings.push(bytes);
    }

    for a in &strings {
        // Equal halves: the unified addition doubles.
        let twice = DecafPoint::from_uniform_bytes(&halves(*a, *a));
        assert_eq!(twice, map(*a) + map(*a));
        assert_eq!(twice.compress(), (map(*a) * Scalar::from(2u8)).compress());

        for b in &strings {
            let derived = DecafPoint::from_uniform_bytes(&halves(*a, *b));
            assert_eq!(derived, map(*a) + map(*b));
            assert_eq!(derived.compress(), (map(*a) + map(*b)).compress());
            assert_eq!(derived, DecafPoint::from_uniform_bytes(&halves(*b, *a)));

            let decoded = derived.compress().decompress().expect("an encoding");
            assert_eq!(decoded, derived);
        }
    }

    // All-zero and all-ones inputs are two equal halves.
    assert_eq!(
        DecafPoint::from_uniform_bytes(&[0u8; 112]),
        map([0u8; 56]) * Scalar::from(2u8)
    );
    assert_eq!(
        DecafPoint::from_uniform_bytes(&[0xff; 112]),
        map([0xff; 56]) * Scalar::from(2u8)
    );
}

#[test]
fn the_examples_take_no_generator_from_a_constant() {
    // A block of one repeated byte is two equal halves: it derives the
    // double of one image, and the identity if the byte is zero (the two
    // tests above).  The README says so under "A constant is not uniform
    // bytes", and its own example once made the second generator of a
    // commitment from such a block.  What readers copy has to do what the
    // text tells them: take a generator from the hash of a label.
    let readme = include_str!("../README.md");

    let mut in_code = false;
    let mut hashed_generators = 0;
    for line in readme.lines() {
        if line.starts_with("```") {
            in_code = !in_code;
        } else if in_code {
            assert!(
                !line.contains("from_uniform_bytes"),
                "the README derives an element from fixed bytes: {line}"
            );
            if line.contains("hash_from_bytes::<Shake256>(b\"") {
                hashed_generators += 1;
            }
        }
    }
    assert!(!in_code, "a code block of the README is not closed");
    assert_eq!(hashed_generators, 1, "the generator H of the example");

    // The examples in the documentation of the types follow the same rule:
    // a generator named H is a hash there too.
    let source = include_str!("../src/decaf.rs");
    let examples = source
        .lines()
        .filter(|line| line.trim_start().starts_with("///"));
    for line in examples {
        assert!(
            !line.contains("H = DecafPoint::from_uniform_bytes"),
            "an example derives a generator from fixed bytes: {line}"
        );
    }
}

// ------------------------------------------------------------------------
// The two internal points of an element
// ------------------------------------------------------------------------

#[test]
fn representatives_are_one_element() {
    let scalars = sample_scalars(31, 4);

    for point in sample_elements(32, 6) {
        let other = other_representative(&point);

        assert_eq!(point, other);
        assert_eq!(point.compress(), other.compress());
        assert_eq!(point.is_identity(), other.is_identity());
        assert_eq!(other_representative(&other).compress(), point.compress());

        assert_eq!((-other).compress(), (-point).compress());
        assert_eq!((point + other).compress(), (point + point).compress());
        assert!((point - other).is_identity());
        assert_eq!((point - other).compress(), CompressedDecaf([0u8; 56]));
        assert_eq!(
            (other + DECAF_BASEPOINT_POINT).compress(),
            (point + DECAF_BASEPOINT_POINT).compress()
        );

        // An odd scalar keeps the point of order two in the product and an
        // even one loses it: the element is the same either way.
        for k in &scalars {
            let expected = (point * k).compress();
            for product in products(k, &other) {
                assert_eq!(product.compress(), expected);
            }
            for b in &scalars[..3] {
                assert_eq!(
                    DecafPoint::vartime_double_scalar_mul_basepoint(k, &other, b).compress(),
                    DecafPoint::vartime_double_scalar_mul_basepoint(k, &point, b).compress()
                );
            }
        }
    }
}

// ------------------------------------------------------------------------
// Sums of products against plain multiplication
// ------------------------------------------------------------------------

#[test]
#[cfg(feature = "alloc")]
fn sums_of_products_on_both_sides_of_the_pippenger_threshold() {
    use decaf448::decaf::VartimeDecafPrecomputation;
    use decaf448::traits::{
        MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
    };

    // The variable-time sum changes its algorithm at 350 terms.
    let edge_elements = sample_elements(41, 12);
    let edge_scalars = sample_scalars(42, 0);
    let mut rng = StdRng::seed_from_u64(0x9496_0535);

    for size in [0usize, 1, 2, 3, 17, 349, 350, 351, 420] {
        for round in 0..2 {
            let mut scalars = Vec::with_capacity(size);
            let mut points = Vec::with_capacity(size);
            for i in 0..size {
                // The second round is made of edge values for the most part.
                let edgy = round == 1 && i % 3 != 0;
                scalars.push(if edgy {
                    edge_scalars[(rng.next_u32() as usize) % edge_scalars.len()]
                } else {
                    random_scalar(&mut rng)
                });
                points.push(if edgy || i % 5 == 0 {
                    edge_elements[(rng.next_u32() as usize) % edge_elements.len()]
                } else {
                    random_element(&mut rng)
                });
            }

            let expected: DecafPoint = scalars
                .iter()
                .zip(points.iter())
                .map(|(k, point)| k * point)
                .sum();
            let expected = expected.compress();

            assert_eq!(
                DecafPoint::vartime_multiscalar_mul(&scalars, &points).compress(),
                expected,
                "variable time, {} terms",
                size
            );
            assert_eq!(
                DecafPoint::optional_multiscalar_mul(
                    &scalars,
                    points.iter().map(|point| Some(*point))
                )
                .expect("every point is there")
                .compress(),
                expected,
                "optional, {} terms",
                size
            );
            if size <= 351 {
                assert_eq!(
                    DecafPoint::multiscalar_mul(&scalars, &points).compress(),
                    expected,
                    "constant time, {} terms",
                    size
                );
            }
            if size <= 17 || (size == 351 && round == 1) {
                for split in [0, size / 2, size] {
                    let precomputation = VartimeDecafPrecomputation::new(&points[..split]);
                    assert_eq!(
                        precomputation
                            .vartime_mixed_multiscalar_mul(
                                &scalars[..split],
                                &scalars[split..],
                                &points[split..],
                            )
                            .compress(),
                        expected,
                        "precomputed, {} terms, {} static",
                        size,
                        split
                    );
                }
            }

            // A missing point anywhere makes the optional sum fail.
            if size > 0 {
                let missing = (rng.next_u32() as usize) % size;
                let result = DecafPoint::optional_multiscalar_mul(
                    &scalars,
                    points
                        .iter()
                        .enumerate()
                        .map(|(i, point)| (i != missing).then_some(*point)),
                );
                assert!(result.is_none(), "{} terms", size);
            }
        }
    }
}

#[test]
#[cfg(feature = "alloc")]
fn sums_that_cancel() {
    use decaf448::traits::{MultiscalarMul, VartimeMultiscalarMul};

    let mut rng = StdRng::seed_from_u64(0x9496_0536);
    // Even sizes, below and above the change of algorithm at 350 terms.
    for size in [2usize, 6, 348, 352] {
        // One element in alternating representations, with scalars that sum to zero.
        let point = random_element(&mut rng);
        let other = other_representative(&point);
        let mut scalars: Vec<Scalar> = (1..size).map(|_| random_scalar(&mut rng)).collect();
        let total: Scalar = scalars.iter().sum();
        scalars.push(-total);
        let points: Vec<DecafPoint> = (0..size)
            .map(|i| if i % 2 == 0 { point } else { other })
            .collect();

        assert!(DecafPoint::vartime_multiscalar_mul(&scalars, &points).is_identity());
        assert!(DecafPoint::multiscalar_mul(&scalars, &points).is_identity());

        // P and −P in turn, all with one scalar: the pairs cancel.
        let k = random_scalar(&mut rng);
        let alternating: Vec<DecafPoint> = (0..size)
            .map(|i| if i % 2 == 0 { point } else { -other })
            .collect();
        let ks = vec![k; size];
        assert!(DecafPoint::vartime_multiscalar_mul(&ks, &alternating).is_identity());
        assert!(DecafPoint::multiscalar_mul(&ks, &alternating).is_identity());
    }
}

// ------------------------------------------------------------------------
// The basepoint table against the generic multiplication
// ------------------------------------------------------------------------

#[test]
fn multiples_of_the_generator_by_every_route() {
    let mut scalars = sample_scalars(51, 40);
    // Every bit position, and the neighbours that make the recoding carry.
    for bit in 0..446 {
        let mut bytes = [0u8; 56];
        bytes[bit / 8] |= 1 << (bit % 8);
        let power = Scalar::from_bytes_mod_order(bytes);
        scalars.push(power);
        if bit % 7 == 0 {
            scalars.push(power - Scalar::ONE);
            scalars.push(-power);
            scalars.push(power * Scalar::from(15u8));
        }
    }

    for k in &scalars {
        let expected = (DECAF_BASEPOINT_POINT * k).compress();
        assert_eq!(DecafPoint::mul_base(k).compress(), expected);

        #[cfg(feature = "precomputed-tables")]
        {
            use decaf448::constants::DECAF_BASEPOINT_TABLE;
            use decaf448::traits::BasepointTable;

            assert_eq!((DECAF_BASEPOINT_TABLE * k).compress(), expected);
            assert_eq!((k * DECAF_BASEPOINT_TABLE).compress(), expected);
            assert_eq!(DECAF_BASEPOINT_TABLE.mul_base(k).compress(), expected);
        }
    }

    #[cfg(feature = "precomputed-tables")]
    {
        use decaf448::constants::DECAF_BASEPOINT_TABLE;
        use decaf448::traits::BasepointTable;

        assert_eq!(DECAF_BASEPOINT_TABLE.basepoint(), DECAF_BASEPOINT_POINT);
        assert_eq!(
            DECAF_BASEPOINT_TABLE.basepoint().compress(),
            DECAF_BASEPOINT_COMPRESSED
        );
    }
}

#[test]
#[cfg(feature = "precomputed-tables")]
fn tables_of_other_elements() {
    use decaf448::decaf::DecafBasepointTable;
    use decaf448::traits::BasepointTable;

    let mut rng = StdRng::seed_from_u64(0x9496_0537);
    let random = random_element(&mut rng);
    let bases = [
        DecafPoint::identity(),
        identity_as_the_point_of_order_two(),
        other_representative(&DECAF_BASEPOINT_POINT),
        random,
        other_representative(&random),
    ];

    for base in &bases {
        let table = DecafBasepointTable::create(base);
        assert_eq!(table.basepoint().compress(), base.compress());
        for k in sample_scalars(52, 6) {
            let expected = (base * k).compress();
            assert_eq!((&table * &k).compress(), expected);
            assert_eq!((&k * &table).compress(), expected);
            assert_eq!(table.mul_base(&k).compress(), expected);
        }
    }
}
