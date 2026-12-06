//! Sums of products and multiples of the generator, through the public API
//! and against the vectors in `tests/vectors/`.
//!
//! The vector files hold products k·P that a Python model of RFC 9496
//! computed bit by bit, with points on edwards448.  A sum of such products
//! needs additions only, so the expected value of every test below comes
//! from the model and from the addition of the crate, and from none of
//! the code under test: the multiscalar algorithms, the precomputed
//! tables and the double-base multiplication.
//!
//! The pairs of the two files are strung together and repeated to make
//! sums of up to a thousand products, which takes the variable-time sum
//! through Straus's method, through Pippenger's method and through each
//! of the digit widths the latter uses at these sizes.

#![cfg(feature = "alloc")]
// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

mod common;

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::VartimeDecafPrecomputation;
use decaf448::traits::{
    Identity, IsIdentity, MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
};
use decaf448::{CompressedDecaf, DecafPoint, Scalar};

#[test]
fn a_bad_size_hint_cannot_truncate_a_sum() {
    // Simulate an iterator with an off-by-one in its count.
    struct OffByOne<I>(I);
    impl<I: ExactSizeIterator> Iterator for OffByOne<I> {
        type Item = I::Item;

        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            let reported = self.0.len() + 1;
            (reported, Some(reported))
        }
    }

    for n in [2, 350] {
        // Exercise constant-time Straus and both variable-time dispatch paths.
        let scalars = vec![Scalar::ONE; n];
        let points = vec![DECAF_BASEPOINT_POINT; n];
        let short_scalars = || OffByOne(scalars[..n - 1].iter());
        let short_points = || OffByOne(points[..n - 1].iter());
        assert!(
            std::panic::catch_unwind(|| DecafPoint::multiscalar_mul(short_scalars(), &points))
                .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| DecafPoint::multiscalar_mul(&scalars, short_points()))
                .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| DecafPoint::vartime_multiscalar_mul(
                short_scalars(),
                &points
            ))
            .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| DecafPoint::vartime_multiscalar_mul(
                &scalars,
                short_points()
            ))
            .is_err()
        );
    }
}

/// A scalar, an element and their product as the model computed it.
#[derive(Copy, Clone)]
struct Product {
    scalar: Scalar,
    point: DecafPoint,
    product: DecafPoint,
}

/// The group element with the encoding `bytes`.
fn element(bytes: [u8; 56], line: usize) -> DecafPoint {
    match CompressedDecaf(bytes).decompress() {
        Some(point) => point,
        None => panic!("line {}: not the encoding of an element", line),
    }
}

/// The scalar with the canonical encoding `bytes`.
fn scalar(bytes: [u8; 56], line: usize) -> Scalar {
    match Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)) {
        Some(scalar) => scalar,
        None => panic!("line {}: not a canonical scalar", line),
    }
}

/// The 100 cases of `decaf_scalar_mul.txt`: products of arbitrary elements.
fn variable_base_products() -> Vec<Product> {
    let products: Vec<Product> = common::cases(include_str!("vectors/decaf_scalar_mul.txt"))
        .map(|case| {
            case.expect_fields(3);
            Product {
                scalar: scalar(case.bytes(0), case.line()),
                point: element(case.bytes(1), case.line()),
                product: element(case.bytes(2), case.line()),
            }
        })
        .collect();
    assert_eq!(products.len(), 100, "unexpected number of cases");
    products
}

/// The 200 cases of `decaf_basepoint_mul.txt`: multiples of the generator.
fn basepoint_products() -> Vec<Product> {
    let products: Vec<Product> = common::cases(include_str!("vectors/decaf_basepoint_mul.txt"))
        .map(|case| {
            case.expect_fields(2);
            Product {
                scalar: scalar(case.bytes(0), case.line()),
                point: DECAF_BASEPOINT_POINT,
                product: element(case.bytes(1), case.line()),
            }
        })
        .collect();
    assert_eq!(products.len(), 200, "unexpected number of cases");
    products
}

/// `count` products: those of the two files in turn, as often as it takes.
fn products(count: usize) -> Vec<Product> {
    let variable = variable_base_products();
    let fixed = basepoint_products();
    // Two arbitrary elements, then one multiple of the generator, and so on.
    let mut interleaved = Vec::with_capacity(300);
    for (i, pair) in fixed.iter().enumerate() {
        if i % 2 == 0 {
            interleaved.push(variable[i / 2]);
        }
        interleaved.push(*pair);
    }
    assert_eq!(interleaved.len(), 300);
    interleaved.into_iter().cycle().take(count).collect()
}

/// The scalars, the points and the sum of the products, by additions alone.
fn split(products: &[Product]) -> (Vec<Scalar>, Vec<DecafPoint>, DecafPoint) {
    let scalars = products.iter().map(|p| p.scalar).collect();
    let points = products.iter().map(|p| p.point).collect();
    let sum = products
        .iter()
        .fold(DecafPoint::identity(), |sum, p| sum + p.product);
    (scalars, points, sum)
}

/// Asserts that two elements are equal, as elements and on the wire.
#[track_caller]
fn assert_same(actual: &DecafPoint, expected: &DecafPoint, size: usize) {
    assert_eq!(actual, expected, "size {}", size);
    assert_eq!(actual.compress(), expected.compress(), "size {}", size);
}

// ------------------------------------------------------------------------
// Sums of products
// ------------------------------------------------------------------------

/// Sizes on both sides of every switch of algorithm or of digit width in
/// the variable-time sum, and the small ones.
const SIZES: [usize; 19] = [
    0, 1, 2, 3, 4, 7, 16, 31, 100, 189, 300, 349, 350, 351, 364, 365, 600, 949, 950,
];

#[test]
fn constant_time_sums() {
    let all = products(950);
    for size in SIZES {
        let (scalars, points, expected) = split(&all[..size]);

        assert_same(
            &DecafPoint::multiscalar_mul(&scalars, &points),
            &expected,
            size,
        );
    }
}

#[test]
fn variable_time_sums() {
    let all = products(1000);
    for size in SIZES.into_iter().chain([1000]) {
        let (scalars, points, expected) = split(&all[..size]);

        assert_same(
            &DecafPoint::vartime_multiscalar_mul(&scalars, &points),
            &expected,
            size,
        );

        // The same sum with the points decoded as it goes.
        let encodings: Vec<CompressedDecaf> = points.iter().map(|P| P.compress()).collect();
        let sum = DecafPoint::optional_multiscalar_mul(
            &scalars,
            encodings.iter().map(|encoding| encoding.decompress()),
        );
        assert_same(&sum.expect("every encoding is valid"), &expected, size);
    }
}

#[test]
fn sums_take_values_and_references() {
    let (scalars, points, expected) = split(&products(12));

    let sums = [
        DecafPoint::multiscalar_mul(&scalars, &points),
        DecafPoint::multiscalar_mul(scalars.iter(), points.iter()),
        DecafPoint::multiscalar_mul(scalars.clone(), points.clone()),
        DecafPoint::multiscalar_mul(scalars.iter().copied(), points.iter().copied()),
        DecafPoint::vartime_multiscalar_mul(&scalars, &points),
        DecafPoint::vartime_multiscalar_mul(scalars.iter(), points.clone()),
        DecafPoint::vartime_multiscalar_mul(scalars.clone(), points.iter()),
    ];
    for sum in sums {
        assert_same(&sum, &expected, 12);
    }

    // Scalars computed on the fly: the sum with every scalar negated.
    let negated = DecafPoint::multiscalar_mul(scalars.iter().map(|s| -s), &points);
    assert_same(&negated, &-expected, 12);
    let negated = DecafPoint::vartime_multiscalar_mul(scalars.iter().map(|s| -s), &points);
    assert_same(&negated, &-expected, 12);
}

#[test]
fn sums_with_a_point_that_does_not_decode() {
    // One size for Straus's method and one for Pippenger's.
    for size in [5, 400] {
        let (scalars, points, _) = split(&products(size));
        let mut encodings: Vec<CompressedDecaf> = points.iter().map(|P| P.compress()).collect();

        for bad in [0, size / 2, size - 1] {
            let good = encodings[bad];
            // p - 1 is a canonical field element and not the encoding of an element.
            let mut not_an_encoding = [0xffu8; 56];
            not_an_encoding[0] = 0xfe;
            not_an_encoding[28] = 0xfe;
            encodings[bad] = CompressedDecaf(not_an_encoding);
            assert!(encodings[bad].decompress().is_none());

            let sum = DecafPoint::optional_multiscalar_mul(
                &scalars,
                encodings.iter().map(|encoding| encoding.decompress()),
            );
            assert!(sum.is_none(), "size {}, position {}", size, bad);
            encodings[bad] = good;
        }
    }
}

#[test]
#[should_panic(expected = "one scalar is needed for each point")]
fn constant_time_sum_with_a_scalar_too_many() {
    let (scalars, points, _) = split(&products(4));
    let _ = DecafPoint::multiscalar_mul(&scalars, &points[..3]);
}

#[test]
#[should_panic(expected = "one scalar is needed for each point")]
fn constant_time_sum_with_a_point_too_many() {
    let (scalars, points, _) = split(&products(4));
    let _ = DecafPoint::multiscalar_mul(&scalars[..3], &points);
}

#[test]
#[should_panic(expected = "one scalar is needed for each point")]
fn variable_time_sum_with_a_scalar_too_many() {
    let (scalars, points, _) = split(&products(4));
    let _ = DecafPoint::vartime_multiscalar_mul(&scalars, &points[..3]);
}

#[test]
#[should_panic(expected = "one scalar is needed for each point")]
fn variable_time_sum_with_a_point_too_many() {
    let (scalars, points, _) = split(&products(4));
    let _ = DecafPoint::vartime_multiscalar_mul(&scalars[..3], &points);
}

#[test]
#[should_panic(expected = "one scalar is needed for each point")]
fn optional_sum_with_a_point_too_many() {
    let (scalars, points, _) = split(&products(4));
    let _ = DecafPoint::optional_multiscalar_mul(&scalars[..3], points.into_iter().map(Some));
}

#[test]
#[should_panic(expected = "the number of scalars must be known exactly")]
fn sum_of_scalars_of_unknown_number() {
    let (scalars, points, _) = split(&products(4));
    // A filter cannot say how many items it will let through.
    let _ = DecafPoint::multiscalar_mul(scalars.iter().filter(|_| true), &points);
}

#[test]
#[should_panic(expected = "the number of points must be known exactly")]
fn sum_of_points_of_unknown_number() {
    let (scalars, points, _) = split(&products(4));
    let _ = DecafPoint::vartime_multiscalar_mul(&scalars, points.iter().filter(|_| true));
}

// ------------------------------------------------------------------------
// Sums with precomputed points
// ------------------------------------------------------------------------

#[test]
fn precomputed_sums_of_static_points() {
    let all = products(120);
    for size in [0, 1, 2, 3, 17, 120] {
        let (scalars, points, expected) = split(&all[..size]);
        let precomputation = VartimeDecafPrecomputation::new(&points);

        assert_same(
            &precomputation.vartime_multiscalar_mul(&scalars),
            &expected,
            size,
        );
    }
}

#[test]
fn precomputed_sums_of_dynamic_points() {
    let all = products(120);
    let precomputation = VartimeDecafPrecomputation::new([DECAF_BASEPOINT_POINT; 0]);
    for size in [0, 1, 2, 3, 17, 120] {
        let (scalars, points, expected) = split(&all[..size]);

        let sum =
            precomputation.vartime_mixed_multiscalar_mul([Scalar::ZERO; 0], &scalars, &points);
        assert_same(&sum, &expected, size);
    }
}

#[test]
fn precomputed_sums_of_static_and_dynamic_points() {
    let all = products(200);
    for (static_count, dynamic_count) in [(1, 1), (1, 3), (3, 1), (8, 8), (60, 140), (140, 60)] {
        let size = static_count + dynamic_count;
        let (static_scalars, static_points, static_sum) = split(&all[..static_count]);
        let (dynamic_scalars, dynamic_points, dynamic_sum) = split(&all[static_count..size]);
        let expected = static_sum + dynamic_sum;
        let precomputation = VartimeDecafPrecomputation::new(&static_points);

        let sum = precomputation.vartime_mixed_multiscalar_mul(
            &static_scalars,
            &dynamic_scalars,
            &dynamic_points,
        );
        assert_same(&sum, &expected, size);

        // With the dynamic points decoded as it goes.
        let encodings: Vec<CompressedDecaf> = dynamic_points.iter().map(|P| P.compress()).collect();
        let sum = precomputation.optional_mixed_multiscalar_mul(
            &static_scalars,
            &dynamic_scalars,
            encodings.iter().map(|encoding| encoding.decompress()),
        );
        assert_same(&sum.expect("every encoding is valid"), &expected, size);

        // One of them missing.
        let sum = precomputation.optional_mixed_multiscalar_mul(
            &static_scalars,
            &dynamic_scalars,
            dynamic_points
                .iter()
                .enumerate()
                .map(|(i, P)| if i == 0 { None } else { Some(*P) }),
        );
        assert!(sum.is_none());
    }
}

#[test]
fn one_precomputation_for_many_sums() {
    let all = products(160);
    // The static points are those of the first sixteen products; the scalars change.
    let (_, static_points, _) = split(&all[..16]);
    let precomputation = VartimeDecafPrecomputation::new(&static_points);

    for round in 0..4 {
        let factor = Scalar::from(3u8 + round);
        let (scalars, _, static_sum) = split(&all[..16]);
        let scaled: Vec<Scalar> = scalars.iter().map(|s| s * factor).collect();
        let (dynamic_scalars, dynamic_points, dynamic_sum) =
            split(&all[16 + 36 * round as usize..52 + 36 * round as usize]);

        // The static part of the expected sum is the model's sum added to itself
        // `factor` times.
        let mut expected = dynamic_sum;
        for _ in 0..3 + round {
            expected += static_sum;
        }

        let sum = precomputation.vartime_mixed_multiscalar_mul(
            &scaled,
            &dynamic_scalars,
            &dynamic_points,
        );
        assert_same(&sum, &expected, 52);
    }
}

#[test]
#[should_panic(expected = "one scalar is needed for each static point")]
fn precomputed_sum_with_a_static_scalar_missing() {
    let (scalars, points, _) = split(&products(4));
    let precomputation = VartimeDecafPrecomputation::new(&points);
    let _ = precomputation.vartime_multiscalar_mul(&scalars[..3]);
}

#[test]
#[should_panic(expected = "one scalar is needed for each static point")]
fn precomputed_sum_with_a_static_scalar_too_many() {
    let (scalars, points, _) = split(&products(4));
    let precomputation = VartimeDecafPrecomputation::new(&points[..3]);
    let _ = precomputation.vartime_multiscalar_mul(&scalars);
}

#[test]
#[should_panic(expected = "one scalar is needed for each dynamic point")]
fn precomputed_sum_with_a_dynamic_scalar_missing() {
    let (scalars, points, _) = split(&products(4));
    let precomputation = VartimeDecafPrecomputation::new(&points[..1]);
    let _ =
        precomputation.vartime_mixed_multiscalar_mul(&scalars[..1], &scalars[1..3], &points[1..]);
}

#[test]
#[should_panic(expected = "one scalar is needed for each dynamic point")]
fn precomputed_sum_with_a_dynamic_scalar_too_many() {
    let (scalars, points, _) = split(&products(4));
    let precomputation = VartimeDecafPrecomputation::new(&points[..1]);
    let _ =
        precomputation.vartime_mixed_multiscalar_mul(&scalars[..1], &scalars[1..], &points[1..3]);
}

// ------------------------------------------------------------------------
// a·A + b·B for the generator B
// ------------------------------------------------------------------------

#[test]
fn double_base_products() {
    let variable = variable_base_products();
    let fixed = basepoint_products();
    for (a_times_A, b_times_B) in variable.iter().zip(fixed.iter()) {
        let expected = a_times_A.product + b_times_B.product;

        let sum = DecafPoint::vartime_double_scalar_mul_basepoint(
            &a_times_A.scalar,
            &a_times_A.point,
            &b_times_B.scalar,
        );
        assert_same(&sum, &expected, 2);
    }

    // One term at a time.
    let zero = Scalar::ZERO;
    for case in &variable {
        let sum = DecafPoint::vartime_double_scalar_mul_basepoint(&case.scalar, &case.point, &zero);
        assert_same(&sum, &case.product, 1);
    }
    for case in &fixed {
        let sum = DecafPoint::vartime_double_scalar_mul_basepoint(
            &zero,
            &variable[0].point,
            &case.scalar,
        );
        assert_same(&sum, &case.product, 1);
    }
    assert!(
        DecafPoint::vartime_double_scalar_mul_basepoint(&zero, &variable[0].point, &zero)
            .is_identity()
    );
}

// ------------------------------------------------------------------------
// Basepoint tables
// ------------------------------------------------------------------------

#[cfg(feature = "precomputed-tables")]
mod basepoint_tables {
    use super::*;

    use decaf448::constants::DECAF_BASEPOINT_TABLE;
    use decaf448::decaf::DecafBasepointTable;
    use decaf448::traits::BasepointTable;

    #[test]
    fn multiples_of_the_generator() {
        let built = DecafBasepointTable::create(&DECAF_BASEPOINT_POINT);
        assert_eq!(built.basepoint(), DECAF_BASEPOINT_POINT);
        assert_eq!(DECAF_BASEPOINT_TABLE.basepoint(), DECAF_BASEPOINT_POINT);

        for case in basepoint_products() {
            let k = &case.scalar;
            assert_same(&(DECAF_BASEPOINT_TABLE * k), &case.product, 1);
            assert_same(&(k * DECAF_BASEPOINT_TABLE), &case.product, 1);
            assert_same(&DECAF_BASEPOINT_TABLE.mul_base(k), &case.product, 1);
            assert_same(&DecafPoint::mul_base(k), &case.product, 1);
            assert_same(&built.mul_base(k), &case.product, 1);
        }
    }

    #[test]
    fn small_multiples_of_the_generator() {
        // RFC 9496, Appendix B.1: the multiples 0 to 15.
        let cases: Vec<_> =
            common::cases(include_str!("vectors/decaf_basepoint_multiples.txt")).collect();
        assert_eq!(cases.len(), 16, "unexpected number of cases");
        for (k, case) in cases.iter().enumerate() {
            case.expect_fields(2);
            let product = DECAF_BASEPOINT_TABLE * &Scalar::from(k as u64);
            assert_eq!(
                product.compress(),
                CompressedDecaf(case.bytes(1)),
                "k = {}",
                k
            );
        }
    }

    #[test]
    fn tables_of_other_elements() {
        for case in variable_base_products().iter().take(12) {
            let table = DecafBasepointTable::create(&case.point);
            assert_eq!(table.basepoint(), case.point);
            assert_same(&(&table * &case.scalar), &case.product, 1);
            assert_same(&(&case.scalar * &table), &case.product, 1);
            assert_same(&table.mul_base(&case.scalar), &case.product, 1);
        }
    }
}
