//! One workload through the public API, with the same answers on every
//! backend.
//!
//! The crate computes its scalar multiplications on one of two backends,
//! and which one depends on the target, on the compiler flags and on the
//! processor.  Each section below runs one kind of scalar multiplication on
//! inputs drawn from a fixed SHAKE256 stream, and checks the results twice:
//!
//! * against a sum taken bit by bit with the addition of elements and
//!   nothing else, which no backend has a part in;
//! * as a digest of their encodings, against a value frozen in this file.
//!
//! The digests are the point of the file.  They were computed once, and the
//! file is meant to be run in every configuration: natively, on x86_64 with
//! the backend chosen at run time, and on x86_64 with AVX2 enabled at
//! compile time.  A test that passes in all of them shows that the builds
//! produce the same bytes, whatever backend each one ran on, and the last
//! test of the file refuses to let a build for AVX2 pass on the serial
//! code.  In a build that chooses at run time on a processor with AVX2,
//! where the unit tests of the vector code are not compiled, this is one of
//! the few places that send the shapes below through it.
//!
//! The inputs are the awkward ones: scalars whose digits sit on the edges
//! of every recoding in use (radix 2^w for w from 4 to 8, and the
//! non-adjacent forms of width 5 and 8), small and negated scalars, the
//! identity, the generator, and both representatives of an element; the
//! sums have the sizes on both sides of the switch from Straus's method to
//! Pippenger's (350) and of each change of Pippenger's digit width that the
//! public API can reach (365 and 950).
//!
//! A digest depends on the encodings of the results only, so it is the same
//! in every feature set: `mul_base` and a·A + b·B give the same elements
//! with and without the constant tables.
//!
//! # Regenerating the digests
//!
//! Nothing here should ever need it, since a change of any digest is a
//! change of what the crate computes.  If the workload itself is changed:
//!
//! ```text
//! cargo test -p decaf448 --all-features --test avx2_parity_digest -- \
//!     --ignored --nocapture print_the_digests
//! ```
//!
//! prints the new values, to be pasted into the tests below.  Run it on the
//! serial backend (any target but x86_64), and then run the file in the
//! three configurations.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use decaf448::constants::{DECAF_BASEPOINT_COMPRESSED, DECAF_BASEPOINT_POINT};
use decaf448::traits::Identity;
use decaf448::{DecafPoint, Scalar};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake256, Shake256Reader};

#[cfg(feature = "alloc")]
use decaf448::decaf::VartimeDecafPrecomputation;
#[cfg(feature = "alloc")]
use decaf448::traits::{MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul};

// ------------------------------------------------------------------------
// Inputs
// ------------------------------------------------------------------------

/// The stream of bytes that the inputs of one section are made of.
struct Inputs(Shake256Reader);

impl Inputs {
    fn new(section: &str) -> Inputs {
        let mut xof = Shake256::default();
        xof.update(b"decaf448 tests/avx2_parity_digest.rs");
        xof.update(&[0]);
        xof.update(section.as_bytes());
        Inputs(xof.finalize_xof())
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.0.read(&mut out);
        out
    }

    /// A number below `n`.  It is not uniform, and does not have to be.
    fn below(&mut self, n: usize) -> usize {
        u32::from_le_bytes(self.bytes::<4>()) as usize % n
    }

    fn uniform_scalar(&mut self) -> Scalar {
        Scalar::from_bytes_mod_order_wide(&self.bytes::<112>())
    }

    fn power_of_two(&mut self) -> Scalar {
        let k = self.below(446);
        let mut bytes = [0u8; 56];
        bytes[k / 8] = 1 << (k % 8);
        Scalar::from_bytes_mod_order(bytes)
    }

    /// A scalar: uniform, or of one of the shapes that the recodings treat
    /// in a way of their own.
    fn scalar(&mut self) -> Scalar {
        match self.below(16) {
            0..=5 => self.uniform_scalar(),
            6 => Scalar::from(self.below(1 << 16) as u64),
            7 => -Scalar::from(self.below(1 << 16) as u64),
            8 => [Scalar::ZERO, Scalar::ONE, -Scalar::ONE][self.below(3)],
            9 => self.power_of_two(),
            10 => self.power_of_two() - Scalar::ONE,
            11 => -self.power_of_two(),
            _ => {
                // The same digit in every position, for a digit at the
                // edge of the signed range of its radix: it is recoded
                // with a carry everywhere, or nowhere.
                let w = 4 + self.below(5);
                let half = 1u16 << (w - 1);
                let digit = [half - 1, half, half + 1, (1 << w) - 1][self.below(4)];
                let s = repeated_digit(w, digit);
                if self.below(2) == 0 {
                    s
                } else {
                    -s
                }
            }
        }
    }

    fn uniform_point(&mut self) -> DecafPoint {
        DecafPoint::from_uniform_bytes(&self.bytes::<112>())
    }

    /// An element: a uniform one, or one that the crate may hold in a
    /// particular way.
    fn point(&mut self) -> DecafPoint {
        match self.below(12) {
            0..=6 => self.uniform_point(),
            7 => DecafPoint::identity(),
            8 => DECAF_BASEPOINT_POINT,
            // What the decoder makes of an encoding need not be the
            // representative that was encoded.
            9 => self
                .uniform_point()
                .compress()
                .decompress()
                .expect("an encoding decodes"),
            10 => -self.uniform_point(),
            _ => DECAF_BASEPOINT_COMPRESSED
                .decompress()
                .expect("the encoding of the generator decodes"),
        }
    }

    #[cfg(feature = "alloc")]
    fn scalars(&mut self, count: usize) -> Vec<Scalar> {
        (0..count).map(|_| self.scalar()).collect()
    }

    #[cfg(feature = "alloc")]
    fn points(&mut self, count: usize) -> Vec<DecafPoint> {
        (0..count).map(|_| self.point()).collect()
    }
}

/// The scalar whose digits in radix 2^w are all `digit`, over the low 440
/// bits, which keeps it below the order of the group.
fn repeated_digit(w: usize, digit: u16) -> Scalar {
    let mut bytes = [0u8; 56];
    for position in 0..440 / w {
        for bit in 0..w {
            if (digit >> bit) & 1 == 1 {
                let k = position * w + bit;
                bytes[k / 8] |= 1 << (k % 8);
            }
        }
    }
    Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)).expect("below 2^440")
}

// ------------------------------------------------------------------------
// The reference and the digest
// ------------------------------------------------------------------------

/// The sum of the products of the scalars and the elements, bit by bit: one
/// doubling for each bit position and one addition for each bit that is
/// set.
///
/// The doubling is an addition too.  Additions of elements are serial code
/// on every backend, and nothing else is used: no scalar multiplication, no
/// table, no recoding.
fn reference(scalars: &[Scalar], points: &[DecafPoint]) -> DecafPoint {
    assert_eq!(scalars.len(), points.len());

    let mut sum = DecafPoint::identity();
    for position in (0..448).rev() {
        sum += sum;
        for (s, P) in scalars.iter().zip(points) {
            if (s.as_bytes()[position / 8] >> (position % 8)) & 1 == 1 {
                sum += P;
            }
        }
    }
    sum
}

/// The digest of the results of one section.
struct Results(Shake256);

impl Results {
    fn new(section: &str) -> Results {
        let mut xof = Shake256::default();
        xof.update(section.as_bytes());
        xof.update(&[0]);
        Results(xof)
    }

    /// Takes a result in, after checking it against the expected element,
    /// as elements and on the wire.
    #[track_caller]
    fn check(&mut self, actual: &DecafPoint, expected: &DecafPoint, case: &str) {
        assert_eq!(actual, expected, "{}", case);
        assert_eq!(actual.compress(), expected.compress(), "{}", case);
        self.0.update(actual.compress().as_bytes());
    }

    /// Takes in the fact that a sum had no value.
    #[cfg(feature = "alloc")]
    fn nothing(&mut self) {
        self.0.update(&[0xff]);
    }

    fn finish(self) -> String {
        let mut digest = [0u8; 32];
        self.0.finalize_xof().read(&mut digest);
        hex::encode(digest)
    }
}

// ------------------------------------------------------------------------
// The sections
// ------------------------------------------------------------------------

/// `point * scalar`, in both orders and in place.
fn variable_base() -> String {
    let mut inputs = Inputs::new("variable base");
    let mut results = Results::new("variable base");
    for i in 0..160 {
        let (P, s) = (inputs.point(), inputs.scalar());
        let expected = reference(&[s], &[P]);
        let case = format!("product {}", i);

        results.check(&(P * s), &expected, &case);
        assert_eq!(s * P, expected, "{}", case);
        let mut in_place = P;
        in_place *= s;
        assert_eq!(in_place, expected, "{}", case);
    }
    results.finish()
}

/// Multiples of the generator: through `mul_base`, which reads a table of
/// the serial backend if there is one, and as a product like any other.
fn generator() -> String {
    let mut inputs = Inputs::new("generator");
    let mut results = Results::new("generator");
    for i in 0..120 {
        let s = inputs.scalar();
        let expected = reference(&[s], &[DECAF_BASEPOINT_POINT]);
        let case = format!("multiple {}", i);

        results.check(&DecafPoint::mul_base(&s), &expected, &case);
        results.check(&(DECAF_BASEPOINT_POINT * s), &expected, &case);

        #[cfg(feature = "precomputed-tables")]
        assert_eq!(
            decaf448::constants::DECAF_BASEPOINT_TABLE * &s,
            expected,
            "{}",
            case
        );
    }
    results.finish()
}

/// a·A + b·B for the generator B.
fn double_base() -> String {
    let mut inputs = Inputs::new("double base");
    let mut results = Results::new("double base");
    for i in 0..160 {
        let (a, A, b) = (inputs.scalar(), inputs.point(), inputs.scalar());
        let expected = reference(&[a, b], &[A, DECAF_BASEPOINT_POINT]);
        let sum = DecafPoint::vartime_double_scalar_mul_basepoint(&a, &A, &b);
        results.check(&sum, &expected, &format!("combination {}", i));
    }
    results.finish()
}

/// The constant-time sums of products.
#[cfg(feature = "alloc")]
fn constant_time_sums() -> String {
    let mut inputs = Inputs::new("constant-time sums");
    let mut results = Results::new("constant-time sums");
    for size in [0, 1, 2, 3, 9, 40, 130, 351] {
        let (scalars, points) = (inputs.scalars(size), inputs.points(size));
        let expected = reference(&scalars, &points);
        let sum = DecafPoint::multiscalar_mul(&scalars, &points);
        results.check(&sum, &expected, &format!("size {}", size));
    }
    results.finish()
}

/// The variable-time sums of products: Straus's method below 350 products,
/// Pippenger's from there on, with digits of 6 bits below 365 products, of
/// 7 below 950 and of 8 from there on.
#[cfg(feature = "alloc")]
fn variable_time_sums() -> String {
    let mut inputs = Inputs::new("variable-time sums");
    let mut results = Results::new("variable-time sums");
    for size in [
        0, 1, 2, 3, 9, 40, 130, 349, 350, 351, 364, 365, 366, 949, 950, 951,
    ] {
        let (scalars, points) = (inputs.scalars(size), inputs.points(size));
        let expected = reference(&scalars, &points);
        let case = format!("size {}", size);

        let sum = DecafPoint::vartime_multiscalar_mul(&scalars, &points);
        results.check(&sum, &expected, &case);

        let sum = DecafPoint::optional_multiscalar_mul(&scalars, points.iter().map(|P| Some(*P)));
        results.check(&sum.expect("no point is missing"), &expected, &case);

        // A missing point, wherever it is, leaves no sum.
        if size > 0 {
            let gap = inputs.below(size);
            let with_a_gap = points
                .iter()
                .enumerate()
                .map(|(i, P)| if i == gap { None } else { Some(*P) });
            assert!(
                DecafPoint::optional_multiscalar_mul(&scalars, with_a_gap).is_none(),
                "{}",
                case
            );
            results.nothing();
        }
    }

    // The same digit in every position of every scalar, at the sizes that
    // select each digit width of Pippenger's method, for the digits at the
    // edge of that width.
    for (size, w) in [(351, 6), (366, 7), (951, 8)] {
        let half = 1u16 << (w - 1);
        for digit in [half - 1, half, half + 1] {
            let scalars: Vec<Scalar> = (0..size)
                .map(|i| {
                    let s = repeated_digit(w, digit);
                    if i % 2 == 0 {
                        s
                    } else {
                        -s
                    }
                })
                .collect();
            let points = inputs.points(size);
            let expected = reference(&scalars, &points);
            let sum = DecafPoint::vartime_multiscalar_mul(&scalars, &points);
            results.check(&sum, &expected, &format!("size {}, digit {}", size, digit));
        }
    }
    results.finish()
}

/// The sums with tables of static points.
#[cfg(feature = "alloc")]
fn precomputed_sums() -> String {
    let mut inputs = Inputs::new("precomputed sums");
    let mut results = Results::new("precomputed sums");
    for (static_count, dynamic_count) in [(0, 0), (1, 0), (0, 1), (2, 3), (9, 6), (30, 12)] {
        let static_points = inputs.points(static_count);
        let precomputation = VartimeDecafPrecomputation::new(&static_points);

        // One precomputation serves several sums.
        for round in 0..3 {
            let static_scalars = inputs.scalars(static_count);
            let dynamic_scalars = inputs.scalars(dynamic_count);
            let dynamic_points = inputs.points(dynamic_count);
            let case = format!(
                "{} static, {} dynamic, round {}",
                static_count, dynamic_count, round
            );

            let all_scalars = [static_scalars.as_slice(), dynamic_scalars.as_slice()].concat();
            let all_points = [static_points.as_slice(), dynamic_points.as_slice()].concat();
            let expected = reference(&all_scalars, &all_points);

            let sum = precomputation.vartime_mixed_multiscalar_mul(
                &static_scalars,
                &dynamic_scalars,
                &dynamic_points,
            );
            results.check(&sum, &expected, &case);

            let sum = precomputation.optional_mixed_multiscalar_mul(
                &static_scalars,
                &dynamic_scalars,
                dynamic_points.iter().map(|P| Some(*P)),
            );
            results.check(&sum.expect("no point is missing"), &expected, &case);

            if dynamic_count > 0 {
                let gap = inputs.below(dynamic_count);
                let with_a_gap =
                    dynamic_points
                        .iter()
                        .enumerate()
                        .map(|(i, P)| if i == gap { None } else { Some(*P) });
                let sum = precomputation.optional_mixed_multiscalar_mul(
                    &static_scalars,
                    &dynamic_scalars,
                    with_a_gap,
                );
                assert!(sum.is_none(), "{}", case);
                results.nothing();
            }

            // The static points alone.
            let sum = precomputation.vartime_multiscalar_mul(&static_scalars);
            let expected = reference(&static_scalars, &static_points);
            results.check(&sum, &expected, &case);
        }
    }
    results.finish()
}

// ------------------------------------------------------------------------
// The tests
// ------------------------------------------------------------------------

#[test]
fn products_of_points_and_scalars() {
    assert_eq!(
        variable_base(),
        "4cf749b5833aae49e389abadbc01b3c435a1ddd3fc3a2fbf51b12bd8d4056c3f"
    );
}

#[test]
fn multiples_of_the_generator() {
    assert_eq!(
        generator(),
        "12ff292e7def3d77a9704d250bef6856b2af8b29481fcb3123caa661fdd0461f"
    );
}

#[test]
fn double_base_combinations() {
    assert_eq!(
        double_base(),
        "b2a02d0b2dc23ebe63afbbaa0d87c93268570e27c2f33551fb065e1f16d1f2a1"
    );
}

#[cfg(feature = "alloc")]
#[test]
fn sums_in_constant_time() {
    assert_eq!(
        constant_time_sums(),
        "9fd5fca91d667ab7d34ce382e2a586abd1348401b0254366b0e8b540fcbee8ee"
    );
}

#[cfg(feature = "alloc")]
#[test]
fn sums_in_variable_time() {
    assert_eq!(
        variable_time_sums(),
        "b6ee2275f394ad71a22c768b8f0968fb0ca8ad3acc9f07afbad550f4a2e0de2d"
    );
}

#[cfg(feature = "alloc")]
#[test]
fn sums_with_precomputation() {
    assert_eq!(
        precomputed_sums(),
        "6b4914ea6952ff92640ce817637ea7f3cc49f7e1b2d1fc70585b19eb633c6045"
    );
}

/// Prints the digests in the form of the tests above.  See the top of the
/// file for when and how to run it.
#[test]
#[ignore = "prints the digests; it checks nothing"]
fn print_the_digests() {
    println!("backend: {}", decaf448::__internals::selected_backend());
    println!("variable_base        {}", variable_base());
    println!("generator            {}", generator());
    println!("double_base          {}", double_base());
    #[cfg(feature = "alloc")]
    {
        println!("constant_time_sums   {}", constant_time_sums());
        println!("variable_time_sums   {}", variable_time_sums());
        println!("precomputed_sums     {}", precomputed_sums());
    }
}

/// In a build that enables AVX2 for the whole crate the tests above are
/// meant to run on the vector backend.  If the selection fell back to the
/// serial one they would pass all the same, having compared the serial
/// code with itself.
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    not(decaf448_backend = "serial")
))]
#[test]
fn a_build_for_avx2_computes_the_digests_on_the_vector_backend() {
    assert_eq!(decaf448::__internals::selected_backend(), "avx2");
}

/// Where the vector backend is not compiled, the digests are those of the
/// serial one: the values that were frozen.
#[cfg(not(all(target_arch = "x86_64", not(decaf448_backend = "serial"))))]
#[test]
fn without_the_vector_code_the_digests_are_those_of_the_serial_backend() {
    assert_eq!(decaf448::__internals::selected_backend(), "serial");
}
