//! Scalar helpers shared by the proofs: vector polynomials, powers of a
//! scalar and their sums, and reading fixed-size chunks of an encoding.

#![deny(missing_docs)]
#![allow(non_snake_case)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use decaf448::scalar::Scalar;
use zeroize::Zeroize;

use crate::inner_product_proof::inner_product;

/// A vector polynomial of degree 1, \\(\mathbf{a} + \mathbf{b} \cdot x\\):
/// its coefficients are vectors of scalars.
pub struct VecPoly1(pub Vec<Scalar>, pub Vec<Scalar>);

/// A vector polynomial of degree 3,
/// \\(\mathbf{a} + \mathbf{b} \cdot x + \mathbf{c} \cdot x^2 + \mathbf{d} \cdot x^3 \\).
#[cfg(feature = "yoloproofs")]
// Used by the `r1cs` module only, which needs `std` as well.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub struct VecPoly3(
    pub Vec<Scalar>,
    pub Vec<Scalar>,
    pub Vec<Scalar>,
    pub Vec<Scalar>,
);

/// A scalar polynomial of degree 2, \\(a + b \cdot x + c \cdot x^2\\).
pub struct Poly2(pub Scalar, pub Scalar, pub Scalar);

/// A scalar polynomial of degree 6 with no constant term,
/// \\(a \cdot x + b \cdot x^2 + c \cdot x^3 + d \cdot x^4 + e \cdot x^5 + f \cdot x^6\\).
#[cfg(feature = "yoloproofs")]
// Used by the `r1cs` module only, which needs `std` as well.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub struct Poly6 {
    /// The coefficient of \\(x\\).
    pub t1: Scalar,
    /// The coefficient of \\(x^2\\).
    pub t2: Scalar,
    /// The coefficient of \\(x^3\\).
    pub t3: Scalar,
    /// The coefficient of \\(x^4\\).
    pub t4: Scalar,
    /// The coefficient of \\(x^5\\).
    pub t5: Scalar,
    /// The coefficient of \\(x^6\\).
    pub t6: Scalar,
}

/// An iterator over the powers \\(1, x, x^2, \ldots\\) of a `Scalar`.
///
/// It never ends.  The `exp_iter` function creates it.
pub struct ScalarExp {
    x: Scalar,
    next_exp_x: Scalar,
}

impl Iterator for ScalarExp {
    type Item = Scalar;

    fn next(&mut self) -> Option<Scalar> {
        let exp_x = self.next_exp_x;
        self.next_exp_x *= self.x;
        Some(exp_x)
    }

    // Unbounded, so that `take(n)` reports exactly `n`: the multiscalar
    // functions insist on exact lengths.
    fn size_hint(&self) -> (usize, Option<usize>) {
        (usize::MAX, None)
    }
}

/// Returns the powers of `x` as an iterator, starting with \\(x^0 = 1\\).
pub fn exp_iter(x: Scalar) -> ScalarExp {
    let next_exp_x = Scalar::ONE;
    ScalarExp { x, next_exp_x }
}

/// Add two vectors of the same length entry by entry.
///
/// Panics if the lengths differ.
pub fn add_vec(a: &[Scalar], b: &[Scalar]) -> Vec<Scalar> {
    if a.len() != b.len() {
        panic!("add_vec(a,b): lengths of vectors do not match");
    }
    a.iter().zip(b.iter()).map(|(a_i, b_i)| a_i + b_i).collect()
}

impl VecPoly1 {
    /// The zero polynomial with vectors of length `n`.
    pub fn zero(n: usize) -> Self {
        VecPoly1(vec![Scalar::ZERO; n], vec![Scalar::ZERO; n])
    }

    /// The inner product of two vector polynomials, a scalar polynomial of
    /// degree 2.
    pub fn inner_product(&self, rhs: &VecPoly1) -> Poly2 {
        // Karatsuba: the middle coefficient costs one inner product
        // instead of two.
        let l = self;
        let r = rhs;

        let t0 = inner_product(&l.0, &r.0);
        let t2 = inner_product(&l.1, &r.1);

        let l0_plus_l1 = add_vec(&l.0, &l.1);
        let r0_plus_r1 = add_vec(&r.0, &r.1);

        let t1 = inner_product(&l0_plus_l1, &r0_plus_r1) - t0 - t2;

        Poly2(t0, t1, t2)
    }

    /// The value of the polynomial at `x`, a vector.
    pub fn eval(&self, x: Scalar) -> Vec<Scalar> {
        self.0
            .iter()
            .zip(self.1.iter())
            .map(|(a_i, b_i)| a_i + b_i * x)
            .collect()
    }
}

#[cfg(feature = "yoloproofs")]
// Used by the `r1cs` module only, which needs `std` as well.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
impl VecPoly3 {
    /// The zero polynomial with vectors of length `n`.
    pub fn zero(n: usize) -> Self {
        VecPoly3(
            vec![Scalar::ZERO; n],
            vec![Scalar::ZERO; n],
            vec![Scalar::ZERO; n],
            vec![Scalar::ZERO; n],
        )
    }

    /// The inner product of `lhs` and `rhs`, for operands of which
    ///
    /// - `lhs.0` is zero, and
    /// - `rhs.2` is zero,
    ///
    /// as is the case in the constraint system proof.  Neither is checked:
    /// the terms they would contribute are simply left out.
    pub fn special_inner_product(lhs: &Self, rhs: &Self) -> Poly6 {
        let t1 = inner_product(&lhs.1, &rhs.0);
        let t2 = inner_product(&lhs.1, &rhs.1) + inner_product(&lhs.2, &rhs.0);
        let t3 = inner_product(&lhs.2, &rhs.1) + inner_product(&lhs.3, &rhs.0);
        let t4 = inner_product(&lhs.1, &rhs.3) + inner_product(&lhs.3, &rhs.1);
        let t5 = inner_product(&lhs.2, &rhs.3);
        let t6 = inner_product(&lhs.3, &rhs.3);

        Poly6 {
            t1,
            t2,
            t3,
            t4,
            t5,
            t6,
        }
    }

    /// The value of the polynomial at `x`, a vector.
    pub fn eval(&self, x: Scalar) -> Vec<Scalar> {
        // Horner's rule, entry by entry.
        self.0
            .iter()
            .zip(self.1.iter())
            .zip(self.2.iter().zip(self.3.iter()))
            .map(|((a_i, b_i), (c_i, d_i))| a_i + x * (b_i + x * (c_i + x * d_i)))
            .collect()
    }
}

impl Poly2 {
    /// The value of the polynomial at `x`.
    pub fn eval(&self, x: Scalar) -> Scalar {
        self.0 + x * (self.1 + x * self.2)
    }
}

#[cfg(feature = "yoloproofs")]
// Used by the `r1cs` module only, which needs `std` as well.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
impl Poly6 {
    /// The value of the polynomial at `x`.
    pub fn eval(&self, x: Scalar) -> Scalar {
        x * (self.t1 + x * (self.t2 + x * (self.t3 + x * (self.t4 + x * (self.t5 + x * self.t6)))))
    }
}

// The polynomials of a prover have secret coefficients: wipe them when
// they go out of scope.

impl Drop for VecPoly1 {
    fn drop(&mut self) {
        for e in self.0.iter_mut() {
            e.zeroize();
        }
        for e in self.1.iter_mut() {
            e.zeroize();
        }
    }
}

impl Drop for Poly2 {
    fn drop(&mut self) {
        self.0.zeroize();
        self.1.zeroize();
        self.2.zeroize();
    }
}

#[cfg(feature = "yoloproofs")]
impl Drop for VecPoly3 {
    fn drop(&mut self) {
        for e in self.0.iter_mut() {
            e.zeroize();
        }
        for e in self.1.iter_mut() {
            e.zeroize();
        }
        for e in self.2.iter_mut() {
            e.zeroize();
        }
        for e in self.3.iter_mut() {
            e.zeroize();
        }
    }
}

#[cfg(feature = "yoloproofs")]
impl Drop for Poly6 {
    fn drop(&mut self) {
        self.t1.zeroize();
        self.t2.zeroize();
        self.t3.zeroize();
        self.t4.zeroize();
        self.t5.zeroize();
        self.t6.zeroize();
    }
}

/// Raises `x` to the power `n` by square-and-multiply, in a time that
/// depends on `n`: between \\(\lg n\\) and \\(2 \lg n\\) scalar
/// multiplications.
pub fn scalar_exp_vartime(x: &Scalar, mut n: u64) -> Scalar {
    let mut result = Scalar::ONE;
    let mut aux = *x; // x, x^2, x^4, x^8, ...
    while n > 0 {
        if n & 1 == 1 {
            result *= aux;
        }
        n >>= 1;
        if n > 0 {
            aux *= aux;
        }
    }
    result
}

/// Takes the sum of the first `n` powers of `x`:
/// \\(1 + x + \cdots + x^{n-1}\\).
///
/// If `n` is a power of 2, this takes \\(2 \lg n\\) multiplications and
/// additions.  Otherwise it falls back to `n` multiplications and
/// additions.  Every call in the Bulletproofs protocols has `n` a power
/// of 2.
pub fn sum_of_powers(x: &Scalar, n: usize) -> Scalar {
    if !n.is_power_of_two() {
        return sum_of_powers_slow(x, n);
    }
    if n == 1 {
        return Scalar::ONE;
    }
    // 1 + x + ... + x^(2m-1) = (1 + x^m)(1 + x + ... + x^(m-1))
    let mut m = n;
    let mut result = Scalar::ONE + x;
    let mut factor = *x;
    while m > 2 {
        factor *= factor;
        result += factor * result;
        m /= 2;
    }
    result
}

/// Takes the sum of the first `n` powers of `x`, one power at a time.
fn sum_of_powers_slow(x: &Scalar, n: usize) -> Scalar {
    exp_iter(*x).take(n).sum()
}

/// Given `data` with `len >= 56`, return the first 56 bytes: the size of
/// an encoded scalar or group element.
///
/// Panics if `data` is shorter.
pub fn read56(data: &[u8]) -> [u8; 56] {
    let mut buf56 = [0u8; 56];
    buf56[..].copy_from_slice(&data[..56]);
    buf56
}

#[cfg(test)]
mod tests {
    use super::*;

    use sha3::Shake256;

    #[test]
    fn exp_2_is_powers_of_2() {
        let exp_2: Vec<_> = exp_iter(Scalar::from(2u64)).take(4).collect();

        assert_eq!(exp_2[0], Scalar::from(1u64));
        assert_eq!(exp_2[1], Scalar::from(2u64));
        assert_eq!(exp_2[2], Scalar::from(4u64));
        assert_eq!(exp_2[3], Scalar::from(8u64));
    }

    #[test]
    fn exp_iter_reports_an_exact_length_once_taken() {
        let powers = exp_iter(Scalar::from(3u64)).take(7);
        assert_eq!(powers.size_hint(), (7, Some(7)));
    }

    #[test]
    fn test_inner_product() {
        let a = vec![
            Scalar::from(1u64),
            Scalar::from(2u64),
            Scalar::from(3u64),
            Scalar::from(4u64),
        ];
        let b = vec![
            Scalar::from(2u64),
            Scalar::from(3u64),
            Scalar::from(4u64),
            Scalar::from(5u64),
        ];
        assert_eq!(Scalar::from(40u64), inner_product(&a, &b));
    }

    #[test]
    fn add_vec_adds_entries() {
        let a = vec![Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let b = vec![
            Scalar::from(10u64),
            Scalar::from(20u64),
            -Scalar::from(3u64),
        ];
        assert_eq!(
            add_vec(&a, &b),
            vec![Scalar::from(11u64), Scalar::from(22u64), Scalar::ZERO]
        );
        assert_eq!(add_vec(&[], &[]), Vec::<Scalar>::new());
    }

    #[test]
    #[should_panic(expected = "lengths of vectors do not match")]
    fn add_vec_panics_on_different_lengths() {
        add_vec(&[Scalar::ONE], &[Scalar::ONE, Scalar::ONE]);
    }

    /// Raises `x` to the power `n`, one multiplication at a time.
    fn scalar_exp_vartime_slow(x: &Scalar, n: u64) -> Scalar {
        let mut result = Scalar::ONE;
        for _ in 0..n {
            result *= x;
        }
        result
    }

    /// A scalar that fills all 446 bits, where a small one would leave the
    /// upper limbs of the arithmetic untested.
    fn full_width_scalar(label: &[u8]) -> Scalar {
        let x = Scalar::hash_from_bytes::<Shake256>(label);
        assert!(x.as_bytes()[48..].iter().any(|byte| *byte != 0));
        x
    }

    #[test]
    fn test_scalar_exp() {
        let x = full_width_scalar(b"bulletproofs util test: scalar_exp_vartime");
        assert_eq!(scalar_exp_vartime(&x, 0), Scalar::ONE);
        assert_eq!(scalar_exp_vartime(&x, 1), x);
        assert_eq!(scalar_exp_vartime(&x, 2), x * x);
        assert_eq!(scalar_exp_vartime(&x, 3), x * x * x);
        assert_eq!(scalar_exp_vartime(&x, 4), x * x * x * x);
        assert_eq!(scalar_exp_vartime(&x, 5), x * x * x * x * x);
        assert_eq!(scalar_exp_vartime(&x, 64), scalar_exp_vartime_slow(&x, 64));
        assert_eq!(
            scalar_exp_vartime(&x, 0b11001010),
            scalar_exp_vartime_slow(&x, 0b11001010)
        );
    }

    #[test]
    fn scalar_exp_uses_every_bit_of_the_exponent() {
        // x^(2^64 - 1) = x^(2^63) * x^(2^63 - 1), and x^(2^63) is 63 squarings.
        let x = full_width_scalar(b"bulletproofs util test: scalar_exp_vartime");
        let mut x_pow_2_63 = x;
        for _ in 0..63 {
            x_pow_2_63 *= x_pow_2_63;
        }
        assert_eq!(scalar_exp_vartime(&x, 1 << 63), x_pow_2_63);
        assert_eq!(
            scalar_exp_vartime(&x, u64::MAX),
            x_pow_2_63 * scalar_exp_vartime(&x, (1 << 63) - 1)
        );
        assert_eq!(
            scalar_exp_vartime(&x, u64::MAX) * x,
            x_pow_2_63 * x_pow_2_63
        );
    }

    #[test]
    fn test_sum_of_powers() {
        let x = Scalar::from(10u64);
        assert_eq!(sum_of_powers_slow(&x, 0), sum_of_powers(&x, 0));
        assert_eq!(sum_of_powers_slow(&x, 1), sum_of_powers(&x, 1));
        assert_eq!(sum_of_powers_slow(&x, 2), sum_of_powers(&x, 2));
        assert_eq!(sum_of_powers_slow(&x, 4), sum_of_powers(&x, 4));
        assert_eq!(sum_of_powers_slow(&x, 8), sum_of_powers(&x, 8));
        assert_eq!(sum_of_powers_slow(&x, 16), sum_of_powers(&x, 16));
        assert_eq!(sum_of_powers_slow(&x, 32), sum_of_powers(&x, 32));
        assert_eq!(sum_of_powers_slow(&x, 64), sum_of_powers(&x, 64));
    }

    #[test]
    fn sum_of_powers_of_a_full_width_scalar() {
        let x = full_width_scalar(b"bulletproofs util test: sum_of_powers");
        for n in [0usize, 1, 2, 3, 4, 5, 7, 8, 16, 100, 128, 1024] {
            assert_eq!(sum_of_powers_slow(&x, n), sum_of_powers(&x, n), "n = {}", n);
        }
        // The closed form of a geometric series: (x - 1) * sum = x^n - 1.
        assert_eq!(
            (x - Scalar::ONE) * sum_of_powers(&x, 1024),
            scalar_exp_vartime(&x, 1024) - Scalar::ONE
        );
    }

    #[test]
    fn test_sum_of_powers_slow() {
        let x = Scalar::from(10u64);
        assert_eq!(sum_of_powers_slow(&x, 0), Scalar::ZERO);
        assert_eq!(sum_of_powers_slow(&x, 1), Scalar::ONE);
        assert_eq!(sum_of_powers_slow(&x, 2), Scalar::from(11u64));
        assert_eq!(sum_of_powers_slow(&x, 3), Scalar::from(111u64));
        assert_eq!(sum_of_powers_slow(&x, 4), Scalar::from(1111u64));
        assert_eq!(sum_of_powers_slow(&x, 5), Scalar::from(11111u64));
        assert_eq!(sum_of_powers_slow(&x, 6), Scalar::from(111111u64));
    }

    #[test]
    fn vec_poly1_inner_product_agrees_with_evaluation() {
        let scalars = |label: &[u8], n: u64| -> Vec<Scalar> {
            (0..n)
                .map(|i| Scalar::hash_from_bytes::<Shake256>(&[label, &i.to_le_bytes()].concat()))
                .collect()
        };
        let l = VecPoly1(scalars(b"l0", 5), scalars(b"l1", 5));
        let r = VecPoly1(scalars(b"r0", 5), scalars(b"r1", 5));
        let t = l.inner_product(&r);

        // Coefficient by coefficient ...
        assert_eq!(t.0, inner_product(&l.0, &r.0));
        assert_eq!(t.1, inner_product(&l.0, &r.1) + inner_product(&l.1, &r.0));
        assert_eq!(t.2, inner_product(&l.1, &r.1));

        // ... and as polynomials: <l(x), r(x)> = t(x).
        let x = full_width_scalar(b"bulletproofs util test: evaluation point");
        assert_eq!(inner_product(&l.eval(x), &r.eval(x)), t.eval(x));

        let zero = VecPoly1::zero(5);
        assert_eq!(zero.eval(x), vec![Scalar::ZERO; 5]);
        assert_eq!(zero.inner_product(&r).eval(x), Scalar::ZERO);
    }

    #[cfg(feature = "yoloproofs")]
    #[test]
    fn vec_poly3_special_inner_product_agrees_with_evaluation() {
        let scalars = |label: &[u8], n: u64| -> Vec<Scalar> {
            (0..n)
                .map(|i| Scalar::hash_from_bytes::<Shake256>(&[label, &i.to_le_bytes()].concat()))
                .collect()
        };
        // The shape the function is specified for: l has no constant term
        // and r has no quadratic term.
        let mut l = VecPoly3::zero(4);
        l.1 = scalars(b"l1", 4);
        l.2 = scalars(b"l2", 4);
        l.3 = scalars(b"l3", 4);
        let mut r = VecPoly3::zero(4);
        r.0 = scalars(b"r0", 4);
        r.1 = scalars(b"r1", 4);
        r.3 = scalars(b"r3", 4);

        let t = VecPoly3::special_inner_product(&l, &r);
        let x = full_width_scalar(b"bulletproofs util test: evaluation point");
        assert_eq!(inner_product(&l.eval(x), &r.eval(x)), t.eval(x));
    }

    #[test]
    fn read56_takes_the_first_56_bytes() {
        let data: Vec<u8> = (0u8..100).collect();
        let chunk = read56(&data);
        assert_eq!(&chunk[..], &data[..56]);
        assert_eq!(&read56(&data[44..])[..], &data[44..]);
    }

    #[test]
    #[should_panic]
    fn read56_panics_on_short_input() {
        read56(&[0u8; 55]);
    }

    #[test]
    fn vec_of_scalars_clear_on_drop() {
        let mut v = vec![Scalar::from(24u64), Scalar::from(42u64)];

        for e in v.iter_mut() {
            e.zeroize();
        }

        fn flat_slice<T>(x: &[T]) -> &[u8] {
            use core::mem;
            use core::slice;

            // SAFETY: the bytes of a slice of plain data, for as long as
            // the slice is borrowed.
            unsafe { slice::from_raw_parts(x.as_ptr() as *const u8, mem::size_of_val(x)) }
        }

        // Two scalars of 56 bytes each.
        assert_eq!(flat_slice(v.as_slice()), &[0u8; 112][..]);
        assert_eq!(v[0], Scalar::ZERO);
        assert_eq!(v[1], Scalar::ZERO);
    }

    #[test]
    fn tuple_of_scalars_clear_on_drop() {
        let mut v = Poly2(
            Scalar::from(24u64),
            Scalar::from(42u64),
            Scalar::from(255u64),
        );

        v.0.zeroize();
        v.1.zeroize();
        v.2.zeroize();

        fn as_bytes<T>(x: &T) -> &[u8] {
            use core::mem;
            use core::slice;

            // SAFETY: the bytes of a value of plain data, for as long as
            // the value is borrowed.
            unsafe { slice::from_raw_parts(x as *const T as *const u8, mem::size_of_val(x)) }
        }

        // Three scalars of 56 bytes each.
        assert_eq!(as_bytes(&v), &[0u8; 168][..]);
        assert_eq!(v.0, Scalar::ZERO);
        assert_eq!(v.1, Scalar::ZERO);
        assert_eq!(v.2, Scalar::ZERO);
    }
}
