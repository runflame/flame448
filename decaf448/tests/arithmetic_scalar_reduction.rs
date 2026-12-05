//! Scalar arithmetic at the edges of its reductions, against big-integer
//! arithmetic.
//!
//! Scalars are multiplied and reduced by Montgomery's method on 56-bit
//! limbs.  The method is exact only while its inputs stay inside stated
//! bounds (one factor below ℓ, a product below 2^448·ℓ) and it ends in a
//! single conditional subtraction, so the places where it could go wrong
//! are the edges: operands next to 0 and to ℓ, inputs next to the multiples
//! of ℓ, and the largest inputs of the narrow and of the wide reduction.
//!
//! The tests go to those edges through the public API of `Scalar` and
//! compare every result with the reference in `arithmetic_common`, which
//! knows ℓ only as the number that RFC 9496 prints.

mod arithmetic_common;

use arithmetic_common::{group_order, Modulus, Nat, Rng};
use decaf448::constants::BASEPOINT_ORDER;
use decaf448::Scalar;

/// The integer in [0, ℓ) that a scalar stands for.
fn value(s: &Scalar) -> Nat {
    Nat::from_le_bytes(s.as_bytes())
}

/// The scalar with the value `n`, which must be below ℓ.
fn scalar(n: &Nat) -> Scalar {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(n.to_le_bytes()))
        .expect("an integer below the order")
}

/// Integers modulo ℓ that sit where the limb arithmetic has its edges, and
/// a few without any pattern.
fn edge_values(order: &Modulus, rng: &mut Rng) -> Vec<Nat> {
    let l = order.m;
    let one = Nat::from_u64(1);
    let two = Nat::from_u64(2);
    // c = 2^446 - ℓ, the 223-bit number that makes ℓ what it is.
    let c = Nat::pow2(446).sub(&l);
    // The Montgomery constants: 2^448 and 2^896 modulo ℓ.
    let r = order.reduce(&Nat::pow2(448));
    let rr = order.reduce(&Nat::pow2(896));

    let mut values = vec![
        Nat::ZERO,
        one,
        two,
        l.sub(&one),
        l.sub(&two),
        l.shr(1),
        l.shr(1).add(&one),
        c,
        c.sub(&one),
        c.add(&one),
        l.sub(&c),
        r,
        r.sub(&one),
        l.sub(&r),
        rr,
        l.sub(&rr),
    ];
    // Powers of two on and around the limb boundaries, and their neighbours.
    for k in [55, 56, 57, 111, 112, 223, 224, 225, 391, 392, 393, 444, 445] {
        values.push(Nat::pow2(k));
        values.push(Nat::pow2(k).sub(&one));
        values.push(l.sub(&Nat::pow2(k)));
    }
    // Limbs that are all ones, and alternately all ones and all zeros.
    values.push(Nat::pow2(445).sub(&one));
    values.push(Nat::from_limbs56(&[
        u64::MAX >> 8,
        0,
        u64::MAX >> 8,
        0,
        u64::MAX >> 8,
        0,
        u64::MAX >> 8,
        0,
    ]));
    values.push(Nat::from_limbs56(&[
        0,
        u64::MAX >> 8,
        0,
        u64::MAX >> 8,
        0,
        u64::MAX >> 8,
        0,
        u64::MAX >> 11,
    ]));
    for _ in 0..12 {
        values.push(order.reduce(&Nat::from_le_bytes(&rng.bytes::<112>())));
    }

    for n in &values {
        assert!(*n < l);
    }
    values
}

/// 56 bytes whose seven-byte groups, the limbs of the unpacked scalar, are
/// mostly extreme: zero, all ones, a single bit at either end.
fn bytes_with_extreme_limbs(rng: &mut Rng) -> [u8; 56] {
    let mut bytes = rng.bytes::<56>();
    for limb in bytes.chunks_exact_mut(7) {
        match rng.below(8) {
            0 => limb.fill(0),
            1 | 2 => limb.fill(0xff),
            3 => {
                limb.fill(0);
                limb[0] = 1;
            }
            4 => {
                limb.fill(0);
                limb[6] = 0x80;
            }
            5 => {
                limb.fill(0xff);
                limb[0] = 0xfe;
            }
            _ => {}
        }
    }
    bytes
}

#[test]
fn the_order_is_the_one_of_the_rfc() {
    let l = group_order();
    let order = Modulus::new(l);
    let one = Nat::from_u64(1);

    assert_eq!(l.to_le_bytes::<56>(), BASEPOINT_ORDER);
    assert_eq!(l.bit_len(), 446);
    assert!(l.is_odd());
    // A prime order makes 2^(ℓ - 1) = 1; a mistyped digit would not.
    assert_eq!(order.pow(&Nat::from_u64(2), &l.sub(&one)), one);

    // The reference reduces the same way by its two methods.
    let mut rng = Rng(0x5c1);
    for _ in 0..300 {
        let x = Nat::from_le_bytes(&rng.bytes::<112>());
        assert_eq!(order.reduce(&x), order.reduce_slowly(&x));
    }
}

#[test]
fn narrow_reduction_around_every_multiple_of_the_order() {
    let l = group_order();
    let order = Modulus::new(l);

    // 4·ℓ is the largest multiple of ℓ below 2^448.
    assert!(l.mul_u64(4) < Nat::pow2(448) && l.mul_u64(5) > Nat::pow2(448));

    let mut canonical = 0;
    for k in 0..=4u64 {
        for e in -70i64..=70 {
            if k == 0 && e < 0 {
                continue;
            }
            let offset = Nat::from_u64(e.unsigned_abs());
            let n = if e >= 0 {
                l.mul_u64(k).add(&offset)
            } else {
                l.mul_u64(k).sub(&offset)
            };
            let bytes: [u8; 56] = n.to_le_bytes();

            // k·ℓ + e is e, or ℓ + e for a negative e.
            let expected = if e >= 0 { offset } else { l.sub(&offset) };
            assert_eq!(order.reduce(&n), expected);

            let reduced = Scalar::from_bytes_mod_order(bytes);
            assert_eq!(value(&reduced), expected, "{} l + {}", k, e);

            let decoded = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes));
            if n < l {
                canonical += 1;
                let decoded = decoded.unwrap_or_else(|| panic!("{} l + {} is canonical", k, e));
                assert_eq!(decoded.to_bytes(), bytes);
            } else {
                assert!(decoded.is_none(), "{} l + {} is not canonical", k, e);
            }
        }
    }
    assert_eq!(canonical, 71 + 70);

    // The largest inputs, and the powers of two above the order.
    let one = Nat::from_u64(1);
    for n in [
        Nat::pow2(448).sub(&one),
        Nat::pow2(448).sub(&Nat::from_u64(2)),
        Nat::pow2(447),
        Nat::pow2(447).sub(&one),
        Nat::pow2(446),
        Nat::pow2(446).sub(&one),
    ] {
        let bytes: [u8; 56] = n.to_le_bytes();
        assert_eq!(
            value(&Scalar::from_bytes_mod_order(bytes)),
            order.reduce(&n)
        );
        assert!(bool::from(Scalar::from_canonical_bytes(bytes).is_none()));
    }
}

#[test]
fn narrow_reduction_of_extreme_limbs() {
    let l = group_order();
    let order = Modulus::new(l);
    let mut rng = Rng(0x5c2);

    for _ in 0..5000 {
        let bytes = bytes_with_extreme_limbs(&mut rng);
        let n = Nat::from_le_bytes(&bytes);

        let reduced = Scalar::from_bytes_mod_order(bytes);
        assert_eq!(value(&reduced), order.reduce(&n), "{:02x?}", bytes);

        let decoded = Scalar::from_canonical_bytes(bytes);
        assert_eq!(bool::from(decoded.is_some()), n < l, "{:02x?}", bytes);
    }
}

#[test]
fn wide_reduction_at_its_extremes() {
    let l = group_order();
    let order = Modulus::new(l);
    let one = Nat::from_u64(1);
    let top = Nat::pow2(896).sub(&one);

    let mut inputs = vec![
        Nat::ZERO,
        one,
        l.sub(&one),
        l,
        l.add(&one),
        top,
        top.sub(&one),
        // Either half all ones.
        Nat::pow2(448).sub(&one),
        top.sub(&Nat::pow2(448).sub(&one)),
        // The squares at the top of what a product of two scalars can be.
        l.mul(&l).sub(&one),
        l.mul(&l),
        l.mul(&l).add(&one),
        l.sub(&one).mul(&l.sub(&one)),
    ];

    // The largest multiple of ℓ below 2^896, and its neighbours.
    let largest_multiple = top.sub(&order.reduce(&top));
    assert!(order.reduce(&largest_multiple).is_zero());
    for e in 1..=3u64 {
        inputs.push(largest_multiple.sub(&Nat::from_u64(e)));
        inputs.push(largest_multiple.add(&Nat::from_u64(e)));
    }
    inputs.push(largest_multiple);

    // A multiple of ℓ in each half, with a neighbour in the low half: the
    // two Montgomery products that the reduction adds up both land on an edge.
    for k in 0..=4u64 {
        for j in 0..=4u64 {
            let high = l.mul_u64(k).shl(448);
            let low = l.mul_u64(j);
            inputs.push(high.add(&low));
            inputs.push(high.add(&low).add(&one));
            if j > 0 {
                inputs.push(high.add(&low).sub(&one));
            }
        }
    }

    // Powers of two, and the runs of ones below them.
    for k in [
        445, 446, 447, 448, 449, 450, 503, 504, 505, 671, 672, 673, 891, 892, 893, 894, 895,
    ] {
        inputs.push(Nat::pow2(k));
        inputs.push(Nat::pow2(k).sub(&one));
    }

    let mut rng = Rng(0x5c3);
    for _ in 0..3000 {
        let mut bytes = [0u8; 112];
        bytes[..56].copy_from_slice(&bytes_with_extreme_limbs(&mut rng));
        bytes[56..].copy_from_slice(&bytes_with_extreme_limbs(&mut rng));
        inputs.push(Nat::from_le_bytes(&bytes));
    }

    for n in &inputs {
        let bytes: [u8; 112] = n.to_le_bytes();
        let reduced = Scalar::from_bytes_mod_order_wide(&bytes);
        assert_eq!(value(&reduced), order.reduce(n), "{:02x?}", bytes);
    }

    // A wide input with an empty high half is the narrow input.
    for _ in 0..200 {
        let narrow = bytes_with_extreme_limbs(&mut rng);
        let mut wide = [0u8; 112];
        wide[..56].copy_from_slice(&narrow);
        assert_eq!(
            Scalar::from_bytes_mod_order_wide(&wide),
            Scalar::from_bytes_mod_order(narrow)
        );
    }
}

#[test]
fn arithmetic_between_edge_scalars() {
    let order = Modulus::new(group_order());
    let mut rng = Rng(0x5c4);
    let values = edge_values(&order, &mut rng);

    for a in &values {
        let x = scalar(a);
        assert_eq!(value(&-x), order.neg(a));

        for b in &values {
            let y = scalar(b);
            assert_eq!(value(&(x + y)), order.add(a, b), "{:?} + {:?}", x, y);
            assert_eq!(value(&(x - y)), order.sub(a, b), "{:?} - {:?}", x, y);
            assert_eq!(value(&(x * y)), order.mul(a, b), "{:?} * {:?}", x, y);
        }
    }
}

#[test]
fn arithmetic_between_scalars_with_extreme_limbs() {
    let order = Modulus::new(group_order());
    let mut rng = Rng(0x5c5);

    for _ in 0..5000 {
        let x = Scalar::from_bytes_mod_order(bytes_with_extreme_limbs(&mut rng));
        let y = Scalar::from_bytes_mod_order(bytes_with_extreme_limbs(&mut rng));
        let (a, b) = (value(&x), value(&y));

        assert_eq!(value(&(x + y)), order.add(&a, &b), "{:?} + {:?}", x, y);
        assert_eq!(value(&(x - y)), order.sub(&a, &b), "{:?} - {:?}", x, y);
        assert_eq!(value(&(x * y)), order.mul(&a, &b), "{:?} * {:?}", x, y);
        assert_eq!(value(&-y), order.neg(&b), "-{:?}", y);
    }
}

#[test]
fn invert_is_the_power_of_fermat() {
    let l = group_order();
    let order = Modulus::new(l);
    let one = Nat::from_u64(1);
    let exponent = l.sub(&Nat::from_u64(2));
    let mut rng = Rng(0x5c6);

    for a in &edge_values(&order, &mut rng) {
        let inverse = value(&scalar(a).invert());
        assert_eq!(inverse, order.pow(a, &exponent), "inverse of {:?}", a);
        if a.is_zero() {
            assert!(inverse.is_zero());
        } else {
            assert_eq!(order.mul(a, &inverse), one);
        }
    }
}

#[test]
#[cfg(feature = "alloc")]
fn batch_invert_is_the_power_of_fermat() {
    let l = group_order();
    let order = Modulus::new(l);
    let exponent = l.sub(&Nat::from_u64(2));
    let mut rng = Rng(0x5c7);

    let values: Vec<Nat> = edge_values(&order, &mut rng)
        .into_iter()
        .filter(|a| !a.is_zero())
        .collect();

    for length in [0, 1, 2, values.len()] {
        let mut batch: Vec<Scalar> = values[..length].iter().map(scalar).collect();
        let all_inverted = Scalar::batch_invert(&mut batch);

        let mut product = Nat::from_u64(1);
        for (a, inverse) in values.iter().zip(&batch) {
            assert_eq!(value(inverse), order.pow(a, &exponent));
            product = order.mul(&product, a);
        }
        assert_eq!(value(&all_inverted), order.pow(&product, &exponent));
    }
}
