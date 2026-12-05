//! Shared helpers of the `soundness_*` tests: the pieces of a verifier
//! that is written with nothing of the crate under test.
//!
//! Everything here follows the protocol documents step by step and uses
//! plain group arithmetic: one scalar multiplication and one addition at
//! a time, no multiscalar multiplication, no batching.  The generators
//! are derived again from SHAKE256, the transcript messages are written
//! with literal labels, and the inner product argument is checked by
//! folding the generators round by round.

#![allow(dead_code)]
#![allow(non_snake_case)]

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::Identity;
use digest::{ExtendableOutput, Update, XofReader};
use merlin::Transcript;
use sha3::Shake256;

/// The size of an encoded scalar and of an encoded group element.
pub const ELEMENT: usize = 56;

/// A challenge scalar: 112 transcript bytes reduced modulo the group order.
pub fn challenge(t: &mut Transcript, label: &'static [u8]) -> Scalar {
    let mut buf = [0u8; 112];
    t.challenge_bytes(label, &mut buf);
    Scalar::from_bytes_mod_order_wide(&buf)
}

/// The first `n` generators of the chain of kind `kind` (`b'G'` or
/// `b'H'`) of party `party`, derived independently of the crate.
pub fn chain(kind: u8, party: u32, n: usize) -> Vec<DecafPoint> {
    let mut shake = Shake256::default();
    shake.update(b"GeneratorsChain");
    shake.update(&[kind]);
    shake.update(&party.to_le_bytes());
    let mut reader = shake.finalize_xof();
    (0..n)
        .map(|_| {
            let mut buf = [0u8; 112];
            reader.read(&mut buf);
            DecafPoint::from_uniform_bytes(&buf)
        })
        .collect()
}

/// The default Pedersen bases `(B, B_blinding)`, derived independently.
pub fn pedersen_bases() -> (DecafPoint, DecafPoint) {
    let B = DECAF_BASEPOINT_POINT;
    let mut shake = Shake256::default();
    shake.update(B.compress().as_bytes());
    let mut buf = [0u8; 112];
    shake.finalize_xof().read(&mut buf);
    (B, DecafPoint::from_uniform_bytes(&buf))
}

/// `sum_i scalars[i] * points[i]`, one multiplication at a time.
pub fn msm(scalars: &[Scalar], points: &[DecafPoint]) -> DecafPoint {
    assert_eq!(scalars.len(), points.len());
    let mut acc = DecafPoint::identity();
    for (s, p) in scalars.iter().zip(points) {
        acc += p * s;
    }
    acc
}

/// `[1, x, x^2, ..., x^(n-1)]`.
pub fn powers(x: &Scalar, n: usize) -> Vec<Scalar> {
    let mut out = Vec::with_capacity(n);
    let mut p = Scalar::ONE;
    for _ in 0..n {
        out.push(p);
        p *= x;
    }
    out
}

/// The inner product of two vectors of scalars.
pub fn dot(a: &[Scalar], b: &[Scalar]) -> Scalar {
    assert_eq!(a.len(), b.len());
    let mut acc = Scalar::ZERO;
    for (x, y) in a.iter().zip(b) {
        acc += x * y;
    }
    acc
}

/// Whether the 56 bytes are the encoding of the identity element.
pub fn is_identity_encoding(p: &CompressedDecaf) -> bool {
    p.as_bytes().iter().all(|b| *b == 0)
}

/// Splits `bytes` into 56-byte elements; `None` if it is not made of
/// whole elements.
pub fn elements(bytes: &[u8]) -> Option<Vec<[u8; ELEMENT]>> {
    if !bytes.len().is_multiple_of(ELEMENT) {
        return None;
    }
    Some(
        bytes
            .chunks(ELEMENT)
            .map(|c| {
                let mut e = [0u8; ELEMENT];
                e.copy_from_slice(c);
                e
            })
            .collect(),
    )
}

/// A canonical scalar, or `None`.
pub fn scalar(bytes: &[u8; ELEMENT]) -> Option<Scalar> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*bytes))
}

/// The inner product argument of a proof: `k` pairs `(L, R)` in the
/// order of the rounds, and the two final scalars.
pub struct Ipp {
    pub L: Vec<CompressedDecaf>,
    pub R: Vec<CompressedDecaf>,
    pub a: Scalar,
    pub b: Scalar,
}

/// Reads `2k + 2` elements as an inner product argument.
pub fn parse_ipp(elems: &[[u8; ELEMENT]]) -> Option<Ipp> {
    if elems.len() < 2 || !(elems.len() - 2).is_multiple_of(2) {
        return None;
    }
    let k = (elems.len() - 2) / 2;
    if k >= 32 {
        return None;
    }
    let mut L = Vec::new();
    let mut R = Vec::new();
    for i in 0..k {
        L.push(CompressedDecaf(elems[2 * i]));
        R.push(CompressedDecaf(elems[2 * i + 1]));
    }
    Some(Ipp {
        L,
        R,
        a: scalar(&elems[2 * k])?,
        b: scalar(&elems[2 * k + 1])?,
    })
}

/// The verifier of the inner product argument as the protocol document
/// states it, before any optimization: in every round the generators and
/// the commitment are folded with the challenge of that round, and at
/// the end one equation between three points is left.
///
/// The statement is `P = <a, G> + <b, H> + <a, b> Q` for the bases given;
/// any factors on the generators have been multiplied in by the caller.
pub fn ipp_fold_verify(
    t: &mut Transcript,
    mut G: Vec<DecafPoint>,
    mut H: Vec<DecafPoint>,
    Q: &DecafPoint,
    mut P: DecafPoint,
    ipp: &Ipp,
) -> bool {
    let n = G.len();
    if H.len() != n || n == 0 || !n.is_power_of_two() {
        return false;
    }
    if ipp.L.len() != ipp.R.len() || ipp.L.len() >= 32 || (1usize << ipp.L.len()) != n {
        return false;
    }

    t.append_message(b"dom-sep", b"ipp v1");
    t.append_u64(b"n", n as u64);

    for (L, R) in ipp.L.iter().zip(ipp.R.iter()) {
        if is_identity_encoding(L) || is_identity_encoding(R) {
            return false;
        }
        t.append_message(b"L", L.as_bytes());
        t.append_message(b"R", R.as_bytes());
        let u = challenge(t, b"u");
        let u_inv = u.invert();

        let (L, R) = match (L.decompress(), R.decompress()) {
            (Some(L), Some(R)) => (L, R),
            _ => return false,
        };

        let half = G.len() / 2;
        let mut G_next = Vec::with_capacity(half);
        let mut H_next = Vec::with_capacity(half);
        for i in 0..half {
            G_next.push(G[i] * u_inv + G[half + i] * u);
            H_next.push(H[i] * u + H[half + i] * u_inv);
        }
        G = G_next;
        H = H_next;
        P = L * (u * u) + P + R * (u_inv * u_inv);
    }

    P == G[0] * ipp.a + H[0] * ipp.b + Q * (ipp.a * ipp.b)
}

/// Flips bit `bit` (0 is the least significant bit of the first byte).
pub fn flip_bit(bytes: &mut [u8], bit: usize) {
    bytes[bit / 8] ^= 1 << (bit % 8);
}

/// The bit positions inside one 56-byte element that the tampering
/// tests flip: both ends and the middle, and the top bits that push a
/// scalar or a field element out of its canonical range.
pub const BITS_TO_FLIP: [usize; 9] = [0, 1, 7, 8, 223, 440, 445, 446, 447];

/// Every way of damaging a string of 56-byte elements that the tampering
/// tests apply, each with a description.
///
/// `scalars` and `points` say which elements are scalars and which are
/// group elements, for the changes that keep an element well-formed.
pub fn mutations(proof: &[u8], scalars: &[usize], points: &[usize]) -> Vec<(String, Vec<u8>)> {
    assert_eq!(proof.len() % ELEMENT, 0);
    let count = proof.len() / ELEMENT;
    let mut out = Vec::new();

    // Flipped bits in every element.
    for e in 0..count {
        for bit in BITS_TO_FLIP {
            let mut p = proof.to_vec();
            flip_bit(&mut p, e * ELEMENT * 8 + bit);
            out.push((format!("bit {bit} of element {e} flipped"), p));
        }
    }

    // Every element replaced by zero (the identity, or the scalar zero),
    // by one, and by a string that is neither a scalar nor a point.
    for e in 0..count {
        let mut p = proof.to_vec();
        p[e * ELEMENT..(e + 1) * ELEMENT].fill(0);
        out.push((format!("element {e} zeroed"), p));

        let mut p = proof.to_vec();
        p[e * ELEMENT..(e + 1) * ELEMENT].fill(0);
        p[e * ELEMENT] = 1;
        out.push((format!("element {e} set to one"), p));

        let mut p = proof.to_vec();
        p[e * ELEMENT..(e + 1) * ELEMENT].fill(0xff);
        out.push((format!("element {e} set to 0xff.."), p));
    }

    // Every pair of elements exchanged.
    for e in 0..count {
        for f in (e + 1)..count {
            let mut p = proof.to_vec();
            let (lo, hi) = p.split_at_mut(f * ELEMENT);
            lo[e * ELEMENT..(e + 1) * ELEMENT].swap_with_slice(&mut hi[..ELEMENT]);
            if p != proof {
                out.push((format!("elements {e} and {f} exchanged"), p));
            }
        }
    }

    // Scalars negated and shifted by one: they stay canonical, so a
    // parser lets them through.
    for &e in scalars {
        let mut bytes = [0u8; ELEMENT];
        bytes.copy_from_slice(&proof[e * ELEMENT..(e + 1) * ELEMENT]);
        let s = scalar(&bytes).expect("a canonical scalar");
        for (what, s2) in [("negated", -s), ("plus one", s + Scalar::ONE)] {
            let mut p = proof.to_vec();
            p[e * ELEMENT..(e + 1) * ELEMENT].copy_from_slice(s2.as_bytes());
            out.push((format!("scalar {e} {what}"), p));
        }
    }

    // Points replaced by another valid point, by the basepoint, and by
    // their own double.
    let other = DecafPoint::hash_from_bytes::<Shake256>(b"some other point").compress();
    for &e in points {
        let mut p = proof.to_vec();
        p[e * ELEMENT..(e + 1) * ELEMENT].copy_from_slice(other.as_bytes());
        out.push((format!("point {e} replaced"), p));

        let mut p = proof.to_vec();
        p[e * ELEMENT..(e + 1) * ELEMENT]
            .copy_from_slice(DECAF_BASEPOINT_POINT.compress().as_bytes());
        out.push((format!("point {e} set to the basepoint"), p));

        let mut bytes = [0u8; ELEMENT];
        bytes.copy_from_slice(&proof[e * ELEMENT..(e + 1) * ELEMENT]);
        if let Some(point) = CompressedDecaf(bytes).decompress() {
            let mut p = proof.to_vec();
            p[e * ELEMENT..(e + 1) * ELEMENT]
                .copy_from_slice((point + point).compress().as_bytes());
            out.push((format!("point {e} doubled"), p));
        }
    }

    // Wrong lengths.
    for cut in [1usize, 55, 56, 57, 112, 168] {
        if proof.len() > cut {
            out.push((
                format!("last {cut} bytes cut"),
                proof[..proof.len() - cut].to_vec(),
            ));
            out.push((format!("first {cut} bytes cut"), proof[cut..].to_vec()));
        }
    }
    for extra in [1usize, 56, 112] {
        let mut p = proof.to_vec();
        p.extend(std::iter::repeat_n(0u8, extra));
        out.push((format!("{extra} zero bytes appended"), p));
        if proof.len() >= extra {
            let mut p = proof.to_vec();
            p.extend_from_slice(&proof[..extra]);
            out.push((format!("first {extra} bytes appended"), p));
        }
    }
    out.push(("empty".into(), Vec::new()));

    // A change that changes nothing is not a mutation: a scalar that is
    // zero already stays what it was when it is set to zero.
    out.retain(|(_, p)| p != proof);

    out
}
