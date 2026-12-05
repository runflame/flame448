//! The group API as the Ristretto crates of this repository call it.
//!
//! bulletproofs, starsig, musig and spacesuit, and their consumers flamevm
//! and flamekd, reach `curve25519-dalek` through a small set of
//! expressions.  The tests below write those expressions against decaf448,
//! with `Ristretto` renamed to `Decaf`, 32 bytes widened to 56 and 64 to
//! 112, and check that each one compiles and means what it meant.  A
//! comment over each block names a place the expression was taken from.
//!
//! What a port has to change, and no test here can paper over:
//!
//! * hashing takes an extendable-output function, so
//!   `RistrettoPoint::hash_from_bytes::<Sha3_512>` becomes
//!   `DecafPoint::hash_from_bytes::<Shake256>`;
//! * there is no `Scalar::from_bits`: a `Scalar` is always canonical.
//!
//! The file also holds the one known-answer test of hashing to the group
//! that does not compute its expected value with this crate.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

#[cfg(feature = "digest")]
mod common;

use std::collections::HashSet;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use decaf448::constants::{DECAF_BASEPOINT_COMPRESSED, DECAF_BASEPOINT_POINT};
use decaf448::traits::{Identity, IsIdentity};
use decaf448::{CompressedDecaf, DecafPoint, Scalar};

/// A scalar that depends on `seed` and has nothing special about it.
fn scalar(seed: u8) -> Scalar {
    let mut wide = [seed; 112];
    wide[0] = 0xa5;
    wide[111] = seed.wrapping_mul(29);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// A group element that depends on `seed` and has an unknown logarithm.
fn element(seed: u8) -> DecafPoint {
    let mut uniform = [seed; 112];
    uniform[7] = 0x3c;
    DecafPoint::from_uniform_bytes(&uniform)
}

// ------------------------------------------------------------------------
// Scalars
// ------------------------------------------------------------------------

#[test]
fn scalars_from_integers_and_constants() {
    // flamevm/src/tests: `Scalar::from(11u64)`; spacesuit/src/mix.rs:203: `0u64.into()`.
    let eleven = Scalar::from(11u64);
    let zero: Scalar = 0u64.into();
    assert_eq!(zero, Scalar::ZERO);
    assert_eq!(Scalar::from(1u8), Scalar::ONE);
    assert_eq!(Scalar::from(11u8), eleven);
    assert_eq!(Scalar::from(11u16), eleven);
    assert_eq!(Scalar::from(11u32), eleven);
    assert_eq!(Scalar::from(11u128), eleven);
    assert_eq!(Scalar::default(), Scalar::ZERO);

    // flamevm/src/tests: `-curve25519_dalek::scalar::Scalar::ONE`.
    assert_eq!(eleven + -Scalar::ONE, Scalar::from(10u64));
}

#[test]
fn scalars_from_canonical_bytes_in_every_form_used() {
    let x = scalar(1);

    // starsig/src/serialization.rs:21.
    let decoded: Option<Scalar> = Option::from(Scalar::from_canonical_bytes(x.to_bytes()));
    assert_eq!(decoded, Some(x));

    // bulletproofs/src/r1cs/proof.rs:180, flamekd/src/lib.rs:402.
    let accepted =
        Option::<Scalar>::from(Scalar::from_canonical_bytes(x.to_bytes())).ok_or("format");
    assert_eq!(accepted, Ok(x));
    let rejected = Option::<Scalar>::from(Scalar::from_canonical_bytes([0xff; 56])).ok_or("format");
    assert_eq!(rejected, Err("format"));

    // flamevm/src/scalar.rs:54.
    let unwrapped = Scalar::from_canonical_bytes(x.to_bytes()).expect("a canonical encoding");
    assert_eq!(unwrapped, x);
}

#[test]
fn every_scalar_is_canonical() {
    // flamevm/src/scalar.rs:216 reduces what it is handed, because dalek's
    // legacy `from_bits` can hold unreduced bytes.  Here no constructor
    // can: reducing the bytes of a scalar changes nothing, and they decode.
    let mut samples = vec![Scalar::ZERO, Scalar::ONE, -Scalar::ONE];
    samples.push(Scalar::from_bytes_mod_order([0xff; 56]));
    samples.push(Scalar::from_bytes_mod_order_wide(&[0xff; 112]));
    samples.push(Scalar::from(u128::MAX));
    samples.push(Scalar::from(3u8).invert());
    for seed in 0..32 {
        samples.push(scalar(seed));
        samples.push(scalar(seed) * scalar(seed + 1) - scalar(seed + 2));
    }

    for x in samples {
        assert_eq!(Scalar::from_bytes_mod_order(x.to_bytes()), x);
        assert_eq!(
            Scalar::from_bytes_mod_order(x.to_bytes()).to_bytes(),
            x.to_bytes()
        );
        assert!(bool::from(
            Scalar::from_canonical_bytes(x.to_bytes()).is_some()
        ));
        assert_eq!(x.as_bytes(), &x.to_bytes());
        // The two bits above the order are never set.
        assert_eq!(x[55] >> 6, 0);
    }

    // flamevm/src/scalar.rs:353, `legacy_dalek_input_is_canonicalized`, makes
    // its input with `from_bits([0xff; 32])`, which has no counterpart here.
    // Ported, the all-ones bytes go through `from_bytes_mod_order`, and the
    // result already is what that test checks for: canonical, and a fixed
    // point of the reduction.  The bytes themselves are refused as a scalar.
    let legacy = Scalar::from_bytes_mod_order([0xff; 56]);
    assert_ne!(legacy.to_bytes(), [0xff; 56]);
    assert_eq!(
        Option::<Scalar>::from(Scalar::from_canonical_bytes(legacy.to_bytes())),
        Some(legacy)
    );
    assert_eq!(Scalar::from_bytes_mod_order(legacy.to_bytes()), legacy);
    assert!(bool::from(
        Scalar::from_canonical_bytes([0xff; 56]).is_none()
    ));
}

#[test]
fn scalars_select_swap_and_compare() {
    let (x, y) = (scalar(2), scalar(3));

    // spacesuit/src/mix.rs:162-166.
    let same_flavor = x.ct_eq(&y);
    assert!(!bool::from(same_flavor));
    let (mut a, mut b) = (x, y);
    Scalar::conditional_swap(&mut a, &mut b, same_flavor);
    assert_eq!((a, b), (x, y));
    Scalar::conditional_swap(&mut a, &mut b, !same_flavor);
    assert_eq!((a, b), (y, x));

    // spacesuit/src/mix.rs:204.
    a.conditional_assign(&Scalar::ZERO, x.ct_eq(&x));
    assert_eq!(a, Scalar::ZERO);

    // flamevm/src/constraints.rs:242-248: an inverse that is defined at zero.
    for value in [x, Scalar::ZERO] {
        let is_zero = value.ct_eq(&Scalar::ZERO);
        let inverse = Scalar::conditional_select(&value.invert(), &Scalar::ZERO, is_zero);
        let witness = Scalar::conditional_select(&value, &Scalar::ONE, is_zero);
        assert_eq!(
            value * inverse,
            Scalar::ONE - Scalar::from(is_zero.unwrap_u8())
        );
        assert_ne!(witness, Scalar::ZERO);
    }
    assert_eq!(Scalar::ZERO.invert(), Scalar::ZERO);

    // musig/src/counterparty.rs:75.
    assert_eq!(x.ct_eq(&x).unwrap_u8(), 1);
}

#[test]
fn scalars_sum_and_derive() {
    let values = [scalar(4), scalar(5), scalar(6)];
    let expected = values[0] + values[1] + values[2];

    // By reference, by value, and through a `Result` as in musig/src/signer.rs:182.
    assert_eq!(values.iter().sum::<Scalar>(), expected);
    assert_eq!(values.iter().copied().sum::<Scalar>(), expected);
    let shares: [Result<Scalar, &str>; 3] = [Ok(values[0]), Ok(values[1]), Ok(values[2])];
    assert_eq!(
        shares.into_iter().sum::<Result<Scalar, &str>>(),
        Ok(expected)
    );
    let failed: [Result<Scalar, &str>; 2] = [Ok(values[0]), Err("share")];
    assert_eq!(
        failed.into_iter().sum::<Result<Scalar, &str>>(),
        Err("share")
    );
    assert_eq!(
        values.iter().product::<Scalar>(),
        values[0] * values[1] * values[2]
    );

    // The traits that the structs holding scalars derive: starsig's
    // `Signature`, spacesuit's `Value`, flamevm's `CommitmentWitness`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
    struct Holder {
        s: Scalar,
    }
    let holder = Holder { s: values[0] };
    let copy = holder;
    assert_eq!(holder, copy);
    assert_ne!(holder, Holder::default());
    assert!(format!("{:?}", holder).contains("Scalar"));

    let set: HashSet<Holder> = [holder, copy, Holder::default()].into_iter().collect();
    assert_eq!(set.len(), 2);
}

#[test]
#[cfg(feature = "alloc")]
fn scalars_batch_invert_returns_the_product_of_inverses() {
    // bulletproofs/src/inner_product_proof.rs:227.
    let challenges: Vec<Scalar> = (10..20).map(scalar).collect();
    let mut challenges_inv = challenges.clone();
    let allinv = Scalar::batch_invert(&mut challenges_inv);

    for (challenge, inverse) in challenges.iter().zip(challenges_inv.iter()) {
        assert_eq!(challenge * inverse, Scalar::ONE);
    }
    assert_eq!(allinv * challenges.iter().product::<Scalar>(), Scalar::ONE);
}

#[test]
#[cfg(feature = "zeroize")]
fn secrets_are_zeroizable() {
    use zeroize::Zeroize;

    // bulletproofs/src/util.rs:173, flamekd's `ZeroizeOnDrop` on `SpendKey`.
    let mut secrets = vec![scalar(7), scalar(8)];
    for secret in secrets.iter_mut() {
        secret.zeroize();
    }
    assert_eq!(secrets, [Scalar::ZERO, Scalar::ZERO]);

    let mut point = element(1);
    point.zeroize();
    assert!(point.is_identity());

    let mut compressed = DECAF_BASEPOINT_COMPRESSED;
    compressed.zeroize();
    assert_eq!(compressed, CompressedDecaf::identity());
}

// ------------------------------------------------------------------------
// Group elements and their encodings
// ------------------------------------------------------------------------

#[test]
fn compressed_points_in_every_form_used() {
    // flamevm/src/tests: `*RISTRETTO_BASEPOINT_COMPRESSED.as_bytes()` and
    // `CompressedRistretto(bytes)`.
    let g_bytes: [u8; 56] = *DECAF_BASEPOINT_COMPRESSED.as_bytes();
    let g = CompressedDecaf(g_bytes);
    assert_eq!(g, DECAF_BASEPOINT_COMPRESSED);
    assert_eq!(g.to_bytes(), g_bytes);
    assert_eq!(g.decompress(), Some(DECAF_BASEPOINT_POINT));

    // musig/src/tests.rs:40.
    let from_slice = CompressedDecaf::from_slice(&g_bytes[..]).expect("valid 56-byte slice");
    assert_eq!(from_slice, g);
    assert!(CompressedDecaf::from_slice(&g_bytes[..55]).is_err());
    assert!(CompressedDecaf::from_slice(&[0u8; 32]).is_err());
    assert_eq!(CompressedDecaf::try_from(&g_bytes[..]).ok(), Some(g));

    // bulletproofs/src/transcript.rs:82 and src/r1cs/proof.rs:123: the
    // identity is recognised on the encoding, without decoding.
    assert!(CompressedDecaf::identity().is_identity());
    assert!(CompressedDecaf([0u8; 56]).is_identity());
    assert!(CompressedDecaf::default().is_identity());
    assert!(!g.is_identity());
    assert_eq!(
        CompressedDecaf::identity().decompress(),
        Some(DecafPoint::identity())
    );

    // starsig's `VerificationKey` and musig's `NonceCommitment`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
    struct VerificationKey {
        point: CompressedDecaf,
    }
    let key = VerificationKey { point: g };
    assert_ne!(key, VerificationKey::default());
    let keys: HashSet<VerificationKey> =
        [key, key, VerificationKey::default()].into_iter().collect();
    assert_eq!(keys.len(), 2);
    assert!(format!("{:?}", key).contains("CompressedDecaf"));
}

// The borrowed and the owned forms of each operator are separate impls.
#[allow(clippy::op_ref)]
#[test]
fn points_in_every_operator_form() {
    let (P, Q) = (element(2), element(3));
    let (a, b) = (scalar(20), scalar(21));

    let sum = &P + &Q;
    assert_eq!(P + Q, sum);
    assert_eq!(&P + Q, sum);
    assert_eq!(P + &Q, sum);
    let difference = &P - &Q;
    assert_eq!(P - Q, difference);
    assert_eq!(&P - Q, difference);
    assert_eq!(P - &Q, difference);
    assert_eq!(sum - Q, P);
    assert_eq!(-P + P, DecafPoint::identity());
    assert_eq!(-&P, -P);

    let product = &P * &a;
    assert_eq!(P * a, product);
    assert_eq!(&P * a, product);
    assert_eq!(P * &a, product);
    assert_eq!(a * P, product);
    assert_eq!(&a * P, product);
    assert_eq!(a * &P, product);
    assert_eq!(&a * &P, product);

    let mut R = P;
    R += Q;
    R += &Q;
    R -= Q;
    R -= &Q;
    assert_eq!(R, P);
    R *= a;
    assert_eq!(R, product);
    R *= &b;
    assert_eq!(R, P * (a * b));

    // flamekd/src/lib.rs: `G * scalar`, with the generator renamed on import.
    use decaf448::constants::DECAF_BASEPOINT_POINT as G;
    assert_eq!(G * a + G * b, G * (a + b));
    assert_eq!(DecafPoint::mul_base(&a), G * a);

    // flamekd's `ReceivingAddress` and musig's `NonceCommitment`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct Address {
        spending: DecafPoint,
        viewing: DecafPoint,
    }
    let address = Address {
        spending: P,
        viewing: Q,
    };
    let copy = address;
    assert_eq!(address, copy);
    assert!(format!("{:?}", address).contains("DecafPoint"));
}

#[test]
fn points_sum_select_and_test_for_identity() {
    let points = [element(4), element(5), element(6)];
    let expected = points[0] + points[1] + points[2];

    assert_eq!(points.iter().sum::<DecafPoint>(), expected);
    assert_eq!(points.iter().copied().sum::<DecafPoint>(), expected);
    let empty: [DecafPoint; 0] = [];
    assert!(empty.iter().sum::<DecafPoint>().is_identity());
    // musig/src/signer.rs:182 sums `Result`s.
    let decoded: [Result<DecafPoint, &str>; 3] = [Ok(points[0]), Ok(points[1]), Ok(points[2])];
    assert_eq!(
        decoded.into_iter().sum::<Result<DecafPoint, &str>>(),
        Ok(expected)
    );

    // bulletproofs/src/range_proof/party.rs:104-111: -H or G, by a secret bit.
    let (G_i, H_i) = (&points[0], &points[1]);
    let mut A = DecafPoint::default();
    for bit in [0u8, 1] {
        let v_i = Choice::from(bit);
        let mut point = -H_i;
        point.conditional_assign(G_i, v_i);
        A += point;
    }
    assert_eq!(A, points[0] - points[1]);

    // flamekd/src/lib.rs:369, starsig/src/batch.rs:88.
    assert!(DecafPoint::default().is_identity());
    assert!(DecafPoint::identity().is_identity());
    assert!((points[0] - points[0]).is_identity());
    assert!((DECAF_BASEPOINT_POINT * Scalar::ZERO).is_identity());
    assert!(!points[0].is_identity());
    assert_eq!(
        DecafPoint::identity().compress(),
        CompressedDecaf::identity()
    );
}

#[test]
fn generators_from_uniform_bytes_are_deterministic_and_distinct() {
    // bulletproofs/src/generators.rs:95-98: a chain of generators, each from
    // the next block of an extendable output.  Here the blocks are fixed.
    let chain: Vec<CompressedDecaf> = (1..=16u8)
        .map(|i| DecafPoint::from_uniform_bytes(&[i; 112]).compress())
        .collect();
    let again: Vec<CompressedDecaf> = (1..=16u8)
        .map(|i| DecafPoint::from_uniform_bytes(&[i; 112]).compress())
        .collect();
    assert_eq!(chain, again);

    let distinct: HashSet<CompressedDecaf> = chain.iter().copied().collect();
    assert_eq!(distinct.len(), chain.len());
    for encoding in &chain {
        assert!(!encoding.is_identity());
        assert_eq!(
            encoding.decompress().map(|point| point.compress()),
            Some(*encoding)
        );
    }

    // The block of zeros is the one fixed block left out above.  The map of
    // RFC 9496 sends the field element 0 to the identity, so 112 zero bytes
    // give the identity, here as in the reference model.  A caller that
    // must not get the identity has to test for it.
    assert!(DecafPoint::from_uniform_bytes(&[0; 112]).is_identity());
}

#[test]
#[cfg(feature = "precomputed-tables")]
fn basepoint_table_in_every_form_used() {
    // flamevm/src/tests/test_helpers.rs:28 re-exports the constant.
    use decaf448::constants::DECAF_BASEPOINT_TABLE;

    // Dalek exposes both methods without importing the BasepointTable trait.
    let base = element(8);
    let table = decaf448::decaf::DecafBasepointTable::create(&base);
    assert_eq!(table.basepoint(), base);
    assert_eq!(&table * &scalar(29), base * scalar(29));

    let secret = scalar(30);
    let tweak = scalar(31);
    let expected = DECAF_BASEPOINT_POINT * secret;

    // flamevm/src/tests/test_helpers.rs:582 and src/tests/test_contracts.rs:668.
    let x_point = DECAF_BASEPOINT_TABLE * &secret;
    assert_eq!(x_point, expected);
    let ik = (DECAF_BASEPOINT_TABLE * &secret).compress();
    assert_eq!(ik, expected.compress());
    assert_eq!(&secret * DECAF_BASEPOINT_TABLE, expected);

    // flamevm/src/contract.rs:115.
    let internal = element(7);
    let tweaked = (internal + DECAF_BASEPOINT_TABLE * &tweak).compress();
    assert_eq!(
        tweaked,
        (internal + DECAF_BASEPOINT_POINT * tweak).compress()
    );
}

// ------------------------------------------------------------------------
// Sums of products
// ------------------------------------------------------------------------

// The arrays are borrowed, as they are at the call sites.
#[allow(clippy::needless_borrows_for_generic_args)]
#[test]
#[cfg(feature = "alloc")]
fn multiscalar_mul_over_the_iterators_used() {
    use std::iter;

    use decaf448::traits::{MultiscalarMul, VartimeMultiscalarMul};

    let B = DECAF_BASEPOINT_POINT;
    let B_blinding = element(8);
    let n = 4usize;
    let G: Vec<DecafPoint> = (40..44).map(element).collect();
    let H: Vec<DecafPoint> = (50..54).map(element).collect();
    let a_L: Vec<Scalar> = (60..64).map(scalar).collect();
    let a_R: Vec<Scalar> = (70..74).map(scalar).collect();
    let blinding = scalar(80);
    let value = Scalar::from(1000u64);

    let inner = |scalars: &[Scalar], points: &[DecafPoint]| -> DecafPoint {
        scalars.iter().zip(points).map(|(s, P)| s * P).sum()
    };

    // bulletproofs/src/generators.rs:40: a Pedersen commitment.
    let commitment = DecafPoint::multiscalar_mul(&[value, blinding], &[B, B_blinding]);
    assert_eq!(commitment, value * B + blinding * B_blinding);

    // bulletproofs/src/r1cs/prover.rs:462: once and chains of references.
    let A_I = DecafPoint::multiscalar_mul(
        iter::once(&blinding).chain(a_L.iter()).chain(a_R.iter()),
        iter::once(&B_blinding).chain(G.iter()).chain(H.iter()),
    );
    let expected = blinding * B_blinding + inner(&a_L, &G) + inner(&a_R, &H);
    assert_eq!(A_I, expected);
    assert_eq!(A_I.compress(), expected.compress());

    // bulletproofs/src/inner_product_proof.rs:87: scalars made on the fly
    // by zipped maps, points from sub-slices.
    let factors: Vec<Scalar> = (90..98).map(scalar).collect();
    let half = n / 2;
    let L = DecafPoint::vartime_multiscalar_mul(
        a_L[..half]
            .iter()
            .zip(factors[half..2 * half].iter())
            .map(|(a_i, g)| a_i * g)
            .chain(
                a_R[half..]
                    .iter()
                    .zip(factors[..half].iter())
                    .map(|(b_i, h)| b_i * h),
            )
            .chain(iter::once(value)),
        G[half..]
            .iter()
            .chain(H[..half].iter())
            .chain(iter::once(&B)),
    );
    let mut expected = value * B;
    for i in 0..half {
        expected += (a_L[i] * factors[half + i]) * G[half + i];
        expected += (a_R[half + i] * factors[i]) * H[i];
    }
    assert_eq!(L, expected);

    // bulletproofs/src/inner_product_proof.rs:177: pairs in borrowed arrays.
    let (u, u_inv) = (scalar(99), scalar(99).invert());
    let folded = DecafPoint::vartime_multiscalar_mul(&[u_inv, u], &[G[0], G[1]]);
    assert_eq!(folded, u_inv * G[0] + u * G[1]);

    // starsig/src/batch.rs:124 and bulletproofs/src/r1cs/verifier.rs:477:
    // owned scalars, and points that are decoded as the sum reads them.
    let encodings: Vec<CompressedDecaf> = G.iter().map(|P| P.compress()).collect();
    let weights: Vec<Scalar> = a_L.clone();
    let check = DecafPoint::optional_multiscalar_mul(
        iter::once(blinding)
            .chain(weights.iter().cloned())
            .chain(iter::once(-Scalar::ONE)),
        iter::once(Some(B))
            .chain(encodings.iter().map(|encoding| encoding.decompress()))
            .chain(iter::once(Some(blinding * B + inner(&a_L, &G)))),
    );
    assert!(check.expect("every point decodes").is_identity());

    // starsig/src/batch.rs:82: a generic tail behind the generator.
    fn append<I, J>(
        basepoint_scalar: I::Item,
        dynamic_scalars: I,
        dynamic_points: J,
    ) -> Option<DecafPoint>
    where
        I: IntoIterator,
        I::Item: core::borrow::Borrow<Scalar>,
        J: IntoIterator<Item = Option<DecafPoint>>,
    {
        DecafPoint::optional_multiscalar_mul(
            iter::once(basepoint_scalar).chain(dynamic_scalars),
            iter::once(Some(DECAF_BASEPOINT_POINT)).chain(dynamic_points),
        )
    }
    let appended = append(value, weights.clone(), G.iter().map(|P| Some(*P)));
    assert_eq!(appended, Some(value * B + inner(&a_L, &G)));
}

#[test]
#[cfg(feature = "alloc")]
fn optional_multiscalar_mul_fails_on_any_point_that_does_not_decode() {
    use decaf448::traits::VartimeMultiscalarMul;

    // flamevm/src/tests/test_msm.rs:470-474 relies on this: a point has to
    // decode even when its scalar is zero and it cannot change the sum.
    let not_an_encoding = CompressedDecaf([0xff; 56]);
    assert_eq!(not_an_encoding.decompress(), None);

    for bad_scalar in [Scalar::ZERO, Scalar::ONE, scalar(5)] {
        for size in [1usize, 2, 9, 400] {
            for bad_index in [0, size / 2, size - 1] {
                let scalars: Vec<Scalar> = (0..size)
                    .map(|i| {
                        if i == bad_index {
                            bad_scalar
                        } else {
                            scalar(i as u8)
                        }
                    })
                    .collect();
                let encodings: Vec<CompressedDecaf> = (0..size)
                    .map(|i| {
                        if i == bad_index {
                            not_an_encoding
                        } else {
                            DECAF_BASEPOINT_COMPRESSED
                        }
                    })
                    .collect();

                let sum = DecafPoint::optional_multiscalar_mul(
                    scalars.iter(),
                    encodings.iter().map(|encoding| encoding.decompress()),
                );
                assert_eq!(sum, None, "size {}, index {}", size, bad_index);
            }
        }
    }

    // The sum `0 * G` of that test: present, and the identity.
    let sum = DecafPoint::optional_multiscalar_mul(
        [Scalar::ZERO],
        [DECAF_BASEPOINT_COMPRESSED.decompress()],
    );
    assert_eq!(sum, Some(DecafPoint::identity()));
}

// ------------------------------------------------------------------------
// Optional features
// ------------------------------------------------------------------------

#[test]
#[cfg(feature = "rand_core")]
fn random_scalars_and_points_from_the_generators_used() {
    use rand::rngs::StdRng;
    use rand::{CryptoRng, RngCore, SeedableRng};

    // bulletproofs draws from `&mut rand::thread_rng()` and passes the
    // generator on as `rng: &mut T`.
    fn draw<T: RngCore + CryptoRng>(rng: &mut T) -> (Scalar, Scalar, DecafPoint) {
        (
            Scalar::random(rng),
            Scalar::random(rng),
            DecafPoint::random(rng),
        )
    }

    let mut rng = StdRng::seed_from_u64(448);
    let (a, b, P) = draw(&mut rng);
    assert_ne!(a, b);
    assert!(!P.is_identity());

    let from_thread_rng = Scalar::random(&mut rand::thread_rng());
    assert!(bool::from(
        Scalar::from_canonical_bytes(from_thread_rng.to_bytes()).is_some()
    ));
}

#[test]
#[cfg(feature = "digest")]
fn hashing_to_the_group_matches_the_reference_model() {
    use decaf448::digest::Update;
    use sha3::Shake256;

    let mut count = 0;
    for case in common::cases(include_str!("vectors/api_hash_to_group.txt")) {
        case.expect_fields(2);
        let message = case.bytes_vec(0);
        let encoding = CompressedDecaf(case.bytes(1));

        // bulletproofs/src/generators.rs:48, with SHAKE256 for SHA3-512.
        let hashed = DecafPoint::hash_from_bytes::<Shake256>(&message);
        assert_eq!(hashed.compress(), encoding, "line {}", case.line());
        assert_eq!(encoding.decompress(), Some(hashed), "line {}", case.line());

        // The same message in two pieces.
        let (head, tail) = message.split_at(message.len() / 2);
        let mut hasher = Shake256::default();
        hasher.update(head);
        hasher.update(tail);
        assert_eq!(
            DecafPoint::from_hash(hasher).compress(),
            encoding,
            "line {}",
            case.line()
        );
        count += 1;
    }
    assert_eq!(count, 4, "unexpected number of cases");
}

#[test]
#[cfg(feature = "serde")]
fn serde_formats_are_the_canonical_bytes() {
    // starsig's `VerificationKey` derives both traits around a compressed
    // point; a signature is a compressed point and a scalar.
    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct Signature {
        R: CompressedDecaf,
        s: Scalar,
    }
    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct Opened {
        R: DecafPoint,
        s: Scalar,
    }

    let s = scalar(40);
    let R_point = element(9);
    let signature = Signature {
        R: R_point.compress(),
        s,
    };

    // 56 bytes each, with no length prefix: the wire format of both structs.
    let encoded = bincode::serialize(&signature).expect("serializes");
    assert_eq!(encoded.len(), 112);
    assert_eq!(encoded[..56], R_point.compress().to_bytes());
    assert_eq!(encoded[56..], s.to_bytes());
    assert_eq!(
        bincode::serialize(&Opened { R: R_point, s }).expect("serializes"),
        encoded
    );

    let decoded: Signature = bincode::deserialize(&encoded).expect("deserializes");
    assert_eq!(decoded, signature);
    let opened: Opened = bincode::deserialize(&encoded).expect("deserializes");
    assert_eq!(opened, Opened { R: R_point, s });

    // A compressed point is taken as it comes; a point and a scalar are checked.
    let mut bad_point = encoded.clone();
    bad_point[..56].copy_from_slice(&[0xff; 56]);
    assert!(bincode::deserialize::<Signature>(&bad_point).is_ok());
    assert!(bincode::deserialize::<Opened>(&bad_point).is_err());

    let mut bad_scalar = encoded.clone();
    bad_scalar[56..].copy_from_slice(&[0xff; 56]);
    assert!(bincode::deserialize::<Signature>(&bad_scalar).is_err());
    assert!(bincode::deserialize::<Opened>(&bad_scalar).is_err());

    assert!(bincode::deserialize::<Signature>(&encoded[..111]).is_err());
}
