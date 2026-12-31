//! The same consumer expressions run against the original Flame dependency and this port.
//! The two groups have different wire encodings. Each test checks a group law, an
//! encoding rule or an API contract separately in each group.

macro_rules! shared_tests {
    () => {
        use curve::scalar::Scalar;
        use curve::traits::Identity;

        #[test]
        fn canonical_wire_and_arithmetic() {
            let s = Scalar::from_bytes_mod_order_wide(&[0xa5; 2 * WIDTH]);
            assert_eq!(
                Option::from(Scalar::from_canonical_bytes(s.to_bytes())),
                Some(s)
            );
            assert!(bool::from(
                Scalar::from_canonical_bytes([0xff; WIDTH]).is_none()
            ));
            let h = Point::from_uniform_bytes(&[0x5a; 2 * WIDTH]);
            let p = Point::vartime_double_scalar_mul_basepoint(&s, &h, &Scalar::ONE);
            assert_eq!(p, s * h + BASE);
            assert_eq!(Point::mul_base(&s), BASE * s);
            let encoded = p.compress();
            let wire: &[u8; WIDTH] = encoded.as_bytes();
            assert_eq!(
                Compressed::try_from(&wire[..]).unwrap().decompress(),
                Some(p)
            );
            assert!(Compressed::from_slice(&wire[1..]).is_err());
            assert!(Compressed::from_slice(&[0xff; WIDTH])
                .unwrap()
                .decompress()
                .is_none());
            assert_eq!(Point::identity().compress().to_bytes(), [0; WIDTH]);
        }

        #[cfg(feature = "alloc")]
        #[test]
        fn batch_and_multiscalar_operations() {
            use curve::traits::{
                MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
            };

            let h = Point::from_uniform_bytes(&[0x5a; 2 * WIDTH]);
            let points = [BASE, Point::identity(), h];
            let scalars = [Scalar::from(9u8), Scalar::ZERO, -Scalar::ONE];
            let expected = Point::mul_base(&scalars[0]) - h;
            assert_eq!(Point::multiscalar_mul(scalars, &points), expected);
            assert_eq!(Point::vartime_multiscalar_mul(&scalars, points), expected);
            assert_eq!(
                Point::optional_multiscalar_mul(scalars, [Some(BASE), None, Some(h)]),
                None
            );
            let pre = Precomputation::new(&points[..1]);
            assert_eq!(
                pre.vartime_mixed_multiscalar_mul(&scalars[..1], &scalars[1..], &points[1..]),
                expected
            );
            assert_eq!(
                Point::double_and_compress_batch(&points),
                points.map(|p| (p + p).compress())
            );

            let original = [scalars[0], -Scalar::ONE];
            let mut inverses = original;
            let product_inverse = Scalar::batch_invert(&mut inverses);
            assert_eq!(inverses, original.map(|s| s.invert()));
            assert_eq!(
                product_inverse * original.into_iter().product::<Scalar>(),
                Scalar::ONE
            );
            assert_eq!(Scalar::batch_invert(&mut []), Scalar::ONE);
        }

        #[cfg(feature = "precomputed-tables")]
        #[test]
        fn caller_selected_basepoint() {
            let h = Point::from_uniform_bytes(&[0x5a; 2 * WIDTH]);
            let table = Table::create(&h);
            assert_eq!(table.basepoint(), h);
            assert_eq!(&table * &Scalar::from(17u8), h * Scalar::from(17u8));
        }

        #[cfg(feature = "digest")]
        #[test]
        fn incremental_hash_matches_one_shot() {
            use sha3::digest::Update;

            let mut hash = Hash::default();
            hash.update(b"api ");
            hash.update(b"contract");
            assert_eq!(
                Point::from_hash(hash.clone()),
                Point::hash_from_bytes::<Hash>(b"api contract")
            );
            assert_eq!(
                Scalar::from_hash(hash),
                Scalar::hash_from_bytes::<Hash>(b"api contract")
            );
        }

        #[cfg(feature = "serde")]
        #[test]
        fn serde_validates_points_and_scalars() {
            assert_eq!(
                bincode::serialize(&BASE).unwrap(),
                BASE.compress().as_bytes()
            );
            let invalid = [0xff; WIDTH];
            assert!(bincode::deserialize::<Compressed>(&invalid)
                .unwrap()
                .decompress()
                .is_none());
            assert!(bincode::deserialize::<Point>(&invalid).is_err());
            assert!(bincode::deserialize::<Scalar>(&invalid).is_err());
        }
    };
}

mod ristretto {
    use curve::constants::RISTRETTO_BASEPOINT_POINT as BASE;
    #[cfg(feature = "precomputed-tables")]
    use curve::ristretto::RistrettoBasepointTable as Table;
    #[cfg(feature = "alloc")]
    use curve::ristretto::VartimeRistrettoPrecomputation as Precomputation;
    use curve::ristretto::{CompressedRistretto as Compressed, RistrettoPoint as Point};
    use curve25519_dalek as curve;
    #[cfg(feature = "digest")]
    use sha3::Sha3_512 as Hash;
    const WIDTH: usize = 32;
    shared_tests!();
}

mod decaf {
    use curve::constants::DECAF_BASEPOINT_POINT as BASE;
    #[cfg(feature = "precomputed-tables")]
    use curve::decaf::DecafBasepointTable as Table;
    #[cfg(feature = "alloc")]
    use curve::decaf::VartimeDecafPrecomputation as Precomputation;
    use curve::decaf::{CompressedDecaf as Compressed, DecafPoint as Point};
    use decaf448 as curve;
    #[cfg(feature = "digest")]
    use sha3::Shake256 as Hash;
    const WIDTH: usize = 56;
    shared_tests!();

    // Not shared: the original draws from the generators of rand_core 0.6,
    // this port from those of 0.10.
    #[cfg(feature = "rand_core")]
    #[test]
    fn accepts_a_dynamically_dispatched_rng() {
        use rand::{rngs::StdRng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(448);
        let rng: &mut dyn rand_core::CryptoRng = &mut rng;
        let s = Scalar::random(rng);
        let p = Point::random(rng);
        assert_eq!(Point::mul_base(&s), BASE * s);
        assert_eq!(p.compress().decompress(), Some(p));
    }
}
