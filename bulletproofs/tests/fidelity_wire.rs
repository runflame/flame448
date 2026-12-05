//! Bytes that nobody vouches for go to `from_bytes` and, if they parse, to
//! the verifier.
//!
//! What parses is decided by the rules of the Ristretto crate that this one
//! was ported from, with elements of 56 bytes in the place of 32: a whole
//! number of elements, the fixed elements of the proof and two more for
//! each round of the inner product argument, fewer than 32 rounds, and
//! canonical scalars.  Points are not looked at before the proof is
//! verified.  Nothing may panic on the way, every refusal to parse is a
//! `FormatError`, and no proof made of garbage verifies.

#![allow(non_snake_case)]

use rand_core::{RngCore, SeedableRng};

use rand_chacha::ChaChaRng;

use decaf448::constants::DECAF_BASEPOINT_COMPRESSED;
use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;

use merlin::Transcript;

use bulletproofs::{BulletproofGens, LinearProof, PedersenGens, ProofError, RangeProof};

/// The bytes of a scalar and of a group element.
const ELEMENT: usize = 56;

/// Inputs of every length up to this one are tried: 25 elements, which is
/// a range proof with 8 rounds, and three bytes more.
const MAX_LEN: usize = 25 * ELEMENT + 3;

/// What an input is filled with.
#[derive(Copy, Clone, Debug, PartialEq)]
enum Filling {
    /// Zero bytes.  Every element is the scalar zero and the encoding of
    /// the identity.
    Zeros,
    /// Random bytes with the top byte of every element cleared.  Every
    /// element is a canonical scalar; as a point it may or may not be valid.
    Small,
    /// 0xff bytes.  No element is a canonical scalar.
    Ones,
    /// Random bytes.  An element is a canonical scalar one time in four.
    Random,
}

const FILLINGS: [Filling; 4] = [
    Filling::Zeros,
    Filling::Small,
    Filling::Ones,
    Filling::Random,
];

impl Filling {
    /// Whether every element of the input is certain to be a canonical
    /// scalar, so that the length alone decides whether the input parses.
    fn is_canonical(self) -> bool {
        matches!(self, Filling::Zeros | Filling::Small)
    }

    /// `len` bytes whose elements start at `offset`.
    fn bytes(self, len: usize, offset: usize, rng: &mut ChaChaRng) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        match self {
            Filling::Zeros => {}
            Filling::Ones => bytes.fill(0xff),
            Filling::Small | Filling::Random => rng.fill_bytes(&mut bytes),
        }
        if self == Filling::Small {
            for i in (offset + ELEMENT - 1..len).step_by(ELEMENT) {
                bytes[i] = 0;
            }
        }
        bytes
    }
}

/// The number of rounds of a proof of `len` bytes that has `fixed`
/// elements besides the `L` and `R` of each round, or `None` if there is no
/// such proof: `len` is not a whole number of elements, or not `fixed` and
/// an even number more, or stands for 32 rounds or more.
fn rounds(len: usize, fixed: usize) -> Option<usize> {
    if !len.is_multiple_of(ELEMENT) {
        return None;
    }
    let elements = len / ELEMENT;
    if elements < fixed || !(elements - fixed).is_multiple_of(2) {
        return None;
    }
    let k = (elements - fixed) / 2;
    (k < 32).then_some(k)
}

/// A range proof is `A, S, T_1, T_2, t_x, t_x_blinding, e_blinding`, then
/// the inner product proof with its `a` and `b`: 9 elements and the rounds.
#[test]
fn range_proof_from_untrusted_bytes() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 4);
    let mut rng = ChaChaRng::from_seed([1u8; 32]);

    let mut parsed = 0;
    for len in 0..=MAX_LEN {
        for filling in FILLINGS {
            let bytes = filling.bytes(len, 0, &mut rng);
            let shape = rounds(len, 9);

            let proof = match RangeProof::from_bytes(&bytes) {
                Ok(proof) => proof,
                Err(e) => {
                    assert_eq!(e, ProofError::FormatError);
                    assert!(
                        shape.is_none() || !filling.is_canonical(),
                        "{:?} of {} bytes was refused",
                        filling,
                        len
                    );
                    continue;
                }
            };
            assert!(shape.is_some(), "{:?} of {} bytes parsed", filling, len);
            assert_ne!(filling, Filling::Ones);
            assert_eq!(proof.to_bytes(), bytes);
            if filling.is_canonical() {
                parsed += 1;
            }

            // Whatever the statement, the answer is no.  That includes no
            // commitments at all and a number that is not a power of two.
            for n in [8, 16, 32, 64] {
                for m in 0..=4 {
                    let commitments = vec![DECAF_BASEPOINT_COMPRESSED; m];
                    let mut transcript = Transcript::new(b"fidelity");
                    assert_eq!(
                        proof.verify_multiple(&bp_gens, &pc_gens, &mut transcript, &commitments, n),
                        Err(ProofError::VerificationError),
                        "{:?} of {} bytes, n = {}, m = {}",
                        filling,
                        len,
                        n,
                        m
                    );
                }
            }
        }
    }

    // Two fillings parse whenever the length allows it, which is for
    // 9, 11, ..., 25 elements.
    assert_eq!(parsed, 2 * 9);
}

/// 31 rounds are the most that parse.  A verifier that is given such a
/// proof refuses it on the number of rounds, long before anything of
/// 2^31 entries would be computed.
#[test]
fn range_proof_with_31_rounds_parses_and_one_with_32_does_not() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 1);
    let mut rng = ChaChaRng::from_seed([2u8; 32]);

    let bytes = Filling::Small.bytes((9 + 2 * 32) * ELEMENT, 0, &mut rng);
    assert_eq!(
        RangeProof::from_bytes(&bytes).err(),
        Some(ProofError::FormatError)
    );

    let bytes = &bytes[..(9 + 2 * 31) * ELEMENT];
    let proof = RangeProof::from_bytes(bytes).unwrap();
    assert_eq!(proof.to_bytes(), bytes);

    let mut transcript = Transcript::new(b"fidelity");
    assert_eq!(
        proof.verify_single(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            &DECAF_BASEPOINT_COMPRESSED,
            64
        ),
        Err(ProofError::VerificationError)
    );
}

/// A linear proof is the `L` and `R` of each round, then `S`, `a` and `r`:
/// 3 elements and the rounds.
#[test]
fn linear_proof_from_untrusted_bytes() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(8, 1);
    let G: Vec<DecafPoint> = bp_gens.share(0).G(8).cloned().collect();
    let mut rng = ChaChaRng::from_seed([3u8; 32]);

    let mut parsed = 0;
    for len in 0..=MAX_LEN {
        for filling in FILLINGS {
            let bytes = filling.bytes(len, 0, &mut rng);
            let shape = rounds(len, 3);

            let proof = match LinearProof::from_bytes(&bytes) {
                Ok(proof) => proof,
                Err(e) => {
                    assert_eq!(e, ProofError::FormatError);
                    assert!(
                        shape.is_none() || !filling.is_canonical(),
                        "{:?} of {} bytes was refused",
                        filling,
                        len
                    );
                    continue;
                }
            };
            assert!(shape.is_some(), "{:?} of {} bytes parsed", filling, len);
            assert_ne!(filling, Filling::Ones);
            assert_eq!(proof.to_bytes(), bytes);
            if filling.is_canonical() {
                parsed += 1;
            }

            // Statements of every length up to 8, the empty one and those
            // that are not a power of two among them.
            for n in 0..=8 {
                let b: Vec<Scalar> = (0..n).map(|i| Scalar::from(i as u64 + 1)).collect();
                let mut transcript = Transcript::new(b"fidelity");
                assert_eq!(
                    proof.verify(
                        &mut transcript,
                        &DECAF_BASEPOINT_COMPRESSED,
                        &G[..n],
                        &pc_gens.B,
                        &pc_gens.B_blinding,
                        b,
                    ),
                    Err(ProofError::VerificationError),
                    "{:?} of {} bytes, n = {}",
                    filling,
                    len,
                    n
                );
            }
        }
    }

    // 3, 5, ..., 25 elements.
    assert_eq!(parsed, 2 * 12);
}

/// A constraint system proof is a version byte, then `A_I1, A_O1, S1`,
/// then `A_I2, A_O2, S2` if the version is 1, then `T_1, T_3, T_4, T_5,
/// T_6, t_x, t_x_blinding, e_blinding`, then the inner product proof:
/// 13 or 16 elements and the rounds.
#[cfg(feature = "yoloproofs")]
#[test]
fn r1cs_proof_from_untrusted_bytes() {
    use bulletproofs::r1cs::{ConstraintSystem, R1CSError, R1CSProof, Verifier};

    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(8, 1);
    let mut rng = ChaChaRng::from_seed([4u8; 32]);

    assert_eq!(
        R1CSProof::from_bytes(&[]).err(),
        Some(R1CSError::FormatError)
    );

    let mut parsed = 0;
    for version in [0u8, 1, 2, 0xff] {
        let fixed = match version {
            0 => Some(13),
            1 => Some(16),
            _ => None,
        };

        for len in 1..=MAX_LEN + 1 {
            for filling in FILLINGS {
                let mut bytes = filling.bytes(len, 1, &mut rng);
                bytes[0] = version;
                let shape = fixed.and_then(|fixed| rounds(len - 1, fixed));

                let proof = match R1CSProof::from_bytes(&bytes) {
                    Ok(proof) => proof,
                    Err(e) => {
                        assert_eq!(e, R1CSError::FormatError);
                        assert!(
                            shape.is_none() || !filling.is_canonical(),
                            "version {}, {:?} of {} bytes was refused",
                            version,
                            filling,
                            len
                        );
                        continue;
                    }
                };
                assert!(
                    shape.is_some(),
                    "version {}, {:?} of {} bytes parsed",
                    version,
                    filling,
                    len
                );
                assert_ne!(filling, Filling::Ones);
                if filling.is_canonical() {
                    parsed += 1;
                }

                if version == 1 && filling == Filling::Zeros {
                    // Three identity elements for the second phase are
                    // read, and written back as a proof without them.
                    let written = proof.to_bytes();
                    assert_eq!(written[0], 0);
                    assert_eq!(written[1..], bytes[1 + 3 * ELEMENT..]);
                } else {
                    assert_eq!(proof.to_bytes(), bytes);
                }

                // Systems of 0, 1, 2 and 3 gates, which are padded to 1, 1,
                // 2 and 4.
                for gates in 0..=3 {
                    let mut transcript = Transcript::new(b"fidelity");
                    let mut verifier = Verifier::new(&mut transcript);
                    let v = verifier.commit(DECAF_BASEPOINT_COMPRESSED);
                    for _ in 0..gates {
                        let (_, _, out) = verifier.multiply(v.into(), v.into());
                        verifier.constrain(out - v);
                    }
                    assert_eq!(
                        verifier.verify(&proof, &pc_gens, &bp_gens),
                        Err(R1CSError::VerificationError),
                        "version {}, {:?} of {} bytes, {} gates",
                        version,
                        filling,
                        len,
                        gates
                    );
                }
            }
        }
    }

    // 13, 15, ..., 25 elements without the second phase and 16, 18, ..., 24
    // with it.
    assert_eq!(parsed, 2 * (7 + 5));
}
