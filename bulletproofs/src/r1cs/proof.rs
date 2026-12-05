#![allow(non_snake_case)]
//! Definition of the proof struct.

use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use decaf448::traits::{Identity, IsIdentity};

use crate::errors::R1CSError;
use crate::inner_product_proof::InnerProductProof;
use crate::util;

use serde::de::Visitor;
use serde::{self, Deserialize, Deserializer, Serialize, Serializer};

/// The first byte of a serialized proof without second-phase commitments.
const ONE_PHASE_COMMITMENTS: u8 = 0;
/// The first byte of a serialized proof with second-phase commitments.
const TWO_PHASE_COMMITMENTS: u8 = 1;

/// The size in bytes of an encoded scalar and of an encoded group element.
const ELEMENT_SIZE: usize = 56;

/// A proof of some statement specified by a
/// [`ConstraintSystem`](crate::r1cs::ConstraintSystem).
///
/// The statement is a set of gadget functions, each of which adds
/// constraints to whatever [`ConstraintSystem`](crate::r1cs::ConstraintSystem)
/// it is given.  The prover creates a [`Prover`](crate::r1cs::Prover),
/// commits its secret inputs, runs the gadgets on it and ends with
/// [`Prover::prove`](crate::r1cs::Prover::prove), which turns the
/// constraint system into an `R1CSProof`.  The verifier creates a
/// [`Verifier`](crate::r1cs::Verifier), gives it the commitments, runs
/// the same gadgets and ends with
/// [`Verifier::verify`](crate::r1cs::Verifier::verify).
///
/// The proof does not contain the commitments to the inputs.  The
/// verifier has to have them from elsewhere.
#[derive(Clone, Debug)]
#[allow(non_snake_case)]
pub struct R1CSProof {
    /// \\(A\_I\'\\): commits to the left and right inputs of the
    /// multiplication gates of the first phase.
    pub(super) A_I1: CompressedDecaf,
    /// \\(A\_O\'\\): commits to the outputs of the multiplication gates
    /// of the first phase.
    pub(super) A_O1: CompressedDecaf,
    /// \\(S\'\\): commits to the vectors that blind the inputs of the
    /// gates of the first phase.
    pub(super) S1: CompressedDecaf,
    /// \\(A\_I\'\'\\): commits to the left and right inputs of the
    /// multiplication gates of the second phase.  The identity if that
    /// phase allocated no gates.
    pub(super) A_I2: CompressedDecaf,
    /// \\(A\_O\'\'\\): commits to the outputs of the multiplication
    /// gates of the second phase.  The identity if that phase allocated
    /// no gates.
    pub(super) A_O2: CompressedDecaf,
    /// \\(S\'\'\\): commits to the vectors that blind the inputs of the
    /// gates of the second phase.  The identity if that phase allocated
    /// no gates.
    pub(super) S2: CompressedDecaf,
    /// \\(T\_1\\): commits to the coefficient \\(t\_1\\) of \\(t(x)\\).
    pub(super) T_1: CompressedDecaf,
    /// \\(T\_3\\): commits to the coefficient \\(t\_3\\) of \\(t(x)\\).
    pub(super) T_3: CompressedDecaf,
    /// \\(T\_4\\): commits to the coefficient \\(t\_4\\) of \\(t(x)\\).
    pub(super) T_4: CompressedDecaf,
    /// \\(T\_5\\): commits to the coefficient \\(t\_5\\) of \\(t(x)\\).
    pub(super) T_5: CompressedDecaf,
    /// \\(T\_6\\): commits to the coefficient \\(t\_6\\) of \\(t(x)\\).
    pub(super) T_6: CompressedDecaf,
    /// \\(t(x)\\): the value of the polynomial \\(t\\) at the challenge \\(x\\).
    pub(super) t_x: Scalar,
    /// \\(\tilde{t}(x)\\): the blinding factor that opens the commitment
    /// to \\(t(x)\\) which the verifier puts together.
    pub(super) t_x_blinding: Scalar,
    /// \\(\tilde{e}\\): the blinding factor of the commitment to
    /// \\(\mathbf{l}(x)\\) and \\(\mathbf{r}(x)\\) which the verifier
    /// puts together.
    pub(super) e_blinding: Scalar,
    /// The inner product argument for \\(\mathbf{l}(x)\\) and
    /// \\(\mathbf{r}(x)\\).
    pub(super) ipp_proof: InnerProductProof,
}

impl R1CSProof {
    /// Serializes the proof into a byte array of 1 version byte and
    /// \\(13 + 2k\\) or \\(16 + 2k\\) elements of 56 bytes each, where
    /// \\(k=\lceil \log_2(n) \rceil\\) and \\(n\\) is the number of
    /// multiplication gates.
    ///
    /// # Layout
    ///
    /// The layout of the r1cs proof encoding is:
    /// * 1 version byte: 0 if the proof has no second-phase commitments,
    ///   1 if it has them,
    /// * 8 or 11 compressed decaf448 points
    ///   \\(A_{I1},A_{O1},S_1,(A_{I2},A_{O2},S_2),T_1,T_3,T_4,T_5,T_6\\);
    ///   the three points in parentheses are left out when all of them
    ///   are the identity, which is the case when no multiplication gates
    ///   were allocated in the randomization phase,
    /// * three scalars \\(t_x, \tilde{t}_x, \tilde{e}\\),
    /// * \\(k\\) pairs of compressed decaf448 points \\(L_0,R_0\dots,L_{k-1},R_{k-1}\\),
    /// * two scalars \\(a, b\\).
    ///
    /// The proof takes \\(1 + 56 \cdot (13 + 2k)\\) bytes in the first
    /// case and \\(1 + 56 \cdot (16 + 2k)\\) bytes in the second.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.serialized_size());
        if self.missing_phase2_commitments() {
            buf.push(ONE_PHASE_COMMITMENTS);
            buf.extend_from_slice(self.A_I1.as_bytes());
            buf.extend_from_slice(self.A_O1.as_bytes());
            buf.extend_from_slice(self.S1.as_bytes());
        } else {
            buf.push(TWO_PHASE_COMMITMENTS);
            buf.extend_from_slice(self.A_I1.as_bytes());
            buf.extend_from_slice(self.A_O1.as_bytes());
            buf.extend_from_slice(self.S1.as_bytes());
            buf.extend_from_slice(self.A_I2.as_bytes());
            buf.extend_from_slice(self.A_O2.as_bytes());
            buf.extend_from_slice(self.S2.as_bytes());
        }
        buf.extend_from_slice(self.T_1.as_bytes());
        buf.extend_from_slice(self.T_3.as_bytes());
        buf.extend_from_slice(self.T_4.as_bytes());
        buf.extend_from_slice(self.T_5.as_bytes());
        buf.extend_from_slice(self.T_6.as_bytes());
        buf.extend_from_slice(self.t_x.as_bytes());
        buf.extend_from_slice(self.t_x_blinding.as_bytes());
        buf.extend_from_slice(self.e_blinding.as_bytes());
        buf.extend(self.ipp_proof.to_bytes_iter());
        buf
    }

    /// Returns the size in bytes required to serialize the `R1CSProof`.
    pub fn serialized_size(&self) -> usize {
        // version tag + (11 or 14) elements + the ipp
        let elements = if self.missing_phase2_commitments() {
            11
        } else {
            14
        };
        1 + elements * ELEMENT_SIZE + self.ipp_proof.serialized_size()
    }

    /// Whether the proof is serialized without the three second-phase
    /// commitments: they are left out when all three are the identity.
    fn missing_phase2_commitments(&self) -> bool {
        self.A_I2.is_identity() && self.A_O2.is_identity() && self.S2.is_identity()
    }

    /// Deserializes the proof from a byte slice.
    ///
    /// Returns [`R1CSError::FormatError`] if
    /// * the slice is empty,
    /// * the version byte is neither 0 nor 1,
    /// * what follows the version byte is not a whole number of 56-byte
    ///   elements, or has fewer of them than a proof of that version
    ///   needs, or leaves an odd number of them for the pairs
    ///   \\(L_j, R_j\\),
    /// * there are 32 or more such pairs (the proof is too big), or
    /// * one of the five scalars is not canonical, that is, not below
    ///   the order of the decaf448 group.
    ///
    /// The points are stored as they come and are not decoded here.
    /// Verification decodes them and fails if one of them is not a valid
    /// compressed decaf448 point.
    pub fn from_bytes(slice: &[u8]) -> Result<R1CSProof, R1CSError> {
        if slice.is_empty() {
            return Err(R1CSError::FormatError);
        }
        let version = slice[0];
        let mut slice = &slice[1..];

        if !slice.len().is_multiple_of(ELEMENT_SIZE) {
            return Err(R1CSError::FormatError);
        }

        let minlength = match version {
            ONE_PHASE_COMMITMENTS => 11 * ELEMENT_SIZE,
            TWO_PHASE_COMMITMENTS => 14 * ELEMENT_SIZE,
            _ => return Err(R1CSError::FormatError),
        };

        if slice.len() < minlength {
            return Err(R1CSError::FormatError);
        }

        // Takes the next element off the front of the slice.
        macro_rules! read56 {
            () => {{
                let tmp = util::read56(slice);
                slice = &slice[ELEMENT_SIZE..];
                tmp
            }};
        }

        let A_I1 = CompressedDecaf(read56!());
        let A_O1 = CompressedDecaf(read56!());
        let S1 = CompressedDecaf(read56!());
        let (A_I2, A_O2, S2) = if version == ONE_PHASE_COMMITMENTS {
            (
                CompressedDecaf::identity(),
                CompressedDecaf::identity(),
                CompressedDecaf::identity(),
            )
        } else {
            (
                CompressedDecaf(read56!()),
                CompressedDecaf(read56!()),
                CompressedDecaf(read56!()),
            )
        };
        let T_1 = CompressedDecaf(read56!());
        let T_3 = CompressedDecaf(read56!());
        let T_4 = CompressedDecaf(read56!());
        let T_5 = CompressedDecaf(read56!());
        let T_6 = CompressedDecaf(read56!());
        let t_x = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56!()))
            .ok_or(R1CSError::FormatError)?;
        let t_x_blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56!()))
            .ok_or(R1CSError::FormatError)?;
        let e_blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(read56!()))
            .ok_or(R1CSError::FormatError)?;

        // The parser of the inner product proof reports a `ProofError`.
        let ipp_proof = InnerProductProof::from_bytes(slice).map_err(|_| R1CSError::FormatError)?;

        Ok(R1CSProof {
            A_I1,
            A_O1,
            S1,
            A_I2,
            A_O2,
            S2,
            T_1,
            T_3,
            T_4,
            T_5,
            T_6,
            t_x,
            t_x_blinding,
            e_blinding,
            ipp_proof,
        })
    }
}

/// A proof is serialized as one byte string, the one that
/// [`R1CSProof::to_bytes`] returns.
impl Serialize for R1CSProof {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(&self.to_bytes()[..])
    }
}

/// A proof is deserialized from one byte string, with the checks of
/// [`R1CSProof::from_bytes`].
impl<'de> Deserialize<'de> for R1CSProof {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct R1CSProofVisitor;

        impl<'de> Visitor<'de> for R1CSProofVisitor {
            type Value = R1CSProof;

            fn expecting(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                formatter.write_str("a valid R1CSProof")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<R1CSProof, E>
            where
                E: serde::de::Error,
            {
                // `Error::custom` wants a message that implements
                // `Display`, and `R1CSError` does so only with `std`.
                #[cfg(feature = "std")]
                return R1CSProof::from_bytes(v).map_err(serde::de::Error::custom);
                // Without `std` a fixed message takes its place.
                #[cfg(not(feature = "std"))]
                return R1CSProof::from_bytes(v)
                    .map_err(|_| serde::de::Error::custom("deserialization error"));
            }
        }

        deserializer.deserialize_bytes(R1CSProofVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use decaf448::constants::BASEPOINT_ORDER;

    /// A proof with `rounds` pairs in its inner product proof, and with
    /// or without second-phase commitments.
    ///
    /// Element number `i` of the serialized form is filled with the byte
    /// `i + 1` if it is a point and is the scalar `i + 1` if it is a
    /// scalar.  That is no proof of anything, but the parser does not
    /// decode points, and the tests of this module are about bytes.
    fn sample(rounds: usize, two_phase: bool) -> R1CSProof {
        let mut next = 0u8;
        let mut tag = || {
            next += 1;
            next
        };
        let mut point = || CompressedDecaf([tag(); 56]);

        let (A_I1, A_O1, S1) = (point(), point(), point());
        let (A_I2, A_O2, S2) = if two_phase {
            (point(), point(), point())
        } else {
            (
                CompressedDecaf::identity(),
                CompressedDecaf::identity(),
                CompressedDecaf::identity(),
            )
        };
        let (T_1, T_3, T_4, T_5, T_6) = (point(), point(), point(), point(), point());
        let (t_x, t_x_blinding, e_blinding) = (
            Scalar::from(tag() as u64),
            Scalar::from(tag() as u64),
            Scalar::from(tag() as u64),
        );
        let mut point = || CompressedDecaf([tag(); 56]);
        let (L_vec, R_vec) = (0..rounds).map(|_| (point(), point())).unzip();
        let (a, b) = (Scalar::from(tag() as u64), Scalar::from(tag() as u64));

        R1CSProof {
            A_I1,
            A_O1,
            S1,
            A_I2,
            A_O2,
            S2,
            T_1,
            T_3,
            T_4,
            T_5,
            T_6,
            t_x,
            t_x_blinding,
            e_blinding,
            ipp_proof: InnerProductProof { L_vec, R_vec, a, b },
        }
    }

    /// The 56 bytes of element number `i`, the version byte not counted.
    fn element(bytes: &[u8], i: usize) -> &[u8] {
        &bytes[1 + 56 * i..1 + 56 * (i + 1)]
    }

    #[test]
    fn serialized_form_is_the_documented_one() {
        for rounds in [0, 1, 2, 5, 10] {
            for two_phase in [false, true] {
                let proof = sample(rounds, two_phase);
                let bytes = proof.to_bytes();

                let elements = if two_phase { 16 } else { 13 } + 2 * rounds;
                assert_eq!(bytes.len(), 1 + 56 * elements);
                assert_eq!(bytes.len(), proof.serialized_size());
                assert_eq!(bytes[0], two_phase as u8);

                // The sample numbers its elements in the order of the
                // layout, scalars in little-endian.
                for i in 0..elements {
                    let scalars_at = if two_phase { 11 } else { 8 };
                    let is_scalar = (scalars_at..scalars_at + 3).contains(&i) || i >= elements - 2;
                    let mut expected = [i as u8 + 1; 56];
                    if is_scalar {
                        expected[1..].fill(0);
                    }
                    assert_eq!(element(&bytes, i), expected, "element {}", i);
                }

                let parsed = R1CSProof::from_bytes(&bytes).unwrap();
                assert_eq!(parsed.to_bytes(), bytes);
                assert_eq!(parsed.A_I1, proof.A_I1);
                assert_eq!(parsed.A_O1, proof.A_O1);
                assert_eq!(parsed.S1, proof.S1);
                assert_eq!(parsed.A_I2, proof.A_I2);
                assert_eq!(parsed.A_O2, proof.A_O2);
                assert_eq!(parsed.S2, proof.S2);
                assert_eq!(parsed.T_1, proof.T_1);
                assert_eq!(parsed.T_3, proof.T_3);
                assert_eq!(parsed.T_4, proof.T_4);
                assert_eq!(parsed.T_5, proof.T_5);
                assert_eq!(parsed.T_6, proof.T_6);
                assert_eq!(parsed.t_x, proof.t_x);
                assert_eq!(parsed.t_x_blinding, proof.t_x_blinding);
                assert_eq!(parsed.e_blinding, proof.e_blinding);
                assert_eq!(parsed.ipp_proof.L_vec, proof.ipp_proof.L_vec);
                assert_eq!(parsed.ipp_proof.R_vec, proof.ipp_proof.R_vec);
                assert_eq!(parsed.ipp_proof.a, proof.ipp_proof.a);
                assert_eq!(parsed.ipp_proof.b, proof.ipp_proof.b);
            }
        }
    }

    #[test]
    fn second_phase_commitments_are_left_out_only_if_all_three_are_the_identity() {
        let identity = CompressedDecaf::identity();
        for kept in 0..3 {
            let mut proof = sample(1, true);
            if kept != 0 {
                proof.A_I2 = identity;
            }
            if kept != 1 {
                proof.A_O2 = identity;
            }
            if kept != 2 {
                proof.S2 = identity;
            }
            let bytes = proof.to_bytes();
            assert_eq!(bytes[0], TWO_PHASE_COMMITMENTS);
            assert_eq!(bytes.len(), 1 + 56 * 18);
            assert_eq!(R1CSProof::from_bytes(&bytes).unwrap().to_bytes(), bytes);
        }
    }

    /// The format has two encodings of a proof without second-phase
    /// commitments: the short one, and the long one with three identity
    /// elements written out.  The parser accepts both, the serializer
    /// produces the short one.
    #[test]
    fn written_out_identity_commitments_are_accepted_and_not_reproduced() {
        let proof = sample(1, false);
        let short = proof.to_bytes();

        let mut long = vec![TWO_PHASE_COMMITMENTS];
        long.extend_from_slice(&short[1..1 + 3 * 56]);
        long.extend_from_slice(&[0u8; 3 * 56]);
        long.extend_from_slice(&short[1 + 3 * 56..]);

        let parsed = R1CSProof::from_bytes(&long).unwrap();
        assert!(parsed.missing_phase2_commitments());
        assert_eq!(parsed.to_bytes(), short);
    }

    #[test]
    fn from_bytes_rejects_wrong_lengths_and_versions() {
        let rejected = |bytes: &[u8]| {
            assert_eq!(
                R1CSProof::from_bytes(bytes).unwrap_err(),
                R1CSError::FormatError
            )
        };

        rejected(&[]);

        for two_phase in [false, true] {
            let bytes = sample(2, two_phase).to_bytes();
            assert!(R1CSProof::from_bytes(&bytes).is_ok());

            // The version byte alone, and every length that is not the
            // version byte and whole elements.
            rejected(&bytes[..1]);
            rejected(&bytes[1..]);
            rejected(&bytes[..bytes.len() - 1]);
            rejected(&[&bytes[..], &[0u8]].concat());

            // An element less or more leaves half a pair of L and R.
            rejected(&bytes[..bytes.len() - 56]);
            rejected(&[&bytes[..], &[0u8; 56]].concat());

            // A pair less or more is another proof of the right form.
            assert!(R1CSProof::from_bytes(&bytes[..bytes.len() - 2 * 56]).is_ok());
            assert!(R1CSProof::from_bytes(&[&bytes[..], &[0u8; 2 * 56]].concat()).is_ok());

            // Too few elements for the fixed part of the proof.
            let fixed = if two_phase { 16 } else { 13 };
            for elements in 0..fixed {
                rejected(&bytes[..1 + 56 * elements]);
            }
            assert!(R1CSProof::from_bytes(&sample(0, two_phase).to_bytes()).is_ok());

            // Only 0 and 1 are versions.
            for version in 2..=255u8 {
                let mut bytes = bytes.clone();
                bytes[0] = version;
                rejected(&bytes);
            }

            // 31 pairs of L and R is the most that a proof can have.
            let version = [two_phase as u8];
            let zeros = |pairs: usize| vec![0u8; 56 * (fixed + 2 * pairs)];
            assert!(R1CSProof::from_bytes(&[&version[..], &zeros(31)].concat()).is_ok());
            rejected(&[&version[..], &zeros(32)].concat());
        }

        // The version says how many elements the fixed part has: a proof
        // of one version is not one of the other.
        let mut bytes = sample(2, false).to_bytes();
        bytes[0] = TWO_PHASE_COMMITMENTS;
        rejected(&bytes);
        let mut bytes = sample(2, true).to_bytes();
        bytes[0] = ONE_PHASE_COMMITMENTS;
        rejected(&bytes);
    }

    #[test]
    fn from_bytes_rejects_non_canonical_scalars() {
        // The largest canonical scalar, the order (which is the smallest
        // value that is not canonical), and the largest 448-bit value.
        let order_minus_one = (-Scalar::ONE).to_bytes();
        let order = BASEPOINT_ORDER;
        let all_ones = [0xffu8; 56];

        for (two_phase, scalars) in [(false, [8, 9, 10, 15, 16]), (true, [11, 12, 13, 18, 19])] {
            let bytes = sample(2, two_phase).to_bytes();

            // t_x, t_x_blinding, e_blinding, a and b.
            for i in scalars {
                let range = 1 + 56 * i..1 + 56 * (i + 1);

                let mut accepted = bytes.clone();
                accepted[range.clone()].copy_from_slice(&order_minus_one);
                assert!(R1CSProof::from_bytes(&accepted).is_ok());

                for non_canonical in [order, all_ones] {
                    let mut rejected = bytes.clone();
                    rejected[range.clone()].copy_from_slice(&non_canonical);
                    assert_eq!(
                        R1CSProof::from_bytes(&rejected).unwrap_err(),
                        R1CSError::FormatError
                    );
                }
            }

            // The other elements are points, which the parser does not
            // look at.
            for i in (0..bytes.len() / 56).filter(|i| !scalars.contains(i)) {
                let mut accepted = bytes.clone();
                accepted[1 + 56 * i..1 + 56 * (i + 1)].copy_from_slice(&all_ones);
                assert!(R1CSProof::from_bytes(&accepted).is_ok());
            }
        }
    }

    #[test]
    fn serde_carries_the_bytes_of_to_bytes() {
        for two_phase in [false, true] {
            let proof = sample(3, two_phase);
            let bytes = proof.to_bytes();

            // bincode writes a byte string as its length and its bytes.
            let encoded = bincode::serialize(&proof).unwrap();
            assert_eq!(encoded[..8], (bytes.len() as u64).to_le_bytes());
            assert_eq!(encoded[8..], bytes[..]);

            let decoded: R1CSProof = bincode::deserialize(&encoded).unwrap();
            assert_eq!(decoded.to_bytes(), bytes);

            // What `from_bytes` rejects, deserialization rejects.
            let mut bad_version = bytes.clone();
            bad_version[0] = 2;
            let truncated = &bytes[..bytes.len() - 1];
            let mut bad_scalar = bytes.clone();
            let len = bad_scalar.len();
            bad_scalar[len - 56..].copy_from_slice(&BASEPOINT_ORDER);
            for bad in [&bad_version[..], truncated, &bad_scalar[..], &[]] {
                assert!(R1CSProof::from_bytes(bad).is_err());
                let encoded = bincode::serialize(bad).unwrap();
                assert!(bincode::deserialize::<R1CSProof>(&encoded).is_err());
            }
        }
    }
}
