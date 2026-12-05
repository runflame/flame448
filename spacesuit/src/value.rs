use bulletproofs::r1cs::{ConstraintSystem, Prover, R1CSError, Variable, Verifier};
use core::borrow::BorrowMut;
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::{CryptoRng, Rng};

use crate::signed_integer::SignedInteger;

/// A secret _quantity_ (a signed integer with a 64-bit absolute value)
/// together with a secret _flavor_ (a scalar).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Value {
    /// Secret quantity
    pub q: SignedInteger,
    /// Secret flavor
    pub f: Scalar,
}

/// Pedersen commitments to the quantity and to the flavor of a [`Value`]:
/// two 56-byte encodings of decaf448 group elements.
pub struct CommittedValue {
    /// Pedersen commitment to a quantity
    pub q: CompressedDecaf,
    /// Pedersen commitment to a flavor
    pub f: CompressedDecaf,
}

/// The two variables that stand for a value in a constraint system,
/// together with the value itself where it is known.
#[derive(Clone, Debug)]
pub struct AllocatedValue {
    /// R1CS variable representing the quantity
    pub q: Variable,
    /// R1CS variable representing the flavor
    pub f: Variable,
    /// Secret assignment to the two variables.  The prover has it and the
    /// verifier does not.  It is boxed, so that a value without an
    /// assignment carries a null pointer and nothing more.
    pub assignment: Option<Box<Value>>,
}

impl Value {
    /// Returns a value with the quantity zero and the flavor zero.
    pub fn zero() -> Value {
        Value {
            q: 0u64.into(),
            f: Scalar::ZERO,
        }
    }

    /// Allocates a variable for the quantity and one for the flavor, and
    /// returns them as an `AllocatedValue` that keeps `self` as its
    /// assignment.
    ///
    /// The two variables are the inputs of one multiplication gate, whose
    /// output is not used.
    pub fn allocate<CS: ConstraintSystem>(&self, cs: &mut CS) -> Result<AllocatedValue, R1CSError> {
        let q_scalar = self.q.to_scalar();
        let (q_var, f_var, _) = cs.allocate_multiplier(Some((q_scalar, self.f)))?;

        Ok(AllocatedValue {
            q: q_var,
            f: f_var,
            assignment: Some(Box::new(*self)),
        })
    }
}

impl AllocatedValue {
    /// Allocates the variables of a value whose assignment is not known.
    ///
    /// This is the verifier's way.  A prover's constraint system fails
    /// here with [`R1CSError::MissingAssignment`].
    pub(crate) fn unassigned<CS: ConstraintSystem>(
        cs: &mut CS,
    ) -> Result<AllocatedValue, R1CSError> {
        let (q, f, _) = cs.allocate_multiplier(None)?;

        Ok(Self {
            q,
            f,
            assignment: None,
        })
    }

    /// Allocates the variables of `n` values whose assignments are not
    /// known.
    pub(crate) fn unassigned_vec<CS: ConstraintSystem>(
        cs: &mut CS,
        n: usize,
    ) -> Result<Vec<AllocatedValue>, R1CSError> {
        (0..n).map(|_| Self::unassigned(cs)).collect()
    }
}

/// Extension trait for committing values to the prover's constraint
/// system.
///
/// It is public because the tests and the benchmarks of the crate, which
/// see only the public API, commit their values through it.
pub trait ProverCommittable {
    /// Result of committing Self to a constraint system.
    type Output;

    /// Commits the type to a constraint system.
    ///
    /// The blinding factors of the commitments are drawn from `rng`.
    fn commit<T: BorrowMut<Transcript>, R: Rng + CryptoRng>(
        &self,
        prover: &mut Prover<T>,
        rng: &mut R,
    ) -> Self::Output;
}

impl ProverCommittable for Value {
    type Output = (CommittedValue, AllocatedValue);

    /// Commits to the quantity and then to the flavor, each with a
    /// blinding factor of its own.
    fn commit<T: BorrowMut<Transcript>, R: Rng + CryptoRng>(
        &self,
        prover: &mut Prover<T>,
        rng: &mut R,
    ) -> Self::Output {
        let (q_commit, q_var) = prover.commit(self.q.to_scalar(), Scalar::random(rng));
        let (f_commit, f_var) = prover.commit(self.f, Scalar::random(rng));
        let commitments = CommittedValue {
            q: q_commit,
            f: f_commit,
        };
        let vars = AllocatedValue {
            q: q_var,
            f: f_var,
            assignment: Some(Box::new(*self)),
        };
        (commitments, vars)
    }
}

impl ProverCommittable for Vec<Value> {
    type Output = (Vec<CommittedValue>, Vec<AllocatedValue>);

    /// Commits to the values one after another, in the order of the list.
    fn commit<T: BorrowMut<Transcript>, R: Rng + CryptoRng>(
        &self,
        prover: &mut Prover<T>,
        rng: &mut R,
    ) -> Self::Output {
        self.iter().map(|value| value.commit(prover, rng)).unzip()
    }
}

/// Extension trait for committing values to the verifier's constraint
/// system.
///
/// It is public for the same reason as [`ProverCommittable`].
pub trait VerifierCommittable {
    /// Result of committing Self to a constraint system.
    type Output;

    /// Commits the type to a constraint system.
    fn commit<T: BorrowMut<Transcript>>(&self, verifier: &mut Verifier<T>) -> Self::Output;
}

impl VerifierCommittable for CommittedValue {
    type Output = AllocatedValue;

    /// Enters the commitment to the quantity and then the commitment to
    /// the flavor, as the prover made them.
    fn commit<T: BorrowMut<Transcript>>(&self, verifier: &mut Verifier<T>) -> Self::Output {
        AllocatedValue {
            q: verifier.commit(self.q),
            f: verifier.commit(self.f),
            assignment: None,
        }
    }
}

impl VerifierCommittable for Vec<CommittedValue> {
    type Output = Vec<AllocatedValue>;

    /// Enters the commitments one after another, in the order of the
    /// list.
    fn commit<T: BorrowMut<Transcript>>(&self, verifier: &mut Verifier<T>) -> Self::Output {
        self.iter().map(|value| value.commit(verifier)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulletproofs::PedersenGens;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn value(q: u64, f: u64) -> Value {
        Value {
            q: q.into(),
            f: f.into(),
        }
    }

    #[test]
    fn zero_value() {
        let zero = Value::zero();
        assert_eq!(zero.q, SignedInteger::from(0u64));
        assert_eq!(zero.q.to_u64(), Some(0));
        assert_eq!(zero.f, Scalar::ZERO);
        assert_eq!(zero, value(0, 0));
    }

    #[test]
    fn allocation_takes_one_multiplier_per_value() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"ValueTest"));

        let negative = Value {
            q: -SignedInteger::from(3u64),
            f: 888u64.into(),
        };
        let values = [value(5, 666), negative, Value::zero()];

        for (i, v) in values.iter().enumerate() {
            let allocated = v.allocate(&mut prover).expect("the prover has the value");

            // The quantity is the left input and the flavor the right
            // input of the same gate.
            assert_eq!(allocated.q, Variable::MultiplierLeft(i));
            assert_eq!(allocated.f, Variable::MultiplierRight(i));
            assert_eq!(allocated.assignment.as_deref(), Some(v));

            // The variables carry the scalar forms of the two fields.
            assert_eq!(prover.eval(&allocated.q.into()), v.q.to_scalar());
            assert_eq!(prover.eval(&allocated.f.into()), v.f);
            assert_eq!(
                prover.eval(&Variable::MultiplierOutput(i).into()),
                v.q.to_scalar() * v.f
            );
            assert_eq!(prover.metrics().multipliers, i + 1);
        }

        // Allocation alone constrains nothing.
        assert_eq!(prover.metrics().constraints, 0);
    }

    #[test]
    fn verifier_allocates_without_assignments() {
        let mut verifier = Verifier::new(Transcript::new(b"ValueTest"));

        let one = AllocatedValue::unassigned(&mut verifier).expect("the verifier needs no value");
        assert_eq!(one.q, Variable::MultiplierLeft(0));
        assert_eq!(one.f, Variable::MultiplierRight(0));
        assert!(one.assignment.is_none());

        let more =
            AllocatedValue::unassigned_vec(&mut verifier, 3).expect("the verifier needs no value");
        assert_eq!(more.len(), 3);
        for (i, allocated) in more.iter().enumerate() {
            assert_eq!(allocated.q, Variable::MultiplierLeft(i + 1));
            assert_eq!(allocated.f, Variable::MultiplierRight(i + 1));
            assert!(allocated.assignment.is_none());
        }
        assert_eq!(verifier.metrics().multipliers, 4);
        assert_eq!(verifier.metrics().constraints, 0);

        assert!(AllocatedValue::unassigned_vec(&mut verifier, 0)
            .expect("the verifier needs no value")
            .is_empty());
        assert_eq!(verifier.metrics().multipliers, 4);

        // A value that is known is allocated in the same way, and keeps
        // its assignment even on the verifier's side.
        let known = value(0, 0)
            .allocate(&mut verifier)
            .expect("the verifier needs no value");
        assert_eq!(known.q, Variable::MultiplierLeft(4));
        assert_eq!(known.f, Variable::MultiplierRight(4));
        assert_eq!(known.assignment.as_deref(), Some(&Value::zero()));
    }

    #[test]
    fn prover_cannot_allocate_without_assignments() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"ValueTest"));

        assert_eq!(
            AllocatedValue::unassigned(&mut prover).err(),
            Some(R1CSError::MissingAssignment)
        );
        assert_eq!(
            AllocatedValue::unassigned_vec(&mut prover, 2).err(),
            Some(R1CSError::MissingAssignment)
        );
        assert_eq!(prover.metrics().multipliers, 0);
    }

    #[test]
    fn prover_commits_to_quantity_then_flavor() {
        let pc_gens = PedersenGens::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"ValueTest"));

        let negative = Value {
            q: -SignedInteger::from(u64::MAX),
            f: 888u64.into(),
        };
        let values = vec![value(5, 666), negative, Value::zero()];

        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        // A second generator in the same state replays the blinding
        // factors.
        let mut replay = rng.clone();

        let (commitments, variables) = values.commit(&mut prover, &mut rng);
        assert_eq!(commitments.len(), 3);
        assert_eq!(variables.len(), 3);

        for (i, v) in values.iter().enumerate() {
            let q_blinding = Scalar::random(&mut replay);
            let f_blinding = Scalar::random(&mut replay);
            assert_ne!(q_blinding, f_blinding);

            assert_eq!(
                commitments[i].q,
                pc_gens.commit(v.q.to_scalar(), q_blinding).compress()
            );
            assert_eq!(commitments[i].f, pc_gens.commit(v.f, f_blinding).compress());
            assert_eq!(commitments[i].q.as_bytes().len(), 56);
            assert_eq!(commitments[i].f.as_bytes().len(), 56);

            assert_eq!(variables[i].q, Variable::Committed(2 * i));
            assert_eq!(variables[i].f, Variable::Committed(2 * i + 1));
            assert_eq!(variables[i].assignment.as_deref(), Some(v));

            assert_eq!(prover.eval(&variables[i].q.into()), v.q.to_scalar());
            assert_eq!(prover.eval(&variables[i].f.into()), v.f);
        }

        // Committing allocates no multipliers and adds no constraints.
        assert_eq!(prover.metrics().multipliers, 0);
        assert_eq!(prover.metrics().constraints, 0);

        // A single value is committed in the same way.
        let single = value(9, 444);
        let (commitment, variable) = single.commit(&mut prover, &mut rng);
        let q_blinding = Scalar::random(&mut replay);
        let f_blinding = Scalar::random(&mut replay);
        assert_eq!(
            commitment.q,
            pc_gens.commit(Scalar::from(9u64), q_blinding).compress()
        );
        assert_eq!(
            commitment.f,
            pc_gens.commit(Scalar::from(444u64), f_blinding).compress()
        );
        assert_eq!(variable.q, Variable::Committed(6));
        assert_eq!(variable.f, Variable::Committed(7));
    }

    #[test]
    fn verifier_commits_in_the_same_order() {
        let pc_gens = PedersenGens::default();
        let mut rng = ChaCha20Rng::from_seed([8u8; 32]);

        let mut prover_transcript = Transcript::new(b"ValueTest");
        let mut prover = Prover::new(&pc_gens, &mut prover_transcript);
        let values = vec![value(1, 888), value(4, 666)];
        let (commitments, prover_variables) = values.commit(&mut prover, &mut rng);
        drop(prover);

        let mut verifier_transcript = Transcript::new(b"ValueTest");
        let mut verifier = Verifier::new(&mut verifier_transcript);
        let verifier_variables = commitments.commit(&mut verifier);

        assert_eq!(verifier_variables.len(), 2);
        for (i, allocated) in verifier_variables.iter().enumerate() {
            assert_eq!(allocated.q, Variable::Committed(2 * i));
            assert_eq!(allocated.f, Variable::Committed(2 * i + 1));
            assert!(allocated.assignment.is_none());

            // The same variables as on the prover's side.
            assert_eq!(allocated.q, prover_variables[i].q);
            assert_eq!(allocated.f, prover_variables[i].f);
        }
        assert_eq!(verifier.metrics().multipliers, 0);
        assert_eq!(verifier.metrics().constraints, 0);
        drop(verifier);

        // Both transcripts absorbed the same four commitments in the same
        // order, so they are in the same state.
        let mut prover_challenge = [0u8; 32];
        let mut verifier_challenge = [0u8; 32];
        prover_transcript.challenge_bytes(b"test", &mut prover_challenge);
        verifier_transcript.challenge_bytes(b"test", &mut verifier_challenge);
        assert_eq!(prover_challenge, verifier_challenge);

        // A single committed value is entered in the same way.
        let mut verifier = Verifier::new(Transcript::new(b"ValueTest"));
        let allocated = commitments[1].commit(&mut verifier);
        assert_eq!(allocated.q, Variable::Committed(0));
        assert_eq!(allocated.f, Variable::Committed(1));
        assert!(allocated.assignment.is_none());
    }
}
