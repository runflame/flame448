//! Gadgets written against the public constraint system API, proved and
//! verified: a shuffle, which needs a challenge, a small arithmetic
//! statement and a range proof.

#![allow(non_snake_case)]

use bulletproofs::r1cs::*;
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::seq::SliceRandom;
use rand::thread_rng;
use rand::Rng;

// Shuffle gadget (documented in docs/r1cs-docs-example.md)

/// A proof-of-shuffle.
struct ShuffleProof(R1CSProof);

impl ShuffleProof {
    /// Multiplies out `(v[0] - z) * (v[1] - z) * ... * (v[k-1] - z)` with
    /// `k - 1` gates and returns the output of the last gate.
    fn product_of_roots<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable], z: Scalar) -> Variable {
        let k = v.len();

        // The first gate multiplies the last two factors ...
        let (_, _, mut product) = cs.multiply(v[k - 1] - z, v[k - 2] - z);

        // ... and every further gate multiplies the product so far by the
        // factor before it.
        for i in (0..k - 2).rev() {
            let (_, _, out) = cs.multiply(product.into(), v[i] - z);
            product = out;
        }

        product
    }

    /// Constrains `y` to be a permutation of `x`.
    fn gadget<CS: RandomizableConstraintSystem>(
        cs: &mut CS,
        x: Vec<Variable>,
        y: Vec<Variable>,
    ) -> Result<(), R1CSError> {
        assert_eq!(x.len(), y.len());
        let k = x.len();

        if k == 1 {
            cs.constrain(y[0] - x[0]);
            return Ok(());
        }

        cs.specify_randomized_constraints(move |cs| {
            let z = cs.challenge_scalar(b"shuffle challenge");

            let x_product = Self::product_of_roots(cs, &x, z);
            let y_product = Self::product_of_roots(cs, &y, z);

            // The two polynomials have the same value at z.
            cs.constrain(x_product - y_product);

            Ok(())
        })
    }
}

impl ShuffleProof {
    /// Commits to the values of `input` and `output` and proves that the
    /// second list is a permutation of the first.
    ///
    /// Returns the proof, the commitments to the inputs and the
    /// commitments to the outputs.
    pub fn prove(
        pc_gens: &PedersenGens,
        bp_gens: &BulletproofGens,
        transcript: &mut Transcript,
        input: &[Scalar],
        output: &[Scalar],
    ) -> Result<(ShuffleProof, Vec<CompressedDecaf>, Vec<CompressedDecaf>), R1CSError> {
        // What is being proved, and for how many values, goes into the
        // transcript before the constraint system does.
        let k = input.len();
        transcript.append_message(b"dom-sep", b"ShuffleProof");
        transcript.append_u64(b"k", k as u64);

        let mut prover = Prover::new(pc_gens, transcript);

        // The test makes up the blinding factors.  An application would
        // prove a shuffle of commitments that exist already.
        let mut blinding_rng = thread_rng();

        let (input_commitments, input_vars): (Vec<_>, Vec<_>) = input
            .iter()
            .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
            .unzip();

        let (output_commitments, output_vars): (Vec<_>, Vec<_>) = output
            .iter()
            .map(|v| prover.commit(*v, Scalar::random(&mut blinding_rng)))
            .unzip();

        ShuffleProof::gadget(&mut prover, input_vars, output_vars)?;

        let proof = prover.prove(bp_gens)?;

        Ok((ShuffleProof(proof), input_commitments, output_commitments))
    }
}

impl ShuffleProof {
    /// Checks the proof that the values behind `output_commitments` are a
    /// permutation of the values behind `input_commitments`.
    pub fn verify(
        &self,
        pc_gens: &PedersenGens,
        bp_gens: &BulletproofGens,
        transcript: &mut Transcript,
        input_commitments: &[CompressedDecaf],
        output_commitments: &[CompressedDecaf],
    ) -> Result<(), R1CSError> {
        // The same preamble as the prover's.
        let k = input_commitments.len();
        transcript.append_message(b"dom-sep", b"ShuffleProof");
        transcript.append_u64(b"k", k as u64);

        let mut verifier = Verifier::new(transcript);

        let input_vars: Vec<_> = input_commitments
            .iter()
            .map(|V| verifier.commit(*V))
            .collect();

        let output_vars: Vec<_> = output_commitments
            .iter()
            .map(|V| verifier.commit(*V))
            .collect();

        ShuffleProof::gadget(&mut verifier, input_vars, output_vars)?;

        verifier.verify(&self.0, pc_gens, bp_gens)
    }
}

/// Generators that suffice for a shuffle of `k` values: `2 (k - 1)` gates,
/// rounded up to a power of two.
fn shuffle_gens(k: usize) -> (PedersenGens, BulletproofGens) {
    (
        PedersenGens::default(),
        BulletproofGens::new((2 * k).next_power_of_two(), 1),
    )
}

/// `k` random values that fit in 64 bits.
fn random_values(k: usize) -> Vec<Scalar> {
    let mut rng = thread_rng();
    (0..k).map(|_| Scalar::from(rng.gen::<u64>())).collect()
}

fn kshuffle_helper(k: usize) {
    // Known to both sides.
    let (pc_gens, bp_gens) = shuffle_gens(k);

    // The prover's side, in a block of its own so that none of its
    // secrets can reach the verifier by accident.
    let (proof, input_commitments, output_commitments) = {
        let input = random_values(k);
        let mut output = input.clone();
        output.shuffle(&mut thread_rng());

        let mut prover_transcript = Transcript::new(b"ShuffleProofTest");
        ShuffleProof::prove(&pc_gens, &bp_gens, &mut prover_transcript, &input, &output).unwrap()
    };

    {
        let mut verifier_transcript = Transcript::new(b"ShuffleProofTest");
        assert_eq!(
            proof.verify(
                &pc_gens,
                &bp_gens,
                &mut verifier_transcript,
                &input_commitments,
                &output_commitments
            ),
            Ok(())
        );
    }
}

#[test]
fn shuffle_gadget_test_1() {
    kshuffle_helper(1);
}

#[test]
fn shuffle_gadget_test_2() {
    kshuffle_helper(2);
}

#[test]
fn shuffle_gadget_test_3() {
    kshuffle_helper(3);
}

#[test]
fn shuffle_gadget_test_4() {
    kshuffle_helper(4);
}

#[test]
fn shuffle_gadget_test_5() {
    kshuffle_helper(5);
}

#[test]
fn shuffle_gadget_test_6() {
    kshuffle_helper(6);
}

#[test]
fn shuffle_gadget_test_7() {
    kshuffle_helper(7);
}

#[test]
fn shuffle_gadget_test_24() {
    kshuffle_helper(24);
}

#[test]
fn shuffle_gadget_test_42() {
    kshuffle_helper(42);
}

/// The size of a shuffle proof follows from the number of gates: none for
/// one value, `2 (k - 1)` in the second phase otherwise.
#[test]
fn shuffle_proof_sizes() {
    // (k, gates rounded up to a power of two, its logarithm)
    for (k, padded_gates, rounds) in [(1, 1, 0), (2, 2, 1), (3, 4, 2), (5, 8, 3), (9, 16, 4)] {
        assert_eq!((2 * (k - 1usize)).next_power_of_two(), padded_gates);

        let (pc_gens, bp_gens) = shuffle_gens(k);
        let input = random_values(k);
        let mut transcript = Transcript::new(b"ShuffleProofTest");
        let (proof, _, _) =
            ShuffleProof::prove(&pc_gens, &bp_gens, &mut transcript, &input, &input).unwrap();

        // A shuffle of one value has no second phase, and its proof
        // leaves the three commitments of that phase out.
        let elements = if k == 1 { 13 } else { 16 };
        let bytes = proof.0.to_bytes();
        assert_eq!(bytes.len(), 1 + 56 * (elements + 2 * rounds), "k = {}", k);
        assert_eq!(bytes.len(), proof.0.serialized_size(), "k = {}", k);
        assert_eq!(bytes[0], if k == 1 { 0 } else { 1 }, "k = {}", k);
    }
}

/// Outputs that are not a permutation of the inputs: the prover does not
/// notice, and the verifier rejects the proof.
#[test]
fn shuffle_gadget_rejects_what_is_not_a_permutation() {
    for k in [1, 2, 3, 8] {
        let (pc_gens, bp_gens) = shuffle_gens(k);

        let input = random_values(k);
        let mut output = input.clone();
        output.shuffle(&mut thread_rng());

        // One output off by one, and one input repeated among the outputs.
        let mut off_by_one = output.clone();
        off_by_one[k - 1] += Scalar::ONE;
        let mut repeated = output.clone();
        repeated[0] = output[k - 1] + Scalar::from(u64::from(k == 1));

        for wrong_output in [off_by_one, repeated] {
            let mut prover_transcript = Transcript::new(b"ShuffleProofTest");
            let (proof, input_commitments, output_commitments) = ShuffleProof::prove(
                &pc_gens,
                &bp_gens,
                &mut prover_transcript,
                &input,
                &wrong_output,
            )
            .unwrap();

            let mut verifier_transcript = Transcript::new(b"ShuffleProofTest");
            assert_eq!(
                proof.verify(
                    &pc_gens,
                    &bp_gens,
                    &mut verifier_transcript,
                    &input_commitments,
                    &output_commitments
                ),
                Err(R1CSError::VerificationError),
                "k = {}",
                k
            );
        }
    }
}

/// A shuffle proof is bound to the commitments, to their order and to the
/// transcript, even where the statement would still be true.
#[test]
fn shuffle_proof_is_bound_to_its_context() {
    let k = 4;
    let (pc_gens, bp_gens) = shuffle_gens(k);

    let input = random_values(k);
    let mut output = input.clone();
    output.reverse();

    let mut prover_transcript = Transcript::new(b"ShuffleProofTest");
    let (proof, input_commitments, output_commitments) =
        ShuffleProof::prove(&pc_gens, &bp_gens, &mut prover_transcript, &input, &output).unwrap();

    let verify = |label: &'static [u8], inputs: &[CompressedDecaf], outputs: &[CompressedDecaf]| {
        let mut verifier_transcript = Transcript::new(label);
        proof.verify(
            &pc_gens,
            &bp_gens,
            &mut verifier_transcript,
            inputs,
            outputs,
        )
    };
    let rejected = Err(R1CSError::VerificationError);

    assert_eq!(
        verify(b"ShuffleProofTest", &input_commitments, &output_commitments),
        Ok(())
    );

    // Another transcript.
    assert_eq!(
        verify(b"AnotherProofTest", &input_commitments, &output_commitments),
        rejected
    );

    // The same commitments in another order: the outputs are still a
    // permutation of the inputs, but this is not the proof of it.
    let mut reordered = input_commitments.clone();
    reordered.swap(0, 1);
    assert_eq!(
        verify(b"ShuffleProofTest", &reordered, &output_commitments),
        rejected
    );
    assert_eq!(
        verify(b"ShuffleProofTest", &output_commitments, &input_commitments),
        rejected
    );

    // Commitments to the same values with other blinding factors.
    let recommitted: Vec<CompressedDecaf> = input
        .iter()
        .map(|v| {
            pc_gens
                .commit(*v, Scalar::random(&mut thread_rng()))
                .compress()
        })
        .collect();
    assert_eq!(
        verify(b"ShuffleProofTest", &recommitted, &output_commitments),
        rejected
    );

    // A shuffle of fewer values.
    assert_eq!(
        verify(
            b"ShuffleProofTest",
            &input_commitments[..k - 1],
            &output_commitments[..k - 1]
        ),
        rejected
    );
}

/// The generators must cover the gates rounded up to a power of two, on
/// both sides.
#[test]
fn shuffle_needs_enough_generators() {
    let k = 4; // 6 gates, padded to 8
    let pc_gens = PedersenGens::default();
    let input = random_values(k);

    for capacity in [0, 1, 4, 6, 7] {
        let bp_gens = BulletproofGens::new(capacity, 1);
        let mut transcript = Transcript::new(b"ShuffleProofTest");
        assert_eq!(
            ShuffleProof::prove(&pc_gens, &bp_gens, &mut transcript, &input, &input).map(|_| ()),
            Err(R1CSError::InvalidGeneratorsLength),
            "capacity {}",
            capacity
        );
    }

    let bp_gens = BulletproofGens::new(8, 1);
    let mut transcript = Transcript::new(b"ShuffleProofTest");
    let (proof, input_commitments, output_commitments) =
        ShuffleProof::prove(&pc_gens, &bp_gens, &mut transcript, &input, &input).unwrap();

    for capacity in [0, 1, 4, 6, 7] {
        let bp_gens = BulletproofGens::new(capacity, 1);
        let mut transcript = Transcript::new(b"ShuffleProofTest");
        assert_eq!(
            proof.verify(
                &pc_gens,
                &bp_gens,
                &mut transcript,
                &input_commitments,
                &output_commitments
            ),
            Err(R1CSError::InvalidGeneratorsLength),
            "capacity {}",
            capacity
        );
    }

    // More generators than needed are as good as just enough.
    for capacity in [8, 9, 64] {
        let bp_gens = BulletproofGens::new(capacity, 2);
        let mut transcript = Transcript::new(b"ShuffleProofTest");
        assert_eq!(
            proof.verify(
                &pc_gens,
                &bp_gens,
                &mut transcript,
                &input_commitments,
                &output_commitments
            ),
            Ok(()),
            "capacity {}",
            capacity
        );
    }
}

/// Constrains `(a1 + a2) * (b1 + b2) = c1 + c2`: one gate for the
/// product and one linear constraint for the equality.
fn example_gadget<CS: ConstraintSystem>(
    cs: &mut CS,
    a1: LinearCombination,
    a2: LinearCombination,
    b1: LinearCombination,
    b2: LinearCombination,
    c1: LinearCombination,
    c2: LinearCombination,
) {
    let (_, _, c_var) = cs.multiply(a1 + a2, b1 + b2);
    cs.constrain(c1 + c2 - c_var);
}

/// The prover's side of the example.  The five values
/// `[a1, a2, b1, b2, c1]` are secret and committed; `c2` is public.
fn example_gadget_proof(
    pc_gens: &PedersenGens,
    bp_gens: &BulletproofGens,
    secrets: [u64; 5],
    c2: u64,
) -> Result<(R1CSProof, Vec<CompressedDecaf>), R1CSError> {
    let mut transcript = Transcript::new(b"R1CSExampleGadget");

    let mut prover = Prover::new(pc_gens, &mut transcript);

    // The secrets become high-level variables ...
    let (commitments, vars): (Vec<_>, Vec<_>) = secrets
        .iter()
        .map(|x| prover.commit(Scalar::from(*x), Scalar::random(&mut thread_rng())))
        .unzip();

    // ... the gadget relates them ...
    example_gadget(
        &mut prover,
        vars[0].into(),
        vars[1].into(),
        vars[2].into(),
        vars[3].into(),
        vars[4].into(),
        Scalar::from(c2).into(),
    );

    // ... and the constraint system turns into a proof.
    let proof = prover.prove(bp_gens)?;

    Ok((proof, commitments))
}

/// The verifier's side of the example: the same steps, with commitments
/// in the place of secrets.
fn example_gadget_verify(
    pc_gens: &PedersenGens,
    bp_gens: &BulletproofGens,
    c2: u64,
    proof: R1CSProof,
    commitments: Vec<CompressedDecaf>,
) -> Result<(), R1CSError> {
    let mut transcript = Transcript::new(b"R1CSExampleGadget");

    let mut verifier = Verifier::new(&mut transcript);

    let vars: Vec<_> = commitments.iter().map(|V| verifier.commit(*V)).collect();

    example_gadget(
        &mut verifier,
        vars[0].into(),
        vars[1].into(),
        vars[2].into(),
        vars[3].into(),
        vars[4].into(),
        Scalar::from(c2).into(),
    );

    verifier.verify(&proof, pc_gens, bp_gens)
}

fn example_gadget_roundtrip_helper(secrets: [u64; 5], c2: u64) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(128, 1);

    let (proof, commitments) = example_gadget_proof(&pc_gens, &bp_gens, secrets, c2)?;

    example_gadget_verify(&pc_gens, &bp_gens, c2, proof, commitments)
}

fn example_gadget_roundtrip_serialization_helper(
    secrets: [u64; 5],
    c2: u64,
) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(128, 1);

    let (proof, commitments) = example_gadget_proof(&pc_gens, &bp_gens, secrets, c2)?;

    // The proof goes over the wire as bytes.
    let proof = proof.to_bytes();
    // One gate, no second phase: a version byte and 13 elements.
    assert_eq!(proof.len(), 1 + 13 * 56);

    let proof = R1CSProof::from_bytes(&proof)?;

    example_gadget_verify(&pc_gens, &bp_gens, c2, proof, commitments)
}

#[test]
fn example_gadget_test() {
    // (3 + 4) * (6 + 1) = (40 + 9)
    assert_eq!(example_gadget_roundtrip_helper([3, 4, 6, 1, 40], 9), Ok(()));
    // (3 + 4) * (6 + 1) != (40 + 10)
    assert_eq!(
        example_gadget_roundtrip_helper([3, 4, 6, 1, 40], 10),
        Err(R1CSError::VerificationError)
    );
}

#[test]
fn example_gadget_serialization_test() {
    // (3 + 4) * (6 + 1) = (40 + 9)
    assert_eq!(
        example_gadget_roundtrip_serialization_helper([3, 4, 6, 1, 40], 9),
        Ok(())
    );
    // (3 + 4) * (6 + 1) != (40 + 10)
    assert_eq!(
        example_gadget_roundtrip_serialization_helper([3, 4, 6, 1, 40], 10),
        Err(R1CSError::VerificationError)
    );
}

/// Every secret of the example gadget is constrained: with any of them
/// changed, the statement is false and the proof is rejected.
#[test]
fn example_gadget_with_any_wrong_secret() {
    let right = [3, 4, 6, 1, 40];
    assert_eq!(example_gadget_roundtrip_helper(right, 9), Ok(()));

    for i in 0..5 {
        let mut wrong = right;
        wrong[i] += 1;
        assert_eq!(
            example_gadget_roundtrip_helper(wrong, 9),
            Err(R1CSError::VerificationError),
            "secret {}",
            i
        );
    }
}

/// The public constant belongs to the statement, and it is the verifier's
/// constraint system that decides what the statement is.
#[test]
fn example_gadget_proof_is_checked_against_the_verifiers_constant() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(128, 1);

    // (3 + 4) * (6 + 1) = (40 + 9), proved for c2 = 9 and checked for
    // other constants.
    let (proof, commitments) =
        example_gadget_proof(&pc_gens, &bp_gens, [3, 4, 6, 1, 40], 9).unwrap();
    for c2 in [0, 8, 10] {
        assert_eq!(
            example_gadget_verify(&pc_gens, &bp_gens, c2, proof.clone(), commitments.clone()),
            Err(R1CSError::VerificationError),
            "c2 = {}",
            c2
        );
    }
    assert_eq!(
        example_gadget_verify(&pc_gens, &bp_gens, 9, proof, commitments),
        Ok(())
    );

    // The prover has no use for constant terms: they do not enter the
    // proof.  A prover that builds its constraint system with c2 = 10,
    // which its secrets do not satisfy, makes the proof it would make
    // with c2 = 9.  The verifier's constant decides.
    let (proof, commitments) =
        example_gadget_proof(&pc_gens, &bp_gens, [3, 4, 6, 1, 40], 10).unwrap();
    assert_eq!(
        example_gadget_verify(&pc_gens, &bp_gens, 10, proof.clone(), commitments.clone()),
        Err(R1CSError::VerificationError)
    );
    assert_eq!(
        example_gadget_verify(&pc_gens, &bp_gens, 9, proof, commitments),
        Ok(())
    );
}

// Range Proof gadget

/// Constrains `v` to lie in the range `[0, 2^n)`, by writing it with `n`
/// bits.  The prover gives the value as `v_assignment`.
pub fn range_proof<CS: ConstraintSystem>(
    cs: &mut CS,
    mut v: LinearCombination,
    v_assignment: Option<u64>,
    n: usize,
) -> Result<(), R1CSError> {
    let mut exp_2 = Scalar::ONE;
    for i in 0..n {
        // One gate for bit i: its right wire b is the bit, its left wire a
        // is the complement of the bit.
        let (a, b, o) = cs.allocate_multiplier(v_assignment.map(|q| {
            let bit: u64 = (q >> i) & 1;
            ((1 - bit).into(), bit.into())
        }))?;

        // a * b = 0: one of the two is zero.
        cs.constrain(o.into());

        // a + b = 1: the other one is 1, so b is 0 or 1.
        cs.constrain(a + (b - 1u64));

        // Take b * 2^i away from v.
        v = v - b * exp_2;

        exp_2 = exp_2 + exp_2;
    }

    // What is left of v is zero: v is the sum of the b_i * 2^i.
    cs.constrain(v);

    Ok(())
}

#[test]
fn range_proof_gadget() {
    let mut rng = thread_rng();
    let m = 3; // number of values to test per `n`

    for n in [2, 10, 32, 63] {
        let (min, max) = (0u64, ((1u128 << n) - 1) as u64);
        let values: Vec<u64> = (0..m).map(|_| rng.gen_range(min..max)).collect();
        for v in values {
            assert_eq!(range_proof_helper(v, n), Ok(()));
        }
        // The ends of the range, and the first value beyond it.
        assert_eq!(range_proof_helper(min, n), Ok(()));
        assert_eq!(range_proof_helper(max, n), Ok(()));
        assert_eq!(
            range_proof_helper(max + 1, n),
            Err(R1CSError::VerificationError)
        );
    }
}

/// Proves that `v_val` has `n` bits.
fn range_proof_prove(
    pc_gens: &PedersenGens,
    bp_gens: &BulletproofGens,
    v_val: u64,
    n: usize,
) -> Result<(R1CSProof, CompressedDecaf), R1CSError> {
    let mut prover_transcript = Transcript::new(b"RangeProofTest");
    let mut rng = thread_rng();

    let mut prover = Prover::new(pc_gens, &mut prover_transcript);

    let (com, var) = prover.commit(v_val.into(), Scalar::random(&mut rng));
    assert!(range_proof(&mut prover, var.into(), Some(v_val), n).is_ok());

    let proof = prover.prove(bp_gens)?;

    Ok((proof, com))
}

/// Checks a proof that the value behind `commitment` has `n` bits.
fn range_proof_verify(
    pc_gens: &PedersenGens,
    bp_gens: &BulletproofGens,
    proof: &R1CSProof,
    commitment: CompressedDecaf,
    n: usize,
) -> Result<(), R1CSError> {
    let mut verifier_transcript = Transcript::new(b"RangeProofTest");
    let mut verifier = Verifier::new(&mut verifier_transcript);

    let var = verifier.commit(commitment);

    // The verifier has no assignment to give.
    assert!(range_proof(&mut verifier, var.into(), None, n).is_ok());

    verifier.verify(proof, pc_gens, bp_gens)
}

fn range_proof_helper(v_val: u64, n: usize) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(128, 1);

    let (proof, commitment) = range_proof_prove(&pc_gens, &bp_gens, v_val, n)?;

    range_proof_verify(&pc_gens, &bp_gens, &proof, commitment, n)
}

/// A proof that a value has `n` bits says nothing to a verifier who asks
/// about another number of bits, not even about a larger one, for which
/// the statement is true as well.
#[test]
fn range_proof_gadget_is_bound_to_the_bitsize() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(128, 1);

    let (proof, commitment) = range_proof_prove(&pc_gens, &bp_gens, 5, 8).unwrap();

    assert_eq!(
        range_proof_verify(&pc_gens, &bp_gens, &proof, commitment, 8),
        Ok(())
    );
    for n in [4, 7, 9, 16] {
        assert_eq!(
            range_proof_verify(&pc_gens, &bp_gens, &proof, commitment, n),
            Err(R1CSError::VerificationError),
            "n = {}",
            n
        );
    }
}

/// The prover fails without assignments, and says so.
#[test]
fn range_proof_gadget_without_assignment() {
    let pc_gens = PedersenGens::default();
    let mut transcript = Transcript::new(b"RangeProofTest");
    let mut prover = Prover::new(&pc_gens, &mut transcript);

    let (_, var) = prover.commit(5u64.into(), Scalar::random(&mut thread_rng()));
    assert_eq!(
        range_proof(&mut prover, var.into(), None, 8),
        Err(R1CSError::MissingAssignment)
    );
}
