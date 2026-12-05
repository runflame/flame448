//! How long it takes to prove and to verify a shuffle of `k` values with
//! the constraint system API, for `k` from 2 to 1024.  A shuffle of `k`
//! values has `2 (k - 1)` multiplication gates, all of them in the
//! randomization phase.

#![allow(non_snake_case)]

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};

use bulletproofs::r1cs::*;
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::seq::SliceRandom;
use rand::Rng;

// The shuffle gadget of tests/r1cs.rs, which docs/r1cs-docs-example.md
// explains.  A benchmark and a test are built by different harnesses and
// cannot share the code, so it is written out here once more and has to
// be kept the same by hand.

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

        // The benchmark makes up the blinding factors.  An application
        // would prove a shuffle of commitments that exist already.
        let mut blinding_rng = rand::thread_rng();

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

// End of the code shared with tests/r1cs.rs.

/// Binary logarithm of maximum shuffle size.
const LG_MAX_SHUFFLE_SIZE: usize = 10;
/// Maximum shuffle size to benchmark.
const MAX_SHUFFLE_SIZE: usize = 1 << LG_MAX_SHUFFLE_SIZE;

/// The shuffle sizes to benchmark: the powers of two up to the maximum.
fn shuffle_sizes() -> impl Iterator<Item = usize> {
    (1..=LG_MAX_SHUFFLE_SIZE).map(|i| 1 << i)
}

/// `k` random values that fit in 64 bits, and the same values in a random
/// order.
fn random_shuffle(k: usize) -> (Vec<Scalar>, Vec<Scalar>) {
    let mut rng = rand::thread_rng();
    let input: Vec<Scalar> = (0..k).map(|_| Scalar::from(rng.gen::<u64>())).collect();
    let mut output = input.clone();
    output.shuffle(&mut rng);
    (input, output)
}

fn bench_kshuffle_prove(c: &mut Criterion) {
    // The generators are made once, outside of the measurements: a
    // shuffle of the maximum size has fewer than 2 * MAX_SHUFFLE_SIZE
    // gates.
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(2 * MAX_SHUFFLE_SIZE, 1);

    let mut group = c.benchmark_group("k-shuffle proof creation");
    for k in shuffle_sizes() {
        group.bench_with_input(BenchmarkId::from_parameter(k), &k, |b, &k| {
            let (input, output) = random_shuffle(k);

            b.iter(|| {
                // Each proof starts from a fresh transcript.
                let mut prover_transcript = Transcript::new(b"ShuffleBenchmark");
                ShuffleProof::prove(&pc_gens, &bp_gens, &mut prover_transcript, &input, &output)
                    .unwrap()
            })
        });
    }
    group.finish();
}

criterion_group! {
    name = kshuffle_prove;
    // The large shuffles take long enough that few samples suffice.
    config = Criterion::default().sample_size(10);
    targets =
    bench_kshuffle_prove,
}

fn bench_kshuffle_verify(c: &mut Criterion) {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(2 * MAX_SHUFFLE_SIZE, 1);

    let mut group = c.benchmark_group("k-shuffle proof verification");
    for k in shuffle_sizes() {
        group.bench_with_input(BenchmarkId::from_parameter(k), &k, |b, &k| {
            // The proof is made in a block of its own: the verifier gets
            // the proof and the commitments and nothing else.
            let (proof, input_commitments, output_commitments) = {
                let (input, output) = random_shuffle(k);

                let mut prover_transcript = Transcript::new(b"ShuffleBenchmark");
                ShuffleProof::prove(&pc_gens, &bp_gens, &mut prover_transcript, &input, &output)
                    .unwrap()
            };

            b.iter(|| {
                // Each verification starts from a fresh transcript.
                let mut verifier_transcript = Transcript::new(b"ShuffleBenchmark");
                proof
                    .verify(
                        &pc_gens,
                        &bp_gens,
                        &mut verifier_transcript,
                        &input_commitments,
                        &output_commitments,
                    )
                    .unwrap()
            })
        });
    }
    group.finish();
}

criterion_group! {
    name = kshuffle_verify;
    // The large shuffles take long enough that few samples suffice.
    config = Criterion::default().sample_size(10);
    targets =
    bench_kshuffle_verify,
}

criterion_main!(kshuffle_prove, kshuffle_verify);
