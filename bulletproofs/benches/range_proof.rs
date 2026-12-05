//! How long it takes to create and to verify an aggregated range proof,
//! for every bitsize and for 1 to 32 values.

#![allow(non_snake_case)]

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};

use rand::Rng;

use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;

use merlin::Transcript;

use bulletproofs::RangeProof;
use bulletproofs::{BulletproofGens, PedersenGens};

static AGGREGATION_SIZES: [usize; 6] = [1, 2, 4, 8, 16, 32];

/// Generators for `m` values of `n` bits, and a witness: `m` random
/// values of `n` bits with their blinding factors.
struct Statement {
    n: usize,
    pc_gens: PedersenGens,
    bp_gens: BulletproofGens,
    values: Vec<u64>,
    blindings: Vec<Scalar>,
}

impl Statement {
    fn random(n: usize, m: usize) -> Statement {
        let pc_gens = PedersenGens::default();
        let bp_gens = BulletproofGens::new(n, m);
        let mut rng = rand::thread_rng();

        let (min, max) = (0u64, ((1u128 << n) - 1) as u64);
        let values: Vec<u64> = (0..m).map(|_| rng.gen_range(min..=max)).collect();
        let blindings: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut rng)).collect();

        Statement {
            n,
            pc_gens,
            bp_gens,
            values,
            blindings,
        }
    }

    fn prove(&self) -> (RangeProof, Vec<CompressedDecaf>) {
        // Each proof creation requires a clean transcript.
        let mut transcript = Transcript::new(b"AggregateRangeProofBenchmark");

        RangeProof::prove_multiple(
            &self.bp_gens,
            &self.pc_gens,
            &mut transcript,
            &self.values,
            &self.blindings,
            self.n,
        )
        .unwrap()
    }
}

fn create_aggregated_rangeproof_helper(n: usize, c: &mut Criterion) {
    let label = format!("Aggregated {}-bit rangeproof creation", n);

    let mut group = c.benchmark_group(label);
    for m in AGGREGATION_SIZES {
        group.bench_with_input(BenchmarkId::from_parameter(m), &m, |b, &m| {
            let statement = Statement::random(n, m);

            b.iter(|| statement.prove())
        });
    }
    group.finish();
}

fn create_aggregated_rangeproof_n_8(c: &mut Criterion) {
    create_aggregated_rangeproof_helper(8, c);
}

fn create_aggregated_rangeproof_n_16(c: &mut Criterion) {
    create_aggregated_rangeproof_helper(16, c);
}

fn create_aggregated_rangeproof_n_32(c: &mut Criterion) {
    create_aggregated_rangeproof_helper(32, c);
}

fn create_aggregated_rangeproof_n_64(c: &mut Criterion) {
    create_aggregated_rangeproof_helper(64, c);
}

fn verify_aggregated_rangeproof_helper(n: usize, c: &mut Criterion) {
    let label = format!("Aggregated {}-bit rangeproof verification", n);

    let mut group = c.benchmark_group(label);
    for m in AGGREGATION_SIZES {
        group.bench_with_input(BenchmarkId::from_parameter(m), &m, |b, &m| {
            let statement = Statement::random(n, m);
            let (proof, value_commitments) = statement.prove();

            // The verifier gets the generators, the proof and the
            // commitments.
            let Statement {
                pc_gens, bp_gens, ..
            } = &statement;

            b.iter(|| {
                // Each verification requires a clean transcript.
                let mut transcript = Transcript::new(b"AggregateRangeProofBenchmark");

                proof.verify_multiple(bp_gens, pc_gens, &mut transcript, &value_commitments, n)
            });
        });
    }
    group.finish();
}

fn verify_aggregated_rangeproof_n_8(c: &mut Criterion) {
    verify_aggregated_rangeproof_helper(8, c);
}

fn verify_aggregated_rangeproof_n_16(c: &mut Criterion) {
    verify_aggregated_rangeproof_helper(16, c);
}

fn verify_aggregated_rangeproof_n_32(c: &mut Criterion) {
    verify_aggregated_rangeproof_helper(32, c);
}

fn verify_aggregated_rangeproof_n_64(c: &mut Criterion) {
    verify_aggregated_rangeproof_helper(64, c);
}

criterion_group! {
    name = create_rp;
    // A proof for 32 values takes long enough that few samples suffice.
    config = Criterion::default().sample_size(10);
    targets =
    create_aggregated_rangeproof_n_8,
    create_aggregated_rangeproof_n_16,
    create_aggregated_rangeproof_n_32,
    create_aggregated_rangeproof_n_64,
}

criterion_group! {
    name = verify_rp;
    config = Criterion::default();
    targets =
    verify_aggregated_rangeproof_n_8,
    verify_aggregated_rangeproof_n_16,
    verify_aggregated_rangeproof_n_32,
    verify_aggregated_rangeproof_n_64,
}

criterion_main!(create_rp, verify_rp);
