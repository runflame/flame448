//! How long it takes to create and to verify a linear proof.

#![allow(non_snake_case)]

use core::iter;

use bulletproofs::LinearProof;
use bulletproofs::{BulletproofGens, PedersenGens};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::VartimeMultiscalarMul;
use merlin::Transcript;

/// Different linear proof vector lengths to try
static TEST_SIZES: [usize; 5] = [64, 128, 256, 512, 1024];

/// The public inputs of a proof for vectors of length `n`, and a witness
/// for them.
struct Statement {
    G: Vec<DecafPoint>,
    F: DecafPoint,
    B: DecafPoint,
    b: Vec<Scalar>,
    C: CompressedDecaf,
    a: Vec<Scalar>,
    r: Scalar,
}

impl Statement {
    fn random(n: usize) -> Statement {
        let mut rng = rand::thread_rng();

        // Only the G generators of the first party are needed: the public
        // `share(0).G(n)` gives them without the H ones.
        let bp_gens = BulletproofGens::new(n, 1);
        let G: Vec<DecafPoint> = bp_gens.share(0).G(n).cloned().collect();

        let pedersen_gens = PedersenGens::default();
        let F = pedersen_gens.B;
        let B = pedersen_gens.B_blinding;

        // a and b are the vectors for which we want to prove c = <a,b>
        let a: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let b: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();

        // C = <a, G> + r * B + <a, b> * F
        let r = Scalar::random(&mut rng);
        let c = inner_product(&a, &b);
        let C = DecafPoint::vartime_multiscalar_mul(
            a.iter().chain(iter::once(&r)).chain(iter::once(&c)),
            G.iter().chain(iter::once(&B)).chain(iter::once(&F)),
        )
        .compress();

        Statement {
            G,
            F,
            B,
            b,
            C,
            a,
            r,
        }
    }

    fn prove(&self, transcript: &mut Transcript) -> LinearProof {
        LinearProof::create(
            transcript,
            &mut rand::thread_rng(),
            &self.C,
            self.r,
            self.a.clone(),
            self.b.clone(),
            self.G.clone(),
            &self.F,
            &self.B,
        )
        .unwrap()
    }
}

/// The inner product of two vectors of the same length.  The crate keeps
/// its own function for this private.
fn inner_product(a: &[Scalar], b: &[Scalar]) -> Scalar {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).map(|(a_i, b_i)| a_i * b_i).sum()
}

fn create_linear_proof_helper(c: &mut Criterion) {
    let mut group = c.benchmark_group("linear proof creation");
    for n in TEST_SIZES {
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |bench, &n| {
            let statement = Statement::random(n);
            let mut transcript = Transcript::new(b"LinearProofBenchmark");

            // Make linear proof
            bench.iter(|| statement.prove(&mut transcript))
        });
    }
    group.finish();
}

criterion_group! {
    name = create_linear_proof;
    // The larger sizes take long enough that few samples suffice.
    config = Criterion::default().sample_size(10);
    targets =
    create_linear_proof_helper,
}

fn linear_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("linear proof verification");
    for n in TEST_SIZES {
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |bench, &n| {
            let statement = Statement::random(n);
            let proof = statement.prove(&mut Transcript::new(b"LinearProofBenchmark"));

            // The verifier gets the public inputs only.
            let Statement { G, F, B, b, C, .. } = &statement;

            // Verify linear proof
            bench.iter(|| {
                let mut verifier_transcript = Transcript::new(b"LinearProofBenchmark");
                proof
                    .verify(&mut verifier_transcript, C, G, F, B, b.clone())
                    .unwrap();
            });
        });
    }
    group.finish();
}

criterion_group! {
    name = verify_linear_proof;
    // The larger sizes take long enough that few samples suffice.
    config = Criterion::default().sample_size(10);
    targets =
    linear_verify,
}

criterion_main!(create_linear_proof, verify_linear_proof);
