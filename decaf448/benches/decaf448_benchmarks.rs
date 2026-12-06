//! Benchmarks of the decaf448 crate, in the manner of the benchmarks of
//! `curve25519-dalek`.
//!
//! ```text
//! cargo bench -p decaf448                      # everything
//! cargo bench -p decaf448 -- multiscalar       # the groups whose name matches
//! cargo bench -p decaf448 -- --quick           # a rough figure for each, fast
//! ```
//!
//! The `field` group measures serial field arithmetic, `scalar` measures
//! arithmetic modulo the group order, `decaf` covers single group elements, and
//! `multiscalar` measures sums of products at sizes from 1 to 1024.  The inputs
//! come from a seeded generator, so that two runs measure the same
//! computations.
//!
//! The crate has two backends and picks one by itself, so a run first says
//! which one its figures belong to.  To measure the other one on x86_64,
//! build with `RUSTFLAGS="-C target-feature=+avx2"` or with
//! `RUSTFLAGS='--cfg decaf448_backend="serial"'`.

// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use std::hint::black_box;

use criterion::measurement::Measurement;
use criterion::{criterion_main, BatchSize, BenchmarkGroup, BenchmarkId, Criterion};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::{DecafPoint, Scalar};

/// The sizes of the batch inversions.
static BATCH_SIZES: [usize; 5] = [1, 2, 4, 8, 16];

/// The sizes of the sums of products.
static MULTISCALAR_SIZES: [usize; 13] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 384, 512, 768, 1024];

/// A generator of inputs that gives the same sequence in every run.
fn rng() -> StdRng {
    StdRng::seed_from_u64(0x0dec_af44_8000_0001)
}

/// A scalar chosen uniformly at random.
fn random_scalar(rng: &mut StdRng) -> Scalar {
    let mut wide = [0u8; 112];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// A group element chosen uniformly at random.
fn random_point(rng: &mut StdRng) -> DecafPoint {
    let mut wide = [0u8; 112];
    rng.fill_bytes(&mut wide);
    DecafPoint::from_uniform_bytes(&wide)
}

/// `n` random scalars.
fn random_scalars(rng: &mut StdRng, n: usize) -> Vec<Scalar> {
    (0..n).map(|_| random_scalar(rng)).collect()
}

/// `n` random group elements.
fn random_points(rng: &mut StdRng, n: usize) -> Vec<DecafPoint> {
    (0..n).map(|_| random_point(rng)).collect()
}

fn field_benches() {
    use decaf448::__internals::FieldElement;

    let mut bytes = [0; 56];
    rng().fill_bytes(&mut bytes);
    let factor = FieldElement::from_bytes(&bytes);
    let mut c = Criterion::default().configure_from_args();
    let mut group = c.benchmark_group("field");
    group.bench_function("Chained multiplication", |b| {
        let mut x = factor;
        b.iter(|| {
            x = &x * &factor;
            black_box(&x);
        });
    });
    group.bench_function("Chained squaring", |b| {
        let mut x = factor;
        b.iter(|| {
            x = x.square();
            black_box(&x);
        });
    });
}

mod scalar_benches {
    use super::*;

    fn scalar_arith<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();

        c.bench_function("Scalar addition", |b| {
            b.iter_batched(
                || (random_scalar(&mut rng), random_scalar(&mut rng)),
                |(x, y)| x + y,
                BatchSize::SmallInput,
            );
        });
        c.bench_function("Scalar subtraction", |b| {
            b.iter_batched(
                || (random_scalar(&mut rng), random_scalar(&mut rng)),
                |(x, y)| x - y,
                BatchSize::SmallInput,
            );
        });
        c.bench_function("Scalar multiplication", |b| {
            b.iter_batched(
                || (random_scalar(&mut rng), random_scalar(&mut rng)),
                |(x, y)| x * y,
                BatchSize::SmallInput,
            );
        });
        c.bench_function("Scalar inversion", |b| {
            let x = random_scalar(&mut rng);
            b.iter(|| black_box(x).invert());
        });
        c.bench_function("Scalar reduction of 112 bytes", |b| {
            let mut wide = [0u8; 112];
            rng.fill_bytes(&mut wide);
            b.iter(|| Scalar::from_bytes_mod_order_wide(black_box(&wide)));
        });
    }

    fn batch_scalar_inversion<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        for batch_size in &BATCH_SIZES {
            c.bench_with_input(
                BenchmarkId::new("Batch scalar inversion", *batch_size),
                batch_size,
                |b, &size| {
                    b.iter_batched(
                        || random_scalars(&mut rng, size),
                        |mut scalars| Scalar::batch_invert(&mut scalars),
                        BatchSize::SmallInput,
                    );
                },
            );
        }
    }

    pub(crate) fn scalar_benches() {
        let mut c = Criterion::default().configure_from_args();
        let mut g = c.benchmark_group("scalar");

        scalar_arith(&mut g);
        batch_scalar_inversion(&mut g);
    }
}

mod decaf_benches {
    use super::*;

    fn addition<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let P = random_point(&mut rng);
        let Q = random_point(&mut rng);
        c.bench_function("DecafPoint addition", |b| {
            b.iter(|| black_box(P) + black_box(Q));
        });
    }

    fn doubling<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let P = random_point(&mut rng);
        // The dedicated doubling has no public name of its own: scalar
        // multiplication is what uses it.  The hidden module is there under
        // the feature `__internals`, which the dev-dependency of the crate
        // on itself turns on for its benchmarks.
        c.bench_function("DecafPoint doubling", |b| {
            b.iter(|| decaf448::__internals::double(black_box(&P)));
        });
    }

    fn compress<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let P = random_point(&mut rng) + random_point(&mut rng);
        c.bench_function("DecafPoint compression", |b| {
            b.iter(|| black_box(P).compress());
        });
    }

    fn decompress<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let compressed = random_point(&mut rng).compress();
        c.bench_function("DecafPoint decompression", |b| {
            b.iter(|| black_box(compressed).decompress());
        });
    }

    fn from_uniform_bytes<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let mut wide = [0u8; 112];
        rng.fill_bytes(&mut wide);
        c.bench_function("DecafPoint from uniform bytes", |b| {
            b.iter(|| DecafPoint::from_uniform_bytes(black_box(&wide)));
        });
    }

    fn consttime_fixed_base_scalar_mul<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let s = random_scalar(&mut rng);
        // With the `precomputed-tables` feature this reads the table of the
        // generator; without it, it is a variable-base multiplication.
        c.bench_function("Constant-time fixed-base scalar mul", |b| {
            b.iter(|| DecafPoint::mul_base(black_box(&s)));
        });
    }

    #[cfg(feature = "precomputed-tables")]
    fn basepoint_table_creation<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        use decaf448::decaf::DecafBasepointTable;

        let mut rng = rng();
        let P = random_point(&mut rng);
        c.bench_function("Basepoint table creation", |b| {
            b.iter(|| DecafBasepointTable::create(black_box(&P)));
        });
    }

    fn consttime_variable_base_scalar_mul<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let P = random_point(&mut rng);
        let s = random_scalar(&mut rng);
        c.bench_function("Constant-time variable-base scalar mul", |b| {
            b.iter(|| black_box(P) * black_box(s));
        });
    }

    fn vartime_double_base_scalar_mul<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        c.bench_function("Variable-time aA+bB, A variable, B fixed", |b| {
            b.iter_batched(
                || {
                    let a = random_scalar(&mut rng);
                    let s = random_scalar(&mut rng);
                    let A = DECAF_BASEPOINT_POINT * random_scalar(&mut rng);
                    (a, A, s)
                },
                |(a, A, s)| DecafPoint::vartime_double_scalar_mul_basepoint(&a, &A, &s),
                BatchSize::SmallInput,
            );
        });
    }

    pub(crate) fn decaf_benches() {
        let mut c = Criterion::default().configure_from_args();
        let mut g = c.benchmark_group("decaf");

        addition(&mut g);
        doubling(&mut g);
        compress(&mut g);
        decompress(&mut g);
        from_uniform_bytes(&mut g);
        consttime_fixed_base_scalar_mul(&mut g);
        #[cfg(feature = "precomputed-tables")]
        basepoint_table_creation(&mut g);
        consttime_variable_base_scalar_mul(&mut g);
        vartime_double_base_scalar_mul(&mut g);
    }
}

mod multiscalar_benches {
    use super::*;

    use decaf448::decaf::VartimeDecafPrecomputation;
    use decaf448::traits::MultiscalarMul;
    use decaf448::traits::VartimeMultiscalarMul;
    use decaf448::traits::VartimePrecomputedMultiscalarMul;

    fn consttime_multiscalar_mul<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        for multiscalar_size in &MULTISCALAR_SIZES {
            c.bench_with_input(
                BenchmarkId::new(
                    "Constant-time variable-base multiscalar multiplication",
                    *multiscalar_size,
                ),
                multiscalar_size,
                |b, &size| {
                    let points = random_points(&mut rng, size);
                    // The scalars are drawn afresh for each batch; the points,
                    // which cost more to make, are not.
                    b.iter_batched(
                        || random_scalars(&mut rng, size),
                        |scalars| DecafPoint::multiscalar_mul(&scalars, &points),
                        BatchSize::SmallInput,
                    );
                },
            );
        }
    }

    fn vartime_multiscalar_mul<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        for multiscalar_size in &MULTISCALAR_SIZES {
            c.bench_with_input(
                BenchmarkId::new(
                    "Variable-time variable-base multiscalar multiplication",
                    *multiscalar_size,
                ),
                multiscalar_size,
                |b, &size| {
                    let points = random_points(&mut rng, size);
                    b.iter_batched(
                        || random_scalars(&mut rng, size),
                        |scalars| DecafPoint::vartime_multiscalar_mul(&scalars, &points),
                        BatchSize::SmallInput,
                    );
                },
            );
        }
    }

    fn vartime_precomputed_pure_static<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        for multiscalar_size in &MULTISCALAR_SIZES {
            c.bench_with_input(
                BenchmarkId::new(
                    "Variable-time fixed-base multiscalar multiplication",
                    *multiscalar_size,
                ),
                multiscalar_size,
                |b, &size| {
                    let static_points = random_points(&mut rng, size);
                    let precomputation = VartimeDecafPrecomputation::new(&static_points);
                    b.iter_batched(
                        || random_scalars(&mut rng, size),
                        |scalars| precomputation.vartime_multiscalar_mul(&scalars),
                        BatchSize::SmallInput,
                    );
                },
            );
        }
    }

    /// Sums in which `dynamic_fraction` of the points come with the sum and
    /// the rest were prepared.
    fn vartime_precomputed_helper<M: Measurement>(
        c: &mut BenchmarkGroup<'_, M>,
        dynamic_fraction: f64,
    ) {
        let mut rng = rng();
        for multiscalar_size in &MULTISCALAR_SIZES {
            let bench_id = BenchmarkId::new(
                format!(
                    "Variable-time mixed-base multiscalar multiplication ({:.0}pct dyn)",
                    100.0 * dynamic_fraction
                ),
                *multiscalar_size,
            );

            c.bench_with_input(bench_id, multiscalar_size, |b, &total_size| {
                let dynamic_size = ((total_size as f64) * dynamic_fraction) as usize;
                let static_size = total_size - dynamic_size;

                let static_points = random_points(&mut rng, static_size);
                let dynamic_points = random_points(&mut rng, dynamic_size);
                let precomputation = VartimeDecafPrecomputation::new(&static_points);
                b.iter_batched(
                    || {
                        (
                            random_scalars(&mut rng, static_size),
                            random_scalars(&mut rng, dynamic_size),
                        )
                    },
                    |(static_scalars, dynamic_scalars)| {
                        precomputation.vartime_mixed_multiscalar_mul(
                            &static_scalars,
                            &dynamic_scalars,
                            &dynamic_points,
                        )
                    },
                    BatchSize::SmallInput,
                );
            });
        }
    }

    fn precomputation_creation<M: Measurement>(c: &mut BenchmarkGroup<'_, M>) {
        let mut rng = rng();
        let static_points = random_points(&mut rng, 16);
        c.bench_function("Precomputation of 16 static points", |b| {
            b.iter(|| VartimeDecafPrecomputation::new(black_box(&static_points)));
        });
    }

    pub(crate) fn multiscalar_benches() {
        let mut c = Criterion::default().configure_from_args();
        let mut g = c.benchmark_group("multiscalar");
        g.sample_size(10);

        consttime_multiscalar_mul(&mut g);
        vartime_multiscalar_mul(&mut g);
        vartime_precomputed_pure_static(&mut g);

        let dynamic_fracs = [0.0, 0.2, 0.5];
        for frac in dynamic_fracs.iter() {
            vartime_precomputed_helper(&mut g, *frac);
        }

        precomputation_creation(&mut g);
    }
}

/// Says which backend the figures of this run belong to.
fn report_backend() {
    // The name comes from the hidden module `decaf448::__internals`, like
    // the doubling above.
    eprintln!(
        "decaf448 backend: {}",
        decaf448::__internals::selected_backend()
    );
}

criterion_main!(
    report_backend,
    field_benches,
    scalar_benches::scalar_benches,
    decaf_benches::decaf_benches,
    multiscalar_benches::multiscalar_benches,
);
