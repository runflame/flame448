//! How long it takes to derive the generators.

use bulletproofs::{BulletproofGens, PedersenGens};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};

fn pc_gens(c: &mut Criterion) {
    c.bench_function("PedersenGens::new", |b| b.iter(PedersenGens::default));
}

fn bp_gens(c: &mut Criterion) {
    let mut group = c.benchmark_group("BulletproofGens::new");
    // 2, 4, ..., 1024 generators on each side, for one party.
    for size in (0..10).map(|i| 2usize << i) {
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, &size| {
            b.iter(|| BulletproofGens::new(size, 1))
        });
    }
    group.finish();
}

criterion_group! {
    bp,
    bp_gens,
    pc_gens,
}

criterion_main!(bp);
