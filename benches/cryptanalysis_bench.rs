//! Benchmarks for the Section-6 attack suite: portrait-lifting break cost.
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use fractal_pqc_testbed::cryptanalysis::{portrait_lifting::solve_scsp, seeded_rng, ScspInstance};
use fractal_pqc_testbed::trapdoor::PublicParams;
use std::hint::black_box;

fn lift(c: &mut Criterion) {
    let mut g = c.benchmark_group("portrait_lift_break");
    g.sample_size(20);
    for depth in [8usize, 10, 12] {
        let params = PublicParams::default_at_depth(depth);
        let mut rng = seeded_rng("bench-lift", depth as u64);
        let inst = ScspInstance::sample(params.clone(), params.walk_len, &mut rng);
        g.bench_with_input(BenchmarkId::from_parameter(depth), &inst, |b, inst| {
            b.iter(|| solve_scsp(black_box(inst)))
        });
    }
    g.finish();
}

criterion_group!(attacks, lift);
criterion_main!(attacks);
