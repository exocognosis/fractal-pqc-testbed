use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use fractal_pqc_testbed::bakers_map::{invert, permute, KeySchedule};
use fractal_pqc_testbed::kem;
use fractal_pqc_testbed::kem_scheme;
use fractal_pqc_testbed::params::{D, ROUNDS, STATE_BYTES};
use fractal_pqc_testbed::rng::ShakeRng;
use fractal_pqc_testbed::{Cipher, StateVector, SymmetricKey};
use std::hint::black_box;

fn benches(c: &mut Criterion) {
    let mut rng = ShakeRng::from_seed(b"bench");
    let key = SymmetricKey::generate(&mut rng);
    let ks = KeySchedule::<D>::new(&key.0, ROUNDS);
    let s0 = StateVector::<D>::new([1, 2, 3, 4, 5, 6, 7, 8]);

    let mut g = c.benchmark_group("keygen");
    g.bench_function("symmetric_key_schedule", |b| {
        b.iter(|| Cipher::new(black_box(&key)))
    });
    g.bench_function("kem_keygen", |b| b.iter(|| kem::keygen(&mut rng)));
    g.finish();

    let mut g = c.benchmark_group("trajectory");
    g.throughput(Throughput::Bytes(STATE_BYTES as u64));
    g.bench_function("forward_diffusion_R16", |b| {
        b.iter(|| {
            let mut s = s0.clone();
            permute(&ks, black_box(&mut s));
            s
        })
    });
    g.bench_function("inverse_recovery_R16", |b| {
        b.iter(|| {
            let mut s = s0.clone();
            invert(&ks, black_box(&mut s));
            s
        })
    });
    g.finish();

    let cipher = Cipher::new(&key);
    let msg = [0x42u8; 32];
    let ct = cipher.encrypt(&msg, &mut rng);
    let mut g = c.benchmark_group("symmetric");
    g.throughput(Throughput::Bytes(32));
    g.bench_function("encrypt", |b| {
        b.iter(|| cipher.encrypt(black_box(&msg), &mut rng))
    });
    g.bench_function("decrypt", |b| b.iter(|| cipher.decrypt(black_box(&ct))));
    g.finish();

    let (pk, sk) = kem::keygen(&mut rng);
    let (kct, _) = kem::encaps(&pk, &mut rng);
    let mut g = c.benchmark_group("kem");
    g.bench_function("encaps", |b| {
        b.iter(|| kem::encaps(black_box(&pk), &mut rng))
    });
    g.bench_function("decaps", |b| b.iter(|| kem::decaps(&sk, black_box(&kct))));
    g.finish();

    let (gpk, gsk) = kem_scheme::keygen(&mut rng);
    let (gct, _) = kem_scheme::encapsulate(&gpk, &[7u8; 32]);
    let mut g = c.benchmark_group("group_kem_basilica_K12");
    g.sample_size(20);
    g.bench_function("keygen", |b| b.iter(|| kem_scheme::keygen(&mut rng)));
    g.bench_function("encapsulate", |b| {
        b.iter(|| kem_scheme::encapsulate(black_box(&gpk), &[7u8; 32]))
    });
    g.bench_function("decapsulate", |b| {
        b.iter(|| kem_scheme::decapsulate(&gsk, &gpk, black_box(&gct)))
    });
    g.finish();
}

criterion_group!(crypto, benches);
criterion_main!(crypto);
