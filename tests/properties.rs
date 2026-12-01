//! Phase-3 verification: bijection, avalanche, tamper rejection, KATs.

use fractal_pqc_testbed::bakers_map::{invert, permute, KeySchedule};
use fractal_pqc_testbed::kem;
use fractal_pqc_testbed::metrics::{self, FlipTarget};
use fractal_pqc_testbed::params::{CT_BYTES, D, KEM_CT_BYTES, ROUNDS};
use fractal_pqc_testbed::rng::ShakeRng;
use fractal_pqc_testbed::scheme::{open, seal};
use fractal_pqc_testbed::{Cipher, Ciphertext, StateVector, SymmetricKey};
use proptest::prelude::*;
use subtle::ConstantTimeEq;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    /// For all x, k: F_k^{-1}(F_k(x)) == x.
    #[test]
    fn bijection_invertibility(key in any::<[u8; 32]>(), words in any::<[u64; D]>()) {
        let ks = KeySchedule::<D>::new(&key, ROUNDS);
        let x = StateVector::new(words);
        let mut y = x.clone();
        permute(&ks, &mut y);
        invert(&ks, &mut y);
        prop_assert_eq!(y, x);
    }

    /// And in the other direction: F_k(F_k^{-1}(y)) == y.
    #[test]
    fn inverse_is_right_inverse(key in any::<[u8; 32]>(), words in any::<[u64; D]>()) {
        let ks = KeySchedule::<D>::new(&key, ROUNDS);
        let y = StateVector::new(words);
        let mut x = y.clone();
        invert(&ks, &mut x);
        permute(&ks, &mut x);
        prop_assert_eq!(x, y);
    }

    /// Commuting semigroup: T_a(T_b(x)) == T_b(T_a(x)).
    #[test]
    fn chebyshev_commutes(a in any::<u64>(), b in any::<u64>(), x in any::<u64>()) {
        prop_assert_eq!(kem::chebyshev(a, kem::chebyshev(b, x)), kem::chebyshev(b, kem::chebyshev(a, x)));
    }

    /// Symmetric encrypt/decrypt round-trips for arbitrary keys/messages/nonces.
    #[test]
    fn symmetric_roundtrip(key in any::<[u8; 32]>(), msg in any::<[u8; 32]>(), nonce in any::<[u8; 32]>()) {
        let c = Cipher::new(&SymmetricKey(key));
        let ct = c.encrypt_with_nonce(&msg, &nonce);
        prop_assert_eq!(*c.decrypt(&ct).unwrap(), msg);
    }
}

#[test]
fn avalanche_input_flip_within_threshold() {
    let mut rng = ShakeRng::from_seed(b"avalanche-input");
    let st = metrics::avalanche_profile(&mut rng, 1000, ROUNDS, FlipTarget::Input);
    let m = st[ROUNDS - 1].mean;
    assert!((0.48..=0.52).contains(&m), "mean ratio {m}");
}

#[test]
fn avalanche_key_flip_within_threshold() {
    let mut rng = ShakeRng::from_seed(b"avalanche-key");
    let st = metrics::avalanche_profile(&mut rng, 1000, ROUNDS, FlipTarget::Key);
    let m = st[ROUNDS - 1].mean;
    assert!((0.48..=0.52).contains(&m), "mean ratio {m}");
}

#[test]
fn symmetric_tamper_rejection_exhaustive() {
    let mut rng = ShakeRng::from_seed(b"tamper-sym");
    let c = Cipher::new(&SymmetricKey::generate(&mut rng));
    let msg = [0xA5u8; 32];
    let ct = c.encrypt(&msg, &mut rng).to_bytes();
    for i in 0..CT_BYTES * 8 {
        let mut b = ct;
        b[i / 8] ^= 1 << (i % 8);
        let bad = Ciphertext::from_bytes(&b).unwrap();
        assert!(c.decrypt(&bad).is_err(), "bit {i} accepted");
    }
}

#[test]
fn hybrid_tamper_rejection_exhaustive() {
    let mut rng = ShakeRng::from_seed(b"tamper-kem");
    let (pk, sk) = kem::keygen(&mut rng);
    let msg = [0x5Au8; 32];
    let sealed = seal(&pk, &msg, &mut rng);
    assert_eq!(*open(&sk, &sealed).unwrap(), msg);
    let honest_ss = kem::decaps(&sk, &sealed.kem_ct);
    for i in 0..KEM_CT_BYTES * 8 {
        let mut bad = sealed.clone();
        bad.kem_ct.0[i / 8] ^= 1 << (i % 8);
        assert!(!bool::from(kem::decaps(&sk, &bad.kem_ct).ct_eq(&honest_ss)));
        assert!(open(&sk, &bad).is_err(), "kem bit {i} accepted");
    }
    let dem = sealed.dem_ct.to_bytes();
    for i in 0..CT_BYTES * 8 {
        let mut b = dem;
        b[i / 8] ^= 1 << (i % 8);
        let mut bad = sealed.clone();
        bad.dem_ct = Ciphertext::from_bytes(&b).unwrap();
        assert!(open(&sk, &bad).is_err(), "dem bit {i} accepted");
    }
}

#[test]
fn toy_model_is_a_permutation_and_logistic_collapses() {
    let p = metrics::orbit_stats(&metrics::toy_permutation(&[3u8; 32], 8));
    assert_eq!(p.image_size, metrics::TOY_N);
    assert_eq!(p.cyclic_points, metrics::TOY_N);
    let l = metrics::orbit_stats(&metrics::logistic_map_table());
    assert!(l.image_size < metrics::TOY_N);
    assert!(
        l.cyclic_points < 1000,
        "logistic attractor {}",
        l.cyclic_points
    );
}

#[test]
fn entropy_sanity() {
    assert_eq!(metrics::shannon_entropy(&[7u8; 100]), 0.0);
    let all: Vec<u8> = (0..=255u8).collect();
    assert!((metrics::shannon_entropy(&all) - 8.0).abs() < 1e-12);
}

/// Core crypto modules must never use floating point.
#[test]
fn no_floating_point_in_core() {
    for (name, src) in [
        ("domain", include_str!("../src/domain.rs")),
        ("bakers_map", include_str!("../src/bakers_map.rs")),
        ("hash_chain", include_str!("../src/hash_chain.rs")),
        ("kem", include_str!("../src/kem.rs")),
        ("scheme", include_str!("../src/scheme.rs")),
        ("params", include_str!("../src/params.rs")),
    ] {
        for ty in ["f32", "f64"] {
            assert!(!src.contains(ty), "{name}.rs contains {ty}");
        }
    }
}

fn kat_values() -> (String, String, String, String) {
    let key = SymmetricKey([0x00u8; 32]);
    let c = Cipher::new(&key);
    let ct = c.encrypt_with_nonce(&[0x11u8; 32], &[0x22u8; 32]);
    let mut rng = ShakeRng::from_seed(b"FPQC-v1/KAT");
    let (pk, _sk) = kem::keygen(&mut rng);
    let (kct, ss) = kem::encaps(&pk, &mut rng);
    (
        hex::encode(ct.to_bytes()),
        hex::encode(pk.to_bytes()),
        hex::encode(kct.0),
        hex::encode(ss.0),
    )
}

#[test]
fn known_answer_tests() {
    let (ct, pk, kct, ss) = kat_values();
    println!("KAT sym_ct={ct}\nKAT kem_pk={pk}\nKAT kem_ct={kct}\nKAT kem_ss={ss}");
    assert_eq!(ct, KAT_SYM_CT);
    assert_eq!(pk, KAT_KEM_PK);
    assert_eq!(kct, KAT_KEM_CT);
    assert_eq!(ss, KAT_KEM_SS);
}

const KAT_SYM_CT: &str = "8add8d409d342b7427612d05b93203e443342106194603f59e2a5644f41a285e0aee8d054f3118b0320aae21c02e893565c213157ae5a6e19ff5eb3a467b97b7bb3505a12b0fc2b9368ac887ebdfc0a48d02355a30dd6d02a3c9d15b26203df2";
const KAT_KEM_PK: &str = "f0da24c739ddb0058d383d18214c1a0f";
const KAT_KEM_CT: &str =
    "9c607978452cda08687aaef496973ad63477bbdaa525384f190fffa98c4711024172c85ad260f3b6";
const KAT_KEM_SS: &str = "7d971d24bdd639f73532afb0d0d14013b981777b2090323682895f8388ac58ab";

#[test]
fn ablated_schedule_is_still_a_bijection() {
    let ks = KeySchedule::<D>::new_without_sponge(&[9u8; 32], ROUNDS);
    let x = StateVector::new([5u64; D]);
    let mut y = x.clone();
    permute(&ks, &mut y);
    assert_ne!(y, x);
    invert(&ks, &mut y);
    assert_eq!(y, x);
}
