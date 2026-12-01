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
    let mut rng = ShakeRng::from_seed(b"FPQC-v2/KAT");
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

const KAT_SYM_CT: &str = "6a0ba532a6051a398d5c01ecb1e5a3c2a2b568ead3e370f60cfc9512221549a61a7e8819b5fae73189db5c493b7f0a272523897adc9b349bef3b9f8f11b03fa096a699993c5f7bd83bc2fa8cd9abf9f3b62e020548228ae4706fbc1b54616b54";
const KAT_KEM_PK: &str = "dee863ee0491491a617670a9d618de04";
const KAT_KEM_CT: &str =
    "d2cf6fca7dde841fdbbceeb4894321987a379c4a911ae5ecbd0c4c71342f582b8aa569714218e5ce";
const KAT_KEM_SS: &str = "24b9035be6c3d44e5350563ffcc63e6c6df5041fd142b9272037b24a3baaf22c";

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

proptest! {
    /// The byte <-> F_{2^4} mapper is a bijection and agrees with the packed
    /// little-endian state layout.
    #[test]
    fn field_mapper_bijective(bytes in any::<[u8; 64]>()) {
        use fractal_pqc_testbed::scheme::{bytes_to_field_elements, field_elements_to_bytes};
        let e = bytes_to_field_elements(&bytes);
        prop_assert_eq!(field_elements_to_bytes(&e), bytes.to_vec());
        let s = StateVector::<D>::from_field_elements(&e).unwrap();
        prop_assert_eq!(s, StateVector::<D>::from_bytes(&bytes).unwrap());
    }
}
