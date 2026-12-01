//! Minimal use of the self-similar group KEM (`cargo run --release --example group_kem`).
use fractal_pqc_testbed::kem_scheme::{decapsulate, encapsulate, keygen};
use rand_core::OsRng;

fn main() {
    let (pk, sk) = keygen(&mut OsRng);
    let (ct, ss_sender) = encapsulate(&pk, &[42u8; 32]); // deterministic FO encapsulation
    let ss_receiver = decapsulate(&sk, &pk, &ct); // exact: never fails on valid input
    assert_eq!(ss_sender.0, ss_receiver.0);
    println!(
        "shared secret agreed: {} ({} ciphertext bytes)",
        hex::encode(ss_sender.0),
        ct.to_bytes().len()
    );
}
