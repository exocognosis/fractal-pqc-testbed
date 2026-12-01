//! `fractal_cli` — demo and empirical analysis driver.

use clap::{Parser, Subcommand};
use fractal_pqc_testbed::kem;
use fractal_pqc_testbed::metrics::{self, FlipTarget};
use fractal_pqc_testbed::params::{D, MSG_BYTES, ROUNDS};
use fractal_pqc_testbed::rng::ShakeRng;
use fractal_pqc_testbed::scheme::{open, seal};
use fractal_pqc_testbed::{Cipher, StateVector, SymmetricKey};
use rand_core::{OsRng, RngCore};

#[derive(Parser)]
#[command(
    name = "fractal_cli",
    version,
    about = "EXPERIMENTAL discrete-chaos PQC testbed (not for production)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// KeyGen -> Encaps/Encrypt -> tamper rejection -> Decaps/Decrypt.
    Demo {
        /// Payload (at most 31 bytes; longer input is truncated).
        #[arg(short, long, default_value = "attractor basins are not proofs")]
        message: String,
    },
    /// Avalanche / diffusion / cycle-structure experiment (Markdown output).
    Analyze {
        /// Trials per experiment.
        #[arg(long, default_value_t = 10_000)]
        trials: usize,
        /// Maximum number of rounds profiled.
        #[arg(long, default_value_t = 32)]
        max_rounds: usize,
        /// Seed for the deterministic SHAKE256 RNG (reproducible tables).
        #[arg(long, default_value = "fractal-pqc-testbed/analyze/v1")]
        seed: String,
    },
}

fn pad(msg: &str) -> [u8; MSG_BYTES] {
    let b = msg.as_bytes();
    let n = b.len().min(MSG_BYTES - 1);
    let mut out = [0u8; MSG_BYTES];
    out[0] = n as u8;
    out[1..=n].copy_from_slice(&b[..n]);
    out
}

fn unpad(block: &[u8; MSG_BYTES]) -> String {
    let n = (block[0] as usize).min(MSG_BYTES - 1);
    String::from_utf8_lossy(&block[1..=n]).into_owned()
}

fn demo(message: &str) {
    let mut rng = OsRng;
    let block = pad(message);
    println!("== fractal-pqc-testbed demo (EXPERIMENTAL; KEM is a broken negative control) ==\n");

    // 1. State-level trapdoor: exact forward/inverse trajectory.
    let key = SymmetricKey::generate(&mut rng);
    let cipher = Cipher::new(&key);
    let mut w = [0u64; D];
    w.iter_mut().for_each(|x| *x = rng.next_u64());
    let s0 = StateVector::new(w);
    let mut s = s0.clone();
    cipher.permute_raw(&mut s);
    let hd = s.hamming_distance(&s0);
    cipher.invert_raw(&mut s);
    println!(
        "[1] F_K^{ROUNDS} then F_K^-{ROUNDS}: exact recovery = {}  (HD(S_0,S_R) = {hd}/{} bits)",
        s == s0,
        64 * D
    );

    // 2. Symmetric baseline.
    let ct = cipher.encrypt(&block, &mut rng);
    println!("[2] symmetric ct  = {}", hex::encode(ct.to_bytes()));
    let pt = cipher.decrypt(&ct).expect("honest decrypt");
    println!(
        "    decrypt       = {:?}  exact = {}",
        unpad(&pt),
        *pt == block
    );
    let mut rejected = 0;
    let bits = ct.to_bytes().len() * 8;
    for i in 0..bits {
        let mut b = ct.to_bytes();
        b[i / 8] ^= 1 << (i % 8);
        let bad = fractal_pqc_testbed::Ciphertext::from_bytes(&b).expect("len");
        if cipher.decrypt(&bad).is_err() {
            rejected += 1;
        }
    }
    println!("    tamper test   : {rejected}/{bits} single-bit flips rejected");

    // 3. Hybrid KEM-DEM.
    let (pk, sk) = kem::keygen(&mut rng);
    println!("[3] KEM pk        = {}", hex::encode(pk.to_bytes()));
    let sealed = seal(&pk, &block, &mut rng);
    println!("    kem ct        = {}", hex::encode(sealed.kem_ct.0));
    let opened = open(&sk, &sealed).expect("honest open");
    println!(
        "    open          = {:?}  exact = {}",
        unpad(&opened),
        *opened == block
    );
    let kbits = sealed.kem_ct.0.len() * 8;
    let mut krej = 0;
    for i in 0..kbits {
        let mut bad = sealed.clone();
        bad.kem_ct.0[i / 8] ^= 1 << (i % 8);
        if open(&sk, &bad).is_err() {
            krej += 1;
        }
    }
    println!("    tamper test   : {krej}/{kbits} KEM-ciphertext bit flips rejected (implicit rejection -> DEM tag failure)");
    let ok = s == s0 && *pt == block && rejected == bits && *opened == block && krej == kbits;
    println!("\nRESULT: {}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        std::process::exit(1);
    }
}

fn analyze(trials: usize, max_rounds: usize, seed: &str) {
    let mut rng = ShakeRng::from_seed(seed.as_bytes());
    println!("### Avalanche / diffusion profile\n");
    println!(
        "D = {D} words ({} bits), {trials} trials per column, seed `{seed}`. Ratio = flipped output bits / {}. Target 0.500.\n",
        64 * D,
        64 * D
    );
    let inp = metrics::avalanche_profile(&mut rng, trials, max_rounds, FlipTarget::Input);
    let key = metrics::avalanche_profile(&mut rng, trials, max_rounds, FlipTarget::Key);
    let abl = metrics::avalanche_profile(&mut rng, trials, max_rounds, FlipTarget::InputNoSponge);
    println!("| r | input-flip mean | std | min | max | key-flip mean | λ_eff (bits/round) | ablation: no-sponge input-flip mean | ablation λ_eff |");
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for ((a, b), c) in inp.iter().zip(key.iter()).zip(abl.iter()) {
        println!(
            "| {} | {:.4} | {:.4} | {:.4} | {:.4} | {:.4} | {:.3} | {:.4} | {:.3} |",
            a.round,
            a.mean,
            a.std,
            a.min,
            a.max,
            b.mean,
            metrics::discrete_lyapunov(a),
            c.mean,
            metrics::discrete_lyapunov(c)
        );
    }

    let bic_trials = (trials / 5).max(500);
    let (mx, mean) = metrics::bit_independence(&mut rng, bic_trials, ROUNDS, 256);
    let ideal = (2.0 / (std::f64::consts::PI * bic_trials as f64)).sqrt();
    println!("\n### Bit Independence Criterion (R = {ROUNDS})\n");
    println!("| trials | sampled pairs | mean abs(phi) | max abs(phi) | ideal mean abs(phi) ≈ sqrt(2/(πn)) |");
    println!("|---:|---:|---:|---:|---:|");
    println!("| {bic_trials} | 256 | {mean:.4} | {mx:.4} | {ideal:.4} |");

    let k = SymmetricKey::generate(&mut rng);
    let cipher = Cipher::new(&k);
    let blocks = 16_384u64;
    let mut bytes = Vec::with_capacity(blocks as usize * 64);
    for i in 0..blocks {
        let mut m = [0u8; MSG_BYTES];
        m[..8].copy_from_slice(&i.to_le_bytes());
        bytes.extend_from_slice(&cipher.encrypt(&m, &mut rng).body);
    }
    println!("\n### Ciphertext byte entropy\n");
    println!(
        "Counter plaintexts 0..{blocks}, R = {ROUNDS}: H = {:.5} bits/byte over {} bytes (ideal 8.0).",
        metrics::shannon_entropy(&bytes),
        bytes.len()
    );

    println!("\n### Reduced-space orbit structure (toy D = 2, 8-bit words, N = 65,536)\n");
    let n = metrics::TOY_N;
    println!(
        "Random-permutation reference: cycles ≈ {:.1}, longest ≈ {:.0}. Random-mapping reference: cyclic points ≈ {:.0}.\n",
        metrics::expected_perm_cycles(n),
        metrics::expected_perm_longest(n),
        metrics::expected_mapping_cyclic(n)
    );
    println!("| map | image size | cyclic points | cycles | longest cycle | fixed points |");
    println!("|---|---:|---:|---:|---:|---:|");
    let mut tk = [0u8; 32];
    rng.fill_bytes(&mut tk);
    for r in [1usize, 2, 4, 8, 16] {
        let st = metrics::orbit_stats(&metrics::toy_permutation(&tk, r));
        println!(
            "| toy chaotic bijection, R = {r} | {} | {} | {} | {} | {} |",
            st.image_size, st.cyclic_points, st.cycles, st.longest_cycle, st.fixed_points
        );
    }
    let lg = metrics::orbit_stats(&metrics::logistic_map_table());
    println!(
        "| fixed-point logistic map 4x(1-x) (control) | {} | {} | {} | {} | {} |",
        lg.image_size, lg.cyclic_points, lg.cycles, lg.longest_cycle, lg.fixed_points
    );
}

fn main() {
    match Cli::parse().cmd {
        Cmd::Demo { message } => demo(&message),
        Cmd::Analyze {
            trials,
            max_rounds,
            seed,
        } => analyze(trials, max_rounds, &seed),
    }
}
