//! Statistical evaluation suite (avalanche/SAC, BIC, entropy, discrete
//! Lyapunov estimate, reduced-space cycle structure).
//!
//! NOTE: this module (and only this module) uses floating point, purely for
//! *reporting statistics*. No cryptographic state ever passes through it in a
//! way that affects encryption or decryption.

use crate::bakers_map::{round_forward, KeySchedule};
use crate::domain::{nibbles_inv, nibbles_mul, StateVector};
use crate::params::D;
use rand_core::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

/// Which input is perturbed by one bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlipTarget {
    /// Flip one bit of the initial coordinate `S_0`.
    Input,
    /// Flip one bit of the 256-bit key.
    Key,
    /// Flip one input bit with the SHAKE256 perturbation disabled (ablation).
    InputNoSponge,
}

/// Per-round Hamming-distance ratio statistics.
#[derive(Clone, Debug)]
pub struct RoundStat {
    /// Round index `r` (1-based).
    pub round: usize,
    /// Mean flipped-bit ratio.
    pub mean: f64,
    /// Standard deviation of the ratio.
    pub std: f64,
    /// Minimum observed ratio.
    pub min: f64,
    /// Maximum observed ratio.
    pub max: f64,
}

const NBITS: usize = 64 * D;

fn random_state<R: RngCore>(rng: &mut R) -> StateVector<D> {
    let mut w = [0u64; D];
    for x in w.iter_mut() {
        *x = rng.next_u64();
    }
    StateVector::new(w)
}

/// Avalanche profile over rounds `1..=max_rounds`: each trial samples a
/// random key and state, flips one random bit (input or key), and records the
/// Hamming distance ratio after every round.
pub fn avalanche_profile<R: RngCore>(
    rng: &mut R,
    trials: usize,
    max_rounds: usize,
    target: FlipTarget,
) -> Vec<RoundStat> {
    let mut sum = vec![0f64; max_rounds];
    let mut sumsq = vec![0f64; max_rounds];
    let mut min = vec![1f64; max_rounds];
    let mut max = vec![0f64; max_rounds];
    for _ in 0..trials {
        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        let ks1 = if target == FlipTarget::InputNoSponge {
            KeySchedule::<D>::new_without_sponge(&key, max_rounds)
        } else {
            KeySchedule::<D>::new(&key, max_rounds)
        };
        let mut s1 = random_state(rng);
        let mut s2 = s1.clone();
        let ks2 = match target {
            FlipTarget::Input | FlipTarget::InputNoSponge => {
                s2.flip_bit((rng.next_u64() % NBITS as u64) as usize);
                None
            }
            FlipTarget::Key => {
                let b = (rng.next_u64() % 256) as usize;
                key[b / 8] ^= 1 << (b % 8);
                Some(KeySchedule::<D>::new(&key, max_rounds))
            }
        };
        for t in 0..max_rounds {
            round_forward(&ks1, t, &mut s1);
            round_forward(ks2.as_ref().unwrap_or(&ks1), t, &mut s2);
            let ratio = s1.hamming_distance(&s2) as f64 / NBITS as f64;
            sum[t] += ratio;
            sumsq[t] += ratio * ratio;
            min[t] = min[t].min(ratio);
            max[t] = max[t].max(ratio);
        }
    }
    let n = trials as f64;
    (0..max_rounds)
        .map(|t| {
            let mean = sum[t] / n;
            RoundStat {
                round: t + 1,
                mean,
                std: (sumsq[t] / n - mean * mean).max(0.0).sqrt(),
                min: min[t],
                max: max[t],
            }
        })
        .collect()
}

/// Discrete Lyapunov estimate `lambda_r = log2(E[HD_r] / HD_0) / r` in
/// bits/round, with `HD_0 = 1`. Saturates once diffusion is complete.
pub fn discrete_lyapunov(stat: &RoundStat) -> f64 {
    (stat.mean * NBITS as f64).log2() / stat.round as f64
}

/// Bit Independence Criterion: for single input-bit flips after `rounds`
/// rounds, the max and mean |phi| correlation between `pairs` sampled pairs
/// of output-bit flip indicators.
pub fn bit_independence<R: RngCore>(
    rng: &mut R,
    trials: usize,
    rounds: usize,
    pairs: usize,
) -> (f64, f64) {
    let mut key = [0u8; 32];
    rng.fill_bytes(&mut key);
    let ks = KeySchedule::<D>::new(&key, rounds);
    let mut diffs: Vec<[u64; D]> = Vec::with_capacity(trials);
    for _ in 0..trials {
        let mut a = random_state(rng);
        let mut b = a.clone();
        b.flip_bit((rng.next_u64() % NBITS as u64) as usize);
        for t in 0..rounds {
            round_forward(&ks, t, &mut a);
            round_forward(&ks, t, &mut b);
        }
        let mut d = [0u64; D];
        for (i, x) in d.iter_mut().enumerate() {
            *x = a.words()[i] ^ b.words()[i];
        }
        diffs.push(d);
    }
    let bit = |d: &[u64; D], j: usize| (d[j / 64] >> (j % 64)) & 1;
    let (mut mx, mut acc) = (0f64, 0f64);
    let n = trials as f64;
    for _ in 0..pairs {
        let j = (rng.next_u64() % NBITS as u64) as usize;
        let mut k = (rng.next_u64() % NBITS as u64) as usize;
        if k == j {
            k = (k + 1) % NBITS;
        }
        let (mut sj, mut sk, mut sjk) = (0f64, 0f64, 0f64);
        for d in &diffs {
            let (x, y) = (bit(d, j) as f64, bit(d, k) as f64);
            sj += x;
            sk += y;
            sjk += x * y;
        }
        let (pj, pk) = (sj / n, sk / n);
        let cov = sjk / n - pj * pk;
        let den = (pj * (1.0 - pj) * pk * (1.0 - pk)).sqrt();
        let phi = if den > 0.0 { (cov / den).abs() } else { 1.0 };
        mx = mx.max(phi);
        acc += phi;
    }
    (mx, acc / pairs as f64)
}

/// Shannon entropy of a byte stream in bits/byte (ideal: 8.0).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

// ---------------------------------------------------------------------------
// Reduced-space toy model (D = 2 words of 8 bits = 4 F_16 elements => N = 65,536)
// ---------------------------------------------------------------------------

/// Size of the toy state space.
pub const TOY_N: usize = 1 << 16;

struct ToyRound {
    sbox: [u8; 256], // G(H(k_p, t, R)) tabulated over the 8-bit right half
    s: u32,
    a: [u8; 2],
    m: [u8; 2],
    rot: u32,
}

/// Two random nibbles -> two nonzero `F_{2^4}` elements.
fn nz(b: u8) -> u8 {
    (1 + (b & 0xF) % 15) | ((1 + (b >> 4) % 15) << 4)
}

fn toy_gf(x: u8, a: u8, c: u8) -> u8 {
    nibbles_mul(nibbles_inv((x ^ a) as u64), c as u64) as u8
}

fn toy_schedule(key: &[u8; 32], rounds: usize) -> Vec<ToyRound> {
    let mut h = Shake256::default();
    h.update(b"FPQC-v2/toy-schedule");
    h.update(key);
    let mut rd = h.finalize_xof();
    let mut byte = || {
        let mut b = [0u8; 1];
        rd.read(&mut b);
        b[0]
    };
    (0..rounds)
        .map(|_| {
            let mut sbox = [0u8; 256];
            for v in sbox.iter_mut() {
                *v = byte();
            }
            ToyRound {
                sbox,
                s: 1 + (byte() % 7) as u32,
                a: [byte(), byte()],
                m: [nz(byte()), nz(byte())],
                rot: 1 + (byte() % 7) as u32,
            }
        })
        .collect()
}

fn toy_round(rk: &ToyRound, l: u8, r: u8) -> (u8, u8) {
    let l = l ^ rk.sbox[r as usize];
    let low = (1u8 << rk.s) - 1;
    let high = u8::MAX << (8 - rk.s);
    let (l, r) = ((l << rk.s) | (r & low), (l & high) | (r >> rk.s));
    let l = toy_gf(l, rk.a[0], rk.m[0]);
    let r = toy_gf(r, rk.a[1], rk.m[1]);
    let r = r ^ l.rotate_left(rk.rot);
    let l = l ^ r.rotate_left(rk.rot);
    (r, l)
}

/// Tabulates the `rounds`-round toy permutation on `Z_{2^8}^2`.
pub fn toy_permutation(key: &[u8; 32], rounds: usize) -> Vec<u32> {
    let sched = toy_schedule(key, rounds);
    (0..TOY_N as u32)
        .map(|v| {
            let (mut l, mut r) = ((v >> 8) as u8, v as u8);
            for rk in &sched {
                (l, r) = toy_round(rk, l, r);
            }
            ((l as u32) << 8) | r as u32
        })
        .collect()
}

/// Fixed-point 16-bit logistic map `x -> 4x(1-x)` (non-bijective control
/// that exhibits finite-precision cycle collapse).
pub fn logistic_map_table() -> Vec<u32> {
    (0..TOY_N as u64)
        .map(|x| ((4 * x * (TOY_N as u64 - x)) >> 16).min(TOY_N as u64 - 1) as u32)
        .collect()
}

/// Structure of the functional graph of `f: [0,N) -> [0,N)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrbitStats {
    /// Domain size `N`.
    pub n: usize,
    /// `|f([0,N))|` (equals `N` iff `f` is a bijection).
    pub image_size: usize,
    /// Number of points lying on cycles (the "attractor").
    pub cyclic_points: usize,
    /// Number of distinct cycles.
    pub cycles: usize,
    /// Longest cycle length.
    pub longest_cycle: usize,
    /// Fixed points.
    pub fixed_points: usize,
}

/// Computes [`OrbitStats`] for an arbitrary map table.
pub fn orbit_stats(f: &[u32]) -> OrbitStats {
    let n = f.len();
    let mut seen = vec![false; n];
    for &y in f {
        seen[y as usize] = true;
    }
    let image_size = seen.iter().filter(|&&b| b).count();
    // walk id per node: 0 = unvisited
    let mut walk = vec![0u32; n];
    let (mut cyclic, mut cycles, mut longest, mut fixed) = (0, 0, 0, 0);
    for start in 0..n {
        if walk[start] != 0 {
            continue;
        }
        let id = start as u32 + 1;
        let mut x = start;
        while walk[x] == 0 {
            walk[x] = id;
            x = f[x] as usize;
        }
        if walk[x] == id {
            // new cycle through x
            let mut len = 1;
            let mut y = f[x] as usize;
            while y != x {
                len += 1;
                y = f[y] as usize;
            }
            cycles += 1;
            cyclic += len;
            longest = longest.max(len);
            if len == 1 {
                fixed += 1;
            }
        }
    }
    OrbitStats {
        n,
        image_size,
        cyclic_points: cyclic,
        cycles,
        longest_cycle: longest,
        fixed_points: fixed,
    }
}

/// Expected cycle count of a uniform random permutation, `H_N ~ ln N + gamma`.
pub fn expected_perm_cycles(n: usize) -> f64 {
    (n as f64).ln() + 0.577_215_664_9
}

/// Expected longest cycle of a uniform random permutation (Golomb–Dickman).
pub fn expected_perm_longest(n: usize) -> f64 {
    0.624_329_988_5 * n as f64
}

/// Expected cyclic points of a uniform random mapping, `sqrt(pi N / 2)`.
pub fn expected_mapping_cyclic(n: usize) -> f64 {
    (core::f64::consts::PI * n as f64 / 2.0).sqrt()
}
