//! Discrete generalized Baker's map / IFS-style keyed bijection on the
//! extension-field vector space `F_{2^4}^{16 D}` (bits packed in `[u64; D]`)
//! and its exact inverse. Every layer is a bijection over `F_{2^4}` or `F_2`,
//! so there is no precision loss and no integer overflow.
//!
//! One round `F_t` (see `docs/01_HARD_PROBLEM.md`):
//! 1. Sponge perturbation (Feistel half-step): `L ^= G(H(k_p, t, R))`.
//! 2. Dyadic Baker layer on word pairs with key-dependent stretch `2^{s}`.
//! 3. `F_{2^4}` S-box/IFS layer, element-wise: `e <- c * (e + a)^{-1}`,
//!    `c != 0` (the inverse map `e^{14}` is the only nonlinear step).
//! 4. Coupled cross-dimension chain `w_i ^= rotl(w_{i-1}, rho)` (cyclic).
//! 5. Half swap `(L, R) <- (R, L)`.
//!
//! The Baker layer, field multiplication by a constant, field addition and the
//! coupling chain are all GF(2)-linear. All nonlinearity comes from the
//! `F_{2^4}` inversion S-box and the SHAKE256 perturbation.

use crate::domain::{nibbles_inv, nibbles_mul, StateVector};
use crate::params::{DST_KEY_SCHEDULE, DST_PERTURB};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Key material for one round.
#[derive(Clone, Zeroize)]
pub struct RoundKey<const D: usize> {
    /// Packed `F_{2^4}` additive constants.
    add: [u64; D],
    /// Packed nonzero `F_{2^4}` multipliers and their inverses.
    mul: [u64; D],
    mul_inv: [u64; D],
    /// Stretch exponents `s_j in [1, 63]`; only the first `D/2` are used.
    stretch: [u32; D],
    rot: u32,
}

/// Expanded key schedule for `R` rounds.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeySchedule<const D: usize> {
    perturb_key: [u8; 32],
    /// `false` only in the research ablation (sponge layer disabled).
    perturb_enabled: bool,
    rounds: Vec<RoundKey<D>>,
}

/// Maps 16 random nibbles to 16 nonzero `F_{2^4}` elements (`1 + n mod 15`).
fn nonzero_elements(r: u64) -> u64 {
    (0..16).fold(0u64, |acc, j| {
        acc | ((1 + ((r >> (4 * j)) & 0xF) % 15) << (4 * j))
    })
}

fn read_u64(r: &mut impl XofReader) -> u64 {
    let mut b = [0u8; 8];
    r.read(&mut b);
    u64::from_le_bytes(b)
}

impl<const D: usize> KeySchedule<D> {
    /// Expands a 32-byte key into `rounds` round keys via SHAKE256.
    pub fn new(key: &[u8; 32], rounds: usize) -> Self {
        const { assert!(D >= 2 && D % 2 == 0, "D must be even and >= 2") };
        let mut h = Shake256::default();
        h.update(DST_KEY_SCHEDULE);
        h.update(&(D as u64).to_le_bytes());
        h.update(&(rounds as u64).to_le_bytes());
        h.update(key);
        let mut rd = h.finalize_xof();
        let mut perturb_key = [0u8; 32];
        rd.read(&mut perturb_key);
        let mut out = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let mut rk = RoundKey {
                add: [0; D],
                mul: [0; D],
                mul_inv: [0; D],
                stretch: [0; D],
                rot: 0,
            };
            for a in rk.add.iter_mut() {
                *a = read_u64(&mut rd);
            }
            for (m, mi) in rk.mul.iter_mut().zip(rk.mul_inv.iter_mut()) {
                *m = nonzero_elements(read_u64(&mut rd));
                *mi = nibbles_inv(*m);
            }
            for s in rk.stretch.iter_mut().take(D / 2) {
                *s = 1 + (read_u64(&mut rd) % 63) as u32;
            }
            rk.rot = 1 + (read_u64(&mut rd) % 63) as u32;
            out.push(rk);
        }
        Self {
            perturb_key,
            perturb_enabled: true,
            rounds: out,
        }
    }

    /// RESEARCH ABLATION ONLY: same schedule with the SHAKE256 perturbation
    /// `G(H(.))` disabled, isolating the Baker + F_{2^4} S-box + coupling layers. Still an
    /// exact bijection; used to measure how much diffusion the chaotic layers
    /// contribute on their own.
    pub fn new_without_sponge(key: &[u8; 32], rounds: usize) -> Self {
        let mut ks = Self::new(key, rounds);
        ks.perturb_enabled = false;
        ks
    }

    /// Number of rounds in this schedule.
    pub fn rounds(&self) -> usize {
        self.rounds.len()
    }
}

/// Dyadic Baker's map with stretch `2^s` on the 128-bit cell `(x, y)`:
/// `x' = 2^s x mod 2^64` (low bits refilled from `y`), `y'` receives the
/// folded top `s` bits of `x` above `y >> s`. Requires `1 <= s <= 63`.
#[inline]
pub fn baker_pair(x: u64, y: u64, s: u32) -> (u64, u64) {
    let low = (1u64 << s) - 1;
    let high = u64::MAX << (64 - s);
    ((x << s) | (y & low), (x & high) | (y >> s))
}

/// Exact inverse of [`baker_pair`].
#[inline]
pub fn baker_pair_inv(x2: u64, y2: u64, s: u32) -> (u64, u64) {
    let low = (1u64 << s) - 1;
    let high = u64::MAX << (64 - s);
    ((y2 & high) | (x2 >> s), (y2 << s) | (x2 & low))
}

/// `G(H(k_p, t, R))`: SHAKE256 perturbation of the left half.
fn perturbation<const D: usize>(
    perturb_key: &[u8; 32],
    enabled: bool,
    t: usize,
    right: &[u64],
) -> [u64; D] {
    let mut h = Shake256::default();
    h.update(DST_PERTURB);
    h.update(perturb_key);
    h.update(&(t as u64).to_le_bytes());
    for w in right {
        h.update(&w.to_le_bytes());
    }
    let mut rd = h.finalize_xof();
    let mut g = [0u64; D];
    if !enabled {
        return g;
    }
    for v in g.iter_mut().take(D / 2) {
        *v = read_u64(&mut rd);
    }
    g
}

/// Applies forward round `t` in place.
pub fn round_forward<const D: usize>(ks: &KeySchedule<D>, t: usize, s: &mut StateVector<D>) {
    let rk = &ks.rounds[t];
    let w = s.words_mut();
    let h = D / 2;
    // 1. perturbation
    let mut g = perturbation::<D>(&ks.perturb_key, ks.perturb_enabled, t, &w[h..]);
    for (l, gi) in w[..h].iter_mut().zip(g.iter()) {
        *l ^= gi;
    }
    g.zeroize();
    // 2. Baker layer
    for (j, pair) in w.chunks_exact_mut(2).enumerate() {
        let (x, y) = baker_pair(pair[0], pair[1], rk.stretch[j]);
        pair[0] = x;
        pair[1] = y;
    }
    // 3. F_{2^4} S-box / IFS layer: e <- c * (e + a)^{-1}
    for ((wi, a), m) in w.iter_mut().zip(rk.add.iter()).zip(rk.mul.iter()) {
        *wi = nibbles_mul(nibbles_inv(*wi ^ a), *m);
    }
    // 4. coupled chain (field addition)
    for i in 1..D {
        w[i] ^= w[i - 1].rotate_left(rk.rot);
    }
    w[0] ^= w[D - 1].rotate_left(rk.rot);
    // 5. half swap
    w.rotate_left(h);
}

/// Applies the exact inverse of round `t` in place.
pub fn round_inverse<const D: usize>(ks: &KeySchedule<D>, t: usize, s: &mut StateVector<D>) {
    let rk = &ks.rounds[t];
    let w = s.words_mut();
    let h = D / 2;
    // 5^-1
    w.rotate_right(h);
    // 4^-1
    w[0] ^= w[D - 1].rotate_left(rk.rot);
    for i in (1..D).rev() {
        w[i] ^= w[i - 1].rotate_left(rk.rot);
    }
    // 3^-1: e <- (c^{-1} * e)^{-1} + a
    for ((wi, a), mi) in w.iter_mut().zip(rk.add.iter()).zip(rk.mul_inv.iter()) {
        *wi = nibbles_inv(nibbles_mul(*wi, *mi)) ^ a;
    }
    // 2^-1
    for (j, pair) in w.chunks_exact_mut(2).enumerate() {
        let (x, y) = baker_pair_inv(pair[0], pair[1], rk.stretch[j]);
        pair[0] = x;
        pair[1] = y;
    }
    // 1^-1 (R is untouched by step 1, so G is recomputable)
    let mut g = perturbation::<D>(&ks.perturb_key, ks.perturb_enabled, t, &w[h..]);
    for (l, gi) in w[..h].iter_mut().zip(g.iter()) {
        *l ^= gi;
    }
    g.zeroize();
}

/// `F_K^R`: all rounds forward.
pub fn permute<const D: usize>(ks: &KeySchedule<D>, s: &mut StateVector<D>) {
    for t in 0..ks.rounds() {
        round_forward(ks, t, s);
    }
}

/// `F_K^{-R}`: trapdoor reverse iteration.
pub fn invert<const D: usize>(ks: &KeySchedule<D>, s: &mut StateVector<D>) {
    for t in (0..ks.rounds()).rev() {
        round_inverse(ks, t, s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipliers_are_nonzero_and_invertible() {
        for r in [0u64, u64::MAX, 0x0123_4567_89ab_cdef] {
            let c = nonzero_elements(r);
            for j in 0..16 {
                assert_ne!((c >> (4 * j)) & 0xF, 0);
            }
            assert_eq!(nibbles_mul(c, nibbles_inv(c)), 0x1111_1111_1111_1111);
        }
    }

    #[test]
    fn baker_pair_roundtrip_all_stretches() {
        let (x, y) = (0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64);
        for s in 1..=63 {
            let (a, b) = baker_pair(x, y, s);
            assert_eq!(baker_pair_inv(a, b, s), (x, y));
            // bit permutation: popcount preserved
            assert_eq!(
                a.count_ones() + b.count_ones(),
                x.count_ones() + y.count_ones()
            );
        }
    }

    #[test]
    fn round_roundtrip() {
        let ks = KeySchedule::<8>::new(&[7u8; 32], 4);
        let orig = StateVector::new([1, 2, 3, 4, 5, 6, 7, u64::MAX]);
        let mut s = orig.clone();
        permute(&ks, &mut s);
        assert_ne!(s, orig);
        invert(&ks, &mut s);
        assert_eq!(s, orig);
    }
}
