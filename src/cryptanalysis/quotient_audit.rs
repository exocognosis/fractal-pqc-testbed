//! Track 3 — shallow finite-quotient / abelianization leakage audit.
//!
//! Each depth-`K` truncation lands in the finite 2-group
//! `G_K ≤ Aut(T_K) = [S_2]^{≀K}`, whose abelianization is `(C_2)^K` via the
//! per-level parity homomorphisms `φ_l(g) = ⨁_{v at level l} σ_v`. We check:
//!
//! 1. `φ_l` is a homomorphism (so conjugation-invariant and commutator-trivial);
//! 2. the shared secret `S = [X, Y]` is in the derived subgroup, hence
//!    `φ_l(S) = 0` for all `l` — a deterministic structural fact that carries
//!    **no** key information;
//! 3. a shallow single-bit distinguisher: real shared secrets vs a uniform
//!    baseline leak heavily (they are non-generic), but vs a derived-subgroup
//!    baseline the shallow advantage collapses — so the real break is the
//!    structural lift (Track 2), not a shallow statistical oracle.

use crate::automata_core::{GeneratorSet, MealyAutomaton, Portrait};
use crate::trapdoor::random_walk;
use rand_core::RngCore;

/// Per-level parity homomorphism `φ_l(g)` (`l = 0..K`).
pub fn level_parity(p: &Portrait, level: usize) -> u8 {
    let bytes = p.to_bytes();
    let mut acc = 0u8;
    for v in (1usize << level)..(1usize << (level + 1)) {
        acc ^= (bytes[v / 8] >> (v % 8)) & 1;
    }
    acc
}

fn basilica(depth: usize) -> GeneratorSet {
    GeneratorSet::from_automaton(&MealyAutomaton::basilica(), &[1, 2], depth)
}

fn random_element(gens: &GeneratorSet, len: usize, rng: &mut impl RngCore) -> Portrait {
    random_walk(rng, gens.len(), len).evaluate(gens)
}

/// A random element of the derived subgroup `[G_K, G_K]` (product of `k`
/// commutators of random group elements).
fn random_derived(
    gens: &GeneratorSet,
    commutators: usize,
    len: usize,
    rng: &mut impl RngCore,
) -> Portrait {
    let mut acc = Portrait::identity(gens.depth());
    for _ in 0..commutators {
        let u = random_walk(rng, gens.len(), len);
        let v = random_walk(rng, gens.len(), len);
        let comm = u.inverse().mul(&v.inverse()).mul(&u).mul(&v);
        acc = acc.mul(&comm.evaluate(gens));
    }
    acc
}

/// Result of the shallow-leakage audit at one depth.
#[derive(Clone, Debug)]
pub struct AuditRow {
    /// Tree depth `K`.
    pub depth: usize,
    /// Shallow levels used by the distinguisher (`≤ k0`).
    pub k0: usize,
    /// Max single-bit advantage, real `[X,Y]` vs uniform random portraits.
    pub adv_vs_uniform: f64,
    /// Max single-bit advantage, real `[X,Y]` vs derived-subgroup baseline.
    pub adv_vs_derived: f64,
    /// Fraction of commutators with all level parities zero (expect 1.0).
    pub commutator_abelianization_trivial: f64,
}

fn shallow_bits(p: &Portrait, k0: usize) -> Vec<u8> {
    let bytes = p.to_bytes();
    (1usize..(1usize << (k0 + 1)))
        .map(|v| (bytes[v / 8] >> (v % 8)) & 1)
        .collect()
}

fn max_bit_advantage(reals: &[Vec<u8>], base: &[Vec<u8>]) -> f64 {
    let n = reals[0].len();
    let mut best = 0f64;
    for i in 0..n {
        let pr = reals.iter().map(|r| r[i] as f64).sum::<f64>() / reals.len() as f64;
        let pb = base.iter().map(|r| r[i] as f64).sum::<f64>() / base.len() as f64;
        best = best.max((pr - pb).abs());
    }
    best
}

/// Audits shallow leakage at `depth` using `k0` shallow levels, `trials` each.
pub fn audit(depth: usize, k0: usize, trials: usize) -> AuditRow {
    let gens = basilica(depth);
    let mut reals = Vec::new();
    let mut uniform = Vec::new();
    let mut derived = Vec::new();
    let mut trivial = 0usize;
    for t in 0..trials {
        let mut rng = super::seeded_rng("audit", ((depth as u64) << 16) | t as u64);
        let x = random_walk(&mut rng, gens.len(), 48);
        let y = random_walk(&mut rng, gens.len(), 48);
        // Shared secret S = [X, Y] = X⁻¹ Y⁻¹ X Y.
        let s = x
            .inverse()
            .mul(&y.inverse())
            .mul(&x)
            .mul(&y)
            .evaluate(&gens);
        if (0..depth).all(|l| level_parity(&s, l) == 0) {
            trivial += 1;
        }
        reals.push(shallow_bits(&s, k0));
        uniform.push(shallow_bits(&random_element(&gens, 96, &mut rng), k0));
        derived.push(shallow_bits(&random_derived(&gens, 4, 48, &mut rng), k0));
    }
    AuditRow {
        depth,
        k0,
        adv_vs_uniform: max_bit_advantage(&reals, &uniform),
        adv_vs_derived: max_bit_advantage(&reals, &derived),
        commutator_abelianization_trivial: trivial as f64 / trials as f64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_parity_is_a_homomorphism() {
        let g = basilica(9);
        for s in 0..40u64 {
            let mut rng = super::super::seeded_rng("hom", s);
            let a = random_element(&g, 20, &mut rng);
            let b = random_element(&g, 20, &mut rng);
            let ab = a.mul(&b);
            for l in 0..9 {
                assert_eq!(
                    level_parity(&ab, l),
                    level_parity(&a, l) ^ level_parity(&b, l)
                );
            }
        }
    }

    #[test]
    fn commutator_is_in_derived_subgroup() {
        let row = audit(8, 3, 60);
        assert_eq!(row.commutator_abelianization_trivial, 1.0);
        // Against a matched (derived-subgroup) baseline the shallow advantage
        // is far smaller than against a naive uniform baseline.
        assert!(row.adv_vs_derived < row.adv_vs_uniform);
    }
}
