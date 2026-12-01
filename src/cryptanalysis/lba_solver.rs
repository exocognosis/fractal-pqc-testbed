//! Track 1 — length-based attacks (LBA) on the SCSP.
//!
//! Canonical portraits hide free-group word length, so a direct LBA must use a
//! surrogate cost on the public conjugated tuple `(X⁻¹ A_i X)`. We implement
//! three surrogates and two search strategies, and measure how fast the attack
//! saturates into a flat "golf-course" landscape as the secret walk length `L`
//! and truncation depth `K` grow.
//!
//! Finding: LBA **fails** beyond very short `L`. That is not evidence of
//! security — the structural lift in [`super::portrait_lifting`] breaks the same
//! instances in linear time. LBA simply attacks the wrong invariant.

use super::ScspInstance;
use crate::automata_core::{GeneratorSet, Portrait};
use rand_core::RngCore;
use std::collections::HashSet;

/// Surrogate LBA cost metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    /// A: sum of nucleus portrait depths (deepest active level per portrait).
    NucleusDepth,
    /// B: total active non-identity tree nodes up to depth `K`.
    ActiveNodes,
    /// C: Hamming weight of the deepest-level (`K−1`) permutation portrait.
    DeepLevelWeight,
}

fn portrait_cost(p: &Portrait, metric: Metric) -> u64 {
    let k = p.depth();
    match metric {
        Metric::ActiveNodes => p.weight() as u64,
        Metric::NucleusDepth => {
            let bytes = p.to_bytes();
            let mut deepest = 0u64;
            for v in 1..(1usize << k) {
                if (bytes[v / 8] >> (v % 8)) & 1 == 1 {
                    let level = (usize::BITS - 1 - v.leading_zeros()) as u64;
                    deepest = deepest.max(level);
                }
            }
            deepest
        }
        Metric::DeepLevelWeight => {
            let bytes = p.to_bytes();
            (1usize << (k - 1)..1usize << k)
                .filter(|&v| (bytes[v / 8] >> (v % 8)) & 1 == 1)
                .count() as u64
        }
    }
}

fn tuple_cost(t: &[Portrait], metric: Metric) -> u64 {
    t.iter().map(|p| portrait_cost(p, metric)).sum()
}

fn signature(t: &[Portrait]) -> Vec<u8> {
    t.iter().flat_map(|p| p.to_bytes()).collect()
}

/// Conjugates every portrait of `t` by letter `l` of `gens` (`g_l t_j g_l⁻¹`).
fn conjugate_tuple(t: &[Portrait], gens: &GeneratorSet, l: usize) -> Vec<Portrait> {
    let g = gens.letter(l);
    let gi = gens.letter(l ^ 1);
    t.iter().map(|p| g.mul(p).mul(gi)).collect()
}

/// Result of one LBA run.
#[derive(Clone, Copy, Debug)]
pub struct LbaOutcome {
    /// Whether the public target tuple `B` was reached.
    pub solved: bool,
    /// Search steps / iterations used.
    pub steps: u64,
    /// Lowest surrogate cost reached (diagnostic of landscape flatness).
    pub min_cost: u64,
}

/// Beam-search LBA: greedily conjugate by `A`-letters minimizing `metric`.
pub fn beam_search(
    inst: &ScspInstance,
    metric: Metric,
    beam: usize,
    max_steps: usize,
) -> LbaOutcome {
    let gens = inst.a();
    let target = signature(&inst.target());
    let start = inst.pk.clone();
    let mut frontier = vec![(tuple_cost(&start, metric), start)];
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut min_cost = frontier[0].0;
    let mut steps = 0u64;
    for _ in 0..max_steps {
        let mut next: Vec<(u64, Vec<Portrait>)> = Vec::new();
        for (_, state) in &frontier {
            for l in 0..2 * gens.len() {
                steps += 1;
                let cand = conjugate_tuple(state, gens, l);
                let sig = signature(&cand);
                if sig == target {
                    return LbaOutcome {
                        solved: true,
                        steps,
                        min_cost: 0,
                    };
                }
                if seen.insert(sig) {
                    let c = tuple_cost(&cand, metric);
                    min_cost = min_cost.min(c);
                    next.push((c, cand));
                }
            }
        }
        if next.is_empty() {
            break;
        }
        next.sort_by_key(|(c, _)| *c);
        next.truncate(beam);
        frontier = next;
    }
    LbaOutcome {
        solved: false,
        steps,
        min_cost,
    }
}

/// Simulated-annealing LBA over the same move set.
pub fn simulated_annealing(
    inst: &ScspInstance,
    metric: Metric,
    iters: usize,
    rng: &mut impl RngCore,
) -> LbaOutcome {
    let gens = inst.a();
    let target = signature(&inst.target());
    let mut state = inst.pk.clone();
    let mut cost = tuple_cost(&state, metric);
    let mut min_cost = cost;
    for step in 0..iters {
        let l = (rng.next_u64() % (2 * gens.len() as u64)) as usize;
        let cand = conjugate_tuple(&state, gens, l);
        if signature(&cand) == target {
            return LbaOutcome {
                solved: true,
                steps: step as u64,
                min_cost: 0,
            };
        }
        let c = tuple_cost(&cand, metric);
        // Temperature cools linearly; accept uphill moves with prob e^{-Δ/T}.
        let temp = 1.0 + 8.0 * (1.0 - step as f64 / iters as f64);
        let accept = if c <= cost {
            true
        } else {
            let p = (-((c - cost) as f64) / temp).exp();
            (rng.next_u64() as f64 / u64::MAX as f64) < p
        };
        if accept {
            state = cand;
            cost = c;
            min_cost = min_cost.min(c);
        }
    }
    LbaOutcome {
        solved: false,
        steps: iters as u64,
        min_cost,
    }
}

/// One `(L, K)` cell: LBA success rate across strategies/metrics.
#[derive(Clone, Debug)]
pub struct LbaCell {
    /// Secret walk length.
    pub walk_len: usize,
    /// Tree depth.
    pub depth: usize,
    /// Beam-search success rate (best metric).
    pub beam_rate: f64,
    /// Annealing success rate (best metric).
    pub anneal_rate: f64,
    /// Mean residual min-cost on failures (landscape floor).
    pub mean_floor: f64,
}

/// Sweeps LBA success over `(walk_len, depth)` for `trials` instances each.
pub fn lba_cell(depth: usize, walk_len: usize, trials: usize) -> LbaCell {
    let params = crate::trapdoor::PublicParams::derive(
        b"fractal-pqc-testbed/basilica-aag/v3",
        depth,
        crate::params::AAG_GENS,
        crate::params::AAG_GEN_LEN,
        walk_len.max(1),
    );
    let params = std::sync::Arc::new(params);
    let metrics = [
        Metric::NucleusDepth,
        Metric::ActiveNodes,
        Metric::DeepLevelWeight,
    ];
    let (mut beam_ok, mut anneal_ok, mut floor, mut floor_n) = (0usize, 0usize, 0f64, 0usize);
    for t in 0..trials {
        let mut rng = super::seeded_rng(
            "lba",
            ((depth as u64) << 32) | ((walk_len as u64) << 8) | t as u64,
        );
        let inst = ScspInstance::sample(params.clone(), walk_len, &mut rng);
        let beam = metrics
            .iter()
            .map(|&m| beam_search(&inst, m, 64, 4 * walk_len.max(2)))
            .collect::<Vec<_>>();
        if beam.iter().any(|o| o.solved) {
            beam_ok += 1;
        } else {
            floor += beam.iter().map(|o| o.min_cost as f64).sum::<f64>() / beam.len() as f64;
            floor_n += 1;
        }
        let anneal = metrics
            .iter()
            .map(|&m| simulated_annealing(&inst, m, 400 * walk_len.max(2), &mut rng))
            .collect::<Vec<_>>();
        if anneal.iter().any(|o| o.solved) {
            anneal_ok += 1;
        }
    }
    LbaCell {
        walk_len,
        depth,
        beam_rate: beam_ok as f64 / trials as f64,
        anneal_rate: anneal_ok as f64 / trials as f64,
        mean_floor: if floor_n > 0 {
            floor / floor_n as f64
        } else {
            0.0
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lba_solves_trivial_conjugators() {
        // L = 1: the conjugator is a single generator; beam search must find it.
        let mut ok = 0;
        for t in 0..8u64 {
            let params = std::sync::Arc::new(crate::trapdoor::PublicParams::derive(
                b"fractal-pqc-testbed/basilica-aag/v3",
                6,
                4,
                6,
                1,
            ));
            let mut rng = super::super::seeded_rng("lba-easy", t);
            let inst = ScspInstance::sample(params, 1, &mut rng);
            if beam_search(&inst, Metric::ActiveNodes, 32, 8).solved {
                ok += 1;
            }
        }
        assert!(ok >= 6, "L=1 beam solved {ok}/8");
    }

    #[test]
    #[ignore] // slow (annealing); exercised by the report binary
    fn lba_saturates_at_long_walks() {
        let easy = lba_cell(8, 1, 20);
        let hard = lba_cell(8, 24, 20);
        assert!(
            easy.beam_rate > 0.8 && hard.beam_rate < 0.2,
            "{} {}",
            easy.beam_rate,
            hard.beam_rate
        );
    }
}
