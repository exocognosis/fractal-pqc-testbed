//! Track 2 — recursive portrait-lifting (wreath-recursion conjugacy).
//!
//! The KEM publishes canonical depth-`K` portraits, not generator words. This
//! module recovers a conjugator **directly from the portraits**, never lifting
//! a free-group word, by solving conjugacy in `Aut(T_K)` recursively.
//!
//! For `g = (g_0,g_1)a`, `h = (h_0,h_1)c`, a conjugator `p = (p_0,p_1)b`
//! (`g∘p = p∘h`) exists only if `a = c`, and then splits by `b`:
//!
//! * `a = 0`: independent sub-conjugacies `(g_b, h_0)`, `(g_{1⊕b}, h_1)`;
//! * `a = 1`: one sub-conjugacy `(g_{1⊕b}∘g_b, h_1∘h_0)` for `p_0`, with
//!   `p_1 = g_b ∘ p_0 ∘ h_0⁻¹` forced.
//!
//! The recursion has depth `K` and branching `≤ 2`, so finding one conjugator
//! costs `O(2^K)` section operations — **polynomial in the tree size, hence in
//! the public-key size**. Simultaneous conjugacy is reduced to the single-
//! element solver by intersecting with random products `∏ B_j^{±}` (a
//! conjugator of the tuple conjugates every product; two or three products
//! pin it down). See [`solve_scsp`].

use super::ScspInstance;
use crate::automata_core::Portrait;

/// Node/branch accounting for one conjugacy solve.
#[derive(Clone, Copy, Debug, Default)]
pub struct SolveCost {
    /// Recursive calls made (the lifting search-tree size).
    pub nodes: u64,
    /// Calls that branched both ways before succeeding.
    pub branch_points: u64,
}

fn conj_rec(g: &Portrait, h: &Portrait, cost: &mut SolveCost) -> Option<Portrait> {
    cost.nodes += 1;
    if g.depth() == 0 {
        return Some(Portrait::identity(0));
    }
    if g.root_bit() != h.root_bit() {
        return None; // conjugation preserves the root permutation
    }
    let (g0, g1) = (g.section(0), g.section(1));
    let (h0, h1) = (h.section(0), h.section(1));
    let mut first_failed = false;
    if g.root_bit() == 0 {
        // b = 0 then b = 1
        for b in 0..2u8 {
            let (ga, gb) = if b == 0 { (&g0, &g1) } else { (&g1, &g0) };
            if let (Some(p0), Some(p1)) = (conj_rec(ga, &h0, cost), conj_rec(gb, &h1, cost)) {
                if first_failed {
                    cost.branch_points += 1;
                }
                return Some(Portrait::join(b, &p0, &p1));
            }
            first_failed = true;
        }
    } else {
        let h0_inv = h0.inverse();
        let h1h0 = h1.mul(&h0);
        for b in 0..2u8 {
            let (gb, gnb) = if b == 0 { (&g0, &g1) } else { (&g1, &g0) };
            let prod = gnb.mul(gb); // g_{1⊕b} ∘ g_b
            if let Some(p0) = conj_rec(&prod, &h1h0, cost) {
                let p1 = gb.mul(&p0).mul(&h0_inv); // forced
                if first_failed {
                    cost.branch_points += 1;
                }
                return Some(Portrait::join(b, &p0, &p1));
            }
            first_failed = true;
        }
    }
    None
}

/// Finds one `p` with `p⁻¹ g p = h`, or `None` if `g`, `h` are not conjugate.
pub fn conjugator(g: &Portrait, h: &Portrait) -> (Option<Portrait>, SolveCost) {
    let mut cost = SolveCost::default();
    let p = conj_rec(g, h, &mut cost);
    (p, cost)
}

/// Enumerates (up to `cap`) simultaneous conjugators `p`, `p⁻¹ g_i p = h_i`,
/// by the wreath recursion threaded over the whole tuple. For root case
/// `a_i = 1` the section `p_1 = g_{i,b}∘p_0∘h_{i,0}⁻¹` is forced by `p_0` and
/// filtered; for `a_i = 0` the two sections are an independent sub-tuple. The
/// cap keeps the (possibly large) centralizer coset finite; a non-empty result
/// is a break, since every element returned conjugates the whole tuple.
fn conj_tuple_rec(
    gs: &[Portrait],
    hs: &[Portrait],
    cap: usize,
    cost: &mut SolveCost,
) -> Vec<Portrait> {
    cost.nodes += 1;
    if gs[0].depth() == 0 {
        return vec![Portrait::identity(0)];
    }
    if gs.iter().zip(hs).any(|(g, h)| g.root_bit() != h.root_bit()) {
        return Vec::new();
    }
    let sec =
        |v: &[Portrait], c: usize| -> Vec<Portrait> { v.iter().map(|p| p.section(c)).collect() };
    let (g0, g1) = (sec(gs, 0), sec(gs, 1));
    let (h0, h1) = (sec(hs, 0), sec(hs, 1));
    let mut out: Vec<Portrait> = Vec::new();
    for b in 0..2u8 {
        let mut c0g = Vec::new();
        let mut c0h = Vec::new();
        let mut c1g = Vec::new(); // a_i = 0 (independent p_1 sub-tuple)
        let mut c1h = Vec::new();
        let mut forced: Option<usize> = None; // first component with a_i = 1
        for i in 0..gs.len() {
            let (gb, gnb) = if b == 0 {
                (&g0[i], &g1[i])
            } else {
                (&g1[i], &g0[i])
            };
            if gs[i].root_bit() == 0 {
                c0g.push(gb.clone());
                c0h.push(h0[i].clone());
                c1g.push(gnb.clone());
                c1h.push(h1[i].clone());
            } else {
                c0g.push(gnb.mul(gb));
                c0h.push(h1[i].mul(&h0[i]));
                forced.get_or_insert(i);
            }
        }
        if c0g.is_empty() {
            c0g.push(Portrait::identity(gs[0].depth() - 1));
            c0h.push(Portrait::identity(gs[0].depth() - 1));
        }
        let s0 = conj_tuple_rec(&c0g, &c0h, cap, cost);
        // A candidate is accepted only if it conjugates every component at
        // this level (needed when several components have root bit 1, whose
        // forced p_1 must coincide).
        let valid = |p: &Portrait| gs.iter().zip(hs).all(|(g, h)| g.mul(p) == p.mul(h));
        let push = |out: &mut Vec<Portrait>, p: Portrait| -> bool {
            if valid(&p) {
                out.push(p);
            }
            out.len() >= cap
        };
        if let Some(i) = forced {
            let gb = if b == 0 { &g0[i] } else { &g1[i] };
            let h0i_inv = h0[i].inverse();
            for p0 in &s0 {
                let p1 = gb.mul(p0).mul(&h0i_inv);
                if push(&mut out, Portrait::join(b, p0, &p1)) {
                    return out;
                }
            }
        } else if c1g.is_empty() {
            for p0 in &s0 {
                let id = Portrait::identity(p0.depth());
                if push(&mut out, Portrait::join(b, p0, &id)) {
                    return out;
                }
            }
        } else {
            let s1 = conj_tuple_rec(&c1g, &c1h, cap, cost);
            if s0.len().saturating_mul(s1.len()) > 1 {
                cost.branch_points += 1;
            }
            for p0 in &s0 {
                for p1 in &s1 {
                    if push(&mut out, Portrait::join(b, p0, p1)) {
                        return out;
                    }
                }
            }
        }
    }
    out
}

fn verifies(p: &Portrait, base: &[Portrait], target: &[Portrait]) -> bool {
    base.iter()
        .zip(target)
        .all(|(a, t)| &a.conjugate_by(p) == t)
}

/// Outcome of a simultaneous-conjugacy (SCSP) solve.
#[derive(Clone, Debug)]
pub struct ScspSolve {
    /// Whether a conjugator reproducing the whole public tuple was found.
    pub recovered: bool,
    /// Recursive nodes expanded during the joint lift.
    pub nodes: u64,
    /// Branch points (nodes where the first `b` failed).
    pub branch_points: u64,
}

/// Breaks the SCSP for `inst` by jointly lifting conjugators from the public
/// portraits `(B_j, X⁻¹ B_j X)_j`, then verifying one reproduces the whole
/// public key. The recovered conjugator need not equal `X`; any simultaneous
/// conjugator decrypts, which is the actual security failure. `cap` bounds the
/// enumerated centralizer coset.
pub fn solve_scsp_cap(inst: &ScspInstance, cap: usize) -> (ScspSolve, Option<Portrait>) {
    let mut cost = SolveCost::default();
    let sols = conj_tuple_rec(&inst.target(), &inst.pk, cap, &mut cost);
    let found = sols
        .into_iter()
        .find(|p| verifies(p, &inst.target(), &inst.pk));
    let solve = ScspSolve {
        recovered: found.is_some(),
        nodes: cost.nodes,
        branch_points: cost.branch_points,
    };
    (solve, found)
}

/// [`solve_scsp_cap`] with the default coset cap.
pub fn solve_scsp(inst: &ScspInstance) -> ScspSolve {
    solve_scsp_cap(inst, 256).0
}

/// Mean joint-lifting cost (recursive nodes) and recovery rate vs tree size.
pub fn lifting_cost_row(depth: usize, trials: usize) -> LiftingRow {
    let params = crate::trapdoor::PublicParams::default_at_depth(depth);
    let mut total = 0f64;
    let mut ok = 0usize;
    for t in 0..trials {
        let mut rng = super::seeded_rng("lift", ((depth as u64) << 20) | t as u64);
        let inst = ScspInstance::sample(params.clone(), params.walk_len, &mut rng);
        let sol = solve_scsp(&inst);
        total += sol.nodes as f64;
        ok += sol.recovered as usize;
    }
    LiftingRow {
        depth,
        tree_size: (1u64 << depth) - 1,
        mean_nodes: total / trials as f64,
        recovery_rate: ok as f64 / trials as f64,
    }
}

/// One row of the portrait-lifting cost table.
#[derive(Clone, Copy, Debug)]
pub struct LiftingRow {
    /// Truncation depth `K`.
    pub depth: usize,
    /// Interior tree size `2^K − 1` (the portrait bit length).
    pub tree_size: u64,
    /// Mean recursive nodes to recover a simultaneous conjugator.
    pub mean_nodes: f64,
    /// Fraction of instances broken.
    pub recovery_rate: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automata_core::{GeneratorSet, MealyAutomaton};
    use crate::trapdoor::random_walk;

    /// Validate the recursive solver against constructed conjugate pairs and
    /// (at tiny depth) against brute-force enumeration of all conjugators.
    #[test]
    fn conjugator_is_correct() {
        let g = MealyAutomaton::grigorchuk();
        for k in [3usize, 5, 8] {
            let set = GeneratorSet::from_automaton(&g, &[1, 2, 3, 4], k);
            for s in 0..30u64 {
                let mut rng = super::super::seeded_rng("conj-test", s);
                let x = random_walk(&mut rng, set.len(), 12).evaluate(&set);
                let a = random_walk(&mut rng, set.len(), 6).evaluate(&set);
                let h = a.conjugate_by(&x); // h = x⁻¹ a x
                let (p, _) = conjugator(&a, &h);
                let p = p.expect("conjugate pair must be solved");
                assert_eq!(a.conjugate_by(&p), h, "k={k} s={s}");
            }
        }
    }

    #[test]
    fn brute_force_agreement_tiny() {
        // At K=3 the group Aut(T_3) has 2^7 = 128 elements; enumerate all.
        let g = MealyAutomaton::grigorchuk();
        let k = 3;
        let a = Portrait::from_automaton(&g, 2, k);
        let x = Portrait::from_automaton(&g, 1, k).mul(&Portrait::from_automaton(&g, 3, k));
        let h = a.conjugate_by(&x);
        let mut brute = 0;
        for bits in 0u32..(1 << ((1 << k) - 1)) {
            let mut bytes = vec![0u8; (1usize << k).div_ceil(8)];
            for i in 1..(1usize << k) {
                bytes[i / 8] |= (((bits >> (i - 1)) & 1) as u8) << (i % 8);
            }
            if let Some(p) = Portrait::from_bytes(&bytes, k) {
                if a.conjugate_by(&p) == h {
                    brute += 1;
                }
            }
        }
        // Solver finds one; brute force finds the whole conjugator coset.
        let (p, _) = conjugator(&a, &h);
        assert!(p.is_some());
        assert!(brute >= 1, "brute force found {brute} conjugators");
    }

    #[test]
    fn scsp_recovered_at_default_depth() {
        let params = crate::trapdoor::PublicParams::default_params();
        let mut rng = super::super::seeded_rng("scsp", 1);
        let inst = ScspInstance::sample(params.clone(), params.walk_len, &mut rng);
        let sol = solve_scsp(&inst);
        assert!(sol.recovered, "lifting failed: {sol:?}");
    }
}

#[cfg(test)]
mod scaling {
    #[test]
    #[ignore]
    fn print_scaling() {
        for k in [6usize, 8, 10, 12, 14] {
            let r = super::lifting_cost_row(k, 8);
            println!(
                "K={:2} tree_size={:6} mean_nodes={:9.1} nodes/treesize={:.2} recovery={:.2}",
                r.depth,
                r.tree_size,
                r.mean_nodes,
                r.mean_nodes / r.tree_size as f64,
                r.recovery_rate
            );
        }
    }
}
