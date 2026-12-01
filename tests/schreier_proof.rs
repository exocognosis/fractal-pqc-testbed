//! Verification & Schreier fractal suite for the self-similar group KEM.
//! (Floating point appears here only for reporting spectral statistics.)

use fractal_pqc_testbed::automata_core::{GeneratorSet, GroupElement, MealyAutomaton, Portrait};
use fractal_pqc_testbed::kem_scheme::{self, Ciphertext};
use fractal_pqc_testbed::trapdoor::{random_walk, PublicParams};
use proptest::prelude::*;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::collections::VecDeque;
use subtle::ConstantTimeEq;

const K: usize = 10;

fn basilica(k: usize) -> GeneratorSet {
    GeneratorSet::from_automaton(&MealyAutomaton::basilica(), &[1, 2], k)
}

fn word(seed: u64, len: usize) -> GroupElement {
    random_walk(&mut ChaCha20Rng::seed_from_u64(seed), 2, len)
}

// ---------------------------------------------------------------------------
// Test 1: group laws & wreath homomorphism
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn t1_group_laws(s1 in any::<u64>(), s2 in any::<u64>(), s3 in any::<u64>(), l in 1usize..40) {
        let g = basilica(K);
        let (a, b, c) = (word(s1, l).evaluate(&g), word(s2, l).evaluate(&g), word(s3, l).evaluate(&g));
        let id = Portrait::identity(K);
        // associativity
        prop_assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)));
        // exact inversion, both sides
        prop_assert_eq!(a.mul(&a.inverse()), id.clone());
        prop_assert_eq!(a.inverse().mul(&a), id);
        // conjugation is an automorphism: (gh)^x = g^x h^x
        prop_assert_eq!(a.mul(&b).conjugate_by(&c), a.conjugate_by(&c).mul(&b.conjugate_by(&c)));
        // (g^x)^y = g^{xy}
        prop_assert_eq!(a.conjugate_by(&b).conjugate_by(&c), a.conjugate_by(&b.mul(&c)));
    }

    /// Word evaluation is a homomorphism from the free group, and the
    /// canonical portrait erases word structure: equal elements given by
    /// different words (here `w` vs `w·u·u^{-1}`) are byte-identical.
    #[test]
    fn t1_wreath_homomorphism_and_canonical_form(s1 in any::<u64>(), s2 in any::<u64>(), l in 1usize..30) {
        let g = basilica(K);
        let (w1, w2) = (word(s1, l), word(s2, l));
        prop_assert_eq!(w1.mul(&w2).evaluate(&g), w1.evaluate(&g).mul(&w2.evaluate(&g)));
        prop_assert_eq!(w1.inverse().evaluate(&g), w1.evaluate(&g).inverse());
        prop_assert_eq!(w1.conjugate_by(&w2).evaluate(&g), w1.evaluate(&g).conjugate_by(&w2.evaluate(&g)));
        let padded = w1.mul(&w2).mul(&w2.inverse());
        prop_assert!(padded.len() > w1.len());
        prop_assert_eq!(padded.evaluate(&g).to_bytes(), w1.evaluate(&g).to_bytes());
        // the action on leaves agrees with composition
        let (p1, p2) = (w1.evaluate(&g), w2.evaluate(&g));
        let p12 = p1.mul(&p2);
        for u in (0..1usize << K).step_by(37) {
            prop_assert_eq!(p12.act(u, K), p1.act(p2.act(u, K), K));
        }
    }
}

#[test]
fn t1_truncation_is_a_homomorphism() {
    let g = basilica(K);
    let (a, b) = (word(1, 25).evaluate(&g), word(2, 25).evaluate(&g));
    for k in 1..K {
        assert_eq!(a.mul(&b).truncate(k), a.truncate(k).mul(&b.truncate(k)));
    }
}

// ---------------------------------------------------------------------------
// Test 2: zero-failure KEM correctness & implicit rejection
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn t2_kem_zero_failure(key_seed in any::<[u8; 32]>(), seed in any::<[u8; 32]>()) {
        let (pk, sk) = kem_scheme::keygen(&mut ChaCha20Rng::from_seed(key_seed));
        let (ct, ss) = kem_scheme::encapsulate(&pk, &seed);
        prop_assert_eq!(kem_scheme::recover_seed(&sk, &ct), seed);
        let ss2 = kem_scheme::decapsulate(&sk, &pk, &ct);
        prop_assert!(bool::from(ss.ct_eq(&ss2)));
        let parsed = Ciphertext::from_bytes(&ct.to_bytes(), pk.params()).unwrap();
        prop_assert_eq!(&parsed, &ct);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn t2_mutations_trigger_implicit_rejection(bit in any::<prop::sample::Index>()) {
        let (pk, sk) = kem_scheme::keygen(&mut ChaCha20Rng::seed_from_u64(7));
        let (ct, ss) = kem_scheme::encapsulate(&pk, &[9u8; 32]);
        let mut bytes = ct.to_bytes();
        let i = bit.index(bytes.len() * 8);
        bytes[i / 8] ^= 1 << (i % 8);
        match Ciphertext::from_bytes(&bytes, pk.params()) {
            None => {} // non-canonical encoding rejected at parse time
            Some(bad) => {
                prop_assert_ne!(&bad, &ct);
                let k = kem_scheme::decapsulate(&sk, &pk, &bad);
                prop_assert!(!bool::from(k.ct_eq(&ss)), "bit {} accepted", i);
            }
        }
    }
}

#[test]
fn t2_shared_element_is_nontrivial_commutator() {
    use fractal_pqc_testbed::trapdoor::bob_shared;
    let (pk, _sk) = kem_scheme::keygen(&mut ChaCha20Rng::seed_from_u64(1));
    let y = random_walk(
        &mut ChaCha20Rng::seed_from_u64(2),
        pk.params().b.len(),
        pk.params().walk_len,
    );
    let (_, s) = bob_shared(&pk, &y);
    assert!(!bool::from(s.ct_is_identity()));
}

// ---------------------------------------------------------------------------
// Test 3: Schreier graphs, expansion, cycle structure, length-based attack
// ---------------------------------------------------------------------------

/// Undirected Schreier graph on level `k` for the given generators.
fn schreier(gens: &[Portrait], k: usize) -> Vec<Vec<usize>> {
    let n = 1 << k;
    let mut adj = vec![Vec::new(); n];
    for g in gens {
        let g = g.truncate(k);
        for (u, nb) in adj.iter_mut().enumerate() {
            let v = g.act(u, k);
            nb.push(v);
        }
        let gi = g.inverse();
        for (u, nb) in adj.iter_mut().enumerate() {
            nb.push(gi.act(u, k));
        }
    }
    adj
}

fn bfs(adj: &[Vec<usize>], s: usize) -> Vec<usize> {
    let mut d = vec![usize::MAX; adj.len()];
    d[s] = 0;
    let mut q = VecDeque::from([s]);
    while let Some(u) = q.pop_front() {
        for &v in &adj[u] {
            if d[v] == usize::MAX {
                d[v] = d[u] + 1;
                q.push_back(v);
            }
        }
    }
    d
}

/// `1 − λ_2` of the simple random walk (power iteration on the lazy walk,
/// orthogonal to the constant vector).
fn spectral_gap(adj: &[Vec<usize>]) -> f64 {
    let n = adj.len();
    let deg = adj[0].len() as f64;
    let mut x: Vec<f64> = (0..n).map(|i| ((i * 7919 % 104729) as f64).sin()).collect();
    let mut lam = 0.0;
    for _ in 0..3000 {
        let mean = x.iter().sum::<f64>() / n as f64;
        x.iter_mut().for_each(|v| *v -= mean);
        let y: Vec<f64> = (0..n)
            .map(|u| 0.5 * x[u] + 0.5 * adj[u].iter().map(|&v| x[v]).sum::<f64>() / deg)
            .collect();
        let ny = y.iter().map(|v| v * v).sum::<f64>().sqrt();
        let nx = x.iter().map(|v| v * v).sum::<f64>().sqrt();
        lam = ny / nx;
        x = y.into_iter().map(|v| v / ny).collect();
    }
    2.0 * (1.0 - lam) // lazy-walk eigenvalue μ = (1+λ)/2  ⇒  1−λ = 2(1−μ)
}

#[test]
fn t3_schreier_graphs_are_transitive_fractal_non_expanders() {
    println!("| group | level k | vertices | orbits | diameter | spectral-gap estimate 1−λ₂ (3000 power its) |");
    println!("|---|---:|---:|---:|---:|---:|");
    for (name, aut, states) in [
        (
            "Grigorchuk",
            MealyAutomaton::grigorchuk(),
            vec![1usize, 2, 3, 4],
        ),
        ("Basilica", MealyAutomaton::basilica(), vec![1usize, 2]),
    ] {
        let mut prev_diam = 0;
        let mut gaps = Vec::new();
        for k in [2usize, 4, 6, 8, 10] {
            let gens: Vec<Portrait> = states
                .iter()
                .map(|&q| Portrait::from_automaton(&aut, q, k))
                .collect();
            let adj = schreier(&gens, k);
            let d0 = bfs(&adj, 0);
            assert!(
                d0.iter().all(|&d| d != usize::MAX),
                "{name}: level {k} not transitive"
            );
            let far = (0..adj.len()).max_by_key(|&u| d0[u]).unwrap();
            let diam = *bfs(&adj, far).iter().max().unwrap();
            if name == "Grigorchuk" {
                assert_eq!(diam, (1 << k) - 1, "Grigorchuk Schreier graph is a path");
            }
            assert!(diam > prev_diam);
            prev_diam = diam;
            let gap = if k <= 8 { spectral_gap(&adj) } else { f64::NAN };
            if k <= 8 {
                gaps.push(gap);
            }
            println!("| {name} | {k} | {} | 1 | {diam} | {gap:.5} |", adj.len());
        }
        // amenable group => Schreier graphs are NOT an expander family
        assert!(
            gaps.last().unwrap() < &(gaps[1] / 4.0),
            "{name}: gap did not decay: {gaps:?}"
        );
    }
}

#[test]
fn t3_no_cycle_collapse_for_secret_conjugators() {
    let params = PublicParams::default_params();
    let mut rng = ChaCha20Rng::seed_from_u64(99);
    let mut min_order = u32::MAX;
    for _ in 0..20 {
        let x = random_walk(&mut rng, params.a.len(), params.walk_len).evaluate(&params.a);
        min_order = min_order.min(x.log2_order());
    }
    println!(
        "min log2(order) of 20 secret conjugators at K = {}: {min_order}",
        params.depth
    );
    assert!(min_order >= 6, "short cycle: order 2^{min_order}");
}

/// Greedy length-based attack (Myasnikov–Ushakov style) on toy parameters:
/// repeatedly peel the generator whose conjugation minimizes total portrait
/// weight, succeeding if the public tuple returns to `B`.
fn length_attack(params: &PublicParams, conj: &[Portrait], max_steps: usize) -> bool {
    let target: Vec<Portrait> = (0..params.b.len())
        .map(|j| params.b.generator(j).clone())
        .collect();
    let mut cur = conj.to_vec();
    let mut last: Option<usize> = None;
    for _ in 0..max_steps {
        if cur == target {
            return true;
        }
        let mut best: Option<(u32, usize, Vec<Portrait>)> = None;
        for l in 0..2 * params.a.len() {
            if last == Some(l ^ 1) {
                continue;
            }
            let p = params.a.letter(l);
            let cand: Vec<Portrait> = cur.iter().map(|t| p.mul(t).mul(&p.inverse())).collect();
            if cand == target {
                return true;
            }
            let w: u32 = cand.iter().map(|c| c.weight()).sum();
            if best.as_ref().map_or(true, |b| w < b.0) {
                best = Some((w, l, cand));
            }
        }
        let (_, l, cand) = best.unwrap();
        last = Some(l);
        cur = cand;
    }
    cur == target
}

#[test]
fn t3_length_based_attack_baseline() {
    let params = PublicParams::derive(b"toy", 8, 3, 4, 0);
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    println!("| walk length L | trials | greedy length-attack success |");
    println!("|---:|---:|---:|");
    let mut rates = Vec::new();
    for l in [1usize, 2, 4, 8, 16, 32] {
        let trials = 40;
        let mut ok = 0;
        for _ in 0..trials {
            let x = random_walk(&mut rng, params.a.len(), l).evaluate(&params.a);
            let conj: Vec<Portrait> = (0..params.b.len())
                .map(|j| params.b.generator(j).conjugate_by(&x))
                .collect();
            if length_attack(&params, &conj, 2 * l + 2) {
                ok += 1;
            }
        }
        rates.push(ok);
        println!("| {l} | {trials} | {:.2} |", ok as f64 / trials as f64);
    }
    assert_eq!(
        rates[0], 40,
        "single-letter conjugators must always be found"
    );
}
