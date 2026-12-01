//! Self-similar groups via Mealy automata and wreath recursion on the binary
//! rooted tree `T = {0,1}^*` (`d = 2`).
//!
//! An automorphism is written in wreath-recursion form
//! `g = (g_0, g_1) σ`, `g(x w) = σ(x) g_x(w)`, with `σ ∈ S_2 = {id, swap}`.
//! Truncated to depth `K` it is determined by its **portrait**: one bit per
//! vertex of levels `0..K-1` (heap indexing: root `1`, children `2v`, `2v+1`
//! for input letters `0`, `1`). The portrait is a canonical normal form for
//! the image of `g` in `Aut(T_K)`, so equal elements give byte-identical
//! portraits regardless of the word that produced them.
//!
//! **Constant time.** Multiplication and inversion are sequences of
//! conditional subtree swaps at public positions with secret conditions,
//! implemented with branch-free masks; word evaluation selects each letter's
//! portrait with `subtle` conditional assignment over all generators. Secret
//! words are never reduced or branched on.
//!
//! **Convention.** `a.mul(b) = a ∘ b` (apply `b` first); words are evaluated
//! left to right with the same product, so [`GroupElement::evaluate`] is a
//! homomorphism from the free group onto the depth-`K` quotient.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A finite-state Mealy automaton over the binary alphabet. State `q` has
/// sections `(s_0, s_1)` and root permutation `swap`.
#[derive(Clone, Debug)]
pub struct MealyAutomaton {
    /// `(section_0, section_1, swap)` per state.
    pub states: Vec<(usize, usize, bool)>,
    /// State names (diagnostics).
    pub names: Vec<&'static str>,
}

impl MealyAutomaton {
    /// Grigorchuk's first group: `a = (1,1)σ, b = (a,c), c = (a,d), d = (1,b)`.
    /// Infinite, finitely generated, 2-torsion, intermediate growth; not
    /// linear over any field (f.g. linear torsion groups are finite).
    pub fn grigorchuk() -> Self {
        Self {
            states: vec![
                (0, 0, false), // 1
                (0, 0, true),  // a
                (1, 3, false), // b = (a, c)
                (1, 4, false), // c = (a, d)
                (0, 2, false), // d = (1, b)
            ],
            names: vec!["1", "a", "b", "c", "d"],
        }
    }

    /// Basilica group `IMG(z^2 − 1)`: `a = (1, b)`, `b = (1, a)σ`.
    /// Torsion-free, weakly branch, exponential growth, amenable.
    pub fn basilica() -> Self {
        Self {
            states: vec![
                (0, 0, false), // 1
                (0, 2, false), // a = (1, b)
                (0, 1, true),  // b = (1, a) σ
            ],
            names: vec!["1", "a", "b"],
        }
    }
}

/// Depth-`K` portrait of a tree automorphism (canonical form).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Portrait {
    depth: usize,
    /// `bits[v] ∈ {0,1}` for heap vertex `v ∈ [1, 2^K)`; `bits[0] = 0`.
    bits: Vec<u8>,
}

impl core::fmt::Debug for Portrait {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Portrait(K = {}, <redacted>)", self.depth)
    }
}

#[inline]
fn cswap(a: &mut u8, b: &mut u8, mask: u8) {
    let t = (*a ^ *b) & mask;
    *a ^= t;
    *b ^= t;
}

/// Swaps the two child subtrees of vertex `v` (levels `> level(v)` up to
/// `K-1`) in `arr` iff `cond == 1`. Positions are public; `cond` is masked.
fn swap_children(arr: &mut [u8], depth: usize, v: usize, cond: u8) {
    let mask = 0u8.wrapping_sub(cond & 1);
    let j = usize::BITS as usize - 1 - v.leading_zeros() as usize; // level of v
    for l in j + 1..depth {
        let s = 1usize << (l - j - 1);
        let (s0, s1) = ((2 * v) << (l - j - 1), (2 * v + 1) << (l - j - 1));
        let (lo, hi) = arr.split_at_mut(s1);
        for (a, b) in lo[s0..s0 + s].iter_mut().zip(hi[..s].iter_mut()) {
            cswap(a, b, mask);
        }
    }
}

impl Portrait {
    /// The identity automorphism at depth `K`.
    pub fn identity(depth: usize) -> Self {
        assert!(depth <= 20, "depth must be <= 20");
        Self {
            depth,
            bits: vec![0u8; 1 << depth],
        }
    }

    /// Truncation depth `K`.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Portrait of automaton state `q` (public data).
    pub fn from_automaton(aut: &MealyAutomaton, q: usize, depth: usize) -> Self {
        let mut p = Self::identity(depth);
        let mut state = vec![0usize; 1 << depth];
        state[1] = q;
        for v in 1..(1usize << depth) {
            let (s0, s1, sw) = aut.states[state[v]];
            p.bits[v] = sw as u8;
            if 2 * v < (1 << depth) {
                state[2 * v] = s0;
                state[2 * v + 1] = s1;
            }
        }
        p
    }

    /// Composition `self ∘ other` (constant time).
    pub fn mul(&self, other: &Self) -> Self {
        assert_eq!(self.depth, other.depth, "depth mismatch");
        let k = self.depth;
        if k == 0 {
            return self.clone();
        }
        let mut f = self.bits.clone();
        for (v, &c) in other
            .bits
            .iter()
            .enumerate()
            .take(1usize << (k - 1))
            .skip(1)
        {
            swap_children(&mut f, k, v, c);
        }
        for (fv, gv) in f.iter_mut().zip(other.bits.iter()) {
            *fv ^= gv;
        }
        Self { depth: k, bits: f }
    }

    /// Group inverse (constant time): `(g_0, g_1)σ ↦ (g_{σ0}^{-1}, g_{σ1}^{-1})σ`.
    pub fn inverse(&self) -> Self {
        let k = self.depth;
        if k == 0 {
            return self.clone();
        }
        let mut q = self.bits.clone();
        for v in 1..(1usize << (k - 1)) {
            let c = q[v];
            swap_children(&mut q, k, v, c);
        }
        Self { depth: k, bits: q }
    }

    /// Conjugation `x^{-1} · self · x`.
    pub fn conjugate_by(&self, x: &Self) -> Self {
        x.inverse().mul(self).mul(x)
    }

    /// Constant-time selection: `self = other` iff `choice`.
    pub fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        for (a, b) in self.bits.iter_mut().zip(other.bits.iter()) {
            a.conditional_assign(b, choice);
        }
    }

    /// Whether this is the identity (constant time).
    pub fn ct_is_identity(&self) -> Choice {
        self.ct_eq(&Self::identity(self.depth))
    }

    /// Image of leaf/vertex `u` at level `k ≤ K` (word `x_1..x_k`, `x_1` most
    /// significant). **Not constant time** — public diagnostics only.
    pub fn act(&self, u: usize, k: usize) -> usize {
        let (mut v, mut y) = (1usize, 0usize);
        for l in 0..k {
            let x = (u >> (k - 1 - l)) & 1;
            y = (y << 1) | (x ^ self.bits[v] as usize);
            v = 2 * v + x;
        }
        y
    }

    /// Number of active vertices (portrait Hamming weight) — a public
    /// "length" proxy used by the length-based attack baseline.
    pub fn weight(&self) -> u32 {
        self.bits.iter().map(|&b| b as u32).sum()
    }

    /// Restriction to the first `k` levels (`Aut(T_K) → Aut(T_k)`).
    pub fn truncate(&self, k: usize) -> Self {
        let mut p = Self::identity(k);
        p.bits.copy_from_slice(&self.bits[..1 << k]);
        p
    }

    /// Root permutation bit (`true` = children swapped).
    pub fn root_bit(&self) -> u8 {
        self.bits[1]
    }

    /// The section `g|_c` at input child `c ∈ {0,1}`: the depth-`(K−1)`
    /// automorphism acting on the subtree below the root's child `c`, so that
    /// `g = (g|_0, g|_1)·σ` is the wreath decomposition.
    pub fn section(&self, c: usize) -> Portrait {
        debug_assert!(self.depth >= 1);
        let k = self.depth - 1;
        let mut s = Self::identity(k);
        // Heap subtree rooted at vertex (2+c), copied level by level.
        let mut src = 2 + c; // level 1 root of the subtree
        let mut dst = 1; // level 0 of the section
        for _ in 0..k {
            let w = dst; // number of vertices at this level
            s.bits[dst..dst + w].copy_from_slice(&self.bits[src..src + w]);
            src *= 2;
            dst *= 2;
        }
        s
    }

    /// Reassembles `g = (s0, s1)·root` from its root bit and sections.
    pub fn join(root: u8, s0: &Portrait, s1: &Portrait) -> Portrait {
        assert_eq!(s0.depth, s1.depth, "section depth mismatch");
        let mut p = Self::identity(s0.depth + 1);
        p.bits[1] = root & 1;
        for (c, s) in [s0, s1].into_iter().enumerate() {
            let mut src = 1;
            let mut dst = 2 + c;
            for _ in 0..s0.depth {
                let w = src;
                p.bits[dst..dst + w].copy_from_slice(&s.bits[src..src + w]);
                src *= 2;
                dst *= 2;
            }
        }
        p
    }

    /// Packed little-endian bit serialization (`2^K / 8` bytes, `K ≥ 3`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; (1usize << self.depth).div_ceil(8)];
        for (i, &b) in self.bits.iter().enumerate() {
            out[i / 8] |= b << (i % 8);
        }
        out
    }

    /// Inverse of [`Portrait::to_bytes`]; rejects non-canonical encodings
    /// (bit 0, which has no vertex, must be zero).
    pub fn from_bytes(b: &[u8], depth: usize) -> Option<Self> {
        let mut p = Self::identity(depth);
        if b.len() != p.bits.len().div_ceil(8) || b[0] & 1 != 0 {
            return None;
        }
        for (i, bit) in p.bits.iter_mut().enumerate().skip(1) {
            *bit = (b[i / 8] >> (i % 8)) & 1;
        }
        Some(p)
    }

    /// Smallest `j` with `self^{2^j} = 1` (every element of `Aut(T_K)` has
    /// 2-power order). Public diagnostics; not constant time.
    pub fn log2_order(&self) -> u32 {
        let mut p = self.clone();
        let mut j = 0;
        while !bool::from(p.ct_is_identity()) {
            p = p.mul(&p);
            j += 1;
        }
        j
    }
}

impl ConstantTimeEq for Portrait {
    fn ct_eq(&self, other: &Self) -> Choice {
        if self.depth != other.depth {
            return Choice::from(0);
        }
        self.bits.as_slice().ct_eq(other.bits.as_slice())
    }
}

/// A finite generating tuple with precomputed portraits of every generator
/// and its inverse. Letter `2i` is generator `i`, letter `2i+1` its inverse.
#[derive(Clone, Debug)]
pub struct GeneratorSet {
    depth: usize,
    letters: Vec<Portrait>,
}

impl GeneratorSet {
    /// From explicit generator portraits (inverses computed).
    pub fn from_portraits(gens: Vec<Portrait>) -> Self {
        let depth = gens.first().map(|g| g.depth).expect("non-empty");
        let letters = gens
            .into_iter()
            .flat_map(|g| {
                let gi = g.inverse();
                [g, gi]
            })
            .collect();
        Self { depth, letters }
    }

    /// From automaton states `qs`.
    pub fn from_automaton(aut: &MealyAutomaton, qs: &[usize], depth: usize) -> Self {
        Self::from_portraits(
            qs.iter()
                .map(|&q| Portrait::from_automaton(aut, q, depth))
                .collect(),
        )
    }

    /// Number of generators `m` (letters = `2m`).
    pub fn len(&self) -> usize {
        self.letters.len() / 2
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.letters.is_empty()
    }

    /// Portrait depth `K`.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Portrait of generator `i`.
    pub fn generator(&self, i: usize) -> &Portrait {
        &self.letters[2 * i]
    }

    /// Portrait of letter `l`.
    pub fn letter(&self, l: usize) -> &Portrait {
        &self.letters[l]
    }
}

/// Symbolic group element: a word over a [`GeneratorSet`] (letter `2i` =
/// `g_i`, `2i+1` = `g_i^{-1}`). Secret words are wiped on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GroupElement {
    word: Vec<u16>,
}

impl core::fmt::Debug for GroupElement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "GroupElement(len = {}, <redacted>)", self.word.len())
    }
}

impl GroupElement {
    /// The empty word.
    pub fn identity() -> Self {
        Self { word: Vec::new() }
    }

    /// From raw letters.
    pub fn from_letters(word: Vec<u16>) -> Self {
        Self { word }
    }

    /// Single generator `g_i` or its inverse.
    pub fn generator(i: usize, inverse: bool) -> Self {
        Self {
            word: vec![(2 * i + inverse as usize) as u16],
        }
    }

    /// Letters of the word.
    pub fn letters(&self) -> &[u16] {
        &self.word
    }

    /// Word length.
    pub fn len(&self) -> usize {
        self.word.len()
    }

    /// Whether the word is empty.
    pub fn is_empty(&self) -> bool {
        self.word.is_empty()
    }

    /// Symbolic product (concatenation).
    pub fn mul(&self, o: &Self) -> Self {
        let mut word = self.word.clone();
        word.extend_from_slice(&o.word);
        Self { word }
    }

    /// Symbolic inverse (reverse and invert letters).
    pub fn inverse(&self) -> Self {
        Self {
            word: self.word.iter().rev().map(|l| l ^ 1).collect(),
        }
    }

    /// Symbolic conjugation `x^{-1} · self · x`.
    pub fn conjugate_by(&self, x: &Self) -> Self {
        x.inverse().mul(self).mul(x)
    }

    /// Exact truncated evaluation `w ↦ Portrait` (product left to right).
    /// Each letter's portrait is selected in constant time from all `2m`
    /// candidates, so timing depends only on the word length.
    pub fn evaluate(&self, gens: &GeneratorSet) -> Portrait {
        let mut acc = Portrait::identity(gens.depth);
        let mut sel = Portrait::identity(gens.depth);
        for &l in &self.word {
            for (idx, cand) in gens.letters.iter().enumerate() {
                sel.conditional_assign(cand, (idx as u16).ct_eq(&l));
            }
            acc = acc.mul(&sel);
        }
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grigorchuk_relations_hold() {
        let g = MealyAutomaton::grigorchuk();
        let k = 10;
        let p = |q| Portrait::from_automaton(&g, q, k);
        let (a, b, c, d) = (p(1), p(2), p(3), p(4));
        let id = Portrait::identity(k);
        for x in [&a, &b, &c, &d] {
            assert_eq!(x.mul(x), id);
        }
        assert_eq!(b.mul(&c).mul(&d), id);
        assert_eq!(a.mul(&d).log2_order(), 2); // (ad)^4 = 1
        assert_eq!(a.mul(&c).log2_order(), 3); // (ac)^8 = 1
        assert_eq!(a.mul(&b).log2_order(), 4); // (ab)^16 = 1
    }

    #[test]
    fn action_matches_composition() {
        let bas = MealyAutomaton::basilica();
        let k = 8;
        let a = Portrait::from_automaton(&bas, 1, k);
        let b = Portrait::from_automaton(&bas, 2, k);
        let ab = a.mul(&b);
        for u in 0..(1 << k) {
            assert_eq!(ab.act(u, k), a.act(b.act(u, k), k));
            assert_eq!(a.inverse().act(a.act(u, k), k), u);
        }
        assert_ne!(a.mul(&b), b.mul(&a)); // non-abelian
    }

    #[test]
    fn bytes_roundtrip() {
        let bas = MealyAutomaton::basilica();
        let b = Portrait::from_automaton(&bas, 2, 9);
        assert_eq!(Portrait::from_bytes(&b.to_bytes(), 9).unwrap(), b);
    }

    #[test]
    fn section_join_roundtrip_and_wreath_formula() {
        let g = MealyAutomaton::grigorchuk();
        let k = 9;
        let a = Portrait::from_automaton(&g, 1, k);
        let b = Portrait::from_automaton(&g, 2, k);
        let p = a.mul(&b).mul(&a.inverse());
        // g = (g|0, g|1) σ, reassembled exactly.
        assert_eq!(
            Portrait::join(p.root_bit(), &p.section(0), &p.section(1)),
            p
        );
        // Composition via sections: (p∘q)|c = p|{q.root(c)} ∘ q|c, root = p.root ⊕ q.root.
        let q = b.mul(&a);
        let pq = p.mul(&q);
        let qr = q.root_bit() as usize;
        let s0 = p.section(qr).mul(&q.section(0));
        let s1 = p.section(1 - qr).mul(&q.section(1));
        assert_eq!(Portrait::join(p.root_bit() ^ q.root_bit(), &s0, &s1), pq);
    }
}
