//! Simultaneous-conjugacy trapdoor over a self-similar group (Anshel–Anshel–
//! Goldfeld commutator exchange on depth-`K` tree portraits).
//!
//! Public: base group = Basilica `⟨a, b⟩`; two tuples `A = (A_1..A_m)`,
//! `B = (B_1..B_m)` of public elements (random words over `a, b`).
//! Alice's secret `X ∈ ⟨A⟩` is a non-backtracking random walk; her public key
//! is the portrait tuple `(X^{-1} B_j X)_j`. Bob's ephemeral `Y ∈ ⟨B⟩`
//! publishes `(Y^{-1} A_i Y)_i`. Both compute the commutator
//! `[X, Y] = X^{-1} Y^{-1} X Y` exactly in `Aut(T_K)`:
//! * Alice: `X^{-1} · w_X(Y^{-1} A Y)` where `w_X(·)` substitutes into `X`'s word;
//! * Bob:   `w_Y(X^{-1} B X)^{-1} · Y`.
//!
//! One-wayness rests on the (simultaneous) conjugacy search problem in the
//! truncated group — see `docs/04_GROUP_THEORETIC_KEM.md` for the caveats
//! (the depth-`K` quotient is a finite 2-group with a faithful `2^K`-dimensional
//! permutation representation).

use crate::automata_core::{GeneratorSet, GroupElement, MealyAutomaton, Portrait};
use crate::params::{
    AAG_GENS, AAG_GEN_LEN, AAG_WALK_LEN, DST_GRP_PARAMS, DST_GRP_PKHASH, TREE_DEPTH,
};
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use std::sync::Arc;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Public system parameters.
#[derive(Clone, Debug)]
pub struct PublicParams {
    /// Portrait depth `K`.
    pub depth: usize,
    /// Base generators `a, b` of the Basilica group.
    pub base: GeneratorSet,
    /// Alice's subgroup generators `A_i`.
    pub a: GeneratorSet,
    /// Bob's subgroup generators `B_j`.
    pub b: GeneratorSet,
    /// Secret / ephemeral walk length `L`.
    pub walk_len: usize,
}

/// Non-backtracking random walk of length `len` over `m` generators
/// (letters `0..2m`), never following a letter by its inverse. Constant time
/// in the sampled values.
pub fn random_walk<R: RngCore>(rng: &mut R, m: usize, len: usize) -> GroupElement {
    let mut word = Vec::with_capacity(len);
    let mut prev: u64 = u64::MAX;
    for i in 0..len {
        let letter = if i == 0 {
            rng.next_u64() % (2 * m as u64)
        } else {
            let forbidden = prev ^ 1;
            let idx = rng.next_u64() % (2 * m as u64 - 1);
            let ge = 1 - (idx.wrapping_sub(forbidden) >> 63); // idx >= forbidden
            idx + ge
        };
        word.push(letter as u16);
        prev = letter;
    }
    GroupElement::from_letters(word)
}

struct XofRng(sha3::Shake256Reader);

impl RngCore for XofRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.read(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        self.0.read(d);
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.read(d);
        Ok(())
    }
}

impl PublicParams {
    /// Derives parameters from a public seed (nothing-up-my-sleeve).
    pub fn derive(seed: &[u8], depth: usize, m: usize, gen_len: usize, walk_len: usize) -> Self {
        let base = GeneratorSet::from_automaton(&MealyAutomaton::basilica(), &[1, 2], depth);
        let mut h = Shake256::default();
        h.update(DST_GRP_PARAMS);
        h.update(&(depth as u64).to_le_bytes());
        h.update(seed);
        let mut rng = XofRng(h.finalize_xof());
        let gen = |rng: &mut XofRng| loop {
            let p = random_walk(rng, 2, gen_len).evaluate(&base);
            if !bool::from(p.ct_is_identity()) {
                break p;
            }
        };
        let a = (0..m).map(|_| gen(&mut rng)).collect();
        let b = (0..m).map(|_| gen(&mut rng)).collect();
        Self {
            depth,
            base,
            a: GeneratorSet::from_portraits(a),
            b: GeneratorSet::from_portraits(b),
            walk_len,
        }
    }

    /// Default parameters (`K = 12`, `m = 6`, generator length 10, `L = 48`).
    pub fn default_params() -> Arc<Self> {
        Arc::new(Self::derive(
            b"fractal-pqc-testbed/basilica-aag/v3",
            TREE_DEPTH,
            AAG_GENS,
            AAG_GEN_LEN,
            AAG_WALK_LEN,
        ))
    }

    /// Default parameters at a chosen tree depth `K` (research sweeps).
    pub fn default_at_depth(depth: usize) -> Arc<Self> {
        Arc::new(Self::derive(
            b"fractal-pqc-testbed/basilica-aag/v3",
            depth,
            AAG_GENS,
            AAG_GEN_LEN,
            AAG_WALK_LEN,
        ))
    }
}

/// Alice's secret conjugator `X ∈ ⟨A⟩` and implicit-rejection seed `z`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub(crate) x: GroupElement,
    pub(crate) x_inv: Portrait,
    pub(crate) z: [u8; 32],
}

/// Public key: canonical portraits of `(X^{-1} B_j X)_j`.
#[derive(Clone, Debug)]
pub struct PublicKey {
    pub(crate) params: Arc<PublicParams>,
    pub(crate) conj_b: GeneratorSet,
    pub(crate) hash: [u8; 32],
}

impl PublicKey {
    /// Public parameters.
    pub fn params(&self) -> &Arc<PublicParams> {
        &self.params
    }

    /// The conjugated tuple `X^{-1} B_j X`.
    pub fn conjugated(&self) -> Vec<Portrait> {
        (0..self.conj_b.len())
            .map(|j| self.conj_b.generator(j).clone())
            .collect()
    }

    /// Serialization: concatenated packed portraits.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.conjugated()
            .iter()
            .flat_map(|p| p.to_bytes())
            .collect()
    }

    /// `H(pk)`.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

/// Generates an AAG key pair.
pub fn keygen_core<R: RngCore + CryptoRng>(
    params: Arc<PublicParams>,
    rng: &mut R,
) -> (PublicKey, SecretKey) {
    let x = random_walk(rng, params.a.len(), params.walk_len);
    let xp = x.evaluate(&params.a);
    let conj: Vec<Portrait> = (0..params.b.len())
        .map(|j| params.b.generator(j).conjugate_by(&xp))
        .collect();
    let conj_b = GeneratorSet::from_portraits(conj);
    let mut z = [0u8; 32];
    rng.fill_bytes(&mut z);
    let mut pk = PublicKey {
        params,
        conj_b,
        hash: [0u8; 32],
    };
    let mut h = Shake256::default();
    h.update(DST_GRP_PKHASH);
    h.update(&pk.to_bytes());
    h.finalize_xof().read(&mut pk.hash);
    let sk = SecretKey {
        x,
        x_inv: xp.inverse(),
        z,
    };
    (pk, sk)
}

/// Bob's side for ephemeral `Y ∈ ⟨B⟩`: returns `((Y^{-1} A_i Y)_i, [X, Y])`.
pub fn bob_shared(pk: &PublicKey, y: &GroupElement) -> (Vec<Portrait>, Portrait) {
    let p = &pk.params;
    let yp = y.evaluate(&p.b);
    let conj_a = (0..p.a.len())
        .map(|i| p.a.generator(i).conjugate_by(&yp))
        .collect();
    let x_inv_y_x = y.evaluate(&pk.conj_b); // X^{-1} Y X
    (conj_a, x_inv_y_x.inverse().mul(&yp))
}

/// Alice's side: `[X, Y] = X^{-1} · w_X(Y^{-1} A Y)`.
pub fn alice_shared(sk: &SecretKey, conj_a: &GeneratorSet) -> Portrait {
    sk.x_inv.mul(&sk.x.evaluate(conj_a))
}

/// Checks whether `c` simultaneously conjugates `base` onto `target`
/// (`c^{-1} base_i c == target_i` for all `i`), in constant time.
pub fn is_simultaneous_conjugator(
    c: &Portrait,
    base: &GeneratorSet,
    target: &[Portrait],
) -> Choice {
    target
        .iter()
        .enumerate()
        .fold(Choice::from(1), |acc, (i, t)| {
            acc & base.generator(i).conjugate_by(c).ct_eq(t)
        })
}
