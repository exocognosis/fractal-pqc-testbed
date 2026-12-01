//! Cryptanalysis suite for the self-similar group KEM (`src/automata_core.rs`,
//! `src/trapdoor.rs`, `src/kem_scheme.rs`).
//!
//! Four tracks, each a falsification experiment against an open question from
//! `docs/04_GROUP_THEORETIC_KEM.md` §5:
//! * [`lba_solver`] — length-based attacks on the simultaneous conjugacy
//!   search problem (SCSP): beam search and simulated annealing over three
//!   surrogate cost metrics.
//! * [`portrait_lifting`] — recursive wreath-recursion conjugacy on canonical
//!   depth-`K` portraits, and the branching it costs.
//! * [`quotient_audit`] — shallow finite-quotient / abelianization leakage of
//!   the shared commutator.
//! * [`parameter_sweep`] — key/ciphertext bytes, timings and the attack cost,
//!   synthesized into a concrete-security report.
//!
//! Every experiment is deterministic: all randomness comes from a seeded
//! `ChaCha20Rng`. The suite reports empirical numbers, not heuristic claims,
//! and its headline finding is a **negative** one (see `docs/05`).

pub mod lba_solver;
pub mod parameter_sweep;
pub mod portrait_lifting;
pub mod quotient_audit;

use crate::automata_core::{GeneratorSet, GroupElement, Portrait};
use crate::trapdoor::{random_walk, PublicParams};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use std::sync::Arc;

/// A fully-known SCSP instance for white-box cryptanalysis: public generator
/// tuples `A`, `B`, the secret conjugator `X ∈ ⟨A⟩`, and the public key
/// `(X⁻¹ B_j X)_j`. The attacker is given everything except `x_word`/`x`.
pub struct ScspInstance {
    /// Public parameters (tree depth, base group, `A`, `B`, walk length).
    pub params: Arc<PublicParams>,
    /// Secret conjugator as a word over `A` (the quantity to recover).
    pub x_word: GroupElement,
    /// Portrait of the secret conjugator.
    pub x: Portrait,
    /// Public key tuple `(X⁻¹ B_j X)_j`.
    pub pk: Vec<Portrait>,
}

impl ScspInstance {
    /// Samples an instance with conjugator walk length `walk_len` from `rng`.
    pub fn sample(params: Arc<PublicParams>, walk_len: usize, rng: &mut impl RngCore) -> Self {
        let x_word = random_walk(rng, params.a.len(), walk_len);
        let x = x_word.evaluate(&params.a);
        let pk = (0..params.b.len())
            .map(|j| params.b.generator(j).conjugate_by(&x))
            .collect();
        Self {
            params,
            x_word,
            x,
            pk,
        }
    }

    /// The public target tuple the attacker tries to reach, `B`.
    pub fn target(&self) -> Vec<Portrait> {
        (0..self.params.b.len())
            .map(|j| self.params.b.generator(j).clone())
            .collect()
    }

    /// `A` as a generator set (the subgroup the conjugator lives in).
    pub fn a(&self) -> &GeneratorSet {
        &self.params.a
    }
}

/// A deterministic RNG seeded from a label and a counter.
pub fn seeded_rng(label: &str, counter: u64) -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    let lb = label.as_bytes();
    let n = lb.len().min(24);
    seed[..n].copy_from_slice(&lb[..n]);
    seed[24..].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Rng::from_seed(seed)
}
