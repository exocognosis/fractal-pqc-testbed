//! Zero-failure deterministic KEM over the AAG commutator exchange, made
//! IND-CCA2-style with a Fujisaki–Okamoto transform (SHAKE256 coins, seed
//! masking, re-encapsulation check, implicit rejection).
//!
//! Correctness is exact: both parties compute the same element of the finite
//! group `Aut(T_K)`, so valid ciphertexts never fail to decapsulate.
//! **Security is unproven and suspect** — see `docs/04_GROUP_THEORETIC_KEM.md`.

use crate::automata_core::{GeneratorSet, Portrait};
use crate::kem::SharedSecret;
use crate::params::{DST_GRP_COINS, DST_GRP_CTHASH, DST_GRP_MASK, DST_GRP_REJECT, DST_GRP_SS};
use crate::trapdoor::{alice_shared, bob_shared, keygen_core, random_walk, PublicParams};
pub use crate::trapdoor::{PublicKey, SecretKey};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// KEM ciphertext: `(Y^{-1} A_i Y)_i` portraits and the masked seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    /// Conjugated public tuple.
    pub conj_a: Vec<Portrait>,
    /// `seed XOR SHAKE256(mask DST || [X,Y])`.
    pub masked_seed: [u8; 32],
}

impl Ciphertext {
    /// Canonical serialization.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self.conj_a.iter().flat_map(|p| p.to_bytes()).collect();
        out.extend_from_slice(&self.masked_seed);
        out
    }

    /// Parses a ciphertext for parameters `params`.
    pub fn from_bytes(b: &[u8], params: &PublicParams) -> Option<Self> {
        let k = params.depth;
        let plen = (1usize << k).div_ceil(8);
        let m = params.a.len();
        if b.len() != m * plen + 32 {
            return None;
        }
        let conj_a = (0..m)
            .map(|i| Portrait::from_bytes(&b[i * plen..(i + 1) * plen], k))
            .collect::<Option<Vec<_>>>()?;
        let mut masked_seed = [0u8; 32];
        masked_seed.copy_from_slice(&b[m * plen..]);
        Some(Self {
            conj_a,
            masked_seed,
        })
    }
}

fn shake32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Generates `(pk, sk)` under the default public parameters.
pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R) -> (PublicKey, SecretKey) {
    keygen_core(PublicParams::default_params(), rng)
}

/// Deterministic encapsulation of `seed` to `pk`.
pub fn encapsulate(pk: &PublicKey, seed: &[u8; 32]) -> (Ciphertext, SharedSecret) {
    let mut coins = shake32(&[DST_GRP_COINS, seed, pk.hash()]);
    let mut rng = ChaCha20Rng::from_seed(coins);
    coins.zeroize();
    let p = pk.params();
    let y = random_walk(&mut rng, p.b.len(), p.walk_len);
    let (conj_a, s) = bob_shared(pk, &y);
    let mut mask = shake32(&[DST_GRP_MASK, &s.to_bytes()]);
    let mut masked_seed = [0u8; 32];
    for i in 0..32 {
        masked_seed[i] = seed[i] ^ mask[i];
    }
    mask.zeroize();
    let ct = Ciphertext {
        conj_a,
        masked_seed,
    };
    let ss = shake32(&[
        DST_GRP_SS,
        seed,
        &shake32(&[DST_GRP_CTHASH, &ct.to_bytes()]),
    ]);
    (ct, SharedSecret(ss))
}

/// Randomized encapsulation (fresh 32-byte seed from `rng`).
pub fn encapsulate_random<R: RngCore + CryptoRng>(
    pk: &PublicKey,
    rng: &mut R,
) -> (Ciphertext, SharedSecret) {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let out = encapsulate(pk, &seed);
    seed.zeroize();
    out
}

/// Decapsulation with re-encapsulation check and implicit rejection
/// `SHAKE256(DST || z || ct)`. Never fails on valid ciphertexts.
pub fn decapsulate(sk: &SecretKey, pk: &PublicKey, ct: &Ciphertext) -> SharedSecret {
    let ct_bytes = ct.to_bytes();
    let s = alice_shared(sk, &GeneratorSet::from_portraits(ct.conj_a.clone()));
    let mut mask = shake32(&[DST_GRP_MASK, &s.to_bytes()]);
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = ct.masked_seed[i] ^ mask[i];
    }
    let (ct2, ss) = encapsulate(pk, &seed);
    let ok = ct_bytes.as_slice().ct_eq(ct2.to_bytes().as_slice());
    let rej = shake32(&[DST_GRP_REJECT, &sk.z, &ct_bytes]);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::conditional_select(&rej[i], &ss.0[i], ok);
    }
    seed.zeroize();
    mask.zeroize();
    SharedSecret(out)
}

/// Recovers the encapsulated seed (no validity check) — research/test use.
pub fn recover_seed(sk: &SecretKey, ct: &Ciphertext) -> [u8; 32] {
    let s = alice_shared(sk, &GeneratorSet::from_portraits(ct.conj_a.clone()));
    let mask = shake32(&[DST_GRP_MASK, &s.to_bytes()]);
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = ct.masked_seed[i] ^ mask[i];
    }
    seed
}
