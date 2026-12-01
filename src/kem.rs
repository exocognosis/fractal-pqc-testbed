//! **NEGATIVE CONTROL — CRYPTOGRAPHICALLY BROKEN.** Commuting chaotic
//! semigroup KEM from Chebyshev polynomials over `F_p`, `p = 2^61 - 1`,
//! wrapped in a Fujisaki–Okamoto transform with implicit rejection.
//!
//! `T_a(T_b(x)) = T_{ab}(x) = T_b(T_a(x))` gives a Diffie–Hellman-like
//! trapdoor, but `T_n(x) = (alpha^n + alpha^{-n})/2` with `alpha` in an
//! abelian group of order dividing `p - 1` or `p + 1 = 2^61`, so recovering
//! `n` is a DLP: Pohlig–Hellman breaks it classically and Shor breaks every
//! parameter size. It exists to exercise the KEM/FO plumbing and to
//! empirically demonstrate the abelian hidden-subgroup structure documented
//! in `docs/03_CRYPTANALYSIS_FRAMEWORK.md`.

use crate::params::*;
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

const P: u64 = CHEB_P;

#[inline]
fn reduce_small(r: u64) -> u64 {
    // r < 2^62: subtract P once if r >= P, branch-free.
    let d = r.wrapping_sub(P);
    let lt = 0u64.wrapping_sub(d >> 63); // all-ones iff r < P
    (r & lt) | (d & !lt)
}

/// Canonical reduction of an arbitrary `u64` into `[0, p)`.
#[inline]
pub fn reduce(x: u64) -> u64 {
    reduce_small(reduce_small((x & P) + (x >> 61)))
}

#[inline]
fn fmul(a: u64, b: u64) -> u64 {
    let t = (a as u128) * (b as u128);
    let r = ((t as u64) & P) + ((t >> 61) as u64);
    reduce_small(reduce_small((r & P) + (r >> 61)))
}

#[inline]
fn fadd(a: u64, b: u64) -> u64 {
    reduce_small(a + b)
}

#[inline]
fn fsub(a: u64, b: u64) -> u64 {
    reduce_small(a + P - b)
}

/// `T_n(x) mod p` by a constant-time Montgomery ladder over all 64 bits of `n`.
pub fn chebyshev(n: u64, x: u64) -> u64 {
    let x = reduce(x);
    let (mut r0, mut r1) = (1u64, x); // (T_k, T_{k+1}), k = 0
    for i in (0..64).rev() {
        let bit = Choice::from(((n >> i) & 1) as u8);
        u64::conditional_swap(&mut r0, &mut r1, bit);
        let sq = fmul(r0, r0);
        let pr = fmul(r0, r1);
        r1 = fsub(fadd(pr, pr), x);
        r0 = fsub(fadd(sq, sq), 1);
        u64::conditional_swap(&mut r0, &mut r1, bit);
    }
    r0
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut s = Shake256::default();
    for p in parts {
        s.update(p);
    }
    s.finalize_xof().read(out);
}

fn scalar_from(bytes: [u8; 8]) -> u64 {
    u64::from_le_bytes(bytes) | 2 // never 0 or 1
}

/// KEM public key `(x, y = T_a(x))`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    x: u64,
    y: u64,
}

impl PublicKey {
    /// `x || y`, little-endian.
    pub fn to_bytes(&self) -> [u8; KEM_PK_BYTES] {
        let mut b = [0u8; KEM_PK_BYTES];
        b[..8].copy_from_slice(&self.x.to_le_bytes());
        b[8..].copy_from_slice(&self.y.to_le_bytes());
        b
    }
    fn hash(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        shake(&[DST_KEM_PKHASH, &self.to_bytes()], &mut out);
        out
    }
}

/// KEM secret key (scalar `a`, implicit-rejection seed `z`, public key).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    a: u64,
    z: [u8; 32],
    #[zeroize(skip)]
    pk: PublicKey,
}

impl SecretKey {
    /// Matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }
}

/// KEM ciphertext `u || v` (40 bytes).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KemCiphertext(pub [u8; KEM_CT_BYTES]);

/// 32-byte shared secret, wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret(pub [u8; SS_BYTES]);

impl ConstantTimeEq for SharedSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

/// Generates a key pair.
pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R) -> (PublicKey, SecretKey) {
    let x = 2 + rng.next_u64() % (P - 3); // avoid the fixed points +-1, 0
    let mut ab = [0u8; 8];
    rng.fill_bytes(&mut ab);
    let a = scalar_from(ab);
    ab.zeroize();
    let mut z = [0u8; 32];
    rng.fill_bytes(&mut z);
    let pk = PublicKey {
        x,
        y: chebyshev(a, x),
    };
    let sk = SecretKey {
        a,
        z,
        pk: pk.clone(),
    };
    (pk, sk)
}

/// Deterministic CPA encryption of `m` (coins derived from `m`, FO style).
fn pke_encrypt(pk: &PublicKey, m: &[u8; 32]) -> [u8; KEM_CT_BYTES] {
    let mut coins = [0u8; 8];
    shake(&[DST_KEM_COINS, m, &pk.hash()], &mut coins);
    let r = scalar_from(coins);
    let u = chebyshev(r, pk.x);
    let w = chebyshev(r, pk.y);
    let mut mask = [0u8; 32];
    shake(&[DST_KEM_MASK, &w.to_le_bytes()], &mut mask);
    let mut ct = [0u8; KEM_CT_BYTES];
    ct[..8].copy_from_slice(&u.to_le_bytes());
    for i in 0..32 {
        ct[8 + i] = m[i] ^ mask[i];
    }
    mask.zeroize();
    ct
}

fn ct_hash(ct: &[u8; KEM_CT_BYTES]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake(&[DST_KEM_CTHASH, ct], &mut out);
    out
}

/// Encapsulates a fresh shared secret to `pk`.
pub fn encaps<R: RngCore + CryptoRng>(
    pk: &PublicKey,
    rng: &mut R,
) -> (KemCiphertext, SharedSecret) {
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m);
    let ct = pke_encrypt(pk, &m);
    let mut ss = [0u8; SS_BYTES];
    shake(&[DST_KEM_SS, &m, &ct_hash(&ct)], &mut ss);
    m.zeroize();
    (KemCiphertext(ct), SharedSecret(ss))
}

/// Decapsulates; never fails. A tampered ciphertext yields a pseudorandom
/// key derived from `z` (implicit rejection), selected in constant time.
pub fn decaps(sk: &SecretKey, ct: &KemCiphertext) -> SharedSecret {
    let mut ub = [0u8; 8];
    ub.copy_from_slice(&ct.0[..8]);
    let u = reduce(u64::from_le_bytes(ub));
    let w = chebyshev(sk.a, u);
    let mut mask = [0u8; 32];
    shake(&[DST_KEM_MASK, &w.to_le_bytes()], &mut mask);
    let mut m = [0u8; 32];
    for i in 0..32 {
        m[i] = ct.0[8 + i] ^ mask[i];
    }
    let ct2 = pke_encrypt(&sk.pk, &m);
    let ok = ct.0.ct_eq(&ct2); // byte-level: rejects non-canonical encodings
    let h = ct_hash(&ct.0);
    let mut k_ok = [0u8; 32];
    let mut k_rej = [0u8; 32];
    shake(&[DST_KEM_SS, &m, &h], &mut k_ok);
    shake(&[DST_KEM_REJECT, &sk.z, &h], &mut k_rej);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::conditional_select(&k_rej[i], &k_ok[i], ok);
    }
    m.zeroize();
    mask.zeroize();
    k_ok.zeroize();
    k_rej.zeroize();
    SharedSecret(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::ShakeRng;

    fn cheb_naive(n: u64, x: u64) -> u64 {
        let (mut a, mut b) = (1u64, reduce(x));
        for _ in 0..n {
            let c = fsub(fadd(fmul(reduce(x), b), fmul(reduce(x), b)), a);
            a = b;
            b = c;
        }
        a
    }

    #[test]
    fn ladder_matches_recurrence() {
        for n in 0..40 {
            assert_eq!(
                chebyshev(n, 123_456_789),
                cheb_naive(n, 123_456_789),
                "n={n}"
            );
        }
    }

    #[test]
    fn field_reduce_edges() {
        assert_eq!(reduce(P), 0);
        assert_eq!(reduce(u64::MAX), u64::MAX % P);
        assert_eq!(fmul(P - 1, P - 1), 1);
    }

    #[test]
    fn kem_roundtrip_and_implicit_rejection() {
        let mut rng = ShakeRng::from_seed(b"kem-test");
        let (pk, sk) = keygen(&mut rng);
        let (ct, ss) = encaps(&pk, &mut rng);
        assert!(bool::from(decaps(&sk, &ct).ct_eq(&ss)));
        for bit in 0..KEM_CT_BYTES * 8 {
            let mut bad = ct.clone();
            bad.0[bit / 8] ^= 1 << (bit % 8);
            assert!(!bool::from(decaps(&sk, &bad).ct_eq(&ss)), "bit {bit}");
        }
    }
}
