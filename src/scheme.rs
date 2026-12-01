//! High-level APIs: symmetric authenticated encryption over the keyed chaotic
//! permutation (the "symmetric baseline"), and a hybrid KEM-DEM `seal`/`open`
//! that uses the (broken, negative-control) commuting-map KEM in `kem`.

use crate::bakers_map::{invert, permute, round_forward, KeySchedule};
use crate::domain::{Gf16, StateVector};
use crate::hash_chain::{verify_tag, TrajectoryChain};
use crate::kem::{self, KemCiphertext, PublicKey, SecretKey};
use crate::params::*;
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Decryption / verification failure (deliberately uninformative).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error;

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ciphertext verification failed")
    }
}

impl std::error::Error for Error {}

/// 256-bit symmetric master key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey(pub [u8; KEY_BYTES]);

impl SymmetricKey {
    /// Samples a fresh key.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut k = [0u8; KEY_BYTES];
        rng.fill_bytes(&mut k);
        Self(k)
    }
}

/// Symmetric ciphertext: final basin coordinate `S_R` plus commitment tag.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ciphertext {
    /// `S_R` serialized (64 bytes).
    pub body: [u8; STATE_BYTES],
    /// Trajectory commitment tag (32 bytes).
    pub tag: [u8; TAG_BYTES],
}

impl Ciphertext {
    /// `body || tag`.
    pub fn to_bytes(&self) -> [u8; CT_BYTES] {
        let mut b = [0u8; CT_BYTES];
        b[..STATE_BYTES].copy_from_slice(&self.body);
        b[STATE_BYTES..].copy_from_slice(&self.tag);
        b
    }
    /// Parses `body || tag`.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != CT_BYTES {
            return None;
        }
        let mut body = [0u8; STATE_BYTES];
        let mut tag = [0u8; TAG_BYTES];
        body.copy_from_slice(&b[..STATE_BYTES]);
        tag.copy_from_slice(&b[STATE_BYTES..]);
        Some(Self { body, tag })
    }
}

fn derive(dst: &[u8], key: &[u8; KEY_BYTES]) -> [u8; 32] {
    let mut s = Shake256::default();
    s.update(dst);
    s.update(key);
    let mut out = [0u8; 32];
    s.finalize_xof().read(&mut out);
    out
}

/// Keyed chaotic cipher instance (expanded schedule + MAC key).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Cipher {
    schedule: KeySchedule<D>,
    mac_key: [u8; 32],
}

/// Algebraic mapper: byte `b` -> two `F_{2^4}` coordinates `(b & 0xF, b >> 4)`
/// (low nibble first). A bijection `{0,1}^8 -> F_{2^4}^2`.
pub fn bytes_to_field_elements(bytes: &[u8]) -> Vec<Gf16> {
    bytes
        .iter()
        .flat_map(|b| [b & 0xF, b >> 4])
        .map(|n| Gf16::new(n).expect("nibble < 16"))
        .collect()
}

/// Inverse of [`bytes_to_field_elements`] (length must be even).
pub fn field_elements_to_bytes(e: &[Gf16]) -> Vec<u8> {
    e.chunks_exact(2)
        .map(|p| p[0].value() | (p[1].value() << 4))
        .collect()
}

/// Injective trapdoor encoding of `msg || nonce` as the initial coordinate
/// `S_0 in F_{2^4}^{128}`: message -> elements `0..64`, nonce -> `64..128`.
/// Every subsequent round is a bijection of this field vector space.
fn encode(msg: &[u8; MSG_BYTES], nonce: &[u8; NONCE_BYTES]) -> StateVector<D> {
    let mut e = bytes_to_field_elements(msg);
    e.extend(bytes_to_field_elements(nonce));
    let s = StateVector::from_field_elements(&e).expect("fixed length");
    e.zeroize();
    s
}

impl Cipher {
    /// Expands `key` for the default `R = ROUNDS`.
    pub fn new(key: &SymmetricKey) -> Self {
        Self::with_rounds(key, ROUNDS)
    }

    /// Expands `key` for an arbitrary round count (research use).
    pub fn with_rounds(key: &SymmetricKey, rounds: usize) -> Self {
        let mut pk = derive(DST_DERIVE_PERM, &key.0);
        let schedule = KeySchedule::new(&pk, rounds);
        pk.zeroize();
        Self {
            schedule,
            mac_key: derive(DST_DERIVE_MAC, &key.0),
        }
    }

    /// Runs the committed forward trajectory from `s0`, returning `S_R`
    /// and the tag.
    fn forward(&self, mut s: StateVector<D>) -> Ciphertext {
        let r = self.schedule.rounds();
        let mut chain = TrajectoryChain::new(&self.mac_key, r);
        chain.absorb(0, &s);
        for t in 0..r {
            round_forward(&self.schedule, t, &mut s);
            chain.absorb(t + 1, &s);
        }
        let mut body = [0u8; STATE_BYTES];
        s.write_bytes(&mut body);
        let tag = chain.finalize(&body);
        Ciphertext { body, tag }
    }

    /// Encrypts one 32-byte block with an explicit nonce (must be unique
    /// per key; reuse reveals plaintext equality).
    pub fn encrypt_with_nonce(
        &self,
        msg: &[u8; MSG_BYTES],
        nonce: &[u8; NONCE_BYTES],
    ) -> Ciphertext {
        self.forward(encode(msg, nonce))
    }

    /// Encrypts one 32-byte block with a fresh random nonce.
    pub fn encrypt<R: RngCore + CryptoRng>(
        &self,
        msg: &[u8; MSG_BYTES],
        rng: &mut R,
    ) -> Ciphertext {
        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_bytes(&mut nonce);
        self.encrypt_with_nonce(msg, &nonce)
    }

    /// Trapdoor reverse iteration + recomputed commitment, compared in
    /// constant time. Work is identical for valid and invalid inputs.
    pub fn decrypt(&self, ct: &Ciphertext) -> Result<Zeroizing<[u8; MSG_BYTES]>, Error> {
        let mut s = StateVector::<D>::from_bytes(&ct.body).expect("fixed length");
        invert(&self.schedule, &mut s);
        let mut elems = s.to_field_elements();
        let recomputed = self.forward(s);
        let ok = verify_tag(&recomputed.tag, &ct.tag);
        let mut msg = Zeroizing::new([0u8; MSG_BYTES]);
        let mut bytes = field_elements_to_bytes(&elems[..2 * MSG_BYTES]);
        msg.copy_from_slice(&bytes);
        bytes.zeroize();
        elems.zeroize();
        if bool::from(ok) {
            Ok(msg)
        } else {
            Err(Error)
        }
    }

    /// Raw keyed permutation `F_K^R` (no commitment) — research use.
    pub fn permute_raw(&self, s: &mut StateVector<D>) {
        permute(&self.schedule, s);
    }

    /// Raw inverse `F_K^{-R}` — research use.
    pub fn invert_raw(&self, s: &mut StateVector<D>) {
        invert(&self.schedule, s);
    }
}

/// Hybrid KEM-DEM ciphertext.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SealedBox {
    /// KEM encapsulation.
    pub kem_ct: KemCiphertext,
    /// Chaotic DEM ciphertext.
    pub dem_ct: Ciphertext,
}

/// Public-key encryption of one block: `Encaps` then chaotic DEM.
pub fn seal<R: RngCore + CryptoRng>(
    pk: &PublicKey,
    msg: &[u8; MSG_BYTES],
    rng: &mut R,
) -> SealedBox {
    let (kem_ct, ss) = kem::encaps(pk, rng);
    let cipher = Cipher::new(&SymmetricKey(ss.0));
    SealedBox {
        kem_ct,
        dem_ct: cipher.encrypt(msg, rng),
    }
}

/// `Decaps` then DEM decrypt; any tampering surfaces as [`Error`].
pub fn open(sk: &SecretKey, sealed: &SealedBox) -> Result<Zeroizing<[u8; MSG_BYTES]>, Error> {
    let ss = kem::decaps(sk, &sealed.kem_ct);
    Cipher::new(&SymmetricKey(ss.0)).decrypt(&sealed.dem_ct)
}
