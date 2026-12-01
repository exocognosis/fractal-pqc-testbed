//! Deterministic SHAKE256-based RNG for reproducible tests, KATs and
//! statistical experiments. Production callers should use `rand_core::OsRng`.

use rand_core::{CryptoRng, RngCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake256, Shake256Reader};

/// SHAKE256 XOF stream seeded from an arbitrary byte string.
pub struct ShakeRng {
    reader: Shake256Reader,
}

impl ShakeRng {
    /// Seeds the stream with `seed` (domain-separated).
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(b"FPQC-v1/shake-rng");
        h.update(&(seed.len() as u64).to_le_bytes());
        h.update(seed);
        Self {
            reader: h.finalize_xof(),
        }
    }
}

impl RngCore for ShakeRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.reader.read(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.reader.read(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.reader.read(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.reader.read(dest);
        Ok(())
    }
}

impl CryptoRng for ShakeRng {}
