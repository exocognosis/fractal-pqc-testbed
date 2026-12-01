//! SHAKE256 keyed trajectory commitment chain.
//!
//! `h_0 = SHAKE(DST_INIT || k_m || R)`,
//! `h_{t+1} = SHAKE(DST_STEP || k_m || h_t || t || S_t)` for `t = 0..=R`,
//! `tag = SHAKE(DST_FINAL || k_m || h_{R+1} || body)`.
//! Because every link is keyed by `k_m`, the tag reveals nothing about the
//! intermediate basin coordinates `S_1 .. S_{R-1}` beyond what a PRF would.

use crate::domain::StateVector;
use crate::params::{DST_CHAIN_FINAL, DST_CHAIN_INIT, DST_CHAIN_STEP, TAG_BYTES};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Running keyed commitment over a trajectory.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TrajectoryChain {
    mac_key: [u8; 32],
    h: [u8; 32],
}

fn shake32(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Shake256::default();
    for p in parts {
        s.update(p);
    }
    let mut out = [0u8; 32];
    s.finalize_xof().read(&mut out);
    out
}

impl TrajectoryChain {
    /// Starts a chain for an `rounds`-round trajectory.
    pub fn new(mac_key: &[u8; 32], rounds: usize) -> Self {
        let h = shake32(&[DST_CHAIN_INIT, mac_key, &(rounds as u64).to_le_bytes()]);
        Self {
            mac_key: *mac_key,
            h,
        }
    }

    /// Absorbs state `S_t`.
    pub fn absorb<const D: usize>(&mut self, t: usize, state: &StateVector<D>) {
        let mut s = Shake256::default();
        s.update(DST_CHAIN_STEP);
        s.update(&self.mac_key);
        s.update(&self.h);
        s.update(&(t as u64).to_le_bytes());
        for w in state.words() {
            s.update(&w.to_le_bytes());
        }
        s.finalize_xof().read(&mut self.h);
    }

    /// Binds the public ciphertext body and outputs the tag.
    pub fn finalize(self, body: &[u8]) -> [u8; TAG_BYTES] {
        shake32(&[DST_CHAIN_FINAL, &self.mac_key, &self.h, body])
    }
}

/// Constant-time tag comparison.
pub fn verify_tag(a: &[u8; TAG_BYTES], b: &[u8; TAG_BYTES]) -> Choice {
    a.ct_eq(b)
}
