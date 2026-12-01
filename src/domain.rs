//! Exact discrete coordinate state space `(Z_{2^64})^D`.

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A point of the discrete phase space `(Z_{2^64})^D`. Secret-bearing:
/// wiped on drop, compared in constant time, `Debug` is redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StateVector<const D: usize> {
    words: [u64; D],
}

impl<const D: usize> StateVector<D> {
    /// Builds a state from raw words.
    pub fn new(words: [u64; D]) -> Self {
        Self { words }
    }

    /// The all-zero state.
    pub fn zero() -> Self {
        Self { words: [0u64; D] }
    }

    /// Borrow the coordinates.
    pub fn words(&self) -> &[u64; D] {
        &self.words
    }

    /// Mutably borrow the coordinates.
    pub fn words_mut(&mut self) -> &mut [u64; D] {
        &mut self.words
    }

    /// Decodes `8*D` little-endian bytes; `None` on length mismatch.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 8 * D {
            return None;
        }
        let mut words = [0u64; D];
        for (w, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            *w = u64::from_le_bytes(b);
        }
        Some(Self { words })
    }

    /// Writes `8*D` little-endian bytes into `out` (must be exactly `8*D`).
    pub fn write_bytes(&self, out: &mut [u8]) {
        assert_eq!(out.len(), 8 * D, "output length mismatch");
        for (chunk, w) in out.chunks_exact_mut(8).zip(self.words.iter()) {
            chunk.copy_from_slice(&w.to_le_bytes());
        }
    }

    /// Hamming distance between two states (number of differing bits).
    pub fn hamming_distance(&self, other: &Self) -> u32 {
        self.words
            .iter()
            .zip(other.words.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum()
    }

    /// Flips bit `i` (`0 <= i < 64*D`).
    pub fn flip_bit(&mut self, i: usize) {
        self.words[i / 64] ^= 1u64 << (i % 64);
    }
}

impl<const D: usize> ConstantTimeEq for StateVector<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.words
            .iter()
            .zip(other.words.iter())
            .fold(Choice::from(1u8), |acc, (a, b)| acc & a.ct_eq(b))
    }
}

impl<const D: usize> PartialEq for StateVector<D> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl<const D: usize> Eq for StateVector<D> {}

impl<const D: usize> core::fmt::Debug for StateVector<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "StateVector<{D}>(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_roundtrip_and_ct_eq() {
        let s = StateVector::<4>::new([1, 2, u64::MAX, 0x0123_4567_89ab_cdef]);
        let mut buf = [0u8; 32];
        s.write_bytes(&mut buf);
        let t = StateVector::<4>::from_bytes(&buf).unwrap();
        assert_eq!(s, t);
        let mut u = t.clone();
        u.flip_bit(200);
        assert_ne!(s, u);
        assert_eq!(s.hamming_distance(&u), 1);
        assert!(StateVector::<4>::from_bytes(&buf[..31]).is_none());
    }
}
