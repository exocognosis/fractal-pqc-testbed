//! Exact discrete coordinate state space and its field arithmetic engine.
//!
//! The state is a vector over the binary extension field
//! `F_{2^4} = F_2[x] / (x^4 + x^3 + x^2 + x + 1)`: each 64-bit word packs 16
//! field elements (nibble `j` of word `i` is element `16*i + j`), so a state
//! `StateVector<D>` is a point of `F_{16}^{16 D}`. Multiplication is
//! carry-less (software CLMUL, no `unsafe` intrinsics) followed by modular
//! reduction, so every transition is exact and overflow-free.
//!
//! Note: `P(x)` is irreducible (it is the 5th cyclotomic polynomial and
//! `ord_5(2) = 4`) but **not primitive**: `x` has multiplicative order 5, not
//! 15. Field arithmetic is unaffected; only "x as generator" would be wrong.

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A point of the discrete phase space `F_{2^4}^{16 D}` (packed in `[u64; D]`). Secret-bearing:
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

// ---------------------------------------------------------------------------
// F_{2^4} arithmetic engine
// ---------------------------------------------------------------------------

/// Irreducible modulus `P(x) = x^4 + x^3 + x^2 + x + 1` (bit `k` = coeff of `x^k`).
pub const GF16_POLY: u8 = 0b1_1111;

/// Carry-less (polynomial over `F_2`) product of two 4-bit polynomials;
/// result has degree <= 6. Branch-free.
#[inline]
pub fn clmul4(a: u8, b: u8) -> u8 {
    let (a, b) = (a & 0xF, b & 0xF);
    let mut r = 0u8;
    for i in 0..4 {
        r ^= (a << i) & 0u8.wrapping_sub((b >> i) & 1);
    }
    r
}

/// Reduces a polynomial of degree <= 6 modulo [`GF16_POLY`]. Branch-free.
#[inline]
pub fn gf16_reduce(mut p: u8) -> u8 {
    for k in (4..7).rev() {
        p ^= (GF16_POLY << (k - 4)) & 0u8.wrapping_sub((p >> k) & 1);
    }
    p & 0xF
}

/// An element of `F_{2^4}` (invariant: value < 16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Zeroize)]
pub struct Gf16(u8);

impl Gf16 {
    /// Zero.
    pub const ZERO: Self = Self(0);
    /// One.
    pub const ONE: Self = Self(1);

    /// Constructs an element; `None` if `v >= 16`.
    pub fn new(v: u8) -> Option<Self> {
        (v < 16).then_some(Self(v))
    }
    /// Raw 4-bit value.
    pub fn value(self) -> u8 {
        self.0
    }
    /// Field addition (XOR).
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, o: Self) -> Self {
        Self(self.0 ^ o.0)
    }
    /// Field multiplication: CLMUL then reduction mod `P(x)`.
    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, o: Self) -> Self {
        Self(gf16_reduce(clmul4(self.0, o.0)))
    }
    /// Multiplicative inverse `a^{14}` (with `0^{-1} := 0`), constant time.
    pub fn inv(self) -> Self {
        let a2 = self.mul(self);
        let a4 = a2.mul(a2);
        let a8 = a4.mul(a4);
        a8.mul(a4).mul(a2)
    }
}

const LANE_LO: u64 = 0x0F0F_0F0F_0F0F_0F0F;
const LANE_ONE: u64 = 0x0101_0101_0101_0101;

/// SWAR CLMUL + reduction on 8 byte-lanes, each holding one element.
#[inline]
fn lanes_mul(a: u64, b: u64) -> u64 {
    let mut r = 0u64;
    for i in 0..4 {
        r ^= (a << i) & ((b >> i) & LANE_ONE).wrapping_mul(0xFF);
    }
    for k in (4..7).rev() {
        r ^= (((r >> k) & LANE_ONE).wrapping_mul(GF16_POLY as u64)) << (k - 4);
    }
    r & LANE_LO
}

/// Element-wise product of 16 packed `F_{2^4}` elements.
#[inline]
pub fn nibbles_mul(a: u64, b: u64) -> u64 {
    let lo = lanes_mul(a & LANE_LO, b & LANE_LO);
    let hi = lanes_mul((a >> 4) & LANE_LO, (b >> 4) & LANE_LO);
    lo | (hi << 4)
}

/// Element-wise inverse (`x^{14}`, `0 -> 0`) of 16 packed elements: the
/// nonlinear S-box layer. A bijection of `F_{16}^{16}`.
#[inline]
pub fn nibbles_inv(w: u64) -> u64 {
    let a2 = nibbles_mul(w, w);
    let a4 = nibbles_mul(a2, a2);
    let a8 = nibbles_mul(a4, a4);
    nibbles_mul(nibbles_mul(a8, a4), a2)
}

impl<const D: usize> StateVector<D> {
    /// Builds a state from `16*D` field elements (element `16i+j` is nibble
    /// `j` of word `i`); `None` on length mismatch.
    pub fn from_field_elements(e: &[Gf16]) -> Option<Self> {
        if e.len() != 16 * D {
            return None;
        }
        let mut words = [0u64; D];
        for (i, w) in words.iter_mut().enumerate() {
            for j in 0..16 {
                *w |= (e[16 * i + j].0 as u64) << (4 * j);
            }
        }
        Some(Self { words })
    }

    /// The state as `16*D` field elements.
    pub fn to_field_elements(&self) -> Vec<Gf16> {
        self.words
            .iter()
            .flat_map(|w| (0..16).map(move |j| Gf16(((w >> (4 * j)) & 0xF) as u8)))
            .collect()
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

    fn all() -> impl Iterator<Item = Gf16> {
        (0..16).map(|v| Gf16::new(v).unwrap())
    }

    #[test]
    fn gf16_is_a_field() {
        // P(x) has no roots and no quadratic factor (x^2+x+1 is the only
        // irreducible quadratic): it is irreducible, so every a != 0 inverts.
        for a in all() {
            if a != Gf16::ZERO {
                assert_eq!(a.mul(a.inv()), Gf16::ONE, "{a:?}");
            }
            for b in all() {
                assert_eq!(a.mul(b), b.mul(a));
                for c in all() {
                    assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
                    assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
                }
            }
        }
        // x has order 5 (P is irreducible but not primitive)
        let x = Gf16::new(2).unwrap();
        let x5 = x.mul(x).mul(x).mul(x).mul(x);
        assert_eq!(x5, Gf16::ONE);
    }

    #[test]
    fn packed_matches_scalar() {
        for a in 0..16u64 {
            for b in 0..16u64 {
                let pa = a * 0x1111_1111_1111_1111;
                let pb = b * 0x1111_1111_1111_1111;
                let s = Gf16(a as u8).mul(Gf16(b as u8)).0 as u64;
                assert_eq!(nibbles_mul(pa, pb), s * 0x1111_1111_1111_1111);
                let i = Gf16(a as u8).inv().0 as u64;
                assert_eq!(nibbles_inv(pa), i * 0x1111_1111_1111_1111);
            }
        }
    }

    #[test]
    fn field_element_roundtrip() {
        let s = StateVector::<2>::new([0x0123_4567_89ab_cdef, 42]);
        let e = s.to_field_elements();
        assert_eq!(e[0].value(), 0xf);
        assert_eq!(StateVector::<2>::from_field_elements(&e).unwrap(), s);
    }
}
