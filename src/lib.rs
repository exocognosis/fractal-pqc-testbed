//! # fractal-pqc-testbed
//!
//! **EXPERIMENTAL CRYPTANALYTIC TESTBED — NOT FOR PRODUCTION USE.**
//!
//! A memory-safe, integer-only prototype of a discrete chaotic
//! (generalized Baker's map / IFS-style) permutation over `F_{2^4}^{16 D}` (`P(x) = x^4+x^3+x^2+x+1`),
//! a SHAKE256 trajectory commitment chain, a symmetric authenticated
//! encryption baseline, and a deliberately *broken* commuting-map
//! (Chebyshev over `F_p`) KEM used as a negative control.
//!
//! See `docs/` for the formal specification and cryptanalysis framework.
#![forbid(unsafe_code)]

pub mod automata_core;
pub mod bakers_map;
pub mod cryptanalysis;
pub mod domain;
pub mod hash_chain;
pub mod kem;
pub mod kem_scheme;
pub mod metrics;
pub mod params;
pub mod rng;
pub mod scheme;
pub mod trapdoor;

pub use domain::StateVector;
pub use scheme::{Cipher, Ciphertext, Error, SymmetricKey};
