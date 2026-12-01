//! Global parameters, sizes and domain-separation tags (single source of truth
//! for `docs/02_PROTOCOL_SPEC.md`). All multi-byte integers are little-endian.

/// Number of 64-bit words in the chaotic state vector.
pub const D: usize = 8;
/// Default number of forward rounds `R`.
pub const ROUNDS: usize = 16;
/// Symmetric key length in bytes.
pub const KEY_BYTES: usize = 32;
/// Plaintext block length in bytes (words `0..D/2`).
pub const MSG_BYTES: usize = 32;
/// Nonce length in bytes (words `D/2..D`).
pub const NONCE_BYTES: usize = 32;
/// Serialized state length in bytes.
pub const STATE_BYTES: usize = D * 8;
/// Commitment tag length in bytes.
pub const TAG_BYTES: usize = 32;
/// Symmetric ciphertext length (`body || tag`).
pub const CT_BYTES: usize = STATE_BYTES + TAG_BYTES;

/// Toy Chebyshev KEM prime `p = 2^61 - 1` (BROKEN: `p + 1 = 2^61`).
pub const CHEB_P: u64 = (1u64 << 61) - 1;
/// Serialized KEM public key length (`x || y`).
pub const KEM_PK_BYTES: usize = 16;
/// Serialized KEM ciphertext length (`u || v`).
pub const KEM_CT_BYTES: usize = 8 + 32;
/// Shared secret length.
pub const SS_BYTES: usize = 32;

/// Key schedule DST.
pub const DST_KEY_SCHEDULE: &[u8] = b"FPQC-v2/key-schedule";
/// Per-round sponge perturbation `G(H(.))` DST.
pub const DST_PERTURB: &[u8] = b"FPQC-v2/perturb";
/// Permutation subkey derivation DST.
pub const DST_DERIVE_PERM: &[u8] = b"FPQC-v2/derive-perm-key";
/// MAC subkey derivation DST.
pub const DST_DERIVE_MAC: &[u8] = b"FPQC-v2/derive-mac-key";
/// Hash-chain initialisation DST.
pub const DST_CHAIN_INIT: &[u8] = b"FPQC-v2/chain-init";
/// Hash-chain step DST.
pub const DST_CHAIN_STEP: &[u8] = b"FPQC-v2/chain-step";
/// Hash-chain finalisation DST.
pub const DST_CHAIN_FINAL: &[u8] = b"FPQC-v2/chain-final";
/// KEM public-key hash DST.
pub const DST_KEM_PKHASH: &[u8] = b"FPQC-v2/kem-pk-hash";
/// KEM ciphertext hash DST.
pub const DST_KEM_CTHASH: &[u8] = b"FPQC-v2/kem-ct-hash";
/// KEM FO coin derivation DST.
pub const DST_KEM_COINS: &[u8] = b"FPQC-v2/kem-coins";
/// KEM PKE mask DST.
pub const DST_KEM_MASK: &[u8] = b"FPQC-v2/kem-mask";
/// KEM shared secret DST.
pub const DST_KEM_SS: &[u8] = b"FPQC-v2/kem-ss";
/// KEM implicit-rejection DST.
pub const DST_KEM_REJECT: &[u8] = b"FPQC-v2/kem-reject";

// ---------------------------------------------------------------------------
// Fractal group-theoretic KEM (self-similar groups, AAG commutator exchange)
// ---------------------------------------------------------------------------

/// Default truncation depth `K` of tree portraits (`2^K` leaves).
pub const TREE_DEPTH: usize = 12;
/// Number of public generators in each of the subgroups `⟨A⟩`, `⟨B⟩`.
pub const AAG_GENS: usize = 6;
/// Length of each public generator as a word over the base automaton.
pub const AAG_GEN_LEN: usize = 10;
/// Length of the secret / ephemeral non-backtracking random walks.
pub const AAG_WALK_LEN: usize = 48;
/// Public-parameter derivation DST.
pub const DST_GRP_PARAMS: &[u8] = b"FPQC-v3/grp-params";
/// Public-key hash DST.
pub const DST_GRP_PKHASH: &[u8] = b"FPQC-v3/grp-pk-hash";
/// Ciphertext hash DST.
pub const DST_GRP_CTHASH: &[u8] = b"FPQC-v3/grp-ct-hash";
/// FO coin derivation DST.
pub const DST_GRP_COINS: &[u8] = b"FPQC-v3/grp-coins";
/// Seed-mask keystream DST.
pub const DST_GRP_MASK: &[u8] = b"FPQC-v3/grp-mask";
/// Shared-secret DST.
pub const DST_GRP_SS: &[u8] = b"FPQC-v3/grp-ss";
/// Implicit-rejection DST.
pub const DST_GRP_REJECT: &[u8] = b"FPQC-v3/grp-reject";
