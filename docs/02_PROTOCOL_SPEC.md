# 02 — Protocol Specification (byte level)

> **Status: experimental.** The single source of truth for constants is `src/params.rs`. The known-answer tests in `tests/properties.rs` pin this document to the code.

## 1. Conventions

* Every integer is serialized **little-endian**. A state $S\in(\mathbb{Z}_{2^{64}})^8$ serializes to 64 bytes as $w_0\|\dots\|w_7$.
* $\mathrm{SHAKE}(x_1,\dots,x_n)[\ell]$ is SHAKE256 over the concatenation $x_1\|\dots\|x_n$, reading $\ell$ bytes. `u64(t)` means the 8-byte LE encoding of $t$.
* Domain-separation tags are ASCII strings:

| Name | Value |
|---|---|
| `DST_KEY_SCHEDULE` | `FPQC-v1/key-schedule` |
| `DST_PERTURB` | `FPQC-v1/perturb` |
| `DST_DERIVE_PERM` | `FPQC-v1/derive-perm-key` |
| `DST_DERIVE_MAC` | `FPQC-v1/derive-mac-key` |
| `DST_CHAIN_INIT` / `_STEP` / `_FINAL` | `FPQC-v1/chain-init` / `-step` / `-final` |
| `DST_KEM_PKHASH` / `_CTHASH` | `FPQC-v1/kem-pk-hash` / `kem-ct-hash` |
| `DST_KEM_COINS` / `_MASK` / `_SS` / `_REJECT` | `FPQC-v1/kem-coins` / `kem-mask` / `kem-ss` / `kem-reject` |

## 2. Key schedule — `ExpandKey(K_perm, R)`

```
X  = SHAKE(DST_KEY_SCHEDULE, u64(D=8), u64(R), K_perm)    // XOF stream
k_p        = X.read(32)
for t in 0..R:
  a_t[i]   = u64(X.read(8))            for i in 0..8
  m_t[i]   = u64(X.read(8)) | 1        for i in 0..8;  minv_t[i] = m_t[i]^{-1} mod 2^64
  s_t[j]   = 1 + (u64(X.read(8)) mod 63)   for j in 0..4
  rho_t    = 1 + (u64(X.read(8)) mod 63)
```

## 3. Round function and trapdoor inverse

`RoundForward(t, w[0..8])`:

```
g      = SHAKE(DST_PERTURB, k_p, u64(t), w[4..8])[32] as 4 words
w[i]  ^= g[i]                                   for i in 0..4        // P_t
(w[2j], w[2j+1]) = Baker(w[2j], w[2j+1], s_t[j])  for j in 0..4      // B
w[i]   = (w[i] + a_t[i]) * m_t[i]               for i in 0..8        // A
w[i]  += rotl(w[i-1], rho_t)                    for i in 1..8        // C
w[0]  += rotl(w[7], rho_t)
w      = w[4..8] || w[0..4]                                          // swap
```

`Baker(x, y, s) = ((x<<s) | (y & (2^s-1)),  (x & ~(2^(64-s)-1)) | (y>>s))`.

`RoundInverse(t, ·)` applies the exact inverses in reverse order: swap back; $w_0 \mathrel{-}= \mathrm{rotl}(w_7,\rho)$; then $w_i \mathrel{-}= \mathrm{rotl}(w_{i-1},\rho)$ for $i=7..1$; $w_i = w_i\cdot m^{-1}_i - a_i$; `BakerInv`; recompute $g$ from the unchanged right half and XOR it in again.

**Trapdoor.** Reverse iteration needs $(a,m^{-1},s,\rho,k_p)$, all of which derive from $K$. $F_K^{R}$ is a fixed public algorithm, but its inverse is "easy" only to holders of $K$. This is a *symmetric* trapdoor (doc 01 §4).

## 4. Trajectory commitment chain — `VerifyChain`

```
h_0     = SHAKE(DST_CHAIN_INIT, k_m, u64(R))[32]
h_{t+1} = SHAKE(DST_CHAIN_STEP, k_m, h_t, u64(t), bytes(S_t))[32]     for t = 0..=R
tag     = SHAKE(DST_CHAIN_FINAL, k_m, h_{R+1}, body)[32]              // body = bytes(S_R)
```

Every link is keyed by $k_m$, so the 32-byte tag is a PRF output. It reveals nothing about the intermediate basin coordinates $S_1..S_{R-1}$, and it binds both the whole trajectory and the public ciphertext body.
`VerifyChain(ct)` recomputes the trajectory from the inverted $S_0$ and compares the tag with `subtle::ConstantTimeEq`. Valid and invalid ciphertexts get the same work, and the only branch is on the final public accept/reject bit.

## 5. Symmetric scheme

**KeyGen.** $K \leftarrow \{0,1\}^{256}$. Then
$K_\text{perm} = \mathrm{SHAKE}(\texttt{DST\_DERIVE\_PERM}, K)[32]$, $k_m = \mathrm{SHAKE}(\texttt{DST\_DERIVE\_MAC}, K)[32]$, and the schedule is `ExpandKey(K_perm, 16)`.

**Encrypt(K, m[32]; nonce[32]).**
1. Injective coordinate encoding: $S_0 = $ `from_le_bytes(m || nonce)`. The message occupies words 0–3 and the nonce words 4–7. The map is a bijection $\{0,1\}^{512}\to\mathcal{S}$.
2. Initialize the chain and absorb $S_0$.
3. For $t = 0..R-1$: $S_{t+1}$ = `RoundForward(t, S_t)`, then absorb $S_{t+1}$.
4. Output `ct = bytes(S_R) || tag` (96 bytes).

**Decrypt(K, ct).**
1. Parse `body || tag`, then $S$ = `from_le_bytes(body)`.
2. $S_0 = F_K^{-R}(S)$.
3. Recompute the forward chain from $S_0$ and get `tag'`.
4. `ok = ConstantTimeEq(tag, tag')`. Return `m = bytes(S_0)[0..32]` if `ok`, else ⊥.

## 6. KEM (Chebyshev over $\mathbb{F}_p$, $p = 2^{61}-1$) — **negative control, broken**

$T_n(x)$ is computed with a 64-step, branch-free Montgomery ladder on $(T_k, T_{k+1})$ using $T_{2k}=2T_k^2-1$ and $T_{2k+1}=2T_kT_{k+1}-x$. Field elements are encoded as `u64` LE. `scalar(b[8]) = u64(b) | 2`.

**KeyGen.** $x = 2 + (\text{rand64} \bmod (p-3))$, $a = $ `scalar(rand(8))`, $z = $ `rand(32)`. Then $pk = $ `u64(x) || u64(T_a(x))` (16 B) and $sk = (a, z, pk)$.

**PKE.Enc(pk, m[32]) (deterministic).**
`r = scalar(SHAKE(DST_KEM_COINS, m, H(pk))[8])`, `u = T_r(x)`, `w = T_r(y)`,
`v = m XOR SHAKE(DST_KEM_MASK, u64(w))[32]`, `c = u64(u) || v` (40 B).
Here `H(pk) = SHAKE(DST_KEM_PKHASH, pk)[32]` and `H(c) = SHAKE(DST_KEM_CTHASH, c)[32]`.

**Encaps(pk).** $m \leftarrow$ `rand(32)`; `c = PKE.Enc(pk, m)`; `K = SHAKE(DST_KEM_SS, m, H(c))[32]`.

**Decaps(sk, c).** `u = reduce(u64(c[0..8]))`, `w = T_a(u)`, `m' = c[8..40] XOR SHAKE(DST_KEM_MASK,u64(w))[32]`,
`c' = PKE.Enc(pk, m')`, `ok = ConstantTimeEq(c, c')`. The comparison is over **bytes**, so non-canonical encodings of $u$ are rejected. Then
`K = ConditionalSelect(SHAKE(DST_KEM_REJECT, z, H(c))[32], SHAKE(DST_KEM_SS, m', H(c))[32], ok)`.

**Hybrid seal/open.** `(c, K) = Encaps(pk)`, then the DEM is the symmetric scheme keyed by $K$ with a random nonce. A tampered $c$ yields a pseudorandom $K$ (implicit rejection), so the DEM tag check fails.

## 7. Known-answer vectors

Produced by `tests/properties.rs::known_answer_tests`. They are regression pins of this implementation, not independent vectors.

**Symmetric.** $K = $ `00`×32, $m = $ `11`×32, nonce `22`×32 →
```
ct = 8add8d409d342b7427612d05b93203e443342106194603f59e2a5644f41a285e
     0aee8d054f3118b0320aae21c02e893565c213157ae5a6e19ff5eb3a467b97b7
     bb3505a12b0fc2b9368ac887ebdfc0a48d02355a30dd6d02a3c9d15b26203df2
```
(the first 64 bytes are the body $S_R$, the last 32 bytes the tag).

**KEM.** `ShakeRng::from_seed("FPQC-v1/KAT")` is used for keygen, then encaps:
```
pk = f0da24c739ddb0058d383d18214c1a0f
c  = 9c607978452cda08687aaef496973ad63477bbdaa525384f190fffa98c4711024172c85ad260f3b6
K  = 7d971d24bdd639f73532afb0d0d14013b981777b2090323682895f8388ac58ab
```
