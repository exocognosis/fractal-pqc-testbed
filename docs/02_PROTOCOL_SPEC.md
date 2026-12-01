# 02 — Protocol Specification (byte level)

> **Status: experimental.** The single source of truth for constants is `src/params.rs`. The known-answer tests in `tests/properties.rs` pin this document to the code.

## 1. Conventions

* Every integer is serialized **little-endian**. A state $S\in(\mathbb{Z}_{2^{64}})^8$ serializes to 64 bytes as $w_0\|\dots\|w_7$.
* $\mathrm{SHAKE}(x_1,\dots,x_n)[\ell]$ is SHAKE256 over the concatenation $x_1\|\dots\|x_n$, reading $\ell$ bytes. `u64(t)` means the 8-byte LE encoding of $t$.
* Domain-separation tags are ASCII strings:

| Name | Value |
|---|---|
| `DST_KEY_SCHEDULE` | `FPQC-v2/key-schedule` |
| `DST_PERTURB` | `FPQC-v2/perturb` |
| `DST_DERIVE_PERM` | `FPQC-v2/derive-perm-key` |
| `DST_DERIVE_MAC` | `FPQC-v2/derive-mac-key` |
| `DST_CHAIN_INIT` / `_STEP` / `_FINAL` | `FPQC-v2/chain-init` / `-step` / `-final` |
| `DST_KEM_PKHASH` / `_CTHASH` | `FPQC-v2/kem-pk-hash` / `kem-ct-hash` |
| `DST_KEM_COINS` / `_MASK` / `_SS` / `_REJECT` | `FPQC-v2/kem-coins` / `kem-mask` / `kem-ss` / `kem-reject` |

## 2. Key schedule — `ExpandKey(K_perm, R)`

```
X  = SHAKE(DST_KEY_SCHEDULE, u64(D=8), u64(R), K_perm)    // XOF stream
k_p        = X.read(32)
for t in 0..R:
  a_t[i]   = u64(X.read(8))            for i in 0..8
  m_t[i]   = NZ(u64(X.read(8)))       for i in 0..8;  minv_t[i] = elementwise inverse in F_16
           // NZ maps each of the 16 nibbles n to the nonzero element 1 + (n mod 15)
           // a_t[i] is read as 16 packed F_16 elements (any value allowed)
  s_t[j]   = 1 + (u64(X.read(8)) mod 63)   for j in 0..4
  rho_t    = 1 + (u64(X.read(8)) mod 63)
```

## 3. Round function and trapdoor inverse

`RoundForward(t, w[0..8])`:

```
g      = SHAKE(DST_PERTURB, k_p, u64(t), w[4..8])[32] as 4 words
w[i]  ^= g[i]                                   for i in 0..4        // P_t
(w[2j], w[2j+1]) = Baker(w[2j], w[2j+1], s_t[j])  for j in 0..4      // B
w[i]   = GFMUL(GFINV(w[i] ^ a_t[i]), m_t[i])     for i in 0..8        // A (per element)
w[i]  ^= rotl(w[i-1], rho_t)                    for i in 1..8        // C
w[0]  ^= rotl(w[7], rho_t)
w      = w[4..8] || w[0..4]                                          // swap
```

`Baker(x, y, s) = ((x<<s) | (y & (2^s-1)),  (x & ~(2^(64-s)-1)) | (y>>s))`.

**$\mathbb{F}_{2^4}$ arithmetic** (`src/domain.rs`), modulus $P(x) = x^4+x^3+x^2+x+1$ = `0x1F`:

```
CLMUL4(a, b)  = XOR_{i=0..3} ((a << i) if bit_i(b) else 0)      // degree <= 6, branch-free masks
REDUCE(p)     = for k in 6,5,4: if bit_k(p): p ^= 0x1F << (k-4);  return p & 0xF
GFMUL(a, b)   = REDUCE(CLMUL4(a, b))
GFINV(a)      = a^14 = a^8 * a^4 * a^2          (0 -> 0)
```

`GFMUL`/`GFINV` act element-wise on the 16 nibbles of a word. The implementation computes 8 elements at once in byte lanes (SWAR); the exhaustive test `packed_matches_scalar` checks this against the scalar definition.

`RoundInverse(t, ·)` applies the exact inverses in reverse order: swap back; $w_0 \mathrel{\oplus}= \mathrm{rotl}(w_7,\rho)$; then $w_i \mathrel{\oplus}= \mathrm{rotl}(w_{i-1},\rho)$ for $i=7..1$; $w_i = \mathrm{GFINV}(\mathrm{GFMUL}(w_i, m^{-1}_i)) \oplus a_i$; `BakerInv`; recompute $g$ from the unchanged right half and XOR it in again.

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
1. Algebraic coordinate mapper: each byte $b$ maps to the two field elements $(b \wedge \texttt{0xF},\ b \gg 4)$, low nibble first. Thus $m \mapsto (e_0..e_{63})$ and $\text{nonce} \mapsto (e_{64}..e_{127})$, and $S_0 \in \mathbb{F}_{2^4}^{128}$. This is a bijection $\{0,1\}^{512}\to\mathcal{S}$. It coincides bit-for-bit with the little-endian packed layout, which `field_mapper_bijective` checks.
2. Initialize the chain and absorb $S_0$.
3. For $t = 0..R-1$: $S_{t+1}$ = `RoundForward(t, S_t)`, then absorb $S_{t+1}$.
4. Output `ct = bytes(S_R) || tag` (96 bytes).

**Decrypt(K, ct).**
1. Parse `body || tag`, then $S$ = `from_le_bytes(body)`.
2. $S_0 = F_K^{-R}(S)$.
3. Recompute the forward chain from $S_0$ and get `tag'`.
4. `ok = ConstantTimeEq(tag, tag')`. Return `m` = the inverse mapper applied to elements $e_0..e_{63}$ of $S_0$ if `ok`, else ⊥.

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
ct = 6a0ba532a6051a398d5c01ecb1e5a3c2a2b568ead3e370f60cfc9512221549a6
     1a7e8819b5fae73189db5c493b7f0a272523897adc9b349bef3b9f8f11b03fa0
     96a699993c5f7bd83bc2fa8cd9abf9f3b62e020548228ae4706fbc1b54616b54
```
(the first 64 bytes are the body $S_R$, the last 32 bytes the tag).

**KEM.** `ShakeRng::from_seed("FPQC-v2/KAT")` is used for keygen, then encaps:
```
pk = dee863ee0491491a617670a9d618de04
c  = d2cf6fca7dde841fdbbceeb4894321987a379c4a911ae5ecbd0c4c71342f582b8aa569714218e5ce
K  = 24b9035be6c3d44e5350563ffcc63e6c6df5041fd142b9272037b24a3baaf22c
```
