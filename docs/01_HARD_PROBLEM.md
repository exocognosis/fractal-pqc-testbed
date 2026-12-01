# 01 — The Underlying Hard Problem: PDCTI

> **Status: experimental cryptanalytic testbed. Nothing here is a security proof.**
> The goal of this repository is to *state* chaos-based hardness assumptions
> precisely enough that they can be attacked and measured. It does not claim
> they hold.

## 1. Why chaos-based cryptography has a bad track record

Chaos-based ciphers have a long record of breaks. The recurring causes are:

| Pitfall | Mechanism | How this testbed responds |
|---|---|---|
| Finite-precision cycle collapse | Floating-point or truncated maps $x \mapsto f(x)$ on $2^k$ values are not bijective, so orbits fall onto short attractor cycles of length about $\sqrt{\pi N/2}$. | All dynamics are exact **bijections** of $(\mathbb{Z}_{2^{64}})^D$, with no `f32`/`f64` in the core (enforced by a test). Collapse is measured on a non-bijective control map (doc 03). |
| Platform-dependent rounding | IEEE-754 results differ across compilers, FMA use and flags, which breaks decryption. | Integer arithmetic only. Every step has an exact algebraic inverse. |
| Linear skeleton | The dyadic Baker's map is a bit permutation, i.e. GF(2)-linear; so is multiplication by a constant in $\mathbb{F}_{2^4}$. | Nonlinearity comes **only** from the $\mathbb{F}_{2^4}$ inversion S-box and SHAKE256. We say so explicitly and ablate it (doc 03 §2). |
| No reductions | "Positive Lyapunov exponent" does not imply average-case hardness, and no worst-to-average-case reduction is known. | We define a concrete game (§4) and treat it as a falsifiable assumption, nothing more. |
| Hidden algebraic structure | Commuting maps such as Chebyshev polynomials collapse to group exponentiation and hence to a DLP. | Implemented on purpose as a **broken negative control** (§5.1). |

## 2. Phase space and notation

* **Coordinate field.** $\mathbb{F}_{2^4} = \mathbb{F}_2[x]/(P(x))$ with the irreducible polynomial $P(x) = x^4+x^3+x^2+x+1$ (`0x1F`).
  * $P$ is irreducible: it is the 5th cyclotomic polynomial and $\mathrm{ord}_5(2) = 4$. The exhaustive field-axiom test in `src/domain.rs` checks this.
  * $P$ is **not primitive**: $x$ has order 5, not 15. Field arithmetic does not depend on primitivity. The construction never uses $x$ as a generator.
  * Multiplication is software carry-less multiplication (CLMUL, degree $\le 6$) followed by reduction mod $P$. It is branch-free and uses no hardware intrinsics, so `unsafe` stays forbidden.
* **State space.** $\mathcal{S} = \mathbb{F}_{2^4}^{\,16D}$ with $D = 8$, i.e. 128 field elements and $|\mathcal{S}| = 16^{128} = 2^{512}$. For speed, elements are packed 16 per 64-bit word (nibble $j$ of word $i$ is element $16i+j$). The words are a *container*; no $\mathbb{Z}_{2^{64}}$ ring arithmetic is performed on the state.
* A state is written $S = (w_0,\dots,w_{D-1})$, with left half $L = (w_0..w_{D/2-1})$ and right half $R = (w_{D/2}..w_{D-1})$.
* $K \in \{0,1\}^{256}$ is the master key. $\mathrm{SHAKE}$ means SHAKE256 with a domain-separation tag (DST) prefix.
* The round count is $R_\text{rounds} = 16$ by default.

## 3. The forward state transition

The requested form $S_{t+1} = F_K(S_t) \oplus G(H(S_t))$ is **not invertible in general**, because the perturbation depends on the full state it modifies. We use the standard fix: a Feistel half-step, where the perturbation reads only the half that it does not modify. Round $t$ is

$$
S_{t+1} \;=\; \Pi\circ \mathcal{C}_{\rho_t}\circ \mathcal{A}_{a_t,m_t}\circ \mathcal{B}_{s_t}\circ \mathcal{P}_t\,(S_t)
$$

with the following layers.

1. **Sponge perturbation** $\mathcal{P}_t$:
   $(L,R) \mapsto (L \oplus G(H(k_p, t, R)),\; R)$, where
   $G\circ H = \mathrm{SHAKE}(\texttt{DST\_PERTURB}\,\|\,k_p\,\|\,t\,\|\,R)$ truncated to $D/2$ words.
   It is an involution given $R$.
2. **Generalized dyadic Baker layer** $\mathcal{B}_{s}$. On each pair $(x,y) = (w_{2j}, w_{2j+1})$, with key-dependent stretch exponent $s_j \in [1,63]$:
   $$x' = (x \ll s) \;|\; (y \bmod 2^{s}),\qquad y' = (x \wedge \lnot(2^{64-s}-1)) \;|\; (y \gg s).$$
   This is the exact integer form of the Baker map $(x,y)\mapsto(2^{s}x \bmod 1,\ (y + \lfloor 2^{s}x\rfloor)/2^{s})$ on the $2^{64}\times 2^{64}$ torus. The partition into $2^{s}$ vertical strips is **stretched** horizontally by $2^{s}$ and **folded** (stacked) vertically. The low bits that a real-valued map would lose are routed back into $x'$, which makes it a bijection. Its inverse is
   $$x = (y' \wedge \lnot(2^{64-s}-1)) \;|\; (x' \gg s),\qquad y = (y' \ll s) \;|\; (x' \bmod 2^{s}).$$
3. **Keyed $\mathbb{F}_{2^4}$ S-box / IFS layer** $\mathcal{A}$, applied element-wise to all 128 coordinates:
   $$e \mapsto c\cdot(e + a)^{-1},\qquad a\in\mathbb{F}_{2^4},\ c\in\mathbb{F}_{2^4}^\*,\quad 0^{-1}:=0 .$$
   Inversion is computed as $e^{14}$, a bijection of $\mathbb{F}_{2^4}$, and is the layer's only nonlinear step. The inverse is $e = (c^{-1}e)^{-1} + a$. Each coordinate thus evolves under a keyed Möbius-type iterated function system that stays strictly inside $\mathbb{F}_{2^4}$.
4. **Coupled cross-dimension chain** $\mathcal{C}_\rho$ (field addition):
   $w_i \mathrel{\oplus}= \mathrm{rotl}(w_{i-1},\rho)$ for $i = 1..D-1$, followed by $w_0 \mathrel{\oplus}= \mathrm{rotl}(w_{D-1},\rho)$. This is a lattice of coupled maps. Rotation moves elements across positions and, for $\rho \not\equiv 0 \pmod 4$, across element boundaries; this is an $\mathbb{F}_2$-linear (not $\mathbb{F}_{2^4}$-linear) bijection. The inverse applies the XORs in reverse order.
5. **Half swap** $\Pi$: $(L,R)\mapsto(R,L)$.

All round parameters $(a_t, m_t, s_t, \rho_t)$ and $k_p$ are read from
$\mathrm{SHAKE}(\texttt{DST\_KEY\_SCHEDULE}\,\|\,D\,\|\,R_\text{rounds}\,\|\,K_\text{perm})$.
Because every layer is a bijection, $F_K^{R} := F_{R-1}\circ\cdots\circ F_0$ is a permutation of $\mathcal{S}$. Its inverse is
$F_K^{-R} = F_0^{-1}\circ\cdots\circ F_{R-1}^{-1}$. Knowledge of $K$ is the trapdoor for exact reverse iteration.

## 4. The PDCTI problem and security games

**Definition (PDCTI$_{D,R}$, search form).** Sample $K \leftarrow \{0,1\}^{256}$ and $x^\* \leftarrow \mathcal{S}$. The adversary $\mathcal{A}$ gets $y^\* = F_K^{R}(x^\*)$ and oracle access to $F_K^{R}$ (forward only). $\mathcal{A}$ wins if it outputs $x^\*$.

**Definition (PDCTI, decisional / sPRP form).** $\mathcal{A}$ gets oracle access to $(\mathcal{O},\mathcal{O}^{-1})$, which is either $(F_K^R, F_K^{-R})$ or $(\pi,\pi^{-1})$ for a uniformly random permutation $\pi$ of $\mathcal{S}$. Its advantage is
$\mathrm{Adv}^{\text{sprp}}(\mathcal{A}) = |\Pr[\mathcal{A}^{F,F^{-1}}=1]-\Pr[\mathcal{A}^{\pi,\pi^{-1}}=1]|$.

**Assumption (PDCTI-hardness, conjectural).** For $R \ge 16$, every adversary making $q$ queries and doing $T$ work has
$\mathrm{Adv}^{\text{sprp}} \le q^2/2^{513} + T/2^{256}$ classically, and the Grover-reduced analogue quantumly (doc 03 §4).

> **Honesty note.** PDCTI is a **symmetric-key (keyed-permutation) assumption**. It implies one-wayness only *given* that $K$ stays secret. It does **not** by itself give a public-key trapdoor: anyone who can evaluate $F_K$ forward can also evaluate it backward, because the inverse uses the same $K$. This is the "symmetric trap" of the Baker's-map family.

### 4.1 Symmetric baseline: IND-CPA / INT-CTXT

The block encryption is $\mathrm{Enc}_K(m;\nu) = (S_R, \tau)$, where $S_0 = m\,\|\,\nu$ (a 256-bit message and a 256-bit nonce) and $\tau$ is the keyed trajectory commitment (doc 02 §4). The standard games are:

* **IND-CPA.** $\mathcal{A}$ submits $m_0, m_1$ and gets $\mathrm{Enc}_K(m_b;\nu)$ with a fresh random $\nu$, then guesses $b$. Under sPRP security, $S_0$ is never repeated except with probability $q^2/2^{257}$, so $S_R$ is indistinguishable from random.
* **INT-CTXT.** $\mathcal{A}$ wins by producing a fresh $(S_R', \tau')$ that decrypts. With a SHAKE256 PRF tag, this costs $\approx 2^{-256}$ per attempt, plus the sPRP advantage.

Together these give IND-CCA2 for the symmetric scheme (encrypt-then-MAC style composition over the trajectory).

### 4.2 Public-key pathway: IND-CCA2 KEM via Fujisaki–Okamoto

Given any OW-CPA public-key encryption $\Pi = (\mathsf{Gen},\mathsf{Enc},\mathsf{Dec})$ with *deterministic* encryption under derived coins, the FO$^{\not\perp}$ transform (Hofheinz–Hövelmanns–Kiltz 2017, implicit rejection) gives an IND-CCA2 KEM in the (Q)ROM:

$$
\begin{aligned}
\mathsf{Encaps}(pk)&: m\leftarrow\{0,1\}^{256},\ r = H_c(m, H(pk)),\ c=\mathsf{Enc}(pk,m;r),\ K=H_K(m,H(c))\\
\mathsf{Decaps}(sk,c)&: m'=\mathsf{Dec}(sk,c);\ \text{if } \mathsf{Enc}(pk,m';H_c(m',H(pk)))=c \text{ return } H_K(m',H(c)) \text{ else } H_\perp(z,H(c)).
\end{aligned}
$$

The IND-CCA2 game is the standard one: $\mathcal{A}$ gets $pk$, $c^\*$ and $K_b$ (real or random), and has a decapsulation oracle on all $c \ne c^\*$.

**The FO transform is only as strong as the OW-CPA of the underlying $\Pi$.** The question this research asks is therefore whether any *chaotic* $\Pi$ is OW-CPA against quantum adversaries.

## 5. Candidate asymmetric trapdoors

### 5.1 Commuting chaotic semigroups: Chebyshev maps (implemented; **broken**)

Chebyshev polynomials satisfy $T_a(T_b(x)) = T_{ab}(x) = T_b(T_a(x))$, and over $\mathbb{R}$ they are chaotic on $[-1,1]$. Over $\mathbb{F}_p$ this gives a Diffie–Hellman analogue: $pk = (x, T_a(x))$, and the shared value is $T_r(T_a(x))$.

**Why it fails.** Write $x = (\alpha+\alpha^{-1})/2$ with $\alpha \in \mathbb{F}_{p^2}^\*$. Then $T_n(x) = (\alpha^n+\alpha^{-n})/2$, and $\alpha$ lies in the order-$(p-1)$ subgroup (if $x^2-1$ is a square) or in the norm-1 subgroup of order $p+1$. Recovering $a$ from $T_a(x)$ is therefore a **discrete logarithm in an abelian group**.

* With the implemented parameter $p = 2^{61}-1$, we have $p+1 = 2^{61}$ and $p-1 = 2\cdot3^2\cdot5^2\cdot7\cdot11\cdot13\cdot31\cdot41\cdot61\cdot151\cdot331\cdot1321$, which is completely smooth. **Pohlig–Hellman breaks it classically in milliseconds.**
* At any size, Shor's algorithm solves the abelian hidden-subgroup problem in polynomial time.

It stays in the codebase as a **negative control**. It exercises the FO/KEM plumbing (tamper tests, implicit rejection, KATs), and it is the concrete example of the "hidden abelian periodicity" check in doc 03 §4.

### 5.2 Trapdoor IFS / hidden attractor morphisms (open problem; *not* implemented)

The idea is to publish $\widehat{F} = \mathcal{T}\circ F_K^{R}\circ \mathcal{S}$, a chaotic permutation masked by secret bijections $\mathcal{S},\mathcal{T}$. Only the key holder can factor it and invert cheaply. This is structurally the same as the *isomorphism of polynomials* / HFE / C\* paradigm, and that paradigm has a well-known history of breaks:

* $\widehat{F}$ must be **publicly evaluable**. A circuit with SHAKE inside is not a compact public description unless it is obfuscated, which reduces to iO. Making it compact means low-degree polynomial maps, and then the GF(2)-linear Baker skeleton gives exactly the structure that Patarin-style linearization and Gröbner attacks exploit.
* No construction currently known to us avoids both horns. We record the problem as **open** and do not ship a fake implementation.

## 6. Parameter summary

| Quantity | Value |
|---|---|
| State space $\lvert\mathcal{S}\rvert$ | $\mathbb{F}_{2^4}^{128}$, i.e. $2^{512}$ (packed in $D=8$ words) |
| Field modulus | $P(x)=x^4+x^3+x^2+x+1$ (irreducible, not primitive) |
| Key | 256 bits (classical exhaustive search $2^{256}$, Grover $\approx2^{128}$) |
| Rounds | 16 (empirical full diffusion at $r=2$ with the sponge, $r\approx4$ without; see doc 03) |
| Message block / nonce | 256 / 256 bits |
| Tag | 256 bits |
| KEM (negative control) | $\mathbb{F}_p$, $p=2^{61}-1$ — **broken** |
