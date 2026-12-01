# 04 — Fractal Group-Theoretic KEM (self-similar groups, AAG commutator exchange)

> **UPDATE (cryptanalysis complete): BROKEN.** The portrait-lifting attack in [`05_SECTION6_CRYPTANALYSIS.md`](05_SECTION6_CRYPTANALYSIS.md) recovers a working key in time linear in the public-key size, at 100% success. The threats below are no longer hypothetical; this document is kept as the design record.
>
> **Status: experimental, security unproven and suspect.** The construction is exact and has zero failures, but it has no reduction to a studied hard problem. The most plausible attacks (§5) have not been ruled out. This module exists to *measure* these failure modes, not to recommend the design.

Code: `src/automata_core.rs`, `src/trapdoor.rs`, `src/kem_scheme.rs`. Tests: `tests/schreier_proof.rs`.

## 1. Self-similar groups and wreath recursion

Let $T$ be the rooted binary tree $\{0,1\}^\*$. Every $g\in\mathrm{Aut}(T)$ has the wreath-recursion form
$$g = (g_0, g_1)\,\sigma,\qquad g(xw) = \sigma(x)\,g_x(w),\qquad \sigma\in S_2 .$$
A group is *self-similar* if it is closed under taking sections $g_x$. Finite-state Mealy automata generate such groups. We implement two:

| Group | Recursion | Properties |
|---|---|---|
| Grigorchuk $\mathcal{G}$ | $a=(1,1)\sigma,\ b=(a,c),\ c=(a,d),\ d=(1,b)$ | infinite 2-torsion, intermediate growth, **not linear** over any field (a f.g. linear torsion group is finite) |
| Basilica $\mathcal{B}=\mathrm{IMG}(z^2-1)$ | $a=(1,b),\ b=(1,a)\sigma$ | torsion-free, exponential growth, amenable, weakly branch |

The KEM uses Basilica, because a torsion-free base avoids the short-cycle collapse that Grigorchuk's 2-torsion invites in random walks. Grigorchuk is used to validate the engine: the tests check $a^2=b^2=c^2=d^2=bcd=1$, $(ad)^4=(ac)^8=(ab)^{16}=1$, and that its Schreier graphs are paths.

## 2. Canonical portraits (truncated action)

Truncating at depth $K$ gives the homomorphism $\pi_K:\mathrm{Aut}(T)\to\mathrm{Aut}(T_K)\cong C_2\wr\cdots\wr C_2$. The **portrait** of $g$ is its root-permutation bit at each of the $2^K-1$ vertices of levels $0..K-1$. It is a normal form for $\pi_K(g)$, so two words for the same element yield byte-identical portraits. This removes word-length information from everything that is published.

In heap indexing (root $1$, children $2v, 2v+1$):
* **Product** $f\circ g$: $\;\mathrm{port}(f\circ g)[w] = \mathrm{port}(g)[w]\oplus \mathrm{port}(f)[g(w)]$. The gather $w\mapsto g(w)$ is computed by conditionally swapping the child subtrees of each vertex $v$ in $f$'s portrait (top-down), with condition bit $\mathrm{port}(g)[v]$.
* **Inverse**: $(g_0,g_1)\sigma \mapsto (g_{\sigma(0)}^{-1}, g_{\sigma(1)}^{-1})\sigma$. Top-down, conditionally swap the child subtrees of $v$ by the current bit at $v$.
* **Constant time.** Both are fixed sequences of masked swaps at public positions, costing $\approx (K-1)2^{K-1}$ byte operations. Word evaluation selects each letter's portrait with `subtle` conditional assignment over all $2m$ letters, so secret words are never reduced and never branched on.

## 3. Simultaneous-conjugacy trapdoor (AAG)

**Public parameters.** $A=(A_1..A_m)$ and $B=(B_1..B_m)$, $m=6$. Each is a non-backtracking random word of length 10 over $a^{\pm1}, b^{\pm1}$, derived from a fixed public seed.

**Key generation.** Alice samples $X = A_{i_1}^{\epsilon_1}\cdots A_{i_L}^{\epsilon_L}$, a non-backtracking walk with $L=48$. Her public key is $\big(\pi_K(X^{-1}B_jX)\big)_{j}$.

**Exchange.** Bob samples $Y\in\langle B\rangle$ the same way and sends $\big(\pi_K(Y^{-1}A_iY)\big)_i$. Both then compute the commutator
$$[X,Y]=X^{-1}Y^{-1}XY:\qquad \text{Alice } X^{-1}\cdot w_X(Y^{-1}AY),\qquad \text{Bob } w_Y(X^{-1}BX)^{-1}\cdot Y .$$
This is exact, because $\pi_K$ is a homomorphism and substituting into a word commutes with conjugation. **Correctness has zero failure probability.**

Note on the request: as literally written, the brief had Alice publish conjugates of her *own* generators $A_i$. That does not support the exchange, so we use the standard AAG split.

**Hardness assumption (conjectural).** The (subgroup-restricted) simultaneous conjugacy search problem: given $(B_j, X^{-1}B_jX)$, find any $X'$ with $X'^{-1}B_jX' = X^{-1}B_jX$ for all $j$. AAG needs this only up to elements that also commute appropriately with $\langle A\rangle$, which is a weaker requirement for the attacker.

## 4. KEM (deterministic FO, implicit rejection)

```
Encaps(pk, seed):  coins = SHAKE(DST_COINS, seed, H(pk));  Y = walk(ChaCha20(coins), B, L)
                   ct = ( (Y^-1 A_i Y)_i ,  seed XOR SHAKE(DST_MASK, port([X,Y])) )
                   K  = SHAKE(DST_SS, seed, H(ct))
Decaps(sk, pk, ct): seed' = unmask with Alice's [X,Y];  ct' = Encaps(pk, seed')
                   return ct == ct' (subtle::ConstantTimeEq) ? K : SHAKE(DST_REJECT, z, ct)
```
Portrait parsing rejects non-canonical encodings. With $K=12$ and $m=6$, $|pk| = 3072$ B and $|ct| = 3104$ B. The underlying deterministic PKE has correctness error $\delta = 0$, so the FO/implicit-rejection QROM theorems (Hofheinz–Hövelmanns–Kiltz 2017; Saito–Xagawa–Yamakawa 2018) apply *conditionally on* one-wayness of the AAG-based PKE, which is exactly the unproven part.

## 5. Threat analysis — why this is probably not secure

1. **The truncation is linear.** The constraint "avoid faithful low-dimensional linear representations" holds for the infinite groups $\mathcal G$ and $\mathcal B$, but every computation happens in the finite quotient $G_K=\pi_K(\langle a,b\rangle)\le\mathrm{Aut}(T_K)$, a **finite 2-group**. It has a faithful permutation (hence linear) representation of degree $2^K = 4096$ over every field. Over $\mathbb F_2$ a 2-group is conjugate into unitriangular matrices. The linear-centralizer attacks of Tsaban and Ben-Zvi–Kalka–Tsaban run in time polynomial in the dimension. The non-linearity of the infinite group gives **no** protection to the truncated system.
2. **Finite $p$-group algorithms.** $G_K$ admits a polycyclic (pc) presentation. Conjugacy and centralizer computations in finite $p$-groups given by pc presentations work by descending a central series with linear algebra over $\mathbb F_p$ at each step, and are routinely efficient in practice (as implemented in GAP). This is the **most likely practical break**, and it has not been tested here.
3. **Contracting groups.** Both groups are contracting. Their word problems are polynomial-time, and the conjugacy problem of the Grigorchuk group is polynomial-time decidable (Lysenok–Myasnikov–Ushakov 2010). We know of no evidence that conjugacy search in Basilica is hard.
4. **AAG's track record.** AAG over braid groups fell to length-based attacks (Myasnikov–Ushakov), linear-representation attacks and subgroup-distance heuristics. Earlier Grigorchuk-group cryptosystems were also cryptanalysed, e.g. Petrides 2003 against Garzon–Zalcstein 1991.
5. **Quantum.** No efficient general hidden-subgroup algorithm is known for non-abelian groups. That is irrelevant if the classical attacks in items 1–2 succeed.

## 6. Empirical results (`cargo test --release --test schreier_proof -- --nocapture`)

**Schreier graphs** on level $k$ (vertices $\{0,1\}^k$, generators and their inverses):

| group | k | vertices | orbits | diameter | spectral-gap estimate |
|---|---:|---:|---:|---:|---:|
| Grigorchuk | 2 | 4 | 1 | 3 | 0.19098 |
| Grigorchuk | 4 | 16 | 1 | 15 | 0.01280 |
| Grigorchuk | 6 | 64 | 1 | 63 | 0.00081 |
| Grigorchuk | 8 | 256 | 1 | 255 | 0.00028 |
| Grigorchuk | 10 | 1024 | 1 | 1023 | — |
| Basilica | 2 | 4 | 1 | 3 | 0.29289 |
| Basilica | 4 | 16 | 1 | 10 | 0.03641 |
| Basilica | 6 | 64 | 1 | 24 | 0.00455 |
| Basilica | 8 | 256 | 1 | 52 | 0.00097 |
| Basilica | 10 | 1024 | 1 | 108 | — |

* Both actions are **level-transitive**: a single orbit at every level.
* Grigorchuk's Schreier graphs are paths (diameter exactly $2^k-1$, asserted). Basilica's diameter grows roughly as $2^{k/2}$, giving fractal "Julia-set" graphs.
* The spectral gap tends to 0. **These are not expanders**, as amenability predicts. The test asserts this decay. The brief asked to "verify expansion"; the honest result is that there is none.
* Gap values are power-iteration estimates. The smallest ones are upper bounds that had not fully converged.

**Cycle structure.** Twenty secret conjugators $X$ (with $L=48$, $K=12$) have order at least $2^8$ in $G_K$, so there is no short-cycle collapse. Every order is a power of 2, as it must be in a 2-group.

**Greedy length-based attack** (toy: $K=8$, $m=3$, generator length 4; peel the letter that minimizes total portrait weight):

| walk length L | 1 | 2 | 4 | 8 | 16 | 32 |
|---|---:|---:|---:|---:|---:|---:|
| success (40 trials) | 1.00 | 0.85 | 0.45 | 0.05 | 0.00 | 0.00 |

Portrait weight is a poor proxy for word length beyond a few letters, so this baseline fails quickly. **That is weak evidence.** It says nothing about the pc-group and linear attacks in §5.

## 7. Performance (`cargo bench -- --quick group_kem`, Apple Silicon)

| operation | time |
|---|---:|
| keygen | 1.53 ms |
| encapsulate | 0.99 ms |
| decapsulate | 1.56 ms |
