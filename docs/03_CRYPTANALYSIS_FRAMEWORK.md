# 03 — Cryptanalysis Framework: Attack Surface & Empirical Metrics

> Statistical tests are **necessary, not sufficient**. Passing SAC/BIC/entropy does not show resistance to differential, linear, algebraic or quantum attacks. Every metric below is a *falsification* tool: a failure is meaningful, a pass is only weak evidence.

The metrics are implemented in `src/metrics.rs` and reproduced with `cargo run --release --bin fractal_cli -- analyze`. Measured results are in the README.

## 1. Strict Avalanche Criterion (SAC)

For a fixed key $K$, a uniform input $x$ and a uniform bit position $i$, define
$$\mathrm{HD}_r = \mathrm{wt}\big(F^{r}_K(x) \oplus F^{r}_K(x\oplus e_i)\big),\qquad \text{ratio}_r = \mathrm{HD}_r/512 .$$
SAC asks that every output bit flips with probability $1/2$, so $\mathbb{E}[\text{ratio}_r]=0.5$ with standard deviation $\sqrt{0.25/512}\approx0.0221$ for a random permutation.
We report the mean, std, min and max for $r=1..32$ over 10,000 trials. We also report a **key-flip** variant, which flips one of the 256 key bits and measures key avalanche through the schedule.

**Acceptance thresholds (tests).** The mean ratio must be in $[0.48, 0.52]$ at $R=16$ for both input and key flips, over 1,000 trials.

## 2. Ablation: what does the "chaos" actually contribute?

`KeySchedule::new_without_sponge` disables the SHAKE256 perturbation $\mathcal{P}_t$, leaving only Baker + affine + coupling layers. Measuring SAC on this ablation isolates the diffusion of the chaotic/ARX layers.

* The Baker layer alone is a **GF(2)-linear bit permutation**: $\mathrm{HD}$ is preserved exactly, so its Lyapunov exponent over Hamming distance is $0$.
* All nonlinearity, and so all expansion, comes from carries in $(w+a)\cdot m \bmod 2^{64}$, the modular-add coupling chain, and SHAKE.
* The measurement shows that even the ablated map reaches ratio ≈ 0.5 by round 3. That is exactly why SAC is weak evidence: ARX designs with exploitable differential trails also pass SAC. Ablation results should therefore feed differential/linear trail searches (future work), not security claims.

## 3. Bit Independence Criterion (BIC)

For output bits $j\neq k$ and single-bit input flips, let $\delta_j,\delta_k\in\{0,1\}$ indicate whether those bits flip. BIC requires $\mathrm{corr}(\delta_j,\delta_k)\approx0$. We sample 256 pairs and report mean and max $|\phi|$ (the Pearson coefficient on indicators). For $n$ independent trials the null expectation is $\mathbb{E}|\phi| \approx \sqrt{2/(\pi n)}$, and the max over 256 pairs should stay within about $3.5/\sqrt{n}$.

## 4. Discrete Lyapunov exponent

A finite permutation cannot have a true Lyapunov exponent, since distances saturate. We use the standard finite-time surrogate in the Hamming metric:
$$\lambda_r = \frac{1}{r}\log_2\frac{\mathbb{E}[\mathrm{HD}_r]}{\mathrm{HD}_0},\qquad \mathrm{HD}_0 = 1 .$$
The informative value is $\lambda_1$, the expansion in the first round, before saturation at $\log_2 256 = 8$. After saturation $\lambda_r \approx 8/r$ is an artefact of the finite phase space. **It must not be read as "chaos persists".**

## 5. Orbit period / cycle-collapse detection (reduced-bit toy)

The full $2^{512}$ phase space cannot be enumerated. We build a **structurally identical toy**: $D=2$ words of 8 bits, so $N = 2^{16}$, with the same five layers (tabulated SHAKE perturbation, dyadic Baker with $s\in[1,7]$, odd-multiplier affine, rotate-add coupling, swap). We tabulate the full map and compute its functional-graph statistics.

| Statistic | Random permutation (reference) | Random mapping (reference) |
|---|---|---|
| image size | $N$ | $(1-e^{-1})N \approx 41{,}427$ |
| cyclic points | $N$ | $\sqrt{\pi N/2}\approx 321$ |
| number of cycles | $H_N \approx \ln N + \gamma \approx 11.7$ | $\approx \tfrac12\ln N$ |
| longest cycle | $\approx 0.6243\,N \approx 40{,}916$ | — |

**Interpretation.**
* A **bijection cannot collapse into an attractor**: every point is periodic. For a keyed bijection, the risk is instead an *anomalous* cycle structure, such as many short cycles or a strongly key-independent structure. Those would point to weak keys or slide/fixed-point attacks.
* **Cycle collapse** is the failure mode of *non-bijective*, finite-precision chaotic maps. We demonstrate it with the 16-bit fixed-point logistic map $x\mapsto 4x(1-x)$. Its image and attractor shrink by orders of magnitude, and this is the mechanism behind many historical breaks.

## 6. Quantum attack surface

### 6.1 Grover (generic search)
* **Key recovery.** With a known plaintext/ciphertext pair, Grover recovers a 256-bit key in $\approx \frac{\pi}{4}2^{128}$ evaluations of $F_K^{16}$. The circuit cost includes 16 SHAKE256 calls plus a SHAKE-based schedule, so the realistic depth-limited cost is well above $2^{128}$ gates. This is NIST Category-5-like *for the generic attack only*.
* **Trajectory inversion without the key.** Search over $|\mathcal{S}| = 2^{512}$ costs $2^{256}$, which is dominated by key search.
* **Tag forgery.** 256-bit SHAKE output: $2^{128}$ for Grover preimages and $2^{85}$ for BHT collisions. A collision does not give a forgery here, because the tag is keyed.

### 6.2 Simon / Kuwakado–Morii (superposition-query model)
Our round is Feistel-like in its perturbation half. Kuwakado–Morii (2010) showed that a **3-round Feistel** is distinguishable from random in polynomial time when the adversary can query $F_K$ *in superposition* (the Q2 model). Simon's algorithm finds the hidden period of $x\mapsto F(x\|\alpha)\oplus F(x\|\beta)$-style functions.
* **Our margin.** $R=16$ rounds, plus non-Feistel ARX coupling layers between the half steps, break the clean Feistel structure the attack needs. This is an argument, **not a proof**. The extended Q2 attacks (Ito et al., Leander–May Grover-meets-Simon) reach further rounds against plain Feistels.
* **Model note.** Q2 assumes the attacker queries the keyed device in quantum superposition. In the classical-query Q1 model, only Grover-type generic speedups are known against this structure.

### 6.3 Shor / abelian hidden subgroup (HSP) structure
The question is whether any secret is the period of a function over an abelian group.
* **Symmetric core.** The layers mix incompatible group structures: $\oplus$ on $\mathbb{F}_2^{64}$, $+$ and $\times$ on $\mathbb{Z}_{2^{64}}$, and the SHAKE permutation. We know of no homomorphism from the key or state into an abelian group in which the composition becomes a group action. *Empirical check:* the toy cycle structure (§5) matches a random permutation. A hidden cyclic-group action would instead show highly regular cycle lengths, for example all cycles of length dividing a group order.
* **Chebyshev KEM (negative control): YES, abelian HSP.** $T_n(x) = (\alpha^n+\alpha^{-n})/2$, so $n\mapsto T_n(x)$ is periodic with period $\mathrm{ord}(\alpha)$, which divides $p\pm1$. For the implemented $p = 2^{61}-1$:
  * $p+1 = 2^{61}$,
  * $p-1 = 2\cdot3^2\cdot5^2\cdot7\cdot11\cdot13\cdot31\cdot41\cdot61\cdot151\cdot331\cdot1321$.

  Both are completely smooth. **Classical Pohlig–Hellman recovers $a$ instantly, and Shor breaks every parameter size.** The KEM is **broken** and is kept only as a negative control and as plumbing for the FO transform.

### 6.4 What would be needed for a credible post-quantum chaotic KEM
1. An OW-CPA trapdoor whose public description is *not* a group action over an abelian group (to resist Shor/HSP) and *not* a low-degree polynomial system with linear skeleton (to resist Patarin/Gröbner/MinRank).
2. A reduction, ideally worst-case to average-case, from a studied problem.
3. Third-party cryptanalysis. None of these exists for the constructions here.

## 7. Further work (not yet implemented)
* Automated differential/linear trail search (MILP/SAT) on the ablated and full round functions.
* Integral / division-property analysis of the Baker + affine layers.
* Slide-attack checks across rounds (round keys are distinct, but the structure is self-similar).
* Constant-time verification with `dudect`-style timing tests. The present constant-time claims cover code structure only.
