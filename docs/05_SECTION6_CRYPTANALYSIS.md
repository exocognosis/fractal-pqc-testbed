# 05 — Section 6 Cryptanalysis: the group KEM is broken

> This closes the four open questions of [`04_GROUP_THEORETIC_KEM.md`](04_GROUP_THEORETIC_KEM.md) §5. The result is **negative**: the self-similar group KEM is broken for arity `d = 2`. Code: `src/cryptanalysis/`. Reproduce with `cargo run --release --bin cryptanalysis`, which regenerates [`reports/section6_closure_report.md`](../reports/section6_closure_report.md) and its JSON. All randomness is a seeded `ChaCha20Rng`.

## Headline

A **portrait-lifting** attack recovers a working decapsulation key from the public key in time **linear in the tree size `2^K`**, which is the public-key bit length, at **100% success** across depths `K = 8..14`. Breaking a key costs about as much as one honest KEM operation:

| depth K | keygen | decaps | **attack (lift)** |
|---:|---:|---:|---:|
| 8 | 94 µs | 341 µs | **219 µs** |
| 10 | 399 µs | 732 µs | **349 µs** |
| 12 | 1153 µs | 1657 µs | **1288 µs** |

The KEM's "security parameter" `K` raises bandwidth and attack cost in lockstep and never opens a gap.

## Track 1 — Length-based attacks fail, but for the wrong reason (`src/cryptanalysis/lba_solver.rs`)

Beam search and simulated annealing over three surrogate cost metrics (sum of nucleus portrait depths; total active nodes; deepest-level Hamming weight) solve the simultaneous conjugacy problem only for trivially short secret walks:

| secret walk `L` | 1 | 2 | 4 | 8 | 16 | 32 |
|---|---:|---:|---:|---:|---:|---:|
| beam-search success | 1.00 | 1.00 | 1.00 | 0.75 | 0.08 | 0.00 |

By `L ≈ 8` the canonical portraits flatten every surrogate into a gradient-free "golf-course" landscape (the failure-case cost floor plateaus at ~100–130). The portrait normal form does hide word length. **But this is not security** — Track 2 breaks the same instances regardless of `L`, because it ignores length entirely.

## Track 2 — Portrait-lifting breaks the SCSP (`src/cryptanalysis/portrait_lifting.rs`)

Conjugacy in `Aut(T_K)` is solved by the wreath recursion directly on portraits. For `g = (g_0,g_1)a`, `h = (h_0,h_1)c`, a conjugator `p = (p_0,p_1)b` exists only if `a = c`, and then:

* `a = 0`: independent sub-conjugacies `(g_b, h_0)` and `(g_{1⊕b}, h_1)`;
* `a = 1`: one sub-conjugacy `(g_{1⊕b}∘g_b, h_1∘h_0)` for `p_0`, with `p_1 = g_b ∘ p_0 ∘ h_0⁻¹` forced.

The simultaneous problem is threaded over the whole public tuple, enumerating the (small) conjugator coset with a cap. Measured:

| depth K | portrait bits `2^K−1` | mean lift nodes | nodes / `2^K` | recovery |
|---:|---:|---:|---:|---:|
| 8 | 255 | 88 | 0.35 | 1.00 |
| 10 | 1023 | 57 | 0.06 | 1.00 |
| 12 | 4095 | 504 | 0.12 | 1.00 |
| 14 | 16383 | 7013 | 0.43 | 1.00 |

The recovered conjugator reproduces the entire public key, so it decapsulates — the attacker need not recover the exact secret word `X`, only any simultaneous conjugator. Correctness of the solver is checked against brute-force enumeration at `K = 3` and against constructed conjugate pairs up to `K = 8`. **Question 2 is closed in the negative: there is no lifting gap at `d = 2`.**

## Track 3 — Shallow-quotient leakage is structural, not a key oracle (`src/cryptanalysis/quotient_audit.rs`)

The abelianization of `Aut(T_K)` is `(C_2)^K` via the per-level parity homomorphisms `φ_l` (verified to be homomorphisms). The shared secret `S = [X,Y]` is a commutator, so `φ_l(S) = 0` for every level (measured: 100% of trials). A single-bit distinguisher therefore separates real shared secrets from **uniform** portraits easily (advantage ≈ 0.52–0.60), but against a matched **derived-subgroup** baseline the shallow advantage collapses (≈ 0.17). The shallow quotient leaks the deterministic fact "this is a commutator," not key bits. No derived-subgroup masking is needed, and none would help: the break is structural (Track 2).

## Track 4 — No secure parameter set (`src/cryptanalysis/parameter_sweep.rs`)

For `d = 2`, `|G_K| = 2^{2^K − 1}` and the leaf permutation representation has dimension `2^K` — both upper bounds on hardness, not lower bounds. The lift runs in `O(2^K)` = `O(pk-bit-length)`, so no `(K, m, L)` reaches a 128-bit margin. Raising arity to `d ≥ 3` enlarges `S_d` (non-solvable from `d = 5`) but leaves `G_K ≤ [S_d]^{≀K}` linear of dimension `≤ d^K`, with the same recursive conjugacy; a `d ≥ 3` engine is future work, but nothing here suggests it changes the asymptotics.

## What remains open

Nothing is salvaged. The construction has no reduction to a studied hard problem and is empirically broken at `d = 2`. The honest contribution of this track is the negative result and the tooling to measure it. For real key establishment use ML-KEM (FIPS 203).
