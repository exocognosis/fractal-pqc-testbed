<div align="center">

# 🌀 fractal-pqc-testbed

### Can chaos, fractals and self-similar groups carry public-key cryptography?
#### A memory-safe Rust laboratory that builds these ideas exactly, then tries to break them.

[![CI](https://github.com/exocognosis/fractal-pqc-testbed/actions/workflows/ci.yml/badge.svg)](https://github.com/exocognosis/fractal-pqc-testbed/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-stable-orange?logo=rust)
![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)
![no floats in core](https://img.shields.io/badge/floating%20point-banned%20in%20core-blueviolet)
![status](https://img.shields.io/badge/status-concluded%20%C2%B7%20archived-lightgrey)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#️-security-disclaimer--license)

</div>

> 🏁 **Concluded and archived.** All constructions in this repository are broken or have no security argument. The self-similar group KEM falls to a portrait-lifting attack that recovers keys in time linear in the public-key size ([`docs/05`](docs/05_SECTION6_CRYPTANALYSIS.md)). The repository is kept read-only as a reproducible negative result and as an attack-tooling reference.

---

Chaos-based and "fractal" cryptography has a seductive pitch: stretching and folding mixes bits the way a baker kneads dough, self-similar structure looks endlessly complex, and none of it is a lattice. It also has a long history of broken ciphers. Floating-point orbits collapse onto short cycles, "chaotic" layers turn out to be linear, and elegant trapdoors reduce to problems that Shor's algorithm or a textbook attack solves.

**This repository takes those ideas seriously enough to falsify them.** Every construction is implemented *exactly*: integer and finite-field arithmetic only, bijections with provable inverses, constant-time code paths, and zero decryption failures. Each one then faces a measurement suite designed to expose its weaknesses. Positive results are reported as weak evidence; negative results are reported as findings.

> 📄 **New here?** Start with the 4-page [**Research Briefer: Fractal Group-Theoretic Cryptography (PDF)**](docs/Fractal_Group-Theoretic_KEM_Research_Briefer.pdf). It covers the motivation, wreath recursion, the SCSP trapdoor, a comparison with lattice and MQ approaches, and the open questions.

> ⚠️ **Research testbed. Not for production. No security claims.** One of the KEMs is *deliberately* broken and kept as a negative control. For real systems use ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).

## 🔬 Three experiments in one crate

| | Experiment | Math | Verdict |
|---|---|---|---|
| 🥐 | **Discrete Baker's map cipher** | Generalized Baker's map / IFS on $\mathbb{F}_{2^4}^{128}$, with $\mathbb{F}_{2^4}=\mathbb{F}_2[x]/(x^4+x^3+x^2+x+1)$, an S-box layer, a coupled-lattice chain and a SHAKE256 trajectory commitment | Exact and fast-diffusing, but the "chaos" layers are GF(2)-linear. The trapdoor is **symmetric only** |
| 🔁 | **Commuting-map KEM** | Chebyshev polynomials $T_a(T_b(x)) = T_{ab}(x)$ over $\mathbb{F}_p$, wrapped in a Fujisaki–Okamoto transform | **Broken on purpose.** It is an abelian discrete log: Pohlig–Hellman breaks it classically and Shor breaks it quantumly |
| 🌳 | **Self-similar group KEM** | Basilica group $\mathrm{IMG}(z^2-1)$ built from Mealy automata, wreath recursion $g=(g_0,g_1)\sigma$, AAG commutator exchange on canonical tree portraits | **Broken.** A portrait-lifting attack recovers a working key in time linear in the public-key size, at 100% success (see below) |

```mermaid
flowchart LR
    subgraph Chaos["🥐 Chaotic dynamics"]
        B["Baker's map<br/>stretch &amp; fold"] --> S["F₁₆ S-box<br/>(x+a)⁻¹·c"] --> C["Coupled lattice<br/>chain"]
    end
    subgraph Groups["🌳 Self-similar groups"]
        M["Mealy automata<br/>a=(1,b), b=(1,a)σ"] --> P["Tree portraits<br/>depth 12"] --> X["Commutator<br/>[X,Y]"]
    end
    Chaos --> H["SHAKE256 commitment<br/>+ FO transform"]
    Groups --> H
    H --> K["KEM / AEAD"]
    K --> A["📊 Cryptanalysis suite<br/>SAC · BIC · Lyapunov · cycles<br/>Schreier graphs · length attacks"]
```

## ✨ Highlights

- **Fractal Schreier graphs, measured.** The Grigorchuk group's level-$k$ Schreier graph is a path of $2^k$ vertices, and Basilica's is a Julia-set-like graph with diameter growing as $\approx 2^{k/2}$. Their spectral gaps fall to 0, so neither family is an expander, exactly as amenability predicts.
- **Cycle collapse, demonstrated.** A 16-bit fixed-point logistic map collapses 65,536 states onto a **225-point attractor**. The toy bijection keeps random-permutation cycle statistics.
- **"How much is really chaos?"** An ablation removes the sponge layer and isolates the Baker / $\mathbb{F}_{16}$ dynamics. Full avalanche still arrives within 4 rounds, which is why the avalanche criterion is treated as *necessary, not sufficient*.
- **Length-based attacks on tree automorphisms.** A greedy Myasnikov–Ushakov-style reducer recovers 100% of 1-letter conjugators and 0% at length ≥ 16. The canonical portraits hide word length.
- **Hygiene throughout.** `#![forbid(unsafe_code)]`, `zeroize` on every secret, `subtle` for comparisons and selections, branch-free field and tree arithmetic, known-answer vectors, and proptest-checked invertibility.

## 🚀 Quick start

```bash
git clone https://github.com/exocognosis/fractal-pqc-testbed && cd fractal-pqc-testbed
cargo run --release --bin fractal_cli -- demo      # keygen → encrypt → tamper test → decrypt
cargo run --release --bin fractal_cli -- analyze   # 10,000-trial diffusion / cycle-structure report
cargo test --release --test schreier_proof -- --nocapture   # Schreier graphs & length attacks
cargo run --release --bin cryptanalysis            # Section-6 attack suite → reports/
cargo run --release --example group_kem            # self-similar group KEM round trip
cargo bench                                        # Criterion benchmarks
```

Use the self-similar group KEM as a library:

```rust
use fractal_pqc_testbed::kem_scheme::{keygen, encapsulate, decapsulate};
use rand_core::OsRng;

let (pk, sk) = keygen(&mut OsRng);
let (ct, ss_sender) = encapsulate(&pk, &[42u8; 32]);  // deterministic FO encapsulation
let ss_receiver = decapsulate(&sk, &pk, &ct);         // exact: never fails on valid input
assert_eq!(ss_sender.0, ss_receiver.0);
```

## 📚 Documentation

| Doc | What's inside |
|---|---|
| 📄 [**Research Briefer (PDF)**](docs/Fractal_Group-Theoretic_KEM_Research_Briefer.pdf) | Four-page overview of the fractal group-theoretic KEM: motivation, foundations, protocol, paradigm comparison, roadmap and references |
| [`01_HARD_PROBLEM.md`](docs/01_HARD_PROBLEM.md) | The PDCTI problem, the round function, IND-CPA / INT-CTXT / FO IND-CCA2 games, and why chaotic trapdoors fail or stay open |
| [`02_PROTOCOL_SPEC.md`](docs/02_PROTOCOL_SPEC.md) | Byte-level algorithms, $\mathbb{F}_{2^4}$ CLMUL arithmetic, and KAT vectors |
| [`03_CRYPTANALYSIS_FRAMEWORK.md`](docs/03_CRYPTANALYSIS_FRAMEWORK.md) | SAC/BIC, Lyapunov estimates, ablation, toy cycle analysis, and the Grover / Simon / Shor attack surface |
| [`04_GROUP_THEORETIC_KEM.md`](docs/04_GROUP_THEORETIC_KEM.md) | Wreath recursion, constant-time portraits, the AAG trapdoor, the threat model, Schreier-graph data |
| [`05_SECTION6_CRYPTANALYSIS.md`](docs/05_SECTION6_CRYPTANALYSIS.md) | The portrait-lifting break, length-based-attack saturation, shallow-quotient leakage, and the concrete-security verdict |

## 🧭 Honest summary of findings

1. **Exact invertibility.** $F_K^{-R}(F_K^{R}(x)) = x$ for every key and state, checked by 1,000-case proptests in both directions. Floating point is banned from the core, and a test enforces it.
2. **Diffusion is fast, and it is mostly not "chaos".** Avalanche hits 0.500 at round 2. The Baker layer, $\mathbb{F}_{16}$ scaling and XOR coupling are all GF(2)-linear; nonlinearity comes only from the $\mathbb{F}_{16}$ inversion S-box and SHAKE256.
3. **No cycle collapse** in the bijections, unlike the logistic-map control.
4. **No credible public-key trapdoor from chaos yet.** The Baker trapdoor is symmetric, the commuting-map KEM is a discrete log, and a hidden-morphism IFS trapdoor is an open problem.
5. **The group KEM is exact — and broken.** It decapsulates 1,000 of 1,000 trials and rejects every sampled bit flip, but a **portrait-lifting attack** (wreath-recursion conjugacy) recovers a working decapsulation key from the public key in time *linear in the public-key size*, at **100% success** across $K = 8..14$. Breaking a key costs about as much as one honest KEM operation. The depth-$K$ quotient is a finite 2-group, and hiding word length (which defeats length-based attacks) does nothing against the structural lift. See [`docs/05`](docs/05_SECTION6_CRYPTANALYSIS.md) and [`reports/`](reports/section6_closure_report.md).

## 🧩 Open problems: where you can help

- ~~**Break the group KEM.**~~ ✅ Done — see [`docs/05`](docs/05_SECTION6_CRYPTANALYSIS.md): portrait-lifting recovers a key in linear time. Can a *non-contracting* arity-$d\ge3$ automaton with no small faithful linear representation of its depth-$K$ quotient avoid it? (Open.)
- **Differential and linear trail search** (MILP or SAT) on the Baker + $\mathbb{F}_{16}$ S-box round, with and without the sponge layer.
- **A non-abelian self-similar group whose finite quotients resist linear algebra.** Does one exist with efficient portraits?
- **A trapdoor IFS with a hidden attractor morphism** that is publicly evaluable without iO and is not an MQ system in disguise.
- **Timing validation** with `dudect` to confirm the constant-time structure empirically.

Issues and pull requests that *break* something are especially welcome.

## 🏗️ Architecture

```
src/
  domain.rs          F₁₆ engine: CLMUL4, reduction mod x⁴+x³+x²+x+1, SWAR mul/inv; StateVector
  bakers_map.rs      key schedule, dyadic Baker map, F₁₆ S-box/IFS layer, coupling chain, sponge perturbation
  hash_chain.rs      SHAKE256 keyed trajectory commitment
  scheme.rs          byte ↔ F₁₆ mapper, symmetric AEAD, hybrid seal/open
  kem.rs             Chebyshev-over-F_p FO KEM (BROKEN negative control)
  automata_core.rs   Mealy automata (Grigorchuk, Basilica), constant-time tree portraits
  trapdoor.rs        AAG simultaneous-conjugacy setup, non-backtracking random walks
  kem_scheme.rs      deterministic FO KEM over the commutator exchange
  cryptanalysis/     Section-6 attack suite: lba_solver, portrait_lifting, quotient_audit, parameter_sweep
  metrics.rs         avalanche, BIC, entropy, Lyapunov, toy permutation, orbit statistics
  bin/fractal_cli.rs  `demo` and `analyze`
  bin/cryptanalysis.rs  runs the attack suite, writes reports/section6_closure_report.{md,json}
tests/               proptest invertibility, tamper rejection, KATs, Schreier & group-law suite
benches/             Criterion benchmarks (crypto_bench, cryptanalysis_bench)
reports/             generated Section-6 closure report (Markdown + JSON)
```

## 📊 Empirical results

The output below is from `cargo run --release --bin fractal_cli -- analyze`, captured verbatim. It is deterministic for the given seed.

#### Avalanche / diffusion profile

D = 8 words (512 bits), 10000 trials per column, seed `fractal-pqc-testbed/analyze/v1`. Ratio = flipped output bits / 512. Target 0.500.

| r | input-flip mean | std | min | max | key-flip mean | λ_eff (bits/round) | ablation: no-sponge input-flip mean | ablation λ_eff |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.2657 | 0.2366 | 0.0117 | 0.6484 | 0.4999 | 7.088 | 0.0230 | 3.556 |
| 2 | 0.5001 | 0.0315 | 0.3535 | 0.6387 | 0.5002 | 4.000 | 0.1491 | 3.127 |
| 3 | 0.4994 | 0.0221 | 0.4082 | 0.5918 | 0.5000 | 2.666 | 0.4233 | 2.587 |
| 4 | 0.5000 | 0.0221 | 0.4199 | 0.5801 | 0.5000 | 2.000 | 0.4980 | 1.999 |
| 5 | 0.5000 | 0.0220 | 0.4180 | 0.5781 | 0.5004 | 1.600 | 0.5002 | 1.600 |
| 6 | 0.5001 | 0.0219 | 0.4043 | 0.5840 | 0.5001 | 1.333 | 0.5002 | 1.333 |
| 7 | 0.4998 | 0.0222 | 0.3984 | 0.5781 | 0.5002 | 1.143 | 0.5001 | 1.143 |
| 8 | 0.5003 | 0.0221 | 0.4180 | 0.5938 | 0.4998 | 1.000 | 0.4997 | 1.000 |
| 9 | 0.5004 | 0.0221 | 0.4219 | 0.5977 | 0.5002 | 0.889 | 0.5004 | 0.889 |
| 10 | 0.5002 | 0.0224 | 0.4180 | 0.5898 | 0.5001 | 0.800 | 0.4999 | 0.800 |
| 11 | 0.5000 | 0.0220 | 0.4062 | 0.5820 | 0.5000 | 0.727 | 0.4998 | 0.727 |
| 12 | 0.5002 | 0.0223 | 0.4121 | 0.5840 | 0.4998 | 0.667 | 0.5000 | 0.667 |
| 13 | 0.4998 | 0.0221 | 0.4141 | 0.5859 | 0.5000 | 0.615 | 0.5000 | 0.615 |
| 14 | 0.5003 | 0.0221 | 0.4023 | 0.5898 | 0.5004 | 0.571 | 0.4999 | 0.571 |
| 15 | 0.5000 | 0.0220 | 0.4219 | 0.5840 | 0.5002 | 0.533 | 0.5001 | 0.533 |
| 16 | 0.5001 | 0.0221 | 0.4160 | 0.5781 | 0.5003 | 0.500 | 0.5002 | 0.500 |
| 17 | 0.4999 | 0.0220 | 0.4102 | 0.5801 | 0.5001 | 0.471 | 0.4999 | 0.471 |
| 18 | 0.5001 | 0.0225 | 0.4180 | 0.5977 | 0.4999 | 0.444 | 0.4998 | 0.444 |
| 19 | 0.5001 | 0.0218 | 0.4238 | 0.5781 | 0.4997 | 0.421 | 0.4999 | 0.421 |
| 20 | 0.5001 | 0.0223 | 0.4180 | 0.5859 | 0.5005 | 0.400 | 0.5000 | 0.400 |
| 21 | 0.5003 | 0.0222 | 0.4121 | 0.5859 | 0.4999 | 0.381 | 0.5000 | 0.381 |
| 22 | 0.5001 | 0.0222 | 0.4160 | 0.5840 | 0.4998 | 0.364 | 0.4998 | 0.364 |
| 23 | 0.5001 | 0.0223 | 0.4160 | 0.5859 | 0.4999 | 0.348 | 0.5002 | 0.348 |
| 24 | 0.4998 | 0.0220 | 0.4082 | 0.5840 | 0.4999 | 0.333 | 0.5002 | 0.333 |
| 25 | 0.5001 | 0.0222 | 0.4160 | 0.5938 | 0.4998 | 0.320 | 0.5001 | 0.320 |
| 26 | 0.5006 | 0.0221 | 0.4141 | 0.5762 | 0.5000 | 0.308 | 0.5000 | 0.308 |
| 27 | 0.5000 | 0.0221 | 0.4199 | 0.5879 | 0.5006 | 0.296 | 0.5002 | 0.296 |
| 28 | 0.4999 | 0.0220 | 0.4238 | 0.5840 | 0.4998 | 0.286 | 0.5003 | 0.286 |
| 29 | 0.5000 | 0.0222 | 0.4082 | 0.5820 | 0.5000 | 0.276 | 0.4999 | 0.276 |
| 30 | 0.5001 | 0.0220 | 0.4277 | 0.5801 | 0.5001 | 0.267 | 0.5004 | 0.267 |
| 31 | 0.4999 | 0.0218 | 0.4062 | 0.5918 | 0.4999 | 0.258 | 0.5000 | 0.258 |
| 32 | 0.4997 | 0.0221 | 0.4199 | 0.5840 | 0.4999 | 0.250 | 0.5004 | 0.250 |

#### Bit Independence Criterion (R = 16)

| trials | sampled pairs | mean abs(phi) | max abs(phi) | ideal mean abs(phi) ≈ sqrt(2/(πn)) |
|---:|---:|---:|---:|---:|
| 2000 | 256 | 0.0171 | 0.0611 | 0.0178 |

#### Ciphertext byte entropy

Counter plaintexts 0..16384, R = 16: H = 7.99981 bits/byte over 1048576 bytes (ideal 8.0).

#### Reduced-space orbit structure (toy D = 2, 8-bit words, N = 65,536)

Random-permutation reference: cycles ≈ 11.7, longest ≈ 40916. Random-mapping reference: cyclic points ≈ 321.

| map | image size | cyclic points | cycles | longest cycle | fixed points |
|---|---:|---:|---:|---:|---:|
| toy chaotic bijection, R = 1 | 65536 | 65536 | 14 | 52631 | 1 |
| toy chaotic bijection, R = 2 | 65536 | 65536 | 18 | 33301 | 2 |
| toy chaotic bijection, R = 4 | 65536 | 65536 | 12 | 27368 | 1 |
| toy chaotic bijection, R = 8 | 65536 | 65536 | 14 | 21072 | 1 |
| toy chaotic bijection, R = 16 | 65536 | 65536 | 16 | 24269 | 0 |
| fixed-point logistic map 4x(1-x) (control) | 28672 | 225 | 6 | 119 | 2 |

### Benchmarks

`cargo bench -- --quick` on the development machine (Apple Silicon, rustc 1.99.1). The median is shown in brackets with the confidence interval.

```
keygen/symmetric_key_schedule
                        time:   [8.1217 µs 8.2135 µs 8.2365 µs]
keygen/kem_keygen       time:   [591.34 ns 595.77 ns 613.51 ns]
trajectory/forward_diffusion_R16
                        time:   [10.085 µs 10.091 µs 10.114 µs]
                        thrpt:  [6.0347 MiB/s 6.0485 MiB/s 6.0520 MiB/s]
trajectory/inverse_recovery_R16
                        time:   [10.216 µs 10.222 µs 10.247 µs]
                        thrpt:  [5.9562 MiB/s 5.9709 MiB/s 5.9745 MiB/s]
symmetric/encrypt       time:   [19.657 µs 19.667 µs 19.669 µs]
                        thrpt:  [1.5515 MiB/s 1.5517 MiB/s 1.5525 MiB/s]
symmetric/decrypt       time:   [30.146 µs 30.181 µs 30.190 µs]
                        thrpt:  [1.0109 MiB/s 1.0111 MiB/s 1.0123 MiB/s]
kem/encaps              time:   [2.6791 µs 2.6801 µs 2.6803 µs]
kem/decaps              time:   [3.8161 µs 3.8161 µs 3.8161 µs]
group_kem_basilica_K12/keygen
                        time:   [1.5248 ms 1.5256 ms 1.5288 ms]
group_kem_basilica_K12/encapsulate
                        time:   [989.37 µs 993.20 µs 1.0085 ms]
group_kem_basilica_K12/decapsulate
                        time:   [1.5584 ms 1.5607 ms 1.5613 ms]
```

The cost is dominated by SHAKE256: one call per round in the perturbation layer, and one per state in the commitment chain. Decryption runs the trajectory twice (inverse, then the re-committed forward pass).

## 📖 Further reading

- R. Grigorchuk, *On Burnside's problem on periodic groups* (1980), and V. Nekrashevych, *Self-Similar Groups* (AMS, 2005)
- R. Grigorchuk, A. Żuk, *On a torsion-free weakly branch group defined by a three state automaton* (the Basilica group, 2002)
- I. Anshel, M. Anshel, D. Goldfeld, *An algebraic method for public-key cryptography* (1999)
- A. Myasnikov, A. Ushakov, *Length based attack and braid groups* (2007); B. Tsaban, *Polynomial-time solutions of computational problems in noncommutative-algebraic cryptography* (2015)
- J. Fridrich, *Symmetric ciphers based on two-dimensional chaotic maps* (1998); G. Alvarez, S. Li, *Some basic cryptographic requirements for chaos-based cryptosystems* (2006)
- D. Hofheinz, K. Hövelmanns, E. Kiltz, *A modular analysis of the Fujisaki–Okamoto transformation* (2017)

## 📝 Citing

```bibtex
@software{fractal_pqc_testbed,
  title  = {fractal-pqc-testbed: an exact, falsifiable laboratory for chaos- and self-similar-group-based cryptography},
  url    = {https://github.com/exocognosis/fractal-pqc-testbed},
  year   = {2026}
}
```

## ⚖️ Security disclaimer & license

None of these constructions has had third-party cryptanalysis, and none has a reduction to a studied hard problem. One is **known to be broken**. Treat everything here as a research artefact.

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
