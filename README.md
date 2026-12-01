# fractal-pqc-testbed

> ⚠️ **EXPERIMENTAL CRYPTANALYTIC TESTBED — NOT FOR PRODUCTION USE.**
> This repository studies whether *non-algebraic, chaos-based* hardness assumptions can be stated precisely enough to attack and measure. It makes **no security claims**. The included public-key KEM is **deliberately broken** and kept as a negative control.

A memory-safe (`#![forbid(unsafe_code)]`), integer-only Rust prototype of:

* a keyed **discrete generalized Baker's map / IFS** permutation on the extension-field vector space $\mathbb{F}_{2^4}^{128}$ (a 512-bit state; $\mathbb{F}_{2^4}=\mathbb{F}_2[x]/(x^4+x^3+x^2+x+1)$, with software CLMUL + reduction) and an exact trapdoor inverse;
* a **SHAKE256 keyed trajectory commitment chain** that authenticates the whole orbit;
* a **symmetric authenticated encryption** baseline built from both;
* a **Chebyshev-over-$\mathbb{F}_p$ commuting-map KEM** with a Fujisaki–Okamoto transform and implicit rejection. It is **broken** (Pohlig–Hellman/Shor) and exists to exercise the KEM plumbing and to illustrate the abelian hidden-subgroup failure mode;
* a **self-similar group KEM** (Basilica group via Mealy automata / wreath recursion, constant-time depth-12 tree portraits, Anshel–Anshel–Goldfeld commutator exchange, deterministic FO transform with zero decryption failures). Its security is **unproven and suspect** (doc 04 §5);
* a **statistical evaluation suite**: SAC/avalanche, BIC, entropy, a discrete Lyapunov estimate, reduced-space cycle structure, and a sponge-ablation study.

## Documentation

| Doc | Contents |
|---|---|
| [`docs/01_HARD_PROBLEM.md`](docs/01_HARD_PROBLEM.md) | The PDCTI problem, the round function, IND-CPA/INT-CTXT and FO IND-CCA2 games, asymmetric trapdoor candidates, and why they fail or remain open |
| [`docs/02_PROTOCOL_SPEC.md`](docs/02_PROTOCOL_SPEC.md) | Byte-level `KeyGen` / `Encrypt` / `Decrypt` / `Encaps` / `Decaps` / `VerifyChain`, plus KAT vectors |
| [`docs/03_CRYPTANALYSIS_FRAMEWORK.md`](docs/03_CRYPTANALYSIS_FRAMEWORK.md) | Metrics, ablation, toy cycle analysis, Grover / Simon (Kuwakado–Morii) / Shor attack surface |
| [`docs/04_GROUP_THEORETIC_KEM.md`](docs/04_GROUP_THEORETIC_KEM.md) | Self-similar groups, portraits, the AAG trapdoor, the FO KEM, threat analysis, Schreier-graph and length-attack results |

## Honest summary of findings

1. **Exact invertibility.** $F_K^{-R}(F_K^R(x)) = x$ for every key and state. This is checked by 1,000-case proptests in both directions, and floating point is banned from the core by a test.
2. **Diffusion is fast, and it is mostly not "chaos".** Full avalanche (0.500) is reached at $r=2$. The Baker layer, $\mathbb{F}_{2^4}$ constant multiplication and the XOR coupling chain are all GF(2)-linear. Nonlinearity comes only from the $\mathbb{F}_{2^4}$ inversion S-box (degree 3, differential uniformity 4) and SHAKE256. The no-sponge ablation saturates by $r\approx4$, which shows that SAC alone is weak evidence of security.
3. **No cycle collapse.** The toy-scale bijection has random-permutation cycle statistics, while the fixed-point logistic-map control collapses onto a 225-point attractor.
4. **No credible public-key trapdoor yet.** The Baker/IFS trapdoor is *symmetric*. The commuting-map KEM reduces to an abelian DLP and is broken. A hidden-morphism trapdoor IFS remains an open problem (doc 01 §5.2).
5. **The group-theoretic KEM is exact but not shown secure.** Decapsulation never fails (1,000/1,000 trials), and all 300 sampled ciphertext bit flips are rejected. But the depth-$K$ truncation is a finite 2-group with a faithful $2^K$-dimensional linear representation. Its Schreier graphs are fractal **non-expanders** (the spectral gap tends to 0). Polycyclic-presentation and linear-centralizer attacks remain open threats (doc 04 §5).

## Architecture

```
src/
  params.rs      sizes + domain-separation tags (single source of truth for docs/02)
  domain.rs      F_16 engine (CLMUL4, reduction mod x^4+x^3+x^2+x+1, Gf16, packed SWAR mul/inv);
                 StateVector<const D> = F_16^(16D) packed in [u64; D]: Zeroize, ConstantTimeEq
  bakers_map.rs  key schedule, dyadic Baker pair map, keyed F_16 S-box/IFS layer, XOR coupling chain,
                 Feistel sponge perturbation; exact round inverse
  hash_chain.rs  SHAKE256 keyed trajectory commitment + constant-time tag check
  kem.rs         Chebyshev T_n over F_(2^61-1), constant-time ladder, FO KEM w/ implicit rejection (BROKEN)
  scheme.rs      byte <-> F_16 coordinate mapper, Cipher (symmetric AE), seal/open hybrid KEM-DEM
  metrics.rs     avalanche/SAC, BIC, entropy, Lyapunov, toy permutation, orbit statistics
  rng.rs         deterministic SHAKE256 RNG for reproducible tests/experiments
  automata_core.rs  Mealy automata (Grigorchuk, Basilica), CT tree portraits: mul, inverse, conjugation, word evaluation
  trapdoor.rs       AAG simultaneous-conjugacy setup, non-backtracking CT random walks, shared commutator
  kem_scheme.rs     deterministic FO KEM with implicit rejection over the commutator exchange
  bin/fractal_cli.rs   `demo` and `analyze`
benches/crypto_bench.rs Criterion benchmarks
tests/properties.rs     proptest + avalanche thresholds + exhaustive tamper tests + KATs
tests/schreier_proof.rs group laws, 1,000-trial KEM correctness, implicit rejection, Schreier graphs, length attack
```

Hygiene: `#![forbid(unsafe_code)]`, secrets wrapped in `zeroize` (`ZeroizeOnDrop` / `Zeroizing`), `subtle` for tag/ciphertext comparison and KEM key selection, and a branch-free Chebyshev ladder. "Constant-time" here describes the *structure* of the code. It has not been validated with timing measurements (see doc 03 §7).

## Build, test, run

```bash
cargo build --release
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test --release
cargo run --release --bin fractal_cli -- demo
cargo run --release --bin fractal_cli -- analyze            # 10,000 trials, r = 1..=32
cargo test --release --test schreier_proof -- --nocapture  # Schreier / length-attack tables
cargo bench                                                 # Criterion
```

## Empirical results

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

## Security disclaimer

The constructions here have had no third-party cryptanalysis. They have no reduction to a studied problem, and in the KEM's case they are **known to be broken**. Use ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for anything real.

## License

MIT OR Apache-2.0.
