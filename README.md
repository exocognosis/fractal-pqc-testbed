# fractal-pqc-testbed

> ⚠️ **EXPERIMENTAL CRYPTANALYTIC TESTBED — NOT FOR PRODUCTION USE.**
> This repository studies whether *non-algebraic, chaos-based* hardness assumptions can be stated precisely enough to attack and measure. It makes **no security claims**. The included public-key KEM is **deliberately broken** and kept as a negative control.

A memory-safe (`#![forbid(unsafe_code)]`), integer-only Rust prototype of:

* a keyed **discrete generalized Baker's map / IFS** permutation on $(\mathbb{Z}_{2^{64}})^8$ (a 512-bit state) with an exact trapdoor inverse;
* a **SHAKE256 keyed trajectory commitment chain** that authenticates the whole orbit;
* a **symmetric authenticated encryption** baseline built from both;
* a **Chebyshev-over-$\mathbb{F}_p$ commuting-map KEM** with a Fujisaki–Okamoto transform and implicit rejection. It is **broken** (Pohlig–Hellman/Shor) and exists to exercise the KEM plumbing and to illustrate the abelian hidden-subgroup failure mode;
* a **statistical evaluation suite**: SAC/avalanche, BIC, entropy, a discrete Lyapunov estimate, reduced-space cycle structure, and a sponge-ablation study.

## Documentation

| Doc | Contents |
|---|---|
| [`docs/01_HARD_PROBLEM.md`](docs/01_HARD_PROBLEM.md) | The PDCTI problem, the round function, IND-CPA/INT-CTXT and FO IND-CCA2 games, asymmetric trapdoor candidates, and why they fail or remain open |
| [`docs/02_PROTOCOL_SPEC.md`](docs/02_PROTOCOL_SPEC.md) | Byte-level `KeyGen` / `Encrypt` / `Decrypt` / `Encaps` / `Decaps` / `VerifyChain`, plus KAT vectors |
| [`docs/03_CRYPTANALYSIS_FRAMEWORK.md`](docs/03_CRYPTANALYSIS_FRAMEWORK.md) | Metrics, ablation, toy cycle analysis, Grover / Simon (Kuwakado–Morii) / Shor attack surface |

## Honest summary of findings

1. **Exact invertibility.** $F_K^{-R}(F_K^R(x)) = x$ for every key and state. This is checked by 1,000-case proptests in both directions, and floating point is banned from the core by a test.
2. **Diffusion is fast, and it is mostly not "chaos".** Full avalanche (0.500) is reached at $r=2$. The Baker layer is a GF(2)-linear bit permutation, so it has zero Hamming-metric expansion. Nonlinearity comes from the modular add/multiply carries and SHAKE256. The no-sponge ablation also saturates by $r=3$, which shows that SAC alone is weak evidence of security.
3. **No cycle collapse.** The toy-scale bijection has random-permutation cycle statistics, while the fixed-point logistic-map control collapses onto a 225-point attractor.
4. **No public-key trapdoor yet.** The Baker/IFS trapdoor is *symmetric*. The commuting-map KEM reduces to an abelian DLP and is broken. A hidden-morphism trapdoor IFS remains an open problem (doc 01 §5.2).

## Architecture

```
src/
  params.rs      sizes + domain-separation tags (single source of truth for docs/02)
  domain.rs      StateVector<const D> over [u64; D]: Zeroize, ConstantTimeEq, redacted Debug
  bakers_map.rs  key schedule, dyadic Baker pair map, keyed affine IFS, coupling chain,
                 Feistel sponge perturbation; exact round inverse
  hash_chain.rs  SHAKE256 keyed trajectory commitment + constant-time tag check
  kem.rs         Chebyshev T_n over F_(2^61-1), constant-time ladder, FO KEM w/ implicit rejection (BROKEN)
  scheme.rs      Cipher (symmetric AE), seal/open hybrid KEM-DEM
  metrics.rs     avalanche/SAC, BIC, entropy, Lyapunov, toy permutation, orbit statistics
  rng.rs         deterministic SHAKE256 RNG for reproducible tests/experiments
  bin/fractal_cli.rs   `demo` and `analyze`
benches/crypto_bench.rs Criterion benchmarks
tests/properties.rs     proptest + avalanche thresholds + exhaustive tamper tests + KATs
```

Hygiene: `#![forbid(unsafe_code)]`, secrets wrapped in `zeroize` (`ZeroizeOnDrop` / `Zeroizing`), `subtle` for tag/ciphertext comparison and KEM key selection, and a branch-free Chebyshev ladder. "Constant-time" here describes the *structure* of the code. It has not been validated with timing measurements (see doc 03 §7).

## Build, test, run

```bash
cargo build --release
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test --release
cargo run --release --bin fractal_cli -- demo
cargo run --release --bin fractal_cli -- analyze            # 10,000 trials, r = 1..=32
cargo bench                                                 # Criterion
```

## Empirical results

The output below is from `cargo run --release --bin fractal_cli -- analyze`, captured verbatim. It is deterministic for the given seed.

#### Avalanche / diffusion profile

D = 8 words (512 bits), 10000 trials per column, seed `fractal-pqc-testbed/analyze/v1`. Ratio = flipped output bits / 512. Target 0.500.

| r | input-flip mean | std | min | max | key-flip mean | λ_eff (bits/round) | ablation: no-sponge input-flip mean | ablation λ_eff |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.3742 | 0.1601 | 0.0117 | 0.5918 | 0.5000 | 7.582 | 0.1827 | 6.547 |
| 2 | 0.4998 | 0.0229 | 0.4082 | 0.5938 | 0.5004 | 4.000 | 0.4656 | 3.949 |
| 3 | 0.4999 | 0.0221 | 0.4082 | 0.5859 | 0.5001 | 2.667 | 0.4998 | 2.667 |
| 4 | 0.5003 | 0.0222 | 0.4199 | 0.6016 | 0.5003 | 2.000 | 0.5001 | 2.000 |
| 5 | 0.5001 | 0.0222 | 0.4297 | 0.5840 | 0.4996 | 1.600 | 0.5004 | 1.600 |
| 6 | 0.5001 | 0.0225 | 0.4141 | 0.5859 | 0.5002 | 1.333 | 0.5000 | 1.333 |
| 7 | 0.5001 | 0.0222 | 0.4160 | 0.5781 | 0.5000 | 1.143 | 0.5002 | 1.143 |
| 8 | 0.5003 | 0.0225 | 0.4141 | 0.5996 | 0.5001 | 1.000 | 0.5000 | 1.000 |
| 9 | 0.4998 | 0.0221 | 0.4102 | 0.5840 | 0.4999 | 0.889 | 0.5003 | 0.889 |
| 10 | 0.4999 | 0.0219 | 0.4219 | 0.5938 | 0.4997 | 0.800 | 0.5001 | 0.800 |
| 11 | 0.4997 | 0.0223 | 0.3965 | 0.5879 | 0.5002 | 0.727 | 0.5002 | 0.727 |
| 12 | 0.4999 | 0.0219 | 0.4258 | 0.5781 | 0.5002 | 0.667 | 0.5000 | 0.667 |
| 13 | 0.4995 | 0.0221 | 0.4043 | 0.5781 | 0.4996 | 0.615 | 0.4996 | 0.615 |
| 14 | 0.4997 | 0.0220 | 0.4258 | 0.5820 | 0.4999 | 0.571 | 0.4999 | 0.571 |
| 15 | 0.5001 | 0.0222 | 0.4121 | 0.5840 | 0.4998 | 0.533 | 0.4999 | 0.533 |
| 16 | 0.5000 | 0.0218 | 0.4199 | 0.5879 | 0.4999 | 0.500 | 0.5002 | 0.500 |
| 17 | 0.4995 | 0.0222 | 0.4141 | 0.5820 | 0.5003 | 0.471 | 0.5002 | 0.471 |
| 18 | 0.4999 | 0.0220 | 0.4219 | 0.5918 | 0.5000 | 0.444 | 0.4998 | 0.444 |
| 19 | 0.4998 | 0.0221 | 0.4023 | 0.5918 | 0.5001 | 0.421 | 0.4999 | 0.421 |
| 20 | 0.5003 | 0.0222 | 0.4102 | 0.5879 | 0.5002 | 0.400 | 0.4996 | 0.400 |
| 21 | 0.5000 | 0.0221 | 0.4102 | 0.5840 | 0.4999 | 0.381 | 0.5002 | 0.381 |
| 22 | 0.5004 | 0.0218 | 0.4219 | 0.5859 | 0.4997 | 0.364 | 0.4999 | 0.364 |
| 23 | 0.4999 | 0.0221 | 0.4121 | 0.5801 | 0.5000 | 0.348 | 0.5001 | 0.348 |
| 24 | 0.4998 | 0.0218 | 0.4160 | 0.5742 | 0.5005 | 0.333 | 0.5003 | 0.333 |
| 25 | 0.5000 | 0.0221 | 0.4141 | 0.5820 | 0.5001 | 0.320 | 0.5003 | 0.320 |
| 26 | 0.4999 | 0.0217 | 0.4062 | 0.5762 | 0.4999 | 0.308 | 0.5003 | 0.308 |
| 27 | 0.5001 | 0.0223 | 0.4160 | 0.5859 | 0.5005 | 0.296 | 0.5000 | 0.296 |
| 28 | 0.4999 | 0.0223 | 0.4199 | 0.5898 | 0.5001 | 0.286 | 0.5001 | 0.286 |
| 29 | 0.5001 | 0.0221 | 0.4062 | 0.5938 | 0.4996 | 0.276 | 0.5005 | 0.276 |
| 30 | 0.5000 | 0.0224 | 0.4180 | 0.5801 | 0.4999 | 0.267 | 0.5002 | 0.267 |
| 31 | 0.4999 | 0.0223 | 0.4180 | 0.5762 | 0.5001 | 0.258 | 0.5001 | 0.258 |
| 32 | 0.4999 | 0.0221 | 0.4141 | 0.5918 | 0.4999 | 0.250 | 0.4997 | 0.250 |

#### Bit Independence Criterion (R = 16)

| trials | sampled pairs | mean abs(phi) | max abs(phi) | ideal mean abs(phi) ≈ sqrt(2/(πn)) |
|---:|---:|---:|---:|---:|
| 2000 | 256 | 0.0177 | 0.0668 | 0.0178 |

#### Ciphertext byte entropy

Counter plaintexts 0..16384, R = 16: H = 7.99982 bits/byte over 1048576 bytes (ideal 8.0).

#### Reduced-space orbit structure (toy D = 2, 8-bit words, N = 65,536)

Random-permutation reference: cycles ≈ 11.7, longest ≈ 40916. Random-mapping reference: cyclic points ≈ 321.

| map | image size | cyclic points | cycles | longest cycle | fixed points |
|---|---:|---:|---:|---:|---:|
| toy chaotic bijection, R = 1 | 65536 | 65536 | 14 | 52219 | 1 |
| toy chaotic bijection, R = 2 | 65536 | 65536 | 10 | 42445 | 0 |
| toy chaotic bijection, R = 4 | 65536 | 65536 | 12 | 28565 | 0 |
| toy chaotic bijection, R = 8 | 65536 | 65536 | 10 | 32331 | 1 |
| toy chaotic bijection, R = 16 | 65536 | 65536 | 16 | 57036 | 0 |
| fixed-point logistic map 4x(1-x) (control) | 28672 | 225 | 6 | 119 | 2 |

### Benchmarks

`cargo bench -- --quick` on the development machine (Apple Silicon, rustc 1.99.1). The median is shown in brackets with the confidence interval.

```
keygen/symmetric_key_schedule
                        time:   [4.0521 µs 4.0665 µs 4.0701 µs]
keygen/kem_keygen       time:   [571.42 ns 571.87 ns 571.99 ns]
trajectory/forward_diffusion_R16
                        time:   [5.4426 µs 5.4575 µs 5.5169 µs]
                        thrpt:  [11.063 MiB/s 11.184 MiB/s 11.214 MiB/s]
trajectory/inverse_recovery_R16
                        time:   [5.4950 µs 5.5007 µs 5.5233 µs]
                        thrpt:  [11.051 MiB/s 11.096 MiB/s 11.107 MiB/s]
symmetric/encrypt       time:   [15.107 µs 15.117 µs 15.155 µs]
                        thrpt:  [2.0137 MiB/s 2.0188 MiB/s 2.0201 MiB/s]
symmetric/decrypt       time:   [20.823 µs 20.840 µs 20.910 µs]
                        thrpt:  [1.4595 MiB/s 1.4644 MiB/s 1.4656 MiB/s]
kem/encaps              time:   [2.7249 µs 2.7367 µs 2.7839 µs]
kem/decaps              time:   [3.9641 µs 3.9692 µs 3.9897 µs]
```

The cost is dominated by SHAKE256: one call per round in the perturbation layer, and one per state in the commitment chain. Decryption runs the trajectory twice (inverse, then the re-committed forward pass).

## Security disclaimer

The constructions here have had no third-party cryptanalysis. They have no reduction to a studied problem, and in the KEM's case they are **known to be broken**. Use ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for anything real.

## License

MIT OR Apache-2.0.
