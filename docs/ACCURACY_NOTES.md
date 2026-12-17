# Accuracy notes

What was measured, how, and what is missed. Version 0.5.0, December 2026.

## Public benchmark

[CBOM-Benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark), commit `c69a7a0`:
634 files with listed answers.

| Set | Detected | Parameters right |
|---|---:|---:|
| Calibration (development) | 304 / 304 | 177 / 177 |
| **Scored** | **309 / 410 (75.4%)** | 163 / 180 |
| Clean files | 0 false alarms | |

Scored set by kind:

| Kind | Detected | Kind | Detected |
|---|---:|---|---:|
| TypeScript | 11 / 11 | JavaScript | 27 / 38 |
| Go | 45 / 47 | Java | 47 / 65 |
| C# | 16 / 19 | Python | 45 / 68 |
| Keys, certificates, configuration | 79 / 104 | Compiled artifacts | 0 / 6 |
| C | 39 / 52 | | |

Version 0.4 detected about 186 of 410 (45%) with the same script.

### Read this before quoting the number

- **The scoring script is ours**
  ([`score_cbom_benchmark.py`](https://github.com/mk12002/Lattice/blob/main/benchmarks/score_cbom_benchmark.py)).
  It counts a case as detected when the right algorithm family is reported in the right file. It is
  not the publisher's scorer, so the result is not comparable with theirs.
- **Detection was tuned on the calibration set**, so 304 / 304 says little. On the scored set we
  looked at totals by language and tier and at a list of unexpected findings, not at which cases
  were missed. It is therefore not a perfectly blind test.
- "Parameters right" counts only detected cases that have a key size, curve or mode.

### What is missed

- **Hand-written and compiled cryptography** (the benchmark's tier 5): 0 of 42. Lattice matches
  libraries and names, not arithmetic or machine code.
- **Private keys in PKCS#8 form:** the algorithm is inside the key body, which Lattice refuses to
  open. The key is still reported, without an algorithm.
- **Algorithm names that arrive through several layers of wrappers**, or at run time.

## Real projects

Depth-1 clones, December 2026. Reproduce with `benchmarks/run.py`; current versions of the projects
will give somewhat different counts.

| Project | Files | Findings | P0 | P1 | P2 | Score | Post-quantum key establishment |
|---|---:|---:|---:|---:|---:|---:|---:|
| `age` (Go) | 100 | 70 | 23 | 7 | 0 | 61 | 8% |
| `paramiko` (Python) | 196 | 70 | 21 | 15 | 3 | 56 | 17% |
| `node-jsonwebtoken` (JavaScript) | 84 | 108 | 11 | 41 | 0 | 67 | 0% |
| `traefik` (Go) | 2,434 | 543 | 145 | 105 | 28 | 60 | 13% |
| CPython 3.11 standard library | 2,391 | 184 | | | | | |

We checked a sample of these findings by hand and saw no false alarms in it. That is a sample, not
a false-positive rate. The standard library took 10.5 seconds on one laptop.

## Deliberate choices

- **RSA with an unclear purpose counts as key establishment (P0).** If every RSA use in the file is
  signing, it is P1.
- **Tests count.** A certificate in `tests/` is a real finding at a real place. Use `--exclude` or
  `lattice.toml` if it is noise.
- **Code that implements TLS mentions old protocol versions**, and they are reported.
- **Text in comments is ignored** in every language. Settings and commands in configuration files
  are matched by key, not by free text.
- **Confidence says how something was matched:** `high` for a parsed call or certificate, `medium`
  for a pattern, `low` for a bare name.
