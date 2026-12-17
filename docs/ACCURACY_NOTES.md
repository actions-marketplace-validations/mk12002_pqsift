# Accuracy notes

What was measured, how, and what is missed. Version 0.5.0, December 2026.

## Public benchmark

[CBOM-Benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark), commit `c69a7a0`:
634 files with listed answers.

| Set | Detected | Parameters right |
|---|---:|---:|
| Calibration (development) | 304 / 304 | 177 / 177 |
| **Scored** | **390 / 410 (95.1%)** | 209 / 228 |
| Clean files | 0 false alarms | |

Scored set by kind:

| Kind | Detected | Kind | Detected |
|---|---:|---|---:|
| TypeScript | 11 / 11 | JavaScript | 38 / 38 |
| Go | 47 / 47 | Java | 61 / 65 |
| C# | 19 / 19 | Python | 63 / 68 |
| Keys, certificates, configuration | 94 / 104 | Compiled artifacts | 6 / 6 |
| C | 51 / 52 | | |

Version 0.4 detected 193 of 410 (47.1%) with the same script, with 2 false alarms on clean files.

### Read this before quoting the number

- **The scoring script is ours**
  ([`score_cbom_benchmark.py`](https://github.com/mk12002/pqsift/blob/main/benchmarks/score_cbom_benchmark.py)).
  It counts a case as detected when the right algorithm family is reported in the right file, or in
  another file that the answer key lists as equally right. It is not the publisher's scorer, so the
  result is not comparable with theirs. The second half of that rule was added late: it alone moved
  an earlier result from 309 to 319, without any change in detection.
- **Detection was tuned on the calibration set**, so 304 / 304 says little. On the scored set we
  looked at totals by language and tier and at a list of unexpected findings, not at which cases
  were missed. But those totals, and the benchmark's description of its tiers, told us what to
  build next: compiled files, hand-written ciphers, assembled names. So 95% says that these kinds of
  cases are covered, not that 95% of the cryptography in your code will be found. New features were
  developed on samples we wrote ourselves and checked on the real programs below.
- "Parameters right" counts only detected cases that have a key size, curve or mode.

### What is missed

- **Algorithm names that arrive at run time**, or through several layers of wrappers.
- **Cryptography that looks like nothing else:** S-boxes computed at start-up, obfuscated code.
- **Inside compiled files:** key sizes outside x86-64 Linux programs, Rust symbols, container images.
- Half of the remaining misses in the benchmark are keys and configuration files.

## Real projects

Depth-1 clones, December 2026. Reproduce with `benchmarks/run.py`; current versions of the projects
will give somewhat different counts.

| Project | Files | Findings | P0 | P1 | P2 | Score | Post-quantum key establishment |
|---|---:|---:|---:|---:|---:|---:|---:|
| `age` (Go) | 100 | 70 | 23 | 7 | 0 | 61 | 8% |
| `paramiko` (Python) | 196 | 104 | 33 | 29 | 4 | 50 | 13% |
| `node-jsonwebtoken` (JavaScript) | 84 | 108 | 12 | 40 | 0 | 67 | 0% |
| `traefik` (Go) | 2,459 | 589 | 178 | 188 | 28 | 49 | 13% |
| CPython 3.11 standard library | 2,393 | 189 | 75 | 16 | 51 | 47 | |

Earlier notes had lower counts for some of these projects, partly because private keys are now
listed with their algorithm. Among the new finds in `paramiko` are Diffie-Hellman primes written out
in its source: 2048 and 4096 bits, and a 1024-bit one in a test.

We checked samples of these findings by hand and saw no false alarms in them. That is a sample, not
a false-positive rate. The standard library took about 17 seconds on one laptop.

**Compiled programs.** We ran the reader over 1,001 programs and libraries of Git for Windows and
Python (45 seconds), and over 98 archives from a Maven cache (5 seconds). It reported cryptography in
123 and 8 of them. Looking through the results turned up two sources of false alarms, now fixed and
tested: the word `MD5` in a message taken for a function, and stray bytes read as a name. Examples of
what it finds: Blowfish in `vim`, MD5 in `commons-io`, DES in the NTLM code of a mail library. We did
not check every hit.

## Deliberate choices

- **RSA with an unclear purpose counts as key establishment (P0).** If every RSA use in the file is
  signing, it is P1.
- **Tests count.** A certificate in `tests/` is a real finding at a real place. Use `--exclude` or
  `pqsift.toml` if it is noise.
- **Code that implements TLS mentions old protocol versions**, and they are reported.
- **Text in comments is ignored** in every language. Settings and commands in configuration files
  are matched by key, not by free text.
- **Confidence says how something was matched:** `high` for a parsed call or certificate, `medium`
  for a pattern, `low` for a bare name.
