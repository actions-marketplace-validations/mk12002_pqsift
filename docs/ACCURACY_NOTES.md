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

## Real code nobody prepared

A benchmark shows the cases its authors thought of. So we also measured on popular projects that
pqsift had never been run on, with the sampling rule fixed before looking at any result.

| Question | Result |
|---|---:|
| Reported findings that are correct | 210 of 225 (93%) |
| Uses of cryptography reported at that exact line | 53 of 78 (68%) |
| Uses whose algorithm is somewhere in the project's inventory | 75 of 78 (96%) |

An earlier sample from other projects gave 65% for the second question. The projects, the rule and the
caveats are on the [proof page](PROOF.md#on-real-code-nobody-prepared). Two matter most:

- **The cases were judged once, by the AI coding assistant that helped to build pqsift**, not by
  independent reviewers.
- **We then fixed what the sample showed.** On the same lines pqsift now reports 71 of 78. That is no
  longer a blind result and should not be quoted as one.

What the misses were: logins named in SASL, libraries we did not know (M2Crypto, phpseclib, Okio,
jose-jwt), and hash helpers that a C project writes for itself. The last kind will keep turning up.

## Real projects

The counts for 39 projects at fixed commits are on the [proof page](PROOF.md). These five were
measured in every version, as depth-1 clones; current versions will give somewhat different counts.

| Project | Files | Findings | P0 | P1 | P2 | Score | Post-quantum key establishment |
|---|---:|---:|---:|---:|---:|---:|---:|
| `age` (Go) | 100 | 88 | 23 | 25 | 0 | 57 | 8% |
| `paramiko` (Python) | 196 | 200 | 54 | 85 | 12 | 46 | 15% |
| `node-jsonwebtoken` (JavaScript) | 84 | 108 | 12 | 40 | 0 | 67 | 0% |
| `traefik` (Go) | 2,459 | 585 | 176 | 188 | 28 | 49 | 12% |
| CPython 3.11 standard library | 2,393 | 212 | 77 | 16 | 56 | 51 | 0% |

Counts rose for `age` and `paramiko` because SSH algorithm names and public keys inside source code
are now recognized. Among the finds in `paramiko` are Diffie-Hellman primes written out in its source:
2048 and 4096 bits, and a 1024-bit one in a test. The standard library took 21 seconds on one laptop.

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
