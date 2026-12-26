# Changelog

All notable changes to pqsift are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0] — 2026-12-26

*Honest results, Python 2, CycloneDX 1.7, accessible reports.*

### Read first if you upgrade

- **A scan that read nothing no longer scores 100/100.** It says *not analyzed*; `pqsift:readinessScore`
  then holds that text and `readinessScore` from the MCP server is `null`.
- A mistyped command such as `pqsift sacn` is an error with a suggestion.
- **3DES and DSA are due `now`**, not in 2030 and 2035: NIST stopped allowing 3DES encryption after 2023 and
  DSA signing in February 2024. `--mandate` fails on them, and `--policy fips140` no longer accepts DSA.
  Accept a decrypt-only or verify-only use in `pqsift.toml`.

### New

- **Python 2 is read in full**, and so is the rest of a file with a syntax error. Before, one
  `print "x"` reduced the whole file to a search for names and RSA key generation in it was missed.
- **Broken post-quantum candidates are P0**: SIKE, SIDH, Rainbow and GeMSS. Before, they gave no finding.
- **Every name passed to liboqs is reported.** One that is not a finished standard, such as BIKE or MAYO, is P3
  with a note to confirm its status.
- **Harmless calls can no longer hide a serious one in the score.** It is at most 49 while a P0 finding is open,
  74 for P1, 89 for P2 and 99 for P3. The number of open P0 findings stands next to it: `44/100, 1 P0 finding
  open`. **Scores are lower than in 0.5**, so do not compare the two; keep gating on `--fail-on`.
- **Coverage**: files that were not fully read are listed in every report. `--require-complete`,
  `require_complete` in `pqsift.toml` and `require-complete` in the Action turn that into a failure.
- **`--cyclonedx 1.7`** writes the registered algorithm-family and curve names. 1.6 stays the default.
- **`--profile cert-in`**: a CBOM checked against the 30 minimum elements of CERT-In, the Indian Computer Emergency
  Response Team. It says which are filled, which are missing and who can supply them.
- **`--mandate india-cii` and `--mandate india`**: the dates that the task force of India's National Quantum Mission
  recommends, 2029 for critical information infrastructure and 2033 for other enterprises.
- **The CBOM says more**: subject, issuer, start date and format of each certificate, object identifiers, classical
  security level and functions of each algorithm. Values that cannot be known from the files are still left out.
- `[[key]]` entries in `pqsift.toml` record the id, state and dates of a key.
- A [GitLab CI example](docs/examples/gitlab-ci.yml).
- A browser demo (`space/`) that runs the released package on the visitor's own machine. Nothing is
  uploaded.

### Fixed

- An elliptic-curve key whose purpose is not visible still counts as a signature key (P1), but the finding now
  says that it is P0 if it is used for ECDH.
- The notes for Falcon and FrodoKEM said "pqsift" where they should say "lattice", left from the renaming.
- The HTML report prints in light colors, works with a keyboard and a screen reader, and fits a phone.
- The Action no longer stops when `fail_on` in `pqsift.toml` fails on the base branch.
- The container image builds again. It was missing from the 0.5.0 release because `.dockerignore` left
  out `NOTICE`. CI now builds the image on every change.
- The container base image is pinned by digest.
- The GitHub release carries the signed build provenance as a file.

### Security

- **The Action stops when pqsift refuses to write.** Before, it went on and showed a `summary.md` that came with the project. As
  a link, that file could put text from another file on the build machine into the job summary or the pull request comment.

## [0.5.0] — 2026-12-20

*Accuracy, deadlines, migration plan, pull-request action.*

### The project is now called pqsift

It was called Lattice. That name was taken on PyPI and shared with thousands of repositories.

- Install `pqsift`, run `pqsift`, import `pqsift`. `pqsift .` is short for `pqsift scan .`.
- The settings file is `pqsift.toml`; an existing `lattice.toml` still works.
- CBOM properties start with `pqsift:`. `diff`, `trend` and `--baseline` still read older files.
- Reports go to `pqsift-report/`.
- Entries below for older versions use the new name as well.

### Read first if you upgrade

Scores and priorities change, so compare old and new CBOMs with care.

- **AES-128, SHA-256 and PBKDF2 are no longer findings.** NIST keeps them. `--policy cnsa2` still
  demands the larger sizes.
- **RSA or DH below 2048 bits and curves below 224 bits are P0**, unsafe without any quantum
  computer.
- A broken hash inside HMAC or a KDF is P2, and P3 where the code says `usedforsecurity=False`.
- RSA used only for signing in a file is P1, not P0.
- `pqsift diff` leaves out accepted findings. They used to trip the gate.
- `--format all` also writes `summary.md`.
- PEM headers around text that is not a real certificate are no longer reported.
- **The public label of a private key is now read** (algorithm, curve, size). Before, the key body
  was not decoded at all. The secret part is still never read; see the
  [threat model](docs/THREAT_MODEL.md).
- **`dist`, `build` and `target` are scanned** unless `.gitignore` lists them. `--skip-build-output`
  restores the old behaviour.
- In the CBOM, `metadata.tools` follows the CycloneDX 1.6 shape.

### New

- **Deadlines** on every finding from NIST IR 8547, plus `--mandate nist|us-federal` as a gate.
- **`--policy pqc-kex`** and a *post-quantum key establishment* percentage, for the 2030
  requirement.
- **`pqsift plan`**: ordered migration plan with locations, dates and example code.
- **`pqsift trend`**: progress across stored CBOMs.
- **`pqsift mcp`**: read-only MCP server for AI assistants.
- **`--baseline`**: gate on new findings in a single command.
- **GitHub Action** (`action.yml`) with pull-request comment, job summary and code scanning.
- **Releases** go to PyPI first, then to GitHub with a signed record of where they were built. Tests
  also run on Windows and macOS.
- **Docker image**, built by the release workflow.
- **`pqsift review`**: an optional second opinion on what each finding is used for, from OpenAI,
  Anthropic, Gemini, OpenRouter, Azure, Ollama or any service with the OpenAI format. It is the only
  command that uses the network, and it changes no priority, score or gate.
- **Fast hashes on passwords** are reported, even sound ones: SHA-256 on a password is P2, with
  Argon2id, scrypt or bcrypt as the replacement.
- **What ships comes before tests** in the plan and in the terminal summary.
- **The terminal says what to change first**, and a failed gate names the new findings.
- **Report grouped by algorithm**: one table of what to change, then every place it is used. Findings
  in tests are marked and counted. A report with a thousand findings is now readable.
- **SSH and login protocols** in any language: SSH algorithm names, SSH public keys in source, SASL
  SCRAM, CRAM-MD5 and DIGEST-MD5.
- **Objective-C**, and far more of what people really use in Ruby, PHP, Rust and Swift, including
  libcrux, pqcrypto, phpseclib, M2Crypto, Okio, jose-jwt, CryptoSwift and Werkzeug.
- **[Proof page](docs/PROOF.md)**: 39 well-known projects at fixed commits, with pictures and a check
  for every claim. `benchmarks/real_projects.py` repeats it.
- **Assembled names** are worked out in Python, JavaScript, Java, C#, Go and C: joined, reversed,
  Base64, XOR, helper functions, reflection, renamed imports, macros. Nothing is run.
- **Home-made cryptography**, recognised by published constants and by shape.
- **Compiled files:** ELF, PE and Mach-O programs, Go, .NET, Java archives and `.pyc`.
- **Keystores** (JKS, PKCS#12, PKCS#7), JSON web keys, and keys pasted into source.
- **More formats:** HAProxy, OpenVPN, WireGuard, Kerberos, BIND, Postfix, MySQL, Redis, Caddy,
  several settings on one line, inline YAML.
- **Full `.gitignore` support**, nested files and negation included.
- **Infrastructure scanning**: SSH, nginx, Apache, IPsec, Kubernetes, Terraform, CloudFormation,
  Dockerfiles, CI files, shell commands, `java.security`.
- **Keys and certificates**: key size, curve and expiry; DER files, signing requests, DH
  parameters, SSH keys, certificates inside Kubernetes secrets.
- **Lockfiles**, Gemfile, Composer and `.csproj`.
- **Post-quantum algorithms and hybrids** in every language, and QKD clients (ETSI GS QKD 014).
- Policies check key sizes, curves and parameter sets where the source names them.
- SARIF carries stable fingerprints and severity scores. The CBOM validates against CycloneDX 1.6
  and 1.7.

### Security

- **A planted symlink could make pqsift overwrite a file outside the project** when writing its report.
  It now refuses, with exit code 2.
- **File names could carry terminal and CI-log control codes** into the output. Control and
  text-direction characters are now spelled out everywhere.
- The HTML report has a content security policy that allows no scripts and no connections.
- Reports name only the scanned folder, not its full path on your machine.
- Files built to make pattern matching explode no longer slow a scan down; tests check growth. One
  250 KB word in obfuscated JavaScript, or a very long comment, could stop a scan from finishing.
- A test runs a full scan under Python's audit hooks and fails on any connection, started program or
  stray write.
- Every GitHub action is pinned to a commit, and releases carry a build provenance attestation.

### Fixed

- `SHA384` written without a dash could be labelled as SHA-3.
- Two curves, sizes or digests on one line were merged into one finding.
- The Python detector recursed endlessly on arithmetic other than `+`, so many ordinary files were
  skipped.
- Commented-out code was reported in the pattern-based languages.
- Calls over several lines, and names held in constants, were missed.
- Very long lines and long whitespace runs could take minutes. Files without cryptography are now
  passed over quickly.
- `secp256k1` and ECDSA curves in configuration were counted as key exchange.
- The same usage could be reported by two detectors.
- The published demo recording contained local folder names.

### Accuracy

On random samples from 13 projects never scanned before: 93% of findings correct, 96% of uses in the
inventory, 68% at the exact line. On CBOM-Benchmark's scored set, 390 of 410 cases (95.1%), up from 193 (47.1%) in v0.4, with no false
alarms on its clean files, by our own scorer. See [accuracy notes](docs/ACCURACY_NOTES.md) for what
that does and does not mean. CI guards both numbers.

## [0.4.0] — 2026-08-01

*Product packaging: src-layout, docs site, release pipeline.*

Turns the project into an installable, documented software product. No detector or
scoring behavior changed; all 169 functional tests pass unchanged.

- **src/ layout** — the package moved to `src/pqsift/` (the standard packaging layout that
  prevents accidental imports from the working directory during tests). `pyproject`, CI, and
  Bandit paths updated; import name stays `pqsift`.
- **`python -m pqsift`** entry point (in addition to the `pqsift` console script).
- **Structured logging** — a `logging` logger per module and a `--verbose/-v` flag that emits
  diagnostics to stderr; silent by default via a `NullHandler` (deterministic output preserved).
- **Docs site** — a MkDocs Material site (`mkdocs.yml`, `docs/index.md`, `docs/reference.md`)
  that builds `--strict`-clean, plus a GitHub Pages deploy workflow. New `docs` extra.
- **Community health** — `CODE_OF_CONDUCT.md`; `CONTRIBUTING.md` and `CHANGELOG.md` moved to
  the repo root; issue/PR templates; `dependabot.yml`; a CodeQL workflow.
- **CI** — added `ruff format --check`, a build+`twine check`+artifact-upload job, and CodeQL.
- **Release pipeline** — `docs/RELEASING.md` and a `release.yml` with an opt-in PyPI
  trusted-publishing job (activates once the maintainer sets up the PyPI project + `pypi`
  environment). `requirements.txt` (documents the zero-runtime-dep posture) and
  `requirements-dev.txt` added.
- **README** — new Architecture, Python API, Benchmarks, Roadmap, Contributing, and Citation
  sections; `CITATION.cff` for GitHub's "Cite this repository".
- **Runnable `examples/`** — `python_api.py`, `scan_and_gate.py`, `custom_policy.py`, `ci_diff.sh`.
- **Reproducibility & portfolio** — a `benchmarks/` harness (`run.py`, stdlib-only) that
  reproduces the accuracy-notes numbers; `docs/ZENODO.md` (turnkey GitHub-release → DOI) with
  a DOI badge placeholder wired into the README and `CITATION.cff`; `docs/COMMUNITY.md`
  (honest positioning vs. CycloneDX/PQCA/NIST); `paper/OUTLINE.md` (honest tool-paper
  outline); an authentic asciinema `docs/demo.cast` generated by `scripts/make_demo_cast.py`;
  and a self-contained `docs/sample-report.html` served by the docs site.
- Codebase normalized with `ruff format`; ruff pinned (`>=0.15.21,<0.16`) for reproducible CI.

## [0.3.0] — 2026-08-01

*Coverage + lifecycle: 12 languages, config, more policies.*

- **Three new language detectors**: Ruby (OpenSSL stdlib + gems), PHP
  (`openssl_*`/`hash()`/`password_hash`/Sodium), and Swift (CryptoKit +
  CommonCrypto) — each with known-answer fixtures and tests. Detector coverage
  is now 9 languages + config + dependencies.
- **Kotlin coverage made real**: added a Kotlin fixture and test proving the
  Java/JCA detector (which already claimed `.kt/.kts/.scala`) works on Kotlin.
- **`pqsift diff` machine-readable output**: `--format {text,json}` and `--out
  FILE` so CI/dashboards can consume drift the way they consume the CBOM/SARIF.
- **Scan defaults in `pqsift.toml`**: an optional `[scan]` table
  (`exclude`, `languages`, `fail_on`, `max_file_bytes`) so teams stop re-passing
  the same flags. CLI flags override the file; the file overrides built-ins.
- **Two new policy packs**: CNSA 1.0 (pre-quantum suite; caveats that it is
  *not* quantum-safe) and an illustrative FIPS-140 approved-algorithm pack.
  Policy family scope is now per-`Policy` (FIPS-140 also governs MACs).
- **Integrations**: a `.pre-commit-hooks.yaml` (id `pqsift-scan`) plus example
  `docs/examples/.pre-commit-config.yaml` and `docs/examples/github-actions-sarif.yml`.
- **Fixes** (from the gap audit): corrected placeholder repo URLs in
  `pyproject.toml` and the SARIF `informationUri`; added `pqsift/__main__.py`
  so `python -m pqsift` works; relocated diagram SVGs to `docs/images/`;
  reconciled test-count drift; honest `docs/GAPS.md` added.
- 171 tests (169 pass, 2 Windows-skipped); ruff + mypy + bandit clean.

## [0.2.1] — 2026-07-19

*Security hardening.*

- **Symlinks are no longer followed.** A file symlink planted in a scanned tree could
  previously be read (and redacted fragments quoted) even if it pointed outside the scan
  root; such files are now skipped with a warning. Directory symlinks were already excluded.
- **`pqsift diff` hardened against hostile CBOMs.** The loader now totalizes over
  malformed-but-valid JSON (non-list `components`, non-dict entries, wrong-typed `evidence`)
  instead of raising, so a crafted file can't crash the drift gate.
- **Quadratic line-counting removed.** Whole-document regex detectors use a new O(log n)
  `LineIndex` (bisect over precomputed newline offsets) instead of counting newlines per
  match — a file crafted with thousands of matches stays linear.
- **CLI validation**: `--max-file-bytes` must be positive (a negative value silently skipped
  every file).
- **SECURITY.md** with the threat model, hardening table, and disclosure policy; **Bandit**
  (SAST) and **pip-audit** added to CI and the `dev` extras; B105 skipped project-wide with a
  documented rationale (algorithm-name literals are not secrets).
- New `tests/test_security.py` (symlink exfiltration, malformed-CBOM fuzzing, linear-time
  Java detection, CLI validation, end-to-end secret-leak checks).
- README: status badges, real HTML-report screenshots (light + dark), and a styled terminal
  SVG; `docs/PROJECT_EXPLAINED.md` gains a report screenshot.
- 153 tests (151 pass, 2 Windows-skipped); ruff, mypy, and Bandit all clean.

## [0.2.0] — 2026-07-14

- **Rust detector**: RustCrypto crates, the `openssl` crate (`Cipher::aes_128_ecb`,
  `Rsa::generate`), and `ring` tokens — the first CBOM scanner coverage for Rust that we
  know of among open-source tools.
- **C#/.NET detector**: `System.Security.Cryptography` factories, AEAD types,
  `Rfc2898DeriveBytes`, file-level `CipherMode` binding, BouncyCastle.NET awareness.
- **Accepted risks** (`pqsift.toml`): suppress findings with a mandatory reason and
  optional expiry. Accepted findings stay in all reports, are excluded from the score and
  gates, and surface as standard SARIF `suppressions`.
- **`pqsift diff`**: compare two CBOMs and report cryptographic drift;
  `--fail-on-new P0` blocks PRs that introduce weak crypto without failing on
  pre-existing findings.
- **Policy packs**: `--policy cnsa2` evaluates findings against the CNSA 2.0 algorithm
  suite (orthogonal to the severity model; caveats stated in output).
- **HTML report**: dark-mode support (token-based palette via `prefers-color-scheme`),
  accepted-risks section.
- Knowledge base: SSL-2.0 and RC2 entries; fixed SSLv2 being reported as SSL-3.0.
- Fixes: `createSign('sha256')` no longer grades a digest as a signature; Apache
  `SSLProtocol +TLSv1` enable-tokens are now detected.
- 138 tests, ruff + mypy clean.

## [0.1.0] — 2026-07-14

Initial release.

- Cryptographic knowledge base: 40+ canonical algorithms with quantum status (Shor/Grover),
  classical status, and NIST PQC migration targets (FIPS 203/204/205); 100+ synonyms.
- Detectors: Python (AST), Java/Kotlin (JCA), JavaScript/TypeScript (node:crypto + WebCrypto),
  Go (import map), C/C++ (OpenSSL/mbedTLS/libsodium), config & key material (PEM/X.509
  signature OIDs/SSH keys/keystores/nginx-Apache-OpenSSL TLS directives), dependency
  manifests (pip, npm, Maven, Gradle, Go modules, Cargo).
- Scoring: P0–P3 migration priorities with harvest-now-decrypt-later weighting, per-finding
  justifications, transparent 0–100 readiness score.
- Emitters: CycloneDX-style CBOM JSON, self-contained HTML report, SARIF 2.1.0. All
  deterministic modulo one timestamp.
- CLI: `scan` (with `--fail-on` CI gate, `--exclude`, `--languages`), `rules list`, `version`.
- 113 tests including a scoring truth table, per-detector known-answer fixtures, determinism
  and secret-leak guards, and DER/config fuzzing.
