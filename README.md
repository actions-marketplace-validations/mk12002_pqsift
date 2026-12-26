# pqsift

<!-- mcp-name: io.github.mk12002/pqsift -->

**Find the cryptography in your code, see what quantum computers will break, and get a plan to
fix it.** pqsift scans a codebase, writes a Cryptographic Bill of Materials (CBOM), ranks every
finding by urgency, and tells you which migration deadline it falls under.

[![PyPI](https://img.shields.io/pypi/v/pqsift)](https://pypi.org/project/pqsift/)
[![CI](https://github.com/mk12002/pqsift/actions/workflows/ci.yml/badge.svg)](https://github.com/mk12002/pqsift/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mk12002/pqsift/badge)](https://scorecard.dev/viewer/?uri=github.com/mk12002/pqsift)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/mk12002/pqsift/blob/main/LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25453446.svg)](https://doi.org/10.5281/zenodo.25453446)
![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![CycloneDX 1.6 and 1.7](https://img.shields.io/badge/CycloneDX-1.6%20%7C%201.7-brightgreen)

**[Documentation](https://mk12002.github.io/pqsift/)** ·
**[Evidence](https://github.com/mk12002/pqsift/blob/main/docs/PROOF.md)** ·
[Use it in CI](#use-it-in-ci) ·
[Security](https://github.com/mk12002/pqsift/blob/main/SECURITY.md)

```bash
pip install pqsift
pqsift .               # writes pqsift-report/report.html
pqsift plan .          # prints what to change, in order
```

No server, no account, no runtime dependencies, and a scan never uses the network. A typical project takes seconds to
a minute.

<p align="center">
  <a href="https://github.com/mk12002/pqsift/blob/main/docs/PROOF.md"><img src="https://raw.githubusercontent.com/mk12002/pqsift/main/docs/images/demo.svg" alt="pqsift scanning the OpenSSH source code and printing a migration plan" width="820"></a>
  <br><em>A real scan of OpenSSH, which already protects its sessions with ML-KEM.</em>
</p>

**[See it on 39 well-known projects](https://github.com/mk12002/pqsift/blob/main/docs/PROOF.md)** ·
[Open a sample report](https://mk12002.github.io/pqsift/sample-report.html) ·
[Explained simply](https://github.com/mk12002/pqsift/blob/main/docs/PROJECT_EXPLAINED.md)

## Who it is for

- **Developers** who were asked "where do we use RSA?" and need an answer today.
- **Security and compliance teams** who must hand in a cryptographic inventory, or plan the move to
  post-quantum cryptography.
- **Maintainers** who want a pull request to fail when it adds MD5, without fixing ten years of old
  code first.
- **Researchers and students** who want to see how real software uses cryptography.

## Why now

Traffic recorded today can be decrypted once a large quantum computer exists ("harvest now,
decrypt later"). Shor's algorithm breaks RSA, Diffie-Hellman and all elliptic-curve cryptography.
The replacements are standardized: **ML-KEM** (FIPS 203) for key establishment, **ML-DSA**
(FIPS 204) and **SLH-DSA** (FIPS 205) for signatures.

There are now dates attached, all stated in NIST IR 8547 (October 2026):

| What | Who | Last day |
|---|---|---|
| Quantum-vulnerable **key establishment** | US federal high value assets and high impact systems | 2030-12-31 |
| Quantum-vulnerable **signatures** | the same systems | 2031-12-31 |
| RSA, DH, ECDH, ECDSA, EdDSA | NIST standards generally | deprecated after 2030, disallowed after 2035 |

Outside the US government these are planning references, not law.

**India:** the [roadmap of the National Quantum Mission's task force](https://www.dst.gov.in/static/uploads/2026/07/dba5f97fa8f4c8db5ef668306548a470.pdf)
(May 2026) recommends full migration by the end of **2029** for critical information infrastructure and
**2033** for other enterprises. Buyers would ask vendors for a CBOM from FY 2026-27 and require one from
FY 2027-28.

## What you get

| Command | Result |
|---|---|
| `pqsift .` | short for `pqsift scan .`: HTML report, CycloneDX CBOM, SARIF, or a Markdown summary |
| `pqsift plan .` | ordered migration plan with file locations, deadlines and example code |
| `pqsift scan . --policy pqc-kex` | fails if anything still establishes keys with quantum-vulnerable cryptography |
| `pqsift scan . --mandate us-federal` | fails on anything past its deadline (also `nist`, `india`, `india-cii`) |
| `pqsift scan . --profile cert-in` | shows which of CERT-In's 30 minimum CBOM elements are filled, which are missing, and who can supply them |
| `pqsift diff old.json new.json` | what a change added or removed |
| `pqsift trend q1.json q2.json` | progress over time |
| `pqsift review .` | optional: an AI model of your choice says what each finding is really used for |
| `pqsift mcp` | lets AI assistants run all of this on your project |

**What it reads**

- **Code:** Python, Java/Kotlin/Scala, JavaScript/TypeScript, Go, C/C++/Objective-C, Rust, C#, Ruby,
  PHP, Swift, and the libraries people really use: OpenSSL, BoringSSL, libsodium, mbedTLS, wolfSSL,
  GnuTLS, BouncyCastle, RustCrypto, ring, rustls, CryptoKit, Spring Security, Django, Laravel, Rails.
  Names that are assembled (`"".join(["m","d","5"])`, `atob("bWQ1")`, reflection) are worked out
  without running anything.
- **Home-made cryptography:** AES, DES, RC4, MD5, SHA, TEA, ChaCha20, textbook RSA and
  Diffie-Hellman written out by hand, recognized by their published constants or their shape.
- **Names that only mean cryptography:** SSH algorithms, SASL logins such as `SCRAM-SHA-256` and
  `CRAM-MD5`, TLS suites, in any language.
- **Compiled files:** Linux, Windows and macOS programs, Go and .NET binaries, `.jar`, `.war`,
  `.class` and `.pyc`.
- **Keys and certificates:** PEM and DER certificates, signing requests, DH parameters, SSH keys,
  JSON web keys, Java and PKCS#12 keystores: algorithm, key size, curve, expiry and what protects
  the file. Of a private key only the public label is read, never the secret.
- **Infrastructure:** nginx, Apache, HAProxy, OpenSSH, OpenSSL, OpenVPN, WireGuard, IPsec, Kerberos,
  BIND, databases, Kubernetes, Terraform, CloudFormation, Dockerfiles, CI workflows, shell scripts.
- **Dependencies:** manifests and lockfiles for pip, Poetry, uv, npm, Yarn, pnpm, Maven, Go, Cargo,
  Bundler, Composer and NuGet.
- **Post-quantum and quantum key usage:** ML-KEM, ML-DSA, SLH-DSA, HQC, hybrids such as
  `X25519MLKEM768`, and clients of the ETSI GS QKD 014 key-delivery interface.

## CERT-In report (India)

CERT-In, the Indian Computer Emergency Response Team, lists 30 minimum elements for a CBOM in its
[technical guidelines, version 2.0](https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf).

```bash
pqsift scan . --profile cert-in --out report      # cert-in.md and cbom.json
```

```text
CERT-In minimum elements: 25 of 30 filled, 2 partly, 2 missing, 1 not applicable
```

`cert-in.md` lists every element, what is missing, and where to get it. Some facts are in no file, such
as the day a key was activated. pqsift leaves these open instead of guessing; you can record them in
[`pqsift.toml`](https://github.com/mk12002/pqsift/blob/main/docs/reference.md#pqsifttoml). The report
shows coverage. It does not certify compliance.

## Use it in CI

```yaml
name: crypto
on: pull_request
permissions:
  contents: read
  pull-requests: write      # only for comment: true
  security-events: write    # only for upload-sarif: true
jobs:
  pqsift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mk12002/pqsift@v0.6.0
        with:
          fail-on: P0         # on pull requests, only new findings count
          comment: true
          upload-sarif: true
```

It scans the base commit as well, so an existing backlog does not block anyone: only findings the
pull request introduces can fail it. All inputs are in the
[reference](https://github.com/mk12002/pqsift/blob/main/docs/reference.md#github-action).

**Docker:**

```bash
docker build -t pqsift https://github.com/mk12002/pqsift.git
docker run --rm --network none -v "$PWD:/src:ro" pqsift plan /src
```

**pre-commit:** see [docs/examples/.pre-commit-config.yaml](https://github.com/mk12002/pqsift/blob/main/docs/examples/.pre-commit-config.yaml).

**AI assistants (MCP):** add this to your assistant's MCP configuration. The server is read-only
and cannot leave the folder you give it.

```json
{ "mcpServers": { "pqsift": { "command": "pqsift", "args": ["mcp", "--root", "."] } } }
```

## A second opinion from AI, if you want one

The explanations in reports are fixed text from a rule table: no AI, the same on every run. But a rule
cannot see whether an MD5 names a cache file or stores a password. A language model reading the lines
around it often can.

```bash
export OPENAI_API_KEY=...          # or ANTHROPIC_, GEMINI_, OPENROUTER_, AZURE_OPENAI_API_KEY
pqsift review . --show             # see exactly what would be sent; sends nothing
pqsift review . --model MODEL      # --list-models shows what your key can use
```

Ollama works without a key and keeps everything on your computer; any service with the OpenAI format
works through `--base-url`. Values that look like secrets are removed before sending. The answers are
opinions: they never change a priority, a score or a build result.
[All options](https://github.com/mk12002/pqsift/blob/main/docs/reference.md#pqsift-review-path).

## How findings are ranked

| Priority | Meaning | Examples |
|---|---|---|
| **P0** act now | unsafe today, or recordable and decryptable later | MD5, SHA-1, DES, RC4, ECB mode, RSA-1024; RSA/DH/ECDH key establishment |
| **P1** before quantum | signatures Shor's algorithm will break | ECDSA, EdDSA, RSA used only for signing |
| **P2** plan | deprecated, or risky use | 3DES, Blowfish, TLS 1.0/1.1, CBC without authentication, HMAC-SHA1, SHA-256 used directly on a password |
| **P3** monitor | broken algorithm in a declared non-security use | `md5(..., usedforsecurity=False)` |
| none | fine as is | AES (any key size), SHA-256 elsewhere, ChaCha20-Poly1305, PBKDF2, ML-KEM, ML-DSA |

AES-128 and SHA-256 are **not** flagged: NIST keeps both. If you must meet CNSA 2.0, which demands
more, use `--policy cnsa2`.

A folder with nothing to read is reported as **not analyzed**, never as 100/100, and files that could not
be read in full are listed. Add `--require-complete` to make either one fail a build.

The **readiness score** is `ceiling × (1 − weighted share of findings)` with weights P0 = 1, P1 = 0.6,
P2 = 0.3, P3 = 0.1. The ceiling is 49 while a P0 finding is open, 74 for P1, 89 for P2 and 99 for P3, so
that harmless calls cannot hide a serious one. Reports also show the share of **key establishment** that is already
post-quantum, since that deadline comes first. Both describe what pqsift could see. Neither is a
probability of being breached. `pqsift rules list` prints the whole knowledge base.

## Does it work on real software?

We ran it on 39 well-known projects, from WordPress and Redis to Kafka, Bitcoin Core and Signal:
195,540 files and 10,842 findings in 17 minutes, all on one laptop. A few of them:

| Project | Language | Files | Findings | Score | Post-quantum | Time |
|---|---|---:|---:|---:|---:|---:|
| [openssh/openssh-portable](https://github.com/openssh/openssh-portable/tree/30708019cd) | C | 917 | 693 | 29 | 60% | 7 s |
| [signalapp/libsignal](https://github.com/signalapp/libsignal/tree/ed4fb2a9f2) | Rust | 1,869 | 295 | 45 | 88% | 11 s |
| [denoland/deno](https://github.com/denoland/deno/tree/e619bfc688) | Rust | 14,756 | 1,200 | 33 | 29% | 58 s |
| [hashicorp/vault](https://github.com/hashicorp/vault/tree/1dbd3f21bc) | Go | 9,662 | 1,031 | 27 | 8% | 39 s |
| [apache/kafka](https://github.com/apache/kafka/tree/8024750df3) | Java | 7,726 | 117 | 41 | 0% | 34 s |
| [bitcoin/bitcoin](https://github.com/bitcoin/bitcoin/tree/e5c0f0b3ee) | C++ | 3,088 | 354 | 31 | 0% | 29 s |
| [WordPress/WordPress](https://github.com/WordPress/WordPress/tree/118f68d8ba) | PHP | 5,312 | 366 | 18 | 0% | 76 s |
| [redis/redis](https://github.com/redis/redis/tree/73407d8d86) | C | 1,959 | 21 | 12 | 0% | 21 s |

A low score is not a security hole: most findings are ordinary RSA and elliptic curves that are fine
today and have a deadline. [The full table, pictures, and how to repeat it](https://github.com/mk12002/pqsift/blob/main/docs/PROOF.md).

[![HTML report for HashiCorp Vault](https://raw.githubusercontent.com/mk12002/pqsift/main/docs/images/proof-vault-report.png)](https://github.com/mk12002/pqsift/blob/main/docs/PROOF.md#what-it-looks-like)

**How often is it right?** Random samples from 13 projects it had never been
run on, each judged by reading the code:

| | |
|---|---:|
| Reported findings that are correct | **93%** (210 of 225) |
| Uses of cryptography whose algorithm is in the inventory | **96%** (75 of 78) |
| Uses reported at their exact line | **68%** (53 of 78) |

On a [public benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark) with known
answers it finds 390 of 410 cases (95.1%) with no false alarms on the clean files, by
[our own scoring script](https://github.com/mk12002/pqsift/blob/main/benchmarks/score_cbom_benchmark.py). Version 0.4 found 193. CI fails if
either number gets worse. How these were measured and what they do not mean is in the
[proof page](https://github.com/mk12002/pqsift/blob/main/docs/PROOF.md#how-often-is-it-right) and the [accuracy notes](https://github.com/mk12002/pqsift/blob/main/docs/ACCURACY_NOTES.md).

## Living with findings

Accept a finding in `pqsift.toml`, with a reason. It stays in every report but stops failing builds.

```toml
[[accept]]
algorithm = "MD5"
path = "legacy/cache/**"
reason = "cache key, not security; TICKET-123"
expires = 2027-06-01        # optional

[scan]
exclude = ["third_party/**"]
fail_on = "P0"
```

Output is deterministic: the same input gives the same bytes except one timestamp, so CBOMs can be
committed and compared.

## Use it from Python

```python
from pathlib import Path

from pqsift.core.engine import scan
from pqsift.core.severity import readiness_score
from pqsift.detectors.registry import all_detectors

cbom = scan(Path("myrepo"), all_detectors())
print(readiness_score(cbom.findings))
for f in cbom.sorted_findings():
    print(f.assessment.priority.value, f.asset.algorithm, f.asset.file_path, f.asset.line_number)
```

More in [examples/](https://github.com/mk12002/pqsift/tree/main/examples/).

## Limitations

- **No findings does not mean no cryptography.** Algorithms chosen at run time, and the defaults a
  TLS library negotiates, are invisible to a scan of files.
- **Container images and live servers are not scanned.** Use the tools in
  [the comparison](https://github.com/mk12002/pqsift/blob/main/docs/COMPARISON.md) for those.
- **Compiled files are read, not analyzed.** pqsift sees imported functions, names and constants,
  and key sizes in x86-64 Linux programs. There are no line numbers, Rust symbols are not decoded,
  and a Go program that uses TLS lists everything TLS brings along, at low confidence.
- **Home-made cryptography is recognized by its constants or shape.** An unusual or disguised
  implementation is missed.
- **It lists what is used, not whether it is used well.** AES-GCM with a repeated nonce passes here
  and is broken in practice.
- **Only Python is fully parsed**, Python 2 included. In a broken file, the lines that do not parse are
  searched for names only and reported. The other languages use patterns on comment-stripped source, so
  wrong hits are possible; each finding carries a confidence level.
- **RSA keys whose purpose is unclear count as key establishment (P0).** If the file only signs
  with them, they are P1.
- **A dependency proves presence, not use**, so it is inventory without a priority.

The ranked list of open gaps is in [docs/GAPS.md](https://github.com/mk12002/pqsift/blob/main/docs/GAPS.md).

## Security

Report a vulnerability in pqsift privately through
[GitHub's private reporting](https://github.com/mk12002/pqsift/security/advisories/new), never in a public issue.
The policy is in [SECURITY.md](https://github.com/mk12002/pqsift/blob/main/SECURITY.md).

A scan makes no network calls (only the optional `pqsift review` does), never runs the code it reads, skips symlinks and refuses to write its
report through one. Tests prove it: a full scan runs under Python's audit hooks and fails on any
connection, started program or write outside the output folder. Hostile file names cannot act on your
terminal, browser or CI log. From a private key
it reads the public label (algorithm, curve, size) and never the secret; keys are never printed.
Reports list where your weak cryptography is, so treat them as confidential.
More in the [threat model](https://github.com/mk12002/pqsift/blob/main/docs/THREAT_MODEL.md).

## Documentation

[Proof](https://github.com/mk12002/pqsift/blob/main/docs/PROOF.md) · [Reference](https://github.com/mk12002/pqsift/blob/main/docs/reference.md) · [Comparison with other tools](https://github.com/mk12002/pqsift/blob/main/docs/COMPARISON.md) ·
[Contributing](https://github.com/mk12002/pqsift/blob/main/CONTRIBUTING.md) · [Changelog](https://github.com/mk12002/pqsift/blob/main/CHANGELOG.md) · [Citation](https://github.com/mk12002/pqsift/blob/main/CITATION.cff)

![How a scan works](https://raw.githubusercontent.com/mk12002/pqsift/main/docs/images/architecture.svg)

## Contributing

The most useful thing you can send is a line of real code that pqsift got wrong. The
[*Wrong or missed finding*](https://github.com/mk12002/pqsift/issues/new?template=wrong_or_missed.yml)
form takes a minute. New languages and libraries are small, self-contained additions:
[CONTRIBUTING.md](https://github.com/mk12002/pqsift/blob/main/CONTRIBUTING.md) shows how. If pqsift saved you some work, a star helps others find it.

## Citation

If you use pqsift in research or tooling, please cite it. GitHub's **Cite this repository** button
reads [CITATION.cff](https://github.com/mk12002/pqsift/blob/main/CITATION.cff). This DOI always resolves to the latest version:

```bibtex
@software{kumar_pqsift,
  author    = {Kumar, Mohit},
  title     = {pqsift: a cryptography inventory and post-quantum migration scanner},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25453446},
  url       = {https://github.com/mk12002/pqsift}
}
```

<!-- toolbox:start -->
## More tools from the same author

pqsift is part of a family of open-source security scanners by [Mohit Kumar](https://github.com/mk12002),
built on the same principles: static analysis, offline by default, SARIF output for code scanning,
a GitHub Action, and the Apache-2.0 license.

| Tool | The question it answers | Install |
|---|---|---|
| [Hornwork](https://github.com/mk12002/Hornwork) | Is this AI agent setup (MCP servers, models, skills, hooks, `CLAUDE.md`) safe to run? | `pip install hornwork` |
| [Stowscan](https://github.com/mk12002/stowscan) | Is this repository safe to open, install and build? | `pip install stowscan` |
| [Pipeward](https://github.com/mk12002/pipeward) | Can a pull request take over my CI/CD pipeline and its secrets? | `pip install pipeward` |
| [Permtrail](https://github.com/mk12002/permtrail) | Who in my Kubernetes cluster can become cluster-admin, and how? | `pip install permtrail` |
<!-- toolbox:end -->

## Author and license

Created and maintained by [Mohit Kumar](https://github.com/mk12002)
(ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).

Licensed under [Apache-2.0](https://github.com/mk12002/pqsift/blob/main/LICENSE). If you redistribute it, keep the [LICENSE](https://github.com/mk12002/pqsift/blob/main/LICENSE) and
[NOTICE](https://github.com/mk12002/pqsift/blob/main/NOTICE) files.

Built with the help of an AI coding assistant.
