# pqsift

**Find the cryptography in your code, see what quantum computers will break, and get a plan to
fix it.** pqsift scans a codebase, writes a Cryptographic Bill of Materials (CBOM), ranks every
finding by urgency, and tells you which migration deadline it falls under.

[![ci](https://github.com/mk12002/pqsift/actions/workflows/ci.yml/badge.svg)](https://github.com/mk12002/pqsift/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)
![Runtime deps: 0](https://img.shields.io/badge/runtime%20deps-0-2d7a46)
![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6-2d7a46)
![Languages: 12](https://img.shields.io/badge/detectors-12%20languages-8fb4d9)
<!-- DOI: after archiving the first GitHub release on Zenodo (see docs/ZENODO.md),
     replace ZENODO_ID below and uncomment:
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.ZENODO_ID.svg)](https://doi.org/10.5281/zenodo.ZENODO_ID) -->

```bash
pip install git+https://github.com/mk12002/pqsift   # "pip install pqsift" once it is on PyPI
pqsift .               # writes pqsift-report/report.html
pqsift plan .          # prints what to change, in order
```

No server, no account, no network access, no runtime dependencies.

<p align="center">
  <img src="docs/images/terminal-scan.svg" alt="Terminal output of a pqsift scan with the fail-on P0 gate" width="760">
</p>

New to the topic? Read [pqsift, explained simply](docs/PROJECT_EXPLAINED.md), or open the
[sample report](https://mk12002.github.io/pqsift/sample-report.html).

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

## What you get

| Command | Result |
|---|---|
| `pqsift .` | short for `pqsift scan .`: HTML report, CycloneDX CBOM, SARIF, or a Markdown summary |
| `pqsift plan .` | ordered migration plan with file locations, deadlines and example code |
| `pqsift scan . --policy pqc-kex` | fails if anything still establishes keys with quantum-vulnerable cryptography |
| `pqsift scan . --mandate us-federal` | fails on anything past its deadline |
| `pqsift diff old.json new.json` | what a change added or removed |
| `pqsift trend q1.json q2.json` | progress over time |
| `pqsift mcp` | lets AI assistants run all of this on your project |

**What it reads**

- **Code:** Python, Java/Kotlin/Scala, JavaScript/TypeScript, Go, C/C++, Rust, C#, Ruby, PHP, Swift.
  Names that are assembled (`"".join(["m","d","5"])`, `atob("bWQ1")`, reflection) are worked out
  without running anything.
- **Home-made cryptography:** AES, DES, RC4, MD5, SHA, TEA, ChaCha20, textbook RSA and
  Diffie-Hellman written out by hand, recognised by their published constants or their shape.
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

## Use it in GitHub Actions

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
      - uses: mk12002/pqsift@v0.5.0
        with:
          fail-on: P0         # on pull requests, only new findings count
          comment: true
          upload-sarif: true
```

It scans the base commit as well, so an existing backlog does not block anyone: only findings the
pull request introduces can fail it. All inputs are in the
[reference](docs/reference.md#github-action).

**Docker:**

```bash
docker build -t pqsift https://github.com/mk12002/pqsift.git
docker run --rm --network none -v "$PWD:/src:ro" pqsift plan /src
```

**pre-commit:** see [docs/examples/.pre-commit-config.yaml](docs/examples/.pre-commit-config.yaml).

**AI assistants (MCP):** add this to your assistant's MCP configuration. The server is read-only
and cannot leave the folder you give it.

```json
{ "mcpServers": { "pqsift": { "command": "pqsift", "args": ["mcp", "--root", "."] } } }
```

## How findings are ranked

| Priority | Meaning | Examples |
|---|---|---|
| **P0** act now | unsafe today, or recordable and decryptable later | MD5, SHA-1, DES, RC4, ECB mode, RSA-1024; RSA/DH/ECDH key establishment |
| **P1** before quantum | signatures Shor's algorithm will break | ECDSA, EdDSA, RSA used only for signing |
| **P2** plan | deprecated, or risky use | 3DES, Blowfish, TLS 1.0/1.1, CBC without authentication, HMAC-SHA1 |
| **P3** monitor | broken algorithm in a declared non-security use | `md5(..., usedforsecurity=False)` |
| none | fine as is | AES (any key size), SHA-256, ChaCha20-Poly1305, PBKDF2, ML-KEM, ML-DSA |

AES-128 and SHA-256 are **not** flagged: NIST keeps both. If you must meet CNSA 2.0, which demands
more, use `--policy cnsa2`.

The **readiness score** is `100 × (1 − weighted share of findings)` with weights P0 = 1, P1 = 0.6,
P2 = 0.3, P3 = 0.1. Reports also show the share of **key establishment** that is already
post-quantum, since that deadline comes first. Both describe what pqsift could see. Neither is a
probability of being breached. `pqsift rules list` prints the whole knowledge base.

| Light | Dark |
|:---:|:---:|
| [![pqsift HTML report, light theme](docs/images/report-light.png)](docs/images/report-light.png) | [![pqsift HTML report, dark theme](docs/images/report-dark.png)](docs/images/report-dark.png) |

## How accurate is it?

Measured on [CBOM-Benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark), a
public corpus with known answers, at a pinned commit:

| | 0.4 | 0.5 |
|---|---:|---:|
| Found, scored set (410 cases) | 193 (47%) | **390 (95.1%)** |
| False alarms in its folder of clean files | 2 | **0** |

How to read that: the scoring script is [ours](benchmarks/score_cbom_benchmark.py), not the
publisher's, so do not compare the number with figures published elsewhere. Expect less on your own
code: a benchmark holds the kinds of cases its authors thought of, and we worked on those kinds. CI
fails if either number gets worse. The caveats, what is missed, and results on real projects are in
[accuracy notes](docs/ACCURACY_NOTES.md).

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

More in [examples/](examples/).

## Limitations

- **No findings does not mean no cryptography.** Algorithms chosen at run time, and the defaults a
  TLS library negotiates, are invisible to a scan of files.
- **Container images and live servers are not scanned.** Use the tools in
  [the comparison](docs/COMPARISON.md) for those.
- **Compiled files are read, not analysed.** pqsift sees imported functions, names and constants,
  and key sizes in x86-64 Linux programs. There are no line numbers, Rust symbols are not decoded,
  and a Go program that uses TLS lists everything TLS brings along, at low confidence.
- **Home-made cryptography is recognised by its constants or shape.** An unusual or disguised
  implementation is missed.
- **It lists what is used, not whether it is used well.** AES-GCM with a repeated nonce passes here
  and is broken in practice.
- **Only Python is fully parsed.** The other languages use patterns on comment-stripped source, so
  wrong hits are possible; each finding carries a confidence level.
- **RSA keys whose purpose is unclear count as key establishment (P0).** If the file only signs
  with them, they are P1.
- **A dependency proves presence, not use**, so it is inventory without a priority.

The ranked list of open gaps is in [docs/GAPS.md](docs/GAPS.md).

## Security

pqsift makes no network calls, never runs the code it reads and skips symlinks. From a private key
it reads the public label (algorithm, curve, size) and never the secret; keys are never printed.
Reports list where your weak cryptography is, so treat them as confidential.
See [SECURITY.md](SECURITY.md) and the [threat model](docs/THREAT_MODEL.md).

## More

[Reference](docs/reference.md) · [Comparison with other tools](docs/COMPARISON.md) ·
[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Citation](CITATION.cff)

![How a scan works](docs/images/architecture.svg)

Apache-2.0, see [LICENSE](LICENSE).
