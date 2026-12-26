# Command and configuration reference

## `pqsift [scan] [path]`

`pqsift .` is short for `pqsift scan .`. Options may come first: `pqsift --fail-on P0 src`. A folder
that has the name of a command (`plan`, `diff`, ...) needs the long form.

| Option | Values | Default | Meaning |
|---|---|---|---|
| `--format` | `html`, `cbom`, `sarif`, `md`, `all` | `html` | which reports to write |
| `--out DIR` | path | `pqsift-report/` | output folder |
| `--fail-on` | `P0` to `P3` | none | exit 1 if a finding is at or above this priority |
| `--baseline CBOM` | earlier `cbom.json` | none | `--fail-on` then counts only findings that are new since it |
| `--policy` | `pqc-kex`, `cnsa2`, `cnsa1`, `fips140` | none | exit 1 on violations of a profile |
| `--mandate` | `nist`, `us-federal`, `india-cii`, `india` | none | exit 1 if a finding is past its deadline |
| `--profile` | `cert-in` | none | also write `cert-in.md`, the CBOM checked against [CERT-In's minimum elements](#cert-in-report), and `cbom.json` |
| `--as-of` | `YYYY-MM-DD` | today | the date `--mandate` compares with |
| `--exclude GLOB` | repeatable | none | paths to skip |
| `--skip-build-output` | flag | off | leave out `dist`, `build` and `target` (files in `.gitignore` are always left out) |
| `--languages LIST` | `py,java,js,go,c,rust,csharp,ruby,php,swift` | all | limit the language detectors |
| `--max-file-bytes N` | positive integer | 1000000 | skip larger text files; compiled files have their own limit of 64 MB |
| `--require-complete` | flag | off | exit 1 if nothing could be analyzed or a file was not fully read |
| `--cyclonedx` | `1.6`, `1.7` | `1.6` | CycloneDX version of `cbom.json` |
| `--quiet` | flag | off | no summary on screen |
| `-v`, `--verbose` | flag | off | diagnostics on stderr |

Configuration, infrastructure, keys, dependencies, SSH and SASL names, QKD clients, compiled files and
home-made ciphers are always looked at, whatever `--languages` says. `.gitignore` files are followed in full,
including nested ones and those of the repository around the folder.

Files written to `--out`: `report.html`, `cbom.json`, `findings.sarif`, `summary.md`. The HTML report
groups findings by algorithm: select one to see every place. The screen shows the counts, the five
most urgent algorithms and, when a gate with `--baseline` fails, the new findings.

## `pqsift plan [path]`

Prints an ordered migration plan: unsafe today, then key establishment, then signatures, then the
rest. Each step lists locations, the replacement, the deadline and, where there is one, example
code in the language concerned.

| Option | Values | Default |
|---|---|---|
| `--mandate` | `nist`, `us-federal`, `india-cii`, `india` | `nist` |
| `--format` | `md`, `json` | `md` |
| `--out FILE` | path | screen |

The plan suggests; it never edits your code.

## `pqsift review [path]`

Asks a language model what each finding is used for. A rule sees MD5; it cannot see whether that MD5
names a cache file or stores a password. **This is the only command that uses the network**, and it is
off unless you run it.

```bash
export OPENAI_API_KEY=...                      # or a key from the table below
pqsift review . --show                         # exactly what would be sent; sends nothing
pqsift review . --list-models                  # what your key can use
pqsift review . --model MODEL --out review.md
pqsift review . --provider ollama --model MODEL   # on your own computer, no key
```

| `--provider` | Key | Address |
|---|---|---|
| `openai` | `OPENAI_API_KEY` | built in |
| `anthropic` | `ANTHROPIC_API_KEY` | built in |
| `gemini` | `GEMINI_API_KEY` or `GOOGLE_API_KEY` | built in |
| `openrouter` | `OPENROUTER_API_KEY` | built in |
| `azure` | `AZURE_OPENAI_API_KEY` | `AZURE_OPENAI_ENDPOINT`, for example `https://NAME.openai.azure.com`; `--model` is the deployment name |
| `ollama` | none | `http://localhost:11434/v1` |
| `custom` | `PQSIFT_AI_KEY`, if it needs one | `--base-url`: any service with the OpenAI chat format, such as Groq, Mistral, DeepSeek, vLLM or LM Studio |

| Option | Default | Meaning |
|---|---|---|
| `--provider` | `PQSIFT_AI_PROVIDER`, or the only one with a key | who to ask |
| `--model` | `PQSIFT_AI_MODEL` | required; pqsift has no favorite |
| `--base-url` | `PQSIFT_AI_BASE_URL` | another address for the provider |
| `--limit N` | 20 | how many findings, most urgent first; five per request |
| `--include-tests` | off | also review findings in tests |
| `--show`, `--list-models` | | see above |
| `--format`, `--out` | `md`, screen | `md` or `json`, and a file to write to |

For every finding you get a verdict (*protects something*, *probably not a security use*, *unclear*), the
reason, and advice. Exit code 0 means answered, 2 means an error.

**The answers are opinions.** They never change a priority, a score, a gate or a CBOM. For findings the
model thinks harmless it prints entries for `pqsift.toml`; the reason is left for you to write.
Settings for this command are never read from the scanned project, because it could redirect your key.
What is sent and what is removed first: [threat model](THREAT_MODEL.md#what-pqsift-does).

## `pqsift diff <old.json> <new.json>`

Shows what changed between two CBOMs. Findings accepted in `pqsift.toml` are left out.

| Option | Values | Meaning |
|---|---|---|
| `--fail-on-new` | `P0` to `P3` | exit 1 if new findings at or above this priority appeared |
| `--format` | `text`, `json` | default `text` |
| `--out FILE` | path | write to a file |

## `pqsift trend <cbom.json> ...`

Prints a table with one row per CBOM: date, score, post-quantum key-establishment share and counts.
Keep one CBOM per release or month to show progress.

## `pqsift mcp [--root DIR]`

Runs a [Model Context Protocol](https://modelcontextprotocol.io) server on standard input and
output. Tools: `scan`, `migration_plan`, `check_policy`, `explain_algorithm`. It is read-only, has
no network access and refuses paths outside `--root` (default: the current folder).

```json
{ "mcpServers": { "pqsift": { "command": "pqsift", "args": ["mcp", "--root", "."] } } }
```

## `pqsift rules list` and `pqsift version`

`rules list` prints the knowledge base. `version` or `--version` prints the version.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | finished, no gate failed |
| 1 | a gate failed: `--fail-on`, `--policy`, `--mandate`, `--require-complete` or `--fail-on-new` |
| 2 | wrong usage: missing path, invalid option, unreadable CBOM; or the report would be written through a symlink |

## Deadlines

| Schedule | Key establishment | Signatures |
|---|---|---|
| `nist` | 2035-12-31 | 2035-12-31 |
| `us-federal` | 2030-12-31 | 2031-12-31 |
| `india-cii` | 2029-12-31 | 2029-12-31 |
| `india` | 2033-12-31 | 2033-12-31 |

The two schedules for India are the full-migration dates of the task force of the National Quantum
Mission: *[Report on Quantum-Safe Ecosystem in India](https://www.dst.gov.in/static/uploads/2026/07/dba5f97fa8f4c8db5ef668306548a470.pdf)*,
Department of Science & Technology, May 2026. `india-cii` is for critical information infrastructure,
`india` for other enterprises. The task force recommends them; they are not law. It also sets earlier
milestones, which depend on facts a scan cannot see:

| | Foundations | High-priority systems | Full migration |
|---|---|---|---|
| Critical information infrastructure | 2027-12-31 | 2028-12-31 | 2029-12-31 |
| Other enterprises | 2028-12-31 | 2030-12-31 | 2033-12-31 |

Source for `nist` and `us-federal`: NIST IR 8547 (October 2026), which also states the dates that Executive Order
14412 and OMB M-26-15 set for US federal high value assets and high impact systems. NIST
*deprecates* the same algorithms after 2030, five years before disallowing them. SHA-1 and
SHA-224 end after 2030, and what is due earlier keeps its earlier date in every schedule.

`now` marks what is unsafe today and what NIST no longer allows for new data:

- **3DES encryption**, [disallowed after 2023](https://csrc.nist.gov/news/2023/nist-to-withdraw-sp-800-67-rev-2).
  Decrypting existing data is still allowed.
- **DSA signing**, [removed by FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) and ended with the
  withdrawal of FIPS 186-4 in February 2024. Verifying old signatures is still allowed.

pqsift assumes the stricter case. Record a decrypt-only or verify-only use as accepted in
`pqsift.toml`.

Without `--mandate`, reports quote the `nist` dates and nothing is gated on them.

## Policies

| Key | Checks |
|---|---|
| `pqc-kex` | nothing establishes keys or encrypts with quantum-vulnerable public-key cryptography; ML-KEM and hybrids pass |
| `cnsa2` | NSA CNSA 2.0: AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87, LMS/XMSS |
| `cnsa1` | NSA CNSA 1.0, pre-quantum: P-384, RSA and DH of at least 3072 bits |
| `fips140` | illustrative list of FIPS-approved algorithms; 3DES and DSA are not on it |

Sizes, curves and parameter sets are checked where the source names them. A pass is not a
certificate of compliance.

### Quantum key distribution (QKD)

pqsift lists clients of the ETSI GS QKD 014 key-delivery interface as inventory. They get no
priority and do not count as post-quantum key establishment, because the requirement is met with
ML-KEM, not with QKD.

## CERT-In report

`pqsift scan . --profile cert-in` compares the CBOM with Table 9 of CERT-In's
[Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM, version 2.0](https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf)
(9 July 2025).

| Asset type | Minimum elements |
|---|---|
| Algorithms (8) | name, asset type, primitive, mode, crypto functions, classical security level, OID, list |
| Keys (7) | name, asset type, id, state, size, creation date, activation date |
| Protocols (5) | name, asset type, version, cipher suites, OID |
| Certificates (10) | name, asset type, subject, issuer, not valid before, not valid after, signature algorithm, public key, format, extension |

- An element is *filled*, *partly filled*, *missing* or *not applicable*. A hash has no mode, and TLS has no
  registered OID.
- The same algorithm in 40 places is one asset. A certificate is one asset too.
- The classical security level follows NIST SP 800-57 Part 1. A size between two rows gets the lower row,
  and an algorithm that is broken or whose size is unknown gets none.
- *Crypto functions* are what the algorithm can do, not which of them your code calls.
- *Id* is the place where the key was found, unless you record a better one.
- The state and dates of a key are in no file. Record them under `[[key]]`, see below.

`cbom.json` holds the same values in CycloneDX fields. The report shows coverage of the elements. It is not a
certificate of compliance, and it covers only what a scan of the files can find: keys in a cloud key
service or an HSM have to be added by hand.

## `pqsift.toml`

Read from the folder being scanned. A `lattice.toml` from before the project was renamed still works
if there is no `pqsift.toml`.

```toml
[[accept]]
algorithm = "MD5"                     # required: name or synonym
path = "legacy/cache/**"              # optional glob, default everything
reason = "cache key; TICKET-123"      # required
expires = 2027-06-01                  # optional; afterwards the finding counts again

[scan]                                # defaults; command-line options win
exclude = ["third_party/**"]
languages = ["py", "go"]
fail_on = "P0"
max_file_bytes = 2000000

[[key]]                               # facts for the CBOM that no file shows
path = "deploy/keys/*.pem"            # required: as shown in the report
id = "kms-2026-014"
state = "active"                      # pre-activation, active, suspended, deactivated, compromised, destroyed
created = 2026-01-10
activated = 2026-02-01
```

An accepted finding stays in every report, marked with its reason, but leaves the gates and the
score. An entry without a reason is rejected with a warning. A malformed file accepts nothing.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: mk12002/pqsift@v0.6.0
  with:
    fail-on: P0
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | folder to scan |
| `fail-on` | none | `P0` to `P3` |
| `new-only` | `true` | on pull requests, count only findings the change introduces |
| `policy` | none | as `--policy` |
| `mandate` | none | as `--mandate` |
| `comment` | `false` | keep one summary comment on the pull request; needs `pull-requests: write` |
| `upload-sarif` | `false` | send to code scanning; needs `security-events: write` |
| `output-dir` | `pqsift-report` | where reports go |
| `token` | workflow token | used for the comment |

Output: `report-dir`. The summary always appears on the job page. Pull requests from forks get a
read-only token, so the comment is skipped there with a warning; the gate still works.

## Other CI systems

```bash
pqsift scan base-checkout --format cbom --out base
pqsift scan . --format all --baseline base/cbom.json --fail-on P0
```

`summary.md` is written for posting as a comment. There is a ready-made
[GitLab CI job](https://github.com/mk12002/pqsift/blob/main/docs/examples/gitlab-ci.yml).

## Coverage

Every report says how much was read, as `pqsift:coverage` in the CBOM and `coverage` in SARIF:

| Value | Meaning | Score |
|---|---|---|
| `complete` | everything pqsift reads was read | 0 to 100 |
| `partial` | some files were too large, unreadable or not valid Python; they are listed | 0 to 100, marked partial |
| `none` | nothing pqsift reads was found | *not analyzed*, no number |

Binary data such as images does not count against coverage. `--require-complete` accepts only `complete`.

## CBOM contents

CycloneDX 1.6 JSON, or 1.7 with `--cyclonedx 1.7`; both are validated against the official schemas. 1.7
adds registered names in `algorithmFamily` and `ellipticCurve`. RSA has no family there, because the
registry divides it by padding, which a key alone does not tell. Extra facts are in
properties named `pqsift:*`, such as `pqsift:priority` and `pqsift:deadline`. `diff`, `trend` and
`--baseline` also read older files that use `lattice:*`.

Findings in compiled files are on line 1, and their note says where they were seen, for example
`compiled class com/shop/Pay.class and 3 more`.
