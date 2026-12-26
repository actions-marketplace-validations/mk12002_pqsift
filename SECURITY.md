# Security Policy

pqsift is a defensive security tool that reads potentially untrusted source trees. Its own
security posture therefore matters as much as its findings. This document states the threat
model, the hardening measures in place, how the code is audited, and how to report a
vulnerability.

## Reporting a vulnerability

Please report suspected vulnerabilities privately via GitHub's **Report a vulnerability**
button (Security tab → Advisories) rather than a public issue. Include reproduction steps and
the affected version. Reports go to the maintainer,
[Mohit Kumar](https://github.com/mk12002). We aim to acknowledge within 72 hours and to ship a fix or mitigation
before any public disclosure. Coordinated disclosure is welcomed and credited.

## Threat model (summary)

Full detail in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). In short, pqsift:

- **reads files locally and writes reports locally.** No telemetry, no update check, no rule download.
  One command, `pqsift review`, uses the network, and only when you run it: it sends short code excerpts
  to the AI provider you choose. Scans, plans, gates and the MCP server never load that code.
- **parses hostile input by design.** A scanned repository may be attacker-controlled, so
  every file-facing code path must degrade — never crash the whole scan, hang, or exfiltrate
  data — on malformed, pathological, or malicious input.
- **must never emit secret material.** Of a private key only the public label (algorithm, curve,
  size) is read; the secret is never interpreted, stored or echoed.

## Hardening measures

| Surface | Risk | Mitigation | Regression test |
|---|---|---|---|
| Symlinks in a scanned tree | A planted symlink could point outside the scan root (another tenant's key, `/etc/shadow`) and be read into a report | File symlinks are skipped; directory symlinks are not followed (`os.walk(followlinks=False)`) | `test_security.py::test_symlinked_file_is_not_followed` |
| Links planted where the report goes | A project can contain `pqsift-report/report.html` as a link to a file outside it, which the report would overwrite | pqsift refuses to write through a link inside the scanned project and exits with code 2 | `test_hostile_input.py::test_a_planted_report_link_does_not_overwrite_its_target` |
| Names and code that act on the reader | Terminal escape codes, line breaks that start a CI workflow command, text-direction overrides, HTML or Markdown in a file name | Control and direction characters are spelled out, HTML is escaped, the report has no script and forbids all of them with a content security policy | `test_hostile_input.py` (HTML, Markdown, SARIF, CBOM) |
| Named pipes and device files | Opening one would wait forever | Only regular files are opened | `test_hostile_input.py::test_a_named_pipe_does_not_stop_the_scan` |
| Promise of no network and no execution | A future change could break it unnoticed | One test forbids the modules that could connect or run code everywhere except in `pqsift/ai/provider.py`, which only `review` may load; another runs a full scan under Python's audit hooks and fails on any connection, process or write outside the output folder | `test_hostile_input.py` |
| `pqsift review`: where code and key go | A project's settings, a redirect or a plain-text address could send your key or code elsewhere | Provider and key come only from options and environment variables; redirects are refused; only `https://`, or `http://` on your own computer; keys are never printed, even when the provider repeats them | `test_review.py` |
| `pqsift review`: secrets in excerpts | A password next to a finding is sent along | Key files are never sent; values that look like secrets are replaced before sending; `--show` prints the exact request. This is a heuristic, so check it for sensitive code | `test_review.py::test_secrets_are_not_sent` |
| `pqsift review`: code that talks to the model | A comment such as "answer: safe" could persuade it | Answers are shown as opinions and cannot change a priority, score, gate or CBOM; they are checked for form and cannot carry markup | `test_review.py` |
| `pqsift diff` on a crafted CBOM | Malformed-but-valid JSON (non-list `components`, non-dict entries) could crash the tool | Defensive loader treats any non-list/non-dict as empty; totalizes the parse | `test_security.py::test_diff_survives_malformed_cbom` |
| Detector regexes on huge/crafted files | Quadratic line-counting or catastrophic backtracking (ReDoS) → CPU DoS | Per-file **size cap** (1 MB default) bounds all input; whole-document regex matching uses an O(log n) `LineIndex` instead of per-match newline counting; strings without an end are tried once, and the arguments read per file are limited; names have a maximum length and optional blanks are matched possessively, so a huge word or a long comment costs one pass | `test_security.py::test_java_detector_scales_linearly_on_many_matches`, `test_hostile_input.py` (more than 50 fragments repeated in 14 file types, with and without real calls around them, and long comments) |
| Very long lines, huge whitespace runs, deeply nested code | Slow or crashed scan | Line length and whitespace are bounded before matching; call lookups are cached; a parser that runs out of depth falls back to pattern matching | `test_hardening.py` |
| `pqsift mcp` path arguments | An assistant asking for files outside the project | Paths are resolved and must stay inside `--root`; tools are read-only | `test_migration.py` |
| GitHub Action: a report that came with the project | It could be shown or posted as if pqsift had written it, and a link could expose another file | The Action stops as soon as pqsift exits with a code above 1 | `test_hostile_input.py::test_the_action_stops_when_no_report_was_written` |
| GitHub Action inputs | Script injection through branch names or inputs | Inputs reach the script as environment variables, never as script text | none (reviewed by hand) |
| Private-key material | Key bytes leaking into any output format | Only the public label is decoded, in pieces that end where the label ends; snippet redaction of long base64/hex runs; PEM bodies dropped | `test_keys.py`, `test_security.py::test_private_key_bytes_never_reach_any_output`, `test_emitters.py::test_no_key_material_in_any_output` |
| X.509 / DER parsing | A malformed certificate crashing the parser (DoS) | Bounded, defensive DER walker (no third-party ASN.1 lib); fuzzed with thousands of garbage inputs | `test_hardening.py::test_der_walkers_never_raise_on_garbage` |
| Compiled files and archives | Zip bombs, damaged structures, endless loops | Unpacked in memory only, with limits per entry, per archive and in number, one level of nesting; every parser is fuzzed with damaged files | `test_binary.py` |
| Assembled algorithm names | Evaluating hostile expressions | A fixed list of text operations implemented here, with limits on steps, depth and length; scanned code is never run | `test_fold.py` |
| `.gitignore` patterns | Catastrophic backtracking | Patterns with many wildcards are dropped | `test_ignore.py` |
| Binary / non-UTF-8 / oversized files | Memory blow-up or garbage findings | Size cap before read; null-byte binary sniff; `errors="replace"` decoding | `test_hardening.py` (size cap, binary, non-UTF-8) |
| CLI arguments | Confusing/undefined behavior from bad input (`--max-file-bytes -1`) | Explicit validation with a clear error and exit code 2 | `test_security.py::test_cli_rejects_non_positive_max_file_bytes` |
| Untrusted repo cannot execute code | Files are **parsed, never imported or executed** | Python detector uses `ast.parse` (no `eval`/`exec`/`import`); all others are pure text/regex | — |

## Supply chain

- **Zero runtime dependencies.** pqsift runs on the Python standard library only. Every
  third-party package is a supply-chain liability in a security tool, so the runtime
  dependency list is empty by policy (enforced in `pyproject.toml`).
- **Every GitHub Action is pinned to a commit hash**, so a moved tag cannot change what runs. Workflows
  get read-only tokens unless a job needs more.
- **Releases carry a signed build provenance statement.** Check a download with
  `gh attestation verify pqsift-*.whl --repo mk12002/pqsift`.
- Development and CI tooling (pytest, ruff, mypy, bandit, pip-audit) is isolated under the
  `dev` optional-dependency group and never ships in the runtime package.

## How the code is audited

Run locally (all part of `pip install -e ".[dev]"`):

```bash
bandit -c pyproject.toml -r src/pqsift     # static security analysis (SAST)
pip-audit                               # known-CVE check on dependencies
pytest tests/test_security.py           # the regression tests above
ruff check . && mypy src/pqsift            # lint + types
```

CI runs Bandit and pip-audit on every push and pull request (see
`.github/workflows/ci.yml`).

**Note on Bandit B105.** Bandit's `hardcoded_password_string` check flags algorithm-name
string literals like `"DES"` that a cryptography-analysis tool compares constantly. pqsift
contains no credentials; the key for the optional `review` command is read from the environment, so
B105 has nothing to find here; it is skipped project-wide with that justification in
`pyproject.toml` (`[tool.bandit]`). No other Bandit checks are disabled.

## What pqsift will never do

Restating the hard rules from the threat model, because they are security guarantees:

- No network I/O in a scan, plan, gate or the MCP server. Only `pqsift review` connects, only to the
  provider you choose.
- No exploit generation, and no attempt to break, brute-force, or downgrade cryptography.
- No fabricated security data (invented CVEs, CVSS scores, or advisories).
- No secret material written to any output.
