# Threat model — for pqsift itself

pqsift is a security tool that reads source trees, which routinely contain the most sensitive
files in an organization (private keys, credentials, proprietary code). This document states
what pqsift does with that access, and what it will never do.

## What pqsift does

- **Reads files** under the path you point it at, subject to excludes, `.gitignore` and size caps
  (1 MB for text, 64 MB for compiled programs and archives). Archives are unpacked in memory, never
  to disk, with limits on entry size, number and total. File contents are held in memory only for the
  scan. Source files are read in two passes, because constants
  defined in one file can name the algorithm used in another.
- **Writes reports** (CBOM JSON, HTML, SARIF, Markdown) to the local output directory you choose.
- **Refuses planted links.** If the project being scanned contains the output folder, or a report in
  it, as a symbolic link, pqsift stops instead of writing to where the link points.
- **Answers an AI assistant**, only if you start `pqsift mcp`. It talks over standard input and
  output, opens no port, writes nothing, and refuses paths outside the folder it was started with.
  What it returns (paths, algorithm names, snippets) goes to the assistant you connected, which may
  send it to its provider.
- **Asks an AI model, only if you run `pqsift review`.** It sends about 25 lines around each of the
  most urgent findings, with file name and algorithm, to the provider you chose. Files that hold keys are
  never sent, and values that look like secrets are replaced first. That is a heuristic and can miss
  one, so run it with `--show` first to see the exact text. What happens to it then is governed by your
  agreement with that provider. With Ollama nothing leaves your computer.
- **Nothing else.** No telemetry, no update check, no rule download, no upload. The one file with network
  code (`pqsift/ai/provider.py`) is not loaded by any other command, and a test enforces that. Determinism is a design requirement precisely so output
  can be diffed and audited.

## Handling of secret material

- **Private keys:** pqsift reads the public label of a key: the algorithm identifier, the curve,
  the length of the modulus, and for encrypted keys the algorithms that protect it. It does not read
  the secret. PEM is decoded in small pieces that stop at the end of the label; because base64
  comes in groups of three bytes, up to two bytes beyond the label can be decoded, and they are
  dropped at once. A compiled or binary key file is in memory as a whole, like every scanned file,
  but only the label is interpreted. Nothing from inside a key is stored or printed. *Until version
  0.5 the key body was not decoded at all; the label was added so that a post-quantum inventory can
  say what a key is.* Covered by `tests/test_keys.py`, which searches every report format for the
  secret.
- **Keystores** (`.jks`, `.p12`, `.pfx`): certificates stored in the clear and the protecting
  algorithms are listed. No password is tried and nothing is decrypted.
- **Certificates and public keys:** these are public material; pqsift base64-decodes them and
  runs a minimal DER walk that extracts algorithms, key size, curve and expiry date. Anything that does not parse
  cleanly is reported as presence-only.
- **Snippets:** every snippet passes through a redaction filter that masks runs of ≥24
  base64/hex-like characters and drops PEM lines entirely. Losing context is always preferred
  over leaking a token.

## What pqsift will never contain

- Exploit generation or proof-of-concept attack code of any kind.
- Code that attempts to break, brute-force, or downgrade cryptography.
- Network I/O outside `pqsift review`.
- Fabricated security data: no invented CVEs, CVSS scores, vendor advisories, or statistics.
  The knowledge base encodes established cryptographic facts and references standards by name.

## Residual risks for users

- **An AI review can be wrong, or be talked into something.** The code it reads may contain text
  written for it. So its answers never change a priority, a score or a gate. Do not accept a finding
  only because a model called it harmless.
- **Report files are themselves sensitive.** A CBOM tells an attacker where your weak crypto
  lives. Treat `pqsift-report/` like an internal audit artifact: don't publish it, don't
  commit it (the default output directory is in `.gitignore`).
- **`pqsift.toml` belongs to the project being scanned.** It can accept findings and exclude folders,
  so whoever may change it can quiet the scan. Accepted findings stay visible in every report. In a
  pull-request gate, review changes to that file as you would review changes to the workflow.
- **Pull-request comments are as public as the repository.** The Action's `comment` and the job
  summary show findings to everyone who can read it.
- **Scan output includes file paths and one-line snippets.** The redaction filter is
  conservative but pattern-based; review reports before sharing them outside the team that
  owns the code.
- **A malicious repository cannot execute code via pqsift** (files are parsed, never
  imported or executed), but pathological inputs are still parsed — the walker's size cap and
  the defensive parsers (fuzz-tested) bound the blast radius to CPU time, and tests keep that time
  proportional to the size of a file. Working out assembled
  names is done by a small evaluator with a fixed list of text operations and a step limit; it
  cannot import, open or call anything.
