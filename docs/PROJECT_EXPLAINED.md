# pqsift, explained simply

*For a manager, a recruiter, a first-time contributor, or anyone curious. No cryptography needed.*

## The problem

Most encryption on the internet relies on RSA or elliptic curves. A large enough quantum computer
will break both. Nobody has one yet, but an attacker can **record encrypted traffic today and
decrypt it later**. Data that must stay secret for ten years is already at risk.

Replacements exist. NIST published them in 2024, and dates are now attached: US federal high-value
systems must use post-quantum **key establishment** by the end of 2030 and post-quantum
**signatures** by the end of 2031. NIST plans to disallow the old algorithms altogether after 2035.

The first obstacle is simple: nobody knows where all their cryptography is. It sits in code,
certificates, server settings, deployment files and libraries. **pqsift finds it, ranks it, and
says what to do first.**

## What it does

```bash
pqsift .          # what do I have, and how urgent is it?
pqsift plan .     # what do I change, in which order, by when?
```

The scan produces a **CBOM**, a Cryptographic Bill of Materials: an ingredients list of the
cryptography in a system.

| File | For |
|---|---|
| `report.html` | people: one page that works offline |
| `cbom.json` | other tools and auditors, in the CycloneDX standard |
| `findings.sarif` | GitHub code scanning |
| `summary.md` | pull-request comments |

![pqsift HTML report](images/report-light.png)

## How it ranks

pqsift asks three questions about each finding.

1. **Is it broken already?** MD5, SHA-1, DES and 1024-bit RSA are. That is **P0**, act now.
2. **Will a quantum computer break it, and can traffic be recorded today?** RSA encryption and
   Diffie-Hellman: also **P0**.
3. **Will a quantum computer break it, but recording does not help?** Signatures, such as ECDSA. A
   signature cannot be forged backwards in time, so this is **P1**.

Outdated but not broken algorithms are **P2**. A broken algorithm in a use the code itself marks as
unrelated to security is **P3**. Everything else passes, including AES-128 and SHA-256, which NIST
keeps.

![Priority decision flow](images/scoring-model.svg)

## "Quantum keys": two different things

- **Post-quantum key establishment** means agreeing on a secret with mathematics that quantum
  computers cannot break. It runs on ordinary computers. The standard is ML-KEM, often combined
  with an older method as a *hybrid*. **This is what the 2030 requirement asks for.**
- **Quantum key distribution (QKD)** sends keys using physics and needs special hardware. It does
  not satisfy that requirement.

pqsift shows what share of your key establishment is already post-quantum, can fail a build that
still uses the old kind (`--policy pqc-kex`), and lists QKD clients separately so that nobody
mistakes one for the other.

## Fitting into daily work

- **New problems only.** On a pull request, pqsift compares with the base and complains only about
  what was added. Old findings do not block anyone.
- **Exceptions with a reason.** MD5 as a cache key may be fine. You write that down, with an
  optional expiry date. The finding stays visible but stops failing builds.
- **Progress over time.** `pqsift trend` compares saved reports.
- **AI assistants** can ask pqsift directly through MCP, read-only.

## Can you trust it?

It is safe to run: it has no network code and never executes what it reads. From a private key it
reads only the label that says what kind of key it is, never the secret part.

On a public benchmark with known answers it found **390 of 410** cases (95%) with **no false
alarms** on the clean files, measured with our own script. Your own code will be harder than a
benchmark: pqsift still misses algorithms chosen while a program runs, disguised code, and anything
inside containers. [The details](ACCURACY_NOTES.md) say what to keep in mind about that number.

One real example: `age`, a respected modern encryption tool, scores 61 out of 100. Nothing is wrong
with it today. Most of its key exchange is simply from before the post-quantum standards, and that
is the state of nearly all software.

## Under the hood

About 13,000 lines of Python with no dependencies. Files pass through four steps: **walk** the
folder, **detect** cryptography, **assess** each finding against a table of 66 algorithms, and
**write** the reports. Adding a language means adding one file. More than 600 tests check the
ranking rules, every language, identical output on every run, and that no private key ever leaks
into a report.

## Words

| Term | Meaning |
|---|---|
| CBOM | list of the cryptography in a system |
| Post-quantum | safe against quantum computers |
| Key establishment | how two sides agree on a secret key |
| Hybrid | old and new method together; safe if either one holds |
| ML-KEM, ML-DSA | the new standards for keys (FIPS 203) and signatures (FIPS 204) |
| Harvest now, decrypt later | record traffic today, read it once a quantum computer exists |
| QKD | quantum key distribution, key delivery over special hardware |
