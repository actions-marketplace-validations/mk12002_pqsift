# pqsift

**Find the cryptography in your code, see what quantum computers will break, and get a plan to fix
it.** pqsift writes a Cryptographic Bill of Materials (CBOM), ranks every finding by urgency and
attaches the migration deadline it falls under.

```bash
pip install git+https://github.com/mk12002/pqsift   # "pip install pqsift" once it is on PyPI
pqsift .               # writes pqsift-report/report.html
pqsift plan .          # prints what to change, in order
```

No server, no account, no network access, no runtime dependencies.

- **12 languages**, plus compiled files, certificates, keys, infrastructure and lockfiles
- **Hidden cryptography** too: assembled names, and ciphers written out by hand
- **Deadlines** from NIST IR 8547, including the 2030 date for post-quantum key establishment
- **Pull requests** judged only on what they add, with a ready GitHub Action
- **CycloneDX 1.6**, SARIF, HTML and Markdown output, identical on every run

[Open a sample report](sample-report.html){ .md-button .md-button--primary }
[Command reference](reference.md){ .md-button }

![How a scan works](images/architecture.svg)

## Where to next

- [Explained simply](PROJECT_EXPLAINED.md): ten minutes, no background needed
- [Accuracy](ACCURACY_NOTES.md): what it finds and what it misses
- [Comparison](COMPARISON.md): when another tool fits better
- [Threat model](THREAT_MODEL.md): what pqsift does with the files it reads
- [Gaps and roadmap](GAPS.md)

Source and changelog: <https://github.com/mk12002/pqsift>
