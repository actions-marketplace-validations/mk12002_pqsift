# Lattice

**Find the cryptography in your code, see what quantum computers will break, and get a plan to fix
it.** Lattice writes a Cryptographic Bill of Materials (CBOM), ranks every finding by urgency and
attaches the migration deadline it falls under.

```bash
pip install git+https://github.com/mk12002/Lattice
lattice scan .          # writes lattice-report/report.html
lattice plan .          # prints what to change, in order
```

No server, no account, no network access, no runtime dependencies.

- **12 languages**, plus certificates, keys, infrastructure files and dependency lockfiles
- **Deadlines** from NIST IR 8547, including the 2030 date for post-quantum key establishment
- **Pull requests** judged only on what they add, with a ready GitHub Action
- **CycloneDX 1.6**, SARIF, HTML and Markdown output, identical on every run

[Open a sample report](sample-report.html){ .md-button .md-button--primary }
[Command reference](reference.md){ .md-button }

![How a scan works](images/lattice-architecture.svg)

## Where to next

- [Explained simply](PROJECT_EXPLAINED.md): ten minutes, no background needed
- [Accuracy](ACCURACY_NOTES.md): what it finds and what it misses
- [Comparison](COMPARISON.md): when another tool fits better
- [Threat model](THREAT_MODEL.md): what Lattice does with the files it reads
- [Gaps and roadmap](GAPS.md)

Source and changelog: <https://github.com/mk12002/Lattice>
