# How Lattice compares

Based on each project's public documentation and repository as of December 2026. We did not run the
other tools side by side. If something here is out of date, please open an issue.

## The tools

| Tool | What it is | Stands out for | Keep in mind |
|---|---|---|---|
| **Lattice** | command line, GitHub Action, MCP server | 12 languages plus configuration and certificates, deadlines per finding, judges pull requests on new findings only, no dependencies, offline | patterns rather than full parsing outside Python; no containers, binaries or live servers |
| **[sonar-cryptography](https://github.com/cbomkit/sonar-cryptography)** (PQCA) | SonarQube plugin | real syntax trees for Java, Python and C#; Go and C/C++ as optional profiles | needs SonarQube |
| **[CBOMkit](https://github.com/cbomkit/cbomkit)** (PQCA) | service around that plugin with a web view and compliance check | the best known CBOM project; browsing and storing CBOMs | a service to run |
| **[cbomkit-theia](https://github.com/cbomkit/cbomkit-theia)** (PQCA) | container image and folder scanner | certificates, keys and configuration inside images | not source code |
| **pqc-tools** (quantakrypto) | TypeScript tool set with an MCP server | rewrites code, checks against mandates | |
| **Crypto Finder** (SCANOSS) | command line | shows which cryptography is reachable | needs an API key; GPL-2.0 |
| **qunoq-scanner** | Rust command line | binaries, containers, live TLS and SSH | new project |
| **SonarQube** 2026.6 | commercial platform | built-in CBOM (beta) | Enterprise and Data Center editions; not on pull requests |

## Choose Lattice when

- you want an answer in a minute without a server, an account or a build;
- your code mixes languages, configuration and certificates;
- pull requests should be judged on what they add, not on the old backlog;
- nothing may leave your machine.

## Choose something else when

- **You run SonarQube and write mostly Java:** CBOMkit's plugin works on real syntax trees and
  resolves more than Lattice's patterns.
- **You ship containers or binaries:** cbomkit-theia or qunoq-scanner. Lattice reads source only.
- **You need what a server really negotiates:** testssl.sh or sslyze.
- **You need to know whether cryptography is used correctly** (repeated nonces, fixed IVs): CodeQL
  or Semgrep.
- **You want code rewritten for you:** pqc-tools. Lattice shows examples and leaves the change to
  you.

These combine well: CycloneDX output from several tools can be merged.
