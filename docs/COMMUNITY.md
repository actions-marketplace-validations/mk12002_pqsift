# Ecosystem & Community

Where pqsift sits in the post-quantum / software-supply-chain landscape, and the
communities where engagement is most credible. pqsift openly acknowledges prior art;
positioning it honestly among these efforts is more valuable than claiming novelty.

## Standards pqsift already speaks

- **CycloneDX (OWASP)** — pqsift emits a CycloneDX 1.6 CBOM (the `cryptographic-asset`
  component type). CycloneDX is an OWASP flagship project, so this is the most natural
  community: the output format, its evolution, and CBOM tooling are all on-theme.
  Engagement: <https://cyclonedx.org/> · CBOM: <https://cyclonedx.org/capabilities/cbom/>.
- **NIST FIPS 203 / 204 / 205** — the migration targets in the knowledge base
  (`pqsift rules list`). pqsift references them by name only, never with invented
  section numbers.
- **NIST IR 8547** — the transition schedule (final, October 2026), including the US federal
  dates for key establishment and signatures. pqsift attaches these to findings.
- **NIST SP 1800-38 (NCCoE) — Migration to Post-Quantum Cryptography** — the practical
  program a pqsift CBOM feeds into (discover → prioritize → migrate).

## Communities where a contribution is credible

Retarget the generic "publish another blog / OWASP GenAI" advice: for a *cryptography*
tool, the high-signal communities are the PQC and CBOM ones, not the LLM-security ones.

| Community | Why it fits pqsift | How to engage |
|---|---|---|
| **OWASP CycloneDX** | pqsift produces its CBOM format | Issues/discussions on the spec; feedback on the crypto-asset schema; a CBOM-tooling entry |
| **Post-Quantum Cryptography Alliance (PQCA, Linux Foundation)** | Stewards **CBOMkit** — pqsift's honest prior art (see [COMPARISON.md](COMPARISON.md)) | Compare/contrast constructively; contribute test cases, language coverage, or accuracy findings |
| **NIST NCCoE PQC Migration project** | Real-world migration guidance a CBOM supports | Follow the practice guides; frame pqsift as a discovery-phase tool |
| **OWASP AI/GenAI** | *Only* if pqsift grows an AI-BOM angle | Not the current fit — noted for honesty |

## Honest positioning (the elevator version)

pqsift is **not** the first CBOM tool — IBM's work, now under the PQCA as CBOMkit, came
first. pqsift's distinct contribution is *engineering*: zero-dependency, offline, 12
languages plus compiled and infrastructure files, **prioritized** output with a deadline per finding, and
pull-request checks that judge only what a change adds. A serious program could use several tools; pqsift's edge is the
fast, prioritized, gate-able source inventory. The full comparison — including where the
alternatives are stronger — is in [COMPARISON.md](COMPARISON.md).

The evidence to bring along is the [proof page](PROOF.md).

## Responsible disclosure at scale

If a pqsift scan of a public project surfaces something genuinely serious, follow
coordinated disclosure — report privately, never publish an exploit, and give maintainers
time to fix. pqsift is a defensive tool; it detects and helps remediate, and never
generates exploit code. See [SECURITY.md](https://github.com/mk12002/pqsift/blob/main/SECURITY.md) and
[THREAT_MODEL.md](THREAT_MODEL.md).
