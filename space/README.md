---
title: pqsift - post-quantum readiness
emoji: 🔐
colorFrom: indigo
colorTo: gray
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
short_description: See which cryptography quantum computers will break.
tags:
  - security
  - cryptography
  - post-quantum
  - cbom
  - static-analysis
---

# pqsift

Paste a source or configuration file. pqsift lists the cryptography it uses, says what a quantum computer would
break and what is already weak, and what to change first.

This Space runs the released [`pqsift`](https://pypi.org/project/pqsift/) package inside your browser.
The page downloads Python and the package, but **your code is never uploaded**.

For whole projects, compiled files, CycloneDX output and pull-request checks, use the full tool:

```bash
pip install pqsift
pqsift scan .
```

[Source](https://github.com/mk12002/pqsift) · [Docs](https://mk12002.github.io/pqsift/) · Apache-2.0
