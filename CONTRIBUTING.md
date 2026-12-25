# Contributing to pqsift

pqsift was created and is maintained by [Mohit Kumar](https://github.com/mk12002). You keep the
copyright on what you contribute and license it under Apache-2.0, like the rest of the project.

The two intended extension seams are **detectors** (new languages/artifact types) and the
**knowledge base** (new algorithms). Everything else — scoring, models, emitters — should
rarely need to change.

## Setup

```bash
pip install -e ".[dev]"
pytest            # everything must be green before and after your change
ruff check .
ruff format --check .
mypy src/pqsift
```

## Adding a language detector

1. **Create `src/pqsift/detectors/<lang>_det.py`** implementing the ABC in
   [`src/pqsift/detectors/base.py`](src/pqsift/detectors/base.py):

   ```python
   from collections.abc import Iterable
   from pathlib import PurePath

   from pqsift.core.models import Confidence, CryptoAsset
   from pqsift.detectors.base import Detector, Reporter


   class RubyDetector(Detector):
       name = "ruby"

       def applies_to(self, path: PurePath) -> bool:
           return path.suffix == ".rb"

       def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
           out = Reporter(path, content.splitlines(), self.name)
           ...  # out.add(line, "AES-256", mode="GCM") for every concrete match
           return out.assets
   ```

   Contract (enforced by review):
   - Yield an asset **only** for a concretely matched pattern at a real line. No "this file
     probably uses crypto" findings.
   - Resolve raw names through `pqsift.rules.names.parse()`, which also returns size, mode and
     curve; pass the canonical name into the asset. Blank out comments first with
     `pqsift.detectors.source`. Unknown names: don't guess — skip, or inventory with an honest note.
   - Set `confidence` honestly: parsed/AST match → `HIGH`; regex on a string literal →
     `MEDIUM`; bare token scan → `LOW`.
   - Never raise on malformed input — degrade (see `regex_fallback_scan`) or yield nothing.
   - `Reporter` builds snippets with `make_snippet()`; it truncates and redacts potential secret material.
     Never put file contents into `note`.
   - Set `usage_family` when the call site pins usage (a `Signature.getInstance` RSA is
     signature usage, which changes its HNDL scoring). Leave it `None` to use the
     knowledge-base default.

2. **Register it** in `src/pqsift/detectors/registry.py` (`LANGUAGE_MAP`).

3. **Add a fixture** under `tests/fixtures/<lang>/` containing at minimum: one classically
   broken usage, one quantum-vulnerable usage, one safe usage — each with a `KNOWN:` comment
   stating the expected algorithm and priority. Keep comments free of tokens your own regexes
   match (or your known-answer comment becomes a finding).

   Then look at two or three popular projects in that language. Real code differs from the code one
   makes up: add what you learn as single lines in `tests/test_real_world.py`.

4. **Add a test** in `tests/test_detectors.py` asserting the *exact* detection set —
   algorithms, modes, priorities, confidence — and extend the Gate-3 whole-tree known-answer
   set. False negatives on fixtures are never acceptable; false positives are acceptable only
   if marked low-confidence.

## Adding an algorithm to the knowledge base

1. Add the entry in `src/pqsift/rules/algorithms.py` with `family`, `quantum_status`,
   `classical_status`, `pqc_replacement`, and factual `notes`. Ground every claim in
   well-established cryptography; reference standards by name only (e.g. "NIST FIPS 203"),
   never with section numbers you haven't verified. **No CVE numbers, no CVSS scores, no
   statistics.**
2. Add synonyms to `SYNONYMS` (library spellings, curve names, OID-ish aliases).
3. Add a row to the truth table in `tests/test_severity.py` for the expected priority, and a
   spot-check in `tests/test_algorithms.py` if the synonyms are non-obvious.
4. Consistency rules (already tested): quantum-safe + classically-secure entries must have no
   `pqc_replacement`; anything broken/deprecated/quantum-broken must name its replacement.

## Other places to extend

| To recognize | Edit |
|---|---|
| a cipher written out by hand | `WORDS` and `TABLES` in `detectors/primitives_det.py`; compiled files use the same tables |
| a text operation that hides a name | `python_fold.py` or `source_fold.py`: pure functions only, always bounded |
| an SSH or SASL algorithm name | `detectors/protocol_det.py`, which reads strings in every language |
| a compiled format | `detectors/binary_det.py`; parse defensively and add the format to the fuzz test in `tests/test_binary.py` |
| a configuration key | `detectors/infra_det.py`, with one line in `tests/test_formats.py` and one harmless look-alike |

Compiled test samples live in `tests/compiled/` next to their source.

## Checking accuracy

For detector changes, run the labeled benchmark before and after:

```bash
git clone https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark ../CBOM-Benchmark
python benchmarks/score_cbom_benchmark.py ../CBOM-Benchmark --misses
```

`--misses` lists calibration cases only. Please do not tune against the scored set: its value is
that we have not looked. CI fails if recall drops below 94% or a false alarm appears.

A benchmark is not the world. `benchmarks/real_projects.py` scans 39 well-known projects at pinned
commits; compare its counts before and after, and look at a sample of what appeared and what went
away. `tests/test_hostile_input.py` fails if a new pattern becomes slow on text built to attack it.

## Good first contributions

- A library that is missed in your language: one line of code, one test.
- A false alarm you met: the smallest example that shows it.
- An example for `pqsift plan` in a language that has none (`rules/guidance.py`).
- Documentation that confused you.

The *Wrong or missed finding* issue form is the quickest way to report the first two.

## Deadlines and other facts with a date

Dates live in `src/pqsift/core/deadlines.py`. Change one only after reading the primary source,
and name that source in the docstring. News articles are not enough.

## Adding a fixture edge case

Walker and robustness edge cases live in `tests/test_hardening.py` and are generated into
`tmp_path` at test time rather than committed, except where a real on-disk artifact is the
point (like the synthetic certificate in `tests/fixtures/config/`). Never commit real key
material — fixtures use clearly fake base64 (`"FAKE KEY - NOT A REAL KEY"`).

## Ground rules

- Determinism is a product feature: same input → byte-identical output modulo the single
  top-level timestamp. If your change breaks the determinism tests, the change is wrong.
- `core` never imports a detector or an emitter. Detectors and emitters depend on `core`;
  `rules` depends on nothing internal but `core.models`.
- The README **Limitations** section must stay truthful — if your change adds a blind spot,
  document it there in the same PR.
