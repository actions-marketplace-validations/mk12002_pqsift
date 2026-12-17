# Releasing pqsift

The release pipeline is automated, but the **first PyPI publish requires one-time
maintainer setup** that no automation can do for you (it needs your PyPI account). This
document is the exact checklist.

## Versioning

pqsift uses semantic-ish versioning. The version lives in **two places that must match**:
`pyproject.toml` (`version = "..."`) and `src/pqsift/__init__.py` (`__version__`). Also update
`CITATION.cff` and the `@vX.Y.Z` / `rev:` examples in `README.md` and `docs/`. `pqsift
version`, the CBOM `metadata.tools`, and the SARIF driver all read the latter, so a release
must bump both and update `CHANGELOG.md`.

## Cutting a release (routine)

```bash
# 1. bump version in pyproject.toml AND src/pqsift/__init__.py, and update CHANGELOG.md
# 2. verify locally
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy src/pqsift && pytest
python -m build && twine check dist/*      # packaging is valid

# 3. tag and push — this triggers .github/workflows/release.yml
git tag v0.5.0
git push origin v0.5.0
```

The `release` workflow then: runs the test gate, builds the sdist+wheel, `twine check`s them,
creates a GitHub Release with generated notes and the artifacts attached, pushes a container image
to `ghcr.io/mk12002/pqsift` (new packages start private: make it public once in the package
settings), and (if PyPI is set
up, below) publishes to PyPI.

## One-time PyPI setup (maintainer action — cannot be automated here)

pqsift is **not yet on PyPI**. The name is the same everywhere: package, import and command. On
17 December 2026 `pqsift` was free on PyPI, TestPyPI, npm, crates.io and Homebrew, and no GitHub
repository had it. A name is only yours after the first upload, so do this soon.

1. **Rename the GitHub repository** to `pqsift` (Settings → General). Every link in this project
   already uses the new address, so do this before pushing. Then, in each local clone:
   `git remote set-url origin https://github.com/mk12002/pqsift.git`. GitHub redirects the old
   repository address; the documentation site moves to `https://mk12002.github.io/pqsift/` without
   a redirect.
2. **Create the project on PyPI** — either upload once manually with an API token, or create a
   "pending" Trusted Publisher (recommended, no long-lived token):
   - PyPI → your account → *Publishing* → *Add a pending publisher*
   - Owner: `mk12002`, Repository: `pqsift`, Workflow: `release.yml`, Environment: `pypi`
3. **Create the `pypi` GitHub Environment** in repo Settings → Environments (the `pypi` job in
   `release.yml` targets it). Optionally add required reviewers as a release approval gate.
4. **Tag a release** (routine steps above). The `pypi` job publishes via OIDC trusted
   publishing — no secrets stored in the repo.

### Verifying on TestPyPI first (optional but recommended)

```bash
python -m build
twine upload --repository testpypi dist/*
pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple pqsift
pqsift version
```

## Fresh-environment install check (every release)

Editable installs hide packaging bugs. Before announcing a release, verify a clean install:

```bash
python -m venv /tmp/fresh && /tmp/fresh/bin/pip install dist/pqsift-*.whl
/tmp/fresh/bin/pqsift version
/tmp/fresh/bin/pqsift scan <somewhere> --format cbom --out /tmp/r
```

## Docs site

Pushing docs changes to `main` triggers `.github/workflows/docs.yml`, which builds the MkDocs
site and deploys to GitHub Pages — **once you enable Pages** (Settings → Pages → Source:
"GitHub Actions").
