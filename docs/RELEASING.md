# Releasing pqsift

For the first release, set up PyPI Trusted Publishing (project `pqsift`, workflow `release.yml`,
environment `pypi`) and the matching `pypi` environment in GitHub. This page covers every release
after that.

## Version numbers

While the version starts with 0, a new minor version (0.6.0) may change options, scores or output, and
the changelog says how. A patch version (0.6.1) only fixes things.

The version is in four files, and a test fails if they differ: `pyproject.toml`,
`src/pqsift/__init__.py`, `CITATION.cff` and `server.json`. `space/worker.js` has it too. The examples with `@vX.Y.Z` or `rev:` in
the README and in `docs/` have to follow.

## Steps

1. Raise the version in the four files and the examples. Update `date-released` in `CITATION.cff`.
2. Date the section in `CHANGELOG.md`.
3. Write the release text in `.github/releases/vX.Y.Z.md`. The release stops without it.
4. Run the checks:

    ```bash
    ruff check . && ruff format --check . && mypy src/pqsift && pytest
    mkdocs build --strict
    python -m build && twine check --strict dist/*
    ```

5. Install the wheel in a fresh environment. An editable install hides packaging mistakes.

    ```bash
    python -m venv ../fresh && ../fresh/bin/pip install dist/pqsift-*.whl
    ../fresh/bin/pqsift version
    ```

6. Merge through a pull request, then tag the result on `main`:

    ```bash
    git tag -a vX.Y.Z -m "pqsift X.Y.Z"
    git push origin vX.Y.Z
    ```

7. Approve the upload: **Actions** → `release` → **Review deployments**.

## What the workflow does

`.github/workflows/release.yml` works in this order, so nothing is public before PyPI has accepted
the files:

1. **Build.** It checks that the tag, the version and the release text agree, runs the tests, builds
   the package and signs a record of where it was built.
2. **PyPI**, through trusted publishing. No token is stored anywhere.
3. **GitHub release**, with the text from `.github/releases/` and the files attached.
4. **Container image**, at `ghcr.io/mk12002/pqsift`.

Anyone can check that a file came from this workflow:

```bash
gh attestation verify pqsift-X.Y.Z-py3-none-any.whl --repo mk12002/pqsift
```

A version number can be used only once on PyPI. If a release is broken, yank it there and publish the
next patch version.

## The browser demo

Once the new version is on PyPI, upload the `space/` folder. The page installs that exact version, so
uploading earlier breaks the demo. `PQSIFT` in `space/worker.js` holds the version, and a test checks it.

```bash
hf upload mk12002/pqsift space . --repo-type space
```

## The website

A change under `docs/` on `main` rebuilds <https://mk12002.github.io/pqsift/>.
