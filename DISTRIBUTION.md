# pqsift: publishing and promotion playbook

Everything from this folder to a published, open-source project that people find. Do the parts in
order. ⬜ needs your account and a click. ✅ is already done in the repository.

| Part | What | Time |
|---|---|---|
| [A](#a-before-you-start) | Accounts, private reports, last checks | 1 to 2 hours |
| [B](#b-put-the-code-on-github) | Rename the repository and push | 20 min |
| [C](#c-set-up-the-repository) | Set up the repository | 40 min |
| [D](#d-publish-to-pypi) | Publish to PyPI and create the release | 40 min |
| [E](#e-right-after-the-release) | Marketplace, DOI, badges, directories | 1 hour |
| [F](#f-promote-it) | Promote it | About three weeks |
| [G](#g-keep-it-alive) | Keep it alive | Ongoing |
| [H](#h-papers-arxiv-and-journals) | Papers: arXiv and journals | Later |
| [I](#i-when-something-goes-wrong) | When something goes wrong | |
| [J](#j-what-was-done-and-why-it-stands-out) | What was done, and why it stands out | For your CV and interviews |

The times are estimates for a person doing it for the first time.

**Publish first, today if you can.** The public README already tells people to run
`pip install pqsift`, and that name is still free on PyPI. Until your first upload, anyone could
register it, and people would install *their* code. The short way there:

1. [B1](#b1-rename-the-repository-) Rename the repository → push
2. [D1](#d1-tell-pypi-to-expect-you-) and [D2](#d2-require-your-approval-for-each-upload-) Set up PyPI
3. [D5](#d5-switch-on-zenodo-to-get-a-doi-) Switch on Zenodo, so this release gets a DOI
4. [D4](#d4-set-the-date-) and [D6](#d6-merge-tag-publish-) Set the date, tag, approve
5. [D7](#d7-check-it-as-a-stranger-would-) Check that it installs

If you take this short way, leave C6 for afterwards. Everything else in parts A and C can follow in
the next days, and promotion in February. Send the private reports (A2) before you promote.

**Where things stood on the evening of 17 December 2026**

| | |
|---|---|
| ✅ | 0.5.0 is on GitHub. All checks pass: Linux, Windows, macOS, accuracy, security, website |
| ✅ | Your private email address is set for new commits in this folder |
| ⬜ | The repository is still called Lattice |
| ⬜ | Nothing is on PyPI, and there is no release, no DOI and no description yet |

**This file is public.** Projects with a weakness that isn't fixed yet are never named here.

---

## A. Before you start

### A1. Accounts ⬜

| Account | For | Do |
|---|---|---|
| **GitHub** | Everything | Settings → **Password and authentication** → turn on two-factor authentication. The Marketplace requires it |
| **PyPI** | Publishing | <https://pypi.org/account/register/>, verify the email, turn on two-factor authentication, save the recovery codes somewhere safe |
| **Zenodo** | A DOI, so people can cite it | <https://zenodo.org>, log in with GitHub |
| **Hashnode, LinkedIn, Hacker News, Reddit, Devpost** | Promotion | Create them now and take part a little before you post. Some places limit or distrust brand-new accounts |

### A2. Send the private reports ⬜

While testing, the scanner pointed to weaknesses in other projects. The texts are in your private
reports folder, outside this repository. Start with the file `0-START-HERE.md`.

Send them **before** you promote anything:

- The people who maintain those projects deserve to hear it from you first.
- Article 3 and LinkedIn post 5 are about that kind of weakness. They name nobody, but they should
  still wait until every report is out.
- The clock for the best story you have ([F3](#f3-the-discovery-story-waits)) starts when you send.

### A3. Keep your email address private

✅ New commits in this folder use `101984997+mk12002@users.noreply.github.com`. They still count on
your GitHub profile.

- ⬜ **Switch it on at GitHub too:** **Settings** → **Emails** → tick **Keep my email addresses
  private** and **Block command line pushes that expose my email**. This also covers merges you click
  on the website.
- ⬜ **Your other projects:** the setting above is for this folder only. For all of them:
  ```sh
  git config --global user.email "101984997+mk12002@users.noreply.github.com"
  ```
- Earlier commits show your real address, and they are public. Don't rewrite them: that breaks links,
  other people may have copies anyway, and the history is your dated record of the work.

### A4. Claim the project as yours

Nobody hands out a certificate for a software project. Your claim rests on a name in the files, dates
that others keep, and accounts that only you control.

**Your name in the files ✅**

| Where | Who sees it |
|---|---|
| `LICENSE` and `NOTICE` | Anyone who passes the code on. Apache-2.0 says they must keep the copyright notices and the text of `NOTICE`. This is your strongest protection |
| `pyproject.toml` | The PyPI page: author and maintainer |
| README, website, release text | Every visitor |
| `CITATION.cff`, `.zenodo.json` | People who cite it. The DOI record carries your name |
| `action.yml`, `Dockerfile` | The Marketplace and the container image |
| Every HTML report, CBOM and SARIF file | Everyone who reads a result |
| `.github/CODEOWNERS` | GitHub asks you to review every pull request |

**Dates and accounts ⬜**

1. **Git history** ✅ The first commit is from 14 July 2026, on GitHub, under your account.
2. **PyPI** (D6): the first upload makes the name yours there.
3. **DOI** (D5): Zenodo keeps a dated copy with your name that you can't quietly change later.
4. **ORCID:** register free at <https://orcid.org/register>. It is a number that tells you apart from
   every other Mohit Kumar. Then add it, with your own number:
   - `CITATION.cff`, below `given-names`: `orcid: "https://orcid.org/0000-0000-0000-0000"`
   - `.zenodo.json`, inside `creators`:
     `{ "name": "Kumar, Mohit", "orcid": "0000-0000-0000-0000" }`
5. **Signed commits** put a green "Verified" on your work. Anyone can type your name into git, but
   only you can sign:
   ```sh
   ssh-keygen -t ed25519 -f ~/.ssh/github_signing -C "signing"
   git config --global gpg.format ssh
   git config --global user.signingkey ~/.ssh/github_signing.pub
   git config --global commit.gpgsign true
   git config --global tag.gpgsign true
   ```
   Then GitHub → **Settings** → **SSH and GPG keys** → **New SSH key** → key type **Signing Key** →
   paste the contents of `github_signing.pub`. Do this before D6, so the release tag is signed too.
   A signed tag needs a message: `git tag v0.5.0 -m "pqsift 0.5.0"`.
6. **Your profile:** pin the repository, add it to your CV, and to LinkedIn under **Projects** and
   **Featured**.

**What you own, honestly**

- **Copyright** normally starts when you create something. Registration is optional in most
  countries.
- **AI helped write this project, and that matters.** The
  [US Copyright Office](https://www.copyright.gov/ai/) says that using AI as a tool doesn't take
  protection away, that purely AI-generated material isn't protected, that prompts alone aren't enough,
  and that it decides case by case. Other countries may differ. So your claim is strongest for what
  *you* decided, selected, arranged and changed. Keep your notes on those decisions, and keep saying
  openly that AI helped.
- **The idea isn't owned by anyone.** Others may build a similar tool. CBOMkit existed first, and this
  project says so.
- **The license is permanent.** Anyone may use, change and sell 0.5.0 under Apache-2.0. It doesn't
  let them use the name pqsift as their own brand.
- ⬜ **Employer or university:** if you built this for a job or a course, check their rules on who owns
  it.

This is general information, not legal advice. Ask a lawyer before anything with money depends on it.

### A5. Last checks ⬜

- ⬜ **The name is still free:** <https://pypi.org/project/pqsift/> must say "not found". It did on
  17 December 2026.
- ⬜ **The checks pass:**
  ```sh
  python -m pip install -e ".[dev,docs]"
  python -m pytest -q
  python -m ruff check .
  python -m ruff format --check .
  python -m mypy src/pqsift
  python -m mkdocs build --strict
  ```

What you are shipping ✅

| | |
|---|---|
| PyPI name, command and import | `pqsift` |
| Version | `0.5.0`, in `pyproject.toml`, `src/pqsift/__init__.py`, `CITATION.cff` and `server.json` |
| Python | 3.11 or newer |
| Dependencies | None |
| License | Apache-2.0 |

---

## B. Put the code on GitHub

### B1. Rename the repository ⬜

GitHub → `mk12002/Lattice` → **Settings** → **Repository name** → `pqsift` → **Rename**. Then, in
this folder:

```sh
git remote set-url origin https://github.com/mk12002/pqsift.git
git remote -v
```

- Do it first. Every link in the project already uses the new address, so most links are broken now.
- PyPI checks the repository name when it accepts a release.
- GitHub redirects web and git links after a rename, but **not** the website address and **not**
  `uses:` lines of an Action.
- Never create a new repository called Lattice. That would break the redirects.

Renaming the folder on your computer is optional. If you do, run `pip install -e .` again.

### B2. Push ⬜

Most of the work is pushed. The newest changes, with your name and this guide, are only on your
computer:

```sh
git status          # if it lists files: git add -A, then git commit -m "Add author and guide"
git push origin main
```

Never commit `private/`, `dist/`, `site/`, `pqsift-report/` or `pqsift_breakdown/`. All are in
`.gitignore`.

### B3. Look at the checks ⬜

Open the **Actions** tab. ✅ All of these were green on 17 December 2026. Look again after each push:

| Check | Proves |
|---|---|
| `test` (3.11, 3.12, 3.13) | Tests, style and types on Linux |
| `other-systems` (Windows, macOS) | The same tests there |
| `accuracy` | The benchmark result hasn't dropped, and there are no false alarms |
| `action` | The GitHub Action works |
| `security` | No known problem in the code or the development tools |
| `build` | The package builds |
| `codeql`, `scorecard` | GitHub's and OpenSSF's own checks |
| `docs` | The website builds and is online |

If one is red, open it, read the last lines, fix it and push again. Don't tag a release before
everything is green.

### B4. Close the old Dependabot pull requests ⬜

Six are open: numbers 2, 3, 4, 5, 7 and 8. ✅ The workflows already use newer versions, and number 7
only widens the allowed range of a development tool.

**Pull requests** → open each one → **Close pull request**. An empty list looks maintained.

---

## C. Set up the repository

### C1. About box ⬜

Repository page → the gear next to **About**.

- **Description:** `Find the cryptography in your code, see what quantum computers will break, and get a plan to fix it. 12 languages, CycloneDX CBOM, no dependencies.`
- **Website:** `https://mk12002.github.io/pqsift/`
- **Topics:** `post-quantum-cryptography` `pqc` `cryptography` `cbom` `cyclonedx` `sbom`
  `crypto-agility` `ml-kem` `static-analysis` `security-tools` `devsecops` `sarif`
  `github-actions` `mcp-server` `python` `cli`

Both fields are empty today, so GitHub search has almost nothing to match.

### C2. Social preview ⬜

**Settings** → **General** → **Social preview** → **Edit** → **Upload an image** →
`docs/images/social-preview.png` ✅. This picture appears when someone shares the link.

### C3. Security settings ⬜

**Settings** → **Advanced Security**. Turn on:

- **Private vulnerability reporting.** `SECURITY.md` sends people there. Until it is on, that link
  doesn't work.
- **Dependabot alerts** and **security updates**
- **Secret scanning** and **push protection**

CodeQL runs from a workflow file ✅. Leave its "default setup" off, because the two conflict.

Then **Settings** → **Actions** → **General** → **Workflow permissions** → **Read repository
contents and packages permissions**. ✅ Each workflow asks for what it needs beyond that.

### C4. Discussions and labels ⬜

- **Settings** → **General** → **Features** → tick **Discussions**. The issue page links there.
- **Issues** → **Labels** → **New label**: add `accuracy`, `dependencies` and `ci`, which the issue
  forms and Dependabot use. Add `good first issue` and `help wanted` if they are missing.
- **Discussions** → **New discussion** → General → title "Scanned something interesting? Tell us
  here." → publish → **Pin discussion**.

### C5. Website ⬜

1. **Settings** → **Pages** → **Source** → **GitHub Actions**.
2. If the `docs` check hasn't run since the rename: **Actions** → `docs` → **Run workflow**.
3. Open <https://mk12002.github.io/pqsift/>. The old address stops working.

### C6. Protect `main` and the version tags ⬜

**Settings** → **Rules** → **Rulesets** → **New ruleset**.

1. **Branch ruleset**, target: default branch. Require a pull request with 0 approvals, since you are
   alone. Require the checks from B3 that run on pull requests: `test`, `other-systems`, `accuracy`,
   `action`, `security` and `build`. Block force pushes and restrict deletions.
   From then on you can't push to `main` directly; D4 shows the new way.
2. **Tag ruleset**, target: `v*`. Restrict creations, updates and deletions, with **Repository
   admin** in the bypass list. A version tag starts a release, so only you should create one.

### C7. Check the result ⬜

**Insights** → **Community Standards** should be complete. ✅ The license, code of conduct,
contributing guide, security policy, issue forms and pull request template exist.

### C8. Open five starter issues ⬜

People who like a project look for a way in. Ready to paste, with the label `good first issue`:

1. **Add a GitLab CI example.** "`docs/examples` has an example for GitHub Actions and none for
   GitLab. Run `pqsift scan . --format cbom --baseline old-cbom.json --fail-on P0`, keep the report
   as an artifact, and link the example from the README."
2. **Detect cryptography in Dart.** "Flutter apps use `package:crypto` and `pointycastle`. Dart files
   are only checked for home-made ciphers today. `CONTRIBUTING.md` explains how to add a
   language, and `src/pqsift/detectors/swift_det.py` is a short example."
3. **Detect cryptography in Perl.** "`Digest::MD5`, `Digest::SHA`, `Crypt::CBC` and `CryptX` are
   still common in older systems. Same steps as for Dart."
4. **An option to leave out test files.** "Many findings in large projects are in tests. Today you
   list those folders with `--exclude`. A `--skip-tests` option could work like
   `--skip-build-output`, which lives in `src/pqsift/core/walker.py`."
5. **Add a policy for BSI TR-02102.** "Policies live in `src/pqsift/core/policy.py`. Please link the
   exact section of the BSI document for every rule, because we don't add limits from memory."

Checked against the code on 17 December 2026: none of them is done yet.

---

## D. Publish to PyPI

Publishing uses **Trusted Publishing**: PyPI accepts files from one workflow in one repository. You
never create or store a password or token. ✅ `.github/workflows/release.yml` is ready for it.

### D1. Tell PyPI to expect you ⬜

<https://pypi.org/manage/account/publishing/> → add a **pending publisher** for GitHub:

| It asks for | Enter |
|---|---|
| PyPI project name | `pqsift` |
| Owner | `mk12002` |
| Repository name | `pqsift` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

Every value must match exactly. **A pending publisher doesn't reserve the name.** It becomes yours
with the first upload.

### D2. Require your approval for each upload ⬜

GitHub → **Settings** → **Environments** → **New environment** → `pypi`:

- **Required reviewers:** add yourself. Leave "Prevent self-review" off.
- **Deployment branches and tags:** selected → add the tag rule `v*`.

Nothing reaches PyPI now until you press a button.

### D3. Try the package on your computer ⬜

```sh
python -m venv ../try
../try/Scripts/python -m pip install build twine      # macOS and Linux: ../try/bin/python
../try/Scripts/python -m build --outdir ../try/dist
../try/Scripts/python -m twine check --strict ../try/dist/*      # expect PASSED twice
../try/Scripts/python -m pip install --no-index --find-links ../try/dist pqsift
../try/Scripts/pqsift version
../try/Scripts/pqsift plan tests/fixtures
```

Delete the `try` folder afterwards.

**Optional rehearsal on TestPyPI.** It is a separate site with its own account. Create a token at
<https://test.pypi.org/manage/account/token/>, then:

```sh
../try/Scripts/python -m twine upload --repository testpypi ../try/dist/*
```

Look at how the README appears on <https://test.pypi.org/project/pqsift/>, then delete the token.

### D4. Set the date ⬜

Put the real date in `CHANGELOG.md` (`## v0.5.0 — unreleased` becomes `## v0.5.0 — 2026-12-18`) and
add `date-released: 2026-12-18` at the end of `CITATION.cff`.

If you haven't done C6 yet, commit on `main`, push, and wait for the checks. After C6 `main` is
protected, so use a branch:

```sh
git switch -c release/0.5.0
git add CHANGELOG.md CITATION.cff
git commit -m "Set the 0.5.0 release date"
git push -u origin release/0.5.0
```

On GitHub: **Compare & pull request** → **Create pull request**, then wait for the checks. This also
shows that your rules from C6 work.

### D5. Switch on Zenodo, to get a DOI ⬜

A DOI is a permanent link such as `10.5281/zenodo.1234567`. Papers and CVs can cite it, and it keeps
working even if GitHub disappears. [Zenodo](https://zenodo.org) is free and run by CERN. It stores a
copy of each release, with the date and your name. It isn't a review of the quality.

**Do this before D6.** Zenodo makes a DOI each time you create a GitHub release, so it has to be
watching when the first one appears. It also needs the new repository name (B1).

1. Optional but worth it: get an ORCID and add it to the two files (A4), so the record points to you
   and to no one else.
2. <https://zenodo.org> → **Log in** → **Log in with GitHub** → allow access.
3. Your name at the top right → **GitHub** → **Sync now**.
4. Find `mk12002/pqsift` and turn its switch on. If it isn't listed, sync again. It must be public.
5. Nothing more until the release. ✅ `.zenodo.json` holds the title, your name, the license and the
   keywords. Zenodo uses only that file and ignores `CITATION.cff`, so change both together.

A DOI can't be reserved in advance for releases that come from GitHub. Continue with E3 after D6.

**If you forget and release first:** leave the switch on, and the next release gets a DOI. Or upload
the release's source file by hand at Zenodo → **New upload**.

### D6. Merge, tag, publish ⬜

If you used a branch in D4, click **Merge pull request** first. Then:

```sh
git switch main
git pull
git tag -a v0.5.0 -m "pqsift 0.5.0"
git push origin v0.5.0
```

Open **Actions** → `release`. This is what happens:

1. `build` checks that the tag, the version and the release text agree, runs the tests, builds the
   package and signs a record of where it was built.
2. `pypi` **waits for you**: **Review deployments** → `pypi` → **Approve and deploy**.
3. `github-release` creates the release with the text from `.github/releases/v0.5.0.md` ✅.
4. `image` puts the container image on GitHub's registry.

**A version number can be used once.** You can never upload a different 0.5.0, even after deleting
it.

### D7. Check it as a stranger would ⬜

```sh
python -m venv ../check
../check/Scripts/python -m pip install pqsift
../check/Scripts/pqsift version
../check/Scripts/pqsift plan .
```

- <https://pypi.org/project/pqsift/> shows the README, the pictures load and the links work
- `uvx pqsift version` works, if you have uv
- The download really comes from your workflow. Save the wheel from the release page, then run
  `gh attestation verify pqsift-0.5.0-py3-none-any.whl --repo mk12002/pqsift`
- A test repository with the Action from the README turns green
- The website opens

Don't promote anything before all of these pass.

---

## E. Right after the release

### E1. Container image ⬜

New packages start private. Your GitHub profile → **Packages** → `pqsift` → **Package settings** →
**Change visibility** → **Public**. Then, on a computer with Docker:

```sh
docker run --rm ghcr.io/mk12002/pqsift:0.5.0 version
```

### E2. GitHub Marketplace ⬜

**Releases** → v0.5.0 → **Edit** → tick **Publish this Action to the GitHub Marketplace**. Accept the
developer agreement if asked. Primary category **Security**, second **Continuous integration**.
If GitHub refuses the name, change `name:` in `action.yml` and release 0.5.1.

### E3. Badges and DOI ⬜

- **PyPI**, below the first badge in the README:
  ```markdown
  [![PyPI](https://img.shields.io/pypi/v/pqsift)](https://pypi.org/project/pqsift/)
  ```
- **DOI**, a few minutes after the release:
  1. Zenodo → your name → **GitHub** → `mk12002/pqsift`. If it shows an error, open it to read why.
  2. Open the record and check the title, your name and the license.
  3. It has two kinds of DOI. One is for version 0.5.0 only. The other represents **all versions** and
     always leads to the newest. Use the one for all versions in the places below, so you never
     have to change it. Use the one for 0.5.0 when a paper must name the exact version.
  4. README, where a comment marks the place, with your number:
     ```markdown
     [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.1234567.svg)](https://doi.org/10.5281/zenodo.1234567)
     ```
  5. `CITATION.cff`, below `version`: `doi: 10.5281/zenodo.1234567`. GitHub's **Cite this repository**
     button, in the right column of the repository page, then shows it.
  6. ORCID → **Works** → **Add** → **Add DOI**. Also your CV and LinkedIn.
  7. Commit, and open a pull request as in D4.

  Each later release gets its own DOI by itself.
- **OpenSSF Scorecard**, once the check has run on `main`:
  ```markdown
  [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mk12002/pqsift/badge)](https://scorecard.dev/viewer/?uri=github.com/mk12002/pqsift)
  ```
- **OpenSSF Best Practices:** answer the questions at <https://www.bestpractices.dev>. For a security
  tool this badge is worth the time.

### E4. Directories where the right people look ⬜

None has to be ready for launch day. The first two are the most useful.

| Where | Why, and how |
|---|---|
| **CycloneDX Tool Center** | The official list of tools for this format. ✅ The entry is in `private/launch/cyclonedx-tool-center.json`, checked against their schema. Fork <https://github.com/CycloneDX/tool-center>, add it as `tools/pqsift.json`, open a pull request. `community.md` has the answers for their form, including the AI disclosure |
| **MCP registry** | So AI assistants find `pqsift mcp`. ✅ `server.json` and the line in the README are ready. Install `mcp-publisher` by [their guide](https://github.com/modelcontextprotocol/registry), then run `mcp-publisher login github` and `mcp-publisher publish` in this folder. The registry is still a preview |
| **awesome-post-quantum** | <https://github.com/veorq/awesome-post-quantum>, section "PQC software", alphabetical |
| **awesome-cryptography** | <https://github.com/sobolevn/awesome-cryptography>. One link per pull request, as `- [pqsift](https://github.com/mk12002/pqsift) - Description.` |
| **conda-forge** | Run `grayskull pypi pqsift` to write a recipe, fork `conda-forge/staged-recipes`, add it under `recipes/pqsift/`, open a pull request. A volunteer reviews it |
| **analysis-tools-dev/static-analysis** | Later. It asks for 6 months in public, 20 stars and more than one contributor |
| **Homebrew** | Later. The main collection wants projects people already use |

Read each list's rules first. One pull request a day is plenty.

---

## F. Promote it

### F1. What to say

**One sentence:** *pqsift finds the cryptography in your code, shows what quantum computers will
break, and gives you a plan to fix it.*

**What makes people stop scrolling**, strongest first:

1. "Where do we use RSA?" Most teams can't answer.
2. Of 33 well-known projects that exchange keys, 26 show nothing post-quantum in their files. Signal
   and OpenSSH already do it.
3. The accuracy was measured on unseen code, and the misses are published.

**Numbers you may use, with their limits.** Never shorten them in a way that drops the limit.

| Say | Not |
|---|---|
| "In a random sample from projects it had never seen, 93% of findings were correct and 68% of lines were found exactly" | "93% accurate" |
| "390 of 410 cases in a public benchmark, with my own scoring script" | "Best in the benchmark" |
| "26 of 33 projects show no post-quantum key exchange *in their files*" | "26 projects are not quantum-safe" |
| "Deprecated after 2030 and disallowed after 2035, according to NIST" | "Illegal after 2030" |
| "I haven't benchmarked it against other tools" | "Better than CBOMkit" |
| "An AI assistant judged the samples" | "Independently verified" |

Security readers check claims, and one inflated number costs you all the others. The
[proof page](docs/PROOF.md) has the details.

**Never present a project from the table as insecure.** Most findings there are ordinary RSA and
elliptic curves that are fine today.

### F2. Your drafts

They are in `private/launch/`, which git ignores. Change them until they sound like you.

| File | For |
|---|---|
| `hashnode-1-launch.md` | The main article, about 39 real projects. Everything else links to it |
| `hashnode-2-regex.md` | How one 250 KB word hung the scanner. Useful to any programmer |
| `hashnode-3-passwords.md` | Why SHA-256 is wrong for passwords. **Waits for A2** |
| `linkedin.md` | Six posts and when to use each |
| `devpost.md` | The project page, field by field, and a two-minute video script |
| `community.md` | Hacker News, Reddit, short posts, a newsletter note, and answers to hard questions |
| `images/` | Covers, cards and the Devpost thumbnail |

### F3. The discovery story waits

A scanner that helped fix real projects is the strongest story you can tell. It only works when the
fix is out.

1. ⬜ Write down when you sent each report and what they answered.
2. ⬜ No answer after two weeks: send one friendly reminder, by the same private way.
3. ⬜ Keep the date you promised in the report. If they need more time and are working on it, give it.
4. ⬜ After the fix is released, ask: "May I mention this publicly, and how would you like to be named?"
5. ⬜ Ask whether they will publish an advisory. GitHub can request a CVE number for them.
6. ⬜ Then use LinkedIn post 6, link to *their* release note, and thank them by name if they agree.

Publishing sooner puts their users at risk and makes you look careless. Launch without it.

### F4. Calendar

Publish to PyPI now, promote later. Few people read launches over the holidays, and your Stowscan
launch is planned for 12 to 26 January, so this one starts a week after it. The dates assume
Tuesday, 2 February 2027; move them all together.

| Day | Date | Do |
|---|---|---|
| Before | By 29 January | Ask two friends to install it and tell you where they got stuck. Fix that first |
| −1 | Mon 1 | Read every draft aloud. Open the starter issues (C8). Repeat D7 |
| 0 | Tue 2 | Hashnode 1, then LinkedIn 1 an hour later |
| 1 | Wed 3 | Show HN. Stay at the keyboard for three to four hours |
| 2 | Thu 4 | Fix what people tripped over. Release 0.5.1 if needed |
| 3 | Fri 5 | r/Python, in the format its rules ask for |
| 6 | Mon 8 | LinkedIn 2 |
| 7 | Tue 9 | Hashnode 2. Devpost page |
| 9 | Thu 11 | LinkedIn 3. One "awesome" list |
| 13 | Mon 15 | LinkedIn 4 |
| 14 | Tue 16 | Hashnode 3, if every report has been sent. Two newsletters |
| 20 | Mon 22 | LinkedIn 5, under the same condition |
| Later | | The discovery story (F3) |

One channel at a time. If the first reveals a problem, you can fix it before the next.

### F5. How to post in each place

**Hashnode** ⬜ (three articles)

1. Create a blog at <https://hashnode.com>, then **Write**.
2. The comment at the top of each draft lists the title, subtitle, address, tags and cover. Copy them
   into the matching fields.
3. Paste the text from the first paragraph on. The title has its own field.
4. Where the draft says UPLOAD, drag in the named picture and delete the placeholder line.
5. Open the preview, click every link, then **Publish**.

**LinkedIn** ⬜ (five posts, the sixth later)

1. **Start a post** → paste one post from `linkedin.md`.
2. Add the picture named above it, with the alt text.
3. Replace `[ARTICLE LINK]` where it appears.
4. Answer comments the same day. Add the project to your profile under **Featured**.

**Hacker News** ⬜

1. <https://news.ycombinator.com/submit>. Title: `Show HN: ` and a plain description. URL: the
   repository. Leave the text empty.
2. At once, add a first comment in your own words. `community.md` lists what it should cover.
3. Answer every question, the unfriendly ones too. The same file has the facts for the hard ones.

**r/Python** ⬜

1. Read the sidebar of <https://www.reddit.com/r/Python/> and pick the flair it asks for.
2. Adapt the draft in `community.md`, post it, and stay for the comments.

**Devpost** ⬜

1. Optional, but good for a portfolio: record the video from the script in `devpost.md` and put it on
   YouTube.
2. <https://devpost.com> → **Add a new project**. Copy each field from `devpost.md`.
3. Upload the thumbnail and the gallery pictures → publish.

**X, Bluesky or Mastodon** ⬜ (optional): the short post in `community.md`, with its picture.

### F6. Rules of each place

Collected in December 2026. Read them again on the day you post.

| Place | What matters |
|---|---|
| **Hacker News** | Title starts with `Show HN:`. Link to something people can try, not to an article. It asks people **not to post AI-written or AI-edited text**, so write the post and every comment yourself. Never ask for votes |
| **r/Python** | Read the sidebar first. Showcase posts have asked for three parts: what it does, who it is for, how it compares |
| **r/netsec, r/crypto, r/devops** | Read the self-promotion rules first. Share an article that teaches something, not the tool |
| **r/opensource** | **Don't post.** Reported to ban projects made with AI since October 2026 |
| **Lobsters** | By invitation. New members may not post their own work for 70 days |
| **Hashnode** | AI help is allowed and you are responsible for the text. Accounts used mainly for self-promotion aren't welcome, so keep articles 2 and 3 educational |
| **DEV** | Say that AI helped. Pure promotion isn't allowed. Articles 2 and 3 fit, article 1 is borderline |
| **LinkedIn** | Add the picture itself, not only a link |
| **Product Hunt** | Optional. Ask for feedback, never for votes |
| **Devpost** | Built for hackathons. Check whether existing projects may enter |

When you post an article in a second place, set its **original URL** (canonical link) to the Hashnode
one.

**About AI.** pqsift and these drafts were written with the help of an AI assistant, and the README
says so. If someone asks, answer plainly and point to the tests and the measurements. Hiding it is
what would hurt.

### F7. Slow channels that last

- ⬜ **The post-quantum community.** The CycloneDX Slack, the Post-Quantum Cryptography Alliance, and
  NIST's public `pqc-forum` mailing list. Read for a while and help before you share.
- ⬜ **Newsletters.** tl;dr sec, Python Weekly, PyCoder's Weekly, Console.dev. Use the submit link or
  contact address on each site. `community.md` has a note of a few sentences.
- ⬜ **Talks.** A local Python or security meetup. Scan a project everyone knows, live. Five minutes
  is enough.
- ⬜ **Answer questions** where people ask how to build a cryptographic inventory or a CBOM. Help
  first, and mention the tool only when it is the answer.
- ⬜ **Offer small fixes.** When a scan of a project you use finds something harmless but outdated,
  send a pull request that fixes it. That shows more than any post.

### F8. Never

- Buy stars, trade stars or ask for upvotes.
- Post the same text in five places within an hour.
- Open automatic issues in other projects with scan results. Read the code first, every time.
- Attack another tool. Its authors are the people you want on your side.
- Argue with someone who reports a wrong finding. Thank them and turn it into a test.

---

## G. Keep it alive

**First month:** answer every issue within a day, even with only "I can reproduce this".

**When someone reports a wrong or missed finding:** thank them, add their line as a test in
`tests/test_real_world.py`, fix it, release, and tell them in the issue.

**Every two to four weeks:** one small release. Name the people who helped in the changelog.
[docs/RELEASING.md](docs/RELEASING.md) has the steps.

**When Dependabot opens a pull request:** merge it if the checks are green.

**Watch:**

| Number | Where | Tells you |
|---|---|---|
| Visitors and where they came from | **Insights** → **Traffic** (14 days only, so save it weekly) | Which channel works |
| Downloads | <https://pypistats.org/packages/pqsift> | Use, though robots inflate it |
| Issues from strangers | Issues | The best sign of real use |
| Repositories using the Action | Code search: `mk12002/pqsift@` | Teams that rely on it |

Stars measure attention. One team that keeps the Action on is worth more than a hundred stars.

**What would convince security people next:**

1. Someone independent checks a sample of findings. The method is on the proof page.
2. A comparison with CBOMkit on the same projects, with both results published.
3. Checking what a live server really negotiates, the first item in [docs/GAPS.md](docs/GAPS.md).

**A paper** comes after the first two. See part H.

---

## H. Papers: arXiv and journals

### Should you put a preprint on arXiv now? No.

- **It would probably not get in.** Since January 2026 a university email alone is no longer enough
  for a first paper. You need an established arXiv author in the same field who
  [endorses you personally](https://info.arxiv.org/help/endorsement.html).
- **A tool description is weak.** arXiv mainly wants complete research articles. It says it may
  decline work without original or substantive research, and it usually doesn't take short system
  descriptions.
- **The evidence isn't ready.** An AI assistant judged the accuracy samples, and there is no
  comparison with CBOMkit. Reviewers will ask about both first.
- **It brings few users**, and a weak first paper stays visible under your name.

You don't need it to be cited. **The Zenodo DOI already does that**, today and without approval.

### What would make a good paper

Not "here is my tool", but the question behind article 1: **how far has open source come with
post-quantum cryptography?** pqsift becomes the instrument, and the measurement is the new part.

1. Write down the rule for choosing projects before you scan, for example the 500 most-used in five
   languages.
2. Have two people who know cryptography label a random sample separately. Report how often they agree.
3. Run CBOMkit on the same projects and report where each tool is better.
4. Scan the same projects at three dates, such as January 2025, 2026 and 2027, to show the change.
5. Publish the data and scripts on Zenodo, with their own DOI.

Points 2 and 3 matter most. A professor or a doctoral student who works on applied cryptography would
be a good co-author, and often can endorse you too. Write to them with the results of point 1 in
hand, not with a request for a favour. `paper/OUTLINE.md` has a first outline.

### Then, in this order

| Where | When | Know this |
|---|---|---|
| **A workshop** on software supply chains or post-quantum migration | When points 1 to 3 are done | Real reviewers improve the paper. Check the calls for papers of the big security conferences |
| **arXiv**, category `cs.CR` | Together with the workshop submission, if its rules allow | You must report significant use of AI in the paper. An AI can't be an author. You answer for every line and every reference |
| **JOSS**, the Journal of Open Source Software | Not before 14 January 2027 | It wants 6 months of public development, which you reach that day, **and evidence that researchers already use it**. Plans don't count. It requires an AI disclosure |
| **SoftwareX** | An alternative to JOSS | Read its current rules and fees first |

How to submit to arXiv when you are ready: create an account with a university email if you have one →
**Start New Submission** → choose `cs.CR` → arXiv emails you an endorsement code → send it to the person
who agreed to endorse you → upload. Link the paper and the Zenodo record to each other.

The rules were read on 17 December 2026. Read them again before you submit.

---

## I. When something goes wrong

| Problem | Do |
|---|---|
| `release` says the tag doesn't match | `git push origin :v0.5.0`, `git tag -d v0.5.0`, fix the version, tag again |
| PyPI says `invalid-publisher` | Compare all five values in D1. Usually the repository name or the environment |
| PyPI says the file already exists | That version is used up. Raise it to 0.5.1 |
| The name was taken meanwhile | Stop. Don't release under a similar name in a hurry. PyPI has a process for squatting (PEP 541), which is slow |
| The upload never starts | It waits for your approval: **Actions** → the run → **Review deployments** |
| PyPI worked but the GitHub release or the image didn't | Re-run only the failed job |
| macOS tests fail | Read the first failure. If only a test assumes a path or a permission, fix the test. Otherwise don't claim macOS support until it's fixed |
| A push is refused because of your email | That is the setting from A3. Set the noreply address, then run `git commit --amend --reset-author --no-edit` for the last commit |
| A bad version is out | PyPI → the project → **Yank**. People who pinned it can still install it; nobody else gets it. Then release a fix |
| The website shows 404 | Do C5, then run the `docs` workflow by hand |
| Zenodo shows no release | It was switched on after the release. Leave it on; the next release gets the DOI |
| Someone reports a security hole in pqsift | Thank them, fix it in a private draft advisory, release, then publish the advisory |
| A maintainer objects to their row in the table | Answer the same day. Correct it if it's wrong, remove it if they ask |
| A secret or a private file was pushed | Treat it as public. Change the secret first, then clean the history |

---

## J. What was done, and why it stands out

Use this for your CV, interviews and answers to "what did you build?".

### What was done for 0.5.0

| Area | Result |
|---|---|
| **Identity** | Renamed from Lattice to pqsift, a name that was free everywhere. Old settings files still work |
| **Coverage** | 12 languages, plus configuration, certificates, keystores, lockfiles, infrastructure files and compiled programs |
| **Accuracy** | 390 of 410 cases in a public benchmark, by my own scoring script, with no false alarms on its clean files |
| **Proof** | 39 well-known projects scanned and published with exact commits. A random sample from unseen projects: 93% of findings correct, 68% of lines found exactly |
| **Migration plan** | `pqsift plan` orders the work, with files, replacements and the dates from NIST IR 8547 |
| **Pull requests** | A GitHub Action that fails only on what a change adds |
| **Progress** | `diff`, `trend` and `--baseline` compare stored inventories |
| **AI, optional** | `pqsift mcp` for AI assistants. `pqsift review` asks a model of your choice, and can't change a result |
| **Security** | A file that could hang a scan and a link that could overwrite files are fixed. All patterns are stress-tested. A test fails if a scan uses the network |
| **Engineering** | More than 800 tests on Linux, Windows and macOS. No dependencies. Releases without stored passwords, with a signed record of where they were built |
| **Documents** | Proof page, threat model, comparison, known gaps, a plain explanation, this guide |

### Why it stands out

1. **It answers "what do I do first?"** Most inventory tools stop at a list. This one gives an order,
   a reason, a replacement and a date.
2. **It starts in a minute.** One command, no server, no account, nothing else to install.
3. **It can be used on old code.** It judges only what a pull request adds, so teams can leave it on.
4. **It publishes its mistakes.** The 68% stands next to the 93%. Few tools do that, and security
   people notice.
5. **The timing is right.** NIST published its final dates in October 2026, and an inventory is the
   first step for everyone.

### What doesn't make it special

Know this before others tell you:

- The idea isn't new. CBOMkit came first and understands Java more deeply.
- Outside Python it matches patterns instead of fully parsing the language.
- Nobody outside has checked the accuracy yet, and nobody is known to use it yet.

The last point is the one that decides success, and only you can change it.

### What success looks like

| By | A realistic good result |
|---|---|
| End of December 2026 | On PyPI, with a DOI. Private reports sent |
| End of February 2027 | Launch done. Ten issues from people you don't know. Listed in the CycloneDX Tool Center |
| Mid 2027 | One team uses the Action every day. One project has fixed a weakness you reported. One outside contributor |
| End of 2027 | An independent accuracy check, a comparison with CBOMkit, and a paper if you want one |

These are goals, not forecasts. Ten people who use it and write to you are worth more than a
thousand stars.

**The five things that matter most:** publish now, send the reports, answer every issue fast, fix what
real users trip over, and never claim more than you measured.

---

## Checklist

```text
TODAY (one sitting)
[ ] A1  GitHub, PyPI and Zenodo accounts with two-factor login
[ ] B1  Repository renamed, remote updated
[ ] B2  Newest changes pushed
[ ] B3  All checks green
[ ] D1  Pending publisher on PyPI
[ ] D2  Environment "pypi" with approval
[ ] D3  Package tried locally
[ ] A4  ORCID added, signed commits on (both optional, but best before the tag)
[ ] D5  Zenodo on, before the tag
[ ] D4  Release date set
[ ] D6  Tagged, approved
[ ] D7  Clean install works, PyPI page looks right

THIS WEEK
[ ] A2  Private reports sent, dates written down
[x] A3  Private email set in this folder
[ ] A3  Private email switched on at GitHub
[ ] A4  Employer or university rules checked
[ ] B4  Old Dependabot pull requests closed
[ ] C1  About box and topics
[ ] C2  Social preview
[ ] C3  Security settings
[ ] C4  Discussions and labels
[ ] C5  Website is up at the new address
[ ] C6  Rules for main and v* tags
[ ] C7  Community Standards complete
[ ] E1  Container image public
[ ] E2  Marketplace
[ ] E3  PyPI badge; DOI in README, CITATION.cff, ORCID and CV

SOON
[ ] E4  CycloneDX Tool Center
[ ] E4  MCP registry
[ ] E4  awesome-post-quantum, awesome-cryptography, conda-forge

PROMOTE (from 2 February)
[ ]     Two friends installed it without help
[ ] C8  Starter issues open
[ ]     Hashnode 1, LinkedIn 1
[ ]     Show HN
[ ]     r/Python
[ ]     LinkedIn 2
[ ]     Hashnode 2, Devpost
[ ]     LinkedIn 3
[ ]     LinkedIn 4
[ ]     Hashnode 3, two newsletters (only after A2)
[ ]     LinkedIn 5 (only after A2)

LATER
[ ] F3  A fix is released: ask, then LinkedIn 6
[ ] G   A small release every two to four weeks
[ ] H   Independent accuracy check, comparison with CBOMkit
[ ] H   Paper: workshop, then arXiv with an endorser
```
