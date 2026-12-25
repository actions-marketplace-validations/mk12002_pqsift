# Proof: does it really work?

Every promise pqsift makes, how it was checked, and how you can check it yourself. All results are
from version 0.5.0 in December 2026, on real projects at fixed commits, so you can repeat them and
get the same counts.

- [Results on 39 well-known projects](#results-on-39-well-known-projects)
- [How often is it right?](#how-often-is-it-right)
- [What it looks like](#what-it-looks-like)
- [Every claim, with its check](#every-claim-with-its-check)

## Results on 39 well-known projects

pqsift read **195,540 files** in 39 projects and reported **10,842 findings**. That took 17 minutes on
one laptop, and no scan crashed.

| Project | Language | Files | Findings | P0 | P1 | P2 | Score | Post-quantum | Time |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [ansible/ansible](https://github.com/ansible/ansible/tree/22fb71e037) | Python | 5,938 | 103 | 36 | 20 | 2 | 26 | 0% | 9 s |
| [apache/kafka](https://github.com/apache/kafka/tree/8024750df3) | Java | 7,726 | 117 | 9 | 16 | 4 | 41 | 0% | 34 s |
| [apache/tomcat](https://github.com/apache/tomcat/tree/11dab07897) | Java | 5,430 | 169 | 43 | 45 | 10 | 28 | 0% | 18 s |
| [bitcoin/bitcoin](https://github.com/bitcoin/bitcoin/tree/e5c0f0b3ee) | C++ | 3,088 | 354 | 5 | 211 | 2 | 31 | 0% | 29 s |
| [bitwarden/clients](https://github.com/bitwarden/clients/tree/1f16249a11) | TypeScript | 10,614 | 223 | 14 | 110 | 12 | 31 | 0% | 58 s |
| [bitwarden/server](https://github.com/bitwarden/server/tree/20fcad1108) | C# | 9,098 | 178 | 127 | 14 | 0 | 12 | 0% | 73 s |
| [caddyserver/caddy](https://github.com/caddyserver/caddy/tree/23ef0d17ec) | Go | 780 | 102 | 39 | 21 | 4 | 24 | 7% | 4 s |
| [certbot/certbot](https://github.com/certbot/certbot/tree/732c3c759b) | Python | 1,253 | 311 | 195 | 74 | 6 | 11 | 0% | 4 s |
| [curl/curl](https://github.com/curl/curl/tree/81280b3fb3) | C | 4,745 | 177 | 48 | 17 | 26 | 31 | 0% | 17 s |
| [denoland/deno](https://github.com/denoland/deno/tree/e619bfc688) | Rust | 14,756 | 1,200 | 198 | 311 | 56 | 33 | 29% | 58 s |
| [discourse/discourse](https://github.com/discourse/discourse/tree/389f12f9f3) | Ruby | 28,428 | 346 | 148 | 30 | 13 | 25 | 0% | 118 s |
| [django/django](https://github.com/django/django/tree/7045038d1c) | Python | 7,036 | 85 | 25 | 0 | 6 | 33 |  | 22 s |
| [duplicati/duplicati](https://github.com/duplicati/duplicati/tree/b2dede2c8f) | C# | 3,511 | 156 | 46 | 19 | 6 | 30 | 0% | 19 s |
| [gogs/gogs](https://github.com/gogs/gogs/tree/43bf2190ee) | Go | 1,240 | 92 | 18 | 25 | 4 | 31 | 0% | 7 s |
| [hashicorp/vault](https://github.com/hashicorp/vault/tree/1dbd3f21bc) | Go | 9,662 | 1,031 | 183 | 444 | 22 | 27 | 8% | 39 s |
| [heartcombo/devise](https://github.com/heartcombo/devise/tree/05811fb836) | Ruby | 275 | 10 | 0 | 0 | 0 | 100 |  | 1 s |
| [jellyfin/jellyfin](https://github.com/jellyfin/jellyfin/tree/27d2979675) | C# | 2,704 | 12 | 6 | 0 | 1 | 23 |  | 10 s |
| [krzyzanowskim/CryptoSwift](https://github.com/krzyzanowskim/CryptoSwift/tree/c7987723fe) | Swift | 198 | 348 | 79 | 14 | 48 | 35 | 0% | 1 s |
| [laravel/framework](https://github.com/laravel/framework/tree/c2dfbabc62) | PHP | 3,534 | 137 | 55 | 1 | 4 | 29 | 0% | 47 s |
| [libssh2/libssh2](https://github.com/libssh2/libssh2/tree/c21c2cba65) | C | 529 | 388 | 69 | 172 | 36 | 26 | 13% | 3 s |
| [mastodon/mastodon](https://github.com/mastodon/mastodon/tree/80261bcaf4) | Ruby | 10,151 | 109 | 35 | 17 | 1 | 28 | 0% | 25 s |
| [nextauthjs/next-auth](https://github.com/nextauthjs/next-auth/tree/a1a16a5a77) | TypeScript | 1,301 | 18 | 2 | 0 | 0 | 44 | 0% | 3 s |
| [nextcloud/server](https://github.com/nextcloud/server/tree/2c6cd7cd89) | PHP | 18,091 | 602 | 272 | 194 | 5 | 17 | 0% | 134 s |
| [nginx/nginx](https://github.com/nginx/nginx/tree/8e0218bdef) | C | 544 | 69 | 25 | 0 | 12 | 29 |  | 7 s |
| [openssh/openssh-portable](https://github.com/openssh/openssh-portable/tree/30708019cd) | C | 917 | 693 | 89 | 306 | 15 | 29 | 60% | 7 s |
| [OpenVPN/openvpn](https://github.com/OpenVPN/openvpn/tree/cb784691ff) | C | 559 | 156 | 32 | 34 | 19 | 31 | 0% | 7 s |
| [pallets/werkzeug](https://github.com/pallets/werkzeug/tree/0f43c6ebd4) | Python | 294 | 15 | 1 | 0 | 0 | 46 | 0% | 1 s |
| [panva/jose](https://github.com/panva/jose/tree/58bb92ae61) | TypeScript | 359 | 680 | 56 | 142 | 14 | 39 | 0% | 1 s |
| [rails/rails](https://github.com/rails/rails/tree/d3b65de960) | Ruby | 5,049 | 197 | 105 | 1 | 3 | 23 |  | 21 s |
| [redis/redis](https://github.com/redis/redis/tree/73407d8d86) | C | 1,959 | 21 | 16 | 0 | 0 | 12 | 0% | 21 s |
| [rustls/rustls](https://github.com/rustls/rustls/tree/8f38b3d3af) | Rust | 1,054 | 880 | 295 | 362 | 2 | 20 | 11% | 4 s |
| [saltstack/salt](https://github.com/saltstack/salt/tree/e25996f4fc) | Python | 6,060 | 418 | 106 | 139 | 7 | 26 | 0% | 31 s |
| [schollz/croc](https://github.com/schollz/croc/tree/dd08c4b19e) | Go | 643 | 118 | 6 | 12 | 0 | 44 | 0% | 3 s |
| [signalapp/libsignal](https://github.com/signalapp/libsignal/tree/ed4fb2a9f2) | Rust | 1,869 | 295 | 8 | 24 | 11 | 45 | 88% | 11 s |
| [signalapp/Signal-iOS](https://github.com/signalapp/Signal-iOS/tree/8bbac78671) | Swift | 4,670 | 75 | 4 | 9 | 0 | 43 | 0% | 23 s |
| [spring-projects/spring-security](https://github.com/spring-projects/spring-security/tree/d0147e38e3) | Java | 7,367 | 455 | 67 | 191 | 2 | 29 | 0% | 22 s |
| [thunderbird/thunderbird-android](https://github.com/thunderbird/thunderbird-android/tree/e22ff4c6b7) | Kotlin | 8,649 | 40 | 6 | 7 | 8 | 33 |  | 28 s |
| [vapor/jwt-kit](https://github.com/vapor/jwt-kit/tree/d68e5414a4) | Swift | 147 | 96 | 12 | 59 | 0 | 25 | 0% | 1 s |
| [WordPress/WordPress](https://github.com/WordPress/WordPress/tree/118f68d8ba) | PHP | 5,312 | 366 | 149 | 129 | 6 | 18 | 0% | 76 s |

**How to read the table.** *P0* is unsafe today or can be recorded now and decrypted later, *P1* are
signatures a quantum computer will break, *P2* is outdated. *Score* is the readiness score from 0 to
100. *Post-quantum* is the share of key establishment that already uses ML-KEM or a hybrid; it is
empty when a project establishes no keys itself.
The scan ran with version 0.5. Scores were converted to the 0.6 formula from its counts, so a few may be off by one.

**A low score is not a security hole.** Most findings here are ordinary RSA and elliptic-curve
cryptography that is fine today and has a deadline. Many are in tests: the report says how many.
MD5 is often used for cache keys, which is harmless; pqsift cannot know that unless the code says so,
and you can [accept such findings](reference.md#pqsifttoml) with a reason. Nothing in this table is a
vulnerability report about these projects.

Repeat it yourself. The projects are downloaded once and only read; none of their code is run.

```bash
git clone https://github.com/mk12002/pqsift && cd pqsift && pip install -e .
python benchmarks/real_projects.py --cache ../projects                     # all 39, about 7 GB
python benchmarks/real_projects.py --cache ../projects --only openssh redis   # just two
```

### Four things it found

| Where | What pqsift says | Why it matters |
|---|---|---|
| [OpenSSH, `myproposal.h` line 28](https://github.com/openssh/openssh-portable/blob/30708019cdd1c4c3ad26c2c5022b9ad246126873/myproposal.h#L28) | `mlkem768x25519-sha256`: hybrid, post-quantum | OpenSSH already protects its sessions against recording. 60% of its key-establishment entries are post-quantum: 70 hybrid, 25 ML-KEM or similar, 62 still classical. |
| [Signal, `kyber1024.rs` line 43](https://github.com/signalapp/libsignal/blob/ed4fb2a9f2d5b531db2bc16ecf047533aad185f1/rust/protocol/src/kem/kyber1024.rs#L43) | ML-KEM-1024, with a note that the code uses the name from before the standard | Post-quantum key agreement in a messenger used by millions. 88% of its key-establishment entries are post-quantum, the highest of all 39. |
| [nginx, `ngx_event_openssl.c` line 4420](https://github.com/nginx/nginx/blob/8e0218bdefd627c6fee59a17ae58d1cc27ebf1b5/src/event/ngx_event_openssl.c#L4420) | SHA-1, P0 | A fingerprint of a certificate name. Whether that is acceptable is a decision, and now somebody can make it. |
| [Thunderbird for Android, `Authentication.java` line 64](https://github.com/thunderbird/thunderbird-android/blob/e22ff4c6b75759ea959b4cfa05e2fc32187bc92c/mail/common/src/main/java/com/fsck/k9/mail/Authentication.java#L64) | MD5, P0 | CRAM-MD5, an old mail login that servers still offer. |

## How often is it right?

Two different questions, measured in two different ways.

### On real code nobody prepared

We took 13 popular projects that pqsift had **never been run on**, in all its languages, and fixed the
sampling rule before looking at any result. Then each case in a random sample was judged by reading
the source.

| Question | Result |
|---|---:|
| Of the findings it reports, how many are correct? | **210 of 225 (93%)** |
| Of the places that use cryptography, how many does it report at that exact line? | **53 of 78 (68%)** |
| For those places, is the algorithm at least in the project's inventory? | **75 of 78 (96%)** |

In plain words: if pqsift names an algorithm, it is very likely there. If a project uses an algorithm,
it is very likely in the list. But do not expect every single line that touches it.

We then fixed the causes of what was wrong or missed: SASL logins, the M2Crypto, phpseclib, Okio and
jose-jwt libraries, hash helpers in C, `secp256k1` counted as key exchange. On the same samples it now
reports 71 of 78 lines. That second number is **not** a fair measurement, because we had seen the
cases. The table above is the one to quote.

<details><summary>The 13 projects and the rule</summary>

Salt, Auth.js (next-auth), Apache Kafka, HashiCorp Vault, Deno, nginx, OpenVPN, Nextcloud, Devise,
Signal for iOS, Bitcoin Core, Duplicati, Thunderbird for Android.

*Correct findings:* all findings in random order with a fixed seed, at most 20 per project. A finding
counted as wrong if the algorithm is not used there, or if its role was wrong (a signing curve listed
as key exchange).

*Places that use cryptography:* all lines that contain a cryptographic name and a parenthesis, outside
comments and imports, in random order with a fixed seed, at most 20 per project: 236 lines. Of those,
78 really perform or configure a cryptographic operation that the line itself identifies. The rest are
variable names, messages and follow-up calls on an object created elsewhere.

Each case was judged once, by the AI coding assistant that helped to build pqsift, not by independent
reviewers. With samples of this size, treat the percentages as good to within roughly ten points. A
second opinion is very welcome.

</details>

### On a benchmark with known answers

[CBOM-Benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark), at a pinned commit:
**390 of 410** scored cases found (95.1%), **no false alarms** in its folder of clean files. It is
higher than the result above because a benchmark holds the kinds of cases its authors thought of, and
we worked on those kinds. The scoring script is ours. The [accuracy notes](ACCURACY_NOTES.md) have all
the caveats.

## What it looks like

A real scan of OpenSSH:

![Terminal output of pqsift scanning OpenSSH](images/proof-openssh-terminal.png)

The HTML report for HashiCorp Vault. Its 1,031 findings become one table: what to change, where, by
when, and with what.

![HTML report for HashiCorp Vault](images/proof-vault-report.png)

Selecting an algorithm shows every place it is used, with the reason and the replacement:

![All places where libsignal uses ML-KEM and ECDH](images/proof-libsignal-details.png)

`pqsift plan` turns the same findings into an ordered list of work:

![Migration plan for OpenVPN](images/proof-openvpn-plan.png)

On a pull request, only what the change adds can fail the build. Here the old code has plenty of
findings, and one new use of MD5 is what stops it:

![A pull-request gate that fails on one new finding](images/proof-gate.png)

## Every claim, with its check

| Claim | How it was checked | Check it yourself |
|---|---|---|
| **A scan never uses the network** | Only the optional `pqsift review` can connect; a test checks that nothing else loads that code. Another test runs a full scan under Python's audit hooks, which see every connection the interpreter makes, and fails on any. The container also runs with no network at all. | `docker run --rm --network none -v "$PWD:/src:ro" pqsift plan /src` |
| **Never runs what it scans** | The same test fails if any process is started. Another forbids `eval`, `exec`, `subprocess`, `importlib` and similar in the package. | `pytest tests/test_hostile_input.py` |
| **Writes only its report** | The same hooks fail on a write anywhere else. | as above |
| **No dependencies** | The package metadata lists none, and a test checks that only the standard library is imported. | `pip show pqsift` (*Requires* is empty) |
| **Private keys are never shown** | Keys in every format are scanned, and every report format is searched for their secret. | `pytest tests/test_keys.py` |
| **Same input, same output** | Two scans of OpenSSH produced identical bytes apart from the timestamp. Tests check it for all formats. | scan twice and compare |
| **Standard CycloneDX** | The CBOMs of all 39 projects passed the official strict validator for 1.6 and 1.7. | `pip install "cyclonedx-python-lib[json-validation]"` |
| **Hostile projects cannot hurt you** | Planted links, named pipes, zip bombs, damaged binaries, terminal escape codes and HTML in file names, and text built to make pattern matching explode. | `pytest tests/test_hostile_input.py tests/test_security.py tests/test_binary.py` |
| **Judges only new findings** | Shown in the last picture above; tested for repeated and moved findings. | `pqsift scan . --baseline old/cbom.json --fail-on P0` |
| **12 languages** | Cases taken from real projects in each of them. | `pytest tests/test_real_world.py` |
| **Compiled programs** | 1,001 programs and libraries of Git for Windows and Python, and 98 Java archives. | [accuracy notes](ACCURACY_NOTES.md#real-projects) |
| **Deadlines** | Read in NIST IR 8547 itself, not in news about it. | [reference](reference.md#deadlines) |
| **Works on Windows and Linux** | More than 800 tests pass on Windows with Python 3.11 and on Linux with Python 3.13. CI runs 3.11, 3.12 and 3.13. | `pytest` |

What pqsift does **not** do is in the [limitations](https://github.com/mk12002/pqsift#limitations) and
the [list of gaps](GAPS.md). If you find something wrong or missing, the
[accuracy form](https://github.com/mk12002/pqsift/issues/new?template=wrong_or_missed.yml) takes a
minute and is the most useful contribution there is.
