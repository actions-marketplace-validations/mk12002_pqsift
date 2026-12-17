#!/usr/bin/env python3
"""Scan well-known open source projects at pinned commits and print the results.

This is the evidence behind the table in docs/PROOF.md. Anyone can repeat it:

    pip install -e .
    python benchmarks/real_projects.py --cache ../projects
    python benchmarks/real_projects.py --cache ../projects --only openssh redis
    python benchmarks/real_projects.py --cache ../projects --only redis --reports out

Projects are downloaded once into the cache folder (about 7 GB for all of them)
and only read: none of their code is run. Counts depend only on the commit and
on the pqsift version. Times depend on the computer.
"""

from __future__ import annotations

import argparse

# Used only for git, with the fixed addresses and commits listed below.
import subprocess  # nosec B404
import time
from pathlib import Path

from pqsift.core.deadlines import key_establishment
from pqsift.core.engine import scan
from pqsift.core.models import Priority
from pqsift.core.severity import readiness_score
from pqsift.detectors.registry import all_detectors
from pqsift.emitters import cbom_emitter, html_emitter

#: (GitHub project, main language, commit)
PROJECTS = (
    ("ansible/ansible", "Python", "22fb71e0379977604b7dc213709242c87623c294"),
    ("apache/kafka", "Java", "8024750df34ca6db7de77f78eea0b110da0a0222"),
    ("apache/tomcat", "Java", "11dab07897683412c4dcaa17460bd495ea06a274"),
    ("bitcoin/bitcoin", "C++", "e5c0f0b3eeaaf4e8f8beb54616b9ca0b23d09c75"),
    ("bitwarden/clients", "TypeScript", "1f16249a110af875202b264671f81b0bccded123"),
    ("bitwarden/server", "C#", "20fcad110823042a71b7138160e97529ed9a2665"),
    ("caddyserver/caddy", "Go", "23ef0d17ecbf79da414e48e2918886d4d1356d34"),
    ("certbot/certbot", "Python", "732c3c759b81dc14590c053f20e7a68b8a25feba"),
    ("curl/curl", "C", "81280b3fb32d35fdd8f4fa64da6bcb7b76a58e0d"),
    ("denoland/deno", "Rust", "e619bfc68843e4f0b4333622a979e2e9d47ae4b8"),
    ("discourse/discourse", "Ruby", "389f12f9f311dcad9befa3c42b81b9167eecdade"),
    ("django/django", "Python", "7045038d1c888baf7efa694770e04b04fbfbce6b"),
    ("duplicati/duplicati", "C#", "b2dede2c8f30b0a51f0f78646835a853adbba280"),
    ("gogs/gogs", "Go", "43bf2190ee540967c0564fddfd9ae8168a37d0c1"),
    ("hashicorp/vault", "Go", "1dbd3f21bceca24be1b451bdc071e2d8711686a3"),
    ("heartcombo/devise", "Ruby", "05811fb8366edd08874111d0f6fb44543e1c91ef"),
    ("jellyfin/jellyfin", "C#", "27d2979675cb06fb4a456ffd319f8ad414297892"),
    ("krzyzanowskim/CryptoSwift", "Swift", "c7987723fe4452dec9ad9e46ff3283d661f1ea4e"),
    ("laravel/framework", "PHP", "c2dfbabc625672a7912a95e93fd7b7d145f4d11d"),
    ("libssh2/libssh2", "C", "c21c2cba650e25e7b0c810927f66924feaebd09b"),
    ("mastodon/mastodon", "Ruby", "80261bcaf4938051107342a941666f4016374013"),
    ("nextauthjs/next-auth", "TypeScript", "a1a16a5a7780488c7449feece410033f445d0b31"),
    ("nextcloud/server", "PHP", "2c6cd7cd896b9cd7aaeecd2f26d8f23545a099fe"),
    ("nginx/nginx", "C", "8e0218bdefd627c6fee59a17ae58d1cc27ebf1b5"),
    ("openssh/openssh-portable", "C", "30708019cdd1c4c3ad26c2c5022b9ad246126873"),
    ("OpenVPN/openvpn", "C", "cb784691fff4309b024e63098da22202d2c04a11"),
    ("pallets/werkzeug", "Python", "0f43c6ebd426039e4b99ec22535c2c8a2ec2f69f"),
    ("panva/jose", "TypeScript", "58bb92ae61193d83eb6cb7dc4a538b435d9eb822"),
    ("rails/rails", "Ruby", "d3b65de9600cd7bad4164eda439a8317816bdadf"),
    ("redis/redis", "C", "73407d8d862f3b2f62b545df558e9c13abf05523"),
    ("rustls/rustls", "Rust", "8f38b3d3af9c68af3edef58678f1d9086b597594"),
    ("saltstack/salt", "Python", "e25996f4fcc9b9639e6f518d04921b687a4d336e"),
    ("schollz/croc", "Go", "dd08c4b19ed981df99791c0f430f628509c36744"),
    ("signalapp/libsignal", "Rust", "ed4fb2a9f2d5b531db2bc16ecf047533aad185f1"),
    ("signalapp/Signal-iOS", "Swift", "8bbac7867195482f5f91d51aa5f2d93d323adeda"),
    ("spring-projects/spring-security", "Java", "d0147e38e34dfb749ca8495ac418e59011a5d076"),
    ("thunderbird/thunderbird-android", "Kotlin", "e22ff4c6b75759ea959b4cfa05e2fc32187bc92c"),
    ("vapor/jwt-kit", "Swift", "d68e5414a46b14afd293e454b34a4da28d9848a5"),
    ("WordPress/WordPress", "PHP", "118f68d8bad73ffbbe91692cb0663ad3917780c7"),
)


def fetch(project: str, commit: str, cache: Path) -> Path:
    """The project at that commit, downloaded if it is not in the cache yet."""
    folder = cache / project.replace("/", "-")
    git = ["git", "-c", "core.longpaths=true", "-c", "core.symlinks=false", "-C", str(folder)]
    if not (folder / ".git").exists():
        folder.mkdir(parents=True, exist_ok=True)
        url = f"https://github.com/{project}"
        for step in (["init", "-q"], ["fetch", "-q", "--depth", "1", url, commit]):
            subprocess.run([*git, *step], check=True)  # nosec B603
        subprocess.run([*git, "checkout", "-q", "FETCH_HEAD"], check=True)  # nosec B603
    found = subprocess.run(  # nosec B603
        [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    if found != commit:
        raise SystemExit(f"{folder} is at {found}, expected {commit}; delete it to download again")
    return folder


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True, help="where projects are kept")
    parser.add_argument("--only", nargs="+", default=[], help="parts of project names")
    parser.add_argument("--reports", type=Path, help="also write the HTML report and CBOM here")
    args = parser.parse_args()

    print("| Project | Language | Files | Findings | P0 | P1 | P2 | Score | Post-quantum | Time |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    files = findings = 0
    total = 0.0
    for project, language, commit in PROJECTS:
        if args.only and not any(part.lower() in project.lower() for part in args.only):
            continue
        folder = fetch(project, commit, args.cache)
        start = time.perf_counter()
        cbom = scan(folder, all_detectors())
        seconds = time.perf_counter() - start
        counts = cbom.priority_counts()
        ready = key_establishment(cbom).percent_ready
        print(
            f"| [{project}](https://github.com/{project}/tree/{commit[:10]}) | {language} "
            f"| {cbom.stats.files_scanned:,} | {len(cbom.findings):,} "
            f"| {counts[Priority.P0]} | {counts[Priority.P1]} | {counts[Priority.P2]} "
            f"| {readiness_score(cbom.findings)} | {'' if ready is None else f'{ready}%'} "
            f"| {seconds:.0f} s |",
            flush=True,
        )
        files, findings = files + cbom.stats.files_scanned, findings + len(cbom.findings)
        total += seconds
        if args.reports:
            out = args.reports / folder.name
            out.mkdir(parents=True, exist_ok=True)
            for name, emit in (
                ("report.html", html_emitter.emit),
                ("cbom.json", cbom_emitter.emit),
            ):
                (out / name).write_text(emit(cbom), encoding="utf-8", newline="\n")
    print(f"\n{files:,} files, {findings:,} findings, {total:.0f} seconds")


if __name__ == "__main__":
    main()
