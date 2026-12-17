#!/usr/bin/env python3
"""Rebuild the pictures in docs/PROOF.md from real scans of real projects.

Needs the project cache of benchmarks/real_projects.py and a Chromium browser:

    python benchmarks/real_projects.py --cache ../projects --only openssh vault libsignal openvpn certbot
    python scripts/make_proof_images.py --cache ../projects --browser msedge

Terminal pictures show the unchanged output of the command above them. Report
pictures are the real report; for the one with details, two groups are opened,
as a click would do.
"""

from __future__ import annotations

import argparse
import html
import os
import re
import shutil

# Runs pqsift itself and a browser the user names.
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path

IMAGES = Path(__file__).resolve().parent.parent / "docs" / "images"

TERMINAL = """<!DOCTYPE html><meta charset="utf-8"><style>
body{margin:0;background:#16181d} .w{background:#16181d;color:#d7dae0;font:15px/1.5 Consolas,
ui-monospace,monospace;padding:16px 22px 20px;white-space:pre-wrap;overflow-wrap:anywhere}
.b{height:26px} .b i{display:inline-block;width:12px;height:12px;border-radius:6px;margin-right:8px}
.p{color:#5bab7f} .c{color:#fff;font-weight:bold} .e{color:#e5675f} .g{color:#9a9da6}
h1,h2,h3{margin:.3em 0}</style><div class="w"><div class="b"><i style="background:#e5675f"></i><i
style="background:#e0b04a"></i><i style="background:#5bab7f"></i></div>"""


def run(folder: Path, *arguments: str) -> str:
    """The command and what it printed, as HTML."""
    environment = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    result = subprocess.run(  # nosec B603
        [sys.executable, "-m", "pqsift", *arguments],
        cwd=folder, env=environment, capture_output=True, text=True, encoding="utf-8",
    )  # fmt: skip
    command = " ".join(arguments)
    text = f'<span class="p">{folder.name}$</span> <span class="c">pqsift {html.escape(command)}</span>\n'
    text += html.escape(result.stdout)
    if result.stderr:
        text += f'<span class="e">{html.escape(result.stderr)}</span>'
    if result.returncode:
        text += f'<span class="g">exit code {result.returncode}</span>\n'
    return text


def shorten(text: str, lines: int) -> str:
    kept = text.split("\n")
    more = len(kept) - lines
    return "\n".join(kept[:lines]) + (
        f'\n<span class="g">... {more} more lines</span>' if more > 0 else ""
    )


class Camera:
    def __init__(self, browser: str, work: Path) -> None:
        self.browser, self.work = shutil.which(browser) or browser, work

    def take(self, page: str, name: str, width: int, height: int) -> None:
        source = self.work / f"{name}.html"
        source.write_text(page, encoding="utf-8")
        subprocess.run(  # nosec B603
            [self.browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
             f"--user-data-dir={self.work / 'profile'}", f"--window-size={width},{height}",
             f"--screenshot={IMAGES / (name + '.png')}", source.as_uri()],
            check=True, capture_output=True,
        )  # fmt: skip
        print("wrote", name)


def light(page: str) -> str:
    """The report follows the system theme; pictures use the light one."""
    return page.replace("@media (prefers-color-scheme: dark)", "@media not all")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--browser", required=True)
    args = parser.parse_args()
    cache = args.cache.resolve()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
        work = Path(temporary)
        camera = Camera(args.browser, work)

        text = run(cache / "openssh-openssh-portable", "scan", ".", "--out", "../report")
        camera.take(TERMINAL + text, "proof-openssh-terminal", 900, 375)

        run(cache / "hashicorp-vault", "scan", ".", "--out", str(work / "vault"))
        page = light((work / "vault" / "report.html").read_text(encoding="utf-8"))
        camera.take(page, "proof-vault-report", 1120, 1700)

        run(cache / "signalapp-libsignal", "scan", ".", "--out", str(work / "signal"))
        page = light((work / "signal" / "report.html").read_text(encoding="utf-8"))
        head = page[: page.index("<header>")]
        groups = re.findall(r"<details.*?</details>", page, re.DOTALL)
        chosen = [g for a in ("ECDH", "ML-KEM") for g in groups if f'"title">{a}<' in g[:400]][:2]
        body = "".join(g.replace("<details ", "<details open ", 1) for g in chosen)
        camera.take(head + body, "proof-libsignal-details", 1120, 1200)

        text = run(cache / "OpenVPN-openvpn", "plan", ".", "--mandate", "us-federal")
        camera.take(TERMINAL + shorten(text, 46), "proof-openvpn-plan", 1000, 1130)

        project = work / "certbot"
        shutil.copytree(cache / "certbot-certbot", project, ignore=shutil.ignore_patterns(".git"))
        before = run(project, "scan", ".", "--format", "cbom", "--out", "../old", "--quiet")
        added = "import hashlib\n\n\ndef token(user: str) -> str:\n    return hashlib.md5(user.encode()).hexdigest()\n"
        (project / "certbot" / "src" / "certbot" / "token.py").write_text(added, encoding="utf-8")
        after = run(
            project, "scan", ".", "--baseline", "../old/cbom.json", "--fail-on", "P0", "--out", "../new"
        )  # fmt: skip
        comment = (
            '<span class="g"># somebody adds certbot/src/certbot/token.py, which uses MD5</span>\n'
        )
        camera.take(TERMINAL + before + comment + after, "proof-gate", 900, 425)


if __name__ == "__main__":
    main()
