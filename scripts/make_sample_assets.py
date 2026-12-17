#!/usr/bin/env python3
"""Rebuild docs/sample-report.html and docs/images/terminal-scan.svg.

Scans a small invented service written below, so both files show real output.
Run after changing the report or the CLI summary:  python scripts/make_sample_assets.py
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import tempfile
from dataclasses import replace
from pathlib import Path

from lattice.cli import main as lattice
from lattice.core.engine import scan
from lattice.detectors.registry import all_detectors
from lattice.emitters import html_emitter

ROOT = Path(__file__).resolve().parent.parent

FILES = {
    "auth/tokens.py": """\
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec, rsa

session_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
signer = ec.generate_private_key(ec.SECP256R1())


def reset_code(email: str) -> str:
    return hashlib.md5(email.encode()).hexdigest()


def etag(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()
""",
    "gateway/tls.go": """\
package gateway

import "crypto/tls"

func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}
""",
    "billing/Vault.java": """\
import javax.crypto.Cipher;

class Vault {
    Cipher open() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
    Cipher seal() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
""",
    "deploy/nginx.conf": """\
server {
    listen 443 ssl;
    ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
}
""",
    "deploy/sshd_config": """\
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
HostKeyAlgorithms ssh-ed25519
""",
    "web/package.json": '{"dependencies": {"jsonwebtoken": "^9.0.2", "@noble/post-quantum": "^0.2.0"}}\n',
}


def terminal_svg(lines: list[str], code: int) -> str:
    """Draw the captured terminal lines."""

    def escape(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    body = [("$ lattice scan . --format all --fail-on P0", "#cdd6f4")]
    for line in lines:
        loud = line.startswith(("fail-on gate", "readiness", "post-quantum"))
        color = "#f38ba8" if line.startswith("fail-on gate") else "#f9e2af" if loud else "#a6adc8"
        body.append((line, color))
    body += [("$ echo $?", "#cdd6f4"), (f"{code}   # CI blocks the merge", "#f38ba8")]
    height = 64 + 24 * len(body)
    rows = "\n".join(
        f'  <text xml:space="preserve" x="20" y="{66 + 24 * i}" fill="{color}">{escape(text)}</text>'
        for i, (text, color) in enumerate(body)
    )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="880" height="{height}" viewBox="0 0 880 {height}" font-family="ui-monospace, 'Cascadia Code', Consolas, monospace" font-size="14.5">
  <rect width="880" height="{height}" rx="10" fill="#1e1e2e"/>
  <circle cx="22" cy="20" r="6" fill="#f38ba8"/>
  <circle cx="44" cy="20" r="6" fill="#f9e2af"/>
  <circle cx="66" cy="20" r="6" fill="#a6e3a1"/>
{rows}
</svg>
"""


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp) / "acme-service"
        for name, text in FILES.items():
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")

        cbom = replace(scan(project, all_detectors()), target="acme-service (demo repository)")
        report = html_emitter.emit(cbom)

        captured = io.StringIO()
        here = os.getcwd()
        os.chdir(project)
        try:
            with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
                code = lattice(["scan", ".", "--format", "all", "--fail-on", "P0"])
        finally:
            os.chdir(here)
        lines = captured.getvalue().replace("\\", "/").splitlines()

    # trailing spaces would be stripped by editors and show up as noise in diffs
    report = re.sub(r"[ \t]+\n", "\n", report)
    (ROOT / "docs/sample-report.html").write_text(report, encoding="utf-8", newline="\n")
    (ROOT / "docs/images/terminal-scan.svg").write_text(
        terminal_svg(lines, code), encoding="utf-8", newline="\n"
    )
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
