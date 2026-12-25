"""A result never says more than was looked at, and the reports can be read by everyone."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

import pytest

from pqsift.cli import main
from pqsift.core import engine
from pqsift.core.config import load_scan_config
from pqsift.core.walker import DEFAULT_MAX_FILE_BYTES
from pqsift.detectors.registry import all_detectors
from pqsift.emitters import cbom_emitter, html_emitter, markdown_emitter, sarif_emitter

_WEAK = "from Crypto.PublicKey import RSA\nkey = RSA.generate(1024)\n"


def scan(root: Path, max_bytes: int = DEFAULT_MAX_FILE_BYTES):
    return engine.scan(root, all_detectors(), max_bytes=max_bytes)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


def test_nothing_to_analyze_is_not_a_perfect_score(project, tmp_path, capsys):
    (project / "notes.xyz").write_text("nothing here")
    cbom = scan(project)
    assert (cbom.coverage, cbom.readiness) == ("none", None)
    document = json.loads(cbom_emitter.emit(cbom))
    properties = {p["name"]: p["value"] for p in document["properties"]}
    assert properties["pqsift:readinessScore"] == "not analyzed"
    assert properties["pqsift:coverage"] == "none"
    html, markdown = html_emitter.emit(cbom), markdown_emitter.emit(cbom)
    for text in (html, markdown):
        assert "100/100" not in text and "analyzed" in text
    assert "everything detected is quantum-resistant" not in html
    assert json.loads(sarif_emitter.emit(cbom))["runs"][0]["properties"]["coverage"] == "none"

    out = str(tmp_path / "out")
    assert main(["scan", str(project), "--out", out]) == 0
    printed = capsys.readouterr()
    assert "not analyzed" in printed.out and "100/100" not in printed.out
    assert main(["scan", str(project), "--out", out, "--require-complete"]) == 1


def test_a_clean_file_is_complete(project, tmp_path):
    (project / "a.py").write_text("x = 1\n")
    cbom = scan(project)
    assert (cbom.coverage, cbom.readiness, cbom.verdict) == ("complete", 100, "100/100")
    assert main(["scan", str(project), "--out", str(tmp_path / "o"), "--require-complete"]) == 0


def test_a_file_that_is_not_fully_read_is_named(project, tmp_path):
    (project / "a.py").write_text(_WEAK + "x = = 1\n")
    cbom = scan(project)
    assert cbom.coverage == "partial" and "partial: 1 file not fully read" in cbom.verdict
    assert cbom.stats.partly_read == ["a.py: not valid Python: line 3 not read"]
    assert "a.py: not valid Python" in html_emitter.emit(cbom)
    assert "a.py: not valid Python" in markdown_emitter.emit(cbom)
    assert main(["scan", str(project), "--out", str(tmp_path / "o"), "--require-complete"]) == 1


def test_a_skipped_large_file_makes_the_result_partial(project):
    (project / "a.py").write_text("x = 1\n" * 100)
    assert scan(project, max_bytes=50).coverage != "complete"


def test_require_complete_in_the_settings_file(project, tmp_path):
    (project / "pqsift.toml").write_text("[scan]\nrequire_complete = true\n")
    (project / "a.py").write_text("x = = 1\n")
    assert main(["scan", str(project), "--out", str(tmp_path / "o")]) == 1
    (project / "pqsift.toml").write_text('[scan]\nrequire_complete = "yes"\n')
    config, warnings = load_scan_config(project)
    assert config.require_complete is False and len(warnings) == 1


def test_a_mistyped_command_gets_a_suggestion(capsys):
    assert main(["sacn"]) == 2
    assert "did you mean 'scan'?" in capsys.readouterr().err
    assert main(["zzzzzz"]) == 2
    assert "pqsift --help" in capsys.readouterr().err


def test_cyclonedx_17_uses_registered_names(project, tmp_path):
    (project / "a.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import ec, x25519\n"
        "ec.generate_private_key(ec.SECP256R1())\n"
        "x25519.X25519PrivateKey.generate()\n"
        "hashlib.md5(b'')\nhashlib.sha256(b'')\n"
    )
    out = tmp_path / "o"
    main(["scan", str(project), "--format", "cbom", "--out", str(out), "--cyclonedx", "1.7"])
    document = json.loads((out / "cbom.json").read_text("utf-8"))
    assert document["specVersion"] == "1.7"
    found = [c["cryptoProperties"]["algorithmProperties"] for c in document["components"]]
    assert {"MD5", "SHA-2"} <= {p.get("algorithmFamily") for p in found}
    assert {"nist/P-256", "other/Curve25519"} <= {p.get("ellipticCurve") for p in found}
    assert not any("curve" in p for p in found)
    older = json.loads(cbom_emitter.emit(scan(project)))
    assert older["specVersion"] == "1.6"
    assert "algorithmFamily" not in json.dumps(older) and "ellipticCurve" not in json.dumps(older)
    with pytest.raises(ValueError):
        cbom_emitter.emit(scan(project), "2.0")


# --- accessibility of the HTML report -------------------------------------

_BLOCKS = [
    dict(re.findall(r"--([\w-]+):\s*(#\w+)", block))
    for block in re.findall(r":root \{(.*?)\}", html_emitter._CSS, re.S)
]


def _contrast(a: str, b: str) -> float:
    def luminance(color: str) -> float:
        channels = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("scheme", [0, 1, 2], ids=["light", "dark", "print"])
def test_text_contrast(scheme):
    colors = {**_BLOCKS[0], **_BLOCKS[scheme]}
    pairs = [(t, b) for t in ("text", "muted", "link") for b in ("bg", "surface", "surface-2")]
    pairs += [("badge-text", c) for c in ("p0", "p1", "p2", "p3", "ok")]
    low = {p: round(_contrast(colors[p[0]], colors[p[1]]), 2) for p in pairs}
    assert not {p: c for p, c in low.items() if c < 4.5}


def test_report_structure(project):
    empty = html_emitter.emit(scan(project))
    (project / "a.py").write_text(_WEAK)
    cbom = scan(project)
    cbom.stats.partly_read.append("<b>.py: x")
    cbom.generated_at = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    for html in (empty, html_emitter.emit(cbom)):
        assert html.count("<main>") == html.count("</main>") == 1
        assert "<th>" not in html and "<b>.py" not in html
        assert html.count('class="tablewrap"') == html.count('tabindex="0" role="region"')
