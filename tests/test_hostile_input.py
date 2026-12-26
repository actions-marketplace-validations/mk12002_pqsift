"""pqsift against a project written to attack it.

Everything here runs the real pipeline on hostile files: names and code that
try to act on the reader's terminal, browser or CI log, links planted where the
report goes, text built to make pattern matching explode, and a check, made by
the interpreter itself, that a scan never opens a connection, starts a program
or writes outside its output folder.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import time
from pathlib import Path, PurePath

import pytest

from pqsift.cli import main
from pqsift.core.engine import scan
from pqsift.core.models import CryptoAsset
from pqsift.core.text import printable
from pqsift.detectors.base import Detector
from pqsift.detectors.registry import all_detectors
from pqsift.emitters import cbom_emitter, html_emitter, markdown_emitter, sarif_emitter

PACKAGE = Path(__file__).parent.parent / "src" / "pqsift"
NETWORK = PACKAGE / "ai" / "provider.py"  # used by `pqsift review` only
FIXTURES = Path(__file__).parent / "fixtures"

# -- no network, no programs, no execution ------------------------------------------

_FORBIDDEN = {
    "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "asyncio", "subprocess", "multiprocessing",
    "ctypes", "pickle", "marshal", "shelve", "importlib", "runpy", "webbrowser", "tempfile", "pty",
}  # fmt: skip


def test_the_package_imports_nothing_that_could_connect_or_run_code():
    standard = sys.stdlib_module_names
    for file in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            modules = []
            if isinstance(node, ast.Import):
                modules = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            for module in modules:
                root = module.split(".")[0]
                if file == NETWORK:
                    assert root not in _FORBIDDEN - {"urllib"}, module
                else:
                    assert root not in _FORBIDDEN, f"{file.name} imports {module}"
                assert root == "pqsift" or root in standard, f"{file.name} imports {module}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in ("eval", "exec", "compile", "__import__"), file.name


def test_only_the_review_command_can_reach_the_network_code():
    users = []
    for file in PACKAGE.rglob("*.py"):
        if file.parent != NETWORK.parent and "pqsift.ai" in file.read_text(encoding="utf-8"):
            users.append(file.name)
    assert users == ["cli.py"]
    tree = ast.parse((PACKAGE / "cli.py").read_text(encoding="utf-8"))
    for function in tree.body:
        for node in ast.walk(function):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("pqsift.ai"):
                assert isinstance(function, ast.FunctionDef) and function.name == "_run_review"


_WATCHED_SCAN = """
import os, sys
from pqsift.cli import main
out = os.path.abspath(sys.argv[2])
seen = []
def watch(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system", "os.exec", "os.spawn",
                         "os.posix_spawn", "os.fork", "ctypes.", "urllib.", "winreg.")):
        seen.append(event)
    if event in ("os.remove", "os.rename", "os.symlink", "os.link", "os.rmdir", "shutil.rmtree"):
        seen.append(event)
    if event == "open" and isinstance(args[0], (str, bytes, os.PathLike)):
        mode, flags = args[1] or "", args[2] or 0
        writes = any(c in mode for c in "wax+") or flags & (os.O_WRONLY | os.O_RDWR)
        path = os.path.abspath(os.fsdecode(args[0]))
        if writes and not path.startswith(out) and "__pycache__" not in path:
            seen.append("write " + path)
sys.addaudithook(watch)
for arguments in (["scan", sys.argv[1], "--format", "all", "--out", out], ["plan", sys.argv[1]]):
    assert main(arguments) == 0
assert not [m for m in sys.modules if m.startswith(("pqsift.ai", "urllib.request", "socket"))]
print("AUDIT", seen)
"""


def test_the_interpreter_confirms_a_scan_only_reads_and_writes_its_report(tmp_path):
    """Audit hooks see every connection, process and file the interpreter opens."""
    result = subprocess.run(
        [sys.executable, "-c", _WATCHED_SCAN, str(FIXTURES), str(tmp_path / "out")],
        capture_output=True, text=True, encoding="utf-8", check=True,
        env={**os.environ, "PYTHONPATH": str(PACKAGE.parent), "PYTHONIOENCODING": "utf-8"},
    )  # fmt: skip
    assert result.stdout.rstrip().endswith("AUDIT []")


# -- links planted where the report goes --------------------------------------------


def _link(link: Path, target: Path, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted in this environment")


def test_a_planted_report_link_does_not_overwrite_its_target(tmp_path, capsys):
    precious = tmp_path / "authorized_keys"
    precious.write_text("mine", encoding="utf-8")
    repo = tmp_path / "repo"
    (repo / "pqsift-report").mkdir(parents=True)
    (repo / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
    _link(repo / "pqsift-report" / "report.html", precious)
    assert main(["scan", str(repo), "--out", str(repo / "pqsift-report")]) == 2
    assert "symbolic link" in capsys.readouterr().err
    assert precious.read_text(encoding="utf-8") == "mine"


def test_a_planted_report_folder_is_refused(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _link(repo / "pqsift-report", elsewhere, directory=True)
    assert main(["scan", str(repo), "--out", str(repo / "pqsift-report")]) == 2
    assert list(elsewhere.iterdir()) == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes need a POSIX system")
def test_a_named_pipe_does_not_stop_the_scan(tmp_path):
    os.mkfifo(tmp_path / "trap.py")
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
    assert [f.asset.algorithm for f in scan(tmp_path, all_detectors()).findings] == ["MD5"]


# -- text that acts on whoever reads it ---------------------------------------------

_EVIL = "<img src=x onerror=alert(1)>\"'`|\x1b[2J\x1b]0;owned\x07\u202e\n::error::owned"


class _EvilNames(Detector):
    """Reports a finding whose every text field is hostile."""

    name = "evil"

    def applies_to(self, path: PurePath) -> bool:
        return True

    def detect(self, path: PurePath, content: str):
        yield CryptoAsset(
            algorithm="MD5", file_path=_EVIL, line_number=1, detector=self.name,
            confidence=list(type(_confidence()))[0], snippet=_EVIL, note=_EVIL,
        )  # fmt: skip


def _confidence():
    from pqsift.core.models import Confidence

    return Confidence.HIGH


@pytest.fixture
def evil(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    return scan(tmp_path, [_EvilNames()])


def test_html_report_cannot_be_scripted(evil):
    page = html_emitter.emit(evil)
    assert "<img" not in page
    assert "&lt;img" in page
    assert "<script" not in page
    assert "default-src 'none'" in page
    assert "\x1b" not in page and "\u202e" not in page


def test_markdown_summary_cannot_be_broken_out_of(evil):
    text = markdown_emitter.emit(evil)
    assert not any(line.startswith("::") for line in text.splitlines())
    assert "\x1b" not in text and "\u202e" not in text


def test_machine_readable_reports_stay_valid(evil):
    for emit in (cbom_emitter.emit, sarif_emitter.emit):
        json.loads(emit(evil))
        assert "\x1b" not in emit(evil)


def test_printable_spells_out_what_would_act_on_a_terminal():
    shown = printable("a\x1b[31m\n::error::\u202e")
    assert shown == "a\\u001b[31m\\u000a::error::\\u202e"


# -- text built to make matching explode --------------------------------------------

_FRAGMENTS = [
    "a", "(", "x(", "md5(", "AES(", '\\"', "\\'", '"', "'", "`", "\n", " ", "\t", "/*", "//", "#", "${", "#{",
    "SHA256(", "HMAC<", "Hmac<", "a::", "a::b::", "rsa::a::", "use a::{", "hash(", "hash_hmac(", "createHash(",
    "Digest::", "JWT.encode(", ".rsaSignature", ".sha2(", "variant: a.a.", "crypto_alloc_shash(\"", "a_md5_",
    "md_ctx_init(", '"ssh-rsa,', "ecdsa-sha2-nistp256 AAAA", "SCRAM-SHA-", "-----BEGIN ", "0x67452301, ", "{", "[",
    "a: b: ", "a=b,c;", '{"a":', "ssl_ciphers ", "TLS_RSA_WITH_", "#define a(b) a##b\n", "#define a", "ABC = a",
    "import ", "from hashlib import md5\n", "<?php ", "<a b=\"c\" ", "_", "0", "$a", "x1", "a.", "a-", "\\",
]  # fmt: skip
#: real calls whose arguments have to be looked up, so that no shortcut skips the rest of the file
_OPENERS = """<?php
import hashlib
import ( "crypto/sha256"
name = pick
m = hashlib.new(name)
MessageDigest.getInstance(name + other); Cipher.getInstance(pick(1));
crypto.createHash(name); crypto.createHmac(a[0] + b, key); hash($name, $x); openssl_encrypt($a, $name);
sha256.New(); rsa.GenerateKey(r, size); OpenSSL::Digest.new(name); EVP_get_digestbyname(name);
j += S[i] + key[ii % n]; d = 0x9e3779b9; y = x ^ 0x63; z = pow(a, b, 65537); (p - 1) * (q - 1);
p.subtract(q); m.modPow(e, n); e = 65537; 255; algorithm = "x" <y>
"""
_SUFFIXES = (
    ".py", ".java", ".js", ".go", ".c", ".cs", ".rb", ".php", ".rs", ".swift", ".yml", ".json", ".pem", ".txt",
)  # fmt: skip


@pytest.mark.parametrize("suffix", _SUFFIXES)
def test_time_grows_with_the_size_of_a_file_not_its_square(suffix):
    """60 KB of one fragment, on one line and on many. Quadratic matching takes minutes."""
    path = PurePath(f"x{suffix}")
    detectors = [d for d in all_detectors() if d.applies_to(path)]
    for fragment in _FRAGMENTS:
        one_line = fragment * (60_000 // len(fragment))
        lines = (fragment * (200 // len(fragment)) + "\n") * 300
        for text in (one_line, lines, _OPENERS + one_line, _OPENERS + lines):
            start = time.perf_counter()
            for detector in detectors:
                list(detector.detect(path, text))
            assert time.perf_counter() - start < 8, (suffix, fragment)


@pytest.mark.parametrize("blank", [" ", "\n"], ids=["spaces", "lines"])
def test_a_long_comment_between_two_words_costs_nothing(blank):
    """Comments are read as blanks, and several optional blanks in a row used to multiply."""
    gap = f"/*{blank * 60_000}*/"
    for suffix in (".java", ".js", ".go", ".c", ".cs", ".php", ".rs", ".swift"):
        path = PurePath(f"x{suffix}")
        for piece in ("j = ", "f(x) ", "j += ", "name ", "name[", "import ", "md5(", "x = y "):
            text = f"{_OPENERS}{piece}{gap} {_OPENERS}"
            start = time.perf_counter()
            for detector in all_detectors():
                if detector.applies_to(path):
                    list(detector.detect(path, text))
            assert time.perf_counter() - start < 5, (suffix, piece)


def test_the_action_stops_when_no_report_was_written():
    """Otherwise it would show a `summary.md` that came with the project, or what it links to."""
    script = (Path(__file__).parents[1] / "scripts" / "github_action.sh").read_text(
        encoding="utf-8"
    )
    refused = script.index('[ "$code" -le 1 ] || exit "$code"')
    assert script.index('pqsift "${args[@]}"') < refused < script.index('cat "$OUT/summary.md"')
