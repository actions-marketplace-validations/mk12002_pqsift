"""Deadlines, policies, plan, trend, baseline gate, Markdown and the MCP server."""

from __future__ import annotations

import io
import json
from datetime import date

import pytest

from lattice.cli import main
from lattice.core.deadlines import MANDATES, due_text, key_establishment, overdue
from lattice.core.engine import scan
from lattice.core.plan import build_plan, render_markdown
from lattice.core.policy import POLICIES
from lattice.detectors.registry import all_detectors
from lattice.emitters import cbom_emitter, markdown_emitter, sarif_emitter
from lattice.mcp import Server

SSHD = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n"


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "sshd_config").write_text(SSHD, encoding="utf-8")
    (root / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    return root


def _scan(root):
    return scan(root, all_detectors())


def test_due_dates_follow_the_mandate(repo):
    by_name = {f.asset.algorithm: f for f in _scan(repo).findings}
    federal, nist = MANDATES["us-federal"], MANDATES["nist"]
    assert due_text(by_name["ECDH"], federal) == "2030-12-31"
    assert due_text(by_name["EDDSA"], federal) == "2031-12-31"
    assert due_text(by_name["ECDH"], nist) == "2035-12-31"
    assert due_text(by_name["MD5"], nist) == "now"
    assert due_text(by_name["X25519MLKEM768"], nist) is None


def test_overdue_starts_the_day_after(repo):
    findings, federal = _scan(repo).findings, MANDATES["us-federal"]
    assert overdue(findings, federal, date(2030, 12, 31)) == []
    late = overdue(findings, federal, date(2031, 1, 1))
    assert [f.asset.algorithm for f in late] == ["ECDH"]


def test_key_establishment_progress(repo):
    kex = key_establishment(_scan(repo))
    assert (kex.vulnerable, kex.hybrid, kex.percent_ready) == (1, 1, 50)


def test_mandate_gate_and_bad_date(repo, tmp_path):
    base = ["scan", str(repo), "--out", str(tmp_path / "o"), "--mandate", "us-federal", "--quiet"]
    assert main([*base, "--as-of", "2030-01-01"]) == 0
    assert main([*base, "--as-of", "2032-01-01"]) == 1
    with pytest.raises(SystemExit) as caught:
        main([*base, "--as-of", "soon"])
    assert caught.value.code == 2


@pytest.mark.parametrize(
    "policy,line,violates",
    [
        ("pqc-kex", "KexAlgorithms curve25519-sha256", True),
        ("pqc-kex", "KexAlgorithms mlkem768x25519-sha256", False),
        ("pqc-kex", "HostKeyAlgorithms ssh-ed25519", False),
        ("cnsa2", "KeyAlgorithm ML-KEM-768", True),
        ("cnsa2", "KeyAlgorithm ML-KEM-1024", False),
        ("cnsa2", "KeyAlgorithm ML-DSA-65", True),
        ("cnsa1", "KexAlgorithms ecdh-sha2-nistp384", False),
        ("cnsa1", "KexAlgorithms ecdh-sha2-nistp256", True),
        ("fips140", "KexAlgorithms curve25519-sha256", True),
        ("fips140", "KexAlgorithms mlkem768x25519-sha256", False),
    ],
)
def test_policies_look_at_parameters(tmp_path, policy, line, violates):
    (tmp_path / "sshd_config").write_text(line + "\n", encoding="utf-8")
    cbom = _scan(tmp_path)
    assert cbom.findings
    assert bool(POLICIES[policy].evaluate(cbom.sorted_findings())) is violates


def test_plan_orders_steps_and_adapts_targets(repo):
    (repo / "gen.sh").write_text("openssl genrsa -out k.pem 1024\n", encoding="utf-8")
    cbom = _scan(repo)
    plan = build_plan(cbom)
    assert [s.key for s in plan] == ["broken", "key-establishment", "signatures"]
    targets = {i.algorithm: i.target for i in plan[0].items}
    assert targets["RSA"].startswith("3072 bits today, then ML-KEM")
    text = render_markdown(cbom)
    assert "`sshd_config:1`" in text and "mlkem768x25519-sha256" in text


def test_plan_command(repo, tmp_path, capsys):
    assert main(["plan", str(repo)]) == 0
    assert "# Cryptographic migration plan" in capsys.readouterr().out
    out = tmp_path / "plan.json"
    assert main(["plan", str(repo), "--format", "json", "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["steps"][0]["id"] == "broken"
    assert main(["plan", str(tmp_path / "missing")]) == 2


def test_plan_with_nothing_to_do(tmp_path):
    assert "Nothing to migrate" in render_markdown(_scan(tmp_path))


def test_baseline_gates_only_what_is_new(repo, tmp_path):
    out = tmp_path / "o"
    args = ["scan", str(repo), "--format", "all", "--out", str(out), "--fail-on", "P0", "--quiet"]
    assert main(args) == 1
    baseline = tmp_path / "base.json"
    baseline.write_bytes((out / "cbom.json").read_bytes())
    gated = [*args, "--baseline", str(baseline)]
    assert main(gated) == 0
    (repo / "new.py").write_text("import hashlib\nhashlib.sha1(b'x')\n", encoding="utf-8")
    assert main(gated) == 1
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "New in this change" in summary and "`SHA-1`" in summary
    assert main([*args, "--baseline", str(tmp_path / "none.json")]) == 2


def test_accepted_findings_do_not_count_as_resolved(repo, tmp_path):
    (repo / "lattice.toml").write_text(
        '[[accept]]\nalgorithm = "MD5"\nreason = "cache key"\n', encoding="utf-8"
    )
    out = tmp_path / "o"
    args = ["scan", str(repo), "--format", "all", "--out", str(out), "--quiet"]
    assert main(args) == 0
    baseline = tmp_path / "base.json"
    baseline.write_bytes((out / "cbom.json").read_bytes())
    assert main([*args, "--baseline", str(baseline), "--fail-on", "P3"]) == 0
    assert "Resolved: 0" in (out / "summary.md").read_text(encoding="utf-8")


def test_trend(repo, tmp_path, capsys):
    paths = []
    for name, stamp in (("b", "2026-02-01T00:00:00+00:00"), ("a", "2026-01-01T00:00:00+00:00")):
        cbom = _scan(repo)
        cbom.generated_at = stamp
        path = tmp_path / f"{name}.json"
        path.write_text(cbom_emitter.emit(cbom), encoding="utf-8")
        paths.append(str(path))
    assert main(["trend", *paths]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[1].startswith("2026-01-01") and "50%" in lines[1]
    (tmp_path / "x.json").write_text("{}", encoding="utf-8")
    assert main(["trend", str(tmp_path / "x.json")]) == 2


def test_markdown_cannot_be_injected(tmp_path):
    hostile = tmp_path / "a`|@everyone.py"
    try:
        hostile.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    except OSError:
        hostile = tmp_path / "a`@everyone.py"
        hostile.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    row = next(x for x in markdown_emitter.emit(_scan(tmp_path)).splitlines() if "everyone" in x)
    assert row.count("`") == 4 and row.count("|") == 6


def test_reports_carry_deadlines_and_stable_identity(repo):
    first = _scan(repo)
    doc = json.loads(cbom_emitter.emit(first))
    ecdh = next(c for c in doc["components"] if c["name"] == "ECDH")
    assert {"name": "lattice:deadline", "value": "2035-12-31"} in ecdh["properties"]
    assert ecdh["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    refs = [c["bom-ref"] for c in doc["components"]]
    assert len(refs) == len(set(refs))
    assert doc["serialNumber"] == json.loads(cbom_emitter.emit(_scan(repo)))["serialNumber"]

    def prints(root):
        run = json.loads(sarif_emitter.emit(_scan(root)))["runs"][0]
        return {r["partialFingerprints"]["latticeFinding/v1"] for r in run["results"]}

    before = prints(repo)
    (repo / "app.py").write_text("\n\n\nimport hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    assert prints(repo) == before  # moving code does not create a new alert


def _ask(server, method, params=None, identifier=1):
    message = {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params or {}}
    return server.handle_line(json.dumps(message))


def _tool(server, tool, /, **arguments):
    result = _ask(server, "tools/call", {"name": tool, "arguments": arguments})["result"]
    return result["content"][0]["text"], result["isError"]


def test_mcp_tools(repo):
    server = Server(repo)
    reply = _ask(server, "initialize", {"protocolVersion": "2025-03-26"})["result"]
    assert reply["protocolVersion"] == "2025-03-26"
    names = {t["name"] for t in _ask(server, "tools/list")["result"]["tools"]}
    assert names == {"scan", "migration_plan", "check_policy", "explain_algorithm"}
    text, failed = _tool(server, "scan", min_priority="P0")
    assert not failed
    assert {f["algorithm"] for f in json.loads(text)["findings"]} == {"MD5", "ECDH"}
    assert "migration plan" in _tool(server, "migration_plan")[0]
    assert "1 violation" in _tool(server, "check_policy", policy="pqc-kex")[0]
    assert "broken" in _tool(server, "explain_algorithm", name="RSA-2048")[0]


def test_mcp_refuses_bad_requests(repo):
    server = Server(repo)
    for arguments in ({"path": ".."}, {"path": "nope"}, {"mandate": "x"}, {"min_priority": "P9"}):
        assert _tool(server, "scan", **arguments)[1] is True
    assert _tool(server, "check_policy", policy="x")[1] is True
    assert _tool(server, "explain_algorithm", name="nonsense")[1] is True
    assert server.handle_line("{bad")["error"]["code"] == -32700
    assert server.handle_line("[]")["error"]["code"] == -32600
    assert _ask(server, "nope")["error"]["code"] == -32601
    assert _ask(server, "tools/call", {"name": "nope"})["error"]["code"] == -32602
    assert server.handle_line('{"jsonrpc":"2.0","method":"notifications/initialized"}') is None


def test_mcp_stream(repo):
    out = io.StringIO()
    Server(repo).serve(io.StringIO('\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n'), out)
    assert json.loads(out.getvalue()) == {"jsonrpc": "2.0", "id": 7, "result": {}}
