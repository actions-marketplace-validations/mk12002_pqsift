"""MCP server: lets AI assistants scan a project through pqsift.

Speaks the Model Context Protocol over stdio (newline-delimited JSON-RPC 2.0)
using only the standard library. Read-only, no network, and every path is
confined to the root directory the server was started with.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import IO, Any

from pqsift import __version__
from pqsift.core.deadlines import MANDATES, due_text, key_establishment
from pqsift.core.engine import scan
from pqsift.core.models import CBOM, Priority
from pqsift.core.plan import render_markdown
from pqsift.core.policy import POLICIES
from pqsift.detectors.registry import all_detectors
from pqsift.rules.algorithms import lookup
from pqsift.rules.guidance import replacement_for
from pqsift.rules.names import parse

_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
_MAX_FINDINGS = 200

_PATH = {"type": "string", "description": "File or folder inside the project (default: all)"}
_MANDATE = {"type": "string", "enum": list(MANDATES), "description": "Migration schedule"}

_TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan",
        "description": "Find the cryptography in a project and rank it by quantum and "
        "classical risk. Returns the score, counts and findings with file and line.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH,
                "mandate": _MANDATE,
                "min_priority": {"type": "string", "enum": ["P0", "P1", "P2", "P3", "none"]},
            },
        },
    },
    {
        "name": "migration_plan",
        "description": "Ordered post-quantum migration plan for a project, as Markdown, with "
        "code examples.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": _PATH, "mandate": _MANDATE},
        },
    },
    {
        "name": "check_policy",
        "description": "List what violates a compliance profile.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH,
                "policy": {"type": "string", "enum": list(POLICIES)},
            },
            "required": ["policy"],
        },
    },
    {
        "name": "explain_algorithm",
        "description": "What pqsift knows about an algorithm or TLS cipher suite: quantum and "
        "classical status, and what to replace it with.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
]


class ToolError(Exception):
    """A problem the calling assistant can act on."""


class Server:
    """Handles one client over a pair of text streams."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._tools: dict[str, Callable[[dict[str, Any]], str]] = {
            "scan": self._scan,
            "migration_plan": self._plan,
            "check_policy": self._policy,
            "explain_algorithm": self._explain,
        }

    def serve(self, reader: IO[str], writer: IO[str]) -> None:
        for line in reader:
            if not line.strip():
                continue
            response = self.handle_line(line)
            if response is not None:
                writer.write(json.dumps(response, ensure_ascii=False) + "\n")
                writer.flush()

    def handle_line(self, line: str) -> dict[str, Any] | None:
        """Response for one message, or None for a notification."""
        try:
            message = json.loads(line)
        except ValueError:
            return _error(None, -32700, "parse error")
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            return _error(None, -32600, "invalid request")
        if "id" not in message:
            return None
        identifier, method = message["id"], message["method"]
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        if method == "initialize":
            asked = params.get("protocolVersion")
            return _result(
                identifier,
                {
                    "protocolVersion": asked
                    if asked in _PROTOCOL_VERSIONS
                    else _PROTOCOL_VERSIONS[0],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "pqsift", "version": __version__},
                },
            )
        if method == "ping":
            return _result(identifier, {})
        if method == "tools/list":
            return _result(identifier, {"tools": _TOOLS})
        if method == "tools/call":
            return self._call(identifier, params)
        return _error(identifier, -32601, f"unknown method: {method}")

    def _call(self, identifier: object, params: dict[str, Any]) -> dict[str, Any]:
        tool = self._tools.get(str(params.get("name")))
        if tool is None:
            return _error(identifier, -32602, f"unknown tool: {params.get('name')}")
        arguments = params.get("arguments")
        try:
            text, failed = tool(arguments if isinstance(arguments, dict) else {}), False
        except ToolError as exc:
            text, failed = str(exc), True
        return _result(identifier, {"content": [{"type": "text", "text": text}], "isError": failed})

    # -- tools --------------------------------------------------------------

    def _run(self, arguments: dict[str, Any]) -> CBOM:
        target = (self.root / str(arguments.get("path") or ".")).resolve()
        if target != self.root and self.root not in target.parents:
            raise ToolError("path is outside the project root")
        if not target.exists():
            raise ToolError(f"path not found: {arguments.get('path')}")
        mandate = str(arguments.get("mandate") or "nist")
        if mandate not in MANDATES:
            raise ToolError(f"unknown mandate; use one of: {', '.join(MANDATES)}")
        cbom = scan(target, all_detectors())
        cbom.mandate = mandate
        return cbom

    def _scan(self, arguments: dict[str, Any]) -> str:
        cbom = self._run(arguments)
        try:
            floor = Priority(str(arguments.get("min_priority") or "P3")).rank
        except ValueError:
            raise ToolError("min_priority must be P0, P1, P2, P3 or none") from None
        selected = [f for f in cbom.sorted_findings() if f.assessment.priority.rank <= floor]
        document = {
            "readinessScore": cbom.readiness,
            "coverage": cbom.coverage,
            "notRead": [*cbom.stats.skipped_reasons, *cbom.stats.partly_read][:_MAX_FINDINGS],
            "priorities": {p.value: n for p, n in cbom.priority_counts().items()},
            "keyEstablishment": asdict(key_establishment(cbom)),
            "findings": [
                {
                    "priority": f.assessment.priority.value,
                    "algorithm": f.asset.parameter_set or f.asset.algorithm,
                    "file": f.asset.file_path,
                    "line": f.asset.line_number,
                    "why": f.assessment.justification,
                    "replaceWith": replacement_for(f),
                    "deadline": due_text(f, MANDATES[cbom.mandate]),
                    "confidence": f.asset.confidence.value,
                    "accepted": f.accepted_reason,
                }
                for f in selected[:_MAX_FINDINGS]
            ],
            "notShown": max(0, len(selected) - _MAX_FINDINGS),
        }
        return json.dumps(document, indent=1, ensure_ascii=False)

    def _plan(self, arguments: dict[str, Any]) -> str:
        return render_markdown(self._run(arguments))

    def _policy(self, arguments: dict[str, Any]) -> str:
        policy = POLICIES.get(str(arguments.get("policy")))
        if policy is None:
            raise ToolError(f"unknown policy; use one of: {', '.join(POLICIES)}")
        violations = policy.evaluate(self._run(arguments).sorted_findings())
        lines = [f"{policy.name}: {len(violations)} violation(s)"]
        lines += [f"- {v.message}" for v in violations[:_MAX_FINDINGS]]
        return "\n".join([*lines, f"Note: {policy.caveat}"])

    def _explain(self, arguments: dict[str, Any]) -> str:
        name = str(arguments.get("name") or "")
        known = parse(name)
        info = lookup(name) or (lookup(known[0].algorithm) if known else None)
        if info is None:
            raise ToolError(f"'{name}' is not in the knowledge base")
        return (
            f"{info.name} ({info.family.value})\nquantum: {info.quantum_status.value}\n"
            f"classical: {info.classical_status.value}\n"
            f"replace with: {info.pqc_replacement or 'nothing needed'}\n{info.notes}"
        )


def _result(identifier: object, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def _error(identifier: object, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


def run(root: Path) -> None:
    """Serve on stdin/stdout until the client closes the stream."""
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8")
    Server(root).serve(sys.stdin, sys.stdout)
