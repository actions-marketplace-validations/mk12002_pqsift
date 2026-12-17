"""pqsift command-line interface.

Contract:
    pqsift [scan] <path> [--format cbom|html|sarif|md|all] [--out DIR]
                        [--fail-on P0|P1|P2|P3] [--baseline CBOM]
                        [--policy cnsa2|cnsa1|fips140|pqc-kex]
                        [--mandate nist|us-federal] [--as-of YYYY-MM-DD]
                        [--exclude GLOB]... [--skip-build-output]
                        [--languages py,java,...] [--quiet] [--verbose]
    pqsift plan <path> [--mandate nist|us-federal] [--format md|json] [--out FILE]
    pqsift diff <baseline.json> <current.json> [--fail-on-new P0|P1|P2|P3]
                        [--format text|json] [--out FILE]
    pqsift trend <cbom.json>...
    pqsift mcp [--root DIR]
    pqsift rules list
    pqsift version

Exit codes: 0 = success; 1 = a gate was met (--fail-on, --policy, --mandate,
--fail-on-new); 2 = usage error. A malformed input file never crashes a scan:
it is skipped with a warning in the scan summary. ``pqsift .`` is short for
``pqsift scan .``. Findings accepted in
pqsift.toml never trip a gate.
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import date
from pathlib import Path

from pqsift import __version__
from pqsift.core.models import CBOM

_FORMATS = ("cbom", "html", "sarif", "md", "all")
_OUTPUT_FILES = {
    "cbom": "cbom.json",
    "html": "report.html",
    "sarif": "findings.sarif",
    "md": "summary.md",
}


def _configure_logging(verbose: bool) -> None:
    """Enable diagnostic logging to stderr under --verbose.

    Without --verbose, pqsift's NullHandler (set in ``pqsift/__init__.py``)
    keeps logging silent, so normal output stays clean and deterministic.
    """
    if not verbose:
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("pqsift %(levelname)s [%(name)s] %(message)s"))
    root = logging.getLogger("pqsift")
    root.handlers = [handler]
    root.setLevel(logging.DEBUG)


def _iso_date(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a YYYY-MM-DD date") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqsift",
        description="Crypto-agility and post-quantum-readiness scanner.",
        epilog="'pqsift PATH' is short for 'pqsift scan PATH'.",
    )
    parser.add_argument("--version", action="version", version=f"pqsift {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_parser = sub.add_parser("scan", help="scan a path and emit reports")
    scan_parser.add_argument("path", nargs="?", default=".", help="file or directory to scan")
    scan_parser.add_argument(
        "--format",
        default="html",
        choices=_FORMATS,
        help="output format (default: html)",
    )
    scan_parser.add_argument(
        "--out", default="pqsift-report", metavar="DIR", help="output directory"
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=["P0", "P1", "P2", "P3"],
        metavar="{P0,P1,P2,P3}",
        help="exit non-zero if findings at or above this priority exist",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="glob pattern to exclude (repeatable)",
    )
    scan_parser.add_argument(
        "--languages",
        metavar="LIST",
        help=(
            "comma-separated detector selection: "
            "py,java,js,go,c,rust,csharp,ruby,php,swift (default: all); "
            "configuration, infrastructure and dependency files are always scanned"
        ),
    )
    scan_parser.add_argument(
        "--policy",
        choices=["cnsa2", "cnsa1", "fips140", "pqc-kex"],
        help="also evaluate findings against a compliance profile; violations exit 1",
    )
    scan_parser.add_argument(
        "--mandate",
        choices=["nist", "us-federal"],
        help=(
            "migration schedule: reports quote its dates, and the scan exits 1 if a "
            "finding is past its date (reports quote 'nist' by default, without gating)"
        ),
    )
    scan_parser.add_argument(
        "--as-of",
        type=_iso_date,
        metavar="YYYY-MM-DD",
        help="date the --mandate gate compares with (default: today)",
    )
    scan_parser.add_argument(
        "--baseline",
        metavar="CBOM",
        help="earlier cbom.json: --fail-on then counts only findings that are new since it",
    )
    scan_parser.add_argument(
        "--skip-build-output",
        action="store_true",
        help="do not scan dist, build and target folders",
    )
    scan_parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=None,
        metavar="N",
        help="per-file size cap in bytes (default: 1000000; overrides pqsift.toml [scan])",
    )
    scan_parser.add_argument("--quiet", action="store_true", help="suppress progress output")
    scan_parser.add_argument(
        "-v", "--verbose", action="store_true", help="emit diagnostic logging to stderr"
    )

    diff_parser = sub.add_parser(
        "diff", help="compare two CBOM JSON files and report cryptographic drift"
    )
    diff_parser.add_argument("baseline", help="baseline CBOM JSON (e.g. from main)")
    diff_parser.add_argument("current", help="current CBOM JSON (e.g. from this branch)")
    diff_parser.add_argument(
        "--fail-on-new",
        choices=["P0", "P1", "P2", "P3"],
        metavar="{P0,P1,P2,P3}",
        help="exit non-zero if new findings at or above this priority appeared",
    )
    diff_parser.add_argument(
        "--format",
        default="text",
        choices=["text", "json"],
        help="drift output format (default: text)",
    )
    diff_parser.add_argument(
        "--out",
        metavar="FILE",
        help="write the drift report to FILE instead of stdout",
    )

    plan_parser = sub.add_parser("plan", help="print an ordered post-quantum migration plan")
    plan_parser.add_argument("path", nargs="?", default=".", help="file or directory to scan")
    plan_parser.add_argument(
        "--mandate", choices=["nist", "us-federal"], default="nist", help="migration schedule"
    )
    plan_parser.add_argument("--format", choices=["md", "json"], default="md")
    plan_parser.add_argument("--out", metavar="FILE", help="write to FILE instead of stdout")

    trend_parser = sub.add_parser("trend", help="show progress across stored CBOM files")
    trend_parser.add_argument("cboms", nargs="+", metavar="cbom.json")

    mcp_parser = sub.add_parser("mcp", help="serve pqsift to AI assistants over MCP (stdio)")
    mcp_parser.add_argument(
        "--root", default=".", metavar="DIR", help="only this directory can be scanned"
    )

    rules_parser = sub.add_parser("rules", help="knowledge-base commands")
    rules_sub = rules_parser.add_subparsers(dest="rules_command")
    rules_sub.add_parser("list", help="print the algorithm knowledge base as a table")

    sub.add_parser("version", help="print the pqsift version")
    return parser


_COMMANDS = frozenset({"scan", "diff", "plan", "trend", "mcp", "rules", "version"})


def _with_default_command(argv: list[str]) -> list[str]:
    """``pqsift .`` and ``pqsift --fail-on P0 src`` mean ``pqsift scan ...``.

    A word that is neither a command nor an existing path is left alone, so a
    mistyped command is still reported as one.
    """
    if not argv or argv[0] in _COMMANDS or argv[0] in ("-h", "--help", "--version"):
        return argv
    if argv[0].startswith("-") or Path(argv[0]).exists():
        return ["scan", *argv]
    return argv


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``pqsift`` console script."""
    parser = build_parser()
    args = parser.parse_args(_with_default_command(sys.argv[1:] if argv is None else argv))

    if args.command == "version":
        print(f"pqsift {__version__}")
        return 0
    if args.command == "rules":
        if args.rules_command == "list":
            _print_rules()
            return 0
        parser.parse_args(["rules", "--help"])
        return 2
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "diff":
        return _run_diff(args)
    if args.command == "plan":
        return _run_plan(args)
    if args.command == "trend":
        return _run_trend(args)
    if args.command == "mcp":
        from pqsift.mcp import run

        run(Path(args.root))
        return 0
    parser.print_help()
    return 0


def _run_plan(args: argparse.Namespace) -> int:
    from pqsift.core.config import load_scan_config
    from pqsift.core.engine import DEFAULT_MAX_FILE_BYTES, scan
    from pqsift.core.plan import render_json, render_markdown
    from pqsift.detectors.registry import detectors_for

    target = Path(args.path)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2
    config, warnings = load_scan_config(target if target.is_dir() else target.parent)
    cbom = scan(
        target,
        detectors_for(config.languages),
        exclude=tuple(config.exclude),
        max_bytes=config.max_file_bytes or DEFAULT_MAX_FILE_BYTES,
    )
    cbom.mandate = args.mandate
    for warning in [*cbom.stats.warnings, *warnings]:
        print(f"warning: {warning}", file=sys.stderr)
    _write_or_print(render_json(cbom) if args.format == "json" else render_markdown(cbom), args.out)
    return 0


def _run_trend(args: argparse.Namespace) -> int:
    from pqsift.core.diff import CbomLoadError
    from pqsift.core.trend import load_point, render

    try:
        points = [load_point(Path(p)) for p in args.cboms]
    except CbomLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(render(points), end="")
    return 0


def _write_or_print(text: str, out: str | None) -> None:
    if out is None:
        sys.stdout.write(text)
        return
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {path}")


def _run_diff(args: argparse.Namespace) -> int:
    from pqsift.core.diff import CbomLoadError, diff, render_json, render_text
    from pqsift.core.models import Priority

    try:
        result = diff(Path(args.baseline), Path(args.current))
    except CbomLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    _write_or_print(render_json(result) if args.format == "json" else render_text(result), args.out)
    if args.fail_on_new:
        regressions = result.new_at_or_above(Priority(args.fail_on_new))
        if regressions:
            print(
                f"drift gate: {regressions} new finding(s) at or above {args.fail_on_new}",
                file=sys.stderr,
            )
            return 1
    return 0


def _run_scan(args: argparse.Namespace) -> int:
    from pqsift.core.config import load_scan_config
    from pqsift.core.deadlines import MANDATES, overdue
    from pqsift.core.diff import CbomLoadError, diff_scan
    from pqsift.core.engine import DEFAULT_MAX_FILE_BYTES, scan
    from pqsift.core.models import Priority
    from pqsift.detectors.registry import detectors_for
    from pqsift.emitters import cbom_emitter, html_emitter, markdown_emitter, sarif_emitter

    _configure_logging(getattr(args, "verbose", False))

    target = Path(args.path)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2
    if args.max_file_bytes is not None and args.max_file_bytes <= 0:
        print("error: --max-file-bytes must be a positive integer", file=sys.stderr)
        return 2

    # pqsift.toml [scan] defaults: CLI flags win, then the file, then built-ins.
    config_root = target if target.is_dir() else target.parent
    scan_config, config_warnings = load_scan_config(config_root)

    languages = None
    if args.languages:
        languages = [token.strip() for token in args.languages.split(",") if token.strip()]
    elif scan_config.languages:
        languages = scan_config.languages
    try:
        detectors = detectors_for(languages)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    exclude = tuple(args.exclude) if args.exclude else tuple(scan_config.exclude)
    max_bytes = (
        args.max_file_bytes
        if args.max_file_bytes is not None
        else scan_config.max_file_bytes
        if scan_config.max_file_bytes is not None
        else DEFAULT_MAX_FILE_BYTES
    )
    fail_on = args.fail_on or scan_config.fail_on

    cbom = scan(
        target,
        detectors,
        exclude=exclude,
        max_bytes=max_bytes,
        include_build_output=not args.skip_build_output,
    )
    cbom.stats.warnings.extend(config_warnings)
    if args.mandate:
        cbom.mandate = args.mandate

    drift = None
    if args.baseline:
        try:
            drift = diff_scan(Path(args.baseline), cbom)
        except CbomLoadError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    emitters = {
        "cbom": cbom_emitter.emit,
        "html": html_emitter.emit,
        "sarif": sarif_emitter.emit,
        "md": lambda scanned: markdown_emitter.emit(scanned, drift),
    }
    selected = list(emitters) if args.format == "all" else [args.format]
    for fmt in selected:
        out_file = out_dir / _OUTPUT_FILES[fmt]
        out_file.write_text(emitters[fmt](cbom), encoding="utf-8", newline="\n")
        if not args.quiet:
            print(f"wrote {out_file}")

    if not args.quiet:
        _print_summary(cbom)
    for warning in cbom.stats.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    exit_code = 0
    if args.policy:
        from pqsift.core.policy import POLICIES

        policy = POLICIES[args.policy]
        violations = policy.evaluate(cbom.sorted_findings())
        if violations:
            print(
                f"policy {policy.name}: {len(violations)} violation(s)",
                file=sys.stderr,
            )
            for violation in violations:
                print(f"  - {violation.message}", file=sys.stderr)
            print(f"  note: {policy.caveat}", file=sys.stderr)
            exit_code = 1
        elif not args.quiet:
            print(f"policy {policy.name}: no violations")
            print(f"  note: {policy.caveat}")

    if args.mandate:
        mandate, as_of = MANDATES[args.mandate], args.as_of or date.today()
        late = overdue(cbom.sorted_findings(), mandate, as_of)
        if late:
            print(
                f"mandate {mandate.name}: {len(late)} finding(s) past their date on {as_of}",
                file=sys.stderr,
            )
            exit_code = 1
        elif not args.quiet:
            print(f"mandate {mandate.name}: nothing past its date on {as_of}")

    if fail_on and drift is not None:
        fresh = drift.new_at_or_above(Priority(fail_on))
        if fresh:
            print(f"fail-on gate: {fresh} new finding(s) at or above {fail_on}", file=sys.stderr)
            exit_code = 1
    elif fail_on:
        threshold = Priority(fail_on).rank
        gated = sum(
            1
            for f in cbom.findings
            if f.accepted_reason is None and f.assessment.priority.rank <= threshold
        )
        if gated:
            print(
                f"fail-on gate: {gated} finding(s) at or above {fail_on}",
                file=sys.stderr,
            )
            exit_code = 1
    return exit_code


def _print_summary(cbom: CBOM) -> None:
    from pqsift.core.deadlines import key_establishment
    from pqsift.core.models import Priority
    from pqsift.core.severity import readiness_score

    counts = cbom.priority_counts()
    summary = "  ".join(
        f"{p.value}={counts[p]}"
        for p in (Priority.P0, Priority.P1, Priority.P2, Priority.P3, Priority.NONE)
    )
    print(
        f"scanned {cbom.stats.files_scanned} files "
        f"({cbom.stats.files_skipped} skipped): {len(cbom.findings)} findings"
    )
    print(f"priorities: {summary}")
    print(f"readiness score: {readiness_score(cbom.findings)}/100")
    kex = key_establishment(cbom)
    if kex.percent_ready is not None:
        print(
            f"post-quantum key establishment: {kex.percent_ready}% "
            f"({kex.vulnerable} quantum-vulnerable, {kex.hybrid} hybrid, "
            f"{kex.post_quantum} post-quantum)"
        )
    if cbom.stats.skipped_reasons:
        shown = cbom.stats.skipped_reasons[:10]
        print(f"skipped files ({len(cbom.stats.skipped_reasons)} total):", file=sys.stderr)
        for reason in shown:
            print(f"  - {reason}", file=sys.stderr)
        if len(cbom.stats.skipped_reasons) > len(shown):
            print("  - ...", file=sys.stderr)


def _print_rules() -> None:
    from pqsift.rules.algorithms import ALGORITHMS

    headers = ("Algorithm", "Family", "Quantum", "Classical", "PQC replacement")
    rows = [
        (
            name,
            info.family.value,
            info.quantum_status.value,
            info.classical_status.value,
            info.pqc_replacement or "-",
        )
        for name, info in sorted(ALGORITHMS.items())
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))


if __name__ == "__main__":
    sys.exit(main())
