"""pqsift command-line interface.

Contract:
    pqsift [scan] <path> [--format cbom|html|sarif|md|all] [--out DIR]
                        [--fail-on P0|P1|P2|P3] [--baseline CBOM]
                        [--policy cnsa2|cnsa1|fips140|pqc-kex]
                        [--mandate nist|us-federal|india-cii|india] [--as-of YYYY-MM-DD]
                        [--profile cert-in]
                        [--exclude GLOB]... [--skip-build-output]
                        [--languages py,java,...] [--require-complete]
                        [--cyclonedx 1.6|1.7] [--quiet] [--verbose]
    pqsift plan <path> [--mandate nist|us-federal|india-cii|india] [--format md|json] [--out FILE]
    pqsift diff <baseline.json> <current.json> [--fail-on-new P0|P1|P2|P3]
                        [--format text|json] [--out FILE]
    pqsift trend <cbom.json>...
    pqsift review <path> [--provider NAME] [--model NAME] [--base-url URL]
                        [--list-models] [--show] [--limit N] [--include-tests]
                        [--format md|json] [--out FILE]
    pqsift mcp [--root DIR]
    pqsift rules list
    pqsift version

Exit codes: 0 = success; 1 = a gate was met (--fail-on, --policy, --mandate,
--fail-on-new, --require-complete); 2 = usage error. A malformed input file never crashes a scan:
it is skipped with a warning in the scan summary. ``pqsift .`` is short for
``pqsift scan .``. Findings accepted in
pqsift.toml never trip a gate.
"""

from __future__ import annotations

import argparse
import difflib
import logging
import os
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING

from pqsift import __version__
from pqsift.core.models import CBOM, Priority
from pqsift.core.text import printable

if TYPE_CHECKING:
    from pqsift.core.diff import DiffResult

_MANDATES = ("nist", "us-federal", "india-cii", "india")
_FORMATS = ("cbom", "html", "sarif", "md", "all")
_OUTPUT_FILES = {
    "cbom": "cbom.json",
    "html": "report.html",
    "sarif": "findings.sarif",
    "md": "summary.md",
    "cert-in": "cert-in.md",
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
        choices=_MANDATES,
        help=(
            "migration schedule: reports quote its dates, and the scan exits 1 if a "
            "finding is past its date (reports quote 'nist' by default, without gating)"
        ),
    )
    scan_parser.add_argument(
        "--profile",
        choices=["cert-in"],
        help="also write cert-in.md: which of CERT-In's 30 minimum CBOM elements are filled, "
        "which are missing, and how to get them (writes cbom.json too)",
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
    scan_parser.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 1 if nothing could be analyzed or a file was not fully read",
    )
    scan_parser.add_argument(
        "--cyclonedx",
        choices=["1.6", "1.7"],
        default="1.6",
        help="CycloneDX version of cbom.json (default: 1.6)",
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
        "--mandate", choices=_MANDATES, default="nist", help="migration schedule"
    )
    plan_parser.add_argument("--format", choices=["md", "json"], default="md")
    plan_parser.add_argument("--out", metavar="FILE", help="write to FILE instead of stdout")

    trend_parser = sub.add_parser("trend", help="show progress across stored CBOM files")
    trend_parser.add_argument("cboms", nargs="+", metavar="cbom.json")

    mcp_parser = sub.add_parser("mcp", help="serve pqsift to AI assistants over MCP (stdio)")
    mcp_parser.add_argument(
        "--root", default=".", metavar="DIR", help="only this directory can be scanned"
    )

    review_parser = sub.add_parser(
        "review",
        help="ask a language model of your choice what each finding is used for (uses the network)",
        description="Sends short code excerpts around the most urgent findings to the provider you "
        "choose and prints its opinion. Keys are read from environment variables. This is the "
        "only command that uses the network.",
    )
    review_parser.add_argument("path", nargs="?", default=".", help="file or directory to scan")
    review_parser.add_argument(
        "--provider",
        metavar="NAME",
        help="openai, anthropic, gemini, openrouter, azure, ollama or custom "
        "(default: $PQSIFT_AI_PROVIDER, or the only one you have a key for)",
    )
    review_parser.add_argument(
        "--model", help="model name at that provider (default: $PQSIFT_AI_MODEL)"
    )
    review_parser.add_argument(
        "--base-url", metavar="URL", help="address of an OpenAI-compatible service"
    )
    review_parser.add_argument(
        "--list-models", action="store_true", help="list the models your key can use"
    )
    review_parser.add_argument(
        "--show", action="store_true", help="print what would be sent, and send nothing"
    )
    review_parser.add_argument(
        "--limit", type=int, default=20, metavar="N", help="findings to review (default: 20)"
    )
    review_parser.add_argument(
        "--include-tests", action="store_true", help="also review findings in tests"
    )
    review_parser.add_argument("--format", choices=["md", "json"], default="md")
    review_parser.add_argument("--out", metavar="FILE", help="write to FILE instead of stdout")

    rules_parser = sub.add_parser("rules", help="knowledge-base commands")
    rules_sub = rules_parser.add_subparsers(dest="rules_command")
    rules_sub.add_parser("list", help="print the algorithm knowledge base as a table")

    sub.add_parser("version", help="print the pqsift version")
    return parser


_COMMANDS = frozenset({"scan", "diff", "plan", "trend", "mcp", "review", "rules", "version"})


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
    argv = _with_default_command(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in _COMMANDS and not argv[0].startswith("-"):
        close = difflib.get_close_matches(argv[0], sorted(_COMMANDS), n=1)
        hint = f"did you mean '{close[0]}'?" if close else "see 'pqsift --help'"
        print(
            f"error: '{printable(argv[0])}' is neither a command nor an existing path: {hint}",
            file=sys.stderr,
        )
        return 2
    args = parser.parse_args(argv)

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
    if args.command == "review":
        return _run_review(args)
    if args.command == "trend":
        return _run_trend(args)
    if args.command == "mcp":
        from pqsift.mcp import run

        run(Path(args.root))
        return 0
    parser.print_help()
    return 0


def _scan_with_config(target: Path) -> CBOM:
    """Scan with the settings in pqsift.toml, for commands without scan options."""
    from pqsift.core.config import load_scan_config
    from pqsift.core.engine import DEFAULT_MAX_FILE_BYTES, scan
    from pqsift.detectors.registry import detectors_for

    config, warnings = load_scan_config(target if target.is_dir() else target.parent)
    cbom = scan(
        target,
        detectors_for(config.languages),
        exclude=tuple(config.exclude),
        max_bytes=config.max_file_bytes or DEFAULT_MAX_FILE_BYTES,
    )
    for warning in [*cbom.stats.warnings, *warnings, *cbom.stats.partly_read]:
        print(f"warning: {printable(warning)}", file=sys.stderr)
    if cbom.coverage == "none":
        print(f"warning: {cbom.verdict}", file=sys.stderr)
    return cbom


def _run_plan(args: argparse.Namespace) -> int:
    from pqsift.core.plan import render_json, render_markdown

    target = Path(args.path)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2
    cbom = _scan_with_config(target)
    cbom.mandate = args.mandate
    _write_or_print(render_json(cbom) if args.format == "json" else render_markdown(cbom), args.out)
    return 0


def _run_review(args: argparse.Namespace) -> int:
    from pqsift.ai import provider as ai
    from pqsift.ai import review
    from pqsift.core.text import in_tests

    target = Path(args.path)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2
    try:
        if args.show:
            service, model = None, ""
        else:
            service = ai.choose(args.provider, args.base_url, os.environ)
            if args.list_models:
                print("\n".join(printable(m) for m in ai.models(service)))
                return 0
            model = args.model or os.environ.get("PQSIFT_AI_MODEL", "")
            if not model:
                raise ai.AiError("choose a model with --model; --list-models shows yours")
        cbom = _scan_with_config(target)
        items = review.select(
            cbom, target, max(args.limit, 0),
            lambda f: not args.include_tests and in_tests(f.asset.file_path),
        )  # fmt: skip
        questions = review.questions(items)
        if service is None:
            print("\n".join(["# instructions", review.INSTRUCTIONS, "", "# questions", *questions]))
            return 0
        if not items:
            print("nothing to review: no urgent findings with source code")
            return 0
        size = sum(len(q.encode()) for q in questions)
        print(
            f"sending {len(items)} code excerpts ({size // 1000 + 1} KB, {len(questions)} requests) "
            f"to {printable(service.host)}, model {printable(model)}",
            file=sys.stderr,
        )
        answers: dict[int, review.Answer] = {}
        for number, question in enumerate(questions, 1):
            reply = ai.ask(service, model, review.INSTRUCTIONS, question)
            answers |= review.read_answers(reply, {i.number for i in items})
            print(f"  {number}/{len(questions)} answered", file=sys.stderr)
    except ai.AiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    render = review.render_json if args.format == "json" else review.render_markdown
    _write_or_print(render(items, answers, model), args.out)
    return 0 if answers else 2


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
    if path.is_symlink():
        raise SystemExit(f"error: {path} is a symbolic link; remove it or choose another --out")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {path}")


def _planted_link(target: Path, out_dir: Path, names: list[str]) -> Path | None:
    """A link in the way of the report.

    A project can contain ``pqsift-report`` or a file in it as a link to somewhere
    else, so that scanning it would overwrite a file outside of it.
    """
    for name in names:
        if (out_dir / name).is_symlink():
            return out_dir / name
    root = Path(os.path.abspath(target))
    folder = Path(os.path.abspath(out_dir))
    while folder != root and root in folder.parents:
        if folder.is_symlink():
            return folder
        folder = folder.parent
    return None


def _run_diff(args: argparse.Namespace) -> int:
    from pqsift.core.diff import CbomLoadError, diff, render_json, render_text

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
            _print_new(result, Priority(args.fail_on_new))
            return 1
    return 0


def _run_scan(args: argparse.Namespace) -> int:
    from pqsift.core import certin
    from pqsift.core.config import load_key_records, load_scan_config
    from pqsift.core.deadlines import MANDATES, overdue
    from pqsift.core.diff import CbomLoadError, diff_scan
    from pqsift.core.engine import DEFAULT_MAX_FILE_BYTES, scan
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
    cbom.key_records, key_warnings = load_key_records(config_root)
    cbom.stats.warnings.extend([*config_warnings, *key_warnings])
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
    emitters = {
        "cbom": lambda scanned: cbom_emitter.emit(scanned, args.cyclonedx),
        "html": html_emitter.emit,
        "sarif": sarif_emitter.emit,
        "md": lambda scanned: markdown_emitter.emit(scanned, drift),
    }
    selected = list(emitters) if args.format == "all" else [args.format]
    if args.profile:
        emitters[args.profile] = certin.render_markdown
        selected += [f for f in ("cbom", args.profile) if f not in selected]
    linked = _planted_link(target, out_dir, [_OUTPUT_FILES[fmt] for fmt in selected])
    if linked is not None:
        print(
            f"error: {printable(linked)} is a symbolic link, and the report would be written to "
            "where it points. Remove it or choose another --out.",
            file=sys.stderr,
        )
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in selected:
        out_file = out_dir / _OUTPUT_FILES[fmt]
        out_file.write_text(emitters[fmt](cbom), encoding="utf-8", newline="\n")
        if not args.quiet:
            print(f"wrote {out_file}")

    if not args.quiet:
        _print_summary(cbom)
        if args.profile:
            print(certin.summary(cbom))
    for warning in cbom.stats.warnings:
        print(f"warning: {printable(warning)}", file=sys.stderr)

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
                print(f"  - {printable(violation.message)}", file=sys.stderr)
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
            _print_new(drift, Priority(fail_on))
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
    if (args.require_complete or scan_config.require_complete) and cbom.coverage != "complete":
        print(f"coverage gate: the scan is '{cbom.coverage}', not complete", file=sys.stderr)
        exit_code = 1
    return exit_code


def _print_new(drift: DiffResult, threshold: Priority) -> None:
    """Name what tripped a gate, so that nobody has to open a report to see it."""
    new = drift.worst(threshold)
    for (algorithm, location, priority), count in new[:10]:
        times = f" ({count} times)" if count > 1 else ""
        print(printable(f"  + {priority} {algorithm} in {location}{times}"), file=sys.stderr)
    if len(new) > 10:
        print(f"  ... and {len(new) - 10} more", file=sys.stderr)


def _print_first_steps(cbom: CBOM) -> None:
    """The five most urgent algorithms, each on one line."""
    from pqsift.core.text import in_tests
    from pqsift.rules.guidance import replacement_for, subject_of

    answers: dict[tuple[int, str], Counter[str]] = {}
    tests: Counter[tuple[int, str]] = Counter()
    for f in cbom.sorted_findings():
        if f.accepted_reason is None and f.assessment.priority != Priority.NONE:
            name = "TLS suites" if f.asset.algorithm.startswith("TLS_") else subject_of(f)
            key = (f.assessment.priority.rank, name)
            answer = re.sub(r" \([^)]*\)", "", replacement_for(f) or "-")
            answers.setdefault(key, Counter())[answer] += 1
            tests[key] += in_tests(f.asset.file_path)
    ranked = sorted(
        answers,
        key=lambda key: (
            key[0],
            "password" not in key[1],
            tests[key] - answers[key].total(),
            key[1],
        ),
    )[:5]
    if not ranked:
        return
    print("what to change first:")
    width = max(len(name) for _, name in ranked)
    for rank, name in ranked:
        count = answers[rank, name].total()
        answer = answers[rank, name].most_common(1)[0][0]
        where = f"{count} place{'s' if count != 1 else ''}"
        note = f"  ({tests[rank, name]} in tests)" if tests[rank, name] else ""
        print(f"  P{rank}  {name:<{width}}  {where:>11}  ->  {answer}{note}")


def _print_summary(cbom: CBOM) -> None:
    from pqsift.core.deadlines import key_establishment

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
    print(f"readiness score: {cbom.verdict}")
    kex = key_establishment(cbom)
    if kex.percent_ready is not None:
        print(
            f"post-quantum key establishment: {kex.percent_ready}% "
            f"({kex.vulnerable} quantum-vulnerable, {kex.hybrid} hybrid, "
            f"{kex.post_quantum} post-quantum)"
        )
    _print_first_steps(cbom)
    missed = [*cbom.stats.partly_read, *cbom.stats.skipped_reasons]
    if missed:
        shown = missed[:10]
        print(f"not fully read ({len(missed)}):", file=sys.stderr)
        for reason in shown:
            print(f"  - {printable(reason)}", file=sys.stderr)
        if len(missed) > len(shown):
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
