"""Markdown summary for pull-request comments and CI job summaries.

Short by design: the numbers, what is new against a baseline, and the most
urgent findings. Text from scanned files is placed in code spans with the
characters that could break out of them removed, so a hostile repository
cannot inject markup or mentions into a comment.
"""

from __future__ import annotations

from pqsift.core.deadlines import MANDATES, due_text, key_establishment
from pqsift.core.diff import DiffResult
from pqsift.core.models import CBOM, Priority
from pqsift.core.text import printable
from pqsift.rules.guidance import replacement_for, subject_of

#: lets a bot find and update its own earlier comment
MARKER = "<!-- pqsift-summary -->"
_MAX_ROWS = 20


def _code(text: str) -> str:
    cleaned = printable(" ".join(str(text).split())).replace("`", "'").replace("|", "/")
    return f"`{cleaned}`"


def emit(cbom: CBOM, drift: DiffResult | None = None) -> str:
    """Render the summary. Deterministic for the same findings."""
    counts = cbom.priority_counts()
    kex = key_establishment(cbom)
    mandate = MANDATES[cbom.mandate]
    lines = [MARKER, "## pqsift: cryptography summary", ""]

    score = f"**Readiness score: {cbom.verdict}**"
    if drift is not None and drift.baseline_score is not None:
        score += f" (baseline {drift.baseline_score})"
    lines += [score, ""]
    if kex.percent_ready is not None:
        lines += [
            f"Post-quantum key establishment: **{kex.percent_ready}%** "
            f"({kex.vulnerable} quantum-vulnerable, {kex.hybrid} hybrid, "
            f"{kex.post_quantum} post-quantum)",
            "",
        ]
    lines += [
        "| P0 act now | P1 before quantum | P2 plan | P3 monitor | OK / inventory |",
        "|---:|---:|---:|---:|---:|",
        "| "
        + " | ".join(
            str(counts[p])
            for p in (Priority.P0, Priority.P1, Priority.P2, Priority.P3, Priority.NONE)
        )
        + " |",
        "",
    ]

    if drift is not None:
        if drift.new:
            lines += ["### New in this change", "", "| Priority | Algorithm | File | Count |"]
            lines.append("|---|---|---|---:|")
            for (algorithm, location, priority), count in drift.new[:_MAX_ROWS]:
                lines.append(f"| {priority} | {_code(algorithm)} | {_code(location)} | {count} |")
            if len(drift.new) > _MAX_ROWS:
                lines.append(f"\n{len(drift.new) - _MAX_ROWS} more not shown.")
        else:
            lines.append("No new cryptographic findings in this change.")
        lines += ["", f"Resolved: {sum(count for _, count in drift.resolved)}", ""]

    urgent = [
        f
        for f in cbom.sorted_findings()
        if f.accepted_reason is None and f.assessment.priority in (Priority.P0, Priority.P1)
    ]
    if urgent and drift is None:
        lines += ["### Most urgent", "", "| Priority | Algorithm | Where | Deadline | Move to |"]
        lines.append("|---|---|---|---|---|")
        for f in urgent[:_MAX_ROWS]:
            where = _code(f"{f.asset.file_path}:{f.asset.line_number}")
            lines.append(
                f"| {f.assessment.priority.value} | {_code(subject_of(f))} | {where} "
                f"| {due_text(f, mandate) or '-'} | {replacement_for(f) or '-'} |"
            )
        if len(urgent) > _MAX_ROWS:
            lines.append(f"\n{len(urgent) - _MAX_ROWS} more in the full report.")
        lines.append("")
    missed = [*cbom.stats.skipped_reasons, *cbom.stats.partly_read]
    if missed:
        lines += [f"<details><summary>Not fully read ({len(missed)})</summary>", ""]
        lines += [f"- {_code(reason)}" for reason in missed[:_MAX_ROWS]]
        if len(missed) > _MAX_ROWS:
            lines.append(f"- {len(missed) - _MAX_ROWS} more")
        lines += ["", "</details>", ""]
    lines.append(f"Deadlines: {mandate.name} ({mandate.basis}).")
    return "\n".join(lines) + "\n"
