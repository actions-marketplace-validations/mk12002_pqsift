"""Migration plan: findings turned into an ordered list of work.

Steps are ordered by deadline and urgency; inside a step, work is grouped by
what must change (algorithm and target), because one decision usually fixes
many call sites.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field

from pqsift.core.deadlines import MANDATES, due_text, key_establishment
from pqsift.core.models import CBOM, Finding
from pqsift.core.text import in_tests, printable
from pqsift.rules.guidance import STEPS, example_for, replacement_for, step_for, subject_of


@dataclass
class WorkItem:
    """One change to make, and everywhere it applies."""

    algorithm: str
    target: str
    due: str | None
    locations: list[str] = field(default_factory=list)


@dataclass
class Step:
    """One stage of the migration."""

    key: str
    title: str
    why: str
    items: list[WorkItem]
    examples: dict[str, str]

    @property
    def count(self) -> int:
        return sum(len(item.locations) for item in self.items)


def _items(findings: Iterable[Finding], mandate_key: str) -> list[WorkItem]:
    """What ships comes first: in each item, and in the order of the items."""
    findings = sorted(findings, key=lambda f: in_tests(f.asset.file_path))
    shipped: dict[int, int] = {}
    groups: dict[tuple[str, str], WorkItem] = {}
    for f in findings:
        target = replacement_for(f) or "a current alternative"
        item = groups.setdefault(
            (subject_of(f), target),
            WorkItem(subject_of(f), target, due_text(f, MANDATES[mandate_key])),
        )
        item.locations.append(f"{f.asset.file_path}:{f.asset.line_number}")
        shipped[id(item)] = shipped.get(id(item), 0) + (not in_tests(f.asset.file_path))
    return sorted(groups.values(), key=lambda i: (-shipped[id(i)], -len(i.locations), i.algorithm))


def build_plan(cbom: CBOM) -> list[Step]:
    """Ordered migration steps for every finding that is not accepted."""
    by_step: dict[str, list[Finding]] = {key: [] for key in STEPS}
    for finding in cbom.sorted_findings():
        step = step_for(finding)
        if step and finding.accepted_reason is None:
            by_step[step].append(finding)
    plan = []
    for key, (title, why) in STEPS.items():
        findings = by_step[key]
        if not findings:
            continue
        examples: dict[str, str] = {}
        for detector in sorted({f.asset.detector for f in findings}):
            example = example_for(key, detector)
            if example and example not in examples.values():
                examples[detector] = example
        plan.append(Step(key, title, why, _items(findings, cbom.mandate), examples))
    return plan


def render_markdown(cbom: CBOM, max_locations: int = 10) -> str:
    """The plan as a Markdown document."""
    mandate = MANDATES[cbom.mandate]
    kex = key_establishment(cbom)
    lines = [
        "# Cryptographic migration plan",
        "",
        f"Schedule: {mandate.name} ({mandate.basis}).",
    ]
    if kex.percent_ready is not None:
        lines.append(f"Post-quantum key establishment today: {kex.percent_ready}%.")
    plan = build_plan(cbom)
    if not plan:
        lines += ["", "Nothing to migrate in the code pqsift could analyze."]
    for number, step in enumerate(plan, start=1):
        lines += ["", f"## {number}. {step.title} ({step.count})", "", step.why, ""]
        for item in step.items:
            due = f", due {item.due}" if item.due else ""
            lines.append(f"- **{item.algorithm}** to {item.target}{due}")
            lines += [
                f"    - `{printable(where).replace('`', chr(39))}`"
                for where in item.locations[:max_locations]
            ]
            if len(item.locations) > max_locations:
                lines.append(f"    - and {len(item.locations) - max_locations} more")
        for detector, example in step.examples.items():
            lines += ["", f"Example ({detector}):", "", "```", example, "```"]
    return "\n".join(lines) + "\n"


def render_json(cbom: CBOM) -> str:
    """The plan as JSON, with every location."""
    document = {
        "mandate": MANDATES[cbom.mandate].name,
        "steps": [
            {
                "id": step.key,
                "title": step.title,
                "findings": step.count,
                "items": [
                    {
                        "algorithm": item.algorithm,
                        "target": item.target,
                        "deadline": item.due,
                        "locations": item.locations,
                    }
                    for item in step.items
                ],
                "examples": step.examples,
            }
            for step in build_plan(cbom)
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
