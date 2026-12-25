"""Self-contained HTML report emitter.

One file, inline CSS, zero external requests (no CDN, no fonts, no images).
Designed to be read by a CISO first and an engineer second: executive
summary up top, detail below. Renders in light and dark (token-based
palette switched by ``prefers-color-scheme``). Honesty rules enforced here:

- every number on the page derives from the findings list — nothing else;
- the readiness-score formula is printed next to the score;
- low-confidence findings are visibly badged;
- accepted risks stay on the page with their reasons — an inventory that
  hides things is not an inventory;
- the methodology/limitations footer states what static analysis cannot see.
"""

from __future__ import annotations

import hashlib
import html
from collections import Counter
from typing import NamedTuple

from pqsift.core.deadlines import MANDATES, Mandate, due_text, key_establishment
from pqsift.core.models import CBOM, Confidence, Finding, Priority
from pqsift.core.text import in_tests, printable
from pqsift.rules.guidance import replacement_for, subject_of

_PRIORITY_LABELS = {
    Priority.P0: "P0 · act now",
    Priority.P1: "P1 · migrate before quantum",
    Priority.P2: "P2 · plan migration",
    Priority.P3: "P3 · monitor",
    Priority.NONE: "Compliant / informational",
}

_PRIORITY_CLASS = {
    Priority.P0: "p0",
    Priority.P1: "p1",
    Priority.P2: "p2",
    Priority.P3: "p3",
    Priority.NONE: "ok",
}

#: with this many findings or fewer, the report shows everything at once
_OPEN_UP_TO = 60
_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f4f5f7; --surface: #ffffff; --surface-2: #eceef2;
  --text: #1b1d22; --muted: #5b5e66; --border: #dcdee4; --line: #ebedf1;
  --accent: #24425f; --link: #1d4f8b;
  --p0: #b3261e; --p1: #b35c00; --p2: #8a6d00; --p3: #4a6fa5; --ok: #24704a;
  --badge-text: #ffffff; --snippet-bg: #f0f1f4;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #16181d; --surface: #1f2229; --surface-2: #262a33;
    --text: #e6e7ea; --muted: #9a9da6; --border: #33373f; --line: #2b2f37;
    --accent: #8fb4d9; --link: #7fb0e8;
    --p0: #e5675f; --p1: #e09b4a; --p2: #cbb04a; --p3: #7d9fc9; --ok: #5bab7f;
    --badge-text: #16181d; --snippet-bg: #14161b;
  }
}
* { box-sizing: border-box; }
body { font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       margin: 0; background: var(--bg); color: var(--text); line-height: 1.55; }
.wrap { max-width: 1080px; margin: 0 auto; padding: 32px 24px 64px; }
header { border-bottom: 3px solid var(--accent); padding-bottom: 16px; margin-bottom: 28px; }
header h1 { margin: 0 0 4px; font-size: 27px; letter-spacing: 0.3px; text-wrap: balance; }
header .meta { color: var(--muted); font-size: 14px; }
h2 { font-size: 20px; margin: 40px 0 12px; border-bottom: 1px solid var(--border);
     padding-bottom: 6px; }
h3 { font-size: 16px; margin: 26px 0 8px; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0; }
.card { flex: 1 1 140px; background: var(--surface); border: 1px solid var(--border);
        border-radius: 8px; padding: 14px 16px; }
.card .num { font-size: 30px; font-weight: 700; font-variant-numeric: tabular-nums; }
.card .lbl { font-size: 12.5px; color: var(--muted); }
.score { display: flex; gap: 24px; align-items: center; background: var(--surface);
         border: 1px solid var(--border); border-radius: 8px; padding: 20px; }
.score .value { font-size: 56px; font-weight: 800; font-variant-numeric: tabular-nums; }
.score .explain { font-size: 13.5px; color: var(--muted); max-width: 640px; }
.headline { margin: 16px 0; padding: 14px 16px; background: var(--surface);
            border-left: 4px solid var(--p0); border-radius: 4px; font-size: 15px; }
.headline.ok { border-left-color: var(--ok); }
table { width: 100%; border-collapse: collapse; background: var(--surface);
        font-size: 13.5px; }
.tablewrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
th { text-align: left; padding: 9px 12px; background: var(--surface-2); font-size: 12px;
     text-transform: uppercase; letter-spacing: 0.4px; color: var(--muted); }
td { padding: 9px 12px; border-top: 1px solid var(--line); vertical-align: top; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 10px;
         color: var(--badge-text); font-size: 11.5px; font-weight: 700;
         white-space: nowrap; }
td.date { white-space: nowrap; }
.badge.p0 { background: var(--p0); } .badge.p1 { background: var(--p1); }
.badge.p2 { background: var(--p2); } .badge.p3 { background: var(--p3); }
.badge.ok { background: var(--ok); }
.num.p0 { color: var(--p0); } .num.p1 { color: var(--p1); }
.num.p2 { color: var(--p2); } .num.p3 { color: var(--p3); } .num.ok { color: var(--ok); }
.conf-low { background: color-mix(in srgb, var(--p1) 14%, var(--surface));
            color: var(--p1); border: 1px solid var(--p1); padding: 1px 7px;
            border-radius: 10px; font-size: 11px; white-space: nowrap; }
.conf-medium, .conf-high { color: var(--muted); font-size: 12px; }
code, .snippet { font-family: ui-monospace, Consolas, "Courier New", monospace;
                 font-size: 12.5px; }
.snippet { display: block; background: var(--snippet-bg); border-radius: 4px;
           padding: 6px 9px; margin-top: 6px; overflow-x: auto; white-space: pre;
           color: var(--muted); }
.finding { background: var(--surface); border: 1px solid var(--border);
           border-radius: 8px; padding: 14px 16px; margin: 10px 0; }
.finding .title { font-weight: 700; }
details.finding { padding: 0 16px; }
details.finding[open] { padding-bottom: 12px; }
summary { cursor: pointer; padding: 12px 0; }
summary:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
summary .where { float: right; }
.place { border-top: 1px solid var(--line); margin-top: 10px; padding-top: 10px;
         overflow-wrap: anywhere; font-size: 13.5px; }
.place .note { color: var(--muted); font-size: 13px; margin-top: 3px; }
.test { border: 1px solid var(--border); color: var(--muted); border-radius: 10px;
        padding: 0 7px; font-size: 11px; }
td code { overflow-wrap: anywhere; }
a { color: var(--link); }
.finding .where { color: var(--muted); font-size: 13px; }
.finding .just { margin: 6px 0 0; font-size: 13.5px; }
.finding .fix { margin: 6px 0 0; font-size: 13.5px; color: var(--link); }
.finding.accepted { border-style: dashed; opacity: 0.9; }
.accept-tag { display: inline-block; border: 1px solid var(--ok); color: var(--ok);
              border-radius: 10px; padding: 1px 8px; font-size: 11.5px;
              font-weight: 700; white-space: nowrap; }
.meter { height: 10px; border-radius: 5px; background: var(--surface-2); overflow: hidden;
         border: 1px solid var(--border); margin: 8px 0 16px; }
.meter span { display: block; height: 100%; background: var(--ok); }
footer { margin-top: 48px; font-size: 13px; color: var(--muted);
         border-top: 1px solid var(--border); padding-top: 16px; }
footer ul { padding-left: 18px; }
.score .value { flex: none; }
.tablewrap:focus-visible, a:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
@media (max-width: 600px) {
  .wrap { padding: 20px 14px 40px; }
  .score { flex-direction: column; align-items: flex-start; }
}
@media print {
  :root { --bg: #ffffff; --surface: #ffffff; --surface-2: #f2f2f2; --text: #000000; --muted: #444444;
    --border: #bbbbbb; --line: #cccccc; --accent: #24425f; --link: #1d4f8b; --p0: #b3261e;
    --p1: #8f4a00; --p2: #6b5500; --p3: #3b5a87; --ok: #1f6340; --badge-text: #ffffff;
    --snippet-bg: #f4f4f4; }
  body { font-size: 11pt; } .wrap { max-width: none; padding: 0; } .tablewrap { overflow: visible; }
  .badge, .meter span { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
  .place, .card, tr { break-inside: avoid; } h2, summary { break-after: avoid; }
  .snippet { white-space: pre-wrap; }
}
@media (prefers-reduced-motion: no-preference) {
  .card, .finding { transition: border-color 120ms ease; }
}
"""


def _e(text: str) -> str:
    return html.escape(printable(text), quote=True)


def _badge(priority: Priority) -> str:
    label = priority.value if priority != Priority.NONE else "ok"
    return f'<span class="badge {_PRIORITY_CLASS[priority]}">{_e(label)}</span>'


def _confidence(finding: Finding) -> str:
    c = finding.asset.confidence
    if c == Confidence.LOW:
        return '<span class="conf-low">low confidence</span>'
    return f'<span class="conf-{c.value}">{_e(c.value)}</span>'


def _location(finding: Finding) -> str:
    return f"{finding.asset.file_path}:{finding.asset.line_number}"


def _algorithm_label(finding: Finding) -> str:
    asset = finding.asset
    label = asset.algorithm
    if asset.parameter_set and asset.parameter_set.startswith(asset.algorithm):
        label = asset.parameter_set
    elif asset.parameter_set:
        label += f" [{asset.parameter_set}]"
    if asset.mode:
        label += f" / {asset.mode}"
    if asset.key_size and str(asset.key_size) not in asset.algorithm:
        label += f" ({asset.key_size}-bit)"
    if asset.curve:
        label += f" ({asset.curve})"
    return label


def emit(cbom: CBOM) -> str:
    """Render the complete self-contained HTML report."""
    findings = cbom.sorted_findings()
    counts = cbom.priority_counts()
    accepted = [f for f in findings if f.accepted_reason is not None]
    active = [f for f in findings if f.accepted_reason is None]
    hndl_count = sum(1 for f in active if f.assessment.hndl_relevant)
    low_conf = sum(1 for f in findings if f.asset.confidence == Confidence.LOW)
    actionable = [f for f in active if f.assessment.priority != Priority.NONE]

    mandate = MANDATES[cbom.mandate]

    parts: list[str] = []
    parts.append(
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        # the report has no script; a browser is told never to run or load one
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>pqsift report — {_e(cbom.target)}</title>"
        f'<style>{_CSS}</style></head><body><div class="wrap">'
    )

    # -- header ---------------------------------------------------------------
    parts.append(
        "<header><h1>pqsift — Cryptographic Bill of Materials</h1>"
        f'<div class="meta">Target: <code>{_e(cbom.target)}</code> · '
        f"Generated: {_e(cbom.generated_at)} · pqsift v{_e(cbom.tool_version)} · "
        f"{cbom.stats.files_scanned} files scanned"
        + (f", {cbom.stats.files_skipped} skipped" if cbom.stats.files_skipped else "")
        + "</div></header><main>"
    )

    # -- executive summary -------------------------------------------------------
    parts.append("<h2>Executive summary</h2>")
    shown = '<span style="font-size:24px">Not analyzed</span>'
    if cbom.readiness is not None:
        shown = f'{cbom.readiness}<span style="font-size:22px">/100{cbom.urgent}</span>'
    parts.append(_coverage_section(cbom))
    parts.append(
        f'<div class="score"><div class="value">{shown}</div>'
        '<div class="explain"><strong>Post-quantum readiness score.</strong> '
        "Computed as a ceiling × (1 − severity-weighted share of findings), weights "
        "P0=1.0, P1=0.6, P2=0.3, P3=0.1, compliant=0. The ceiling is 49 while "
        "a P0 finding is open, 74 for P1, 89 for P2, 99 for P3, else 100. Findings accepted in "
        "pqsift.toml are excluded. It measures the composition of the "
        "cryptography pqsift could see — it is not a probability of "
        "compromise, and it cannot account for code static analysis cannot see."
        "</div></div>"
    )
    parts.append('<div class="cards">')
    for priority in (Priority.P0, Priority.P1, Priority.P2, Priority.P3, Priority.NONE):
        parts.append(
            f'<div class="card"><div class="num {_PRIORITY_CLASS[priority]}">'
            f'{counts[priority]}</div><div class="lbl">{_e(_PRIORITY_LABELS[priority])}</div></div>'
        )
    parts.append("</div>")

    if cbom.coverage == "none":
        pass  # no claim about what was not looked at
    elif hndl_count:
        parts.append(
            f'<div class="headline">{hndl_count} quantum-vulnerable key-establishment or '
            "asymmetric-encryption usage(s) create <strong>harvest-now-decrypt-later</strong> "
            "exposure: traffic captured today can be decrypted once a cryptographically "
            "relevant quantum computer exists. These are the P0 migration targets "
            "(ML-KEM, NIST FIPS 203).</div>"
        )
    else:
        parts.append(
            '<div class="headline ok">No harvest-now-decrypt-later exposure detected '
            "in the code pqsift could analyze.</div>"
        )
    tests = sum(in_tests(f.asset.file_path) for f in actionable)
    if tests:
        parts.append(
            f"<p>{tests} of the {len(actionable)} findings to act on are in tests and their "
            "data. They are marked <em>test</em> below; leave them out with "
            "<code>--exclude</code> if you only want what ships.</p>"
        )
    if low_conf:
        parts.append(
            f"<p><em>{low_conf} finding(s) are marked <strong>low confidence</strong> "
            "(token-level matches). Verify them manually before acting.</em></p>"
        )
    if accepted:
        parts.append(
            f"<p><em>{len(accepted)} finding(s) are <strong>accepted risks</strong> "
            "(pqsift.toml) — visible below with their reasons, excluded from the "
            "score and the CI gate.</em></p>"
        )

    parts.append(_deadline_section(cbom, active))

    # -- what to change, one row per algorithm ------------------------------------
    groups = _groups(active)
    parts.append("<h2>What to change</h2>")
    if actionable:
        parts.append(_overview([g for g in groups if g.priority != Priority.NONE], mandate))
        parts.append(_busiest_files(actionable))
    else:
        parts.append(
            "<p>Nothing was analyzed.</p>"
            if cbom.coverage == "none"
            else "<p>No actionable findings — everything detected is quantum-resistant "
            "and classically secure.</p>"
        )

    # -- per-detector breakdown ---------------------------------------------------
    parts.append("<h2>Breakdown by detector</h2>")
    by_detector: dict[str, list[Finding]] = {}
    for finding in findings:
        by_detector.setdefault(finding.asset.detector, []).append(finding)
    parts.append(
        '<div class="tablewrap" tabindex="0" role="region" aria-label="Findings by detector"><table><thead><tr><th scope="col">Detector</th><th scope="col">Assets</th>'
        '<th scope="col">Worst priority</th></tr></thead><tbody>'
    )
    for detector in sorted(by_detector):
        group = by_detector[detector]
        worst = min(group, key=lambda f: f.assessment.priority.rank).assessment.priority
        parts.append(
            f"<tr><td>{_e(detector)}</td><td>{len(group)}</td><td>{_badge(worst)}</td></tr>"
        )
    parts.append("</tbody></table></div>")

    # -- full findings ---------------------------------------------------------------
    parts.append("<h2>All findings</h2>")
    if groups:
        parts.append("<p>Grouped by algorithm. Select a line to see every place it is used.</p>")
    everything_fits = len(findings) <= _OPEN_UP_TO
    for same in groups:
        parts.append(_group_details(same, mandate, open_=everything_fits))

    if accepted:
        parts.append(f"<h2>Accepted risks ({len(accepted)})</h2>")
        parts.append(
            "<p>These findings matched an acceptance in <code>pqsift.toml</code>. "
            "They remain part of the inventory; the acceptance reason is the audit "
            "trail.</p>"
        )
        for finding in accepted:
            parts.append(_finding_card(finding))

    # -- methodology & limitations ------------------------------------------------------
    parts.append(
        "</main><footer><p>Made with pqsift, created by Mohit Kumar.</p>"
        "<strong>Methodology &amp; limitations.</strong>"
        "<ul>"
        "<li>Every finding traces to a concrete matched pattern at a real file and line; "
        "pqsift reports nothing it did not match.</li>"
        "<li>Priorities: crypto that is unsafe today (MD5, SHA-1, DES, RC4, ECB usage, RSA "
        "below 2048 bits) is P0 regardless of quantum risk; Shor-broken key establishment and "
        "asymmetric encryption is P0 via harvest-now-decrypt-later; Shor-broken signatures are "
        "P1; deprecated primitives, unauthenticated CBC and weak hashes inside HMAC or a KDF "
        "are P2; weak hashes the code declares non-security are P3.</li>"
        "<li>AES-128 and SHA-256 are treated as acceptable, following NIST's post-quantum "
        "guidance. The CNSA 2.0 policy applies its stricter sizes.</li>"
        "<li>Deadlines come from NIST IR 8547 and bind US federal systems; for others they are "
        "a planning reference.</li>"
        "<li>The HNDL rule is a heuristic about families of usage; it cannot see what data "
        "a given call actually protects.</li>"
        "<li>Static analysis cannot see algorithms or key sizes chosen at runtime, what a "
        "library negotiates by default, or whether code is ever reached. Detectors other than "
        "Python and Go match patterns rather than parse, so confidence is marked per "
        "finding.</li>"
        "<li>A CBOM is an inventory, not a proof of correct usage. Correctly-chosen "
        "algorithms can still be used unsafely in ways this tool does not evaluate.</li>"
        "<li>Private-key material is reported by location and type only; key bytes are "
        "never read into this report.</li>"
        "</ul></footer>"
    )

    parts.append("</div></body></html>")
    return "".join(parts) + "\n"


def _coverage_section(cbom: CBOM) -> str:
    """What the numbers below do not cover."""
    if cbom.coverage == "none":
        return (
            '<div class="headline"><strong>Nothing was analyzed.</strong> No source, configuration '
            "or program that pqsift reads was found, so this result says nothing about the "
            "project.</div>"
        )
    missed = [*cbom.stats.skipped_reasons, *cbom.stats.partly_read]
    if not missed:
        return ""
    items = "".join(f"<li><code>{_e(reason)}</code></li>" for reason in missed)
    return (
        f'<details class="finding"><summary><strong>Partial result:</strong> {len(missed)} '
        f"file(s) not fully read</summary><ul>{items}</ul></details>"
    )


def _deadline_section(cbom: CBOM, active: list[Finding]) -> str:
    """Key-establishment progress and how many findings fall due when."""
    mandate = MANDATES[cbom.mandate]
    kex = key_establishment(cbom)
    parts = ["<h2>Migration deadlines</h2>"]
    if kex.percent_ready is None:
        parts.append("<p>No key establishment was found in the code pqsift could analyze.</p>")
    else:
        parts.append(
            f"<p><strong>Post-quantum key establishment: {kex.percent_ready}%.</strong> "
            f"{kex.hybrid + kex.post_quantum} of {kex.total} uses are post-quantum "
            f"({kex.hybrid} hybrid, {kex.post_quantum} ML-KEM or similar); "
            f"{kex.vulnerable} still rely on RSA, DH or elliptic curves.</p>"
            f'<div class="meter" role="img" aria-label="{kex.percent_ready} percent ready">'
            f'<span style="width:{kex.percent_ready}%"></span></div>'
        )
    due = Counter(due_text(f, mandate) for f in active)
    due.pop(None, None)
    if due:
        parts.append(
            f"<p>Schedule: {_e(mandate.name)} ({_e(mandate.basis)}).</p>"
            '<div class="tablewrap" tabindex="0" role="region" aria-label="Migration deadlines"><table><thead><tr><th scope="col">Last acceptable day</th>'
            '<th scope="col">Findings</th></tr></thead><tbody>'
        )
        for when in sorted(due, key=lambda d: (d != "now", str(d))):
            label = "Already unsafe: replace now" if when == "now" else when
            parts.append(f"<tr><td>{_e(str(label))}</td><td>{due[when]}</td></tr>")
        parts.append("</tbody></table></div>")
    return "".join(parts)


class _Group(NamedTuple):
    """Findings that share an algorithm, a priority, a reason and a replacement."""

    priority: Priority
    algorithm: str
    reason: str
    replacement: str
    findings: list[Finding]

    @property
    def anchor(self) -> str:
        text = f"{self.priority.value}-{self.algorithm}-{self.reason}".encode()
        return "g" + hashlib.sha256(text).hexdigest()[:10]

    @property
    def extent(self) -> str:
        places = len(self.findings)
        files = len({f.asset.file_path for f in self.findings})
        return (
            f"{places} place{'s' if places != 1 else ''} in {files} file{'s' if files != 1 else ''}"
        )


def _groups(findings: list[Finding]) -> list[_Group]:
    """Most urgent first, then the most frequent."""
    found: dict[tuple[Priority, str, str, str], list[Finding]] = {}
    for f in findings:
        key = (
            f.assessment.priority,
            subject_of(f),
            f.assessment.justification,
            replacement_for(f) or "",
        )
        found.setdefault(key, []).append(f)
    groups = [_Group(*key, members) for key, members in found.items()]
    return sorted(groups, key=lambda g: (g.priority.rank, -len(g.findings), g.algorithm, g.reason))


def _overview(groups: list[_Group], mandate: Mandate) -> str:
    rows = [
        '<div class="tablewrap" tabindex="0" role="region" aria-label="What to change"><table><thead><tr><th scope="col">Priority</th><th scope="col">Algorithm</th>'
        '<th scope="col">Used in</th><th scope="col">Deadline</th><th scope="col">Replace with</th></tr></thead><tbody>'
    ]
    for group in groups:
        rows.append(
            f"<tr><td>{_badge(group.priority)}</td>"
            f'<td><a href="#{group.anchor}"><strong>{_e(group.algorithm)}</strong></a></td>'
            f'<td class="date">{_e(group.extent)}</td>'
            f'<td class="date">{_e(due_text(group.findings[0], mandate) or "-")}</td>'
            f"<td>{_e(group.replacement or '-')}</td></tr>"
        )
    rows.append("</tbody></table></div>")
    return "".join(rows)


def _busiest_files(actionable: list[Finding]) -> str:
    """Where to start, for a project with more findings than anyone reads at once."""
    if len(actionable) <= _OPEN_UP_TO:
        return ""
    files: dict[str, list[Finding]] = {}
    for finding in actionable:
        files.setdefault(finding.asset.file_path, []).append(finding)
    busiest = sorted(files.items(), key=lambda item: (-len(item[1]), item[0]))[:10]
    rows = [
        '<h3>Files with the most findings</h3><div class="tablewrap" tabindex="0" role="region" aria-label="Files with the most findings"><table><thead><tr>'
        '<th scope="col">File</th><th scope="col">Findings</th><th scope="col">Algorithms</th></tr></thead><tbody>'
    ]
    for name, found in busiest:
        algorithms = sorted({f.asset.algorithm for f in found})
        shown = ", ".join(algorithms[:5]) + (" ..." if len(algorithms) > 5 else "")
        rows.append(
            f"<tr><td><code>{_e(name)}</code></td><td>{len(found)}</td><td>{_e(shown)}</td></tr>"
        )
    rows.append("</tbody></table></div>")
    return "".join(rows)


def _group_details(group: _Group, mandate: Mandate, open_: bool) -> str:
    due = due_text(group.findings[0], mandate)
    pieces = [
        f'<details class="finding" id="{group.anchor}"{" open" if open_ else ""}><summary>'
        f'{_badge(group.priority)} <span class="title">{_e(group.algorithm)}</span> '
        f'<span class="where">{_e(group.extent)}{f" · due {_e(due)}" if due else ""}</span>'
        f'</summary><div class="just">{_e(group.reason)}</div>'
    ]
    if group.replacement:
        pieces.append(f'<div class="fix">Replace with: {_e(group.replacement)}</div>')
    for finding in group.findings:
        asset = finding.asset
        label = _algorithm_label(finding)
        detail = f" <strong>{_e(label)}</strong>" if label != asset.algorithm else ""
        test = ' <span class="test">test</span>' if in_tests(finding.asset.file_path) else ""
        pieces.append(
            f'<div class="place"><code>{_e(_location(finding))}</code>{detail}{test} '
            f"{_confidence(finding)}"
        )
        if asset.note:
            pieces.append(f'<div class="note">{_e(asset.note)}</div>')
        if asset.snippet:
            pieces.append(f'<span class="snippet">{_e(asset.snippet)}</span>')
        pieces.append("</div>")
    pieces.append("</details>")
    return "".join(pieces)


def _finding_card(finding: Finding) -> str:
    asset = finding.asset
    accepted = finding.accepted_reason is not None
    pieces = [f'<div class="finding{" accepted" if accepted else ""}">']
    tag = '<span class="accept-tag">accepted</span> ' if accepted else ""
    pieces.append(
        f'<div class="title">{tag}{_badge(finding.assessment.priority)} '
        f"{_e(_algorithm_label(finding))} {_confidence(finding)}</div>"
    )
    pieces.append(
        f'<div class="where"><code>{_e(_location(finding))}</code> · '
        f"detector: {_e(asset.detector)}</div>"
    )
    pieces.append(f'<div class="just">{_e(finding.assessment.justification)}</div>')
    if finding.accepted_reason is not None:
        pieces.append(
            f'<div class="just"><strong>Accepted:</strong> {_e(finding.accepted_reason)}</div>'
        )
    remediation = replacement_for(finding)
    if remediation:
        pieces.append(f'<div class="fix">Remediation: {_e(remediation)}</div>')
    if asset.note:
        pieces.append(f'<div class="just"><em>{_e(asset.note)}</em></div>')
    if asset.snippet:
        pieces.append(f'<span class="snippet">{_e(asset.snippet)}</span>')
    pieces.append("</div>")
    return "".join(pieces)
