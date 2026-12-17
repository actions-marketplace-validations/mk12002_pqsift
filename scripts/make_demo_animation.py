#!/usr/bin/env python3
"""Rebuild docs/images/demo.svg, the moving picture in the README.

    python scripts/make_demo_animation.py ../projects/openssh-openssh-portable

Shows the unchanged output of two real commands. It is one SVG file without
scripts, so GitHub plays it like a picture. Readers who ask their system for less
motion see the finished screen.
"""

from __future__ import annotations

import html
import os

# Runs pqsift itself.
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs" / "images" / "demo.svg"
WIDTH, LINE, LEFT, TOP = 900, 22, 22, 62
HOLD = 5.0  # seconds the finished screen stays


def run(folder: Path, *arguments: str) -> list[str]:
    result = subprocess.run(  # nosec B603
        [sys.executable, "-m", "pqsift", *arguments], cwd=folder, capture_output=True,
        text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )  # fmt: skip
    return result.stdout.splitlines()


def main() -> None:
    folder = Path(sys.argv[1]).resolve()
    name = "openssh" if "openssh" in folder.name else folder.name
    with tempfile.TemporaryDirectory() as temporary:
        scan = run(folder, "scan", ".", "--out", temporary)[1:]
    plan = [line for line in run(folder, "plan", ".") if line][:12]

    rows: list[tuple[float, str]] = []  # appears at, SVG content
    clock = 0.6
    for command, output, pace in (("pqsift .", scan, 0.16), ("pqsift plan . | head", plan, 0.12)):
        typing = len(command) * 0.07
        prompt = f'<tspan fill="#5bab7f">{html.escape(name)}$</tspan> '
        rows.append((clock, prompt + f'<tspan class="b">{html.escape(command)}</tspan>'))
        clock += typing + 0.9
        for line in output:
            strong = line.startswith(("readiness", "post-quantum", "what to", "#"))
            color = "#fff" if strong else "#c3c7cf"
            rows.append((clock, f'<tspan fill="{color}">{html.escape(line[:100])}</tspan>'))
            clock += pace
        clock += 1.6
    total = clock + HOLD
    height = TOP + LINE * len(rows) + 4

    styles, texts = [], []
    for i, (start, content) in enumerate(rows):
        at = start / total * 100
        styles.append(
            f"@keyframes k{i}{{0%,{at:.2f}%{{opacity:0}}{at + 0.01:.2f}%,99%{{opacity:1}}100%{{opacity:0}}}}"
            f"#r{i}{{animation:k{i} {total:.1f}s infinite}}"
        )
        y = TOP + LINE * i
        texts.append(f'<text id="r{i}" x="{LEFT}" y="{y}" xml:space="preserve">{content}</text>')
    OUT.write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" role="img" aria-label="pqsift scanning {name} and '
        'printing a migration plan"><style>text{font:14.5px ui-monospace,Consolas,Menlo,monospace;'
        "fill:#c3c7cf}.b{fill:#fff;font-weight:bold}"
        + "".join(styles)
        + "@media (prefers-reduced-motion:reduce){text{animation:none!important}}</style>"
        f'<rect width="{WIDTH}" height="{height}" rx="10" fill="#16181d"/>'
        '<circle cx="28" cy="24" r="6" fill="#e5675f"/><circle cx="48" cy="24" r="6" '
        'fill="#e0b04a"/><circle cx="68" cy="24" r="6" fill="#5bab7f"/>'
        + "".join(texts)
        + "</svg>\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"wrote {OUT}: {len(rows)} lines, {total:.0f} seconds")


if __name__ == "__main__":
    main()
