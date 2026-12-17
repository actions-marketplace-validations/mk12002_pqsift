"""Score pqsift against the public CBOM-Benchmark corpus.

    git clone https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark
    python benchmarks/score_cbom_benchmark.py path/to/CBOM-Benchmark

This is an *approximation* of the benchmark's own scorer: an expected finding
counts as detected when pqsift reports the same algorithm family in the same
file, or in one of the files the answer key lists as equally right
(``alt_files``; METHODOLOGY.md, section 2). Only the corpus and its answer key are read; none of its code is run.

Two sets exist. ``calibration`` is for tuning, and ``--misses`` works on it.
``scored`` is the headline set: tuning on it would make the number
meaningless, so misses in it are reported only as totals.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from pqsift.core.engine import scan
from pqsift.core.models import CBOM, CryptoAsset
from pqsift.detectors.registry import all_detectors

#: answer-key family -> pqsift algorithm names that satisfy it
_EQUIVALENT = {
    "EC": {"ECDSA", "ECDH", "ECIES"},
    "X25519": {"ECDH"},
    "X448": {"ECDH"},
    "ED25519": {"EDDSA"},
    "ED448": {"EDDSA"},
    "CHACHA20-POLY1305": {"CHACHA20"},
    "SHA3-256": {"SHA-3"},
    "SHA3-384": {"SHA-3"},
    "SHA3-512": {"SHA-3"},
    "HMAC": {"HMAC"},
}


def matches(family: str, asset: CryptoAsset) -> bool:
    family, name = family.upper(), asset.algorithm.upper()
    if family == "AES":
        return name.startswith("AES")
    return name == family or name in _EQUIVALENT.get(family, set())


def _plain(text: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


_CURVES = {"secp256r1": "p256", "prime256v1": "p256", "secp384r1": "p384", "secp521r1": "p521"}


def _parameters_agree(expected: dict[str, object], asset: CryptoAsset) -> bool:
    have = {
        "key_size": asset.key_size,
        "keysize": asset.key_size,
        "key_bits": asset.key_size,
        "curve": asset.curve,
        "mode": asset.mode,
        "parameter_set": asset.parameter_set,
    }
    for key, value in expected.items():
        if key not in have:
            continue
        want, got = _plain(value), _plain(have[key])
        if _CURVES.get(want, want) != _CURVES.get(got, got):
            return False
    return True


def _alternatives(benchmark: Path) -> dict[str, list[str]]:
    """Finding id -> other files where reporting it is equally right."""
    truth = json.loads((benchmark / "expected" / "ground_truth.json").read_text(encoding="utf-8"))
    return {
        str(item["id"]): [alt["file"] for alt in item.get("alt_files") or []]
        for item in truth["findings"]
    }


def score(
    cbom: CBOM, key: dict, alternatives: dict[str, list[str]], which: str, show_misses: bool
) -> float:
    found: dict[str, list[CryptoAsset]] = defaultdict(list)
    for f in cbom.findings:
        found["corpus/" + f.asset.file_path].append(f.asset)

    cases = key["results" if which == "scored" else "calibration_results"]
    total, hit = Counter(), Counter()
    with_params = params_ok = 0
    misses = []
    for case in cases:
        group = case["lang"]
        total[group] += 1
        files = [case["file"], *alternatives.get(str(case["id"]), [])]
        candidates = [a for file in files for a in found[file] if matches(case["family"], a)]
        if not candidates:
            misses.append(case)
            continue
        hit[group] += 1
        if case["expected_params"]:
            with_params += 1
            params_ok += any(_parameters_agree(case["expected_params"], a) for a in candidates)

    detected, expected = sum(hit.values()), len(cases)
    print(f"\n{which} set: {detected}/{expected} detected ({detected / expected:.1%})")
    if with_params:
        print(f"  parameters right: {params_ok}/{with_params} of the detected cases that have any")
    for group in sorted(total):
        print(f"  {group:<14}{hit[group]:>4}/{total[group]}")
    if show_misses and which == "calibration":
        for case in misses:
            print("  MISS", case["file"], case["expected_line"], case["family"])
    return 100 * detected / expected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("benchmark", type=Path, help="checkout of the CBOM-Benchmark repository")
    parser.add_argument("--misses", action="store_true", help="list calibration misses")
    parser.add_argument("--min-recall", type=float, help="exit 1 below this scored percentage")
    parser.add_argument("--max-false-alarms", type=int, help="exit 1 above this many")
    args = parser.parse_args()

    key_path = args.benchmark / "evidence" / "answer-key" / "scorecard.json"
    key = json.loads(key_path.read_text(encoding="utf-8"))
    started = time.perf_counter()
    cbom = scan(args.benchmark / "corpus", all_detectors())
    elapsed = time.perf_counter() - started
    print(f"{cbom.stats.files_scanned} files, {len(cbom.findings)} findings, {elapsed:.1f} s")

    alternatives = _alternatives(args.benchmark)
    score(cbom, key, alternatives, "calibration", args.misses)
    recall = score(cbom, key, alternatives, "scored", args.misses)

    alarms = [
        f.asset
        for f in cbom.findings
        if f.asset.file_path.startswith("negatives/") and f.asset.usage_family != "library"
    ]
    print(f"\nfalse alarms in the negatives folder: {len(alarms)}")
    for a in alarms:
        print(f"  {a.file_path}:{a.line_number} {a.algorithm} ({a.detector})")

    failed = args.min_recall is not None and recall < args.min_recall
    failed |= args.max_false_alarms is not None and len(alarms) > args.max_false_alarms
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
