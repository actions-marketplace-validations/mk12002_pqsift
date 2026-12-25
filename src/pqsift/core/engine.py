"""Scan orchestration: walk files -> route to detectors -> assess -> assemble CBOM.

The engine never imports a concrete detector or emitter (dependency rule);
callers hand it the detector list. One malformed file must never kill a
scan: detector exceptions are recorded as skipped-file warnings and the
scan continues.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from pqsift import __version__
from pqsift.core.models import CBOM, ClassicalStatus, CryptoAsset, Family, Finding
from pqsift.core.severity import assess, unknown_assessment
from pqsift.core.walker import DEFAULT_MAX_FILE_BYTES, PROGRAM_MAGIC, Walker
from pqsift.detectors.base import Detector, SharedConstants, mentions_cryptography

logger = logging.getLogger(__name__)

#: families that are inventoried rather than algorithm-graded
_INVENTORY_FAMILIES = frozenset({Family.LIBRARY})


def make_finding(asset: CryptoAsset) -> Finding:
    """Assess one asset against the knowledge base (or inventory it honestly)."""
    from pqsift.rules.algorithms import PQ_CANDIDATE, lookup

    if asset.usage_family in _INVENTORY_FAMILIES:
        reason = asset.note or "crypto component present; usage not confirmed by a call site"
        return Finding(asset, unknown_assessment(asset, reason))
    info = lookup(asset.algorithm)
    if info is None:
        reason = (
            asset.note
            or f"'{asset.algorithm}' is not in the knowledge base; inventoried without judgment"
        )
        return Finding(asset, unknown_assessment(asset, reason))
    if info.classical_status == ClassicalStatus.UNKNOWN and info.name != PQ_CANDIDATE:
        return Finding(asset, unknown_assessment(asset, info.notes))
    return Finding(asset, assess(asset, info))


def _share_constants(walker: Walker, root: Path, detectors: list[Detector]) -> None:
    """First pass: let each detector learn constants that other files refer to."""
    for detector in detectors:
        detector.shared = SharedConstants()
    learners = [d for d in detectors if d.learns_constants]
    if not learners or root == walker.root.parent:
        return  # a single file has nothing to share
    for path, content in walker.walk(remember=True):
        if content is None:
            continue
        rel = PurePosixPath(path.relative_to(root).as_posix())
        for detector in learners:
            if detector.applies_to(rel):
                detector.shared.learn(content)


def scan(
    target: Path,
    detectors: list[Detector],
    exclude: tuple[str, ...] = (),
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    include_build_output: bool = True,
) -> CBOM:
    """Scan ``target`` with ``detectors`` and return the assembled CBOM.

    If a ``pqsift.toml`` acceptance file exists at the scan root, matching
    findings are marked accepted (they remain in the CBOM but leave the
    readiness score and the --fail-on gate).
    """
    from pqsift.core.suppress import apply_acceptances, load_acceptances

    target = target.resolve()

    def new_walker() -> Walker:
        return Walker(
            target,
            exclude=exclude,
            max_bytes=max_bytes,
            include_build_output=include_build_output,
        )

    walker = new_walker()
    findings: list[Finding] = []
    root = target if target.is_dir() else target.parent
    first_pass = new_walker()
    _share_constants(first_pass, root, detectors)
    walker.adopt(first_pass)

    for path, content in walker.walk():
        rel = PurePosixPath(path.relative_to(root).as_posix())
        walker.stats.files_scanned += 1
        if any(d.applies_to(rel) for d in detectors if d.name != "binary") or (
            content is None and walker.raw.startswith(PROGRAM_MAGIC)
        ):
            walker.stats.files_analyzed += 1
        reported: set[tuple[int, str]] = set()  # another detector already has this one
        for detector in detectors:
            if not detector.applies_to(rel):
                continue
            if detector.quick_check and content and not mentions_cryptography(content):
                continue
            try:
                if content is None:
                    assets = list(detector.detect_binary(rel, walker.raw))
                else:
                    assets = list(detector.detect(rel, content))
            except Exception as exc:  # noqa: BLE001 - a bad file must not kill the scan
                walker.stats.files_skipped += 1
                walker.stats.skipped_reasons.append(
                    f"{rel}: {detector.name} detector error ({exc.__class__.__name__})"
                )
                logger.warning("%s detector error on %s: %s", detector.name, rel, exc)
                continue
            finally:
                walker.stats.partly_read.extend(f"{rel}: {p}" for p in detector.problems)
                detector.problems.clear()
            fresh = [a for a in assets if (a.line_number, a.algorithm) not in reported]
            reported.update((a.line_number, a.algorithm) for a in fresh)
            findings.extend(make_finding(asset) for asset in fresh)

    acceptances, warnings = load_acceptances(root)
    walker.stats.warnings.extend(warnings)
    findings = apply_acceptances(findings, acceptances)

    cbom = CBOM(
        tool_version=__version__,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        target=target.name or str(target),  # the full path would put a user name in reports
        findings=sorted(findings, key=Finding.sort_key),
        stats=walker.stats,
    )
    return cbom
