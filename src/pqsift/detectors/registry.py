"""Detector registry: the one place that knows every concrete detector.

The CLI and tests build detector sets from here; ``core`` never imports it
(dependency rule: core knows only the ``Detector`` interface).
"""

from __future__ import annotations

from pqsift.detectors.base import Detector
from pqsift.detectors.binary_det import BinaryDetector
from pqsift.detectors.c_cpp_det import CCppDetector
from pqsift.detectors.config_det import ConfigDetector
from pqsift.detectors.csharp_det import CSharpDetector
from pqsift.detectors.dependency_det import DependencyDetector
from pqsift.detectors.go_det import GoDetector
from pqsift.detectors.infra_det import InfraDetector
from pqsift.detectors.java_det import JavaDetector
from pqsift.detectors.javascript_det import JavaScriptDetector
from pqsift.detectors.php_det import PHPDetector
from pqsift.detectors.primitives_det import PrimitivesDetector
from pqsift.detectors.protocol_det import ProtocolDetector
from pqsift.detectors.python_det import PythonDetector
from pqsift.detectors.qkd_det import QkdDetector
from pqsift.detectors.ruby_det import RubyDetector
from pqsift.detectors.rust_det import RustDetector
from pqsift.detectors.swift_det import SwiftDetector

#: --languages token -> detector class
LANGUAGE_MAP: dict[str, type[Detector]] = {
    "py": PythonDetector,
    "java": JavaDetector,
    "js": JavaScriptDetector,
    "go": GoDetector,
    "c": CCppDetector,
    "rust": RustDetector,
    "csharp": CSharpDetector,
    "ruby": RubyDetector,
    "php": PHPDetector,
    "swift": SwiftDetector,
    "config": ConfigDetector,
    "infra": InfraDetector,
    "deps": DependencyDetector,
    "qkd": QkdDetector,
    "protocol": ProtocolDetector,
    "primitives": PrimitivesDetector,
    "binary": BinaryDetector,
}

#: selected whatever --languages says: they look at files of every language
CROSS_LANGUAGE = ("config", "infra", "deps", "qkd", "protocol", "primitives", "binary")


def all_detectors() -> list[Detector]:
    """One instance of every detector, in stable order."""
    return [cls() for cls in LANGUAGE_MAP.values()]


def detectors_for(languages: list[str] | None) -> list[Detector]:
    """Detectors for a --languages selection (None = all).

    Language filtering never disables the ``CROSS_LANGUAGE`` detectors.
    """
    if not languages:
        return all_detectors()
    selected: list[Detector] = []
    unknown = [lang for lang in languages if lang not in LANGUAGE_MAP]
    if unknown:
        raise ValueError(f"unknown language(s): {', '.join(unknown)}")
    for token, cls in LANGUAGE_MAP.items():
        if token in languages or token in CROSS_LANGUAGE:
            selected.append(cls())
    return selected
