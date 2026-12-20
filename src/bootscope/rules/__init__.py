"""Rule registry. Every call to ``default_rules`` returns fresh rule instances."""

from __future__ import annotations

from typing import List

from . import blobs, framework, init, kernel, mount, selinux
from .base import Rule

MODULES = (kernel, mount, init, selinux, blobs, framework)


def default_rules() -> List[Rule]:
    rules: List[Rule] = []
    for module in MODULES:
        rules.extend(module.build())
    return rules


__all__ = ["Rule", "default_rules"]
