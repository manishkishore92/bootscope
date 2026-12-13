"""Runs every rule over the log stream and assembles the result."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, List, Optional

from .models import Finding, LogLine, Severity
from .rules import Rule, default_rules
from .rules.base import WindowRule, needle_regex
from .timeline import Timeline


@dataclass
class AnalysisResult:
    findings: List[Finding]
    timeline: Timeline
    lines: int = 0
    sources: List[str] = field(default_factory=list)

    def counts(self) -> Counter:
        return Counter(f.severity for f in self.findings)

    @property
    def blockers(self) -> List[Finding]:
        return [f for f in self.findings if f.boot_blocker]

    def at_least(self, severity: Severity) -> List[Finding]:
        return [f for f in self.findings if f.severity >= severity]

    def to_dict(self) -> dict:
        c = self.counts()
        return {
            "tool": "bootscope",
            "summary": {
                "sources": self.sources,
                "lines": self.lines,
                "findings": len(self.findings),
                "boot_blockers": len(self.blockers),
                "by_severity": {str(s): c.get(s, 0) for s in sorted(Severity, reverse=True)},
            },
            "timeline": self.timeline.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


def sort_key(f: Finding):
    # Boot blockers first; among them, findings that explain other findings first.
    return (not f.boot_blocker, not f.data.get("is_root_cause", False), -int(f.severity), f.first_seq)


HAL_RULES = ("hal.hidl-not-declared", "hal.aidl-not-declared", "hal.waiting")
CRASH_RULES = ("crash.java", "crash.native")
IFACE_RE = re.compile(r"(?:::|\.)(I[A-Z]\w+)(?:/|$)")


def _iface(fq: str) -> Optional[str]:
    m = IFACE_RE.search(fq)
    return m.group(1) if m else None


def correlate(findings: List[Finding]) -> None:
    """Link symptoms to their causes so the report reads as a story.

    * a service that keeps dying -> the linker error / tombstone of the same pid
    * a crash that mentions a HAL interface -> that HAL being undeclared or absent
    """
    by_pid = {}
    for f in findings:
        if f.rule_id in ("linker.missing-lib", "linker.missing-symbol", "crash.native"):
            for pid in f.data.get("pids", []):
                by_pid.setdefault(pid, []).append(f)

    for f in findings:
        if f.rule_id == "init.service-exit":
            causes = []
            for pid in f.data.get("pids", []):
                for cause in by_pid.get(pid, []):
                    if cause not in causes:
                        causes.append(cause)
            if causes:
                names = "; ".join(c.title for c in causes)
                f.explanation += f" Cause found in the same process: {names}."
                f.fix.insert(0, f"Fix the cause first: {names}")
                f.data["caused_by"] = [c.rule_id for c in causes]
                for c in causes:
                    c.data.setdefault("effects", []).append(f.title)
                    c.data["is_root_cause"] = True
                    if f.boot_blocker and not c.boot_blocker:
                        c.boot_blocker = True
                        c.severity = max(c.severity, f.severity)

    # A failed first-stage mount is explained by the individual mount errors.
    if any(f.rule_id == "mount.first-stage" for f in findings):
        for f in findings:
            if f.rule_id in ("mount.mount-error", "mount.device-missing"):
                f.boot_blocker = True
                f.severity = max(f.severity, Severity.CRITICAL)
                f.data["is_root_cause"] = True
                f.explanation += " This is why first-stage mount failed."

    crashes = [f for f in findings if f.rule_id in CRASH_RULES]
    for hal in (f for f in findings if f.rule_id in HAL_RULES):
        fq = hal.data.get("interface") or hal.key
        iface = _iface(fq)
        if not iface:
            continue
        for crash in crashes:
            haystack = " ".join([crash.explanation] + crash.data.get("frames", []))
            if re.search(rf"\b{re.escape(iface)}\b", haystack):
                hal.severity = max(hal.severity, Severity.ERROR)
                hal.boot_blocker = hal.boot_blocker or crash.boot_blocker
                hal.explanation += f" This is very likely why the crash '{crash.title}' happened."
                crash.fix.insert(0, f"Likely cause: {hal.title}")
                hal.data["is_root_cause"] = True
                crash.data.setdefault("caused_by", []).append(hal.rule_id)


def analyze(lines: Iterable[LogLine], rules: Optional[List[Rule]] = None) -> AnalysisResult:
    rules = default_rules() if rules is None else rules
    timeline = Timeline()
    count = 0
    sources: List[str] = []
    seen = set()
    # One combined regex decides whether a line can interest any rule at all.
    # Most lines of a real log don't, and then only rules that are mid-way
    # through reading a multi-line block (a stack trace) still see them.
    prefilter = needle_regex([n for r in rules for n in r.needles] + list(Timeline.needles))
    followers = [r for r in rules if not r.needles or isinstance(r, WindowRule)]
    for line in lines:
        count += 1
        if line.source not in seen:
            seen.add(line.source)
            sources.append(line.source)
        if prefilter.search(line.text):
            timeline.feed(line)
            for rule in rules:
                rule.feed(line)
        else:
            for rule in followers:
                if rule.wants_every_line:
                    rule.feed(line)
    findings: List[Finding] = []
    for rule in rules:
        findings.extend(rule.finish())
    findings.extend(timeline.findings())
    correlate(findings)
    findings.sort(key=sort_key)
    return AnalysisResult(findings=findings, timeline=timeline, lines=count, sources=sources)


def analyze_text(text: str, source: str = "<text>") -> AnalysisResult:
    """Convenience for tests and library use."""
    return analyze(
        LogLine(source, i, t, i) for i, t in enumerate(text.splitlines(), 1)
    )
