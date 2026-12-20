"""Rule building blocks.

A rule sees every log line through ``feed`` and returns its findings from
``finish``. Most rules are a single regex (``SimpleRule``); rules that need
context from following lines (kernel oopses, tombstones, Java stack traces)
use ``WindowRule``.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Sequence

from ..models import Finding, LogLine, Severity

MAX_EVIDENCE = 3

ERRNO = {
    1: "EPERM", 2: "ENOENT", 5: "EIO", 6: "ENXIO", 11: "EAGAIN", 12: "ENOMEM",
    13: "EACCES", 16: "EBUSY", 19: "ENODEV", 22: "EINVAL", 28: "ENOSPC",
    95: "EOPNOTSUPP", 110: "ETIMEDOUT", 121: "EREMOTEIO", 517: "EPROBE_DEFER",
}

ERRNO_HINT = {
    "ENOENT": "a file, node or firmware it needs does not exist",
    "ENODEV": "the hardware did not answer or is not described in the device tree",
    "ENXIO": "the device address is wrong or the device is absent",
    "EINVAL": "an invalid argument, usually a wrong device tree property",
    "ETIMEDOUT": "the hardware did not respond in time (power, clocks or reset GPIOs)",
    "EREMOTEIO": "the I2C/SPI device NACKed: wrong address, bus or regulator off",
    "EPROBE_DEFER": "a dependency (regulator, clock, GPIO) never probed",
    "EACCES": "permission denied, often SELinux or file mode",
    "EPERM": "operation not permitted",
    "EBUSY": "the resource is already claimed by another driver",
    "ENOMEM": "out of memory or a reserved-memory region is missing",
    "EIO": "low-level I/O error talking to the hardware",
}

SIGNALS = {
    "4": "SIGILL", "6": "SIGABRT", "7": "SIGBUS", "8": "SIGFPE", "9": "SIGKILL",
    "11": "SIGSEGV", "13": "SIGPIPE", "15": "SIGTERM", "31": "SIGSYS",
}


def errno_name(value: str) -> str:
    try:
        return ERRNO.get(abs(int(value)), f"errno {abs(int(value))}")
    except ValueError:
        return value


def needle_regex(needles: Sequence[str]) -> "re.Pattern[str]":
    """Compile literal needles into one regex shaped as a prefix trie, which
    Python's regex engine scans about twice as fast as a flat alternation."""
    trie: dict = {}
    for word in set(needles):
        node = trie
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = {}

    def build(node: dict) -> str:
        if list(node) == [""]:
            return ""
        alts = [re.escape(ch) + build(child) for ch, child in sorted(node.items()) if ch]
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        # A word ends here: whatever follows is optional for a match.
        return f"(?:{body})?" if "" in node else body

    return re.compile(build(trie))


class Rule:
    id: str = ""
    category: str = ""
    description: str = ""
    # Substrings a line must contain for this rule to care about it. The engine
    # uses them as a fast pre-filter; an empty tuple means "feed every line".
    needles: Sequence[str] = ()

    @property
    def wants_every_line(self) -> bool:
        """True while the rule needs lines regardless of needles (open windows)."""
        return not self.needles

    def __init__(self) -> None:
        self._findings: Dict[str, Finding] = {}

    def feed(self, line: LogLine) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def finish(self) -> List[Finding]:
        return list(self._findings.values())

    def emit(
        self,
        key: str,
        line: Optional[LogLine],
        *,
        title: str,
        severity: Severity,
        explanation: str,
        fix: Sequence[str] = (),
        boot_blocker: bool = False,
        snippet: Optional[str] = None,
        snippet_lang: str = "",
        data: Optional[dict] = None,
        evidence: Sequence[LogLine] = (),
    ) -> Finding:
        """Record a finding, or bump the count of an identical earlier one."""
        lines = list(evidence) or ([line] if line else [])
        existing = self._findings.get(key)
        if existing:
            existing.count += 1
            for ev in lines:
                if len(existing.evidence) >= MAX_EVIDENCE:
                    break
                if ev not in existing.evidence:
                    existing.evidence.append(ev)
            return existing
        finding = Finding(
            rule_id=self.id,
            category=self.category,
            title=title,
            severity=severity,
            explanation=explanation,
            fix=list(fix),
            evidence=lines[:MAX_EVIDENCE],
            key=key,
            boot_blocker=boot_blocker,
            snippet=snippet,
            snippet_lang=snippet_lang,
            data=dict(data or {}),
        )
        self._findings[key] = finding
        return finding


class RegexRule(Rule):
    """Run a regex on lines that contain one of ``needles``."""

    pattern: "re.Pattern[str]"
    _needle_re: "Optional[re.Pattern[str]]" = None

    def feed(self, line: LogLine) -> None:
        text = line.text
        if self.needles:
            if self._needle_re is None:
                self._needle_re = needle_regex(self.needles)
            if not self._needle_re.search(text):
                return
        match = self.pattern.search(text)
        if match:
            self.on_match(match, line)

    def on_match(self, match: "re.Match[str]", line: LogLine) -> None:  # pragma: no cover
        raise NotImplementedError


class SimpleRule(RegexRule):
    """A declarative regex rule. Title, explanation, fix and key are
    ``str.format`` templates filled from the regex's named groups."""

    def __init__(
        self,
        id: str,
        category: str,
        description: str,
        needles: Sequence[str],
        pattern: str,
        severity: Severity,
        title: str,
        explanation: str,
        fix: Sequence[str] = (),
        key: str = "",
        boot_blocker: bool = False,
        prepare: Optional[Callable[[dict], dict]] = None,
        flags: int = 0,
    ) -> None:
        super().__init__()
        self.id = id
        self.category = category
        self.description = description
        self.needles = tuple(needles)
        self.pattern = re.compile(pattern, flags)
        self.severity = severity
        self.title = title
        self.explanation = explanation
        self.fix_templates = list(fix)
        self.key_template = key or title
        self.boot_blocker = boot_blocker
        self.prepare = prepare

    def on_match(self, match: "re.Match[str]", line: LogLine) -> None:
        values = {k: (v if v is not None else "") for k, v in match.groupdict().items()}
        if self.prepare:
            values = self.prepare(values)
            if values is None:
                return
        fmt = _SafeDict(values)
        severity = values.get("_severity", self.severity)
        blocker = values.get("_blocker", self.boot_blocker)
        self.emit(
            self.key_template.format_map(fmt),
            line,
            title=self.title.format_map(fmt),
            severity=severity,
            explanation=self.explanation.format_map(fmt),
            fix=[f.format_map(fmt) for f in self.fix_templates],
            boot_blocker=blocker,
            snippet=values.get("_snippet"),
            snippet_lang=values.get("_snippet_lang", ""),
            data=values.get("_data"),
        )


class _SafeDict(dict):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


class WindowRule(Rule):
    """Opens a window on a trigger line and keeps reading the next lines of
    the same source to collect context, then reports once the window closes."""

    window: int = 60
    trigger: "re.Pattern[str]"

    def __init__(self) -> None:
        super().__init__()
        self._open: Optional[dict] = None
        self._needle_re = needle_regex(self.needles) if self.needles else None

    @property
    def wants_every_line(self) -> bool:
        return self._open is not None or not self.needles

    def feed(self, line: LogLine) -> None:
        text = line.text
        triggered = None
        if self._needle_re is None or self._needle_re.search(text):
            triggered = self.trigger.search(text)
        if self._open is not None:
            same_source = self._open["source"] == line.source
            if not same_source or self._open["left"] <= 0:
                self._close()
            elif triggered and self.restarts(self._open, triggered):
                self._close()
            else:
                self._open["left"] -= 1
                if triggered:
                    self.merge(self._open, triggered, line)
                else:
                    self.collect(self._open, line)
                return
        if triggered:
            self._open = {"source": line.source, "left": self.window, "lines": [line]}
            self.start(self._open, triggered, line)

    def _close(self) -> None:
        state, self._open = self._open, None
        if state is not None:
            self.report(state)

    def finish(self) -> List[Finding]:
        self._close()
        return super().finish()

    # Hooks -----------------------------------------------------------------
    def restarts(self, state: dict, match: "re.Match[str]") -> bool:
        return True

    def start(self, state: dict, match: "re.Match[str]", line: LogLine) -> None:
        raise NotImplementedError  # pragma: no cover

    def merge(self, state: dict, match: "re.Match[str]", line: LogLine) -> None:
        pass

    def collect(self, state: dict, line: LogLine) -> None:
        raise NotImplementedError  # pragma: no cover

    def report(self, state: dict) -> None:
        raise NotImplementedError  # pragma: no cover
