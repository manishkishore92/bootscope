"""Core data types shared across bootscope."""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Severity(enum.IntEnum):
    INFO = 10
    WARNING = 20
    ERROR = 30
    CRITICAL = 40

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from None

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class LogLine:
    """One line of input, with where it came from."""

    source: str
    lineno: int
    text: str
    seq: int = 0  # global order across all inputs

    @property
    def location(self) -> str:
        return f"{self.source}:{self.lineno}"

    @property
    def pid(self) -> Optional[int]:
        """The logging process id, for logcat lines (threadtime or brief format)."""
        m = _THREADTIME.match(self.text) or _BRIEF.match(self.text)
        return int(m.group("pid")) if m else None


_THREADTIME = re.compile(
    r"\s*(?:\d{4}-)?\d\d-\d\d\s+\d\d:\d\d:\d\d\.\d+\s+(?:\S+\s+)?(?P<pid>\d+)\s+\d+\s+[VDIWEFAS]\s"
)
_BRIEF = re.compile(r"[VDIWEFA]/[^(]*\(\s*(?P<pid>\d+)\)")


@dataclass
class Finding:
    """A diagnosed problem, deduplicated across repeated log lines."""

    rule_id: str
    category: str
    title: str
    severity: Severity
    explanation: str
    fix: List[str] = field(default_factory=list)
    evidence: List[LogLine] = field(default_factory=list)
    key: str = ""
    count: int = 1
    boot_blocker: bool = False
    snippet: Optional[str] = None
    snippet_lang: str = ""
    data: Dict[str, Any] = field(default_factory=dict)

    @property
    def first_seq(self) -> int:
        return self.evidence[0].seq if self.evidence else 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule": self.rule_id,
            "category": self.category,
            "title": self.title,
            "severity": str(self.severity),
            "boot_blocker": self.boot_blocker,
            "count": self.count,
            "explanation": self.explanation,
            "fix": list(self.fix),
            "snippet": self.snippet,
            "evidence": [
                {"source": e.source, "line": e.lineno, "text": e.text} for e in self.evidence
            ],
            "data": self.data,
        }
