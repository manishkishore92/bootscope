"""Text, Markdown and JSON renderers."""

from __future__ import annotations

import json
import textwrap
from typing import List

from .engine import AnalysisResult
from .models import Finding, Severity

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.ERROR: "\033[1;31m",
    Severity.WARNING: "\033[33m",
    Severity.INFO: "\033[36m",
}
BOLD, DIM, GREEN, RESET = "\033[1m", "\033[2m", "\033[32m", "\033[0m"
EVIDENCE_WIDTH = 160


def _trim(text: str, width: int = EVIDENCE_WIDTH) -> str:
    text = text.strip()
    return text if len(text) <= width else text[: width - 1] + "…"


def _strip_ticks(text: str) -> str:
    return text.replace("`", "")


def _summary_line(result: AnalysisResult) -> str:
    c = result.counts()
    parts = [f"{c.get(s, 0)} {s}" for s in sorted(Severity, reverse=True) if c.get(s, 0)]
    return " · ".join(parts) if parts else "no problems found"


def render_text(result: AnalysisResult, color: bool = False, max_evidence: int = 2,
                min_severity: Severity = Severity.INFO) -> str:
    def c(code: str, s: str) -> str:
        return f"{code}{s}{RESET}" if color else s

    out: List[str] = []
    n_src = len(result.sources)
    out.append(c(BOLD, "bootscope") + f"  {n_src} source{'s' if n_src != 1 else ''}, {result.lines:,} lines")
    out.append("")

    tl = result.timeline
    if tl.furthest is not None:
        out.append(c(BOLD, "Boot progress"))
        for h in tl.hits:
            mark = c(GREEN, "✓") if h.first else c(DIM, "·")
            loc = c(DIM, f"  {h.first.location}") if h.first else ""
            times = f" ×{h.count}" if h.count > 1 and h.stage.id in ("zygote", "kernel") else ""
            label = h.stage.label if h.first else c(DIM, h.stage.label)
            out.append(f"  {mark} {label}{times}{loc}")
        out.append("")

    shown = [f for f in result.findings if f.severity >= min_severity]
    blockers = sum(1 for f in shown if f.boot_blocker)
    head = f"Findings: {_summary_line(result)}"
    if blockers:
        head += f"  ({blockers} likely boot blocker{'s' if blockers != 1 else ''})"
    out.append(c(BOLD, head))
    out.append("")

    for f in shown:
        tag = c(COLORS[f.severity], f" {f.severity.name} ")
        star = c(BOLD, " ★ boot blocker") if f.boot_blocker else ""
        if f.data.get("is_root_cause"):
            star += c(BOLD, " ◆ root cause")
        times = f" ×{f.count}" if f.count > 1 else ""
        out.append(f"{tag} {c(BOLD, f.title)}{times}{star}")
        if f.evidence:
            out.append(f"  {c(DIM, 'at')}   {f.evidence[0].location}")
        out.extend(_wrap("why", _strip_ticks(f.explanation), c))
        for i, fx in enumerate(f.fix):
            out.extend(_wrap("fix" if i == 0 else "", "• " + _strip_ticks(fx), c))
        if f.snippet:
            for ln in f.snippet.splitlines():
                out.append("        " + c(GREEN, ln))
        for ev in f.evidence[:max_evidence]:
            out.append("  " + c(DIM, "log  │ " + _trim(ev.text)))
        out.append("")

    if not shown:
        out.append("Nothing suspicious found. If the device still fails, capture logs from earlier in boot "
                   "(pstore/console-ramoops or UART).")
    return "\n".join(out).rstrip() + "\n"


def _wrap(label: str, text: str, c) -> List[str]:
    indent = " " * 7
    lines = textwrap.wrap(text, width=100, subsequent_indent=indent + ("  " if text.startswith("• ") else ""))
    if not lines:
        return []
    lines[0] = f"  {c(DIM, label.ljust(4))} {lines[0]}"
    return lines


def render_markdown(result: AnalysisResult, max_evidence: int = 2,
                    min_severity: Severity = Severity.INFO) -> str:
    out: List[str] = ["# bootscope report", ""]
    out.append(f"**{len(result.sources)} sources, {result.lines:,} lines** — {_summary_line(result)}")
    out.append("")
    tl = result.timeline
    if tl.furthest is not None:
        out += ["## Boot progress", "", "| Stage | Reached | First seen |", "|---|---|---|"]
        for h in tl.hits:
            reached = "✅" + (f" ×{h.count}" if h.count > 1 and h.stage.id in ("zygote", "kernel") else "") \
                if h.first else "—"
            out.append(f"| {h.stage.label} | {reached} | {('`' + h.first.location + '`') if h.first else ''} |")
        out.append("")

    shown = [f for f in result.findings if f.severity >= min_severity]
    if shown:
        out += ["## Summary", "", "| Severity | Finding | Count | Blocker |", "|---|---|---|---|"]
        for f in shown:
            tags = ("★" if f.boot_blocker else "") + (" ◆" if f.data.get("is_root_cause") else "")
            out.append(f"| {f.severity.name} | {f.title.replace('|', '/')} | {f.count} | {tags.strip()} |")
        out += ["", "## Details", ""]
    for f in shown:
        out.append(f"### {f.severity.name}: {f.title}" + (" ★" if f.boot_blocker else "")
                   + (" ◆ root cause" if f.data.get("is_root_cause") else ""))
        out.append("")
        loc = f" — first at `{f.evidence[0].location}`" if f.evidence else ""
        out.append(f"`{f.rule_id}`{loc}" + (f", seen {f.count}×" if f.count > 1 else ""))
        out.append("")
        out.append(f.explanation)
        out.append("")
        if f.fix:
            out.append("**Fix**")
            out.append("")
            out += [f"- {fx}" for fx in f.fix]
            out.append("")
        if f.snippet:
            lang = {"te": "", "trace": "text", "backtrace": "text"}.get(f.snippet_lang, f.snippet_lang)
            out += [f"```{lang}", f.snippet, "```", ""]
        if f.evidence[:max_evidence]:
            out += ["<details><summary>Log lines</summary>", "", "```"]
            out += [_trim(e.text, 300) for e in f.evidence[:max_evidence]]
            out += ["```", "", "</details>", ""]
    if not shown:
        out.append("No problems found.")
    return "\n".join(out).rstrip() + "\n"


def render_json(result: AnalysisResult, min_severity: Severity = Severity.INFO) -> str:
    data = result.to_dict()
    data["findings"] = [f.to_dict() for f in result.findings if f.severity >= min_severity]
    return json.dumps(data, indent=2) + "\n"


def render(result: AnalysisResult, fmt: str, **kw) -> str:
    if fmt == "json":
        return render_json(result, min_severity=kw.get("min_severity", Severity.INFO))
    if fmt in ("md", "markdown"):
        return render_markdown(result, max_evidence=kw.get("max_evidence", 2),
                               min_severity=kw.get("min_severity", Severity.INFO))
    return render_text(result, **kw)


__all__ = ["render", "render_text", "render_markdown", "render_json", "Finding"]
