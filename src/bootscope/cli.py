"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .engine import analyze
from .fixes import emit_fixes
from .loader import LoadError, iter_lines, sources_from_paths
from .models import Severity
from .report import render
from .rules import default_rules
from .rules.selinux import parse_denial, policy_line

SUBCOMMANDS = {"analyze", "selinux", "rules", "-h", "--help", "--version"}

EPILOG = """examples:
  bootscope logcat.txt dmesg.txt
  bootscope bugreport-*.zip --format markdown -o report.md
  bootscope --adb --emit-fixes fixes/
  adb logcat -d | bootscope -
  bootscope selinux logcat.txt > device.te
"""


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bootscope",
        description="Boot and crash log analyzer for Android ROM and kernel maintainers.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"bootscope {__version__}")
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("analyze", help="analyze logs (default command)", epilog=EPILOG,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("paths", nargs="*", help="log files, folders, bugreport .zip, .gz, or - for stdin")
    a.add_argument("--adb", action="store_true", help="pull logcat, dmesg and pstore from a connected device")
    a.add_argument("-s", "--serial", help="adb device serial")
    a.add_argument("-f", "--format", choices=["text", "markdown", "md", "json"], default="text")
    a.add_argument("-o", "--output", help="write the report to this file")
    a.add_argument("--min-severity", type=_severity, default=Severity.INFO, metavar="LEVEL",
                   help="hide findings below LEVEL (info, warning, error, critical)")
    a.add_argument("--fail-on", type=_severity, metavar="LEVEL",
                   help="exit with status 1 if any finding is at LEVEL or above (for CI)")
    a.add_argument("--emit-fixes", metavar="DIR",
                   help="write drafted sepolicy, proprietary-files.txt and manifest entries to DIR")
    a.add_argument("--evidence", type=int, default=2, metavar="N", help="log lines to show per finding")
    a.add_argument("--color", choices=["auto", "always", "never"], default="auto")

    s = sub.add_parser("selinux", help="turn AVC denials into .te rules (like audit2allow)")
    s.add_argument("paths", nargs="*", default=["-"])

    sub.add_parser("rules", help="list the detection rules")
    return p


def _use_color(choice: str, stream) -> bool:
    if choice == "always":
        return True
    if choice == "never" or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def cmd_analyze(args) -> int:
    sources = []
    if args.adb:
        from .adb import AdbError, collect
        try:
            sources.extend(collect(args.serial))
        except AdbError as exc:
            print(f"bootscope: {exc}", file=sys.stderr)
            return 2
    paths = list(args.paths)
    if not paths and not args.adb:
        if sys.stdin.isatty():
            print("bootscope: give log files, a bugreport zip, '-' for stdin, or --adb", file=sys.stderr)
            return 2
        paths = ["-"]
    try:
        all_sources = list(sources) + list(sources_from_paths(paths))
        result = analyze(iter_lines(all_sources))
    except LoadError as exc:
        print(f"bootscope: {exc}", file=sys.stderr)
        return 2

    if result.lines == 0:
        print("bootscope: no readable log lines in the input", file=sys.stderr)
        return 2

    stream = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    try:
        stream.write(render(
            result, args.format,
            color=_use_color(args.color, stream) if args.format == "text" else False,
            max_evidence=args.evidence,
            min_severity=args.min_severity,
        ))
    finally:
        if args.output:
            stream.close()

    if args.emit_fixes:
        written = emit_fixes(result, args.emit_fixes)
        msg = f"wrote {len(written)} file(s) to {args.emit_fixes}" if written else "no fixes to write"
        print(f"bootscope: {msg}", file=sys.stderr)

    if args.fail_on is not None and result.at_least(args.fail_on):
        return 1
    return 0


def cmd_selinux(args) -> int:
    groups = {}
    try:
        for line in iter_lines(sources_from_paths(args.paths)):
            d = parse_denial(line.text)
            if d:
                groups.setdefault(d.stype, {}).setdefault((d.ttype, d.tclass), set()).update(d.perms)
    except LoadError as exc:
        print(f"bootscope: {exc}", file=sys.stderr)
        return 2
    if not groups:
        print("# no avc denials found", file=sys.stderr)
        return 0
    for stype in sorted(groups):
        print(f"# ---- {stype}.te ----")
        for (ttype, tclass), perms in sorted(groups[stype].items()):
            print(policy_line(stype, ttype, tclass, sorted(perms)))
        print()
    return 0


def cmd_rules(_args) -> int:
    rules = default_rules()
    width = max(len(r.id) for r in rules)
    for r in sorted(rules, key=lambda r: (r.category, r.id)):
        print(f"{r.id.ljust(width)}  {r.category:<8}  {r.description}")
    print(f"{'boot.soft-loop'.ljust(width)}  {'boot':<8}  Framework restarting repeatedly without finishing boot")
    print(f"{'boot.hard-loop'.ljust(width)}  {'boot':<8}  Several kernel boots in one log (device resetting)")
    print(f"{'boot.stalled'.ljust(width)}  {'boot':<8}  The last boot stage reached, with what to check next")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv and not sys.stdin.isatty():
        argv = ["analyze", "-"]  # `adb logcat -d | bootscope`
    elif argv and argv[0] not in SUBCOMMANDS:
        argv.insert(0, "analyze")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 2
    try:
        return {"analyze": cmd_analyze, "selinux": cmd_selinux, "rules": cmd_rules}[args.command](args)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
