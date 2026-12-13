"""Pull logs straight from a connected device with adb."""

from __future__ import annotations

import shutil
import subprocess
import sys
from typing import List, Optional, Tuple

# (source name, adb args). The su variants are tried when the plain one
# returns nothing, which happens on user builds.
COMMANDS: List[Tuple[str, List[str], Optional[List[str]]]] = [
    ("adb:logcat", ["logcat", "-b", "all", "-d"], None),
    ("adb:dmesg", ["shell", "dmesg"], ["shell", "su", "-c", "dmesg"]),
    ("adb:pstore",
     ["shell", "cat /sys/fs/pstore/console-ramoops* /proc/last_kmsg 2>/dev/null"],
     ["shell", "su", "-c", "'cat /sys/fs/pstore/console-ramoops* /proc/last_kmsg 2>/dev/null'"]),
]


class AdbError(Exception):
    pass


def _run(base: List[str], args: List[str], timeout: int) -> str:
    try:
        proc = subprocess.run(base + args, capture_output=True, text=True, errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return ""
    if proc.returncode != 0:
        return ""
    out = proc.stdout
    if "Permission denied" in out[:200] or "not found" in out[:80]:
        return ""
    return out


def collect(serial: Optional[str] = None, timeout: int = 120) -> List[Tuple[str, List[str]]]:
    adb = shutil.which("adb")
    if not adb:
        raise AdbError("adb not found in PATH. Install Android platform-tools.")
    base = [adb] + (["-s", serial] if serial else [])
    state = subprocess.run(base + ["get-state"], capture_output=True, text=True)
    if state.returncode != 0:
        raise AdbError("no device: " + (state.stderr.strip() or "adb get-state failed"))
    sources = []
    for name, args, fallback in COMMANDS:
        text = _run(base, args, timeout)
        if not text.strip() and fallback:
            text = _run(base, fallback, timeout)
        if text.strip():
            sources.append((name, text.splitlines()))
        else:
            print(f"bootscope: could not read {name} (needs root?)", file=sys.stderr)
    return sources
