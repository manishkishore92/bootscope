"""Dynamic linker failures: missing blobs, symbol mismatches, namespaces."""

from __future__ import annotations

import os
import re
from typing import Optional

from ..models import LogLine, Severity
from .base import RegexRule

PARTITIONS = ("odm", "vendor", "system_ext", "product", "system")


def partition_of(path: Optional[str]) -> Optional[str]:
    if not path or not path.startswith("/"):
        return None
    if path.startswith("/system/vendor/"):
        return "vendor"
    first = path.split("/")[1]
    return first if first in PARTITIONS else None


def blob_path(lib: str, requester: Optional[str]) -> str:
    """Best guess for the proprietary-files.txt entry of a missing library."""
    if lib.startswith("/"):
        return lib.lstrip("/")
    partition = partition_of(requester) or "vendor"
    libdir = "lib" if requester and re.search(r"/lib/", requester) else "lib64"
    sub = "hw/" if lib.endswith("-impl.so") or (requester and "/hw/" in requester and "/lib" in requester) else ""
    return f"{partition}/{libdir}/{sub}{lib}"


def is_interface_lib(lib: str) -> bool:
    return bool(re.match(r"(android\.hardware|android\.hidl|android\.system)\..*\.so$", lib))


class MissingLibraryRule(RegexRule):
    id = "linker.missing-lib"
    category = "blobs"
    description = "A binary or dlopen() needs a shared library that is not on the device"
    needles = ("not found",)
    pattern = re.compile(
        r'(?:CANNOT LINK EXECUTABLE "(?P<exe>[^"]+)"|dlopen failed): library "(?P<lib>[^"]+)" not found'
        r'(?:: needed by (?P<needed_by>main executable|\S+))?'
    )

    def on_match(self, m, line: LogLine) -> None:
        lib = m.group("lib")
        needed_by = m.group("needed_by")
        if needed_by == "main executable":
            needed_by = None
        requester = needed_by or m.group("exe")
        who = m.group("exe") or "a dlopen() caller"
        blob = blob_path(lib, requester)
        base = os.path.basename(lib)
        if is_interface_lib(base):
            fix = [
                f"`{base}` is an AOSP interface library: build it instead of copying a blob, "
                f"e.g. `PRODUCT_PACKAGES += {base[:-3]}`",
                f"If your ROM no longer ships this HIDL version, add a compat/shim or use the stock blob "
                f"as `{blob}`",
            ]
        else:
            fix = [
                f"Find it in the stock firmware dump: `find <dump> -name {base}`",
                f"Add `{blob}` to `proprietary-files.txt` and re-run `extract-files.sh`",
                "If it lives in another partition on stock, keep that partition in the path; "
                "check 32/64-bit with `file` (lib vs lib64)",
                f"Check what else it needs: `readelf -d {base} | grep NEEDED`",
            ]
        f = self.emit(
            f"{lib}|{requester}",
            line,
            title=f"Missing library {base}",
            severity=Severity.ERROR,
            explanation=f"{who} could not start because `{lib}` is not on the device"
            + (f" (needed by `{needed_by}`)." if needed_by else "."),
            fix=fix,
            data={"blob": None if is_interface_lib(base) else blob, "lib": lib, "requester": requester},
        )
        if line.pid is not None:
            f.data.setdefault("pids", []).append(line.pid)


class MissingSymbolRule(RegexRule):
    id = "linker.missing-symbol"
    category = "blobs"
    description = "A library is present but exports a different ABI than its caller expects"
    needles = ("cannot locate symbol",)
    pattern = re.compile(
        r'(?:CANNOT LINK EXECUTABLE "(?P<exe>[^"]+)": )?cannot locate symbol "(?P<sym>[^"]+)" '
        r'referenced by "(?P<lib>[^"]+)"'
    )

    def on_match(self, m, line: LogLine) -> None:
        sym, lib = m.group("sym"), m.group("lib")
        self.emit(
            f"{sym}|{lib}",
            line,
            title=f"Missing symbol in {os.path.basename(lib)}",
            severity=Severity.ERROR,
            explanation=(
                f"`{lib}` expects the symbol `{sym}`, which no loaded library provides. "
                "Usually the blobs come from different firmware versions, or a blob expects "
                "a function your ROM's framework no longer has."
            ),
            fix=[
                f"Demangle it to see the API: `echo '{sym}' | c++filt`",
                "Take all related blobs from the same stock firmware build",
                "If the symbol was removed from AOSP, add a shim library that provides it and "
                "load it with `LD_PRELOAD` in the service .rc, or rename it with "
                "`blob_fixup` + `patchelf --add-needed`",
            ],
            data={"symbol": sym, "lib": lib},
        )


class NamespaceRule(RegexRule):
    id = "linker.namespace"
    category = "blobs"
    description = "A library exists but the linker namespace forbids loading it"
    needles = ("is not accessible for the namespace",)
    pattern = re.compile(
        r'library "(?P<lib>[^"]+)"(?: \[[^\]]*\])? needed or dlopened by "(?P<by>[^"]+)" '
        r'is not accessible for the namespace "(?P<ns>[^"]+)"'
    )

    def on_match(self, m, line: LogLine) -> None:
        lib, by, ns = m.group("lib"), m.group("by"), m.group("ns")
        self.emit(
            f"{lib}|{ns}",
            line,
            title=f"Linker namespace blocks {os.path.basename(lib)}",
            severity=Severity.ERROR,
            explanation=(
                f"`{by}` tried to load `{lib}`, but it is not visible in the `{ns}` namespace. "
                "Vendor and system libraries are isolated since Treble."
            ),
            fix=[
                "Move the blob to the partition of the code that loads it (vendor <-> system)",
                "For an app/framework caller, list it in `public.libraries*.txt` on the right partition",
                "Prefer a VNDK/LLNDK or a stable interface over loosening the namespace",
            ],
            data={"lib": lib, "namespace": ns},
        )


def build():
    return [MissingLibraryRule(), MissingSymbolRule(), NamespaceRule()]
