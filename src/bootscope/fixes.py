"""Write the fixes bootscope drafted into files you can review and copy
into your device tree: sepolicy, proprietary-files.txt and manifest entries."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Dict, List

from .engine import AnalysisResult

README = """Drafted by bootscope from your logs. Review before using:

- sepolicy/*.te        allow rules per domain. Never allow generic labels
                       (default_prop, vendor_file, ...): label the target instead.
- sepolicy/file_contexts, genfs_contexts, property_contexts
                       labels for binaries/properties that had none.
- proprietary-files.txt  blobs that were missing at runtime. Check 32/64-bit
                       and the partition against your stock dump.
- manifest.xml         VINTF entries for HALs clients asked for. Only add the
                       ones this device really implements.
"""


def emit_fixes(result: AnalysisResult, outdir: str) -> List[Path]:
    out = Path(outdir)
    te: Dict[str, "OrderedDict[str, None]"] = {}
    file_contexts: "OrderedDict[str, None]" = OrderedDict()
    prop_contexts: "OrderedDict[str, None]" = OrderedDict()
    genfs_contexts: "OrderedDict[str, None]" = OrderedDict()
    blobs: "OrderedDict[str, None]" = OrderedDict()
    manifest: "OrderedDict[str, None]" = OrderedDict()

    for f in result.findings:
        d = f.data
        if d.get("decl"):
            te.setdefault("bootscope_types", OrderedDict())[d["decl"]] = None
        if d.get("allow"):
            te.setdefault(d["stype"], OrderedDict())[d["allow"]] = None
        if d.get("te"):
            te.setdefault(d["domain"], OrderedDict())
            # Declarations go first.
            te[d["domain"]] = OrderedDict([(d["te"], None)] + list(te[d["domain"]].items()))
        if d.get("file_contexts"):
            file_contexts[d["file_contexts"]] = None
        if d.get("genfs_contexts"):
            genfs_contexts[d["genfs_contexts"]] = None
        if d.get("property_contexts"):
            prop_contexts[d["property_contexts"]] = None
        if d.get("blob"):
            blobs[d["blob"]] = None
        if d.get("manifest"):
            manifest[d["manifest"]] = None

    written: List[Path] = []

    def write(rel: str, body: str) -> None:
        path = out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        written.append(path)

    for domain, lines in sorted(te.items()):
        header = ("# Types drafted by bootscope to replace generic labels\n" if domain == "bootscope_types"
                  else f"# Drafted by bootscope for domain {domain}\n")
        write(f"sepolicy/{domain}.te", header + "\n".join(lines) + "\n")
    if file_contexts:
        write("sepolicy/file_contexts", "\n".join(file_contexts) + "\n")
    if genfs_contexts:
        write("sepolicy/genfs_contexts", "\n".join(genfs_contexts) + "\n")
    if prop_contexts:
        write("sepolicy/property_contexts", "\n".join(prop_contexts) + "\n")
    if blobs:
        write("proprietary-files.txt", "# Missing at runtime (found by bootscope)\n" + "\n".join(sorted(blobs)) + "\n")
    if manifest:
        body = "\n".join("    " + block.replace("\n", "\n    ") for block in manifest)
        write("manifest.xml", f'<manifest version="1.0" type="device">\n{body}\n</manifest>\n')
    if written:
        write("README.txt", README)
    return written
