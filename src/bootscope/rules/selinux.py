"""SELinux AVC denials -> grouped findings with ready-to-review .te rules."""

from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass
from typing import List, Optional, Tuple

from ..models import LogLine, Severity
from .base import Rule

AVC_RE = re.compile(
    r"avc:\s+denied\s+\{\s*(?P<perms>[^}]*?)\s*\}\s+for\s+(?P<body>.*?)"
    r"\bscontext=(?P<scontext>\S+)\s+tcontext=(?P<tcontext>\S+)\s+tclass=(?P<tclass>\S+)"
    r"(?:\s+permissive=(?P<permissive>\d))?"
)
FIELD_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')

# Labels that are too broad to grant access to. Allowing them usually trips
# a neverallow or opens far more than needed: label the target instead.
GENERIC_TARGETS = {
    "default_prop", "vendor_default_prop", "default_android_service",
    "default_android_hwservice", "default_android_vndservice", "unlabeled",
    "device", "sysfs", "proc", "vendor_file", "system_file", "system_data_file",
    "vendor_data_file", "tmpfs", "rootfs", "kernel", "debugfs",
}

# Denials in these domains can stop boot outright when enforcing.
CORE_DOMAINS = {
    "init", "vendor_init", "ueventd", "vold", "servicemanager", "hwservicemanager",
    "vndservicemanager", "zygote", "system_server", "surfaceflinger", "kernel",
}

PROP_READ_PERMS = {"read", "open", "getattr", "map"}

# How to declare a specific type that replaces a generic one.
TYPE_DECL = {
    "sysfs": "type {t}, sysfs_type, fs_type;",
    "proc": "type {t}, proc_type, fs_type;",
    "device": "type {t}, dev_type;",
    "vendor_file": "type {t}, vendor_file_type, file_type;",
    "vendor_data_file": "type {t}, file_type, data_file_type;",
    "system_data_file": "type {t}, file_type, data_file_type;",
}


def context_type(ctx: str) -> str:
    parts = ctx.split(":")
    return parts[2] if len(parts) >= 3 else ctx


@dataclass(frozen=True)
class Denial:
    perms: Tuple[str, ...]
    scontext: str
    tcontext: str
    tclass: str
    permissive: Optional[bool]
    fields: Tuple[Tuple[str, str], ...]

    @property
    def stype(self) -> str:
        return context_type(self.scontext)

    @property
    def ttype(self) -> str:
        return context_type(self.tcontext)

    def field(self, name: str) -> Optional[str]:
        for k, v in self.fields:
            if k == name:
                return v
        return None


def parse_denial(text: str) -> Optional[Denial]:
    m = AVC_RE.search(text)
    if not m:
        return None
    fields = tuple((k, v.strip('"')) for k, v in FIELD_RE.findall(m.group("body")))
    permissive = m.group("permissive")
    return Denial(
        perms=tuple(sorted(m.group("perms").split())),
        scontext=m.group("scontext"),
        tcontext=m.group("tcontext"),
        tclass=m.group("tclass"),
        permissive=None if permissive is None else permissive == "1",
        fields=fields,
    )


def policy_line(stype: str, ttype: str, tclass: str, perms: List[str]) -> str:
    perms = sorted(set(perms))
    if tclass == "property_service" and perms == ["set"]:
        return f"set_prop({stype}, {ttype})"
    if tclass == "file" and ttype.endswith("_prop") and set(perms) <= PROP_READ_PERMS:
        return f"get_prop({stype}, {ttype})"
    perm_txt = perms[0] if len(perms) == 1 else "{ " + " ".join(perms) + " }"
    return f"allow {stype} {ttype}:{tclass} {perm_txt};"


def suggest_prop_label(prop: str) -> Tuple[str, str]:
    """persist.vendor.camera.foo -> ('persist.vendor.camera.', 'vendor_camera_prop')"""
    parts = prop.split(".")
    lead = []
    while parts and parts[0] in ("persist", "ro", "ctl"):
        lead.append(parts.pop(0))
    if len(parts) >= 2 and parts[0] == "vendor":
        core = parts[:2]
    else:
        core = parts[:2] if len(parts) > 2 else parts[:1]
    prefix = ".".join(lead + core) + "."
    type_name = "_".join(p for p in core if p).replace("-", "_") + "_prop"
    if not type_name.startswith("vendor_"):
        type_name = "vendor_" + type_name
    return prefix, type_name


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def suggest_file_label(ttype: str, denials) -> Optional[Tuple[str, str, str]]:
    """Propose a specific label for a file behind a generic type.

    Returns (contexts file, entry, new type) or None."""
    path = next((d.field("path") for d in denials if d.field("path")), None)
    name = next((d.field("name") for d in denials if d.field("name")), None)
    dev = next((d.field("dev") for d in denials if d.field("dev")), None)
    if ttype == "sysfs" or (path or "").startswith("/sys/"):
        if path and path.startswith("/sys/"):
            node = path[len("/sys"):]
            parent = node.rstrip("/").rsplit("/", 1)[0]
            new_type = "sysfs_" + _slug(parent.rsplit("/", 1)[-1] or "node")
            return "genfs_contexts", f"genfscon sysfs {parent} u:object_r:{new_type}:s0", new_type
        return None
    if ttype == "proc" and path and path.startswith("/proc/"):
        new_type = "proc_" + _slug(path.rsplit("/", 1)[-1])
        return "genfs_contexts", f"genfscon proc {path[len('/proc'):]} u:object_r:{new_type}:s0", new_type
    if ttype == "device" and name:
        node = path if path and path.startswith("/dev/") else f"/dev/{name}"
        if dev in (None, "tmpfs", "devtmpfs") or node.startswith("/dev/"):
            new_type = _slug(name) + "_device"
            return "file_contexts", f"{node}    u:object_r:{new_type}:s0", new_type
    if path and ttype in ("vendor_file", "vendor_data_file", "system_data_file"):
        new_type = _slug(path.rsplit("/", 1)[-1]) + ("_exec" if "/bin/" in path else "_file")
        return "file_contexts", f"{path}    u:object_r:{new_type}:s0", new_type
    return None


class SelinuxDenialRule(Rule):
    id = "selinux.avc"
    category = "selinux"
    description = "Groups AVC denials by source, target and class and drafts .te rules"
    needles = ("avc:",)

    def __init__(self) -> None:
        super().__init__()
        self._groups: "OrderedDict[Tuple[str, str, str], dict]" = OrderedDict()

    def feed(self, line: LogLine) -> None:
        if "avc:" not in line.text or "denied" not in line.text:
            return
        d = parse_denial(line.text)
        if d is None:
            return
        key = (d.stype, d.ttype, d.tclass)
        g = self._groups.setdefault(
            key, {"perms": set(), "lines": [], "count": 0, "enforcing": False, "denials": []}
        )
        g["perms"].update(d.perms)
        g["count"] += 1
        if d.permissive is False:
            g["enforcing"] = True
        if len(g["lines"]) < 3 and line not in g["lines"]:
            g["lines"].append(line)
        if len(g["denials"]) < 20:
            g["denials"].append(d)

    def finish(self):
        for (stype, ttype, tclass), g in self._groups.items():
            perms = sorted(g["perms"])
            rule = policy_line(stype, ttype, tclass, perms)
            enforcing = g["enforcing"]
            names = sorted({n for d in g["denials"] for n in
                            filter(None, (d.field("path"), d.field("name"), d.field("property"),
                                          d.field("interface")))})
            target_hint = f" on {', '.join(names[:3])}" if names else ""

            fix = []
            data = {"stype": stype, "ttype": ttype, "tclass": tclass, "perms": perms}
            new_type = decl = None

            if ttype in GENERIC_TARGETS:
                fix.append(f"`{ttype}` is a generic label: allowing it will likely hit a neverallow. "
                           "Give the target its own type and allow that instead (drafted below).")
                prop = next((d.field("property") for d in g["denials"] if d.field("property")), None)
                if prop:
                    prefix, new_type = suggest_prop_label(prop)
                    decl = f"vendor_internal_prop({new_type})"
                    entry = f"{prefix}    u:object_r:{new_type}:s0"
                    fix.append(f"Add to `property_contexts`: `{entry}`")
                    data["property_contexts"] = entry
                else:
                    label = suggest_file_label(ttype, g["denials"])
                    if label:
                        kind, entry, new_type = label
                        decl = TYPE_DECL.get(ttype, "type {t}, file_type;").format(t=new_type)
                        fix.append(f"Add to `{kind}`: `{entry}`")
                        data[kind] = entry
                if ttype in ("default_android_service", "default_android_hwservice"):
                    fix.append("Add the service name to `service_contexts` / `hwservice_contexts` with its own type")

            rule = policy_line(stype, new_type or ttype, tclass, perms)
            data["allow"] = rule
            if decl:
                data["decl"] = decl
            snippet = (decl + "\n" + rule) if decl else rule
            fix.append(f"Add {'these lines' if decl else 'the rule below'} to `sepolicy/{stype}.te`"
                       + (" (type declarations can go in `file.te` / `property.te`)" if decl else ""))

            blocker = enforcing and stype in CORE_DOMAINS
            mode = "enforcing" if enforcing else "permissive (logged only)"
            explanation = (
                f"`{stype}` was denied {{{' '.join(perms)}}} on `{ttype}` ({tclass}){target_hint}, "
                f"{g['count']} time(s), {mode}."
            )
            if not enforcing:
                explanation += " It did not block anything yet, but will once SELinux is enforcing."
            self.emit(
                f"{stype}|{ttype}|{tclass}", None,
                evidence=g["lines"],
                title=f"SELinux: {stype} -> {ttype}:{tclass}",
                severity=Severity.ERROR if enforcing else Severity.WARNING,
                explanation=explanation,
                fix=fix,
                boot_blocker=blocker,
                snippet=snippet,
                snippet_lang="te",
                data=data,
            ).count = g["count"]
        return super().finish()


def build():
    return [SelinuxDenialRule()]
