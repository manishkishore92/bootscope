"""init: services that crash, cannot start, rc errors, properties, reboots."""

from __future__ import annotations

import os
import re

from ..models import LogLine, Severity
from .base import SIGNALS, RegexRule, SimpleRule

# Services whose death ends the boot (or reboots the device).
CRITICAL_SERVICES = {
    "servicemanager", "hwservicemanager", "vndservicemanager", "zygote", "zygote64",
    "zygote_secondary", "surfaceflinger", "vold", "keystore2", "apexd", "ueventd",
    "logd", "lmkd", "netd", "system_suspend",
}


def domain_name(binary: str) -> str:
    base = os.path.basename(binary)
    base = re.sub(r"@\d+(\.\d+)*", "", base)
    base = re.sub(r"[^A-Za-z0-9]+", "_", base).strip("_").lower()
    for prefix in ("android_hardware_", "vendor_"):
        if base.startswith(prefix):
            base = "hal_" + base[len(prefix):]
    base = base.replace("_service", "").replace("_default", "")
    return base or "my_service"


class ServiceExitRule(RegexRule):
    id = "init.service-exit"
    category = "init"
    description = "Services that exit with an error or die from a signal, with crash-loop detection"
    needles = ("Service '",)
    pattern = re.compile(
        r"Service '(?P<svc>[^']+)' \(pid (?P<pid>\d+)\) (?:"
        r"exited with status (?P<status>\d+)|killed by signal (?P<sig>\d+)|received signal (?P<rsig>\d+))"
    )

    def on_match(self, m, line: LogLine) -> None:
        svc = m.group("svc")
        status, sig = m.group("status"), m.group("sig") or m.group("rsig")
        if status == "0":
            return  # oneshot services exit 0 normally
        how = f"status {status}" if status else f"signal {sig} ({SIGNALS.get(sig, '?')})"
        f = self.emit(
            svc, line,
            title=f"Service '{svc}' died",
            severity=Severity.WARNING,
            explanation="",
            fix=[
                f"Look at its own log tag and any tombstone just before {line.location}",
                f"Run it by hand to see the error: `adb shell /path/to/{svc}` "
                "(path from its .rc file)",
                "If it is a HAL, check for a missing library or SELinux denial for its domain "
                "(bootscope reports those separately)",
            ],
            boot_blocker=svc in CRITICAL_SERVICES,
        )
        f.data.setdefault("exits", []).append(how)
        f.data.setdefault("pids", []).append(int(m.group("pid")))

    def finish(self):
        for f in self._findings.values():
            exits = f.data.get("exits", [])
            svc = f.key
            last = exits[-1] if exits else "an error"
            if f.count >= 3:
                f.severity = Severity.ERROR
                f.title = f"Service '{svc}' is crash-looping"
            if svc in CRITICAL_SERVICES:
                f.severity = Severity.CRITICAL
            f.explanation = (
                f"init saw `{svc}` exit {f.count} time(s), last with {last}. "
                "init restarts it each time"
                + (", and this service is required for boot." if svc in CRITICAL_SERVICES else ".")
            )
        return super().finish()


class MissingBinaryRule(RegexRule):
    id = "init.exec-failed"
    category = "init"
    description = "init could not exec a service binary (missing, not executable, wrong arch)"
    needles = ("Cannot find '", "cannot execv(")
    pattern = re.compile(
        r"(?:Cannot find '(?P<p1>[^']+)'|cannot execv\('(?P<p2>[^']+)'\))"
        r"(?:.*?: (?P<err>No such file or directory|Permission denied|Exec format error))?"
    )

    def on_match(self, m, line: LogLine) -> None:
        path = m.group("p1") or m.group("p2")
        err = m.group("err") or "No such file or directory"
        if err == "Permission denied":
            why = "it exists but cannot be executed: wrong file mode or SELinux label"
            fix = ["Make sure it is installed with mode 0755",
                   f"Label it in `file_contexts`: `{path}  u:object_r:{domain_name(path)}_exec:s0`"]
        elif err == "Exec format error":
            why = "it is built for a different CPU architecture or is not an ELF/script"
            fix = [f"Check it with `file {os.path.basename(path)}` and take the right 32/64-bit build"]
        else:
            why = "the file is not on the device"
            fix = [f"Add `{path.lstrip('/')}` to `proprietary-files.txt` (or `PRODUCT_PACKAGES` if built from source)",
                   "Or remove/disable the service in its .rc if this device does not need it"]
        self.emit(
            path, line,
            title=f"init cannot start {os.path.basename(path)}",
            severity=Severity.ERROR,
            explanation=f"init tried to start `{path}`, but {why}.",
            fix=fix,
            data={"blob": path.lstrip("/") if "No such" in err and partition_ok(path) else None},
        )


def partition_ok(path: str) -> bool:
    return path.startswith(("/vendor/", "/odm/"))


class NoDomainRule(RegexRule):
    id = "init.no-domain"
    category = "selinux"
    description = "A service binary has no SELinux domain transition"
    needles = ("has incorrect label or no domain transition",)
    pattern = re.compile(
        r"(?:Could not start service '(?P<svc>[^']+)'.*?)?File (?P<path>\S+?)\s*\(labeled \"(?P<label>[^\"]+)\"\) "
        r"has incorrect label or no domain transition"
    )

    def on_match(self, m, line: LogLine) -> None:
        path = m.group("path")
        dom = domain_name(path)
        te = (
            f"type {dom}, domain;\n"
            f"type {dom}_exec, exec_type, vendor_file_type, file_type;\n"
            f"init_daemon_domain({dom})"
        )
        fc = f"{path}    u:object_r:{dom}_exec:s0"
        svc = m.group("svc") or os.path.basename(path)
        self.emit(
            path, line,
            title=f"No SELinux domain for service '{svc}'",
            severity=Severity.ERROR,
            explanation=(
                f"`{path}` is labeled `{m.group('label')}`, so init has no rule to move it into its own "
                "domain and refuses to start it."
            ),
            fix=[f"Add to `file_contexts`: `{fc}`",
                 f"Create `sepolicy/{dom}.te` with the snippet below, then add rules from its denials",
                 "If it is a HAL, use the matching `hal_<name>_default` domain from AOSP instead of a new one"],
            snippet=te,
            snippet_lang="te",
            data={"domain": dom, "te": te, "file_contexts": fc},
        )


def build():
    return [
        ServiceExitRule(),
        MissingBinaryRule(),
        NoDomainRule(),
        SimpleRule(
            id="init.critical-process",
            category="init",
            description="A critical service crashed repeatedly and init rebooted to bootloader/recovery",
            needles=("exited", "times in"),
            pattern=r"(?:critical process|process with updatable components) '(?P<svc>[^']+)' exited "
                    r"(?P<n>\d+) times in (?P<mins>\d+) minutes",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="Critical process '{svc}' keeps crashing (init gives up)",
            explanation="`{svc}` died {n} times in {mins} minutes, so init stopped the boot and "
                        "rebooted into bootloader or recovery. This is the usual cause of "
                        "'boots straight to fastboot'.",
            fix=["Find why `{svc}` dies: look for its tombstone, missing library or SELinux denial earlier in the log",
                 "To keep the device up while debugging, remove `critical` from its .rc temporarily"],
            key="{svc}",
        ),
        SimpleRule(
            id="init.rc-command-failed",
            category="init",
            description="A command in an .rc file failed",
            needles=("action=", "failed"),
            pattern=r"Command '(?P<cmd>.*?)' action=(?P<action>.*?) \((?P<file>[^)]*?):(?P<lineno>\d+)\)"
                    r".*?failed: (?P<err>.*)$",
            severity=Severity.WARNING,
            title="rc command failed: {cmd}",
            explanation="`{cmd}` in `{file}` line {lineno} (on `{action}`) failed: {err}.",
            fix=["Check that the path or property it touches exists on this device",
                 "A `Permission denied` here usually means a `vendor_init` SELinux denial"],
            key="{file}:{lineno}",
        ),
        SimpleRule(
            id="init.rc-parse-error",
            category="init",
            description="Syntax errors in .rc files",
            needles=(".rc: ",),
            pattern=r"init: (?P<file>/\S+\.rc): (?P<lineno>\d+): (?P<err>.+)$",
            severity=Severity.WARNING,
            title="rc parse error in {file}",
            explanation="init could not parse `{file}` line {lineno}: {err}. The rest of that section is ignored.",
            fix=["Fix the syntax at that line; old ROM rc files often use keywords removed in newer Android"],
            key="{file}:{lineno}",
        ),
        SimpleRule(
            id="init.property-denied",
            category="init",
            description="Property writes rejected by init",
            needles=("Unable to set property",),
            pattern=r"Unable to set property ['\"](?P<prop>[^'\"]+)['\"] to ['\"](?P<val>[^'\"]*)['\"]"
                    r" from uid:(?P<uid>\d+).*?pid:(?P<pid>\d+)(?:\s*\((?P<proc>[^)]*)\))?: (?P<err>.+)$",
            severity=Severity.WARNING,
            title="Property {prop} could not be set",
            explanation="pid {pid}{proc} tried to set `{prop}={val}` and init refused: {err}.",
            fix=["SELinux check failed: label the property in `property_contexts` and grant `set_prop()` "
                 "to the caller's domain",
                 "Read-only property already set: something else (often build.prop or the bootloader) set it first"],
            key="{prop}",
            prepare=lambda v: {**v, "proc": f" ({v['proc']})" if v.get("proc") else ""},
        ),
        SimpleRule(
            id="init.reboot-reason",
            category="init",
            description="Why the device rebooted or shut down",
            needles=("sys.powerctl", "shutdown_command", "Restarting system with command"),
            pattern=r"(?:Received sys\.powerctl='(?P<a>[^']*)'|Got shutdown_command '(?P<b>[^']*)'|"
                    r"Restarting system with command '(?P<c>[^']*)')",
            severity=Severity.INFO,
            title="Reboot requested: {reason}",
            explanation="The device rebooted with reason `{reason}`.{note}",
            fix=["Read the lines just before this one for the cause"],
            key="{reason}",
            prepare=lambda v: _reboot(v),
        ),
    ]


BAD_REBOOT = ("fs_mgr", "mount", "init_user0", "vold", "panic", "watchdog", "failed",
              "bootloader", "recovery", "apex", "verity")


def _reboot(values):
    reason = values.get("a") or values.get("b") or values.get("c") or "(none)"
    values["reason"] = reason
    values["note"] = ""
    if any(b in reason.lower() for b in BAD_REBOOT):
        values["_severity"] = Severity.ERROR
        values["_blocker"] = True
        values["note"] = (" Unless you asked for this reboot yourself, the system rebooted "
                          "because something failed during boot.")
    return values
