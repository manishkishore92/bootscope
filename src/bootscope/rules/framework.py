"""Userspace crashes and HAL plumbing: tombstones, Java exceptions,
system_server restarts, VINTF manifest problems."""

from __future__ import annotations

import os
import re

from ..models import LogLine, Severity
from .base import RegexRule, SimpleRule, WindowRule

CRITICAL_PROCS = {
    "system_server", "surfaceflinger", "zygote", "zygote64", "app_process", "app_process64",
    "servicemanager", "hwservicemanager", "vndservicemanager", "vold", "init", "keystore2",
}
BLOCKING_APPS = {"com.android.systemui", "com.android.phone", "com.android.settings"}


class TombstoneRule(WindowRule):
    id = "crash.native"
    category = "crash"
    description = "Native crashes (tombstones / debuggerd output) with signal, abort message and backtrace"
    window = 100
    needles = (">>> ", "*** *** ***")
    trigger = re.compile(
        r"pid: (?P<pid>\d+), tid: (?P<tid>\d+), name: (?P<thread>.*?)\s+>>> (?P<proc>.+?) <<<"
        r"|(?P<banner>\*\*\* \*\*\* \*\*\* \*\*\* \*\*\* \*\*\*)"
    )
    SIG_RE = re.compile(r"signal (?P<signo>\d+) \((?P<sig>SIG\w+)\), code (?P<code>-?\d+) \((?P<codename>[^)]*)\)"
                        r"(?:, fault addr (?P<addr>\S+))?")
    ABORT_RE = re.compile(r"Abort message: '(?P<msg>.*)'")
    FRAME_RE = re.compile(r"#(?P<n>\d\d) pc (?P<pc>[0-9a-f]+)\s+(?P<lib>\S+)(?: \((?!BuildId)(?P<fn>.+?)\))?(?: \(BuildId|$|\s)")
    MISSING_RE = re.compile(r"(?:CANNOT LINK|library \"[^\"]+\" not found)")

    def restarts(self, state, m):
        # The banner line comes before the pid line of the same tombstone.
        if m.group("banner"):
            return True
        return state.get("proc") is not None

    def start(self, state, m, line):
        state.update(proc=None, thread=None, sig=None, code=None, addr=None, abort=None, frames=[],
                     vendor_frames=False)
        self.merge(state, m, line)

    def merge(self, state, m, line):
        if m.group("proc"):
            state["proc"] = m.group("proc").strip()
            state["pid"] = int(m.group("pid"))
            state["thread"] = m.group("thread")
            if line not in state["lines"]:
                state["lines"].append(line)

    def collect(self, state, line: LogLine) -> None:
        text = line.text
        if state["sig"] is None:
            s = self.SIG_RE.search(text)
            if s:
                state.update(sig=s.group("sig"), code=s.group("codename"), addr=s.group("addr"))
                state["lines"].append(line)
                return
        if state["abort"] is None:
            a = self.ABORT_RE.search(text)
            if a:
                state["abort"] = a.group("msg")
                state["lines"].append(line)
                return
        if len(state["frames"]) < 8:
            f = self.FRAME_RE.search(text)
            if f and int(f.group("n")) == len(state["frames"]):
                fn = f.group("fn")
                if len(state["frames"]) < 3 and f.group("lib").startswith(("/vendor/", "/odm/")):
                    state["vendor_frames"] = True
                state["frames"].append(f"{os.path.basename(f.group('lib'))}" + (f" ({fn})" if fn else ""))

    def report(self, state):
        proc = state.get("proc")
        if not proc:
            return
        name = os.path.basename(proc.split()[0])
        sig = state["sig"] or "crash"
        frames = state["frames"]
        top = frames[0] if frames else "unknown frame"
        blocker = name in CRITICAL_PROCS
        explanation = f"`{proc}` crashed with {sig}"
        if state["code"]:
            explanation += f" ({state['code']}"
            explanation += f", fault addr {state['addr']})" if state["addr"] else ")"
        explanation += f" in `{top}`."
        if state["abort"]:
            explanation += f" Abort message: \"{state['abort']}\"."
        fix = ["Symbolize it: `development/scripts/stack < tombstone` or "
               "`llvm-symbolizer --obj=<lib with symbols> <pc>`"]
        if state["abort"] and self.MISSING_RE.search(state["abort"]):
            fix.insert(0, "The abort is a linker error: see the missing library finding")
        if proc.startswith(("/vendor", "/odm")) or state["vendor_frames"]:
            fix.append("A vendor binary crashing in a blob usually means mixed blob versions or a "
                       "missing shim for a framework API your ROM changed")
        if state["sig"] == "SIGABRT" and not state["abort"]:
            fix.append("SIGABRT without a message: look for a CHECK/LOG(FATAL) in the logcat lines just above")
        self.emit(
            f"{name}|{top}",
            None,
            evidence=state["lines"][:3],
            title=f"Native crash: {name} ({sig})",
            severity=Severity.CRITICAL if blocker else Severity.ERROR,
            explanation=explanation,
            fix=fix,
            boot_blocker=blocker,
            snippet="\n".join(f"#{i:02d} {fr}" for i, fr in enumerate(frames)) or None,
            snippet_lang="backtrace",
            data={"process": proc, "signal": state["sig"], "abort": state["abort"], "frames": frames,
                  "pids": [state["pid"]] if state.get("pid") else []},
        )


class JavaCrashRule(WindowRule):
    id = "crash.java"
    category = "crash"
    description = "Uncaught Java exceptions, with the root 'Caused by' and first app frames"
    window = 60
    needles = ("FATAL EXCEPTION",)
    trigger = re.compile(r"FATAL EXCEPTION(?P<sys> IN SYSTEM PROCESS)?: (?P<thread>.+)$")
    PROC_RE = re.compile(r"Process: (?P<proc>[\w.:]+)")
    EXC_RE = re.compile(r"(?:Caused by: )?(?P<exc>(?:[a-zA-Z_$][\w$]*\.)+[A-Z][\w$]*(?:Exception|Error|Throwable))"
                        r"(?::\s*(?P<msg>.*))?$")
    AT_RE = re.compile(r"\bat (?P<frame>[\w$.<>]+)\((?P<src>[^)]*)\)")

    def start(self, state, m, line):
        state.update(system=bool(m.group("sys")), proc="system_server" if m.group("sys") else None,
                     exc=None, msg=None, root=None, root_msg=None, frames=[])

    def collect(self, state, line: LogLine) -> None:
        text = line.text
        if state["proc"] is None:
            p = self.PROC_RE.search(text)
            if p:
                state["proc"] = p.group("proc")
                return
        e = self.EXC_RE.search(text)
        if e and " at " not in text:
            if state["exc"] is None:
                state.update(exc=e.group("exc"), msg=(e.group("msg") or "").strip())
                state["lines"].append(line)
            elif "Caused by:" in text:
                state.update(root=e.group("exc"), root_msg=(e.group("msg") or "").strip())
                if len(state["lines"]) < 3:
                    state["lines"].append(line)
            return
        a = self.AT_RE.search(text)
        if a and len(state["frames"]) < 5:
            state["frames"].append(a.group("frame"))

    def report(self, state):
        if not state["exc"]:
            return
        proc = state["proc"] or "unknown process"
        root = state["root"] or state["exc"]
        root_msg = state["root_msg"] if state["root"] else state["msg"]
        short = root.rsplit(".", 1)[-1]
        system = state["system"] or proc == "system_server"
        blocker = system or proc in BLOCKING_APPS
        severity = Severity.CRITICAL if system else Severity.ERROR
        explanation = f"`{proc}` crashed with `{root}`"
        explanation += f": {root_msg}." if root_msg else "."
        if state["root"]:
            explanation += f" (Thrown as `{state['exc']}`.)"
        if system:
            explanation += " system_server crashing restarts the whole framework, which shows up as a bootloop on the boot animation."
        elif proc == "com.android.systemui":
            explanation += " Without SystemUI the device boots to a black screen or no status bar."
        fix = []
        if "UnsatisfiedLinkError" in root:
            fix.append("A JNI library is missing or fails to link: check for a missing library finding")
        if "SecurityException" in root:
            fix.append("A permission is missing: check privapp-permissions XMLs and SELinux denials for this process")
        hal_call = "android.hardware." in (root_msg or "") or any(
            ".hidl." in f or ".aidl." in f or "android.hardware." in f for f in state["frames"])
        if root.endswith(("ServiceSpecificException", "RemoteException", "DeadObjectException")):
            fix.append("The crash comes from a binder/HAL call: check that the service on the other end is running")
        elif "NullPointerException" in root and hal_call:
            fix.append("A HAL handle was null: the HAL service is not running, crashed, or is not declared "
                       "in the VINTF manifest")
        if "resources" in (root_msg or "").lower() or "Resources$NotFoundException" in root:
            fix.append("A resource is missing: check your device overlay (framework-res / SystemUI RROs)")
        fix.append("Read the full stack trace in the log; the first frame in your device/vendor code is usually the cause")
        self.emit(
            f"{proc}|{root}|{state['frames'][0] if state['frames'] else ''}",
            None,
            evidence=state["lines"][:3],
            title=f"Java crash in {proc}: {short}",
            severity=severity,
            explanation=explanation,
            fix=fix,
            boot_blocker=blocker,
            snippet="\n".join("at " + f for f in state["frames"]) or None,
            snippet_lang="java",
            data={"process": proc, "exception": state["exc"], "root_cause": root, "frames": state["frames"]},
        )


def _aidl(values):
    fq = values["fq"]
    iface, instance = fq.split("/", 1)
    package, name = iface.rsplit(".", 1)
    values.update(package=package, iface=name, instance=instance)
    xml = (f'<hal format="aidl">\n    <name>{package}</name>\n'
           f'    <fqname>{name}/{instance}</fqname>\n</hal>')
    values["_snippet"], values["_snippet_lang"] = xml, "xml"
    values["_data"] = {"manifest": xml, "interface": fq}
    return values


def _hidl(values):
    fq = values["fq"]
    pkg_ver, rest = fq.split("::", 1)
    package, version = pkg_ver.split("@", 1)
    iface, instance = rest.split("/", 1)
    values.update(package=package, version=version, iface=iface, instance=instance)
    xml = (f'<hal format="hidl">\n    <name>{package}</name>\n    <transport>hwbinder</transport>\n'
           f'    <fqname>@{version}::{iface}/{instance}</fqname>\n</hal>')
    values["_snippet"], values["_snippet_lang"] = xml, "xml"
    values["_data"] = {"manifest": xml, "interface": fq}
    return values


class WaitingForServiceRule(RegexRule):
    id = "hal.waiting"
    category = "hal"
    description = "Clients blocked waiting for a binder service that never registers"
    needles = ("Waited one second for", "Waiting for service")
    pattern = re.compile(r"(?:Waited one second for|Waiting for service) '?(?P<svc>[\w.@:/\-]+?)'?(?:\s|\.\s|$|\()")

    def on_match(self, m, line):
        svc = m.group("svc").rstrip(".")
        self.emit(
            svc, line,
            title=f"Waiting for service {svc}",
            severity=Severity.WARNING,
            explanation="",
            fix=["Check that the service process is running: `adb shell ps -A | grep <name>`",
                 "If it crashes, see its crash/missing-library findings; if it never starts, check its .rc and SELinux domain",
                 "Check it is declared in the device manifest (VINTF) for HALs"],
        )

    def finish(self):
        for f in self._findings.values():
            if f.count >= 5:
                f.severity = Severity.ERROR
            f.explanation = (f"A client waited for `{f.key}` {f.count} time(s). Each wait blocks the caller; "
                             "if it is system_server or a boot-critical HAL, boot hangs on the boot animation.")
        return super().finish()


def build():
    return [
        TombstoneRule(),
        JavaCrashRule(),
        WaitingForServiceRule(),
        SimpleRule(
            id="crash.system-server-died",
            category="crash",
            description="Zygote restarting because system_server died (framework bootloop)",
            needles=("system server", "System server"),
            pattern=r"(?:Exit zygote because system server \(pid \d+\) has crashed|"
                    r"System server process \d+ has died)",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="system_server died, framework restarting",
            explanation="Zygote saw system_server die and restarted the whole Android framework. "
                        "When this repeats, the device sits on the boot animation forever.",
            fix=["Find the cause just above: a 'FATAL EXCEPTION IN SYSTEM PROCESS' or a native crash of system_server",
                 "Watchdog kills (`*** WATCHDOG KILLING SYSTEM PROCESS`) point at a HAL call that hangs"],
            key="system_server",
        ),
        SimpleRule(
            id="crash.watchdog",
            category="crash",
            description="system_server killed by the framework watchdog (a hung HAL or lock)",
            needles=("WATCHDOG KILLING SYSTEM PROCESS",),
            pattern=r"WATCHDOG KILLING SYSTEM PROCESS: (?P<why>.*)$",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="Watchdog killed system_server",
            explanation="A system_server thread was stuck for over a minute: {why}.",
            fix=["Look at the 'Blocked in' / stack dump lines right after this for the HAL or lock it was waiting on",
                 "Check traces in /data/anr for the blocked thread"],
            key="watchdog",
        ),
        SimpleRule(
            id="hal.aidl-not-declared",
            category="hal",
            description="AIDL HAL not in the VINTF manifest",
            needles=("in the VINTF manifest",),
            pattern=r"Could not find (?P<fq>[\w.]+\.I\w+/[\w.\-]+) in the VINTF manifest",
            severity=Severity.WARNING,
            title="AIDL HAL not declared: {fq}",
            explanation="Something asked for `{fq}`, but the VINTF manifest does not declare it, so servicemanager "
                        "will not let it register or be found. Clients probing optional HALs also log this, so "
                        "it only matters if the device has this hardware.",
            fix=["If the device implements it, add the snippet to `manifest.xml` (or a VINTF fragment in the HAL's Android.bp)",
                 "Check the service binary actually registers `{fq}` (exact instance name)"],
            key="{fq}",
            prepare=_aidl,
        ),
        SimpleRule(
            id="hal.hidl-not-declared",
            category="hal",
            description="HIDL HAL not in the VINTF manifest",
            needles=("Cannot find entry",),
            pattern=r"Cannot find entry (?P<fq>[\w.]+@\d+\.\d+::I\w+/[\w.\-]+) in either framework or device "
                    r"(?:VINTF )?manifest",
            severity=Severity.WARNING,
            title="HIDL HAL not declared: {fq}",
            explanation="hwservicemanager has no manifest entry for `{fq}`, so the service cannot register "
                        "and clients get null. Harmless if the device does not have this HAL.",
            fix=["If the device implements it, add the snippet to the device `manifest.xml`",
                 "Make sure the version in the manifest matches the one the service binary registers"],
            key="{fq}",
            prepare=_hidl,
        ),
        SimpleRule(
            id="hal.vintf-incompatible",
            category="hal",
            description="Device manifest and framework compatibility matrix do not match",
            needles=("ncompatible", "checkCompatibility", "VintfObject"),
            pattern=r"(?P<msg>(?:Device manifest and framework compatibility matrix are incompatible|"
                    r"checkCompatibility.*?(?:fail|incompatible)|VintfObject.*?incompatible).*)",
            severity=Severity.ERROR,
            title="VINTF compatibility check failed",
            explanation="`{msg}`. A mismatched manifest can stop HALs from registering and blocks OTA checks.",
            fix=["Run `checkvintf --check-compat` on the built image to see exactly what does not match",
                 "Check `target-level` in manifest.xml and HAL versions against the framework matrix",
                 "Kernel config requirements are part of this check: compare with the matrix's `<kernel>` entries"],
            key="vintf",
        ),
    ]
