"""Kernel: oopses and panics with call traces, firmware, probes, lockups."""

from __future__ import annotations

import re

from ..models import LogLine, Severity
from .base import ERRNO_HINT, SimpleRule, WindowRule, errno_name

FRAME_RE = re.compile(r"\b(?P<fn>[A-Za-z_][\w.]*)\+0x[0-9a-f]+/0x[0-9a-f]+")
PC_RE = re.compile(r"(?:\bpc : |PC is at |\bRIP: [0-9a-fx:]*\s*)(?P<fn>[A-Za-z_][\w.]*)(?:\+0x[0-9a-f]+)?")
COMM_RE = re.compile(r"\bComm: (?P<comm>\S+)|\bcomm: (?P<comm2>\S+)")
MODULE_RE = re.compile(r"\[(?P<mod>[a-z0-9_]+)\]\s*$")


class KernelCrashRule(WindowRule):
    id = "kernel.crash"
    category = "kernel"
    description = "Kernel oopses, BUG()s, WARN()s and panics, with the faulting function and call trace"
    window = 120
    needles = ("Unable to handle kernel", "Internal error:", "Kernel panic", "BUG: ", "WARNING: CPU:")
    trigger = re.compile(
        r"(?P<oops>Unable to handle kernel (?P<what>NULL pointer dereference|paging request) "
        r"at virtual address (?P<addr>\S+))"
        r"|(?P<internal>Internal error: (?P<ierr>[^\[]+?)\s*(?:\[#\d+\]|$))"
        r"|(?P<panic>Kernel panic - not syncing: (?P<reason>.+))"
        r"|(?P<bug>\bBUG: (?!soft lockup)(?P<bugmsg>.+))"
        r"|(?P<warn>WARNING: CPU: \d+ PID: \d+ at (?P<warnat>\S+))"
    )

    def restarts(self, state, m):
        # An oops is normally followed by "Internal error" and then "Kernel panic":
        # those belong to the same crash. A new WARN or BUG is a new event.
        return bool(m.group("warn") or m.group("bug"))

    def start(self, state, m, line):
        state.update(kind="warn" if m.group("warn") else "bug" if m.group("bug") else "oops",
                     what=None, pc=None, comm=None, trace=[], in_trace=False, panic=None)
        self._absorb(state, m)
        self.collect(state, line, check_trigger=False)

    def merge(self, state, m, line):
        self._absorb(state, m)
        state["lines"].append(line)

    def _absorb(self, state, m):
        if m.group("oops"):
            state["what"] = state["what"] or f"{m.group('what')} at {m.group('addr')}"
            state["kind"] = "oops"
        elif m.group("internal"):
            state["what"] = state["what"] or f"Internal error: {m.group('ierr').strip()}"
            state["kind"] = "oops" if state["kind"] != "bug" else "bug"
        elif m.group("panic"):
            state["panic"] = m.group("reason").strip()
        elif m.group("bug"):
            state["what"] = state["what"] or f"BUG: {m.group('bugmsg').strip()}"
        elif m.group("warn"):
            state["what"] = state["what"] or f"WARN_ON at {m.group('warnat')}"

    def collect(self, state, line: LogLine, check_trigger: bool = True) -> None:
        text = line.text
        if state["pc"] is None:
            pc = PC_RE.search(text)
            if pc:
                state["pc"] = pc.group("fn")
        if state["comm"] is None:
            c = COMM_RE.search(text)
            if c:
                state["comm"] = c.group("comm") or c.group("comm2")
        if "Call trace:" in text or "Call Trace:" in text or "Backtrace:" in text:
            state["in_trace"] = True
            return
        if state["in_trace"] and len(state["trace"]) < 8:
            fr = FRAME_RE.search(text)
            if fr:
                mod = MODULE_RE.search(text)
                state["trace"].append(fr.group("fn") + (f" [{mod.group('mod')}]" if mod else ""))
            elif "---[ end trace" in text or "Code:" in text:
                state["in_trace"] = False
        if "Kernel panic - not syncing:" in text and state["panic"] is None:
            state["panic"] = text.split("Kernel panic - not syncing:", 1)[1].strip()

    def report(self, state) -> None:
        where = state["pc"] or (state["trace"][0].split()[0] if state["trace"] else None)
        what = state["what"] or (f"panic: {state['panic']}" if state["panic"] else "kernel crash")
        kind = state["kind"]
        if kind == "warn" and not state["panic"]:
            severity, blocker, label = Severity.WARNING, False, "Kernel warning"
        elif kind == "bug" and not state["panic"]:
            severity, blocker, label = Severity.ERROR, False, "Kernel BUG"
        else:
            severity, blocker, label = Severity.CRITICAL, True, "Kernel panic" if state["panic"] and kind != "oops" else "Kernel oops"
        title = f"{label}: {what}" + (f" in {where}()" if where else "")
        trace = state["trace"]
        explanation = f"The kernel hit `{what}`"
        if where:
            explanation += f" in `{where}()`"
        if state["comm"]:
            explanation += f" while running `{state['comm']}`"
        explanation += "."
        if state["panic"]:
            explanation += f" It then panicked (`{state['panic']}`) and the device reset."
        modules = sorted({t.split("[")[1].rstrip("]") for t in trace if "[" in t})
        fix = [
            "Decode the trace against your vmlinux: "
            "`./scripts/decode_stacktrace.sh vmlinux . < crash.txt`",
            f"Or one address: `aarch64-linux-android-addr2line -e vmlinux -f {where or '<pc>'}`",
        ]
        if modules:
            fix.append(f"The crash is inside module(s) {', '.join(modules)}: check that the .ko files "
                       "match your kernel build (vendor_dlkm), and their load order")
        fix.append("Compare the driver's device tree node and defconfig with the stock kernel source")
        self.emit(
            f"{kind}|{what.split(' at ')[0]}|{where}",
            None,
            evidence=state["lines"][:3],
            title=title,
            severity=severity,
            explanation=explanation,
            fix=fix,
            boot_blocker=blocker,
            snippet="\n".join(trace) if trace else None,
            snippet_lang="trace",
            data={"function": where, "trace": trace, "panic": state["panic"], "comm": state["comm"]},
        )


def _probe(values):
    name = errno_name(values["err"])
    values["errname"] = name
    values["hint"] = ERRNO_HINT.get(name, "see the driver's probe() for this error path")
    return values


def _firmware(values):
    values["_data"] = {"blob": "vendor/firmware/" + values["fw"].lstrip("/")}
    values["fwbase"] = values["fw"].rsplit("/", 1)[-1]
    values["errname"] = errno_name(values["err"])
    return values


def build():
    return [
        KernelCrashRule(),
        SimpleRule(
            id="kernel.firmware-missing",
            category="kernel",
            description="Drivers that could not load their firmware file",
            needles=("Direct firmware load for",),
            pattern=r"Direct firmware load for (?P<fw>\S+) failed with error (?P<err>-?\d+)",
            severity=Severity.ERROR,
            title="Firmware missing: {fw}",
            explanation="A driver asked for `{fw}` and got {errname}. The hardware behind it "
                        "(Wi-Fi, touch, GPU, DSP, camera sensor...) will not work.",
            fix=["Find it in the stock dump: `find <dump> -name '{fwbase}'` (often vendor/firmware or a firmware partition)",
                 "Add `vendor/firmware/{fw}` to `proprietary-files.txt`",
                 "If stock loads it from a mounted partition (/vendor/firmware_mnt), check that mount in fstab"],
            key="{fw}",
            prepare=_firmware,
        ),
        SimpleRule(
            id="kernel.probe-failed",
            category="kernel",
            description="Driver probe failures, with the errno explained",
            needles=("probe of", "failed with error"),
            pattern=r"(?P<drv>[\w.\-]+): probe of (?P<dev>\S+) failed with error (?P<err>-?\d+)",
            severity=Severity.WARNING,
            title="Driver {drv} failed to probe {dev} ({errname})",
            explanation="`{drv}` could not bind to `{dev}`: {errname}, usually meaning {hint}.",
            fix=["Compare the device tree node for {dev} with stock (compatible, reg, regulators, GPIOs)",
                 "Search dmesg for `{drv}` lines just before this for the exact failing step"],
            key="{drv}|{dev}",
            prepare=_probe,
        ),
        SimpleRule(
            id="kernel.lockup",
            category="kernel",
            description="Watchdog bites, soft/hard lockups and RCU stalls",
            needles=("Watchdog bark", "watchdog bite", "soft lockup", "hard LOCKUP", "detected stall",
                     "detected stalls", "hung_task", "blocked for more than"),
            pattern=r"(?P<what>Watchdog bark|[Ww]atchdog bite|soft lockup - CPU#\d+ stuck|hard LOCKUP|"
                    r"rcu_\w+ (?:self-)?detected stalls?|task \S+ blocked for more than \d+ seconds)",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="Kernel hang: {what}",
            explanation="A CPU or task stopped making progress (`{what}`). The watchdog resets the device "
                        "when this lasts too long, which looks like a random reboot.",
            fix=["Read the backtrace printed right after this line to find the stuck driver",
                 "Common causes: a driver waiting on hardware that never answers, or a clock/regulator left off"],
            key="{what}",
            prepare=lambda v: {**v, "what": re.sub(r"\d+", "N", v["what"]) if "CPU#" in v["what"] or "blocked" in v["what"] else v["what"]},
        ),
        SimpleRule(
            id="kernel.no-root",
            category="kernel",
            description="The kernel could not mount its root filesystem",
            needles=("Cannot open root device", "Unable to mount root fs", "VFS: Cannot open"),
            pattern=r"(?P<msg>VFS: Cannot open root device.*|Unable to mount root fs.*)",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="Kernel cannot mount root",
            explanation="`{msg}`. The kernel has nothing to run init from.",
            fix=["Check the ramdisk is packed into boot/vendor_boot (header version, `BOARD_BOOT_HEADER_VERSION`)",
                 "Check `skip_initramfs`/`androidboot.force_normal_boot` and that the storage driver (ufs/sdhci) is built in"],
            key="root",
        ),
        SimpleRule(
            id="kernel.verity",
            category="kernel",
            description="dm-verity corruption (modified or mismatched partitions)",
            needles=("verity",),
            pattern=r"(?:device-mapper: verity|dm-verity|verity).*?(?P<msg>(?:data|metadata|hash) block \d+ is corrupted|corrupted|verification failed)",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="dm-verity: partition is corrupted",
            explanation="dm-verity found blocks that do not match the hash tree (`{msg}`). "
                        "Android stops or reboots into recovery to protect the system.",
            fix=["While testing, flash vbmeta with verity off: `fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img`",
                 "Make sure system/vendor/product come from the same build as vbmeta"],
            key="verity",
        ),
        SimpleRule(
            id="kernel.oom",
            category="kernel",
            description="Kernel OOM killer and lowmemorykiller kills",
            needles=("Out of memory", "lowmemorykiller"),
            pattern=r"(?:Out of memory: Kill(?:ed)? process \d+ \((?P<proc>[^)]+)\)|lowmemorykiller: Kill(?:ing)? '(?P<proc2>[^']+)')",
            severity=Severity.WARNING,
            title="Out of memory: {proc} killed",
            explanation="The kernel ran out of memory and killed `{proc}`.",
            fix=["Check total RAM detected at boot and `reserved-memory` regions in the device tree",
                 "Check for a leak in the process, or zram/swap not being set up"],
            key="{proc}",
            prepare=lambda v: {**v, "proc": v.get("proc") or v.get("proc2")},
        ),
        SimpleRule(
            id="kernel.fs-error",
            category="kernel",
            description="ext4/f2fs filesystem errors",
            needles=("EXT4-fs error", "F2FS-fs", "EXT4-fs (", "fsck"),
            pattern=r"(?P<fs>EXT4-fs|F2FS-fs) (?:error )?\((?P<dev>[^)]+)\)[^:]*: (?P<msg>.*(?:error|corrupt|inconsistent|need fsck|Magic Mismatch|bad).*)",
            severity=Severity.WARNING,
            title="{fs} error on {dev}",
            explanation="The filesystem on `{dev}` reported: {msg}.",
            fix=["If this is userdata after switching ROMs, format data (`fastboot -w`)",
                 "Check the fstab type/flags for this partition match what is actually on it"],
            key="{fs}|{dev}",
        ),
        SimpleRule(
            id="kernel.thermal-shutdown",
            category="kernel",
            description="Thermal emergency shutdowns",
            needles=("critical temperature", "Critical temperature", "thermal shutdown"),
            pattern=r"(?P<msg>[Cc]ritical temperature reached.*|.*thermal shutdown.*)",
            severity=Severity.ERROR,
            title="Thermal emergency shutdown",
            explanation="The device powered off because a thermal zone crossed its critical trip point: `{msg}`.",
            fix=["Check thermal zone trips in the device tree; a wrong sensor reading can fake overheating"],
            key="thermal",
        ),
    ]
