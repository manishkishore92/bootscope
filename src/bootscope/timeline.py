"""Tracks how far the boot got, and spots boot loops."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .models import Finding, LogLine, Severity


@dataclass(frozen=True)
class Stage:
    id: str
    label: str
    pattern: "re.Pattern[str]"
    needles: tuple
    stuck_hint: str  # what to check if boot stops right after this stage


STAGES = [
    Stage("kernel", "Kernel started",
          re.compile(r"Booting Linux on physical CPU|Linux version \d"), ("Booting Linux", "Linux version"),
          "The kernel ran but init never started: check the ramdisk, root mount and `init=` cmdline."),
    Stage("first_stage", "init first stage",
          re.compile(r"init first stage started"), ("first stage started",),
          "Stuck in first stage: usually first-stage mount (fstab in ramdisk, super partition) or missing kernel modules."),
    Stage("selinux", "SELinux policy loaded",
          re.compile(r"Loading SELinux policy|Loaded kernel SELinux policy|SELinux: Loaded (?:file_contexts|policy)"),
          ("SELinux",),
          "Policy load failed or init died right after: check that the precompiled policy matches system and vendor."),
    Stage("second_stage", "init second stage",
          re.compile(r"init second stage started"), ("second stage started",),
          "init is up but zygote never started: look at `late-init`/`post-fs-data` failures, vold and data mounting."),
    Stage("zygote", "Zygote started",
          re.compile(r"boot_progress_start|Zygote\s*:\s*begin preload|Zygote\s*:\s*Preloading classes"),
          ("boot_progress_start", "Zygote"),
          "Zygote started but system_server never ran: check for zygote crashes (native libs, ABI, preloaded classes)."),
    Stage("system_server", "system_server running",
          re.compile(r"boot_progress_system_run|Entered the Android system server"),
          ("boot_progress_system_run", "Entered the Android system server"),
          "system_server started but did not get far: look for its Java crash or a HAL it waits on forever."),
    Stage("pms", "PackageManager scan",
          re.compile(r"boot_progress_pms_start"), ("boot_progress_pms_start",),
          "Stuck in package scanning: missing privapp permissions, broken APKs or a full /data."),
    Stage("ams_ready", "ActivityManager ready",
          re.compile(r"boot_progress_ams_ready"), ("boot_progress_ams_ready",),
          "Framework services are up but the screen never came on: SystemUI or the launcher are crashing, or bootanimation never exits."),
    Stage("screen", "Screen enabled",
          re.compile(r"boot_progress_enable_screen"), ("boot_progress_enable_screen",),
          "The UI is on but boot never completed: a service blocking BOOT_COMPLETED, often keystore/keymint or the lock screen."),
    Stage("completed", "Boot completed",
          re.compile(r"sys\.boot_completed\s*[=:]\s*'?\[?1|BOOT_COMPLETED|Boot is finished|boot_completed=1"),
          ("boot_completed", "BOOT_COMPLETED", "Boot is finished"),
          ""),
]


@dataclass
class StageHit:
    stage: Stage
    first: Optional[LogLine] = None
    counts: Dict[str, int] = field(default_factory=dict)

    @property
    def count(self) -> int:
        # Different markers of the same stage (event log vs. tag) are counted
        # apart, so one boot that logs both still counts once.
        return max(self.counts.values(), default=0)


@dataclass
class Timeline:
    hits: List[StageHit] = field(default_factory=lambda: [StageHit(s) for s in STAGES])
    kernel_boots: Dict[str, int] = field(default_factory=dict)
    boot_lines: Dict[str, List[LogLine]] = field(default_factory=dict)

    needles = tuple(n for s in STAGES for n in s.needles)

    def feed(self, line: LogLine) -> None:
        text = line.text
        for hit in self.hits:
            s = hit.stage
            m = s.pattern.search(text) if any(n in text for n in s.needles) else None
            if m:
                if hit.first is None:
                    hit.first = line
                marker = re.sub(r"\s+", " ", m.group(0))
                if s.id == "kernel":
                    marker = f"{line.source}|{marker}"  # kernel boots count per log file
                hit.counts[marker] = hit.counts.get(marker, 0) + 1
                if s.id == "kernel" and "Booting Linux" in text:
                    self.kernel_boots[line.source] = self.kernel_boots.get(line.source, 0) + 1
                    self.boot_lines.setdefault(line.source, []).append(line)

    @property
    def furthest(self) -> Optional[StageHit]:
        reached = [h for h in self.hits if h.first is not None]
        return reached[-1] if reached else None

    @property
    def framework_starts(self) -> int:
        return next(h.count for h in self.hits if h.stage.id == "zygote")

    @property
    def completed(self) -> bool:
        return self.hits[-1].first is not None

    def to_dict(self) -> dict:
        f = self.furthest
        return {
            "furthest_stage": f.stage.id if f else None,
            "boot_completed": self.completed,
            "framework_starts": self.framework_starts,
            "kernel_boots": max(self.kernel_boots.values(), default=0),
            "stages": [
                {"id": h.stage.id, "label": h.stage.label, "reached": h.first is not None,
                 "count": h.count, "first_seen": h.first.location if h.first else None}
                for h in self.hits
            ],
        }

    def findings(self) -> List[Finding]:
        out: List[Finding] = []
        zyg = next(h for h in self.hits if h.stage.id == "zygote")
        if zyg.count >= 2 and not self.completed:
            out.append(Finding(
                rule_id="boot.soft-loop", category="boot",
                title=f"Soft bootloop: framework started {zyg.count} times",
                severity=Severity.CRITICAL, boot_blocker=True,
                explanation="Zygote (the Android framework) started more than once without the boot finishing. "
                            "The kernel and init are fine; something in the framework keeps dying.",
                fix=["Look at the system_server / Java / native crash findings: the first one in the log is the cause"],
                evidence=[zyg.first] if zyg.first else [], key="soft-loop",
            ))
        boots = max(self.kernel_boots.values(), default=0)
        if boots >= 2:
            src = max(self.kernel_boots, key=self.kernel_boots.get)
            out.append(Finding(
                rule_id="boot.hard-loop", category="boot",
                title=f"Device rebooted {boots} times in one log",
                severity=Severity.ERROR, boot_blocker=True,
                explanation=f"`{src}` contains {boots} kernel boots. The device is resetting during boot "
                            "(kernel panic, watchdog, or init rebooting on a failure).",
                fix=["Read the end of each boot in the log for the panic or reboot reason"],
                evidence=self.boot_lines.get(src, [])[:3], key="hard-loop",
            ))
        f = self.furthest
        # Only judge where boot stopped if the log covers the start of a boot.
        looping = bool(out)
        if (f is not None and not looping and not self.completed
                and any(h.first for h in self.hits[:5]) and f.stage.stuck_hint):
            nxt = self.hits[self.hits.index(f) + 1].stage.label
            out.append(Finding(
                rule_id="boot.stalled", category="boot",
                title=f"Boot stopped after: {f.stage.label}",
                severity=Severity.WARNING, boot_blocker=False,
                explanation=f"The last boot stage seen is '{f.stage.label}'; '{nxt}' never appears. "
                            "(If the log was captured early, the device may simply still be booting.)",
                fix=[f.stage.stuck_hint],
                evidence=[f.first] if f.first else [], key="stalled",
            ))
        return out
