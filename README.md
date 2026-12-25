# bootscope

**Boot and crash log analyzer for Android ROM and kernel maintainers.**

When a new device tree or kernel doesn't boot, the answer is usually in the logs, buried under
thousands of lines. bootscope reads `dmesg`, `last_kmsg` / pstore `console-ramoops`, `logcat`
and full bugreport zips. It tells you:

- **how far the boot got** (kernel → init → zygote → system_server → boot completed)
- **what broke**: bootloops, kernel oopses, SELinux denials, missing blobs, HAL crashes, mount failures
- **which failure caused the others**, so you fix the root cause first
- **the fix**, drafted for you: `.te` rules, `file_contexts` / `genfs_contexts` /
  `property_contexts` labels, `proprietary-files.txt` entries and VINTF manifest snippets

It has no dependencies (just Python 3.9+) and works offline.

```
$ bootscope logcat.txt

Boot progress
  ✓ init second stage
  ✓ Zygote started ×3
  ✓ system_server running
  ✓ PackageManager scan
  · ActivityManager ready
  · Boot completed

Findings: 3 critical · 9 error · 4 warning  (4 likely boot blockers)

 ERROR  HIDL HAL not declared: android.hardware.biometrics.fingerprint@2.1::IBiometricsFingerprint/default ★ boot blocker ◆ root cause
  why  hwservicemanager has no manifest entry for ...IBiometricsFingerprint/default, so the service
       cannot register and clients get null. This is very likely why the crash 'Java crash in
       system_server: NullPointerException' happened.
  fix  • If the device implements it, add the snippet to the device manifest.xml
        <hal format="hidl">
            <name>android.hardware.biometrics.fingerprint</name>
            <transport>hwbinder</transport>
            <fqname>@2.1::IBiometricsFingerprint/default</fqname>
        </hal>

 CRITICAL  Soft bootloop: framework started 3 times ★ boot blocker
 CRITICAL  Java crash in system_server: NullPointerException ×2 ★ boot blocker
 CRITICAL  system_server died, framework restarting ×2 ★ boot blocker
 ERROR  Missing library libmmcamera_sensor_imx582.so ×3 ◆ root cause
 ERROR  SELinux: hal_light_default -> sysfs:file ×2
  fix  • sysfs is a generic label: allowing it will likely hit a neverallow. Give the target its
         own type and allow that instead (drafted below).
       • Add to genfs_contexts: genfscon sysfs /devices/platform/soc/backlight u:object_r:sysfs_backlight:s0
        type sysfs_backlight, sysfs_type, fs_type;
        allow hal_light_default sysfs_backlight:file { open write };
 ERROR  Service 'vendor.camera-provider-2-4' is crash-looping ×3
 ...
```

(Shortened. Try it on the sample logs in [`tests/samples/`](tests/samples).)

## Install

```sh
pip install git+https://github.com/manishkishore92/bootscope
```

Or from a clone: `pip install -e .`. You can also run it without installing: `PYTHONPATH=src python -m bootscope`.

## Usage

```sh
# Any mix of files, folders, bugreport zips and .gz files
bootscope logcat.txt dmesg.txt
bootscope bugreport-lavender-2026-12-09.zip
bootscope logs/

# Straight from a connected device (logcat -b all, dmesg, pstore/last_kmsg; tries su if needed)
bootscope --adb

# From a pipe
adb logcat -d | bootscope -

# Markdown for a GitHub issue or a tester report, JSON for tooling
bootscope logcat.txt --format markdown -o report.md
bootscope logcat.txt --format json

# Only what matters
bootscope logcat.txt --min-severity error

# Write the drafted fixes to a folder you can review and copy into your device tree
bootscope logcat.txt --emit-fixes fixes/

# audit2allow-style: just the .te rules from all AVC denials
bootscope selinux logcat.txt

# List every detection rule
bootscope rules
```

### Getting good logs

| Situation | What to capture |
|---|---|
| Boots to bootloader / fastboot | `adb shell cat /sys/fs/pstore/console-ramoops*` from recovery, or UART |
| Stuck on the boot animation | `adb logcat -b all -d > logcat.txt` (`adb` works early on userdebug/eng builds) |
| Random reboots | pstore after the reboot plus `dmesg` |
| Anything that boots | `adb bugreport`; bootscope reads the zip directly |

## What it detects

| Area | Examples |
|---|---|
| **Boot progress** | furthest stage reached; soft bootloops (framework restarting); hard loops (several kernel boots in one log); what to check for the stage it stopped at |
| **Kernel** | oops / panic / BUG / WARN with faulting function, task, decoded call trace and module; missing firmware; driver probe failures with errno explained (`-121` = I²C NACK, `-517` = probe defer...); watchdog, soft/hard lockups, RCU stalls; dm-verity corruption; root mount failure; OOM; ext4/f2fs errors; thermal shutdown |
| **Mounts** | first-stage mount failure; per-partition `__mount()` errors; missing block devices; unreadable fstab; FBE / metadata encryption failures |
| **init** | crashing services and crash loops; `critical` processes rebooting to bootloader; missing or non-executable service binaries; services with no SELinux domain (drafts the domain); `.rc` syntax errors and failed commands; rejected property writes; reboot reasons |
| **SELinux** | AVC denials grouped by source, target and class, turned into `allow` / `set_prop` / `get_prop` rules. Generic targets (`sysfs`, `device`, `vendor_default_prop`...) get a specific label instead, so the rules don't hit neverallows |
| **Blobs** | `CANNOT LINK EXECUTABLE` / `dlopen failed` with the `proprietary-files.txt` path to add; missing symbols (blob version mismatch, shims); linker namespace violations |
| **Userspace crashes** | native tombstones (signal, abort message, backtrace); Java `FATAL EXCEPTION`s with the root `Caused by`; system_server deaths; framework watchdog kills |
| **HALs** | HIDL/AIDL HALs missing from the VINTF manifest (with the manifest snippet); clients stuck waiting for a service; VINTF compatibility failures |

Each finding has a severity (`info`, `warning`, `error`, `critical`). **★ boot blocker** marks the
ones that can stop the device from booting. **◆ root cause** marks the ones that explain other findings.

### Root-cause linking

bootscope links related findings instead of listing them separately:

- a service that keeps dying is linked to the linker error or tombstone **from the same pid**
- a Java or native crash that mentions a HAL interface is linked to that HAL **missing from the manifest**
- a first-stage mount failure is linked to the **partition that failed to mount**

Root causes are listed first.

## Use it in CI

`--fail-on` makes the exit code usable in a pipeline, for example on logs captured by a boot test:

```yaml
- run: pip install git+https://github.com/manishkishore92/bootscope
- run: bootscope boot-test-logs/ --format markdown -o bootscope.md --fail-on critical
- if: always()
  run: cat bootscope.md >> "$GITHUB_STEP_SUMMARY"
```

Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` bad input.

## Use it as a library

```python
from bootscope import analyze_text, Severity

result = analyze_text(open("logcat.txt").read())
print(result.timeline.furthest.stage.label)
for f in result.at_least(Severity.ERROR):
    print(f.severity, f.title, f.fix)
```

## Adding a rule

Most rules are one declarative `SimpleRule`. `needles` are plain substrings used as a fast
pre-filter, and the templates are filled from the regex's named groups:

```python
SimpleRule(
    id="kernel.firmware-missing",
    category="kernel",
    description="Drivers that could not load their firmware file",
    needles=("Direct firmware load for",),
    pattern=r"Direct firmware load for (?P<fw>\S+) failed with error (?P<err>-?\d+)",
    severity=Severity.ERROR,
    title="Firmware missing: {fw}",
    explanation="A driver asked for `{fw}` ...",
    fix=["Add `vendor/firmware/{fw}` to `proprietary-files.txt`"],
    key="{fw}",          # identical keys are merged and counted
)
```

Rules that need the lines after the trigger (stack traces, tombstones) subclass `WindowRule`. See
[`src/bootscope/rules/`](src/bootscope/rules). Add a short log excerpt and a test in
[`tests/test_rules.py`](tests/test_rules.py) for every new rule. Log lines from real devices that
bootscope misses are the most useful contribution: open an issue with the excerpt.

## Roadmap

- [ ] Web UI: paste a log, get the report (same engine, runs in the browser via Pyodide)
- [ ] SoC-specific rule packs: Qualcomm (`subsys-restart`, `pil`, ADSP/CDSP), MediaTek (`aee`, `ccci`), Exynos
- [ ] Read protobuf tombstones (`tombstone_*.pb`) from bugreports
- [ ] Diff two logs: what changed between a working and a broken build
- [ ] [rom-harbor](https://github.com/manishkishore92/rom-harbor) integration: attach bootscope reports to tester feedback
- [ ] [DroidFoundry](https://github.com/manishkishore92/DroidFoundry) integration: check missing blobs against the firmware dump automatically

## Related

bootscope sits between two of my other tools:
**[DroidFoundry](https://github.com/manishkishore92/DroidFoundry)** generates the device tree from a firmware dump,
**bootscope** tells you why it doesn't boot yet, and
**[rom-harbor](https://github.com/manishkishore92/rom-harbor)** ships the build once it does.

## License

MIT © Manish Kishore
