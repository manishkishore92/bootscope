"""Partitions, fstab, first-stage mount and data encryption."""

from __future__ import annotations

from ..models import Severity
from .base import SimpleRule


def build():
    return [
        SimpleRule(
            id="mount.first-stage",
            category="mount",
            description="First-stage init could not mount system/vendor/odm",
            needles=("Failed to mount required partitions early", "First stage mount failed"),
            pattern=r"(?P<msg>Failed to mount required partitions early|First stage mount failed)",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="First-stage mount failed",
            explanation="init could not mount the partitions it needs before SELinux is loaded "
                        "(system, vendor, odm...). Boot stops here and the device reboots to bootloader.",
            fix=["Check the `first_stage_mount` entries in the fstab inside the ramdisk (vendor_boot or boot)",
                 "Dynamic partitions: check `BOARD_SUPER_PARTITION_*` sizes and that `super` matches the fstab `logical` entries",
                 "Check `androidboot.boot_devices` / `androidboot.boot_device` points at the right storage controller",
                 "Look just above for a `__mount(...)` or `Failed to find device` line naming the partition"],
            key="first-stage",
        ),
        SimpleRule(
            id="mount.mount-error",
            category="mount",
            description="Individual mount() failures from fs_mgr",
            needles=("__mount(",),
            pattern=r"__mount\(source=(?P<src>[^,]+),target=(?P<target>[^,]+),type=(?P<type>[^)]+)\)=-?\d+: (?P<err>.+)$",
            severity=Severity.ERROR,
            title="Mount of {target} failed ({err})",
            explanation="fs_mgr tried to mount `{src}` on `{target}` as `{type}` and got: {err}.",
            fix=["`Invalid argument`: wrong filesystem type or mount flags in fstab (ext4 vs erofs vs f2fs)",
                 "`No such file or directory`: the block device or mount point does not exist yet",
                 "Compare this fstab line with the stock fstab from the firmware dump"],
            key="{target}",
        ),
        SimpleRule(
            id="mount.device-missing",
            category="mount",
            description="A partition listed in fstab has no block device",
            needles=("ind device for", "ind block device", "Failed to find", "wait_for_file"),
            pattern=r"(?:[Ff]ailed to find (?:block )?device for (?:partition )?|Could not find (?:block )?device for |"
                    r"[Ff]ailed to find (?:the )?(?:super )?partition )(?P<part>\S+)",
            severity=Severity.ERROR,
            title="No block device for {part}",
            explanation="The fstab references `{part}`, but no matching block device appeared.",
            fix=["Check the partition name against `/dev/block/by-name` on stock (A/B slot suffix, `_a`/`_b`)",
                 "If it is optional on this device, add `nofail` to its fstab entry"],
            key="{part}",
        ),
        SimpleRule(
            id="mount.fstab",
            category="mount",
            description="fstab could not be read or parsed",
            needles=("fstab",),
            pattern=r"(?P<msg>(?:Failed to|Unable to|Could not) (?:read|open|parse|load) (?:the )?(?:default )?fstab.*|ReadDefaultFstab.*fail.*)",
            severity=Severity.CRITICAL,
            boot_blocker=True,
            title="fstab could not be read",
            explanation="`{msg}`. Without an fstab nothing gets mounted.",
            fix=["Make sure `fstab.<ro.hardware>` exists in vendor/etc (and in the ramdisk for first stage)",
                 "Check that `ro.hardware` / `androidboot.hardware` matches the fstab file name"],
            key="fstab",
        ),
        SimpleRule(
            id="mount.encryption",
            category="mount",
            description="File-based encryption and metadata encryption failures",
            needles=("fscrypt", "FBE", "encrypt", "keystore", "Keymaster", "KeyMint", "init_user0"),
            pattern=r"(?P<msg>(?:Failed to|failed to|Couldn't|Could not|Unable to) [^:]*?"
                    r"(?:fscrypt|encryption|encrypt|metadata encryption|key(?:store|master|mint)?|init_user0|unlock)[^\n]*)",
            severity=Severity.ERROR,
            boot_blocker=True,
            title="Data encryption failed",
            explanation="Setting up or unlocking /data encryption failed: `{msg}`. Android usually reboots to "
                        "recovery with 'Cannot load Android system'.",
            fix=["Coming from another ROM: format data (`fastboot -w`); encrypted data from another ROM cannot be read",
                 "Check the keymaster/keymint and gatekeeper HALs start and have their blobs and SELinux rules",
                 "Check the fstab `fileencryption=` / `metadata_encryption=` options match stock"],
            key="encryption",
        ),
    ]
