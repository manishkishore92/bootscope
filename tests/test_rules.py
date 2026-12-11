from bootscope import Severity, analyze_text
from bootscope.rules.blobs import blob_path
from bootscope.rules.init import domain_name
from bootscope.rules.selinux import parse_denial, policy_line, suggest_prop_label


def by_rule(result, rule_id):
    return [f for f in result.findings if f.rule_id == rule_id]


# --- SELinux ---------------------------------------------------------------

def test_parse_denial_fields():
    d = parse_denial(
        'avc: denied { read write } for comm="foo" name="bar" dev="sysfs" '
        "scontext=u:r:hal_foo:s0 tcontext=u:object_r:sysfs_foo:s0 tclass=file permissive=0"
    )
    assert d.stype == "hal_foo" and d.ttype == "sysfs_foo"
    assert d.perms == ("read", "write")
    assert d.permissive is False
    assert d.field("name") == "bar"


def test_policy_line_uses_macros_for_properties():
    assert policy_line("a", "b_prop", "property_service", ["set"]) == "set_prop(a, b_prop)"
    assert policy_line("a", "b_prop", "file", ["read", "open", "getattr", "map"]) == "get_prop(a, b_prop)"
    assert policy_line("a", "b", "file", ["read"]) == "allow a b:file read;"


def test_denials_are_grouped_and_merged():
    log = "\n".join(
        f"avc: denied {{ {p} }} for scontext=u:r:hal_x:s0 tcontext=u:object_r:x_dev:s0 tclass=chr_file permissive=0"
        for p in ("open", "read", "open")
    )
    [f] = by_rule(analyze_text(log), "selinux.avc")
    assert f.count == 3
    assert f.data["allow"] == "allow hal_x x_dev:chr_file { open read };"
    assert f.severity == Severity.ERROR


def test_permissive_denial_is_warning():
    log = "avc: denied { read } for scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=file permissive=1"
    [f] = by_rule(analyze_text(log), "selinux.avc")
    assert f.severity == Severity.WARNING


def test_generic_sysfs_gets_specific_label():
    log = ('avc: denied { write } for path="/sys/class/leds/red/brightness" dev="sysfs" '
           "scontext=u:r:hal_light_default:s0 tcontext=u:object_r:sysfs:s0 tclass=file permissive=0")
    [f] = by_rule(analyze_text(log), "selinux.avc")
    assert f.data["genfs_contexts"] == "genfscon sysfs /class/leds/red u:object_r:sysfs_red:s0"
    assert f.data["allow"] == "allow hal_light_default sysfs_red:file write;"


def test_prop_label_suggestion():
    assert suggest_prop_label("persist.vendor.camera.foo") == ("persist.vendor.camera.", "vendor_camera_prop")
    assert suggest_prop_label("vendor.audio.x") == ("vendor.audio.", "vendor_audio_prop")


def test_init_denial_with_enforcing_is_blocker():
    log = "avc: denied { mounton } for scontext=u:r:init:s0 tcontext=u:object_r:x:s0 tclass=dir permissive=0"
    [f] = by_rule(analyze_text(log), "selinux.avc")
    assert f.boot_blocker


# --- Blobs -----------------------------------------------------------------

def test_missing_library_suggests_blob():
    log = ('CANNOT LINK EXECUTABLE "/vendor/bin/hw/foo": library "libbar.so" not found: '
           "needed by /vendor/lib64/libfoo.so in namespace (default)")
    [f] = by_rule(analyze_text(log), "linker.missing-lib")
    assert f.data["blob"] == "vendor/lib64/libbar.so"


def test_missing_library_main_executable():
    log = 'CANNOT LINK EXECUTABLE "/odm/bin/thing": library "libq.so" not found: needed by main executable'
    [f] = by_rule(analyze_text(log), "linker.missing-lib")
    assert f.data["blob"] == "odm/lib64/libq.so"


def test_interface_lib_is_not_a_blob():
    log = 'dlopen failed: library "android.hardware.light@2.0.so" not found'
    [f] = by_rule(analyze_text(log), "linker.missing-lib")
    assert f.data["blob"] is None
    assert "PRODUCT_PACKAGES" in f.fix[0]


def test_blob_path_rules():
    assert blob_path("libx.so", "/vendor/lib/liby.so") == "vendor/lib/libx.so"
    assert blob_path("libx.so", "/system_ext/bin/z") == "system_ext/lib64/libx.so"
    assert blob_path("foo@1.0-impl.so", "/vendor/bin/hw/svc") == "vendor/lib64/hw/foo@1.0-impl.so"


def test_missing_symbol():
    log = ('CANNOT LINK EXECUTABLE "/vendor/bin/x": cannot locate symbol "_ZN7android6Parcel5writeEPKvm" '
           'referenced by "/vendor/lib64/libcam.so"...')
    [f] = by_rule(analyze_text(log), "linker.missing-symbol")
    assert "c++filt" in f.fix[0]


# --- init ------------------------------------------------------------------

def test_service_crash_loop_escalates():
    log = "\n".join(f"init: Service 'vendor.foo' (pid {p}) exited with status 1" for p in (10, 20, 30))
    [f] = by_rule(analyze_text(log), "init.service-exit")
    assert f.count == 3 and f.severity == Severity.ERROR
    assert "crash-looping" in f.title


def test_clean_exit_is_ignored():
    log = "init: Service 'vendor.oneshot' (pid 5) exited with status 0"
    assert not by_rule(analyze_text(log), "init.service-exit")


def test_critical_service_is_blocker():
    log = "init: Service 'surfaceflinger' (pid 5) killed by signal 11"
    [f] = by_rule(analyze_text(log), "init.service-exit")
    assert f.boot_blocker and f.severity == Severity.CRITICAL
    assert "SIGSEGV" in f.explanation


def test_service_linked_to_its_linker_error_by_pid():
    log = "\n".join([
        '12-09 10:00:00.000   640   640 F linker  : CANNOT LINK EXECUTABLE "/vendor/bin/hw/x": '
        'library "libz.so" not found: needed by main executable',
        "12-09 10:00:00.010     1     1 I init    : Service 'vendor.x' (pid 640) exited with status 1",
    ])
    [svc] = by_rule(analyze_text(log), "init.service-exit")
    assert "Missing library libz.so" in svc.fix[0]


def test_no_domain_drafts_policy():
    log = ("init: Could not start service 'vendor.ir' as part of class 'hal': File "
           '/vendor/bin/hw/android.hardware.ir@1.0-service(labeled "u:object_r:vendor_file:s0") has '
           "incorrect label or no domain transition from u:r:init:s0 to another SELinux domain defined.")
    [f] = by_rule(analyze_text(log), "init.no-domain")
    assert f.data["domain"] == "hal_ir"
    assert "init_daemon_domain(hal_ir)" in f.snippet


def test_domain_name():
    assert domain_name("/vendor/bin/hw/android.hardware.light@2.0-service.xiaomi") == "hal_light_xiaomi"
    assert domain_name("/vendor/bin/thermal-engine") == "thermal_engine"


def test_critical_process_reboot():
    log = "init: critical process 'vold' exited 4 times in 4 minutes; rebooting into bootloader"
    [f] = by_rule(analyze_text(log), "init.critical-process")
    assert f.boot_blocker and f.severity == Severity.CRITICAL


def test_reboot_reason_user_vs_failure():
    ok = by_rule(analyze_text("init: Received sys.powerctl='reboot,userrequested' from pid: 1"), "init.reboot-reason")
    bad = by_rule(analyze_text("init: Received sys.powerctl='reboot,fs_mgr_mount_all' from pid: 1"), "init.reboot-reason")
    assert ok[0].severity == Severity.INFO
    assert bad[0].severity == Severity.ERROR and bad[0].boot_blocker


# --- Kernel ----------------------------------------------------------------

OOPS = """\
[    5.1] Unable to handle kernel paging request at virtual address dead000000000108
[    5.1] Internal error: Oops: 96000044 [#1] PREEMPT SMP
[    5.1] CPU: 1 PID: 77 Comm: insmod Tainted: G O
[    5.1] pc : list_del+0x10/0x40
[    5.1] Call trace:
[    5.1]  list_del+0x10/0x40
[    5.1]  my_probe+0x88/0x200 [my_drv]
[    5.1] Kernel panic - not syncing: Fatal exception
"""


def test_oops_with_trace_and_panic():
    [f] = by_rule(analyze_text(OOPS), "kernel.crash")
    assert f.severity == Severity.CRITICAL and f.boot_blocker
    assert f.data["function"] == "list_del"
    assert f.data["comm"] == "insmod"
    assert f.data["trace"] == ["list_del", "my_probe [my_drv]"]
    assert f.data["panic"] == "Fatal exception"
    assert "my_drv" in " ".join(f.fix)


def test_warn_on_is_warning():
    log = "[ 3.0] WARNING: CPU: 0 PID: 1 at drivers/gpu/msm/foo.c:123 foo_init+0x40/0x80"
    [f] = by_rule(analyze_text(log), "kernel.crash")
    assert f.severity == Severity.WARNING and not f.boot_blocker


def test_firmware_and_probe():
    log = "\n".join([
        "[ 2.0] Direct firmware load for novatek/nt36672.bin failed with error -2",
        "[ 2.1] nt36xxx: probe of 0-0062 failed with error -517",
    ])
    r = analyze_text(log)
    [fw] = by_rule(r, "kernel.firmware-missing")
    assert fw.data["blob"] == "vendor/firmware/novatek/nt36672.bin"
    [pr] = by_rule(r, "kernel.probe-failed")
    assert "EPROBE_DEFER" in pr.title


# --- Userspace crashes ------------------------------------------------------

TOMBSTONE = """\
F DEBUG   : *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
F DEBUG   : pid: 900, tid: 900, name: surfaceflinger  >>> /system/bin/surfaceflinger <<<
F DEBUG   : signal 6 (SIGABRT), code -1 (SI_QUEUE), fault addr --------
F DEBUG   : Abort message: 'Could not get IComposer'
F DEBUG   :       #00 pc 000000000004e6d8  /apex/com.android.runtime/lib64/bionic/libc.so (abort+164) (BuildId: 1)
F DEBUG   :       #01 pc 00000000000a1b2c  /system/lib64/libsurfaceflinger.so (BuildId: 2)
"""


def test_tombstone():
    [f] = by_rule(analyze_text(TOMBSTONE), "crash.native")
    assert f.title == "Native crash: surfaceflinger (SIGABRT)"
    assert f.boot_blocker and f.severity == Severity.CRITICAL
    assert f.data["abort"] == "Could not get IComposer"
    assert f.data["frames"] == ["libc.so (abort+164)", "libsurfaceflinger.so"]


JAVA = """\
E AndroidRuntime: FATAL EXCEPTION: main
E AndroidRuntime: Process: com.android.systemui, PID: 2100
E AndroidRuntime: java.lang.RuntimeException: Unable to create service
E AndroidRuntime: 	at android.app.ActivityThread.handleCreateService(ActivityThread.java:4700)
E AndroidRuntime: Caused by: android.content.res.Resources$NotFoundException: String resource ID #0x0
E AndroidRuntime: 	at android.content.res.Resources.getText(Resources.java:444)
"""


def test_java_crash_root_cause():
    [f] = by_rule(analyze_text(JAVA), "crash.java")
    assert f.data["process"] == "com.android.systemui"
    assert f.data["root_cause"] == "android.content.res.Resources$NotFoundException"
    assert f.boot_blocker
    assert any("overlay" in x for x in f.fix)


def test_hal_declared_snippets():
    r = analyze_text("\n".join([
        "hwservicemanager: getTransport: Cannot find entry android.hardware.power@1.3::IPower/default "
        "in either framework or device VINTF manifest.",
        "servicemanager: Could not find android.hardware.light.ILights/default in the VINTF manifest.",
    ]))
    [h] = by_rule(r, "hal.hidl-not-declared")
    [a] = by_rule(r, "hal.aidl-not-declared")
    assert "<fqname>@1.3::IPower/default</fqname>" in h.snippet
    assert "<name>android.hardware.light</name>" in a.snippet


def test_crash_is_linked_to_missing_hal():
    log = "\n".join([
        "hwservicemanager: getTransport: Cannot find entry android.hardware.power@1.3::IPower/default "
        "in either framework or device VINTF manifest.",
        "E AndroidRuntime: *** FATAL EXCEPTION IN SYSTEM PROCESS: main",
        "E AndroidRuntime: java.lang.NullPointerException: Attempt to invoke interface method "
        "'void android.hardware.power.V1_3.IPower.powerHint()' on a null object reference",
        "E AndroidRuntime: 	at com.android.server.power.PowerManagerService.init(PowerManagerService.java:1)",
    ])
    r = analyze_text(log)
    [h] = by_rule(r, "hal.hidl-not-declared")
    assert h.boot_blocker and h.severity == Severity.ERROR
    [c] = by_rule(r, "crash.java")
    assert c.fix[0].startswith("Likely cause: HIDL HAL not declared")


# --- Mount -----------------------------------------------------------------

def test_first_stage_mount():
    log = "\n".join([
        "init: [libfs_mgr] __mount(source=/dev/block/dm-0,target=/system,type=erofs)=-1: Invalid argument",
        "init: Failed to mount required partitions early ...",
    ])
    r = analyze_text(log)
    assert by_rule(r, "mount.first-stage")[0].boot_blocker
    assert by_rule(r, "mount.mount-error")[0].title == "Mount of /system failed (Invalid argument)"
