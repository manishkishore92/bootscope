import gzip
import json
import zipfile
from pathlib import Path

from bootscope import analyze_text
from bootscope.cli import main
from bootscope.loader import iter_lines, sources_from_paths

SAMPLES = Path(__file__).parent / "samples"


def rules(result):
    return {f.rule_id for f in result.findings}


def test_timeline_soft_bootloop():
    text = (SAMPLES / "logcat_bootloop.txt").read_text()
    r = analyze_text(text)
    assert r.timeline.framework_starts == 3
    assert not r.timeline.completed
    # The undeclared HAL explains the system_server crash, so it is ranked first.
    assert r.findings[0].rule_id == "hal.hidl-not-declared"
    assert r.findings[0].data["is_root_cause"]
    assert r.findings[1].rule_id == "boot.soft-loop"
    assert "boot.stalled" not in rules(r)  # the loop explains it


def test_timeline_stalled():
    r = analyze_text("init: init first stage started!\ninit: init second stage started!\n")
    [f] = [f for f in r.findings if f.rule_id == "boot.stalled"]
    assert "init second stage" in f.title


def test_completed_boot_has_no_stall():
    r = analyze_text("init: init second stage started!\nI boot_progress_start: 1\n"
                     "init: processing action (sys.boot_completed=1 && ...)\n")
    assert r.timeline.completed
    assert "boot.stalled" not in rules(r)


def test_hard_loop_in_kernel_log():
    r = analyze_text((SAMPLES / "dmesg_kernel_panic.txt").read_text())
    assert "boot.hard-loop" in rules(r)
    assert r.findings[0].rule_id == "kernel.crash"


def test_loader_reads_zip_gz_and_dirs(tmp_path):
    z = tmp_path / "bugreport-test.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("bugreport-test.txt", "init: critical process 'vold' exited 4 times in 4 minutes\n")
        zf.writestr("FS/data/tombstones/tombstone_00.pb", b"\x00\x01\x02binary")
    g = tmp_path / "logs" / "dmesg.txt.gz"
    g.parent.mkdir()
    with gzip.open(g, "wt") as fh:
        fh.write("[ 1.0] Direct firmware load for x.bin failed with error -2\n")
    (tmp_path / "logs" / "junk.bin").write_bytes(b"\x00" * 100)

    lines = list(iter_lines(sources_from_paths([str(z), str(g.parent)])))
    assert [ln.source.split("/")[-1] for ln in lines] == ["bugreport-test.zip!bugreport-test.txt", "dmesg.txt.gz"]


def test_cli_json_and_fail_on(tmp_path, capsys):
    out = tmp_path / "r.json"
    code = main([str(SAMPLES / "ramoops_first_stage.txt"), "-f", "json", "-o", str(out), "--fail-on", "critical"])
    assert code == 1
    data = json.loads(out.read_text())
    assert data["summary"]["boot_blockers"] >= 1
    assert [f["rule"] for f in data["findings"][:2]] == ["mount.mount-error", "mount.first-stage"]


def test_cli_ok_exit_without_fail_on(tmp_path):
    assert main([str(SAMPLES / "ramoops_first_stage.txt"), "-o", str(tmp_path / "r.txt")]) == 0
    assert "First-stage mount failed" in (tmp_path / "r.txt").read_text()


def test_cli_markdown(capsys):
    assert main([str(SAMPLES / "logcat_bootloop.txt"), "--format", "markdown"]) == 0
    md = capsys.readouterr().out
    assert md.startswith("# bootscope report")
    assert "| Severity | Finding | Count | Blocker |" in md


def test_cli_emit_fixes(tmp_path, capsys):
    outdir = tmp_path / "fixes"
    main([str(SAMPLES / "logcat_bootloop.txt"), "--emit-fixes", str(outdir), "-o", str(tmp_path / "r.txt")])
    blobs = (outdir / "proprietary-files.txt").read_text()
    assert "vendor/lib64/libmmcamera_sensor_imx582.so" in blobs
    assert "set_prop(hal_camera_default, vendor_camera_prop)" in (outdir / "sepolicy/hal_camera_default.te").read_text()
    assert "genfscon sysfs /devices/platform/soc/backlight" in (outdir / "sepolicy/genfs_contexts").read_text()
    manifest = (outdir / "manifest.xml").read_text()
    assert manifest.startswith('<manifest version="1.0" type="device">')
    assert "IBiometricsFingerprint/default" in manifest


def test_cli_selinux_subcommand(capsys):
    assert main(["selinux", str(SAMPLES / "logcat_bootloop.txt")]) == 0
    out = capsys.readouterr().out
    assert "allow hal_light_default sysfs:file { open write };" in out


def test_cli_missing_file(capsys):
    assert main(["/nonexistent/log.txt"]) == 2


def test_cli_rules_lists_everything(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "selinux.avc" in out and "kernel.crash" in out
