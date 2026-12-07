"""Offline tests: all OS discovery, filesystem checks, and native calls are mocked."""

from __future__ import annotations

import ctypes
import errno
import os
import plistlib
import posixpath
import subprocess
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import secretboot_v2 as sb
from scripts import hiddenboot_unmount as helper

# Synthetic fixture identifiers; these do not identify any real machine or disk.
BOOT_GROUP = "11111111-1111-4111-8111-111111111111"
BOOT_SYSTEM = "22222222-2222-4222-8222-222222222222"
BOOT_SNAPSHOT = "33333333-3333-4333-8333-333333333333"
TARGET_GROUP = "44444444-4444-4444-8444-444444444444"
TARGET_SYSTEM = "55555555-5555-4555-8555-555555555555"
TARGET_DATA = "66666666-6666-4666-8666-666666666666"
OTHER_SYSTEM = "77777777-7777-4777-8777-777777777777"
SCRATCH_UUID = "88888888-8888-4888-8888-888888888888"
SCRATCH_DEVICE = "disk80s1"
SYSTEM_PATH = "/Volumes/ThrowawaySystem"
DATA_PATH = "/Volumes/SecondaryData"
SCRATCH_PATH = "/Volumes/ThrowawayScratch"


@pytest.fixture(autouse=True)
def no_live_os_calls(monkeypatch):
    """Make accidental subprocess, libSystem, stat, and mount checks impossible."""
    fake_path = SimpleNamespace(
        isabs=posixpath.isabs,
        realpath=Mock(side_effect=posixpath.normpath),
        exists=Mock(return_value=True),
        isdir=Mock(return_value=True),
        ismount=Mock(return_value=True),
    )
    fake_os = SimpleNamespace(
        path=fake_path,
        stat=Mock(side_effect=lambda path: SimpleNamespace(st_dev=10 if path == "/" else 20)),
        geteuid=Mock(return_value=0),
        fsencode=os.fsencode,
        strerror=os.strerror,
    )
    fake_subprocess = SimpleNamespace(
        run=Mock(side_effect=AssertionError("A live subprocess is forbidden in offline tests")),
        TimeoutExpired=subprocess.TimeoutExpired,
    )
    monkeypatch.setattr(sb, "os", fake_os)
    monkeypatch.setattr(helper, "os", fake_os)
    monkeypatch.setattr(sb, "subprocess", fake_subprocess)
    monkeypatch.setattr(helper, "subprocess", fake_subprocess)
    monkeypatch.setattr(sb.ctypes, "CDLL", Mock(side_effect=AssertionError("Native libraries are forbidden")))
    monkeypatch.setattr(sb.ctypes, "get_errno", Mock(return_value=0))
    monkeypatch.setattr(sb, "_c_fsctl", None)
    return SimpleNamespace(os=fake_os, subprocess=fake_subprocess)


@pytest.fixture
def discovery():
    """Shape follows real listVolumeGroups output, including DiskUUID and Role."""
    groups = {
        "Containers": [
            {"ContainerReference": "disk80", "VolumeGroups": []},
            {
                "ContainerReference": "disk81",
                "VolumeGroups": [{
                    "APFSVolumeGroupUUID": BOOT_GROUP,
                    "Volumes": [{"DeviceIdentifier": "disk81s1", "DiskUUID": BOOT_SYSTEM, "Role": "System"}],
                }],
            },
            {
                "ContainerReference": "disk82",
                "VolumeGroups": [{
                    "APFSVolumeGroupUUID": TARGET_GROUP,
                    "Volumes": [
                        {"DeviceIdentifier": "disk82s2", "DiskUUID": TARGET_DATA, "Role": "Data"},
                        {"DeviceIdentifier": "disk82s1", "DiskUUID": TARGET_SYSTEM, "Role": "System"},
                    ],
                }],
            },
        ]
    }
    boot = {
        "APFSVolumeGroupID": BOOT_GROUP,
        # On a booted SSV, VolumeUUID can be the snapshot UUID, not the group UUID.
        "VolumeUUID": BOOT_SNAPSHOT,
        "DeviceIdentifier": "disk81s1s1",
        "MountPoint": "/",
        "APFSSnapshot": True,
        "Sealed": "Yes", "FileVault": True,
    }
    primary = {
        "APFSVolumeGroupID": BOOT_GROUP, "VolumeUUID": BOOT_SYSTEM,
        "DeviceIdentifier": "disk81s1", "Roles": ["System"], "Sealed": "Yes",
        "FileVault": False, "Locked": False, "WritableVolume": False,
        # The base System volume can lack a MountPoint when a snapshot is booted.
    }
    secondary = {
        "APFSVolumeGroupID": TARGET_GROUP, "VolumeUUID": TARGET_SYSTEM,
        "DeviceIdentifier": "disk82s1", "Roles": ["System"], "MountPoint": SYSTEM_PATH,
        "Sealed": "No", "FileVault": False, "Locked": False, "WritableVolume": True,
        "FilesystemType": "apfs", "VolumeName": "Throwaway System",
    }
    data = {
        "APFSVolumeGroupID": TARGET_GROUP, "VolumeUUID": TARGET_DATA,
        "DeviceIdentifier": "disk82s2", "Roles": ["Data"],
        "FileVault": True, "Locked": True, "Sealed": "No", "WritableVolume": False,
        # MountPoint is deliberately absent for this locked volume.
    }
    scratch = {
        "VolumeUUID": SCRATCH_UUID, "DeviceIdentifier": SCRATCH_DEVICE,
        "MountPoint": SCRATCH_PATH, "Roles": [], "APFSSnapshot": False,
        "Sealed": "No", "FileVault": False, "Locked": False, "WritableVolume": True,
        "FilesystemType": "apfs", "VolumeName": "Throwaway Scratch",
    }
    apfs = {
        "Containers": [
            {"ContainerReference": "disk80", "Volumes": [
                {"DeviceIdentifier": SCRATCH_DEVICE, "APFSVolumeUUID": SCRATCH_UUID, "Roles": []},
            ]},
            {"ContainerReference": "disk81", "Volumes": [
                {"DeviceIdentifier": "disk81s1", "APFSVolumeUUID": BOOT_SYSTEM, "Roles": ["System"]},
            ]},
            {"ContainerReference": "disk82", "Volumes": [
                {"DeviceIdentifier": "disk82s1", "APFSVolumeUUID": TARGET_SYSTEM, "Roles": ["System"]},
                {"DeviceIdentifier": "disk82s2", "APFSVolumeUUID": TARGET_DATA, "Roles": ["Data"]},
            ]},
        ],
    }
    return SimpleNamespace(
        groups=groups, apfs=apfs, boot=boot, primary=primary,
        secondary=secondary, data=data, scratch=scratch,
    )


@pytest.fixture
def mocked_diskutil(no_live_os_calls, discovery):
    """Return realistic XML plist bytes; no diskutil process is ever spawned."""
    def run(argv, **kwargs):
        assert argv[0] == sb.DISKUTIL
        args = tuple(argv[1:])
        if args == ("apfs", "listVolumeGroups", "-plist"):
            value = discovery.groups
        elif args == ("apfs", "list", "-plist"):
            value = discovery.apfs
        elif args[:2] == ("info", "-plist") and len(args) == 3:
            info = {
                "/": discovery.boot,
                "disk81s1": discovery.primary,
                "disk82s1": discovery.secondary,
                "disk82s2": discovery.data,
                SYSTEM_PATH: discovery.secondary,
                TARGET_SYSTEM: discovery.secondary,
                TARGET_DATA: discovery.data,
                SCRATCH_PATH: discovery.scratch,
                SCRATCH_DEVICE: discovery.scratch,
            }
            if DATA_PATH in info:
                raise AssertionError("Unexpected fixture collision")
            if args[2] == DATA_PATH:
                value = discovery.data
            else:
                value = info[args[2]]
        else:
            raise AssertionError(f"Unexpected or mutating diskutil call: {argv!r}")
        return SimpleNamespace(returncode=0, stdout=plistlib.dumps(value), stderr=b"")

    no_live_os_calls.subprocess.run.side_effect = run
    return no_live_os_calls.subprocess.run


class FakeFsctl:
    def __init__(self, flag=-1, result=0):
        self.flag = flag
        self.result = result
        self.write_result = 0
        self.ignore_writes = False
        self.calls = []
        self.argtypes = None
        self.restype = None

    def __call__(self, path, request, pointer, options):
        value = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_int))
        command = value.contents.value
        self.calls.append((path, request, command, options))
        if self.result:
            return self.result
        if command != 0 and self.write_result:
            return self.write_result
        if command == 0:
            value.contents.value = self.flag
        elif not self.ignore_writes:
            self.flag = command
        return 0


@pytest.fixture
def fake_fsctl(monkeypatch):
    function = FakeFsctl()
    loader = Mock(return_value=SimpleNamespace(fsctl=function))
    monkeypatch.setattr(sb.ctypes, "CDLL", loader)
    return function, loader


def test_realistic_plist_parsing_walks_every_container(mocked_diskutil, discovery):
    groups = sb.list_groups()
    assert [item[0] for item in groups] == ["disk81", "disk82"]
    container, vg = sb.find_group(groups, TARGET_GROUP)
    assert container == "disk82"
    assert sb.system_volume(vg).get("DiskUUID") == TARGET_SYSTEM
    assert sb.get_booted_group_uuid() == BOOT_GROUP
    assert mocked_diskutil.call_args_list[0].args[0] == [sb.DISKUTIL, "apfs", "listVolumeGroups", "-plist"]


def test_default_status_shows_locked_and_unmounted_without_root(
    no_live_os_calls, mocked_diskutil, fake_fsctl, capsys
):
    no_live_os_calls.os.geteuid.return_value = 501
    assert sb.main([]) == 0
    out = capsys.readouterr().out
    assert "Locked / Unmounted" in out
    assert "Unmounted" in out
    assert "FileVault: Yes" in out
    assert "Sealed: No" in out
    assert "VolBootable: unset (-1)" in out
    assert "VolBootable: not queried (ambiguous group or not a unique System-role volume)" in out
    assert "Booted / snapshot VolBootable" in out
    assert "Booted / snapshot: Mounted at / | Sealed: Yes | FileVault: Yes" in out
    no_live_os_calls.os.geteuid.assert_not_called()
    assert [(c[0], c[2]) for c in fake_fsctl[0].calls] == [(b"/", 0), (SYSTEM_PATH.encode(), 0)]


@pytest.mark.parametrize("root_info", [
    {},
    {"APFSVolumeGroupID": "", "VolumeUUID": BOOT_SNAPSHOT},
    {"APFSVolumeGroupID": "not-a-uuid", "VolumeUUID": BOOT_SNAPSHOT},
    {"APFSVolumeGroupID": BOOT_GROUP},
    {"APFSVolumeGroupID": BOOT_GROUP, "VolumeUUID": ""},
    {"APFSVolumeGroupID": "00000000-0000-0000-0000-000000000000", "VolumeUUID": BOOT_SNAPSHOT},
    {"APFSVolumeGroupID": BOOT_GROUP, "VolumeUUID": BOOT_SNAPSHOT},
    {"APFSVolumeGroupID": BOOT_GROUP, "VolumeUUID": BOOT_SNAPSHOT, "MountPoint": SYSTEM_PATH},
])
def test_missing_or_invalid_root_identity_aborts_before_target_discovery(
    discovery, root_info, mocked_diskutil, capsys
):
    discovery.boot = root_info
    assert sb.main(["clear", "--vgid", TARGET_GROUP]) == 1
    assert "Cannot identify the booted / volume group" in capsys.readouterr().err
    assert len(mocked_diskutil.call_args_list) == 1
    assert mocked_diskutil.call_args.args[0] == [sb.DISKUTIL, "info", "-plist", "/"]
    assert sb.ctypes.CDLL.call_count == 0


def test_failed_root_discovery_aborts_before_any_other_calls(no_live_os_calls, capsys):
    no_live_os_calls.subprocess.run.return_value = SimpleNamespace(
        returncode=1, stdout=b"", stderr=b"permission denied"
    )
    no_live_os_calls.subprocess.run.side_effect = None
    assert sb.main(["hide", "--vgid", TARGET_GROUP]) == 1
    assert "permission denied" in capsys.readouterr().err
    assert no_live_os_calls.subprocess.run.call_count == 1
    assert sb.ctypes.CDLL.call_count == 0


def test_matching_boot_group_is_hard_blocked_before_target_lookup(mocked_diskutil, capsys):
    assert sb.main(["hide", "--vgid", BOOT_GROUP.lower()]) == 1
    assert "currently booted" in capsys.readouterr().err
    assert mocked_diskutil.call_count == 1
    assert sb.ctypes.CDLL.call_count == 0


@pytest.mark.parametrize("protected", ["/", "/System/Volumes/Data", "/Volumes/alias"])
def test_active_mountpoints_and_realpath_aliases_are_blocked(
    protected, no_live_os_calls, mocked_diskutil, capsys
):
    def resolve(path):
        if path == "/Volumes/alias":
            return "/System/Volumes/Data"
        return posixpath.normpath(path)
    no_live_os_calls.os.path.realpath.side_effect = resolve
    assert sb.main(["clear", "--mountpoint", protected]) == 1
    assert "protected active path" in capsys.readouterr().err
    assert sb.ctypes.CDLL.call_count == 0


@pytest.mark.parametrize("reason", ["missing", "not_directory", "not_mount", "same_device"])
def test_unmounted_or_root_backed_target_never_reaches_fsctl(
    reason, no_live_os_calls, mocked_diskutil, capsys
):
    if reason == "missing":
        no_live_os_calls.os.path.exists.side_effect = lambda p: p != SYSTEM_PATH
    elif reason == "not_directory":
        no_live_os_calls.os.path.isdir.side_effect = lambda p: p != SYSTEM_PATH
    elif reason == "not_mount":
        no_live_os_calls.os.path.ismount.side_effect = lambda p: p != SYSTEM_PATH
    else:
        no_live_os_calls.os.stat.side_effect = lambda p: SimpleNamespace(st_dev=10)
    assert sb.main(["hide", "--vgid", TARGET_GROUP]) == 1
    assert "mounted volume" in capsys.readouterr().err or reason == "same_device"
    assert sb.ctypes.CDLL.call_count == 0


def test_device_nodes_never_reach_fsctl(no_live_os_calls, mocked_diskutil, capsys):
    assert sb.main(["hide", "--mountpoint", "/dev/disk82s1"]) == 1
    assert "device node" in capsys.readouterr().err
    assert sb.ctypes.CDLL.call_count == 0


@pytest.mark.parametrize("variant", ["data_only", "roles_fallback", "two_systems", "contradictory_roles"])
def test_strict_system_role_resolution_rejects_data_and_ambiguity(
    variant, discovery, mocked_diskutil, capsys
):
    volumes = discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"]
    if variant == "data_only":
        volumes[:] = [volumes[0]]
    elif variant == "roles_fallback":
        volumes[:] = [{**volumes[0], "Roles": ["System"]}]
    elif variant == "two_systems":
        volumes.append({"DeviceIdentifier": "disk82s3", "DiskUUID": OTHER_SYSTEM, "Role": "System"})
    else:
        volumes[1]["Roles"] = ["Data"]
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "System" in capsys.readouterr().err or variant == "contradictory_roles"
    assert sb.ctypes.CDLL.call_count == 0


def test_explicit_data_mountpoint_cannot_be_used_as_a_system_target(discovery, mocked_diskutil, capsys):
    discovery.data.update({"MountPoint": DATA_PATH, "Locked": False})
    assert sb.main(["clear", "--mountpoint", DATA_PATH]) == 1
    assert "not the group's System-role volume" in capsys.readouterr().err
    assert sb.ctypes.CDLL.call_count == 0


def test_info_role_and_uuid_must_agree_with_group(discovery, mocked_diskutil, capsys):
    discovery.secondary["Roles"] = ["Data"]
    assert sb.main(["hide", "--vgid", TARGET_GROUP]) == 1
    assert "non-System" in capsys.readouterr().err
    assert sb.ctypes.CDLL.call_count == 0


@pytest.mark.parametrize("field,value", [
    ("Sealed", "Yes"), ("Sealed", "Unknown"), ("WritableVolume", False),
    ("Locked", True), ("Locked", "Unknown"),
])
def test_sealed_readonly_or_unknown_targets_are_proactively_refused(
    field, value, discovery, mocked_diskutil, capsys
):
    discovery.secondary[field] = value
    assert sb.main(["hide", "--vgid", TARGET_GROUP]) == 1
    err = capsys.readouterr().err
    assert "unsealed" in err and "EROFS" in err and "errno 30" in err
    assert sb.ctypes.CDLL.call_count == 0


def test_roleless_scratch_mountpoint_can_be_queried_without_root(
    no_live_os_calls, mocked_diskutil, fake_fsctl, capsys
):
    no_live_os_calls.os.geteuid.return_value = 501
    assert sb.main(["status", "--mountpoint", SCRATCH_PATH]) == 0
    output = capsys.readouterr().out
    assert "Ungrouped role-less APFS volume" in output
    assert "VolBootable: unset (-1)" in output
    assert [call[0] for call in fake_fsctl[0].calls] == [SCRATCH_PATH.encode()]
    no_live_os_calls.os.geteuid.assert_not_called()


def test_roleless_scratch_status_can_inspect_a_readonly_mount(discovery, mocked_diskutil, fake_fsctl):
    discovery.scratch.update({"WritableVolume": False, "Sealed": "Yes"})
    assert sb.main(["status", "--mountpoint", SCRATCH_PATH]) == 0
    assert [call[2] for call in fake_fsctl[0].calls] == [0]


def test_roleless_scratch_mountpoint_read_set_clear_flow(mocked_diskutil, fake_fsctl, capsys):
    assert sb.main(["set", "--mountpoint", SCRATCH_PATH]) == 0
    assert sb.main(["clear", "--mountpoint", SCRATCH_PATH]) == 0
    assert [call[2] for call in fake_fsctl[0].calls] == [0, 1, 0, 0, -1, 0]
    assert all(call[0] == SCRATCH_PATH.encode() for call in fake_fsctl[0].calls)
    assert "role Role-less" in capsys.readouterr().out
    assert any(call.args[0] == [sb.DISKUTIL, "apfs", "list", "-plist"]
               for call in mocked_diskutil.call_args_list)


def test_roleless_scratch_dry_run_needs_no_root(no_live_os_calls, mocked_diskutil, fake_fsctl):
    no_live_os_calls.os.geteuid.return_value = 501
    assert sb.main(["set", "--mountpoint", SCRATCH_PATH, "--dry-run"]) == 0
    assert [call[2] for call in fake_fsctl[0].calls] == [0]
    no_live_os_calls.os.geteuid.assert_not_called()


@pytest.mark.parametrize("variant", [
    "data_role", "unknown_role", "ambiguous_roles", "info_data_role", "empty_group_field",
    "snapshot", "snapshot_device", "not_apfs", "sealed", "readonly", "locked", "unknown_lock", "group_member",
    "duplicate_uuid", "duplicate_device", "root_uuid", "boot_group_uuid", "malformed_apfs_list",
])
def test_scratch_selection_fails_closed_on_unsafe_or_ambiguous_identity(
    variant, discovery, mocked_diskutil, capsys
):
    listed = discovery.apfs["Containers"][0]["Volumes"][0]
    if variant == "data_role":
        listed["Roles"] = ["Data"]
    elif variant == "unknown_role":
        listed.pop("Roles")
    elif variant == "ambiguous_roles":
        listed["Roles"] = ["System", "Data"]
    elif variant == "info_data_role":
        discovery.scratch["Roles"] = ["Data"]
    elif variant == "empty_group_field":
        discovery.scratch["APFSVolumeGroupID"] = ""
    elif variant == "snapshot":
        discovery.scratch["APFSSnapshot"] = True
    elif variant == "snapshot_device":
        discovery.scratch["DeviceIdentifier"] = "disk80s1s1"
    elif variant == "not_apfs":
        discovery.scratch["FilesystemType"] = "hfs"
    elif variant == "sealed":
        discovery.scratch["Sealed"] = "Yes"
    elif variant == "readonly":
        discovery.scratch["WritableVolume"] = False
    elif variant == "locked":
        discovery.scratch["Locked"] = True
    elif variant == "unknown_lock":
        discovery.scratch["Locked"] = "Unknown"
    elif variant == "group_member":
        discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"].append({
            "DeviceIdentifier": SCRATCH_DEVICE, "DiskUUID": SCRATCH_UUID, "Role": "Data",
        })
    elif variant == "duplicate_uuid":
        discovery.apfs["Containers"][0]["Volumes"].append({
            "DeviceIdentifier": "disk80s2", "APFSVolumeUUID": SCRATCH_UUID, "Roles": [],
        })
    elif variant == "duplicate_device":
        discovery.apfs["Containers"][0]["Volumes"].append({
            "DeviceIdentifier": SCRATCH_DEVICE, "APFSVolumeUUID": OTHER_SYSTEM, "Roles": [],
        })
    elif variant == "root_uuid":
        discovery.boot["VolumeUUID"] = SCRATCH_UUID
    elif variant == "boot_group_uuid":
        discovery.scratch["VolumeUUID"] = BOOT_GROUP
        listed["APFSVolumeUUID"] = BOOT_GROUP
    else:
        discovery.apfs.pop("Containers")
    assert sb.main(["set", "--mountpoint", SCRATCH_PATH]) == 1
    assert "ERROR:" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


def test_scratch_rejects_mismatched_device_info(discovery, mocked_diskutil, capsys):
    original = mocked_diskutil.side_effect
    def run(argv, **kwargs):
        if argv[1:] == ["info", "-plist", SCRATCH_DEVICE]:
            info = {**discovery.scratch, "VolumeUUID": OTHER_SYSTEM}
            return SimpleNamespace(returncode=0, stdout=plistlib.dumps(info), stderr=b"")
        return original(argv, **kwargs)
    mocked_diskutil.side_effect = run
    assert sb.main(["set", "--mountpoint", SCRATCH_PATH]) == 1
    assert "identity differs" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


def test_scratch_rechecks_role_before_writing(discovery, mocked_diskutil, fake_fsctl, monkeypatch, capsys):
    original = sb.fsctl_apfs_bootable
    def query_then_change_role(path, cmd, **kwargs):
        result = original(path, cmd, **kwargs)
        if cmd == 0:
            discovery.apfs["Containers"][0]["Volumes"][0]["Roles"] = ["Data"]
        return result
    monkeypatch.setattr(sb, "fsctl_apfs_bootable", query_then_change_role)
    assert sb.main(["set", "--mountpoint", SCRATCH_PATH]) == 1
    assert "Roles" in capsys.readouterr().err
    assert [call[2] for call in fake_fsctl[0].calls] == [0]


def test_scratch_uuid_is_not_a_volume_group_selector(mocked_diskutil, capsys):
    assert sb.main(["set", "--vgid", SCRATCH_UUID]) == 1
    assert "found 0" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


def test_group_write_rejects_snapshot_and_empty_mountpoint_observation(discovery, mocked_diskutil, capsys):
    discovery.secondary["APFSSnapshot"] = True
    assert sb.main(["set", "--vgid", TARGET_GROUP]) == 1
    assert "Snapshots" in capsys.readouterr().err
    discovery.secondary["APFSSnapshot"] = False
    original = mocked_diskutil.side_effect
    def run(argv, **kwargs):
        if argv[1:] == ["info", "-plist", SYSTEM_PATH]:
            info = {**discovery.secondary, "MountPoint": ""}
            return SimpleNamespace(returncode=0, stdout=plistlib.dumps(info), stderr=b"")
        return original(argv, **kwargs)
    mocked_diskutil.side_effect = run
    assert sb.main(["set", "--vgid", TARGET_GROUP]) == 1
    assert "mounted path" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


def test_ctypes_signature_and_0_1_minus_1_write_readback_flow(mocked_diskutil, fake_fsctl, capsys):
    function, loader = fake_fsctl
    assert sb.main(["show", "--mountpoint", SYSTEM_PATH]) == 0
    assert sb.main(["clear", "--vgid", TARGET_GROUP]) == 0
    assert [call[2] for call in function.calls] == [0, 1, 0, 0, -1, 0]
    assert all(call[0] == SYSTEM_PATH.encode() for call in function.calls)
    assert all(call[1] == 0xC0044A57 and call[3] == 0 for call in function.calls)
    loader.assert_called_once_with("/usr/lib/libSystem.B.dylib", use_errno=True)
    assert function.argtypes == (ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_int), ctypes.c_uint)
    assert function.restype is ctypes.c_int
    assert "Verified VolBootable: -1" in capsys.readouterr().out


@pytest.mark.parametrize("result", [-1, 1])
def test_every_nonzero_fsctl_result_captures_errno_and_explains_erofs(
    result, fake_fsctl, mocked_diskutil, monkeypatch
):
    function, _ = fake_fsctl
    function.result = result
    get_errno = Mock(return_value=errno.EROFS)
    monkeypatch.setattr(sb.ctypes, "get_errno", get_errno)
    target = sb.resolve_write_target(
        sb.list_groups(), vgid=TARGET_GROUP, mountpoint=SYSTEM_PATH, boot_group=BOOT_GROUP
    )
    with pytest.raises(OSError) as raised:
        sb.fsctl_apfs_bootable(SYSTEM_PATH, 1, write_target=target)
    get_errno.assert_called_once_with()
    assert raised.value.errno == 30
    assert "apfs.kext" in str(raised.value)
    assert "read-only" in str(raised.value)
    assert "Signed System Volumes" in str(raised.value)


def test_dry_run_only_queries_and_non_root_write_is_rejected(
    no_live_os_calls, mocked_diskutil, fake_fsctl, capsys
):
    function, _ = fake_fsctl
    no_live_os_calls.os.geteuid.return_value = 501
    assert sb.main(["set", "--vgid", TARGET_GROUP, "--dry-run"]) == 0
    assert [call[2] for call in function.calls] == [0]
    assert "DRY RUN" in capsys.readouterr().out
    no_live_os_calls.os.geteuid.assert_not_called()
    assert sb.main(["hide", "--vgid", TARGET_GROUP]) == 1
    assert "sudo" in capsys.readouterr().err
    assert [call[2] for call in function.calls] == [0]


def test_no_implicit_write_target_and_invalid_uuid(no_live_os_calls, capsys):
    assert sb.main(["show"]) == 1
    assert "require --vgid or --mountpoint" in capsys.readouterr().err
    no_live_os_calls.subprocess.run.assert_not_called()
    with pytest.raises(SystemExit) as exc:
        sb.main(["hide", "--vgid", ""])
    assert exc.value.code == 2


def test_revalidation_blocks_replaced_target(discovery, mocked_diskutil, fake_fsctl, monkeypatch, capsys):
    original = sb.resolve_write_target
    calls = 0
    def resolve(*args, **kwargs):
        nonlocal calls
        result = original(*args, **kwargs)
        calls += 1
        if calls == 2:
            return sb.Target(result.group, result.device, result.volume, result.mountpoint, result.st_dev + 1)
        return result
    monkeypatch.setattr(sb, "resolve_write_target", resolve)
    assert sb.main(["hide", "--vgid", TARGET_GROUP]) == 0  # already unset, so no write
    fake_fsctl[0].flag = 1
    assert sb.main(["hide", "--vgid", TARGET_GROUP]) == 1
    assert "changed during validation" in capsys.readouterr().err
    assert [call[2] for call in fake_fsctl[0].calls] == [0, 0]


def test_invalid_plists_and_malformed_containers_fail_closed(no_live_os_calls, capsys):
    runner = no_live_os_calls.subprocess.run
    runner.side_effect = None
    runner.return_value = SimpleNamespace(returncode=0, stdout=b"not a plist", stderr=b"")
    assert sb.main(["status"]) == 1
    assert "invalid plist" in capsys.readouterr().err
    runner.return_value.stdout = plistlib.dumps({"Containers": [{"VolumeGroups": "not an array"}]})
    assert sb.main(["status"]) == 1
    assert "Malformed VolumeGroups" in capsys.readouterr().err


def test_helper_skips_locked_and_booted_groups(discovery, mocked_diskutil, capsys):
    assert helper.unmount_targets([TARGET_DATA]) == 0
    assert "Locked / Unmounted" in capsys.readouterr().out
    discovery.secondary["APFSVolumeGroupID"] = BOOT_GROUP
    assert helper.unmount_targets([TARGET_SYSTEM]) == 0
    assert "currently booted" in capsys.readouterr().out
    assert all("unmount" not in call.args[0] for call in mocked_diskutil.call_args_list)


def test_helper_never_unmounts_if_root_identity_is_missing(discovery, mocked_diskutil, capsys):
    discovery.boot.pop("APFSVolumeGroupID")
    assert helper.main([TARGET_SYSTEM]) == 1
    assert "Cannot identify the booted" in capsys.readouterr().err
    assert mocked_diskutil.call_count == 1


def test_helper_unmounts_the_device_resolved_from_the_verified_uuid(discovery, mocked_diskutil, no_live_os_calls):
    original = mocked_diskutil.side_effect
    unmount = []
    def run(argv, **kwargs):
        if argv[1] == "unmount":
            unmount.append(argv)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return original(argv, **kwargs)
    no_live_os_calls.subprocess.run.side_effect = run
    assert helper.unmount_targets([TARGET_SYSTEM, TARGET_SYSTEM]) == 0
    assert unmount == [[sb.DISKUTIL, "unmount", "disk82s1"]]


def test_helper_leaves_a_busy_volume_mounted(mocked_diskutil, capsys):
    original = mocked_diskutil.side_effect

    def run(argv, **kwargs):
        if argv[1] == "unmount":
            return SimpleNamespace(returncode=1, stdout="", stderr="Volume is busy")
        return original(argv, **kwargs)

    mocked_diskutil.side_effect = run
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "Volume is busy" in capsys.readouterr().err
    unmounts = [call.args[0] for call in mocked_diskutil.call_args_list if call.args[0][1] == "unmount"]
    assert unmounts == [[sb.DISKUTIL, "unmount", "disk82s1"]]


@pytest.mark.parametrize("snapshot_device", [False, True])
def test_helper_rejects_snapshot_targets(snapshot_device, discovery, mocked_diskutil, capsys):
    if snapshot_device:
        target = discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"][1]
        target["DeviceIdentifier"] = discovery.secondary["DeviceIdentifier"] = "disk82s1s1"
    else:
        discovery.secondary["APFSSnapshot"] = True
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "snapshot" in capsys.readouterr().err.lower()
    assert all(call.args[0][1] != "unmount" for call in mocked_diskutil.call_args_list)


def test_helper_rejects_stale_mountpoint_and_role_mismatch(
    discovery, mocked_diskutil, no_live_os_calls, capsys
):
    no_live_os_calls.os.path.ismount.side_effect = lambda path: path != SYSTEM_PATH
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "not an existing mounted volume" in capsys.readouterr().err
    no_live_os_calls.os.path.ismount.return_value = True
    no_live_os_calls.os.path.ismount.side_effect = None
    discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"][1]["Role"] = "Recovery"
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "System or Data" in capsys.readouterr().err
    assert all("unmount" not in call.args[0] for call in mocked_diskutil.call_args_list)


@pytest.mark.parametrize("variant", ["duplicate_uuid", "duplicate_device", "conflicting_uuid", "missing_other_uuid", "role_mismatch"])
def test_helper_rejects_global_uuid_ambiguity_and_role_conflicts(
    variant, discovery, mocked_diskutil, capsys
):
    boot_volume = discovery.groups["Containers"][1]["VolumeGroups"][0]["Volumes"][0]
    target_volume = discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"][1]
    if variant == "duplicate_uuid":
        boot_volume["DiskUUID"] = TARGET_SYSTEM
    elif variant == "duplicate_device":
        boot_volume["DeviceIdentifier"] = "disk82s1"
    elif variant == "conflicting_uuid":
        target_volume["VolumeUUID"] = OTHER_SYSTEM
    elif variant == "missing_other_uuid":
        boot_volume.pop("DiskUUID")
    else:
        discovery.secondary["Roles"] = ["Data"]
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "Skipping" in capsys.readouterr().err
    assert all("unmount" not in call.args[0] for call in mocked_diskutil.call_args_list)


def test_helper_rejects_empty_path_mountpoint_observation(discovery, mocked_diskutil, capsys):
    original = mocked_diskutil.side_effect
    def run(argv, **kwargs):
        if argv[1:] == ["info", "-plist", SYSTEM_PATH]:
            info = {**discovery.secondary, "MountPoint": ""}
            return SimpleNamespace(returncode=0, stdout=plistlib.dumps(info), stderr=b"")
        return original(argv, **kwargs)
    mocked_diskutil.side_effect = run
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "different mountpoint" in capsys.readouterr().err
    assert all("unmount" not in call.args[0] for call in mocked_diskutil.call_args_list)


def test_helper_rejects_contradictory_path_lock_state(discovery, mocked_diskutil, capsys):
    original = mocked_diskutil.side_effect
    def run(argv, **kwargs):
        if argv[1:] == ["info", "-plist", SYSTEM_PATH]:
            info = {**discovery.secondary, "Locked": "Unknown"}
            return SimpleNamespace(returncode=0, stdout=plistlib.dumps(info), stderr=b"")
        return original(argv, **kwargs)
    mocked_diskutil.side_effect = run
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "lock state" in capsys.readouterr().err
    assert all("unmount" not in call.args[0] for call in mocked_diskutil.call_args_list)


def test_helper_rechecks_target_before_unmount(discovery, mocked_diskutil, monkeypatch, capsys):
    original = helper.inspect_target
    observations = 0
    def inspect(*args):
        nonlocal observations
        target = original(*args)
        observations += 1
        if observations == 2:
            return helper.MountedVolume(target.volume, target.group, target.device, target.path, target.st_dev + 1)
        return target
    monkeypatch.setattr(helper, "inspect_target", inspect)
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "changed" in capsys.readouterr().err
    assert all("unmount" not in call.args[0] for call in mocked_diskutil.call_args_list)


def test_launchd_template_retries_and_only_contains_uuid_placeholders():
    template = Path(__file__).resolve().parents[1] / "launchd" / "org.hiddenboot.unmount.plist"
    config = plistlib.loads(template.read_bytes())
    assert config.get("RunAtLoad") is True
    assert config.get("WatchPaths") == ["/Volumes"]
    assert config.get("StartInterval") == 30
    args = config.get("ProgramArguments")
    assert args[-2:] == ["REPLACE_WITH_SECONDARY_SYSTEM_VOLUME_UUID", "REPLACE_WITH_SECONDARY_DATA_VOLUME_UUID"]
    assert "-EsSB" in args


def test_low_level_write_requires_verified_target_before_any_native_call(no_live_os_calls):
    with pytest.raises(sb.SafetyError, match="verified System or role-less scratch target"):
        sb.fsctl_apfs_bootable(SYSTEM_PATH, -1)
    no_live_os_calls.subprocess.run.assert_not_called()
    sb.ctypes.CDLL.assert_not_called()


def test_low_level_write_rechecks_the_actually_booted_group(discovery, mocked_diskutil):
    discovery.boot["APFSVolumeGroupID"] = TARGET_GROUP
    target = sb.Target(TARGET_GROUP, "disk82s1", TARGET_SYSTEM, SYSTEM_PATH, 20)
    with pytest.raises(sb.SafetyError, match="currently booted"):
        sb.fsctl_apfs_bootable(SYSTEM_PATH, -1, write_target=target)
    sb.ctypes.CDLL.assert_not_called()


def test_resolution_rejects_empty_boot_identity_even_for_internal_call():
    with pytest.raises(sb.SafetyError, match="booted Volume Group UUID"):
        sb.resolve_write_target([], vgid=TARGET_GROUP, mountpoint=None, boot_group="")


def test_internal_write_rejects_unknown_command_and_multiple_selectors(no_live_os_calls):
    with pytest.raises(sb.SafetyError, match="Unrecognized"):
        sb.run_write("unexpected", TARGET_GROUP, None, False)
    with pytest.raises(sb.SafetyError, match="not both"):
        sb.run_write("clear", TARGET_GROUP, SYSTEM_PATH, False)
    no_live_os_calls.subprocess.run.assert_not_called()


@pytest.mark.parametrize("variant", ["missing", "duplicate", "no_system"])
def test_write_requires_unambiguous_boot_group_enumeration(variant, discovery, mocked_diskutil, capsys):
    boot_groups = discovery.groups["Containers"][1]["VolumeGroups"]
    if variant == "missing":
        boot_groups.clear()
    elif variant == "duplicate":
        discovery.groups["Containers"][0]["VolumeGroups"].append(deepcopy(boot_groups[0]))
    else:
        boot_groups[0]["Volumes"][0]["Role"] = "Data"
    assert sb.main(["set", "--vgid", TARGET_GROUP]) == 1
    error = capsys.readouterr().err
    expected = "System-role" if variant == "no_system" else "volume group"
    assert expected in error
    sb.ctypes.CDLL.assert_not_called()


def test_write_rejects_a_container_without_a_volume_groups_array(discovery, mocked_diskutil, capsys):
    discovery.groups["Containers"][0].pop("VolumeGroups")
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "VolumeGroups" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


@pytest.mark.parametrize("volumes", [None, []])
def test_write_rejects_missing_or_empty_group_members(volumes, discovery, mocked_diskutil, capsys):
    group = discovery.groups["Containers"][2]["VolumeGroups"][0]
    if volumes is None:
        group.pop("Volumes")
    else:
        group["Volumes"] = volumes
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "volume group" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


@pytest.mark.parametrize("variant", ["same_group_uuid", "cross_group_uuid", "duplicate_device", "missing_other_uuid"])
def test_write_rejects_ambiguous_device_or_volume_identities(variant, discovery, mocked_diskutil, capsys):
    boot_volume = discovery.groups["Containers"][1]["VolumeGroups"][0]["Volumes"][0]
    data = discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"][0]
    if variant == "same_group_uuid":
        data["DiskUUID"] = TARGET_SYSTEM
    elif variant == "cross_group_uuid":
        boot_volume["DiskUUID"] = TARGET_SYSTEM
    elif variant == "duplicate_device":
        data["DeviceIdentifier"] = "disk82s1"
    else:
        boot_volume.pop("DiskUUID")
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    error = capsys.readouterr().err
    assert "ambiguous" in error or "Missing" in error
    sb.ctypes.CDLL.assert_not_called()


def test_internal_resolution_rejects_disagreeing_group_and_mountpoint(mocked_diskutil):
    with pytest.raises(sb.SafetyError, match="different Volume Groups"):
        sb.resolve_write_target(
            sb.list_groups(), vgid=BOOT_GROUP, mountpoint=SYSTEM_PATH, boot_group=BOOT_GROUP
        )
    sb.ctypes.CDLL.assert_not_called()


def test_duplicate_group_uuid_across_containers_is_rejected(discovery, mocked_diskutil, capsys):
    second_group = discovery.groups["Containers"][2]["VolumeGroups"][0]
    discovery.groups["Containers"][0]["VolumeGroups"].append(deepcopy(second_group))
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "found 2" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


@pytest.mark.parametrize("role", ["system", "SYSTEM", "Data", ""])
def test_role_matching_is_strictly_case_sensitive(role, discovery, mocked_diskutil):
    discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"][1]["Role"] = role
    assert sb.main(["set", "--vgid", TARGET_GROUP]) == 1
    sb.ctypes.CDLL.assert_not_called()


@pytest.mark.parametrize("variant", ["data_only", "two_systems", "duplicate_group"])
def test_default_status_reports_ambiguous_groups_but_never_queries_them(
    variant, discovery, mocked_diskutil, fake_fsctl, capsys
):
    group = discovery.groups["Containers"][2]["VolumeGroups"][0]
    if variant == "data_only":
        group["Volumes"] = [group["Volumes"][0]]
    elif variant == "two_systems":
        group["Volumes"].append({"DeviceIdentifier": "disk82s3", "DiskUUID": OTHER_SYSTEM, "Role": "System"})
    else:
        discovery.groups["Containers"][0]["VolumeGroups"].append(deepcopy(group))
    # An unknown extra device is only used in this intentionally malformed fixture.
    original = mocked_diskutil.side_effect
    def run(argv, **kwargs):
        if argv[-1] == "disk82s3":
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"unavailable")
        return original(argv, **kwargs)
    mocked_diskutil.side_effect = run
    assert sb.main([]) == (0 if variant == "data_only" else 1)
    assert "VolBootable queries skipped" in capsys.readouterr().out
    assert [call[0] for call in fake_fsctl[0].calls] == [b"/"]


def test_mismatched_listed_and_observed_volume_uuid_is_rejected(discovery, mocked_diskutil, capsys):
    discovery.secondary["VolumeUUID"] = OTHER_SYSTEM
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "UUID differs" in capsys.readouterr().err
    sb.ctypes.CDLL.assert_not_called()


def test_status_does_not_query_a_system_volume_with_a_conflicting_data_identity(
    discovery, mocked_diskutil, fake_fsctl, capsys
):
    data = discovery.groups["Containers"][2]["VolumeGroups"][0]["Volumes"][0]
    data["DiskUUID"] = TARGET_SYSTEM
    assert sb.main([]) == 1
    assert "ambiguous" in capsys.readouterr().out
    assert [call[0] for call in fake_fsctl[0].calls] == [b"/"]


def test_status_does_not_claim_a_stale_mount_is_mounted(
    no_live_os_calls, mocked_diskutil, fake_fsctl, capsys
):
    no_live_os_calls.os.path.ismount.side_effect = lambda p: p != SYSTEM_PATH
    assert sb.main([]) == 0
    assert "Unmounted (stale mountpoint:" in capsys.readouterr().out
    assert [call[0] for call in fake_fsctl[0].calls] == [b"/"]


def test_status_skips_a_conflicting_mountpoint_observation(discovery, mocked_diskutil, fake_fsctl, capsys):
    original = mocked_diskutil.side_effect

    def run(argv, **kwargs):
        if argv[1:] == ["info", "-plist", SYSTEM_PATH]:
            info = {**discovery.secondary, "MountPoint": "/Volumes/Different"}
            return SimpleNamespace(returncode=0, stdout=plistlib.dumps(info), stderr=b"")
        return original(argv, **kwargs)

    mocked_diskutil.side_effect = run
    assert sb.main(["status", "--vgid", TARGET_GROUP]) == 0
    assert "VolBootable: unavailable" in capsys.readouterr().out
    assert sb.main(["status", "--mountpoint", SYSTEM_PATH]) == 1
    assert "mountpoint" in capsys.readouterr().err
    assert fake_fsctl[0].calls == []


def test_status_does_not_query_mounted_data_volumes(discovery, mocked_diskutil, fake_fsctl):
    discovery.data.update({"MountPoint": DATA_PATH, "Locked": False})
    assert sb.main([]) == 0
    assert [call[0] for call in fake_fsctl[0].calls] == [b"/", SYSTEM_PATH.encode()]


def test_status_can_query_root_snapshot_without_confusing_its_uuid_with_the_base(
    mocked_diskutil, fake_fsctl, capsys
):
    assert sb.main(["status", "--mountpoint", "/"]) == 0
    assert "Booted / snapshot VolBootable" in capsys.readouterr().out
    assert [call[0] for call in fake_fsctl[0].calls] == [b"/"]


def test_status_still_works_when_root_identity_is_unavailable(discovery, mocked_diskutil, fake_fsctl, capsys):
    discovery.boot.pop("APFSVolumeGroupID")
    assert sb.main([]) == 0
    assert "Booted / snapshot VolBootable" not in capsys.readouterr().out
    assert [call[0] for call in fake_fsctl[0].calls] == [SYSTEM_PATH.encode()]


def test_unexpected_query_value_aborts_before_write(mocked_diskutil, fake_fsctl, capsys):
    fake_fsctl[0].flag = 0
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "Unexpected VolBootable" in capsys.readouterr().err
    assert [call[2] for call in fake_fsctl[0].calls] == [0]


def test_successful_fsctl_with_bad_readback_is_an_error(mocked_diskutil, fake_fsctl, capsys):
    function, _ = fake_fsctl
    function.ignore_writes = True
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "read-back" in capsys.readouterr().err
    assert [call[2] for call in function.calls] == [0, 1, 0]


@pytest.mark.parametrize("changed_at", [4, 5])
def test_write_does_not_claim_verification_when_target_changes_around_readback(
    changed_at, mocked_diskutil, fake_fsctl, monkeypatch, capsys
):
    original = sb.resolve_write_target
    calls = 0
    def resolve(*args, **kwargs):
        nonlocal calls
        target = original(*args, **kwargs)
        calls += 1
        if calls == changed_at:
            return sb.Target(target.group, target.device, target.volume, target.mountpoint, target.st_dev + 1)
        return target
    monkeypatch.setattr(sb, "resolve_write_target", resolve)
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    assert "read-back failed" in capsys.readouterr().err
    expected = [0, 1] if changed_at == 4 else [0, 1, 0]
    assert [call[2] for call in fake_fsctl[0].calls] == expected


def test_cli_reports_kernel_erofs_without_a_remount(mocked_diskutil, fake_fsctl, monkeypatch, capsys):
    function, _ = fake_fsctl
    function.write_result = -1
    monkeypatch.setattr(sb.ctypes, "get_errno", Mock(return_value=errno.EROFS))
    assert sb.main(["show", "--vgid", TARGET_GROUP]) == 1
    err = capsys.readouterr().err
    assert "EROFS" in err and "errno 30" in err and "read-only" in err
    assert [call[2] for call in function.calls] == [0, 1]
    assert all(call.args[0][1] in ("info", "apfs") for call in mocked_diskutil.call_args_list)


def test_helper_unmounts_mounted_secondary_data_by_uuid(
    discovery, mocked_diskutil, no_live_os_calls
):
    discovery.data.update({"MountPoint": DATA_PATH, "Locked": False, "FilesystemType": "apfs"})
    original = mocked_diskutil.side_effect
    calls = []
    def run(argv, **kwargs):
        if argv[1] == "unmount":
            calls.append(argv)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return original(argv, **kwargs)
    no_live_os_calls.subprocess.run.side_effect = run
    assert helper.unmount_targets([TARGET_DATA]) == 0
    assert calls == [[sb.DISKUTIL, "unmount", "disk82s2"]]


def test_helper_rejects_bad_uuid_and_boot_change_before_unmount(
    discovery, mocked_diskutil, monkeypatch, capsys
):
    with pytest.raises(sb.SafetyError, match="valid target volume UUID"):
        helper.unmount_targets([""])
    boot = Mock(side_effect=[BOOT_GROUP, TARGET_GROUP])
    monkeypatch.setattr(helper, "get_booted_group_uuid", boot)
    assert helper.unmount_targets([TARGET_SYSTEM]) == 1
    assert "Booted Volume Group changed" in capsys.readouterr().err
    assert all("unmount" not in call.args[0] for call in mocked_diskutil.call_args_list)


def test_diskutil_wrapper_cannot_run_mutating_commands(no_live_os_calls):
    with pytest.raises(sb.SafetyError, match="non-discovery"):
        sb.diskutil_plist("mount", "disk82s1")
    no_live_os_calls.subprocess.run.assert_not_called()


def test_pages_index_uses_readme_as_single_source_of_truth():
    root = Path(__file__).resolve().parents[1]
    index = (root / "index.md").read_text(encoding="utf-8")
    readme = (root / "README.md").read_text(encoding="utf-8")
    audit = (root / "AUDIT_NOTES.md").read_text(encoding="utf-8")
    assert "{% include_relative README.md %}" in index
    assert "replace: '](AUDIT_NOTES.md)', '](AUDIT_NOTES.html)'" in index
    assert "](AUDIT_NOTES.md)" in readme
    assert audit.startswith("---\nlayout: default\n")
    assert (root / "_layouts" / "default.html").is_file()
    assert "theme:" not in (root / "_config.yml").read_text(encoding="utf-8")
    assert "## Live Hardware Test Results" not in index
    assert "## Live Hardware Test Results" in readme


def test_local_markdown_links_point_to_existing_repository_files():
    import re
    from urllib.parse import urlsplit

    root = Path(__file__).resolve().parents[1]
    for name in ("README.md", "AUDIT_NOTES.md"):
        text = (root / name).read_text(encoding="utf-8")
        for raw in re.findall(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", text):
            link = urlsplit(raw)
            if not link.scheme and not link.netloc and link.path:
                assert (root / link.path).is_file(), (name, raw)
