#!/usr/bin/env python3
"""Inspect APFS VolBootable flags, or cautiously modify an explicitly selected volume.

This is research tooling, not a way to hide a standard sealed macOS installation.
No command mounts, unlocks, remounts, or changes the role of a volume.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import os
import plistlib
import re
import subprocess
import sys
import uuid
from collections import Counter
from dataclasses import dataclass
from xml.parsers.expat import ExpatError

DISKUTIL = "/usr/sbin/diskutil"
APFSIOC_VOL_BOOTABLE = 0xC0044A57  # _IOWR('J', 'W', int32_t)
SSV_NOTE = (
    "This tool permits VolBootable writes only to APFS volumes reported read-write and unsealed. "
    "On the recorded macOS build, apfs.kext rejected writes to a read-only test mount and "
    "a sealed System mount with EROFS (errno 30); normal Signed System Volumes (SSVs) are read-only."
)
_DEVICE = re.compile(r"disk[0-9]+s[0-9]+(?:s[0-9]+)?\Z")
_BASE_DEVICE = re.compile(r"disk[0-9]+s[0-9]+\Z")
_GROUP_FIELDS = ("APFSVolumeGroupID", "APFSVolumeGroupUUID", "APFSVolumeGroup")
_c_fsctl = None


class SafetyError(Exception):
    """A failed discovery, identity check, or safety precondition."""


def canonical_uuid(value: object) -> str | None:
    """Return a non-nil UUID in canonical form; malformed identifiers are not IDs."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = uuid.UUID(value.strip())
    except (ValueError, AttributeError):
        return None
    return str(parsed).upper() if parsed.int else None


def uuid_argument(value: str) -> str:
    result = canonical_uuid(value)
    if not result:
        raise argparse.ArgumentTypeError("expected a non-empty, non-nil UUID")
    return result


def _uuid_field(info: dict, keys: tuple[str, ...], description: str) -> str:
    """Reject missing, malformed, or contradictory identity fields."""
    supplied = [info.get(key) for key in keys if info.get(key) not in (None, "")]
    values = [canonical_uuid(value) for value in supplied]
    if not values or None in values or len(set(values)) != 1:
        raise SafetyError(f"Missing, invalid, or conflicting {description}; refusing to proceed.")
    return values[0]


def group_uuid(info: dict) -> str:
    return _uuid_field(info, _GROUP_FIELDS, "APFS Volume Group UUID")


def has_group_metadata(info: dict) -> bool:
    """A present but empty or malformed group field is not proof of no group."""
    return any(key in info for key in _GROUP_FIELDS)


def volume_uuid(info: dict) -> str:
    return _uuid_field(info, ("VolumeUUID", "APFSVolumeUUID"), "volume UUID")


def diskutil_plist(*args: str) -> dict:
    """Run only a read-only diskutil discovery command and decode its plist."""
    if not (
        (len(args) == 3 and args[:2] == ("info", "-plist"))
        or args in (("apfs", "listVolumeGroups", "-plist"), ("apfs", "list", "-plist"))
    ):
        raise SafetyError("Internal error: refusing a non-discovery diskutil command.")
    try:
        result = subprocess.run(
            [DISKUTIL, *args], capture_output=True, check=False, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SafetyError(f"diskutil discovery failed: {exc}") from exc
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise SafetyError(
            f"diskutil {' '.join(args)} failed: {stderr or 'no diagnostic available'}"
        )
    try:
        data = plistlib.loads(result.stdout)
    except (plistlib.InvalidFileException, ValueError, ExpatError, TypeError) as exc:
        raise SafetyError(f"diskutil returned an invalid plist: {exc}") from exc
    if not isinstance(data, dict):
        raise SafetyError("diskutil returned a plist that is not a dictionary.")
    return data


def get_booted_group_uuid() -> str:
    """Identify / by its group, never by the potentially ephemeral snapshot UUID."""
    try:
        info = diskutil_plist("info", "-plist", "/")
        boot_group = group_uuid(info)
        volume_uuid(info)  # Require a positively identified root volume as well.
        if info.get("MountPoint") != "/":
            raise SafetyError("diskutil did not confirm / as the root mountpoint.")
        return boot_group
    except SafetyError as exc:
        raise SafetyError(f"STOP: Cannot identify the booted / volume group: {exc}") from exc


def list_groups() -> list[tuple[str, dict]]:
    """Read every container; reject malformed structures rather than guessing."""
    data = diskutil_plist("apfs", "listVolumeGroups", "-plist")
    containers = data.get("Containers")
    if not isinstance(containers, list):
        raise SafetyError("listVolumeGroups plist has no valid Containers array.")
    groups = []
    for container in containers:
        if not isinstance(container, dict):
            raise SafetyError("Malformed container in listVolumeGroups plist.")
        vgs = container.get("VolumeGroups")
        if not isinstance(vgs, list):
            raise SafetyError("Malformed VolumeGroups array in listVolumeGroups plist (missing or not an array).")
        for vg in vgs:
            if not isinstance(vg, dict) or not isinstance(vg.get("Volumes"), list) or not vg["Volumes"]:
                raise SafetyError("Malformed or empty volume group in listVolumeGroups plist.")
            if any(not isinstance(volume, dict) for volume in vg["Volumes"]):
                raise SafetyError("Malformed volume in listVolumeGroups plist.")
            groups.append((str(container.get("ContainerReference") or "Unknown"), vg))
    return groups


def list_apfs_volumes() -> list[dict]:
    """Read every APFS volume, including ungrouped ones, for scratch verification."""
    data = diskutil_plist("apfs", "list", "-plist")
    containers = data.get("Containers")
    if not isinstance(containers, list):
        raise SafetyError("APFS list plist has no valid Containers array.")
    volumes = []
    for container in containers:
        if not isinstance(container, dict) or not isinstance(container.get("Volumes"), list):
            raise SafetyError("Malformed APFS container or Volumes array.")
        if any(not isinstance(volume, dict) for volume in container["Volumes"]):
            raise SafetyError("Malformed volume in APFS list plist.")
        volumes.extend(container["Volumes"])
    return volumes


def find_group(groups: list[tuple[str, dict]], vgid: str) -> tuple[str, dict]:
    matches = [item for item in groups if canonical_uuid(item[1].get("APFSVolumeGroupUUID")) == vgid]
    if len(matches) != 1:
        raise SafetyError(f"Expected exactly one volume group {vgid}; found {len(matches)}.")
    return matches[0]


def system_volume(vg: dict) -> dict:
    """The singular Role from listVolumeGroups is authoritative; never use Data."""
    matches = [vol for vol in vg.get("Volumes", []) if vol.get("Role") == "System"]
    if len(matches) != 1:
        raise SafetyError(f"Expected exactly one System-role volume; found {len(matches)}.")
    volume = matches[0]
    if "Roles" in volume and volume.get("Roles") != ["System"]:
        raise SafetyError("Conflicting volume roles; refusing to choose a target.")
    return volume


def _device(volume: dict) -> str:
    device = volume.get("DeviceIdentifier")
    if not isinstance(device, str) or not _DEVICE.fullmatch(device):
        raise SafetyError("Missing or invalid APFS volume device identifier.")
    return device


def _listed_volume_uuid(volume: dict) -> str:
    return _uuid_field(volume, ("DiskUUID", "APFSVolumeUUID", "VolumeUUID"), "listed volume UUID")


def unique_listed_volume(
    groups: list[tuple[str, dict]], selected_group: dict, selected_volume: dict,
) -> tuple[str, str]:
    """Require both the device and volume UUID to identify only this listed member."""
    device = _device(selected_volume)
    volume_id = _listed_volume_uuid(selected_volume)
    matches = []
    for _, vg in groups:
        for volume in vg["Volumes"]:
            candidate_device = _device(volume)
            candidate_id = _listed_volume_uuid(volume)
            if candidate_device == device or candidate_id == volume_id:
                matches.append((vg, volume))
    if len(matches) != 1 or matches[0][0] is not selected_group or matches[0][1] is not selected_volume:
        raise SafetyError("Target device or volume UUID is ambiguous across discovered groups.")
    return device, volume_id


def _check_system_info(info: dict, device: str, vgid: str, expected_uuid: str) -> None:
    if group_uuid(info) != vgid or volume_uuid(info) != expected_uuid:
        raise SafetyError("Target volume/group UUID differs between diskutil observations.")
    if info.get("DeviceIdentifier") != device:
        raise SafetyError("Target device identifier differs between diskutil observations.")
    if "Role" in info and info.get("Role") != "System":
        raise SafetyError("diskutil info reports a non-System role.")
    if "Roles" in info and info.get("Roles") != ["System"]:
        raise SafetyError("diskutil info reports non-System or ambiguous roles.")
    fs_type = info.get("FilesystemType")
    if "FilesystemType" in info and (not isinstance(fs_type, str) or fs_type.lower() != "apfs"):
        raise SafetyError("Target is not reported as an APFS volume.")


def validate_mountpoint(path: object, *, allow_root: bool = False) -> tuple[str, int]:
    """Reject device nodes, stale directories, and paths on the root filesystem."""
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        raise SafetyError("A non-empty absolute mountpoint is required.")
    real = os.path.realpath(path)
    if path == "/dev" or path.startswith("/dev/") or real == "/dev" or real.startswith("/dev/"):
        raise SafetyError("Refusing to pass a device node to fsctl.")
    if real == "/System/Volumes/Data" or (real == "/" and not allow_root):
        raise SafetyError(f"Refusing to modify or query protected active path {real!r}.")
    try:
        if not os.path.exists(real) or not os.path.isdir(real) or not os.path.ismount(real):
            raise SafetyError(f"{real!r} is not an existing mounted volume; no mount was attempted.")
        device = os.stat(real).st_dev
        root_device = os.stat("/").st_dev
    except OSError as exc:
        raise SafetyError(f"Cannot validate mountpoint {real!r}: {exc}") from exc
    if real != "/" and device == root_device:
        raise SafetyError(f"{real!r} shares the root filesystem device; refusing fsctl.")
    return real, device


def require_reported_mountpoint(info: dict, path: str) -> None:
    reported = info.get("MountPoint")
    if not isinstance(reported, str) or not reported or os.path.realpath(reported) != path:
        raise SafetyError("diskutil reports a different mountpoint than the mounted path.")


def fsctl_apfs_bootable(path: str, cmd: int, *, write_target: Target | None = None) -> int:
    """0 queries; writes additionally require a freshly revalidated target."""
    if cmd not in (0, 1, -1):
        raise SafetyError("Invalid APFSIOC_VOL_BOOTABLE command.")
    if cmd != 0:
        if os.geteuid() != 0:
            raise SafetyError("Write commands require root; run the command with sudo.")
        if not isinstance(write_target, Target):
            raise SafetyError("A verified System or role-less scratch target is required for every fsctl write.")
        boot_group = get_booted_group_uuid()
        current = resolve_write_target(
            list_groups(), vgid=write_target.group, mountpoint=path, boot_group=boot_group
        )
        if current != write_target:
            raise SafetyError("Target identity or mount changed before fsctl; refusing to write.")
    path, st_dev = validate_mountpoint(path, allow_root=(cmd == 0))
    if cmd != 0 and (path != write_target.mountpoint or st_dev != write_target.st_dev):
        raise SafetyError("Mount changed before fsctl; refusing to write.")
    global _c_fsctl
    if _c_fsctl is None:
        try:
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            libc.fsctl.argtypes = (
                ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_int), ctypes.c_uint
            )
            libc.fsctl.restype = ctypes.c_int
            _c_fsctl = libc.fsctl
        except (OSError, AttributeError) as exc:
            raise SafetyError(f"Could not load macOS fsctl: {exc}") from exc
    value = ctypes.c_int(cmd)
    result = _c_fsctl(os.fsencode(path), APFSIOC_VOL_BOOTABLE, ctypes.byref(value), 0)
    if result != 0:
        error_number = ctypes.get_errno()  # Capture immediately, before any other calls.
        detail = os.strerror(error_number)
        if error_number == errno.EROFS:
            detail += f". {SSV_NOTE}"
        raise OSError(error_number, f"fsctl failed on {path!r}: {detail} (errno {error_number})")
    return value.value


@dataclass(frozen=True)
class Target:
    group: str | None
    device: str
    volume: str
    mountpoint: str
    st_dev: int
    role: str = "System"


def _ensure_writable_unsealed(info: dict) -> None:
    sealed = info.get("Sealed")
    unsealed = sealed is False or (isinstance(sealed, str) and sealed.strip().lower() in {"no", "false"})
    if (not unsealed or info.get("WritableVolume") is not True
            or ("Locked" in info and info["Locked"] is not False)):
        raise SafetyError(
            "Target is locked, sealed, read-only, or its writable/unsealed state is unknown. " + SSV_NOTE
        )


def _check_ungrouped_info(info: dict, device: str, volume_id: str, path: str) -> None:
    if has_group_metadata(info):
        raise SafetyError("Cannot establish that the scratch volume is ungrouped.")
    if ("Roles" in info and info.get("Roles") != []) or (
        "Role" in info and info.get("Role") not in (None, "")
    ):
        raise SafetyError("Scratch volume has a role or contradictory role metadata.")
    if volume_uuid(info) != volume_id or info.get("DeviceIdentifier") != device:
        raise SafetyError("Scratch volume identity differs between diskutil observations.")
    if not isinstance(info.get("FilesystemType"), str) or info["FilesystemType"].lower() != "apfs":
        raise SafetyError("Scratch target is not positively identified as APFS.")
    if info.get("APFSSnapshot") is not None and info.get("APFSSnapshot") is not False:
        raise SafetyError("Refusing to use a snapshot as a scratch target.")
    reported_path = info.get("MountPoint")
    if (("Locked" in info and info["Locked"] is not False)
            or not isinstance(reported_path, str) or not reported_path
            or os.path.realpath(reported_path) != path):
        raise SafetyError("Scratch volume is locked, has an unknown lock state, or its mountpoint identity changed.")


def resolve_ungrouped_target(
    groups: list[tuple[str, dict]], path: str, boot_group: str, *, require_writable: bool,
) -> Target:
    """Positively identify a role-less, ungrouped APFS scratch volume by mountpoint."""
    boot_group = canonical_uuid(boot_group)
    if not boot_group:
        raise SafetyError("A valid booted Volume Group UUID is required for a scratch target.")
    _, boot_vg = find_group(groups, boot_group)
    system_volume(boot_vg)
    path, st_dev = validate_mountpoint(path)
    path_info = diskutil_plist("info", "-plist", path)
    device = _device(path_info)
    if not _BASE_DEVICE.fullmatch(device):
        raise SafetyError("A snapshot device is not a permitted scratch target.")
    volume_id = volume_uuid(path_info)
    _check_ungrouped_info(path_info, device, volume_id, path)
    device_info = diskutil_plist("info", "-plist", device)
    _check_ungrouped_info(device_info, device, volume_id, path)
    # A missing group field is not enough: no group may list this device or UUID.
    for _, vg in groups:
        for member in vg["Volumes"]:
            member_device = _device(member)
            member_uuid = _listed_volume_uuid(member)
            if member_device == device or member_uuid == volume_id:
                raise SafetyError("Scratch identity is already listed in an APFS Volume Group.")
    # listVolumeGroups omits standalone volumes. Confirm uniqueness and an
    # explicit empty Roles array in the separate all-volume APFS listing.
    matches = []
    for volume in list_apfs_volumes():
        candidate_device = _device(volume)
        candidate_id = _listed_volume_uuid(volume)
        if candidate_device == device or candidate_id == volume_id:
            matches.append(volume)
    if len(matches) != 1 or _device(matches[0]) != device or _listed_volume_uuid(matches[0]) != volume_id:
        raise SafetyError("Scratch device or volume UUID is ambiguous in the APFS volume list.")
    listed = matches[0]
    if listed.get("Roles") != [] or ("Role" in listed and listed.get("Role") not in (None, "")):
        raise SafetyError("Scratch target must have an explicit empty Roles array, never Data or another role.")
    if has_group_metadata(listed):
        raise SafetyError("Scratch volume listing contains group metadata.")
    root_info = diskutil_plist("info", "-plist", "/")
    if group_uuid(root_info) != boot_group:
        raise SafetyError("Booted Volume Group changed during scratch validation.")
    if volume_id in (boot_group, volume_uuid(root_info)) or _device(root_info) == device:
        raise SafetyError("Scratch target conflicts with the booted root identity.")
    if require_writable:
        _ensure_writable_unsealed(path_info)
        _ensure_writable_unsealed(device_info)
    return Target(None, device, volume_id, path, st_dev, "Role-less")


def resolve_write_target(
    groups: list[tuple[str, dict]], *, vgid: str | None, mountpoint: str | None,
    boot_group: str,
) -> Target:
    """Resolve one System member, or an explicitly selected role-less scratch volume."""
    boot_group = canonical_uuid(boot_group)
    if not boot_group:
        raise SafetyError("A valid booted Volume Group UUID is required before resolving a write target.")
    # Incomplete or contradictory enumeration cannot prove which group is safe.
    _, boot_vg = find_group(groups, boot_group)
    system_volume(boot_vg)
    requested_path = None
    if mountpoint is not None:
        requested_path, _ = validate_mountpoint(mountpoint)
        requested_info = diskutil_plist("info", "-plist", requested_path)
        if not has_group_metadata(requested_info):
            if vgid is not None:
                raise SafetyError("Requested group and mountpoint identify different Volume Groups.")
            return resolve_ungrouped_target(groups, requested_path, boot_group, require_writable=True)
        path_group = group_uuid(requested_info)
        if vgid is not None and canonical_uuid(vgid) != path_group:
            raise SafetyError("Requested group and mountpoint identify different Volume Groups.")
        vgid = path_group
    if not vgid or not canonical_uuid(vgid):
        raise SafetyError("An explicit target Volume Group UUID is required.")
    vgid = canonical_uuid(vgid)
    if vgid == boot_group:
        raise SafetyError("STOP: Target is the currently booted Volume Group; refusing all writes.")
    _, vg = find_group(groups, vgid)
    volume = system_volume(vg)
    device, expected_uuid = unique_listed_volume(groups, vg, volume)
    if not _BASE_DEVICE.fullmatch(device):
        raise SafetyError("A snapshot device is not a permitted write target.")
    info = diskutil_plist("info", "-plist", device)
    _check_system_info(info, device, vgid, expected_uuid)
    path, st_dev = validate_mountpoint(info.get("MountPoint"))
    if requested_path is not None and requested_path != path:
        raise SafetyError("Selected mountpoint is not the group's System-role volume.")
    path_info = diskutil_plist("info", "-plist", path)
    _check_system_info(path_info, device, vgid, expected_uuid)
    require_reported_mountpoint(path_info, path)
    for observation in (info, path_info):
        if observation.get("APFSSnapshot") is not None and observation.get("APFSSnapshot") is not False:
            raise SafetyError("Snapshots are not permitted write targets.")
    _ensure_writable_unsealed(info)
    _ensure_writable_unsealed(path_info)
    return Target(vgid, device, expected_uuid, path, st_dev)


def _state(value: object) -> str:
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    if value is None or value == "":
        return "Unknown"
    return str(value)


def print_group_status(
    container: str, vg: dict, root_info: dict | None = None, *, query_issue: str | None = None
) -> None:
    vgid = canonical_uuid(vg.get("APFSVolumeGroupUUID"))
    print(f"\nContainer: {container} | Volume Group: {vgid or 'Unknown'}")
    if query_issue:
        print(f"  VolBootable queries skipped: {query_issue}")
    # The booted SSV is usually a snapshot with its own VolumeUUID and device;
    # the base System volume listed in the group may itself be unmounted.
    if not query_issue and root_info and vgid and root_info.get("APFSSnapshot") is True:
        try:
            if group_uuid(root_info) == vgid:
                system_volume(vg)
                volume_uuid(root_info)
                root_mount = root_info.get("MountPoint")
                if not isinstance(root_mount, str) or not root_mount or os.path.realpath(root_mount) != "/":
                    raise SafetyError("Boot snapshot has no confirmed root mountpoint")
                print(f"  Booted / snapshot: Mounted at / | Sealed: {_state(root_info.get('Sealed'))} | "
                      f"FileVault: {_state(root_info.get('FileVault'))}")
                flag = fsctl_apfs_bootable("/", 0)
                label = {1: "set (1)", -1: "unset (-1)"}.get(flag, f"unexpected value ({flag})")
                print(f"  Booted / snapshot VolBootable: {label}")
        except (SafetyError, OSError) as exc:
            print(f"  Booted / snapshot VolBootable: unavailable ({exc})")
    for volume in vg.get("Volumes", []):
        role = volume.get("Role") or "Unknown"
        device = volume.get("DeviceIdentifier") or "Unknown"
        print(f"  {role} volume: {device}")
        try:
            device = _device(volume)
            info = diskutil_plist("info", "-plist", device)
        except SafetyError as exc:
            print(f"    Details: unavailable ({exc})")
            print("    Mount: Locked / Unmounted / Unknown; Sealed: Unknown; FileVault: Unknown")
            print("    VolBootable: unavailable")
            continue
        mp = info.get("MountPoint")
        locked = info.get("Locked", volume.get("Locked"))
        if locked is True:
            mount_status = "Locked / Unmounted" if not mp else f"Locked (reported mount: {mp})"
        elif not isinstance(mp, str) or not mp:
            mount_status = "Unmounted" + (" (lock state unknown)" if locked is None else "")
        else:
            try:
                real_mp = os.path.realpath(mp)
                mounted = os.path.exists(real_mp) and os.path.ismount(real_mp)
            except OSError:
                mounted = False
            mount_status = f"Mounted at {mp}" if mounted else f"Unmounted (stale mountpoint: {mp})"
        print(f"    Name: {info.get('VolumeName') or volume.get('Name') or 'Unknown'}")
        print(f"    Volume UUID: {info.get('VolumeUUID') or volume.get('DiskUUID') or 'Unknown'}")
        print(f"    Mount: {mount_status} | Locked: {_state(locked)}")
        print(f"    Sealed: {_state(info.get('Sealed', volume.get('Sealed')))} | "
              f"FileVault: {_state(info.get('FileVault', volume.get('FileVault')))}")
        if role != "System" or query_issue:
            print("    VolBootable: not queried (ambiguous group or not a unique System-role volume)")
            continue
        if not mp or locked is True:
            print("    VolBootable: unavailable (Locked / Unmounted)")
            continue
        try:
            if not vgid:
                raise SafetyError("Missing volume group UUID")
            system_volume(vg)
            _check_system_info(info, device, vgid, _listed_volume_uuid(volume))
            path, _ = validate_mountpoint(mp, allow_root=True)
            path_info = diskutil_plist("info", "-plist", path)
            _check_system_info(path_info, device, vgid, _listed_volume_uuid(volume))
            require_reported_mountpoint(path_info, path)
            flag = fsctl_apfs_bootable(path, 0)
            label = {1: "set (1)", -1: "unset (-1)"}.get(flag, f"unexpected value ({flag})")
            print(f"    VolBootable: {label}")
        except (SafetyError, OSError) as exc:
            print(f"    VolBootable: unavailable ({exc})")


def run_status(vgid: str | None, mountpoint: str | None) -> int:
    all_groups = list_groups()
    groups = all_groups
    if mountpoint is not None:
        path, _ = validate_mountpoint(mountpoint, allow_root=True)
        path_info = diskutil_plist("info", "-plist", path)
        require_reported_mountpoint(path_info, path)
        if not has_group_metadata(path_info):
            boot = get_booted_group_uuid()
            target = resolve_ungrouped_target(all_groups, path, boot, require_writable=False)
            path_info = diskutil_plist("info", "-plist", target.mountpoint)
            _check_ungrouped_info(path_info, target.device, target.volume, target.mountpoint)
            print(f"\nUngrouped role-less APFS volume: {target.device}")
            print(f"  Name: {path_info.get('VolumeName') or 'Unknown'} | Volume UUID: {target.volume}")
            print(f"  Mount: {target.mountpoint} | Locked: {_state(path_info.get('Locked'))}")
            print(f"  Sealed: {_state(path_info.get('Sealed'))} | FileVault: {_state(path_info.get('FileVault'))}")
            try:
                flag = fsctl_apfs_bootable(target.mountpoint, 0)
                label = {1: "set (1)", -1: "unset (-1)"}.get(flag, f"unexpected value ({flag})")
                print(f"  VolBootable: {label}")
            except (SafetyError, OSError) as exc:
                print(f"  VolBootable: unavailable ({exc})")
            return 0
        vgid = group_uuid(path_info)
        item = find_group(groups, vgid)
        volume = system_volume(item[1])
        if path == "/" and path_info.get("APFSSnapshot") is True:
            volume_uuid(path_info)  # The snapshot UUID differs from its base System volume.
        else:
            _check_system_info(path_info, _device(volume), vgid, _listed_volume_uuid(volume))
        groups = [item]
    elif vgid is not None:
        item = find_group(groups, vgid)
        system_volume(item[1])
        groups = [item]
    if not groups:
        print("No APFS Volume Groups discovered.")
        return 0
    root_info = None
    try:
        candidate = diskutil_plist("info", "-plist", "/")
        boot_group = group_uuid(candidate)
        volume_uuid(candidate)
        find_group(groups, boot_group)  # Do not query if the group is missing or duplicated.
        root_info = candidate
    except SafetyError:
        pass  # Read-only status remains useful when root identity is unavailable.
    counts = Counter(canonical_uuid(vg.get("APFSVolumeGroupUUID")) for _, vg in groups)
    invalid_groups = False
    for container, vg in groups:
        vgid = canonical_uuid(vg.get("APFSVolumeGroupUUID"))
        query_issue = None
        try:
            if not vgid or counts[vgid] != 1:
                raise SafetyError("Missing or duplicate volume group UUID")
            systems = [v for v in vg.get("Volumes", []) if v.get("Role") == "System"]
            if not systems:
                # A Data-only group can be legitimate. List it without a flag query.
                query_issue = "No System-role volume in this group"
            else:
                system = system_volume(vg)
                unique_listed_volume(all_groups, vg, system)
        except SafetyError as exc:
            invalid_groups = True
            query_issue = str(exc)
        print_group_status(container, vg, root_info, query_issue=query_issue)
    return 1 if invalid_groups else 0


def run_write(command: str, vgid: str | None, mountpoint: str | None, dry_run: bool) -> int:
    if command not in ("hide", "show", "set", "clear"):
        raise SafetyError("Unrecognized write command; refusing to proceed.")
    if not dry_run and os.geteuid() != 0:
        raise SafetyError("Write commands require root; run the command with sudo.")
    if (vgid is None) == (mountpoint is None):
        raise SafetyError("Write commands require --vgid or --mountpoint, but not both; no target is implicit.")
    boot = get_booted_group_uuid()  # Fail before discovering or acting on the target.
    if vgid == boot:
        raise SafetyError("STOP: Target is the currently booted Volume Group; refusing all writes.")
    target = resolve_write_target(list_groups(), vgid=vgid, mountpoint=mountpoint, boot_group=boot)
    desired = 1 if command in ("show", "set") else -1
    before = fsctl_apfs_bootable(target.mountpoint, 0)
    if before not in (-1, 1):
        raise SafetyError(f"Unexpected VolBootable query result {before}; refusing to write.")
    print(f"Target: group {target.group or '(ungrouped)'}, role {target.role}, "
          f"volume {target.volume}, mount {target.mountpoint}")
    print(f"VolBootable: {before}; requested: {desired}")
    if dry_run:
        print("DRY RUN: no VolBootable write was performed.")
        return 0
    if before == desired:
        print("Already in the requested state; no write was performed.")
        return 0
    # Re-discover both the boot group and the target immediately before the write.
    if get_booted_group_uuid() != boot:
        raise SafetyError("Booted Volume Group changed during validation; refusing to write.")
    current = resolve_write_target(list_groups(), vgid=vgid, mountpoint=mountpoint, boot_group=boot)
    if current != target:
        raise SafetyError("Target identity or mount changed during validation; refusing to write.")
    fsctl_apfs_bootable(target.mountpoint, desired, write_target=target)
    try:
        # Avoid claiming verification from a different mount if it changed
        # around the read-back; path-based checks still cannot eliminate races.
        for stage in ("before", "after"):
            if get_booted_group_uuid() != boot:
                raise SafetyError(f"Boot group changed {stage} read-back")
            current = resolve_write_target(
                list_groups(), vgid=target.group, mountpoint=target.mountpoint, boot_group=boot
            )
            if current != target:
                raise SafetyError(f"Target identity or mount changed {stage} read-back")
            if stage == "before":
                after = fsctl_apfs_bootable(target.mountpoint, 0)
    except (OSError, SafetyError) as exc:
        raise SafetyError(f"Write returned success but read-back failed; inspect the volume: {exc}") from exc
    if after != desired:
        raise SafetyError(f"Write returned success but read-back is {after}, not {desired}; inspect the volume.")
    print(f"Verified VolBootable: {after}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect APFS VolBootable (status is the safe default).",
        epilog=SSV_NOTE + " --mountpoint can select a verified ungrouped, role-less scratch volume; "
        "Data-role volumes are not permitted.",
    )
    parser.add_argument(
        "command", nargs="?", default="status", choices=("status", "hide", "show", "set", "clear"),
        help="status (default), hide/clear, or show/set (APFS flag only)",
    )
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("--vgid", type=uuid_argument, help="explicit APFS Volume Group UUID")
    selector.add_argument("--mountpoint", help="mounted System-role or ungrouped role-less APFS volume")
    parser.add_argument("--dry-run", action="store_true", help="validate a write without changing the flag")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(SSV_NOTE)
    try:
        if args.command == "status":
            if args.dry_run:
                print("Status is already read-only; --dry-run has no additional effect.")
            return run_status(args.vgid, args.mountpoint)
        return run_write(args.command, args.vgid, args.mountpoint, args.dry_run)
    except (SafetyError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
