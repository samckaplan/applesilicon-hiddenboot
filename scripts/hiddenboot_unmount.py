#!/usr/bin/env python3
"""Optional launchd fallback: unmount explicitly listed secondary volume UUIDs.

This is a best-effort *post-mount* response, not a mount-approval service.
Install alongside secretboot_v2.py in a root-owned, non-user-writable directory.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass

from secretboot_v2 import (
    DISKUTIL, SafetyError, _BASE_DEVICE, _listed_volume_uuid, canonical_uuid, diskutil_plist,
    find_group, get_booted_group_uuid, group_uuid, list_groups, system_volume,
    require_reported_mountpoint, unique_listed_volume, uuid_argument, validate_mountpoint, volume_uuid,
)


@dataclass(frozen=True)
class MountedVolume:
    volume: str
    group: str
    device: str
    path: str
    st_dev: int


def inspect_target(volume_id: str, boot_group: str) -> MountedVolume | None:
    """Return a positively identified secondary mount, or skip it safely."""
    if not canonical_uuid(boot_group) or not canonical_uuid(volume_id):
        raise SafetyError("Valid boot-group and target volume UUIDs are required.")
    boot_group = canonical_uuid(boot_group)
    volume_id = canonical_uuid(volume_id)
    info = diskutil_plist("info", "-plist", volume_id)
    if volume_uuid(info) != volume_id:
        raise SafetyError("The requested volume UUID does not match diskutil info.")
    target_group = group_uuid(info)
    if target_group == boot_group:
        print(f"Skipping {volume_id}: member of the currently booted Volume Group.")
        return None
    mountpoint = info.get("MountPoint")
    if not mountpoint or info.get("Locked") is True:
        print(f"Skipping {volume_id}: Locked / Unmounted.")
        return None
    groups = list_groups()
    _, boot_vg = find_group(groups, boot_group)
    system_volume(boot_vg)
    _, vg = find_group(groups, target_group)
    # UUID and device identities must be unambiguous across the discovered groups.
    matches = [
        (group, vol) for _, group in groups for vol in group.get("Volumes", [])
        if _listed_volume_uuid(vol) == volume_id
    ]
    if len(matches) != 1 or matches[0][0] is not vg or matches[0][1].get("Role") not in ("System", "Data"):
        raise SafetyError("Expected one matching System or Data volume across all groups.")
    volume = matches[0][1]
    role = volume["Role"]
    if "Roles" in volume and volume.get("Roles") != [role]:
        raise SafetyError("Conflicting target volume roles.")
    device, _ = unique_listed_volume(groups, vg, volume)
    if not _BASE_DEVICE.fullmatch(device):
        raise SafetyError("A snapshot device is not a permitted unmount target.")
    if info.get("DeviceIdentifier") != device:
        raise SafetyError("Volume identity differs between diskutil observations.")
    path, st_dev = validate_mountpoint(mountpoint)
    path_info = diskutil_plist("info", "-plist", path)
    if (volume_uuid(path_info) != volume_id or group_uuid(path_info) != target_group
            or path_info.get("DeviceIdentifier") != device):
        raise SafetyError("Mounted path no longer identifies the requested volume.")
    for observation in (info, path_info):
        if ("Role" in observation and observation.get("Role") != role) or (
            "Roles" in observation and observation.get("Roles") != [role]
        ):
            raise SafetyError("Conflicting target volume roles.")
        fs_type = observation.get("FilesystemType")
        if "FilesystemType" in observation and (not isinstance(fs_type, str) or fs_type.lower() != "apfs"):
            raise SafetyError("Target is not reported as an APFS volume.")
        if "Locked" in observation and observation["Locked"] is not False:
            raise SafetyError("Target has a locked or unknown lock state.")
        snapshot = observation.get("APFSSnapshot")
        if snapshot is not None and snapshot is not False:
            raise SafetyError("Snapshots are not permitted unmount targets.")
    require_reported_mountpoint(path_info, path)
    return MountedVolume(volume_id, target_group, device, path, st_dev)


def unmount_targets(volume_ids: list[str]) -> int:
    if os.geteuid() != 0:
        raise SafetyError("The optional LaunchDaemon must run as root.")
    normalized = [canonical_uuid(value) for value in volume_ids]
    if not normalized or any(value is None for value in normalized):
        raise SafetyError("At least one valid target volume UUID is required.")
    boot_group = get_booted_group_uuid()
    failures = 0
    for volume_id in dict.fromkeys(normalized):
        try:
            target = inspect_target(volume_id, boot_group)
            if target is None:
                continue
            if get_booted_group_uuid() != boot_group:
                raise SafetyError("Booted Volume Group changed; refusing to unmount.")
            current = inspect_target(volume_id, boot_group)
            if current is None:
                continue  # A concurrent unmount or a now-locked volume is harmless.
            if current != target:
                raise SafetyError("Volume identity or mount changed; refusing to unmount.")
            # The configured selector is the UUID, but an ungrouped volume or
            # snapshot could also have that UUID. Use the rechecked device for
            # this one call rather than ask diskutil to resolve the UUID again.
            result = subprocess.run(
                [DISKUTIL, "unmount", target.device],
                capture_output=True, text=True, check=False, timeout=30,
            )
            if result.returncode:
                raise SafetyError(result.stderr.strip() or result.stdout.strip() or "diskutil unmount failed")
            print(f"Unmounted {volume_id}.")
        except (SafetyError, OSError, subprocess.TimeoutExpired) as exc:
            failures += 1
            print(f"Skipping {volume_id}: {exc}", file=sys.stderr)
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("volume_uuids", nargs="+", type=uuid_argument, help="secondary APFS volume UUIDs")
    args = parser.parse_args(argv)
    try:
        return unmount_targets(args.volume_uuids)
    except SafetyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
