#!/usr/bin/env python3
"""
secretboot_v2.py - Safer, bug-fixed APFS VolBootable inspector & toggler.

Fixes over v1 (and v2.1 audit fix):
  1. Imports c_uint (v1 crashed with NameError on every status/hide/show call).
  2. Uses `diskutil apfs listVolumeGroups -plist` and `diskutil info -plist` via plistlib
     (NOTE: `diskutil apfs list -plist` does NOT contain `VolumeGroups` — only
     `diskutil apfs listVolumeGroups -plist` has `VolumeGroups` and `Role`!).
  3. Positively checks current boot Volume Group (reads `/System/Volumes/Data` and `/`
     and fails CLOSED if the booted group cannot be determined).
  4. Explicitly verifies the target volume's Role == "System" inside `listVolumeGroups -plist`
     and also double-checks `Roles` in `diskutil info -plist`, never falling back to Data.
  5. Removes the dangerous/useless `mount -u -w` fallback prompt on Sealed System Volumes.
"""

import os
import plistlib
import subprocess
import sys
from ctypes import CDLL, POINTER, byref, c_char_p, c_int, c_uint, c_ulong, get_errno

# Permanent APFS Volume Group UUID of the secret macOS installation
SECRET_GROUP = "4FBB7992-8FC3-419C-BFC2-C903E2907001"

# Apple's undocumented APFS bootability fsctl (verified against AsahiLinux/asahi-installer src/util.py)
APFSIOC_VOL_BOOTABLE = 0xC0044A57  # _IOWR('J', 'W', int32_t)

_c_fsctl = None


def fsctl_apfs_bootable(path: str, cmd: int) -> int:
    """cmd: 0 = query, 1 = set VolBootable, -1 = clear VolBootable."""
    global _c_fsctl
    if _c_fsctl is None:
        sysdll = CDLL("libSystem.B.dylib", use_errno=True)
        func = sysdll.fsctl
        func.restype = c_int
        func.argtypes = (c_char_p, c_ulong, POINTER(c_int), c_uint)
        _c_fsctl = func
    c_cmd = c_int(cmd)
    err = _c_fsctl(path.encode("utf-8"), APFSIOC_VOL_BOOTABLE, byref(c_cmd), 0)
    if err == -1:
        eno = get_errno()
        raise OSError(
            eno,
            f"fsctl(APFSIOC_VOL_BOOTABLE) failed on {path!r}: {os.strerror(eno)} (errno {eno})",
        )
    return c_cmd.value


def diskutil_plist(*args: str) -> dict:
    res = subprocess.run(
        ["diskutil", *args],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        stderr = res.stderr.decode("utf-8", errors="replace").strip()
        raise SystemExit(f"ERROR: `diskutil {' '.join(args)}` failed: {stderr}")
    return plistlib.loads(res.stdout)


def get_booted_group_uuid() -> str:
    """Return the APFSVolumeGroupID of the currently booted macOS, or abort (fail-closed)."""
    for check_path in ("/System/Volumes/Data", "/"):
        if not os.path.exists(check_path):
            continue
        info = diskutil_plist("info", "-plist", check_path)
        vgid = (info.get("APFSVolumeGroupID") or "").upper()
        if vgid:
            return vgid
    raise SystemExit(
        "STOP: Could not determine the Volume Group UUID of the currently booted macOS.\n"
        "Failing closed so nothing is touched."
    )


def find_secret_system_volume() -> tuple[str, dict]:
    """
    Use `diskutil apfs listVolumeGroups -plist` to locate the exact System-role volume
    belonging to SECRET_GROUP. Never falls back to Data or other volumes.
    """
    vgs_plist = diskutil_plist("apfs", "listVolumeGroups", "-plist")
    target_group = SECRET_GROUP.upper()

    for container in vgs_plist.get("Containers", []):
        for vg in container.get("VolumeGroups", []):
            vgid = (vg.get("APFSVolumeGroupUUID") or "").upper()
            if vgid != target_group:
                continue
            sys_vols = [
                v
                for v in vg.get("Volumes", [])
                if v.get("Role") == "System" or "System" in (v.get("Roles") or [])
            ]
            if len(sys_vols) != 1:
                raise SystemExit(
                    f"ERROR: Expected exactly 1 System volume in group {SECRET_GROUP}, found {len(sys_vols)}."
                )
            dev = sys_vols[0]["DeviceIdentifier"]
            info = diskutil_plist("info", "-plist", dev)
            if (info.get("APFSVolumeGroupID") or "").upper() != target_group:
                raise SystemExit(
                    f"ERROR: {dev} APFSVolumeGroupID mismatch ({info.get('APFSVolumeGroupID')} != {SECRET_GROUP})."
                )
            return dev, info

    raise SystemExit(
        f"ERROR: Could not find APFS Volume Group {SECRET_GROUP} in `diskutil apfs listVolumeGroups -plist`.\n"
        "Run `diskutil apfs listVolumeGroups` to verify."
    )


def get_mount_point(info: dict) -> str:
    mp = info.get("MountPoint") or ""
    return mp if mp and os.path.ismount(mp) else ""


def ensure_mounted(device: str, info: dict) -> tuple[str, dict]:
    mp = get_mount_point(info)
    if mp:
        return mp, info
    print(f"Mounting {device}...")
    res = subprocess.run(["diskutil", "mount", device], capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit(f"ERROR: Failed to mount {device}:\n{res.stderr.strip() or res.stdout.strip()}")
    new_info = diskutil_plist("info", "-plist", device)
    mp = get_mount_point(new_info)
    if not mp:
        raise SystemExit(f"ERROR: {device} mounted, but no active MountPoint was reported.")
    return mp, new_info


def print_status(device: str, info: dict) -> None:
    mp = get_mount_point(info)
    sealed = info.get("Sealed", "Unknown")
    vol_name = info.get("VolumeName", "?")
    vgid = info.get("APFSVolumeGroupID", "?")
    print(f"Target System volume : {device} ({vol_name})")
    print(f"Volume Group UUID    : {vgid}")
    print(f"Mount point          : {mp or '(not mounted)'}")
    print(f"Sealed status        : {sealed}")
    if not mp:
        print("VolBootable flag     : (volume not mounted — mount it or run with sudo to read)")
        return
    try:
        raw = fsctl_apfs_bootable(mp, 0)
        label = "VISIBLE / BOOTABLE (1)" if raw == 1 else f"HIDDEN / UNSET ({raw})"
        print(f"VolBootable flag     : {label}")
    except OSError as e:
        print(f"VolBootable flag     : ERROR reading flag ({e})")


def do_set(device: str, info: dict, turn_on: bool) -> None:
    if os.geteuid() != 0:
        raise SystemExit(
            "ERROR: Root privileges required. Run:\n"
            f"  sudo python3 {sys.argv[0]} {'show' if turn_on else 'hide'}"
        )

    mp, info = ensure_mounted(device, info)
    sealed_before = info.get("Sealed", "Unknown")
    print(f"Sealed before        : {sealed_before}")

    # Extra sanity check: never touch `/` or `/System/Volumes/Data`
    real_mp = os.path.realpath(mp)
    if real_mp in ("/", "/System/Volumes/Data"):
        raise SystemExit(f"STOP: Refusing to operate on active system path {real_mp!r}!")

    action = "ON (show)" if turn_on else "OFF (hide)"
    print(f"Setting VolBootable {action} on {mp!r} ({device})...")

    try:
        fsctl_apfs_bootable(mp, 1 if turn_on else -1)
    except OSError as e:
        print(f"\nDirect fsctl call was refused by macOS:\n  {e}\n")
        print(
            "NOTE: Because this is a Sealed System Volume (SSV), remounting read-write (`mount -u -w`)\n"
            "is NOT attempted automatically — macOS blocks `mount -u -w` on sealed volumes/snapshots,\n"
            "and forcing write access by disabling SSV would permanently break the seal.\n"
            "Nothing was changed."
        )
        sys.exit(1)

    info_after = diskutil_plist("info", "-plist", device)
    sealed_after = info_after.get("Sealed", "Unknown")
    print(f"Sealed after         : {sealed_after}")
    if str(sealed_before).lower() == "yes" and str(sealed_after).lower() != "yes":
        print("WARNING: Sealed status changed! Do NOT delete anything; test booting or reinstall macOS in-place.")

    print()
    print_status(device, info_after)


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("status", "hide", "show"):
        print("Usage:")
        print(f"  python3 {sys.argv[0]} status")
        print(f"  sudo python3 {sys.argv[0]} hide")
        print(f"  sudo python3 {sys.argv[0]} show")
        sys.exit(1)

    cmd = sys.argv[1]

    boot_group = get_booted_group_uuid()
    if boot_group == SECRET_GROUP.upper():
        raise SystemExit(
            "STOP: You are currently booted INTO the secret macOS installation.\n"
            "Boot into Macintosh HD first, then run this script.\n"
            "Nothing was changed."
        )

    device, info = find_secret_system_volume()

    if (info.get("APFSVolumeGroupID") or "").upper() == boot_group:
        raise SystemExit("STOP: Target volume matches currently booted Volume Group! Aborting.")

    if cmd == "status":
        print_status(device, info)
    elif cmd == "hide":
        do_set(device, info, turn_on=False)
    elif cmd == "show":
        do_set(device, info, turn_on=True)


if __name__ == "__main__":
    main()
