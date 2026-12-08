# Apple Silicon Dual-Boot Privacy and APFS VolBootable

Research notes, anonymized hardware observations, and an offline-tested APFS
`VolBootable` inspector for Apple silicon Macs. This project studies how to keep
a second macOS installation **out of casual view**, not how to make it
undetectable.

## Project Overview & Key Finding

**TL;DR:** On the recorded macOS 27.0.1 test system, `APFSIOC_VOL_BOOTABLE`
queried and changed the bootable flag on a disposable read-write APFS volume.
The same write was rejected with `EROFS` (errno 30) on a read-only mount and an
unbooted sealed System volume. On that build, changing this flag did not work
on the tested sealed, read-only System volume. Do not rely on this approach to
hide a normal Signed System Volume (SSV).

The practical alternative is a separately protected installation, a primary
Startup Disk, a mundane volume name, and verified `noauto` entries. This is
**casual concealment**, not a security boundary or a guarantee of invisibility.
The CLI is research software; it does not set up or recommend modifying a real
macOS System volume. Back up both installations before changing disk settings.

## Hiding a sealed macOS from both startup menus

No supported, verified method is known on Apple silicon with macOS 27.0.1
(26A434) to hide a second internal sealed macOS from both **Startup Options**
(hold the power button) and **System Settings → General → Startup Disk** while
retaining a safe way to boot it on demand. Apple's startup guide documents
selection of an available volume in each interface. It provides no visibility
setting. [Apple's macOS 27 Startup Disk guide](https://support.apple.com/en-ie/guide/mac-help/mchlp1034/27/mac/27)

- **What the hardware tests establish.** `APFSIOC_VOL_BOOTABLE` changed the
  APFS flag on disposable read-write storage. The read-only scratch mount and
  the unbooted sealed System mount rejected writes with `EROFS` (errno 30).
  These tests did not demonstrate a before-and-after change in either menu on
  a signed macOS installation. Asahi reported that both menus omitted its boot
  stub on the macOS 27 beta. Setting the existing APFS flag restored the stub
  in the picker, and Asahi's installer also addresses Startup Disk visibility.
  Those results cover the Asahi stub. [Asahi's macOS 27 report](https://asahilinux.org/2026/06/progress-report-7-1/)
  [Asahi installer](https://github.com/AsahiLinux/asahi-installer/blob/main/src/main.py)
- **One-time boot.** The Apple silicon section of `bless(8)` documents
  `--nextonly` for an already-blessed target. It does not establish that a
  macOS volume group can boot with `VolBootable` unset. This build has no
  verified hidden-target boot path via `bless`, `systemsetup`, or NVRAM.
  [Apple silicon options in `bless(8)`](https://keith.github.io/xcode-man-pages/bless.8.html)
- **Unsealing the secondary OS.** Apple silicon security policy is per
  installed OS. The primary can retain Full Security while the secondary uses
  a different policy. A writable System mount, removal from both menus, and
  a successful boot of the secondary OS would still need to be demonstrated. Apple
  documents that turning off SSV protection is blocked while FileVault is
  enabled. Unsealing is an unverified experiment for this goal. Leave the seal,
  APFS roles, and shared Preboot metadata intact for a working dual-boot setup.
  [Apple's startup security policy](https://support.apple.com/guide/security/startup-disk-security-policy-control-sec7d92dc49f/web)
  [Apple's SSV and FileVault documentation](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)

For deliberate boot access with the current setup, select the visible secondary
OS in Startup Options. Explicitly reselect the primary OS when returning.

[Try the transparent startup icon demo](boot-picker-demo.html). The simulation
shows how a blank tile could stay clickable while the separate Startup Disk
listing still shows the disk. GitHub Actions verifies the rendered demo in
Chrome and the icon's transparency with Apple's ImageIO on macOS. The hosted
runners cannot test the physical Startup Options picker or boot a real internal
secondary installation. [GitHub runner limitations](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#limitations-for-arm64-macos-runners)

[Independent setup and verification](AGENT_SETUP.md) covers running the demo
and its tests on another computer without touching its startup configuration.

## Threat Model

- **Casual stealth:** A correctly configured primary OS can normally start
  without displaying Startup Options or a secondary-volume password prompt;
  volumes that do not mount do not appear as mounted items on the Desktop or in
  Finder. A disguised name may look less conspicuous in Startup Options.
- **Visible to inspection:** The second bootable OS can still appear in Startup
  Disk and Startup Options. Disk Utility, `diskutil`, Recovery, APFS/Preboot
  metadata, `/etc/fstab`, launchd configuration, logs, Spotlight's existing
  indexes, and forensic tools can reveal it. A name is not camouflage against an
  informed observer; FileVault protects data, not the existence of a volume.
  If GitHub Pages is enabled, its built site may be publicly accessible even for
  a private repository; check Pages visibility and its published files first.
- **Not a no-prompt promise:** With FileVault enabled on the primary OS, its
  normal unlock/login prompt may still appear. Auto-mount, update, authentication,
  and recovery behavior vary. Test your own system rather than relying on zero
  prompts or complete Spotlight invisibility.
- **Different alternatives:** An encrypted bootable external SSD stored
  separately avoids an always-present second internal OS but has its own
  artifacts and compatibility requirements. A macOS VM in an encrypted
  sparsebundle is another isolation option, subject to Apple licensing and VM
  support. Neither is automatically invisible to a forensic examiner.

## Evaluated Methods & Verdicts

The original research evaluated these seven approaches. The logs below directly
support the `fsctl` observations; other verdicts are research conclusions, not
new hardware tests by this revision.

| Method | Verdict | Reason |
| --- | --- | --- |
| 1. Strip the APFS System role and restore it later | **Do not use — unsafe** | Removing a role can split a volume group; restoring the role does not necessarily restore pairing and firmlinks. Recovery may require reinstalling macOS. |
| 2. Delete `LocalPolicy` | **Does not hide** | Removing boot policy does not reliably remove the OS from the picker and can add authentication/recovery problems. |
| 3. Change `VolBootable` via `APFSIOC_VOL_BOOTABLE` | **Blocked on the tested SSV** | Writes succeeded on the disposable read-write volume and returned `EROFS` on the tested read-only mounts. Both startup menus still need direct testing for any signed macOS visibility claim. |
| 4. Rename `SystemVersion.plist` | **Blocked by SSV** | The file is on the sealed, read-only System volume. Do not attempt to break the seal. |
| 5. Rename `Preboot/<VGID>` | **Do not use — unsafe** | Preboot contains boot policy and cryptex assets; modifying it risks breaking startup and security. |
| 6. Unseal the secondary OS and change `VolBootable` | **Unverified and weakens system integrity** | The scratch result gives no assurance of a reversible toggle or successful boot on a normal macOS installation. Apple documents a FileVault restriction on turning off SSV protection. |
| 7. Disguised name, FileVault, default Startup Disk, and `noauto` | **Recommended for casual stealth, with limits** | Preserves the normal security configuration and can prevent routine mounting; neither the name nor an unmount fallback prevents inspection or guarantees no exposure. |

## Setup on a Separate Mac

Use an Apple silicon Mac you administer. For inspection, start from either
installation with Python 3.9 or newer. Use an existing interpreter if available.
If the destination Mac needs Python, install a supported macOS build from
[Python.org](https://www.python.org/downloads/macos/) on that Mac. The CLI uses
the standard library, so it needs no `pip` packages. For the two-installation
setup below, start from the primary macOS with both installations already set
up and both recovery credentials verified. The hardware results below cover
earlier `fsctl` tests on one macOS build. The hardened CLI and daemon have
mocked coverage only. Check read-only discovery on the destination build
before changing any settings.

1. Open Terminal on the destination Mac. Check the OS build and Python version,
   then clone the repo to a new folder. If Git is unavailable, use **Code →
   Download ZIP** on GitHub, extract it, and open Terminal in the extracted folder.

   ```sh
   sw_vers
   uname -m
   python3 --version
   git clone https://github.com/samckaplan/applesilicon-hiddenboot.git
   cd applesilicon-hiddenboot
   git rev-parse HEAD
   ```

   Continue only when `uname -m` reports `arm64`. If an Apple silicon Mac
   reports `x86_64`, reopen Terminal without Rosetta and recheck.

2. Identify the running group and inspect the other installation without `sudo`.
   The `APFSVolumeGroupID` from `/` identifies the primary group when booted
   there. Match the secondary installation's System and Data members against
   the group listing and their `diskutil info` output. Replace the UUID
   placeholder with the secondary **group** UUID.

   ```sh
   diskutil info -plist /
   diskutil apfs listVolumeGroups
   python3 -B secretboot_v2.py status
   python3 -B secretboot_v2.py status --vgid '<SECONDARY_GROUP_UUID>'
   ```

   If the group or either member cannot be identified unambiguously, stop at
   inspection. Record the OS build, repo revision, and mount and lock states.
   Keep real volume IDs, names, and credentials out of public logs or reports.

3. Inspection is ready once the expected groups and System/Data members appear.
   If configuring both installations, follow the next section and verify the
   result after a reboot into each OS. The daemon is a separate optional step.

## Recommended Casual-Stealth Setup Guide

These are instructions for a human operator, **not commands run by the offline
tests**. Start with verified backups and working recovery credentials. Do not
alter APFS roles, Preboot, SIP, authenticated-root settings, or the security
policy to follow this guide.

1. **Keep both installations protected.** Leave **Full Security**, SSV, and
   FileVault enabled for each installation. Use a separate secondary login and
   FileVault-unlock password; do not save that password or recovery key in the
   primary OS's Keychain or let it sync there. Keep a recovery key somewhere
   secure. Without an available unlock credential, the secondary encrypted Data
   volume should remain locked; other escrow or saved credentials may change
   that. Hardware encryption alone is not a substitute for FileVault's
   password-based protection. See [Apple's FileVault documentation](https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web).
2. **Name the secondary installation** `com.apple.os.update` when creating it,
   or use Disk Utility's supported **Rename** on the correct secondary volume
   group. Verify the resulting Startup Options label: names and displayed labels
   can differ by version. Do not edit Preboot labels or mistake this name for a
   genuine Apple update volume.
3. **Pin the primary default.** Boot the primary installation, open **System
   Settings → General → Startup Disk**, select **Macintosh HD** (or your actual
   primary volume), and authenticate. A normal short press should boot that
   default without opening the picker. FileVault can still require the primary
   user's password.
4. **Record both secondary *volume* UUIDs, not the group UUID.** From the
   primary OS, inspect the groups and identify the uniquely paired secondary
   System and Data volumes:

   ```sh
   diskutil apfs listVolumeGroups
   ```

   Note the two device identifiers from the secondary group and inspect them
   individually with `diskutil info '<SECONDARY_SYSTEM_DEVICE>'` and
   `diskutil info '<SECONDARY_DATA_DEVICE>'`. Copy the **Volume UUID** of each
   member as `<SECONDARY_SYSTEM_UUID>` and `<SECONDARY_DATA_UUID>` below. Check
   the primary group and both UUIDs twice. An incorrect entry can suppress a
   volume you intended to use. Use transient device identifiers only for
   discovery.
5. **Grant Terminal Full Disk Access before editing `/etc/fstab`.** In **System
   Settings → Privacy & Security → Full Disk Access**, enable **Terminal.app**
   and restart Terminal if prompted. Apple CoreOS DTS said Disk Arbitration's
   handling of `fstab` had not changed; in the reported macOS 26.6 case,
   security fix `r.143332014` protects writes to the file. Even `sudo vifs` can
   appear to succeed when its editor failed to save without FDA. This corrects
   the earlier interpretation of [Feedback FB24677522](https://developer.apple.com/forums/thread/844839),
   though it does not rule out unrelated issues on particular systems.
   Full Disk Access is broad; remove the grant afterward if it is not needed.
6. **Add the two secondary volume entries** with the locked editor:

   ```sh
   sudo env EDITOR=/usr/bin/nano vifs
   ```

   Preserve any existing entries. Replace the entire placeholders (including
   angle brackets) with the actual UUIDs, and add **both** lines:

   ```text
   UUID=<SECONDARY_SYSTEM_UUID> none apfs rw,noauto
   UUID=<SECONDARY_DATA_UUID> none apfs rw,noauto
   ```

   `noauto` requests that Disk Arbitration not mount those volumes automatically.
   `rw` in this entry does **not** make a sealed System volume writable or
   override SSV policy. Save and exit, then immediately verify that the actual
   file contains the intended lines:

   ```sh
   cat /etc/fstab
   ```

   Reboot into the primary OS. Run `python3 -B secretboot_v2.py status` again
   and check each secondary volume with `diskutil info` using its volume UUID.
   Record whether the secondary System volume is unmounted and the Data volume
   is locked or unmounted. A saved entry alone does not verify mount behavior.
   Re-check the file and mount behavior after major OS updates. To roll back,
   remove only the added UUID lines with `vifs`, reboot, and check both again.
7. **Choose the secondary OS through Startup Options.** Shut down, hold the
   power button until **Loading startup options**, select `com.apple.os.update`,
   and click **Continue** (not Option/“Always Use”). Enter the secondary password
   when prompted. Apple labels this a “change your startup disk once” procedure,
   but its current guide also says the next restart starts from the selected
   disk. **Do not assume a restart will automatically return to the primary.**
   When finished, explicitly select the primary again through Startup Options or
   set it in Startup Disk; verify the default. See
   [Apple's startup-disk instructions](https://support.apple.com/guide/mac-help/change-your-mac-startup-disk-mchlp1034/mac).

### Optional post-mount LaunchDaemon fallback

The supplied [LaunchDaemon template](launchd/org.hiddenboot.unmount.plist) and
[helper](scripts/hiddenboot_unmount.py) are **optional**, not installed by this
repository. `RunAtLoad`, `WatchPaths` on `/Volumes`, and a 30-second
`StartInterval` retry reduce the chance of missing a late automount. The helper
uses the two **volume UUIDs**, checks the currently booted volume group and
actual mount identity, and skips locked or unmounted volumes. After rechecking,
it runs a regular `diskutil unmount` against the verified base-volume device.
The helper rejects snapshots, leaves busy volumes mounted, and retries on future
runs. Store volume UUIDs in the plist. The helper resolves current device IDs at
runtime and skips incomplete or ambiguous identities.

**This is not race-free.** A `/Volumes` event may occur before the mount is
ready, be coalesced, or arrive after Finder or Spotlight has already observed
it. Periodic retries reduce but do not eliminate exposure. Prefer verified
`noauto`. Only configure the daemon for secondary volumes you want unmounted
whenever the primary OS is running. Both
`/etc/fstab` and `/Library/LaunchDaemons/` are readable host-side artifacts. If
FileVault is enabled with a separate password that is **not** saved in the
primary Keychain, the encrypted Data volume can already remain locked without
any daemon artifact; the secondary System volume may still mount or be visible.

Verify `noauto` after rebooting the primary OS before trying the fallback. That
check records whether the volumes mount without the daemon. If the fallback is
needed, install the template from the repository root.
Use an installed, trusted, root-controlled Python 3.9+ interpreter; the
`/usr/bin/python3` template path may require Apple's Command Line Tools. Confirm
the exact interpreter in `ProgramArguments` can run the command below before
loading the job. Use the absolute path to your verified alternative if needed.
The interpreter, its resolved path, helper files, and their parent directories
must be protected against modification by unprivileged users. Avoid a
user-managed Python installation for this root job.

```sh
/usr/bin/python3 -EsSB -c 'import sys; assert sys.version_info >= (3, 9); print(sys.executable)'
```

```sh
sudo install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools/org.hiddenboot
sudo install -o root -g wheel -m 644 secretboot_v2.py /Library/PrivilegedHelperTools/org.hiddenboot/secretboot_v2.py
sudo install -o root -g wheel -m 644 scripts/hiddenboot_unmount.py /Library/PrivilegedHelperTools/org.hiddenboot/hiddenboot_unmount.py
sudo install -o root -g wheel -m 644 launchd/org.hiddenboot.unmount.plist /Library/LaunchDaemons/org.hiddenboot.unmount.plist
```

Edit `/Library/LaunchDaemons/org.hiddenboot.unmount.plist` as root, for example
with `sudo /usr/bin/nano /Library/LaunchDaemons/org.hiddenboot.unmount.plist`. Replace
`REPLACE_WITH_SECONDARY_SYSTEM_VOLUME_UUID` and
`REPLACE_WITH_SECONDARY_DATA_VOLUME_UUID` with the actual UUIDs, and adjust the
first `ProgramArguments` item only if using a trusted alternative interpreter.
Leave `-EsSB` in place: it disables environment and site-package imports. Then
validate and load the job:

```sh
sudo plutil -lint /Library/LaunchDaemons/org.hiddenboot.unmount.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/org.hiddenboot.unmount.plist
sudo launchctl print system/org.hiddenboot.unmount
```

If lint reports an error, fix the plist before running `bootstrap`. After at
least one retry interval, look for the job's last exit code in `launchctl print`
and check the secondary mounts with `diskutil info`. The template leaves job
output logging at launchd defaults. If updating an existing installation,
unload it before replacing the installed files, then lint and bootstrap again.

To remove it, unload the job and confirm it is absent with `launchctl print`.
Only then remove the three installed files and the now-empty helper directory.

```sh
sudo launchctl bootout system /Library/LaunchDaemons/org.hiddenboot.unmount.plist
sudo launchctl print system/org.hiddenboot.unmount
```

```sh
sudo rm /Library/LaunchDaemons/org.hiddenboot.unmount.plist
sudo rm /Library/PrivilegedHelperTools/org.hiddenboot/secretboot_v2.py
sudo rm /Library/PrivilegedHelperTools/org.hiddenboot/hiddenboot_unmount.py
sudo rmdir /Library/PrivilegedHelperTools/org.hiddenboot
```

For advanced users, a correctly deployed Disk Arbitration mount-approval daemon
can register `DAApprovalSessionCreate` and
`DARegisterDiskMountApprovalCallback`, returning a `DADissenter` with
`kDAReturnNotPermitted` for matching volume UUIDs **before** an approved mount.
That is a cleaner engineering alternative to post-mount unmounting, but only
while the approval client is active and registered; startup ordering, failures,
and direct mounts that bypass Disk Arbitration still matter. See
[Apple's approval-callback guide](https://developer.apple.com/library/archive/documentation/DriversKernelHardware/Conceptual/DiskArbitrationProgGuide/ArbitrationBasics/ArbitrationBasics.html).

## Live Hardware Test Results

The following are **anonymized logs transcribed from the upstream project's
macOS 27.0.1, build `26A434`, Apple silicon MacBook Air tests** on December 5,
2026. Paths and device identifiers were replaced; flag values and errors were
preserved. These historical tests were not rerun by this revision.

### Test A — query mounted volumes

```text
/                              : flag =  1
<DATA_MOUNTPOINT>              : flag = -1
<OTHER_SYSTEM_MOUNTPOINT>      : flag =  1
<SECONDARY_SYSTEM_MOUNTPOINT>  : flag =  1
<SECONDARY_DATA_MOUNTPOINT>    : flag = -1
```

In these observations, the System mounts reported `1` and the sampled Data
mounts `-1`. This is not a universal rule about every APFS volume.

### Test B — disposable read-write APFS volume

```text
Initial flag : -1
After ON (1) :  1
After OFF(-1): -1
```

The upstream log reports that a root Python process toggled the flag with SIP
enabled, without a private entitlement, on that read-write test volume. It does
not establish that the hardened CLI was tested on this hardware.

### Test C — read-only test volume and unbooted SSV

```text
Read-only initial : -1
Read-only set ON  : ERROR errno 30: Read-only file system
Read-only check   : -1
Read-only set OFF : ERROR errno 30: Read-only file system

Unbooted sealed System volume (<TEST_SYSTEM_MOUNTPOINT>; apfs, sealed, read-only):
Before : 1
Try -1 : REFUSED (errno 30: Read-only file system)
Final  : 1
```

These observations show read-only mount policy blocking the writes on the tested
build, not that the superblock flag is immutable by design. The original notes
compare [Asahi's installer](https://github.com/AsahiLinux/asahi-installer/blob/main/src/util.py),
which uses the same fsctl for an unsealed stub, not a standard sealed macOS
System volume.

## `secretboot_v2.py` CLI Usage & Safety Invariants

Python 3.9+ is required. Status uses only read-only disk discovery and attempts a
`VolBootable` query for uniquely identified, mounted System volumes, including
the booted snapshot when its group and root mount can be identified. It prints
all discovered groups and their System/Data mount, sealed, lock, and FileVault
states where reported. Data-only groups are listed but not queried; ambiguous
groups are not queried and cause a nonzero exit status. With `--mountpoint`,
status can also inspect a verified, ungrouped, role-less scratch volume.
Missing fields are **Unknown**, not proof of safety. Status does not require
sudo, though macOS permissions may limit what it can inspect. The script never
creates, mounts, or unlocks a volume.

```sh
python3 secretboot_v2.py                         # all groups; status is the default
python3 secretboot_v2.py status --vgid '<SECONDARY_VGID>'
python3 secretboot_v2.py status --mountpoint '/Volumes/<SYSTEM_VOLUME>'

# Research only on an already-mounted, disposable, read-write, unsealed APFS scratch volume:
python3 secretboot_v2.py set --mountpoint '/Volumes/<THROWAWAY_APFS>' --dry-run
sudo python3 secretboot_v2.py set --mountpoint '/Volumes/<THROWAWAY_APFS>'
sudo python3 secretboot_v2.py clear --mountpoint '/Volumes/<THROWAWAY_APFS>'

# A group selector is restricted to its unique System-role volume:
python3 secretboot_v2.py set --vgid '<THROWAWAY_VGID>' --dry-run
```

Replace placeholders including `<` and `>`. `show`/`set` request flag value `1`.
`hide`/`clear` request flag value `-1`. A successful read-back confirms the APFS
flag only. Startup menu visibility and boot success require separate checks.
An actual write requires root and an explicit selector.
A `--dry-run` also requires an explicit selector and performs discovery and a
read-only query, but requires no root and cannot establish that a later write
will succeed. `--vgid` accepts only the one System-role member of a distinct
volume group. `--mountpoint` can additionally select an **ungrouped, role-less**
scratch volume, verified against the separate APFS volume list. Data-role,
snapshot, ambiguously identified, and other special-role scratch volumes are
rejected. Use a known disposable volume, preferably on a separate test device;
do not change roles on an existing volume to work around the restrictions.

Before any write the CLI requires a valid booted group, root volume UUID, and
confirmed `/` mountpoint from `diskutil info -plist /`. It resolves the target
across **all** containers via `diskutil apfs listVolumeGroups -plist` and requires
an unambiguous boot group. A grouped target needs one exact System role with
matching group, volume, device, and mounted-path identities. For an ungrouped
scratch mount it additionally
checks `diskutil apfs list -plist` for a unique matching volume with an explicit
empty `Roles` array, verifies that no group lists its device or UUID, and checks
against the root identity. Both modes block the booted group, `/`,
`/System/Volumes/Data`, device nodes, stale directories, and paths sharing the
root filesystem's device, and require explicit writable/unsealed state. The CLI
rechecks identities before writing and around read-back of the resulting flag.
An unrecognized seal or writability state fails closed. `EROFS` is explained
rather than worked around. No automatic remount, APFS role changes, raw disk
writes, or SSV changes are performed.

These checks and the tests **cannot prove zero risk**: by-path calls and
concurrent mount changes have unavoidable time-of-check/time-of-use limits,
macOS internals can change, and kernel behavior is not simulated. Inspect only
known disposable volumes and keep backups. Historical code and documentation
audit details are in [AUDIT_NOTES.md](AUDIT_NOTES.md).

## APFS VolBootable & `apfs_superblock_t` Deep Dive

The ioctl-style command is `0xC0044A57`, `_IOWR('J', 'W', int32_t)`.
The `fsctl` pointer is declared with `c_ulong` for the command on ARM64 and
`POINTER(c_int)` for the mutable 32-bit argument. For the tested implementation:

| Input argument | Effect |
| --- | --- |
| `0` | Query; kernel writes `1` if set, `-1` if unset. |
| `1` | Set `APFS_FS_BOOTABLE` (`0x200`). |
| `-1` | Clear `APFS_FS_BOOTABLE` (`0x200`). |

The APFS volume superblock's `apfs_fs_flags` is mutable **metadata**, not the
SSV's system-file content. In the documented layout it is a 64-bit field at
`0x108`; `0x080` indicates a sealed volume and `0x200` is the bootable flag.
Other useful layout markers are `APSB` magic at `0x20`, `apfs_role` at `0x3C4`
(System `0x01`, Data `0x40`), and `apfs_volume_group_id` at `0x3F0`. The object
header carries a Fletcher-64 checksum at `0x00`. See the
[APFS superblock research](https://jtsylve.blog/post/2022/12/13/APFS-Volume-Superblock).

**Separate policy from metadata:** even though the bootable bit is in metadata,
`apfs.kext` rejected `VolBootable` writes on the observed read-only mounts. The
standard SSV snapshot is mounted read-only, so normal sealed installations
encounter that policy. A `Sealed: Broken` report on a base volume does not by
itself prove the booted snapshot is unsealed or writable. Do not infer a safe
write from it.

Raw superblock editing is not a workaround: APFS uses copy-on-write checkpoints
and object maps; direct writes behind a live shared container can be overwritten
or corrupt other volumes. This project deliberately provides no raw-edit or
security-bypass procedure.

## Tested Environment Matrix

| Environment | Hardware | Python | Evidence / scope |
| --- | --- | --- | --- |
| macOS 27.0.1, build `26A434` | Apple silicon MacBook Air; specific model not recorded | Python 3; exact version not recorded | Historical upstream hardware logs A–C above; SIP enabled in the read-write test. |
| macOS 26.6, build not recorded | Not tested here | Not recorded | Apple DTS describes the `fstab` Full Disk Access change; no setup or helper hardware test in this repository. |
| Later macOS 27+ | Not tested here | Not recorded | No forward-compatibility or noauto/daemon guarantee. |
| Linux sandbox | Non-macOS virtual environment | Python 3.11 | Mocked unit tests and syntax checks only; no real disk, mount, or macOS library calls. |

Run the offline suite (after installing `pytest`) with:

```sh
python3 -m py_compile secretboot_v2.py scripts/hiddenboot_unmount.py
python3 -m pytest -q
```

The test suite replaces subprocesses, mount/stat checks, and the native library
with mocks; CI runs it on Ubuntu and separately builds the GitHub Pages site to
check its content and local links. No test changes system disks or settings.

## Provenance & License

The original source snapshot is
[samckaplan/applesilicon-hiddenboot](https://github.com/samckaplan/applesilicon-hiddenboot/tree/7afc3d8ab8cfb2b4de9dd17c9d24ddb8be639ce4).
This revision includes adaptations developed in Sammy. The [MIT License](LICENSE)
covers the Sammy contributions only.
The original snapshot did not include a license. Consult the original rights
holders before redistributing or relicensing their material.
