---
layout: default
title: Historical Audit Notes
---
# Historical Audit Notes

These notes preserve the upstream project's post-mortem and self-audit separately
from the current usage guide. The first script, `secretboot.py` v1, was
referenced in the upstream write-up but was not included in the imported
snapshot. The findings are historical reports, not new live tests.

## Reported v1 issues

1. **Missing ctypes import:** `c_uint` was omitted from the imports but used in
   the `fsctl` argument declaration, causing a `NameError` before operation.
2. **Fail-open boot-group detection and a duplicated lock:** an empty boot group
   was compared to a target rather than treated as an error; a second check was
   a copy of the first and added no independent protection.
3. **Unsafe fallback:** when text output lacked a role or the seal looked
   `Broken`, `candidates[0]` could select the Data volume instead of the System
   volume. A base-volume seal report alone does not establish the booted
   snapshot's seal state.
4. **Fragile parsing:** human-readable `diskutil` output was parsed with text
   matching rather than the structured `-plist` interface.
5. **Outdated operational advice:** the previous write-up suggested a
   Gatekeeper bypass workflow and shell-history deletion commands that did not
   apply reliably to current macOS and `zsh`. Those instructions were removed,
   rather than presented as privacy guarantees.

## Upstream self-audit and corrections

- `diskutil apfs list -plist` does not provide the same volume-group
  relationships as `diskutil apfs listVolumeGroups -plist`. The latter's
  `Containers → VolumeGroups → Volumes → Role` hierarchy is the basis for
  matching a System-role member. The current script walks all containers and
  rejects zero or multiple System matches.
- The earlier notes claimed that `diskarbitrationd` sometimes ignored
  `/etc/fstab` and described a one-shot unmount as guaranteed. Apple CoreOS DTS
  later explained in [FB24677522](https://developer.apple.com/forums/thread/844839)
  that a macOS 26.6 sandbox change protects writes to `fstab`; Terminal needs
  Full Disk Access and the result must be checked. A post-mount daemon can
  still race and cannot guarantee invisibility. The current README describes
  these limitations and the observable host-side artifacts.
- FileVault with a separate unsaved credential helps keep the secondary Data
  volume locked on the primary OS, but it neither hides the volume's existence
  nor guarantees the System volume will not mount. Recovery keys, credential
  synchronization, and other unlock mechanisms also matter.

## Current revision

The imported `secretboot_v2.py` still had a hardcoded target, loaded libSystem
by a bare filename, automatically mounted a volume before all checks completed,
and accepted incomplete or ambiguous identity information. This revision
removes automatic mounting and personal identifiers; requires explicit selectors,
valid root and target identities, a unique System role for group targets (or an
independently verified ungrouped, role-less scratch mount), a verified non-root
mount, and writable/unsealed state before a write; revalidates and reads back;
and handles errno immediately. Status is read-only and tolerates missing mount
information. Offline mocks exercise these protections without invoking macOS
utilities or native libraries. The tests do not establish real-hardware or
future-macOS compatibility and cannot eliminate path-based races.
