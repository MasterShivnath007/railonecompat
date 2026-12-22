# RailOneCompat 0.22.0

Makes **RailOne** (`org.cris.aikyam`) open and work on iOS 14.3 jailbroken
devices. **Installing this tweak alone is enough**: the package's postinst
automatically patches and fixes `Runner.app/Runner` on install.

- Source: <https://github.com/MasterShivnath007/railonecompat>
- Package: `com.shivnath.railonecompat` 0.22.0 —
  [v0.22.0 release](https://github.com/MasterShivnath007/railonecompat/releases/tag/v0.22.0)
- Sileo source: `https://mastershivnath007.github.io/tweaks-repo/`

**Tested only on:** RailOne **2.1.86** (`org.cris.aikyam`, original Apple-signed
App Store IPA), iPhone 12 mini (`iPhone13,1`), iOS 14.3 (`18C66`), Taurine
rootful (`iphoneos-arm`). Untested on other app versions, other iOS versions,
other devices, or rootless jailbreaks. Rootful only (no `/var/jb`).

---

## Install (Sileo)

1. Add the source `https://mastershivnath007.github.io/tweaks-repo/` in Sileo.
2. Make sure RailOne (`org.cris.aikyam`) is **already installed** on the device.
   If it is running, force-close it.
3. Install/update **RailOneCompat** (`com.shivnath.railonecompat`) to **0.22.0**.
4. Open **RailOne**.

No manual binary editing, no extra bypass tweaks, no per-app configuration is
needed. **Do not add RailOne entries in 3DAppVersionSpoofer, Shadow or !ABypass**
(and keep A-Bypass off for RailOne); the tweak and install-time fix handle
everything.

## What the package does

`RailOneCompat.dylib` (MobileSubstrate, filter `org.cris.aikyam`) plus
`/usr/lib/libRailOneCompat.dylib` handle the jailbreak-detection hooks
(IOSSecuritySuite / AppProtectt / CYF / RJSniffer) and gate dismissal, and
supply a libc++ symbol missing from iOS 14.3.

On install, `postinst` finds `Runner.app` by bundle id and runs
`/usr/libexec/railonecompat-patch-ios`:

1. adds `LC_LOAD_DYLIB` `/usr/lib/libRailOneCompat.dylib` and rewrites the two
   chained-fixup ordinals for the missing libc++ symbol
   `__ZTTNSt3__118basic_stringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE`;
2. applies the **FairPlay encrypted-page workaround**: sets
   `LC_ENCRYPTION_INFO_64.cryptid = 0` and copies the bundled plaintext 4 KB
   page to file offset `0x18000` (`/usr/share/railonecompat/railone_page_0x18000.bin`);
3. re-signs with the original entitlements (`ldid -S<entitlements>`) and
   installs over `Runner` preserving owner/mode.

The original binary is backed up once to
`/var/root/railonecompat-backups/Runner.orig`; re-installing is safe (the helper
reports `ALREADY_FIXED` and skips).

## Troubleshooting

- **Check the install log:** `/var/mobile/Library/Logs/RailOneCompat.log` shows
  the helper output (`LC_ADDED`, `ORDINAL_PATCH`, `CRYPTID_ZERO`, `PAGE_WRITTEN`,
  `Installed fixed Runner`, or `already fixed`).
- **App still crashes at launch:** reinstall RailOneCompat 0.22.0 to re-run the
  postinst; make sure the version is 0.22.0 or newer (0.21.x only added the load
  command and required manual steps). Verify `/var/root/railonecompat-backups/Runner.orig`
  is the original Apple-signed binary; if you had manually broken `Runner`,
  restore that backup to `Runner.app/Runner` (owner `_installd:_installd`, mode
  755) and reinstall the tweak.
- **App is missing from Sileo/home screen:** install RailOne properly from its
  IPA with a real install record (e.g. `appinst` with AppSync Unified); merely
  copying `Runner.app` into `/Applications` is not enough.
- **Conflicts:** uninstall older RailOneBypass packages
  (`com.user.warelay14.railonebypass`, `com.shivnath.railonebypass`); this package
  declares Conflicts/Replaces.

## Repository layout

- `RailOneCompat.xm` — tweak source
- `layout/` — package payload: tweak dylib/plist, `/usr/lib/libRailOneCompat.dylib`,
  `/usr/libexec/railonecompat-patch-ios`, `/usr/share/railonecompat/railone_page_0x18000.bin`
- `control`, `installer/postinst`, `installer/patch_helper.c` — package metadata,
  postinst and patch/fix helper source
- `packages/` — built `.deb` (0.22.0)
- `tools/`, `compat/` — research/diagnostic scripts used to derive the fix

## Disclaimer

Private compatibility fix for the owner's own device and legally owned app.
Provided as-is, no warranty. Redistribution or use against app versions/devices
not listed above is untested; respect the app's terms of service and local law.
