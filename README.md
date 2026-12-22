# RailOneCompat 0.22.9

Makes **RailOne** (`org.cris.aikyam`) open and work on iOS 14.3 jailbroken
devices. **Installing this tweak alone is enough**: the package's postinst
automatically patches and fixes `Runner.app/Runner` on install.

- Source: <https://github.com/MasterShivnath007/railonecompat>
- Package: `com.shivnath.railonecompat` 0.22.9 —
  [v0.22.9 release](https://github.com/MasterShivnath007/railonecompat/releases/tag/v0.22.9)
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
3. Install/update **RailOneCompat** (`com.shivnath.railonecompat`) to **0.22.9**.
   (0.22.9 builds on the 0.22.1 layout, adds runtime AppProtectt concealment (sileo/cydia URL schemes, suspicious paths incl. ABPattern//var/log/apt/Cephei, dyld image filter, TweakCheck checkMethod=-1), filters rule results (54/80/81) from prefs and blocks the AppProtecttAlert presentation; 0.22.1 fixed the tweak with the correct `RailOneCompat` identity and
   removes stale pre-rename `WARailOneBypass` files/symlinks on install.)
4. Open **RailOne**.

No manual binary editing, no extra bypass tweaks, no per-app configuration is
needed. **Do not add RailOne entries in 3DAppVersionSpoofer, Shadow or !ABypass**
(and keep A-Bypass off for RailOne); the tweak and install-time fix handle
everything.

## Troubleshooting

- **Check the install log:** `/var/mobile/Library/Logs/RailOneCompat.log` shows
  the helper output (`LC_ADDED`, `ORDINAL_PATCH`, `CRYPTID_ZERO`, `PAGE_WRITTEN`,
  `Installed fixed Runner`, or `already fixed`).
- **App still crashes at launch:** reinstall RailOneCompat 0.22.9 to re-run the
  postinst; make sure the version is 0.22.9 or newer (0.21.x only added the load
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
- `packages/` — built `.deb` (0.22.9)
- `tools/`, `compat/` — research/diagnostic scripts used to derive the fix

## Disclaimer

Private compatibility fix for the owner's own device and legally owned app.
Provided as-is, no warranty. Redistribution or use against app versions/devices
not listed above is untested; respect the app's terms of service and local law.
