# RailOneCompat 0.20.0

iOS 14 jailbreak-detection compatibility fix for the RailOne app
(`org.cris.aikyam`), with AppProtect gate dismissal.

## Features

- Neutralises common jailbreak/runtime probes: IOSSecuritySuite
  (`JailbreakChecker`, `RuntimeHookChecker`, `DebuggerChecker`,
  `EmulatorChecker`, `FileChecker`), AppProtectt path/harmful-app/JB checks,
  CYF / CYFPomon detection classes, `TweakCheck`, and the Flutter
  `root_jailbreak_sniffer` plugin method channel.
- Gate dismissal: finds the presented `AppProtecttAlertViewController`,
  dismisses it, re-enables user interaction on the presenting view, and keeps
  watching on app foreground events so the gate does not return.
- No diagnostic file/network logging in this release; hardcoded device container
  paths were removed from the published source and the binary was rebuilt.

## Requirements

- iOS 14.3 (tested), rootful jailbreak — Taurine tested. Not for rootless (`/var/jb`).
- MobileSubstrate / Substitute, `firmware (>= 14.0)`.
- arm64. Respring after install.

## Install

1. Add `https://mastershivnath007.github.io/tweaks-repo/` in Sileo/Zebra.
2. Install **RailOneCompat** and respring.
3. Launch RailOne. The gate should be dismissed automatically; if it reappears,
   background/foreground the app once.

Package: `com.shivnath.railonecompat` 0.20.0 —
`com.shivnath.railonecompat_0.20.0_iphoneos-arm.deb`.
Filter: `org.cris.aikyam`. The tweak installs as
`/Library/MobileSubstrate/DynamicLibraries/RailOneCompat.dylib`.

## Runner patch + `libRailOneCompat` (separate, manual step)

The tweak handles detection, but the app's Flutter **Runner** binary also
imports libc++ symbols missing on iOS 14 (e.g. the `std::basic_stringstream`
vtable/typeinfo). The shim `libRailOneCompat.dylib` (arm64) exports those
symbols; this deb installs it to `/usr/lib/libRailOneCompat.dylib`. **Runner
itself must be patched to load it** — the tweak cannot do that at runtime.

`compat/` contains the shim and reference material:

- `libRailOneCompat.dylib` — arm64 shim, install path `/usr/lib/libRailOneCompat.dylib`.
- `source/vtttest.cc` — minimal source instantiating the missing template symbols.
- `scripts/patch_runner.py`, `patch_runner_v2.py` — inject an `LC_LOAD_DYLIB`
  load command into the Runner Mach-O and rewrite chained-fixup import ordinals.
- `scripts/parse_chained.py`, `parse_chained2.py`, `check_libcpp.py` — helpers
  used to locate the chained-fixup import table and verify missing libc++ symbols.

These scripts are reference helpers from one specific decrypted Runner build:
they contain build-specific offsets and `/tmp` paths. Adapt the load-command
space check, import ordinal offsets and dylib name to your app version before
use. Both variants install the shim at `/usr/lib/libRailOneCompat.dylib`.

After patching, re-sign the modified Runner (`ldid -S` or `codesign -f -s -`)
and repackage/install the IPA over your own copy of the app.

### Safety / backups

- **Back up the original IPA and the unpatched Runner binary first.** Patching
  breaks the code signature and a bad patch will prevent launch.
- Only patch an app you own, on your own device; do not redistribute it.
- Keep the originals so you can restore by reinstalling from the App Store.

## Build from source

```
THEOS=$HOME/theos make clean package FINALPACKAGE=1
```

Output: `packages/com.shivnath.railonecompat_0.20.0_iphoneos-arm.deb`.

## Source

https://github.com/MasterShivnath007/railonecompat — Sileo source:
https://mastershivnath007.github.io/tweaks-repo/
