# WARailOneBypass 0.20.0

Jailbreak-detection bypass for the RailOne app (`org.cris.aikyam`) on iOS 14.

## Features

- Neutralises common jailbreak/runtime probes: IOSSecuritySuite (`JailbreakChecker`,
  `RuntimeHookChecker`, `DebuggerChecker`, `EmulatorChecker`, `FileChecker`),
  AppProtectt path/harmful-app/JB checks, CYF / CYFPomon detection classes,
  `TweakCheck`, and the Flutter `root_jailbreak_sniffer` plugin method channel.
- Disables the AppProtect gate: finds the presented
  `AppProtecttAlertViewController`, dismisses it, re-enables user interaction on
  the presenting view, and keeps watching on app foreground events so the gate
  does not return.
- No diagnostic file/network logging in this release; hardcoded device container
  paths were removed from the published source and the binary was rebuilt.

## Requirements

- iOS 14.3 (tested), rootful jailbreak — Taurine tested. Not for rootless (`/var/jb`).
- MobileSubstrate / Substitute, `firmware (>= 14.0)`.
- arm64. Respring after install.

## Install

1. Add `https://mastershivnath007.github.io/tweaks-repo/` in Sileo/Zebra.
2. Install **WARailOneBypass** and respring.
3. Launch RailOne. The jailbreak gate should be dismissed automatically; if it
   reappears, background/foreground the app once.

Package: `com.shivnath.railonebypass` 0.20.0 —
`com.shivnath.railonebypass_0.20.0_iphoneos-arm.deb`.

Upgrading from the earlier `com.user.warelay14.railonebypass` id is handled by
`Conflicts` / `Replaces`, so the old package is removed on install.

## Runner patch + `libRailOneCompat` (separate, manual step)

The tweak handles detection, but the app's Flutter **Runner** binary also
imports libc++ symbols that are missing on iOS 14 (e.g. the
`std::basic_stringstream` vtable/typeinfo). The supporting shim
`libRailOneCompat.dylib` (arm64) exports those symbols. This deb installs it to
`/usr/lib/libRailOneCompat.dylib`, but **Runner itself must be patched to load it** —
the tweak cannot do that at runtime.

`compat/` in this project contains the shim and the reference material:

- `libRailOneCompat.dylib` — arm64 shim, install path `/usr/lib/libRailOneCompat.dylib`.
- `source/vtttest.cc` — minimal source instantiating the missing template symbols.
- `scripts/patch_runner.py`, `patch_runner_v2.py` — inject an `LC_LOAD_DYLIB` load
  command into the Runner Mach-O and rewrite chained-fixup import ordinals.
- `scripts/parse_chained.py`, `parse_chained2.py`, `check_libcpp.py` — helpers used
  to locate the chained-fixup import table and verify missing libc++ symbols.

The scripts are **reference helpers from one specific decrypted Runner build**:
they contain build-specific file offsets and `/tmp` paths. Adapt the load-command
space check, import ordinal offsets and dylib name to your app version before use.
`patch_runner_v2.py` uses `/usr/lib/libRailOneBypass.dylib`; if you follow that
variant, install/rename the shim to that path instead.

After patching, re-sign the modified Runner (`ldid -S` or `codesign -f -s -`) and
repackage/install the IPA over your own copy of the app.

### Safety / backups

- **Back up the original IPA and the unpatched Runner binary before doing anything.**
  Patching breaks the app's code signature and a bad patch will prevent launch.
- Only patch an app you own, on your own device; do not redistribute the patched app.
- Keep a copy of the original files so you can restore by reinstalling from App Store.

## Build from source

```
THEOS=$HOME/theos make clean package FINALPACKAGE=1
```

Output: `packages/com.shivnath.railonebypass_0.20.0_iphoneos-arm.deb`.

## Source

https://github.com/MasterShivnath007/tweaks-repo — Sileo source:
https://mastershivnath007.github.io/tweaks-repo/
