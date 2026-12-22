# RailOneCompat 0.21.1

Makes **RailOne** (`org.cris.aikyam`) open and work on iOS 14.3 jailbroken
devices. It is a MobileSubstrate tweak (`RailOneCompat.dylib`, filter
`org.cris.aikyam`) plus a small shim library (`/usr/lib/libRailOneCompat.dylib`)
and an install-time helper (`railonecompat-patch`).

**Tested only on:** RailOne **2.1.86** (`org.cris.aikyam`), iPhone 12 mini
(`iPhone13,1`), iOS 14.3 (`18C66`), Taurine rootful (`iphoneos-arm`).
Untested on other app versions, other iOS versions, other devices, or rootless
jailbreaks. Rootful only (no `/var/jb`).

- Source: <https://github.com/MasterShivnath007/railonecompat>
- Package: `com.shivnath.railonecompat` 0.21.1 —
  [v0.21.1 release](https://github.com/MasterShivnath007/railonecompat/releases/tag/v0.21.1)
- Sileo source: `https://mastershivnath007.github.io/tweaks-repo/`

---

## IMPORTANT: installing the tweak alone is NOT sufficient

RailOneCompat only supplies the runtime hooks and the missing library. The app
itself (`Runner.app/Runner`) must also be **patched and fixed on disk**. Four
separate problems have to be solved, and the tweak cannot solve any of them at
runtime:

1. **Missing libc++ symbol on iOS 14.3.**
   RailOne's Flutter binary `Runner` imports
   `__ZTTNSt3__118basic_stringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE`,
   which does not exist in iOS 14.3's `libc++.1.dylib` (it was added in a later
   iOS). `libRailOneCompat.dylib` provides that symbol, **but `Runner` must be
   told to load it**: the binary needs an added `LC_LOAD_DYLIB`
   `/usr/lib/libRailOneCompat.dylib` and two chained-fixup ordinals rewritten so
   the import resolves to the shim (that is what `railonecompat-patch` does).
   The tweak cannot inject a library into a process before launchd starts it:
   launchd strips `DYLD_*` from app launches, and using `LSEnvironment` in
   `Info.plist` breaks the launch.

2. **FairPlay encryption.**
   `Runner` is FairPlay-encrypted (`LC_ENCRYPTION_INFO_64`: cryptoff `0x18000`,
   cryptsize `0x1000`). Re-signing the modified binary destroys the FairPlay
   ticket: launchd refuses to start it (`fairplayOpen() failed -42022` →
   `Launchd job spawn failed error 12`). The working fix is to set **`cryptid=0`**
   in `LC_ENCRYPTION_INFO_64` **and** restore the plaintext of the single
   encrypted 4 KB page at file offset `0x18000–0x19000` (that page contains the
   app entry/main code). If you flip `cryptid` to 0 without restoring the page,
   dyld jumps into still-encrypted bytes and the app dies with `SIGILL` at
   `0x1812c` / `0x18158`. The plaintext page can only be captured by running
   the *original Apple-signed* binary once and dumping the page from memory
   (see `tools/PageDumper.c`), because dyld decrypts it in RAM.

3. **The app needs a real iOS install record.**
   Install RailOne properly from its IPA with `appinst` (or `ipainstaller`).
   Merely copying a `Runner.app` folder into `/Applications` or running
   `uicache` is not enough — LaunchServices then fails with `-10814` and the
   icon does nothing. AppSync Unified must be installed and working (reboot once
   after installing AppSync if needed). Stale LaunchServices records may need
   to be cleared.

4. **Do not enable version-spoofer / JB-bypass tweaks for RailOne.**
   Do **not** add `org.cris.aikyam` to 3DAppVersionSpoofer (its iOS 16.0
   spoof crashes SpringBoard on iOS 14), Shadow, or `!ABypass`. Leave those
   entries absent. RailOneCompat already handles RailOne's jailbreak checks.

---

## Make RailOne work

### Option 1 — quick (prepared IPA)

1. In Sileo, add the source `https://mastershivnath007.github.io/tweaks-repo/`
   (Sources → +), refresh, and install **RailOneCompat** (`0.21.1`).
2. Install the **prepared fixed RailOne 2.1.86 Runner IPA** on iOS 14.3
   (shared privately with owners; it is built from an owned copy of the app —
   do not redistribute). Use `appinst` from a root shell or Filza/Installer5:
   `appinst /path/to/RailOne_2.1.86_fixed_signed.ipa`
3. Make sure AppSync Unified is installed/working, then **respring**
   (`killall -9 SpringBoard`).
4. Open **RailOne**. If the icon does nothing, see Troubleshooting.

### Option 2 — manual build from your own installed RailOne 2.1.86

You need: the original Apple-signed `Runner.app` from your own RailOne 2.1.86
IPA, `railonecompat-patch` (from this package:
`/usr/libexec/railonecompat-patch`, or build `installer/patch_helper.c`),
`tools/PageDumper.c` compiled as an arm64 dylib, `libRailOneCompat.dylib`,
and `ldid` (on device or Mac).

**Step 1 — back up the original app.** Keep a pristine copy of `Runner.app`
and of its `Runner` binary (for example as `/var/root/Runner.app.backup/` and
`/var/root/Runner-orig`). Never overwrite your only original signed binary.
Extract original entitlements once:
`ldid -e /var/root/Runner-orig > /var/root/ent.plist`

**Step 2 — patch the load commands.** Run the patch helper on the original
Apple-signed binary:

```sh
/usr/libexec/railonecompat-patch /var/root/Runner-orig /var/root/Runner-patched
```

It adds `LC_LOAD_DYLIB /usr/lib/libRailOneCompat.dylib` into existing
load-command padding (padding is required; do not shift bytes) and changes the
two chained-fixup ordinals from `1` to the new dylib ordinal (`146` if the app
has 145 dylibs). `tools/fix_runner.py` does the same thing in Python.

**Step 3 — dump the plaintext entry page.** Build `PageDumper.dylib`
(`xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 -dynamiclib
-framework Foundation -o PageDumper.dylib tools/PageDumper.c`), copy it to
`/var/root/PageDumper.dylib`, `chmod 755`. Then, from a root shell, run the
**original signed** Runner directly with both dylibs injected:

```sh
DYLD_FORCE_FLAT_NAMESPACE=1 \
DYLD_INSERT_LIBRARIES=/var/root/PageDumper.dylib:/usr/lib/libRailOneCompat.dylib \
/var/root/Runner-orig
```

`PageDumper` sleeps ~300 ms, reads 4096 bytes at main image base + `0x18000`
(`_dyld_get_image_header(0) + 0x18000`), and writes them to
`/var/mobile/Library/Logs/RailOnePage.bin` (log:
`/var/mobile/Library/Logs/RailOnePage.log`). It retries for up to ~2 s until
the page looks like real code (non-zero, not a repeated byte). The app itself
will crash/exit immediately — that is expected. Copy `RailOnePage.bin` to your
Mac.

**Step 4 — build the fixed binary.** Either use the Python script (does
Steps 2, 4 and 5 together on your Mac):

```sh
python3 tools/fix_runner.py Runner-orig RailOnePage.bin Runner-fixed \
    --sign Runner.entitlements
```

or do it by hand:
- splice those 4096 bytes at **file offset `0x18000`** into `Runner-patched`;
- set the `cryptid` field of `LC_ENCRYPTION_INFO_64` to `0` (in RailOne 2.1.86
  this is the 4-byte field at **byte offset 5552**, low byte `0`);
- sign with the original entitlements: `ldid -S ent.plist Runner-fixed`
  (`ldid -Sent.plist Runner-fixed`). Signing must be the **last** step.

**Step 5 — install.** Either copy over the installed binary, preserving owner
and mode, then respring:

```sh
cp Runner-fixed /var/containers/Bundle/Application/<UUID>/Runner.app/Runner
chown _installd:_installd .../Runner.app/Runner
chmod 0755 .../Runner.app/Runner
killall -9 SpringBoard
```

or rebuild the IPA (`Payload/Runner.app/`) and install it with `appinst` so
LaunchServices gets a proper install record, then respring and open RailOne.

### v2.1.86 offsets (build-specific!)

| Item | Value |
|---|---|
| `LC_ENCRYPTION_INFO_64` cryptoff | `0x18000` (98304) |
| cryptsize | `0x1000` (4096) |
| `LC_MAIN` entryoff | `0x1812c` (98604) |
| Chained-fixup ordinal offsets | `42158760` and `42158808` |
| `cryptid` byte offset | `5552` |
| LC padding requirement | at least 56 bytes between end of load commands and first section data (new `LC_LOAD_DYLIB` is written there; never insert bytes) |

These numbers are for **RailOne 2.1.86 only**. A different app version will
have different offsets — adapt the scripts, or reinstall/redump after an App
Store update. App updates overwrite `Runner` with a fresh FairPlay binary, so
the fix must be re-applied after every update.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| App icon does nothing; `LaunchServices` error `-10814` | No real install record (bundle copied or `uicache` stub only), stale `csstore`/LaunchServices record. Install the IPA with `appinst`/`ipainstaller`; ensure AppSync Unified is installed and working (reboot after installing it); clear stale LaunchServices records and respring. |
| `fairplayOpen() failed -42022`, then `Launchd job spawn failed error 12` | The binary was modified and re-signed without disabling FairPlay. Set `cryptid=0` in `LC_ENCRYPTION_INFO_64` **and** restore the plaintext `0x18000` page (Step 3–4), then re-sign. |
| dyld error: `Symbol not found: __ZTTNSt3__118basic_stringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE` | The `LC_LOAD_DYLIB` patch was not applied to `Runner` (or the two fixup ordinals were not rewritten). Run `railonecompat-patch` / `fix_runner.py`; make sure `/usr/lib/libRailOneCompat.dylib` is installed. |
| Crash with `SIGILL` at `0x1812c` / `0x18158` | `cryptid` is 0 but the encrypted entry page at `0x18000` was not replaced with its plaintext. Dump the page with PageDumper (running original signed Runner) and splice it in. |
| SpringBoard crashes/reboots after installing 3DAppVersionSpoofer | A RailOne (`org.cris.aikyam`) entry exists in 3DAppVersionSpoofer; its iOS 16.0 spoof crashes SpringBoard on iOS 14. Remove the RailOne entry by editing the plist directly (or removing the plist backup), **never** through the tweak's Settings UI for RailOne. Keep `org.cris.aikyam` out of 3DAppVersionSpoofer. |
| App opens to a "jailbreak detected" gate | RailOneCompat tweak not injected: verify `/Library/MobileSubstrate/DynamicLibraries/RailOneCompat.dylib` and its `.plist` filter `org.cris.aikyam` exist, Choicy/A-Bypass/Shadow are not blocking injection for RailOne, then respring. Do not enable A-Bypass/Shadow for RailOne. |
| Works after fix, breaks after App Store update | Update replaced `Runner` with a new FairPlay binary. Re-run the manual steps for the new build or reinstall the package/fixed IPA. |

---

## What the package contains

- `/Library/MobileSubstrate/DynamicLibraries/RailOneCompat.dylib` + `RailOneCompat.plist`
  (bundle filter: `org.cris.aikyam`) — hooks RailOne's jailbreak checks
  (IOSSecuritySuite / AppProtectt / CYF / RJSniffer) and dismisses the gate.
- `/usr/lib/libRailOneCompat.dylib` — provides the missing libc++ symbols on
  iOS 14.3, loaded by patched `Runner`.
- `/usr/libexec/railonecompat-patch` — helper used by postinst (and usable
  manually) to add `LC_LOAD_DYLIB` and fix the two fixup ordinals.
- `DEBIAN/postinst` — on install, finds `Runner.app` by bundle id, backs up the
  original `Runner` once to `/var/root/railonecompat-backups/Runner.orig`,
  saves entitlements, runs the helper, re-signs with the original entitlements
  and installs the patched binary. It does **not** decrypt the FairPlay page or
  set `cryptid=0` — that is what the fixed Runner / manual steps provide.
- `tools/` — `PageDumper.c`, `fix_runner.py`, usage in `tools/README.md`.
- `installer/` — install-time helper source/postinst; `compat/` — older manual
  patch reference scripts (not needed for a normal install).

## Disclaimer

This project is for your own app and your own device only. Do not redistribute
the patched/decrypted RailOne app or the fixed IPA. All app code and
entitlements remain the property of their respective owners. No warranty;
use at your own risk.
