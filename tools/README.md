# tools/ — manual build helpers

Only needed for the manual route (your own RailOne 2.1.86 install). For normal
use, follow the README.

| File | What it is |
|---|---|
| `PageDumper.c` | Dylib source that dumps RailOne Runner's decrypted 4 KB FairPlay page (file offset `0x18000`) from memory to `/var/mobile/Library/Logs/RailOnePage.bin`. |
| `fix_runner.py` | Python 3 script for macOS/Linux: takes the original Apple-signed `Runner` + `RailOnePage.bin`, applies the RailOneCompat LC patch, splices the plaintext page at `0x18000`, sets `cryptid=0`, and (optionally) signs with `ldid`. |

## Build PageDumper.dylib (macOS with Xcode)

```sh
xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
    -dynamiclib -framework Foundation -o PageDumper.dylib tools/PageDumper.c
scp PageDumper.dylib root@<device-ip>:/var/root/
```

## Dump the plaintext page (device, root shell)

Copy the original Apple-signed `Runner` to `/var/root/Runner-orig`, `chmod 755`,
then run it directly from the shell with both dylibs injected:

```sh
DYLD_FORCE_FLAT_NAMESPACE=1 \
DYLD_INSERT_LIBRARIES=/var/root/PageDumper.dylib:/usr/lib/libRailOneCompat.dylib \
/var/root/Runner-orig
```

The page is saved to `/var/mobile/Library/Logs/RailOnePage.bin` (4096 bytes);
`/var/mobile/Library/Logs/RailOnePage.log` has a one-line status. Copy the page
back to your Mac. (The app may crash or exit immediately - that is fine, the
page is written within ~300 ms.)

## Build + sign Runner-fixed

```sh
# 1) entitlements of the original Apple-signed binary
ldid -e Runner-orig > Runner.entitlements

# 2) patch LC + splice page + cryptid=0 + sign
python3 tools/fix_runner.py Runner-orig RailOnePage.bin Runner-fixed \
    --sign Runner.entitlements
```

`fix_runner.py` also accepts `--patcher /path/to/railonecompat-patch` to use the
same C helper as the package instead of the built-in Python LC patch.

## Install

Copy `Runner-fixed` to `Runner.app/Runner` on device, owned by
`_installd:_installd` mode `0755`, then `respring`/`killall -9 SpringBoard`, or
make an IPA and install with `appinst` (see README.md).

All offsets (`cryptoff=0x18000`, `cryptsize=0x1000`, entryoff `0x1812c`,
chained-fixup offsets `42158760`/`42158808`, cryptid byte `5552`) are for the
exact RailOne **2.1.86** build (`org.cris.aikyam`). They will not work for a
different version.
