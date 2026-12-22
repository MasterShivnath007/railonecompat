#!/usr/bin/env python3
"""fix_runner.py - build a working (unsigned, ready-to-sign) Runner from:
   1) the ORIGINAL Apple-signed Runner of RailOne 2.1.86 (org.cris.aikyam),
   2) the plaintext 0x18000 page dumped by PageDumper.dylib.

It performs the three mandatory binary edits (all build-specific to 2.1.86):
  * add LC_LOAD_DYLIB /usr/lib/libRailOneCompat.dylib and rewrite the two
    chained-fixup ordinals that import the missing libc++ symbol
    (file offsets 42158760 and 42158808) - same as `railonecompat-patch`;
  * splice 4096 bytes at file offset 0x18000 (cryptoff) with the plaintext
    page (without this: SIGILL at 0x1812c/0x18158);
  * set cryptid = 0 in LC_ENCRYPTION_INFO_64 (byte offset 5552 in 2.1.86)
    (without this: FairPlay / `fairplayOpen() failed -42022`).

Signing is NOT done here by default because ldid must run AFTER all edits.
Pass --sign ENT.plist to run `ldid -S<ENT.plist> <output>` automatically.

Usage:
  python3 fix_runner.py Runner-orig RailOnePage.bin Runner-fixed \
      [--sign ent.plist] [--patcher /path/to/railonecompat-patch]
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

PAGE_OFF = 0x18000
PAGE_SIZE = 0x1000
FIXUP_OFFSETS = (42158760, 42158808)
EXPECTED_CRYPTID_OFFSET = 5552
DYLIB = "/usr/lib/libRailOneCompat.dylib"
DYLIB_CMDS = {0xC, 0x80000018, 0x8000001F, 0x80000023, 0x20}
LC_ENCRYPTION_INFO_64 = 0x2C
LC_SEGMENT_64 = 0x19


def parse_load_commands(b):
    magic, = struct.unpack_from("<I", b, 0)
    if magic != 0xFEEDFACF:
        raise SystemExit("error: not a 64-bit little-endian Mach-O")
    ncmds, sizeofcmds = struct.unpack_from("<II", b, 16)
    end = 32 + sizeofcmds
    off = 32
    dylibs = []
    first_sect = None
    enc = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", b, off)
        if cmdsize < 8 or off + cmdsize > end:
            raise SystemExit("error: corrupt load commands")
        if cmd in DYLIB_CMDS:
            noff, = struct.unpack_from("<I", b, off + 8)
            name = bytes(b[off + noff:off + cmdsize]).split(b"\0")[0].decode("utf-8", "replace")
            dylibs.append(name)
        if cmd == LC_SEGMENT_64 and first_sect is None:
            nsects, = struct.unpack_from("<I", b, off + 64)
            if nsects:
                first_sect, = struct.unpack_from("<I", b, off + 72 + 48)
        if cmd == LC_ENCRYPTION_INFO_64:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", b, off + 8)
            enc = {"cmd_off": off, "cryptoff": cryptoff, "cryptsize": cryptsize,
                   "cryptid": cryptid, "cryptid_off": off + 16}
        off += cmdsize
    return {"ncmds": ncmds, "sizeofcmds": sizeofcmds, "end": end,
            "dylibs": dylibs, "first_sect": first_sect, "enc": enc}


def patch_dylib(b):
    """Add LC_LOAD_DYLIB + fix ordinals in-place (no byte shifting)."""
    info = parse_load_commands(b)
    if any("libRailOneCompat.dylib" in d for d in info["dylibs"]):
        print("LC_LOAD_DYLIB already present; skipping LC patch")
        return False
    nameb = DYLIB.encode() + b"\0"
    cmdsize = (24 + len(nameb) + 7) & ~7
    end, first_sect = info["end"], info["first_sect"]
    if first_sect is None or first_sect < end or first_sect - end < cmdsize:
        raise SystemExit("error: insufficient load-command padding (end=%d first=%s need=%d)"
                         % (end, first_sect, cmdsize))
    ordinal = len(info["dylibs"]) + 1
    if ordinal > 0xFF:
        raise SystemExit("error: dylib ordinal too large")
    new = struct.pack("<IIIIII", 0xC, cmdsize, 24, 2, 0x10000, 0x10000)
    new += nameb + b"\0" * (cmdsize - 24 - len(nameb))
    b[end:end + cmdsize] = new
    struct.pack_into("<I", b, 16, info["ncmds"] + 1)
    struct.pack_into("<I", b, 20, info["sizeofcmds"] + cmdsize)
    for fo in FIXUP_OFFSETS:
        old, = struct.unpack_from("<H", b, fo)
        if old != 1:
            raise SystemExit("error: unexpected ordinal %d at %d - offsets are for "
                             "RailOne 2.1.86 (already patched or different build)" % (old, fo))
        struct.pack_into("<H", b, fo, ordinal)
        print("fixup ordinal @%d: 1 -> %d" % (fo, ordinal))
    print("added LC_LOAD_DYLIB %s (pad used %d bytes)" % (DYLIB, cmdsize))
    return True


def main():
    ap = argparse.ArgumentParser(description="Build a working Runner for RailOne 2.1.86 on iOS 14")
    ap.add_argument("runner_orig", help="original Apple-signed Runner (FairPlay intact)")
    ap.add_argument("page", help="4096-byte plaintext page from PageDumper.dylib")
    ap.add_argument("output", help="output binary (unsigned unless --sign)")
    ap.add_argument("--sign", metavar="ENT", help="run: ldid -S<ENT> <output>")
    ap.add_argument("--patcher", metavar="PATH",
                    help="use an external railonecompat-patch instead of the built-in LC patch")
    args = ap.parse_args()

    b = bytearray(open(args.runner_orig, "rb").read())
    page = open(args.page, "rb").read()
    if len(page) != PAGE_SIZE:
        raise SystemExit("error: page file must be exactly %d bytes (got %d)" % (PAGE_SIZE, len(page)))

    info = parse_load_commands(b)
    enc = info["enc"]
    if enc is None:
        raise SystemExit("error: no LC_ENCRYPTION_INFO_64 in source binary")
    if enc["cryptoff"] != PAGE_OFF or enc["cryptsize"] != PAGE_SIZE:
        raise SystemExit("error: expected cryptoff=0x18000 cryptsize=0x1000, got 0x%x/0x%x "
                         "(this script is for RailOne 2.1.86)" % (enc["cryptoff"], enc["cryptsize"]))

    # 1) LC patch (either external helper or built-in).
    if args.patcher:
        info = parse_load_commands(b)
        if not any("libRailOneCompat.dylib" in d for d in info["dylibs"]):
            tmp = tempfile.NamedTemporaryFile(delete=False)
            tmp.close()
            r = subprocess.run([args.patcher, args.runner_orig, tmp.name])
            if r.returncode not in (0, 2):
                os.unlink(tmp.name)
                raise SystemExit("error: patcher failed (exit %d)" % r.returncode)
            b = bytearray(open(tmp.name, "rb").read())
            os.unlink(tmp.name)
            print("LC patched with %s" % args.patcher)
        else:
            print("LC_LOAD_DYLIB already present; skipping LC patch")
    else:
        patch_dylib(b)

    # 2) Splice plaintext page over the encrypted page.
    old_page = bytes(b[PAGE_OFF:PAGE_OFF + PAGE_SIZE])
    if page == old_page:
        print("warning: supplied page is identical to encrypted page in source - "
              "did PageDumper run against the original binary?")
    elif not any(page) or len(set(page)) == 1:
        raise SystemExit("error: page looks empty/zero - dump it again")
    else:
        b[PAGE_OFF:PAGE_OFF + PAGE_SIZE] = page
        print("spliced plaintext page at file offset 0x%x (%d bytes)" % (PAGE_OFF, PAGE_SIZE))

    # 3) cryptid = 0 (re-parse: LC patch may have added a command before it).
    info = parse_load_commands(b)
    enc = info["enc"]
    b[enc["cryptid_off"]] = 0  # cryptid is 4 bytes LE; writing 0 low byte is enough
    print("set cryptid=0 at byte offset %d (LC_ENCRYPTION_INFO_64)%s" % (
        enc["cryptid_off"],
        "" if enc["cryptid_off"] == EXPECTED_CRYPTID_OFFSET else
        " [note: 2.1.86 expected %d]" % EXPECTED_CRYPTID_OFFSET))

    open(args.output, "wb").write(b)
    os.chmod(args.output, 0o755)

    # 4) Optional signing with original entitlements (must be the last step).
    if args.sign:
        if not shutil.which("ldid") and not os.path.exists(args.sign):
            raise SystemExit("error: --sign given but ldid/entitlements not found")
        r = subprocess.run(["ldid", "-S" + args.sign, args.output])
        if r.returncode != 0:
            raise SystemExit("error: ldid failed")

    print("wrote %s (%d bytes) sha256=%s" % (
        args.output, len(b), hashlib.sha256(b).hexdigest()))
    if not args.sign:
        print("now sign it: ldid -S<original-entitlements.plist> %s" % args.output)
        print("(extract entitlements from the original Apple-signed Runner with: ldid -e Runner-orig > ent.plist)")


if __name__ == "__main__":
    main()
