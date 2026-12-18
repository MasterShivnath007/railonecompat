import struct, shutil, os
src = '/tmp/Runner-bin'
dst = '/tmp/Runner-bin-patched'
b = bytearray(open(src, 'rb').read())
magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from('<IiiIIIII', b, 0)
print('MAGIC', hex(magic), 'NCMDS', ncmds, 'SIZEOFCMDS', sizeofcmds)
end = 32 + sizeofcmds
DYLIB_CMDS = {0xc, 0x80000018, 0x8000001f, 0x80000023, 0x20}
libs = []
first_sect_off = None
off = 32
for i in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', b, off)
    if cmd in DYLIB_CMDS:
        noff = struct.unpack_from('<I', b, off + 8)[0]
        nm = bytes(b[off+noff:off+cmdsize]).split(b'\0')[0].decode('utf-8','replace')
        libs.append((len(libs)+1, cmd, nm))
    if cmd == 0x19 and first_sect_off is None:
        nsec = struct.unpack_from('<I', b, off + 64)[0]
        if nsec > 0:
            so = off + 72
            first_sect_off = struct.unpack_from('<I', b, so + 48)[0]
    off += cmdsize
print('END_OFFSET', end, 'FIRST_SECTION_OFF', first_sect_off, 'SPACE', (first_sect_off-end) if first_sect_off else None)
for o, c, n in libs[:5]: print('LIB', o, hex(c), n)
print('N_DYLIBS', len(libs))
shim = '/usr/lib/libRailOneCompat.dylib'
nameb = shim.encode() + b'\0'
cmdsize = (24 + len(nameb) + 7) & ~7
print('NEW_CMDSIZE', cmdsize, 'AVAILABLE', (first_sect_off - end) if first_sect_off else None)
if first_sect_off is None or first_sect_off - end < cmdsize:
    print('SPACE_INSUFFICIENT'); raise SystemExit
newcmd = struct.pack('<IIIIII', 0xc, cmdsize, 24, 2, 0x10000, 0x10000) + nameb + b'\0' * (cmdsize - 24 - len(nameb))
b[end:end+cmdsize] = newcmd
struct.pack_into('<I', b, 16, ncmds + 1)
struct.pack_into('<I', b, 20, sizeofcmds + cmdsize)
for fo in (42158760, 42158808):
    old = struct.unpack_from('<H', b, fo)[0]
    struct.pack_into('<H', b, fo, len(libs)+1)
    print('IMPORT_PATCH', fo, old, '->', len(libs)+1, 'RAW', b[fo:fo+16].hex())
open(dst, 'wb').write(b)
print('WROTE', dst, os.path.getsize(dst))
