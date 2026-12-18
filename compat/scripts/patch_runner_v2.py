import struct
src = '/tmp/Runner-bin-v1'
dst = '/tmp/Runner-bin-v2'
b = bytearray(open(src, 'rb').read())
magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from('<IiiIIIII', b, 0)
print('MAGIC', hex(magic), 'NCMDS', ncmds, 'SIZEOFCMDS', sizeofcmds)
end = 32 + sizeofcmds
DYLIB = {0xc, 0x80000018, 0x8000001f, 0x80000023, 0x20}
libs = []
off = 32
first_sect_off = None
for i in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', b, off)
    if cmd in DYLIB:
        noff = struct.unpack_from('<I', b, off + 8)[0]
        nm = bytes(b[off+noff:off+cmdsize]).split(b'\0')[0].decode('utf-8', 'replace')
        libs.append((len(libs)+1, nm))
    if cmd == 0x19 and first_sect_off is None:
        nsec = struct.unpack_from('<I', b, off + 64)[0]
        if nsec:
            first_sect_off = struct.unpack_from('<I', b, off + 72 + 48)[0]
    off += cmdsize
print('END', end, 'FIRST_SECT', first_sect_off, 'SPACE', (first_sect_off - end) if first_sect_off else None)
print('LAST_LIBS', libs[-3:])
if not libs[-1][1].endswith('libRailOneCompat.dylib'):
    print('UNEXPECTED_LAST_LIB'); raise SystemExit(1)
name = b'/usr/lib/libRailOneCompat.dylib\0'
cmdsize = (24 + len(name) + 7) & ~7
if first_sect_off is None or first_sect_off - end < cmdsize:
    print('SPACE_INSUFFICIENT'); raise SystemExit(1)
cmd = struct.pack('<IIIIII', 0xc, cmdsize, 24, 2, 0x10000, 0x10000) + name + b'\0' * (cmdsize - 24 - len(name))
b[end:end+cmdsize] = cmd
struct.pack_into('<I', b, 16, ncmds + 1)
struct.pack_into('<I', b, 20, sizeofcmds + cmdsize)
open(dst, 'wb').write(b)
print('WROTE', dst, len(b), 'NEW_CMD_SIZE', cmdsize, 'NEW_ORDINAL', len(libs)+1)
