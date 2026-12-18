import struct
p = '/tmp/Runner-bin'
b = open(p, 'rb').read()
magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from('<IiiIIIII', b, 0)
print('MAGIC', hex(magic), 'NCMDS', ncmds, 'SIZEOFCMDS', sizeofcmds)
off = 32
found = None
for i in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', b, off)
    if cmd == 0x80000034:
        dataoff, datasize = struct.unpack_from('<II', b, off + 8)
        found = (dataoff, datasize)
        print('CHAINED', hex(cmd), 'dataoff', dataoff, 'datasize', datasize)
    off += cmdsize
if not found:
    print('NO_CHAINED'); raise SystemExit
dataoff, datasize = found
ver, starts_off, imports_off, symbols_off, imports_count, imports_format, symbols_format = struct.unpack_from('<7I', b, dataoff)
print('HDR', ver, starts_off, imports_off, symbols_off, imports_count, imports_format, symbols_format)
target = '__ZTTNSt3__118basic_stringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE'
hits = []
for i in range(imports_count):
    pos = dataoff + imports_off + i * 4
    raw = struct.unpack_from('<I', b, pos)[0]
    ordinal = raw & 0xff
    weak = (raw >> 8) & 1
    name_off = (raw >> 9) & 0x7fffff
    npos = dataoff + symbols_off + name_off
    end = b.find(b'\x00', npos)
    name = b[npos:end].decode('utf-8', 'replace') if end > 0 else ''
    if name == target or 'basic_stringstream' in name or 'basic_istringstream' in name:
        hits.append((i, pos, raw, ordinal, weak, name_off, name))
        print('HIT', i, 'FILEOFF', pos, 'RAW', hex(raw), 'ORD', ordinal, 'WEAK', weak, 'NAMEOFF', name_off, name)
print('TOTAL_HITS', len(hits))
