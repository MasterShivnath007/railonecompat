import struct
b = open('/tmp/Runner-bin', 'rb').read()
dataoff = 42156032
ver, starts_off, imports_off, symbols_off, imports_count, imports_format, symbols_format = struct.unpack_from('<7I', b, dataoff)
print('HDR', ver, starts_off, imports_off, symbols_off, imports_count, imports_format, symbols_format)
target = '__ZTTNSt3__118basic_stringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE'
found = []
step = 16 if imports_format == 3 else (8 if imports_format == 2 else 4)
for i in range(imports_count):
    pos = dataoff + imports_off + i * step
    raw = b[pos:pos+step]
    if len(raw) < step: break
    if step == 16:
        a, c = struct.unpack('<QQ', raw)
        cands = {'c_lo32': c & 0xffffffff, 'c_hi32': c >> 32, 'a_hi32': a >> 32, 'c_shr9': (c >> 9) & 0x7fffff, 'a_shr9': (a >> 9) & 0x7fffff, 'a_lo32': a & 0xffffffff}
        ordinal = a & 0xffff; weak = (a >> 16) & 1
    elif step == 8:
        a = struct.unpack('<Q', raw)[0]
        cands = {'a_shr9': (a >> 9) & 0x7fffff}
        ordinal = a & 0xff; weak = (a >> 8) & 1
    else:
        a = struct.unpack('<I', raw)[0]
        cands = {'a_shr9': (a >> 9) & 0x7fffff}
        ordinal = a & 0xff; weak = (a >> 8) & 1
    for label, noff in cands.items():
        np = dataoff + symbols_off + noff
        if np >= len(b): continue
        end = b.find(b'\x00', np)
        if end < 0: continue
        name = b[np:end].decode('utf-8', 'replace')
        if name == target or 'basic_stringstream' in name or 'basic_istringstream' in name:
            found.append((i, pos, raw.hex(), ordinal, weak, label, noff, name))
for x in found[:20]:
    print('HIT idx=%d fileoff=%d raw=%s ord=%d weak=%d via=%s noff=%d name=%s' % x)
print('HITS', len(found))
