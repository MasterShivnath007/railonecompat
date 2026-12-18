import ctypes
names = [
 '__ZTTNSt3__118basic_stringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
 '__ZTVNSt3__118basic_stringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
 '__ZTTNSt3__119basic_istringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
 '__ZTVNSt3__119basic_istringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
 '__ZTTNSt3__119basic_ostringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
 '__ZTVNSt3__119basic_ostringstreamIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
 '__ZTTNSt3__114basic_iostreamIcNS_11char_traitsIcEEEE',
 '__ZTVNSt3__114basic_iostreamIcNS_11char_traitsIcEEEE',
 '__ZTVNSt3__115basic_stringbufIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
 '__ZTTNSt3__115basic_stringbufIcNS_11char_traitsIcEENS_9allocatorIcEEEE',
]
lib = ctypes.CDLL('/usr/lib/libc++.1.dylib')
for n in names:
    try:
        v = ctypes.cast(getattr(lib, n), ctypes.c_void_p).value
        print('YES', hex(v) if v else 'NULL', n)
    except Exception as e:
        print('NO', n, type(e).__name__)
