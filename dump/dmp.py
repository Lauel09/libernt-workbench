import struct, sys, mmap
class Dump:
    def __init__(s, path):
        f = open(path, 'rb'); s.m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        assert s.m[0:8] == b'PAGEDU64', s.m[0:8]
        s.dtb = struct.unpack_from('<Q', s.m, 0x10)[0]
        s.code, = struct.unpack_from('<I', s.m, 0x38)
        s.params = struct.unpack_from('<4Q', s.m, 0x40)
        s.dumptype, = struct.unpack_from('<I', s.m, 0xf98)
        hdr = s.m[0x2000:0x2004]
        assert hdr in (b'SDMP', b'FDMP'), hdr
        first, s.total = struct.unpack_from('<QQ', s.m, 0x2020)
        s.bitpages, = struct.unpack_from('<Q', s.m, 0x2030)
        s.first = first
        s.bitmap = 0x2038
        s.index = {}
        page = 0; n = 0
        bm = s.m[s.bitmap: s.bitmap + (s.bitpages + 7)//8]
        for byte_i, b in enumerate(bm):
            if not b: continue
            for bit in range(8):
                if b >> bit & 1:
                    s.index[byte_i*8+bit] = None
        pfns = sorted(s.index)
        for i, p in enumerate(pfns): s.index[p] = first + i*0x1000
    def phys(s, pa, n):
        out = b''
        while n:
            off = s.index.get(pa >> 12)
            take = min(n, 0x1000 - (pa & 0xfff))
            if off is None: return None
            out += s.m[off + (pa & 0xfff): off + (pa & 0xfff) + take]
            pa += take; n -= take
        return out
    def v2p(s, va):
        t = s.dtb & ~0xfff
        for lvl, sh in ((4,39),(3,30),(2,21),(1,12)):
            e = s.phys(t + ((va >> sh) & 0x1ff)*8, 8)
            if e is None: return None
            e, = struct.unpack('<Q', e)
            if not e & 1: return None
            if lvl in (3,2) and e & 0x80:
                return (e & 0xfffffffff000 & ~((1<<sh)-1)) | (va & ((1<<sh)-1))
            t = e & 0xfffffffff000
        return t | (va & 0xfff)
    def read(s, va, n):
        out = b''
        while n:
            take = min(n, 0x1000 - (va & 0xfff))
            pa = s.v2p(va)
            d = s.phys(pa, take) if pa is not None else None
            if d is None: d = b'\xee' * take
            out += d; va += take; n -= take
        return out
    def q(s, va): return struct.unpack('<Q', s.read(va, 8))[0]
if __name__ == '__main__':
    d = Dump(sys.argv[1])
    print('bugcheck %x params %s dtb %x type %d pages %d' % (d.code, [hex(p) for p in d.params], d.dtb, d.dumptype, len(d.index)))
