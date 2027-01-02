#!/usr/bin/env python3
"""Lists what a Windows file exports, without Visual Studio's tools.

  capi-pe.py dll FILE.dll      the DLL's own name, then the names it exports
  capi-pe.py implib FILE.lib   the DLL each member imports from, then the names it provides

One name per line, sorted; the first line of both is "dll: NAME" (lower case).
Names are the ones in the DLL's export table: for the import library, what each
member asks the DLL for, so a 32-bit __cdecl symbol loses its underscore.
"""
import struct
import sys


def dll(path):
    data = open(path, "rb").read()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        sys.exit("not a PE file")
    nsec, = struct.unpack_from("<H", data, pe + 6)
    opt_size, = struct.unpack_from("<H", data, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from("<H", data, opt)
    dd = opt + (112 if magic == 0x20B else 96)
    rva, size = struct.unpack_from("<II", data, dd)
    sections = []
    sec = opt + opt_size
    for i in range(nsec):
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, sec + 8 + 40 * i)
        sections.append((vaddr, max(vsize, rsize), raddr))

    def off(r):
        for vaddr, length, raddr in sections:
            if vaddr <= r < vaddr + length:
                return r - vaddr + raddr
        sys.exit("bad rva")

    def cstr(r):
        o = off(r)
        return data[o:data.index(b"\0", o)].decode()

    if rva == 0:
        return "", []
    e = off(rva)
    name_rva, = struct.unpack_from("<I", data, e + 12)
    n_funcs, n_names = struct.unpack_from("<II", data, e + 20)
    if n_funcs != n_names:
        sys.exit("%d exports but %d names: some are exported by ordinal only" % (n_funcs, n_names))
    names_rva, = struct.unpack_from("<I", data, e + 32)
    names = [cstr(struct.unpack_from("<I", data, off(names_rva) + 4 * i)[0]) for i in range(n_names)]
    return cstr(name_rva).lower(), sorted(names)


def import_name(symbol, flags):
    """The name a short import member asks the DLL for, from the linker's symbol.

    A 32-bit __cdecl symbol is `_name`, imported as `name` (name type "no prefix").
    """
    name_type = (flags >> 2) & 7
    if name_type not in (1, 2, 3):
        sys.exit("%s: imported by ordinal or under another name (type %d)" % (symbol, name_type))
    if name_type >= 2 and symbol[:1] in ("?", "@", "_"):
        symbol = symbol[1:]
    if name_type == 3:
        symbol = symbol.split("@")[0]
    return symbol


def implib(path):
    data = open(path, "rb").read()
    if data[:8] != b"!<arch>\n":
        sys.exit("not an archive")
    pos = 8
    dlls, names = set(), set()
    while pos + 60 <= len(data):
        size = int(data[pos + 48:pos + 58])
        body = data[pos + 60:pos + 60 + size]
        # A short import member: sig1 0, sig2 0xFFFF, then symbol name and DLL name.
        if len(body) > 20 and body[:2] == b"\0\0" and body[2:4] == b"\xff\xff":
            parts = body[20:].split(b"\0")
            names.add(import_name(parts[0].decode(), struct.unpack_from("<H", body, 18)[0]))
            dlls.add(parts[1].decode().lower())
        pos += 60 + size + (size & 1)
    return ",".join(sorted(dlls)), sorted(names)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("dll", "implib"):
        sys.exit(__doc__)
    who, names = (dll if sys.argv[1] == "dll" else implib)(sys.argv[2])
    print("dll: " + who)
    for n in names:
        print(n)
