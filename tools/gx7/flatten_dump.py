#!/usr/bin/env python3
"""Rebuild a flat memory image from gx7_ramscan.py 'dump' files.

Each dump file is a sequence of 1 KiB pages, every page prefixed with its
4-byte little-endian absolute address. This strips the headers and writes a
flat binary spanning the pages (gaps filled with 0xff), plus prints the base
address to load it at in Ghidra.

Usage:
  python3 flatten_dump.py OUT.bin IN1.bin [IN2.bin ...]
Then in Ghidra: import OUT.bin, language ARM:LE:32:v7, image base = the printed
base. Code is a mix of ARM (A32) and Thumb-2; disassemble Thumb where prologues
look like 'b5 ..' / 'e9 2d'.
"""
import sys, struct

def pages(data):
    assert len(data) % 1028 == 0, "not a gx7_ramscan dump (len % 1028 != 0)"
    for i in range(len(data) // 1028):
        a = struct.unpack_from("<I", data, i * 1028)[0]
        yield a, data[i*1028+4:i*1028+1028]

def main():
    if len(sys.argv) < 3:
        print(__doc__); return 1
    out = sys.argv[1]
    pg = {}
    for fn in sys.argv[2:]:
        for a, p in pages(open(fn, "rb").read()):
            pg[a] = p
    lo, hi = min(pg), max(pg) + 1024
    buf = bytearray(b"\xff" * (hi - lo))
    for a, p in pg.items():
        buf[a-lo:a-lo+1024] = p
    open(out, "wb").write(buf)
    print(f"wrote {out}: {len(buf)} bytes, base={lo:#010x}..{hi:#010x} ({len(pg)} pages)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
