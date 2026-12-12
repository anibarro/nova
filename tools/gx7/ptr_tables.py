#!/usr/bin/env python3
"""Extract real Thumb function entry points and the string-pointer map from the
GX7 main firmware by scanning its pointer tables (the firmware is table-driven;
strings/functions are reached through base+index tables, not literal pointers).

This avoids byte-pattern prologue guessing (which fills Ghidra with false
positives) and linear disassembly (which eats the constant pools). The entries
it emits are the targets of real function-pointer tables = genuine Thumb
function starts, ideal for seeding Ghidra before flow analysis.

Usage:
  python3 ptr_tables.py 00_program.bin [fn_entries.txt]
Writes one hex address per line (the even Thumb entry) to fn_entries.txt.
"""
import sys
from pathlib import Path
import numpy as np

BASE = 0x40000000
CODE_LO, CODE_HI = 0x40000000, 0x405c0000   # dense Thumb-2 code region of program


def main(path, out="fn_entries.txt"):
    img = Path(path).read_bytes()
    end = BASE + len(img)
    W = np.frombuffer(img[:len(img) // 4 * 4], dtype="<u4")
    isfn = ((W & 1) == 1) & ((W & ~np.uint32(1)) >= CODE_LO) & ((W & ~np.uint32(1)) < CODE_HI)

    def runs(mask, minlen):
        out, i, n = [], 0, len(mask)
        m = mask.tolist()
        while i < n:
            if m[i]:
                j = i
                while j < n and m[j]:
                    j += 1
                if j - i >= minlen:
                    out.append((i, j - i))
                i = j
            else:
                i += 1
        return out

    tables = runs(isfn, 6)
    entries = set()
    for off, ln in tables:
        for k in range(ln):
            entries.add(int(W[off + k]) & ~1)
    print(f"{path}: {int(isfn.sum())} thumb-fnptr words, {len(tables)} tables (>=6), "
          f"{len(entries)} unique function entries")
    for off, ln in sorted(tables, key=lambda r: -r[1])[:10]:
        print(f"  table @0x{BASE + off * 4:08x}  {ln} entries  first->0x{int(W[off]) & ~1:08x}")
    Path(out).write_text("\n".join("0x%08x" % e for e in sorted(entries)))
    print(f"wrote {out} ({len(entries)} addresses)")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__); raise SystemExit(2)
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "fn_entries.txt")
