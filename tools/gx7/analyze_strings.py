#!/usr/bin/env python3
"""Capstone/strings analysis of the decrypted GX7 firmware to locate port anchors."""
import re, sys
from pathlib import Path

DEC = Path("/home/user/gx7dec")
PARTS = {  # name -> flash dest (== RAM base offset from 0x40000000)
    "00_program.bin": 0x00000000,
    "02_program2.bin": 0x01400000,
    "03_armcode.bin": 0x01760000,
    "04_other.bin": 0x01b40000,
    "05_eep.bin": 0x01fa0000,
}
BASE = 0x40000000

def ascii_strings(buf, minlen=5):
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, buf):
        yield m.start(), m.group().decode("ascii", "replace")

def utf16_strings(buf, minlen=4):
    for m in re.finditer((rb"(?:[\x20-\x7e]\x00){%d,}" % minlen), buf):
        yield m.start(), m.group().decode("utf-16le", "replace")

INTEREST = re.compile(r"\.BIN|LDR|LOADER|\.bin|autoexec|AUTEXEC|DISPSET|UPDATE|UPD|DMC-GX7|GX7|VER\.|Ver\.|setsetting|_mov_|v_quality|aspect|\.LUT|LUT|dcube|\.cube|FACEOPEN|task|TASK|PRINT|assert|\.c\b|firmware|Firmware", re.I)

def main():
    hits={}
    for fn,dest in PARTS.items():
        p=DEC/fn
        if not p.exists(): continue
        buf=p.read_bytes()
        print(f"\n===== {fn}  flash 0x{dest:08x}  RAM 0x{BASE+dest:08x}  ({len(buf)} bytes) =====")
        # interesting ASCII strings
        seen=0
        for off,s in ascii_strings(buf,5):
            if INTEREST.search(s):
                print(f"  A 0x{BASE+dest+off:08x}  {s[:100]!r}")
                seen+=1
                if seen>60: print("   ...(more)"); break
    # specifically hunt loader/BIN filenames across all parts
    print("\n===== filename-like tokens (*.BIN / 8.3) across parts =====")
    pat=re.compile(rb"[A-Z0-9_]{1,8}\.(BIN|bin|TXT|DAT|LUT|CFG|ENC)")
    for fn,dest in PARTS.items():
        p=DEC/fn
        if not p.exists(): continue
        buf=p.read_bytes()
        found=set()
        for m in pat.finditer(buf):
            found.add(m.group().decode())
        if found:
            print(f"  {fn}: {sorted(found)}")

if __name__=="__main__":
    main()
