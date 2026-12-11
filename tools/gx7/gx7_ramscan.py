#!/usr/bin/env python3
"""Read-ONLY RAM map/dump for the GX7 service interface (04da:2370).

Reuses the transport and the 1 KiB read (opcode 0x5c) from the GX80 probe
(installer/project/gx80_usb_probe.py). It NEVER writes to the camera.

Two modes:
  map   : sparse 1 KiB reads across one or more (start,end,step) ranges,
          printing only pages that are not all-0xff / all-0x00, so populated
          regions stand out. Stops a range on the first libusb error (a freeze),
          and stops entirely after --maxfreeze such errors.
  dump  : contiguous 1 KiB reads [start,end) written to an output file, with a
          4-byte little-endian address header per page (addr|1024 bytes).

Run it from installer/project/ so it can import gx80_usb_probe, e.g.:
  python3 /path/gx7_ramscan.py map  "[(0x0,0x2000000,0x100000)]"
  python3 /path/gx7_ramscan.py dump 0x1000000 0x1100000 /tmp/dump.bin
"""
from __future__ import annotations
import sys, os, time

HERE_HINT = "run from installer/project/ (needs gx80_usb_probe.py importable)"
sys.path.insert(0, os.getcwd())
sys.path.insert(0, "/mnt/c/Users/aniba/Documents/Proyectos/nova/installer/project")
try:
    from gx80_usb_probe import LibUSB, read_packet, check_reply
except Exception as e:
    print(f"import error: {e}\n{HERE_HINT}", file=sys.stderr); raise SystemExit(2)

READ_DELAY = 0.02

def classify(page: bytes) -> str:
    if page.count(0xff) == len(page): return "FF"
    if page.count(0x00) == len(page): return "00"
    pr = sum(1 for b in page if 32 <= b < 127 or b in (9, 10, 13))
    zz = page.count(0x00)
    return f"DATA pr={pr*100//len(page):2d}% z={zz*100//len(page):2d}%"

def read_page(usb, a: int) -> bytes:
    return check_reply(usb.exchange(read_packet(a), 1, 1030, READ_DELAY))

def do_map(usb, ranges, maxfreeze=1, cap=20000):
    freezes = 0; reads = 0
    for (start, end, step) in ranges:
        a = start
        while a < end:
            if reads >= cap:
                print(f"[cap {cap} reads reached]"); return
            try:
                page = read_page(usb, a); reads += 1
            except Exception as e:
                freezes += 1
                print(f"{a:#010x}: ERROR {e}")
                if freezes >= maxfreeze:
                    print(f"[stopping: {freezes} error(s); camera may need a battery pull]"); return
                break
            c = classify(page)
            if c not in ("FF", "00"):
                print(f"{a:#010x}: {c}  {page[:32].hex(' ')}")
            a += step
    print(f"[map done: {reads} reads, {freezes} errors]")

def do_dump(usb, start, end, path, resume=False):
    start &= ~0x3FF
    done = 0
    if resume and os.path.exists(path):
        sz = os.path.getsize(path)
        done = sz // 1028  # each page = 4-byte addr header + 1024 data
        if sz % 1028:
            print(f"[resume: {path} has a partial trailing page; truncating to {done} pages]")
        with open(path, "r+b") as f:
            f.truncate(done * 1028)
    a = start + done * 1024
    n = done
    mode = "ab" if (resume and done) else "wb"
    t0 = time.time()
    with open(path, mode, buffering=0) as f:
        while a < end:
            try:
                page = read_page(usb, a)
            except Exception as e:
                print(f"{a:#010x}: ERROR {e} (stopping dump at page {n})"); break
            f.write(a.to_bytes(4, "little") + page); n += 1
            a += 1024
            if n % 512 == 0:
                mb = (n - done) * 1024 / 1e6
                rate = mb * 1e6 / max(time.time() - t0, 1e-6) / 1024
                print(f"  ...{a:#010x}  {n} pages  {mb:.1f} MB  {rate:.0f} KB/s", flush=True)
    print(f"[dump done: {n} pages (this run +{n-done}) -> {path}]")

def main():
    global READ_DELAY
    argv = list(sys.argv)
    # optional flags: --delay SECONDS (read pacing), --resume (continue a dump file)
    resume = False
    if "--resume" in argv:
        resume = True; argv.remove("--resume")
    if "--delay" in argv:
        i = argv.index("--delay"); READ_DELAY = float(argv[i + 1]); del argv[i:i + 2]
    if len(argv) < 2: print(__doc__); return 1
    usb = LibUSB(); usb.open(0x04DA, 0x2370)
    try:
        if argv[1] == "map":
            ranges = eval(argv[2], {"__builtins__": {}}, {})
            mf = int(argv[3]) if len(argv) > 3 else 1
            do_map(usb, ranges, maxfreeze=mf)
        elif argv[1] == "dump":
            do_dump(usb, int(argv[2], 0), int(argv[3], 0), argv[4], resume=resume)
        else:
            print(__doc__); return 1
    finally:
        usb.close()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
