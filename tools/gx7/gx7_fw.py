#!/usr/bin/env python3
"""GX7 (original DMC-GX7, 2013) offline firmware tool: decrypt / verify / extract.

The original DMC-GX7 uses the SAME Panasonic UPD container and the SAME 5-round
AES-128-CBC codec as the GX80, but with a DIFFERENT per-model content key (a
different camera generation -> different key). This tool reuses NOVA's own,
verified UPD parser and codec (installer/gx80inst) with the GX7 model + key.

Content key (GX7 v1.3, model field "GX7"):
    d880dd84cac9604dc92a5d576ef10ec4

How the key was recovered (offline, read-only, no camera risk):
  1. The camera's service USB interface (04da:2370, opcode 0x5c) lets us read
     RAM. A full dump of 0x40000000-0x42000000 is the running, DECRYPTED firmware.
  2. We confirmed RAM[0x40000000 + X] == plaintext of flash address X by checking
     that SHA-256 of each RAM region equals the plaintext digest stored in the UPD
     directory (5/6 partitions match byte-for-byte; only `eep` is runtime state).
  3. That gave us known plaintext (program[0:16]). We then brute-forced every
     16-byte window in the 32 MB RAM image as a candidate key, testing each with a
     single-block CBC decrypt against the known plaintext, and full-verified the
     hit by SHA-256 over the whole decrypted partition.
  4. The key is a plain 16-byte constant resident in RAM at 0x4059d834.

Usage:
    python3 gx7_fw.py verify  GX7__V13.bin
    python3 gx7_fw.py extract GX7__V13.bin OUTDIR/
"""
from __future__ import annotations
import hashlib, os, sys
from pathlib import Path

# Reuse NOVA's verified parser + codec.
_HERE = Path(__file__).resolve()
_INST = _HERE.parents[2] / "installer"
sys.path.insert(0, str(_INST))
from gx80inst import rebuild, aes5  # noqa: E402

KEY = bytes.fromhex("d880dd84cac9604dc92a5d576ef10ec4")
MODEL = b"GX7"


def parse(data: bytes):
    if data[:4] != b"UPD\0":
        raise SystemExit("not a UPD container")
    model = data[12:28].split(b"\0")[0]
    if model != MODEL:
        raise SystemExit(f"model field {model!r} != {MODEL!r} (not a GX7 image?)")
    return rebuild.records(data, expected_model=MODEL)


def _plaintext(data: bytes, rec: dict) -> bytes:
    raw = data[rec["file_offset"]:rec["file_offset"] + rec["bytes"]]
    if rec["flags"] == 3:
        return aes5.cbc(raw, KEY, bytes.fromhex(rec["field16"]), encrypt=False)
    if rec["flags"] == 2:
        return raw
    raise SystemExit(f"unreviewed flags {rec['flags']} for {rec['name']}")


def verify(path: str) -> int:
    data = Path(path).read_bytes()
    recs = parse(data)
    print(f"{path}: UPD model=GX7  {len(recs)} partitions, {len(data)} bytes")
    allok = True
    for i, r in enumerate(recs):
        rec_at = 0x2EC + i * 0x5C
        stored = data[rec_at + 0x1C:rec_at + 0x3C].hex()
        pt = _plaintext(data, r)
        ok = hashlib.sha256(pt).hexdigest() == stored
        allok &= ok
        print(f"  [{i}] {r['name']:9s} flags={r['flags']}"
              f" size={r['bytes']:>9}  iv={r['field16'][:8]}..  SHA-256 {'OK' if ok else 'MISMATCH'}")
    print("ALL PARTITIONS VERIFIED" if allok else "VERIFY FAILED")
    return 0 if allok else 1


def extract(path: str, outdir: str) -> int:
    data = Path(path).read_bytes()
    recs = parse(data)
    os.makedirs(outdir, exist_ok=True)
    for i, r in enumerate(recs):
        pt = _plaintext(data, r)
        out = Path(outdir) / f"{i:02d}_{r['name']}.bin"
        out.write_bytes(pt)
        print(f"  wrote {out}  ({len(pt)} bytes)")
    print(f"decrypted {len(recs)} partitions to {outdir}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "verify":
        raise SystemExit(verify(sys.argv[2]))
    if len(sys.argv) >= 4 and sys.argv[1] == "extract":
        raise SystemExit(extract(sys.argv[2], sys.argv[3]))
    print(__doc__)
    raise SystemExit(2)
