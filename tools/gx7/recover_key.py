#!/usr/bin/env python3
"""Recover the GX7 5-round AES content key from a RAM dump, by known-plaintext brute.

Inputs:
  FLAT  a flat RAM image at base 0x40000000 (rebuild with flatten_dump.py from the
        service-USB page dumps; it is the running, DECRYPTED firmware).
  FW    the official GX7__V13.bin UPD (provides ciphertext + per-partition IV and
        the stored plaintext SHA-256 used as the verification oracle).

Method (all offline, no camera):
  1. Confirm RAM[0x40000000 + flashAddr] == decrypted plaintext of each partition,
     by comparing SHA-256 of the RAM region to the UPD's stored digest. This both
     validates the dump and yields known plaintext (program[0:16]).
  2. Treat every 16-byte window in the RAM image as a candidate key; test each with
     one CBC block (program ciphertext block 0) against the known plaintext,
     vectorized with numpy. Full-verify the hit by SHA-256 over the whole partition.

The DMC-GX7 v1.3 key recovered this way is d880dd84cac9604dc92a5d576ef10ec4,
resident as a plain constant at RAM 0x4059d834.

Usage: python3 recover_key.py FLAT GX7__V13.bin
Requires: numpy, and NOVA's installer/gx80inst on the path (handled below).
"""
from __future__ import annotations
import hashlib, struct, sys
from pathlib import Path
import numpy as np

_INST = Path(__file__).resolve().parents[2] / "installer"
sys.path.insert(0, str(_INST))
from gx80inst import rebuild, aes5  # noqa: E402

BASE = 0x40000000
MODEL = b"GX7"


def partitions(fw: bytes):
    recs = rebuild.records(fw, expected_model=MODEL)
    out = []
    for i, r in enumerate(recs):
        rec_at = 0x2EC + i * 0x5C
        # flash dest address lives in the record (field after size): re-read it.
        dest = struct.unpack_from("<I", fw, rec_at + 0x14)[0]
        out.append({**r, "index": i, "dest": dest,
                    "digest": fw[rec_at + 0x1C:rec_at + 0x3C].hex(),
                    "ct": fw[r["file_offset"]:r["file_offset"] + r["bytes"]]})
    return out


def main(flat_path: str, fw_path: str) -> int:
    img = Path(flat_path).read_bytes()
    fw = Path(fw_path).read_bytes()
    parts = partitions(fw)

    # 1) validate dump == plaintext and collect known plaintext from `program`
    prog = next(p for p in parts if p["name"] == "program")
    known = None
    for p in parts:
        seg = img[p["dest"]:p["dest"] + p["bytes"]]
        if len(seg) == p["bytes"] and hashlib.sha256(seg).hexdigest() == p["digest"]:
            if p["name"] == "program":
                known = seg[:16]
            print(f"  dump matches plaintext of {p['name']} @0x{BASE + p['dest']:08x}")
    if known is None:
        print("could not confirm known plaintext for `program` in this dump"); return 1

    # 2) vectorized known-plaintext brute (1 CBC block)
    C0 = struct.unpack(">4I", prog["ct"][:16])
    IVw = struct.unpack(">4I", bytes.fromhex(prog["field16"]))
    KNw = struct.unpack(">4I", known)
    SBOX = np.frombuffer(bytes(aes5.BOX), np.uint8).astype(np.uint32)
    ISBOX = np.frombuffer(bytes(aes5.INVERSE), np.uint8).astype(np.uint32)
    TD = [np.array(t, np.uint32) for t in (aes5.TD0, aes5.TD1, aes5.TD2, aes5.TD3)]
    mul = lambda m: np.array([aes5._mul(x, m) for x in range(256)], np.uint32)
    M9, M11, M13, M14 = mul(9), mul(11), mul(13), mul(14)
    RCON = [1, 2, 4, 8, 16]
    bb = lambda w, s: (w >> s) & 0xff

    def subword(w): return (SBOX[bb(w, 24)] << 24) | (SBOX[bb(w, 16)] << 16) | (SBOX[bb(w, 8)] << 8) | SBOX[w & 0xff]
    def rot(w): return ((w << 8) & 0xffffffff) | (w >> 24)

    def invmix(w):
        a, b, c, d = bb(w, 24), bb(w, 16), bb(w, 8), w & 0xff
        return ((M14[a] ^ M11[b] ^ M13[c] ^ M9[d]) << 24) | ((M9[a] ^ M14[b] ^ M11[c] ^ M13[d]) << 16) | \
               ((M13[a] ^ M9[b] ^ M14[c] ^ M11[d]) << 8) | (M11[a] ^ M13[b] ^ M9[c] ^ M14[d])

    def run(keys):
        w = [keys[:, 0], keys[:, 1], keys[:, 2], keys[:, 3]]
        for i in range(4, 24):
            t = w[i - 1]
            if i % 4 == 0:
                t = subword(rot(t)) ^ np.uint32(RCON[i // 4 - 1] << 24)
            w.append(w[i - 4] ^ t)
        dk = [w[20], w[21], w[22], w[23]]
        for r in range(4, 0, -1):
            dk += [invmix(w[4 * r + j]) for j in range(4)]
        dk += [w[0], w[1], w[2], w[3]]
        s = [np.uint32(C0[j]) ^ dk[j] for j in range(4)]
        k = 4
        for _ in range(4):
            n = [TD[0][bb(s[0], 24)] ^ TD[1][bb(s[3], 16)] ^ TD[2][bb(s[2], 8)] ^ TD[3][s[1] & 0xff] ^ dk[k],
                 TD[0][bb(s[1], 24)] ^ TD[1][bb(s[0], 16)] ^ TD[2][bb(s[3], 8)] ^ TD[3][s[2] & 0xff] ^ dk[k + 1],
                 TD[0][bb(s[2], 24)] ^ TD[1][bb(s[1], 16)] ^ TD[2][bb(s[0], 8)] ^ TD[3][s[3] & 0xff] ^ dk[k + 2],
                 TD[0][bb(s[3], 24)] ^ TD[1][bb(s[2], 16)] ^ TD[2][bb(s[1], 8)] ^ TD[3][s[0] & 0xff] ^ dk[k + 3]]
            s = n; k += 4
        d = [((ISBOX[bb(s[0], 24)] << 24) | (ISBOX[bb(s[3], 16)] << 16) | (ISBOX[bb(s[2], 8)] << 8) | ISBOX[s[1] & 0xff]) ^ dk[k],
             ((ISBOX[bb(s[1], 24)] << 24) | (ISBOX[bb(s[0], 16)] << 16) | (ISBOX[bb(s[3], 8)] << 8) | ISBOX[s[2] & 0xff]) ^ dk[k + 1],
             ((ISBOX[bb(s[2], 24)] << 24) | (ISBOX[bb(s[1], 16)] << 16) | (ISBOX[bb(s[0], 8)] << 8) | ISBOX[s[3] & 0xff]) ^ dk[k + 2],
             ((ISBOX[bb(s[3], 24)] << 24) | (ISBOX[bb(s[2], 16)] << 16) | (ISBOX[bb(s[1], 8)] << 8) | ISBOX[s[0] & 0xff]) ^ dk[k + 3]]
        p = [d[j] ^ np.uint32(IVw[j]) for j in range(4)]
        return (p[0] == KNw[0]) & (p[1] == KNw[1]) & (p[2] == KNw[2]) & (p[3] == KNw[3])

    buf = np.frombuffer(img, np.uint8)
    N = len(img) - 15
    print(f"  brute-forcing {N} candidate windows...")
    for start in range(0, N, 2_000_000):
        idx = np.arange(start, min(start + 2_000_000, N))
        word = lambda o: (buf[idx + o].astype(np.uint32) << 24) | (buf[idx + o + 1].astype(np.uint32) << 16) | \
                         (buf[idx + o + 2].astype(np.uint32) << 8) | buf[idx + o + 3].astype(np.uint32)
        keys = np.stack([word(0), word(4), word(8), word(12)], axis=1)
        for j in np.nonzero(run(keys))[0].tolist():
            off = start + j
            key = img[off:off + 16]
            pt = aes5.cbc(prog["ct"], key, bytes.fromhex(prog["field16"]), encrypt=False)
            if hashlib.sha256(pt).hexdigest() == prog["digest"]:
                print(f"\nKEY = {key.hex()}  (resident at RAM 0x{BASE + off:08x})")
                return 0
    print("no key found in this dump"); return 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__); raise SystemExit(2)
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
