#!/usr/bin/env python3
"""Build a modified, re-signed GX7 (original DMC-GX7, 2013) UPD package, OFFLINE.

Reuses NOVA's own verified UPD parser/codec (installer/gx80inst) and the project
P-256 signer (installer/project/gx80_sign.py), but with the GX7 content key and
model field. No camera I/O, no networking.

Pipeline (identical in spirit to installer/gx80inst/package.build_package, but for
the GX7 key/model, and self-contained so it needs no Targets/profile objects):
  parse UPD -> for each patched component: AES-5 decrypt (GX7 key) -> apply
  plaintext patches -> store new plaintext SHA-256 in the directory -> re-encrypt
  (CBC, only from the first changed block) -> recompute outer CRC32 -> ECDSA
  P-256 sign the directory extent with the project key -> recompute CRC32.

The first built-in recipe is the REGION / VIDEO-MODE UNLOCK: in the `armcode`
partition the camera carries two menu-capability lists (PAL @0x419df8f8,
NTSC @0x419e00ac, i.e. flash 0x27f8f8 / 0x2800ac). Each video mode is tagged
enable="%s" (allowed) or enable="no" (blocked); the PAL list blocks every 60 Hz
mode, the NTSC list blocks every 50 Hz mode. We flip every v_quality
enable="no" -> enable="%s" (the 2-char value is the same length, so it is a pure
in-place edit). See tools/gx7/FEATURE_MAP.md and /mnt/project-files/gx7/.

CAVEAT (behavioural, unconfirmed offline): these lists are the firmware's menu
capability model; whether flipping them frees the camera's OWN menu or (also)
the Wi-Fi remote-app view has NOT been confirmed on hardware. The %s form is a
runtime-filled template, so the real enable value is computed at runtime; this
build removes the hard-coded block but a residual runtime region check, if any,
would still need addressing. This must be verified at install time.

INSTALL is a separate, later, higher-risk step (NOT done by this tool): a
project-signed package is only accepted by the camera after the Update-1 RAM
pubkey-patch over USB (a camera WRITE), whose GX7 location is not yet found.
This tool only BUILDS and VERIFIES the file offline.

Usage:
    python3 gx7_build.py region-unlock GX7__V13.bin  out/GX7_region_unlock.bin
    python3 gx7_build.py verify        out/GX7_region_unlock.bin   # re-check a build
"""
from __future__ import annotations
import hashlib, json, re, struct, sys, zlib
from pathlib import Path

_HERE = Path(__file__).resolve()
_ROOT = _HERE.parents[2]
sys.path.insert(0, str(_ROOT / "installer"))
sys.path.insert(0, str(_ROOT / "installer" / "project"))
from gx80inst import rebuild, aes5          # verified UPD directory parser + AES-5 codec
import gx80_sign                             # project P-256 signer (model-agnostic)

KEY = bytes.fromhex("d880dd84cac9604dc92a5d576ef10ec4")   # GX7 v1.3 content key
MODEL = b"GX7"
PROJECT_KEY = _ROOT / "installer" / "project" / "keys" / "gx80_custom_p256.json"


def _records(data: bytes):
    return rebuild.records(data, expected_model=MODEL)


def gx7_rebuild(firmware: bytes, patches: dict) -> bytes:
    """GX7 port of rebuild.rebuild(): same logic, GX7 key + model. `patches` maps
    component name -> list of (plaintext_offset, bytes)."""
    entries = _records(firmware)
    out = bytearray(firmware)
    for index, entry in enumerate(entries):
        name, size = entry["name"], entry["bytes"]
        if not size or name not in patches:
            continue
        raw = firmware[entry["file_offset"]:entry["file_offset"] + size]
        if entry["flags"] == 3:
            plain = aes5.cbc(raw, KEY, bytes.fromhex(entry["field16"]), encrypt=False)
        elif entry["flags"] == 2:
            plain = raw
        else:
            raise ValueError(f"unreviewed flags {entry['flags']} for {name}")
        if len(plain) != size:
            raise ValueError(f"codec length differs for {name}")
        mutable = bytearray(plain)
        first = size
        for offset, blob in patches[name]:
            if offset < 0 or offset + len(blob) > len(mutable):
                raise ValueError(f"patch outside {name}: {offset:#x}+{len(blob)}")
            mutable[offset:offset + len(blob)] = blob
            first = min(first, offset)
        new_plain = bytes(mutable)
        rec = 0x2EC + index * 0x5C
        out[rec + 0x1C:rec + 0x3C] = hashlib.sha256(new_plain).digest()
        if entry["flags"] == 3:
            b = (first // 16) * 16
            if b == 0:
                new_raw = aes5.cbc(new_plain, KEY, bytes.fromhex(entry["field16"]), encrypt=True)
            else:
                new_raw = raw[:b] + aes5.cbc(new_plain[b:], KEY, raw[b - 16:b], encrypt=True)
        else:
            new_raw = new_plain
        if len(new_raw) != size:
            raise ValueError(f"re-encryption length differs for {name}")
        out[entry["file_offset"]:entry["file_offset"] + size] = new_raw
    struct.pack_into("<I", out, 0x40, zlib.crc32(bytes(out[512:])) & 0xFFFFFFFF)
    return bytes(out)


def sign(data: bytes) -> bytes:
    d = int(json.loads(PROJECT_KEY.read_text())["d"], 16)
    fw = bytearray(data)
    ext = gx80_sign.extent(fw)
    sig = gx80_sign.sign(d, ext)
    pub = gx80_sign.pub_le(d)
    if not gx80_sign.verify(pub, ext, sig):
        raise SystemExit("signature did not verify against the project key")
    fw[0x220:0x260] = sig
    struct.pack_into("<I", fw, 0x40, zlib.crc32(bytes(fw[0x200:])) & 0xFFFFFFFF)
    return bytes(fw)


def region_unlock_patches(firmware: bytes) -> dict:
    """Flip every v_quality enable="no" -> enable="%s" in the armcode plaintext."""
    entries = _records(firmware)
    arm = next(e for e in entries if e["name"] == "armcode")
    raw = firmware[arm["file_offset"]:arm["file_offset"] + arm["bytes"]]
    plain = aes5.cbc(raw, KEY, bytes.fromhex(arm["field16"]), encrypt=False)
    patches = []
    for m in re.finditer(rb'(<item id="menu_item_id_v_quality_[a-z0-9_]+" enable=")no(" />)', plain):
        no_off = m.start(1) + len(m.group(1))     # offset of the 2-char value `no`
        assert plain[no_off:no_off + 2] == b"no"
        patches.append((no_off, b"%s"))
    if not patches:
        raise SystemExit("no v_quality enable=\"no\" tags found (wrong image?)")
    return {"armcode": patches}, len(patches)


def verify_build(data: bytes) -> dict:
    """Re-parse, re-decrypt every component, confirm all 6 stored digests match the
    plaintext, confirm the signature verifies, and report the unlocked tag count."""
    entries = _records(data)
    report = {"model": MODEL.decode(), "components": [], "signature": None, "v_quality_enabled": None}
    for index, e in enumerate(entries):
        raw = data[e["file_offset"]:e["file_offset"] + e["bytes"]]
        plain = aes5.cbc(raw, KEY, bytes.fromhex(e["field16"]), encrypt=False) if e["flags"] == 3 else raw
        rec = 0x2EC + index * 0x5C
        stored = data[rec + 0x1C:rec + 0x3C].hex()
        got = hashlib.sha256(plain).hexdigest()
        report["components"].append({"name": e["name"], "digest_ok": stored == got})
        if e["name"] == "armcode":
            no = len(re.findall(rb'menu_item_id_v_quality_[a-z0-9_]+" enable="no"', plain))
            pc = len(re.findall(rb'menu_item_id_v_quality_[a-z0-9_]+" enable="%s"', plain))
            report["v_quality_enabled"] = {"still_blocked_no": no, "enabled_%s": pc}
    ext = gx80_sign.extent(bytearray(data))
    d = int(json.loads(PROJECT_KEY.read_text())["d"], 16)
    report["signature"] = "valid (project key)" if gx80_sign.verify(
        gx80_sign.pub_le(d), ext, bytes(data[0x220:0x260])) else "INVALID"
    report["crc32_ok"] = (struct.unpack_from("<I", data, 0x40)[0] == (zlib.crc32(data[0x200:]) & 0xFFFFFFFF))
    return report


def main(argv):
    if len(argv) >= 3 and argv[1] == "region-unlock":
        src, dst = Path(argv[2]), Path(argv[3])
        fw = src.read_bytes()
        patches, n = region_unlock_patches(fw)
        built = sign(gx7_rebuild(fw, patches))
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(built)
        rep = verify_build(built)
        print(f"flipped {n} v_quality enable tags; wrote {dst} ({len(built)} bytes)")
        print(f"sha256={hashlib.sha256(built).hexdigest()}")
        print(json.dumps(rep, indent=1))
        bad = [c["name"] for c in rep["components"] if not c["digest_ok"]]
        if bad or rep["signature"] != "valid (project key)" or not rep["crc32_ok"]:
            raise SystemExit(f"VERIFY FAILED: digests_bad={bad} sig={rep['signature']} crc_ok={rep['crc32_ok']}")
        print("VERIFY OK: all digests match, signature valid, CRC32 correct.")
        return 0
    if len(argv) >= 3 and argv[1] == "verify":
        print(json.dumps(verify_build(Path(argv[2]).read_bytes()), indent=1)); return 0
    print(__doc__); return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
