# tools/gx7 — original DMC-GX7 (2013) port toolkit

Read-only firmware tooling for porting NOVA to the **original Panasonic DMC-GX7**
(2013), firmware v1.3. (Not the GX7 Mark II, which NOVA already supports.)

The original GX7 uses the **same UPD container and 5-round AES-128-CBC codec as the
GX80** but a **different per-model content key**:

    GX7 v1.3 content key = d880dd84cac9604dc92a5d576ef10ec4   (encMode=3)

| file | purpose |
|------|---------|
| `gx7_fw.py` | `verify` / `extract` `GX7__V13.bin` — decrypt all 6 partitions, check each against the UPD's stored plaintext SHA-256. Reuses NOVA's own `installer/gx80inst` parser + codec. |
| `recover_key.py` | Reproducible, offline key recovery from a service-USB RAM dump by known-plaintext brute force. |
| `gx7_ramscan.py` | Read-only RAM map/dump over the service USB interface (04da:2370, opcode 0x5c). **Read-only; never writes.** |
| `flatten_dump.py` | Rebuild a flat Ghidra image (base 0x40000000) from the per-page RAM dumps. |
| `analyze_strings.py` | Capstone/strings pass over the decrypted partitions: capability XML, card-file readers, symbol-like log strings. |
| `ghidra_gx7.py` | Ghidra headless post-script: labels known anchors + reports string xrefs to seed SDK discovery. |

## Quick start

```bash
# verify + extract the official firmware
python3 tools/gx7/gx7_fw.py verify  path/to/GX7__V13.bin
python3 tools/gx7/gx7_fw.py extract path/to/GX7__V13.bin out/gx7dec/

# reproduce the key from a RAM dump (flat image at base 0x40000000)
python3 tools/gx7/recover_key.py full_40000000.bin path/to/GX7__V13.bin
```

## Key facts

- RAM dump base `0x40000000` maps flash address `X` → RAM `0x40000000+X`, and the dump
  is the **decrypted** firmware (verified via the container's stored plaintext SHA-256
  for 5/6 partitions; only `eep` is runtime state). So **flash addr = RAM addr − 0x40000000**.
- Partitions (all encrypted `flg=3`): program@0x0, guires@0x900000, program2@0x1400000,
  armcode@0x1760000, other@0x1b40000, eep@0x1fa0000.
- `encMode=3` = 5-round AES-128-CBC (per-partition IV, plaintext SHA-256 in the directory)
  + ECDSA P-256 signature. The signature is handled by NOVA's own project key + the
  RAM pubkey-patch, exactly as on the GX80.

## Safety

All GX7 camera access is **read-only**. Do not use the service-mode ROM-BACKUP
`…→DSC` / `!→LUMIX` options (they write flash). Keep NOVA's write tools (`gx80_ram_patch`,
`gx80_pubkey_patch`, `gx80_policy_probe`, installer/flash) **off** for the GX7 until a
verified v1.3 target exists. RAM reads over USB are safe only in `0x40000000–0x48FFFFFF`
(`0x49000000`+ freezes the camera).
