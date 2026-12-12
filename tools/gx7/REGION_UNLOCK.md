# GX7 region / video-mode unlock — first NOVA-GX7 feature (built & verified offline)

## What it does
The original DMC-GX7 blocks video frame rates by region. In the `armcode`
partition it carries two menu-capability lists:
- PAL list  (flash 0x27f8f8 / RAM 0x419df8f8): every 60 Hz mode `enable="no"`
- NTSC list (flash 0x2800ac / RAM 0x419e00ac): every 50 Hz mode `enable="no"`

The unlock flips every `v_quality` `enable="no"` -> `enable="%s"` (the allowed
form). `"no"` and `"%s"` are both 2 chars, so it is a pure in-place edit: no
bytes shift, no code change. 24 tags flipped (12 PAL + 12 NTSC).

## Build (offline, no camera)
    python3 tools/gx7/gx7_build.py region-unlock GX7__V13.bin out/GX7_region_unlock.bin

Pipeline = NOVA's verified UPD codec/parser (installer/gx80inst) with the GX7
key (`d880dd84cac9604dc92a5d576ef10ec4`) + model `GX7`, then the project P-256
signature (installer/project/gx80_sign.py). The tool re-verifies its own output:
all 6 partition SHA-256 digests match, signature valid, CRC32 correct.

Verified result: `still_blocked_no: 0`, 53 `v_quality` entries now enabled,
all digests OK, signature valid, CRC OK.

## IMPORTANT — not yet installable / unconfirmed behaviour
- INSTALL is a separate, higher-risk step not done here. A project-signed package
  is only accepted after the Update-1 RAM pubkey-patch over USB (a camera WRITE);
  the GX7 location for that patch is not yet reverse-engineered. Until then this
  file is a verified artifact, not something to flash.
- BEHAVIOUR is unconfirmed offline: `%s` is a runtime-filled template, and it is
  not yet proven on hardware whether these lists gate the camera's own menu or
  (also) the Wi-Fi remote-app view. Confirm when install is worked out.
- Camera has been untouched throughout (pure firmware-image analysis + offline build).
