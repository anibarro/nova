# GX7 SDK anchors — string handholds for pinning the functions NOVA binds to

Reliable (byte-search) anchor map of the firmware's own symbol/log strings, by
subsystem, to seed the (Ghidra) function-address pinning. Addresses are RAM
(flash = RAM − 0x40000000). Partition: 00=program(0x40000000),
02=program2(0x41400000), 03=armcode/Wi-Fi(0x41760000).

NOTE on CPU: the `DFS_*` / `fs_*` strings below sit in **armcode (03)** = the
Wi-Fi coprocessor's filesystem. NOVA needs the **main-CPU** card filesystem,
which is driven through the **SVC syscall** file-I/O (no plain string symbol) —
pin it from the svc call sites, not these strings.

## Filesystem
- armcode (Wi-Fi CPU, likely NOT the one NOVA wants): DFS_Open 0x41781a14,
  DFS_Read 0x41781504, DFS_Seek 0x417814f0, DFS_Close 0x41783418;
  fs_open 0x417c6307, fs_read 0x417c638f, fs_seek 0x417c635b,
  fs_fopen 0x41810b87, fs_fread 0x41810b63, fs_fclose 0x41810be7.
- program2: FAT1 0x41630575, FAT3 0x41630587 (AVCHD/card FAT layer).
- Main-CPU card FS: via SVC syscalls (see SVC_INTERFACE findings) — to pin.

## Tasks / timing (RTOS)
- task-create / sleep are **syscalls** (svc #N), not string symbols. Anchor from
  the svc call sites (confirmed svc #0x14 @0x402aed0a, #0x98 @0x402aed3e).
- Task-name strings seen: avp_stl_clrrtch_tsk 0x403c4844, iwup_tsk 0x4041e9e7
  (program); AvScaTask: 0x41757c24 (program2); upp_sender_tsk 0x418e64e4 (armcode).

## Display / video-out — AVIO / Venus (all in program 00)
- avio_lcdevf_venus_LCDIF 0x403c1c20, venus_LCDIF 0x403c1c2c (LCD interface).
- AVIO_ChangeVFmt 0x403c1dc9, AVIO_SetHDMIConvert 0x403c2b20, HDMI 0x403c1d00.
- ★ **venus_24P_Enable 0x403c2bba** and ★ **AVIO_SetMOVR_NPal 0x403c2bf4** —
  the camera's OWN 24p-enable and movie-rate NTSC/PAL control. These are the
  real-level region/video-mode levers (beyond the capability XML in armcode),
  and the handle for actually implementing + confirming the region unlock.

## Imaging — AVSCA (program2) / AVS_* (program)
- program2: AVSCA_Init 0x416213c6, AVSCA_Run 0x416213d7,
  AVSCA_SetVideoParam 0x416213e7, AVSCA_SetAudioParam 0x41621401,
  AVSCA_PlayFrame 0x416216f9 (AV codec/scaler for record+playback).
- program: AVS_AVP_Zoom 0x403c4d4c, AVS_CNM_WriteRecFile 0x403d0494,
  AVS_MLT_BG_* (thumbnail/multi), AVS_MDM_GetLDInfo 0x403d0870.

Next: from each anchor, find the function that references the string (now that
the pointer tables are typed) and pin its entry + calling convention → a GX7
sdk/gx7.h, mirroring developer/sdk/gx80.h.
