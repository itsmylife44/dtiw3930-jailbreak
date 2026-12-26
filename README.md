# DTIW3930 (Sagemcom / TIM Vision Box): root & research notes

A software root + untethered-persistence chain for the Sagemcom DTIW3930
("TIM Vision Box"), built on a Broadcom BCM72180 (Inuvik, Android 12,
kernel 4.9.336 arm64, BOLT/SAGE secure boot), plus an honest map of why the
bootloader cannot currently be unlocked in software.

This is right-to-repair / security research on hardware I own. The goal is
to own the device I bought, not to break content protection. Everything here
is produced from my own device; no vendor secrets, keys or copyrighted binaries
are included.

> ⚠️ **Disclaimer.** For education and research only. Running this can brick your
> box. It changes only RAM (a reboot restores the stock, verified, locked state),
> but you use it entirely at your own risk. Nothing here enables piracy or DRM
> circumvention. The DRM/secure-world path is exactly where this research is
> *walled* (see [docs/04-sage-avb-wall.md](docs/04-sage-avb-wall.md)).

**Discussion:** [XDA thread](https://xdaforums.com/t/dtiw3930-tim-vision-box-broadcom-bcm72180-unprivileged-app-kernel-r-w-via-v3d-gpu-dma-root-untethered-persistence-bootloader-still-avb-lock.4815080/)

---

## What works

| Capability | How | Status |
|---|---|---|
| Arbitrary physical kernel R/W | **V3D GPU-DMA** bug (`create_ext` + TFU) | ✅ reliable, no crash |
| Root (uid=0) + SELinux Permissive | cred-patch via the above | ✅ |
| **Untethered persistence** (root at every boot, no PC) | self-signed APK on `BOOT_COMPLETED` | ✅ |
| Userspace SoC MMIO R/W + OTP read | Nexus client (`regtool`) | ✅ |
| Clean EL1→EL3 SMC calls | syscall-table redirect to the PSCI wrapper (`smccall`) | ✅ |
| Bootloader unlock (AVB `device_state`) | none | ❌ hardware-walled (see docs) |

## The bug in one paragraph

`/dev/dri/card0` (Broadcom V3D GEM driver, `brcmv3d.ko`) is world-readable/writable
and the stock SELinux policy lets `untrusted_app` issue every ioctl on it. The
`create_ext` ioctl (`0xC0286443`) takes a caller-supplied physical address and
the only check is the GPU's DMA mask, which covers all of DRAM, kernel included.
Combined with a TFU copy job (`0x40106449`), an ordinary unprivileged app gets
arbitrary physical read/write of kernel memory, which is enough to set
`selinux_enforcing = 0` and patch its own `cred` to uid=0 with full capabilities.
No exploit of a memory-corruption bug, no race: it is a missing bounds check on a
physical address reachable by any app. Full write-up:
[docs/01-v3d-gpu-dma.md](docs/01-v3d-gpu-dma.md).

## Target

| | |
|---|---|
| Model | Sagemcom **DTIW3930** (TIM Vision Box) |
| Platform | `m393gena_tim`, board **M393 GENA-7** |
| SoC | **Broadcom BCM72180** ("Inuvik") |
| OS / kernel | Android **12** / **4.9.336** arm64 (`nokaslr`) |
| Bootloader | **BOLT / QSBL** (`qsbl v3.2.1`, BOLT `v1.76-617`) |
| Secure boot | **AVB** `device_state=locked`, `verifiedbootstate=green`, `veritymode=enforcing` |
| Secure world | **SAGE** security processor + EL3 monitor (firmware encrypted) |

## Repository layout

```
docs/     technical write-ups
poc/
  v3d/    credpatch.c, tfuread.c, tfuwrite.c, wrapmap.c   (the GPU-DMA chain)
  smc/    smccall.c                                        (EL1->EL3 via syscall slot)
  mmio/   regtool.c                                        (SoC MMIO / OTP read)
  apk/    AndroidManifest + JNI + Java                     (untethered persistence)
research/ sagepoke.c, ssdinject.c, arbprobe.c             (the SAGE/AVB dead-ends)
```

## Build & run (summary)

The device is 32-bit userspace. Native tools build with the Android NDK:

```sh
# 64-bit static tools (credpatch, smccall):
aarch64-linux-android35-clang -O2 -static -o credpatch poc/v3d/credpatch.c
# 32-bit Nexus clients (regtool, sagepoke, ...): link against the device's libs
armv7a-linux-androideabi21-clang -O2 -fPIE -pie -ldl -o regtool poc/mmio/regtool.c
```

`regtool`/`sagepoke`/`arbprobe` dlopen the device's own `libnexus.so`/`libsrai.so`
at runtime (not included here; they are the vendor's) and must run with
`LD_LIBRARY_PATH=/vendor/lib:/system/lib`.

The APK (persistence) builds with `poc/apk/build_apk.sh` after setting
`ANDROID_SDK` / `ANDROID_NDK`. See [docs/02-persistence.md](docs/02-persistence.md).

## The honest limit

Full root does not unlock the bootloader. The AVB lock state lives in an
RPMB block authenticated by a hardware-derived key, written only by encrypted
secure-world code (SAGE) or BOLT itself. Every software path (forging the RPMB MAC, the SSD TA write op, SAGE/BOLT static RE, fastboot unlock) is blocked by the
EL1→secure hardware boundary, not by anything patchable from Linux.
[docs/04-sage-avb-wall.md](docs/04-sage-avb-wall.md) documents each wall so nobody
has to re-walk them.

## Responsible disclosure

The V3D/`brcmv3d` issue (unprivileged app → arbitrary kernel R/W) affects deployed
devices beyond mine. If you reuse this, please notify the relevant vendors
(Broadcom, the integrator) before weaponizing it against anything you don't own.

## License

[MIT](LICENSE) for the code I wrote here. No vendor binaries, keys, firmware or
device-unique identifiers are included in this repository.
