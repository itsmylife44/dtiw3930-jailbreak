# Why the bootloader can't be unlocked in software (the honest wall)

Full root does not unlock the bootloader. This documents every path that was
mapped and why each is blocked, so nobody has to re-walk them. The short version:
unlocking means changing the AVB `device_state`, which lives in an RPMB block authenticated by a hardware-derived key and is written only by encrypted
secure-world code (SAGE) or BOLT. The barrier is the EL1 → secure (SAGE/EL3)
boundary, enforced in hardware, not anything patchable from Linux, where we
already have every privilege (root, kernel R/W, SMC, MMIO, OTP read, RPMB read).

## Where the lock lives

Reading the authenticated RPMB (via `ssdinject`, below) shows:

- **block 0** (magic `AVB-1`): AVB device/lock state + a 32-byte field at `+0x16`
  that exactly equals `ro.boot.vbmeta.digest` (the SHA-256 of vbmeta that BOLT verified, a digest, not a secret MAC).
- **block 4** (magic `brcm`): Broadcom secure config.
- **block 5**: a hash + config. Blocks 1–3, 6–7 are zero.

So block 0 has no in-data secret; it is protected purely by the RPMB hardware
key authentication.

## The walls

### RPMB write needs a key we can't have
The RPMB HMAC key is derived by the Broadcom hardware key ladder from OTP,
inside the secure world; it never leaves. Reading OTP (`regtool`) is not the same
as having the ladder-derived key. Forging an RPMB frame from Linux is infeasible.

### The SSD TA won't sign an arbitrary block
`nxssd` holds a live, authenticated SSD (secure-store) session. Using `ssdinject`
(ptrace + call-injection into `nxssd`, reusing its session):

- **RPMB read works** (Result=0): blocks 0/4/5 dumped.
- **RPMB write is walled.** With the correct write-counter, an auth-write of an
  arbitrary block returns Result = 0x0002 (MAC failure): SAGE refuses to sign a
  write to a block outside the SSD TA's own region. The SSD TA exposes only
  `init` / `get-operation` / `result`, and signs only its own region (`0x01FF`), not BOLT's AVB blocks. (A test write to an unused block left it zero: no brick.)

Note: merely *initialising* the SSD TA increments the RPMB write-counter, so blind
command iteration against security TAs is both risky and self-limiting.

### SAGE / BOLT are encrypted
`sage_framework.bin` (`SSF!`), `sage_bl.bin` (`SBL!`) and the TA images
(`SDL!`/`SBL!` header, encrypted body) are all encrypted: entropy > 7.5 across the body, decrypted only inside the secure world. Static RE of the parser is
impossible, and the SAGE secure side is shipped precompiled/signed/encrypted even
to licensees, so it is not in any public RefSW leak (only the client side is).

### The SAGE command channel is bounded, not arbitrary
The SAGE RPC container (176 bytes: 12 basic u32 params + 8 `{size, ptr}` slots) was
fully mapped from `libsrai.so`, and the kernel transport from `nexus.ko`
(`NEXUS_SageChannel_SendCommand`). The anti-rollback TA (platform 262 / module 1)
is reachable from a root client (open + init succeed). But the address→offset
conversion validates the region: out-of-region pointers are rejected, so a
crafted container cannot aim SAGE at arbitrary memory. No framework-level
arbitrary-memory primitive. (`research/sagepoke.c`, `research/arbprobe.c`.)

### No standard unlock
`ro.oem_unlock_supported`, `sys.oem_unlock_allowed`, `ro.boot.flash.locked` are all
empty; there is no `frp` partition; `misc` is a stock A/B BCB with no lock state.
BOLT (`v1.76-617`) has no user `fastboot flashing unlock` path.

### EL3 / OTP key / BMRC
EL3 SiP/OEM handlers are inert or hang the box; the monitor is encrypted. The OTP
key region aborts on read. BMRC (DRAM access control) lets EL1 read only
`ctrl/base/end`; reading the client-permission registers bus-hangs the core, so the
firewall can't be reprogrammed. The GPU is a non-secure master: GPU-DMA to the
secure reserved region (`SRR @ 0xfe000000`) reads all zeros (TZASC blocks it), so
the root primitive cannot reach the secure world either.

### UART / BOLT console
The console UART (`ttyS0 @ 115200`) is soldered and bidirectional, but BOLT prints
nothing at boot on this board, and UART input does not interrupt autoboot
(tested), so there is no drop-to-BOLT lever here.

## What would remain (all low-probability or out of scope)

1. Black-box fuzzing of the anti-rollback TA or SAGE framework: low yield (the TA
   writes its own fixed RPMB region, not a caller offset) and box-reset / counter-
   bump risk.
2. EL3 monitor SMC fuzzing via `smccall`: different target, hard-reset risk.
3. Hardware fault injection on BOLT's AVB check: the only demonstrated class of
   attack against this kind of Broadcom secure world, and out of scope here (no
   budget, needs glitching gear).

The device is software-owned; the bootloader lock specifically is a hardware-crypto
wall.
