# Extra primitives: EL1→EL3 SMC, and SoC MMIO / OTP read

These build on the root + kernel-R/W primitive and were used to map the secure
surface. Neither unlocks the device by itself.

## `smccall`: clean EL1→EL3 SMC from userspace

Loading any kernel module watchdog-resets this box (a Broadcom security hook in
the module-load path), so the SMC primitive avoids modules entirely.

Method: use the V3D kernel-write primitive to overwrite **one free
`sys_call_table` slot** with the kernel's own PSCI SMC wrapper
(`__invoke_psci_fn_smc`, which takes `x0=fid, x1..x3=args` and `bl __arm_smccc_smc`),
then invoke it from userspace as `syscall(N, fid, a0, a1, a2)`, with no module, shellcode, or crash. (Free slots are the `sys_ni_syscall` entries, e.g. 189.)

A D-cache thrash before the call makes the dispatcher read the patched slot.

Enumerated EL3 surface (metadata only, box survived): SMCCC v1.1, PSCI v1.1, and
three Broadcom services: a SiP service (0xC2, power-management PSCI shims), an OEM
service (0xC3, 24 functions) whose real traffic is a mailbox to SAGE at
`0xC3000400`/`0xC3000401`, and a Std service (0x84). Probing SiP/OEM ranges beyond
metadata either no-ops or hangs/resets the box (the EL3 monitor is hardened and
encrypted). A `PSCI_FEATURES` call with an invalid argument also resets the box.

Limit of the gadget: returns only `x0`, args limited to `x1..x3`.

File: `poc/smc/smccall.c`. Modes: `dump` / `patch N` / `restore N` / `call N fid [a0 a1 a2]`.

## `regtool`: SoC MMIO R/W + OTP read from userspace

`/dev/mem` is absent and a register-probe module reboots the box, so MMIO goes
through the Nexus client API: `NEXUS_Platform_ReadRegister` /
`NEXUS_Platform_WriteRegister` (exported by `libnexus.so`). The bound check inside
`BREG_Read32` is only a debug assert, so the whole SoC register window is reachable.

```
regtool rd <addr>            read one 32-bit register
regtool wr <addr> <val>      write one register
regtool dump <addr> <n>      dump n registers
regtool otp <row> <n>        read OTP rows via the OTP controller @ 0x457100
regtool msp <idx> <n>        NEXUS_OtpMsp_Read
regtool otpkey <idx>         NEXUS_OtpKey_GetInfo
regtool bmrc <n>             read BMRC access-control checkers (valid fields only)
```

OTP controller @ `0x457100`: `+0x04` ctrl (bit0=start), `+0x10` row, `+0x14` data,
`+0x1C` status (bit1=done). Config rows read fine; the **key region is
hardware-protected** (reads abort). `otpkey` (`NEXUS_OtpKey_GetInfo`) returns only
descriptors (which slots are provisioned), never key bytes; the key ladder
output never leaves the secure world.

> **Cautions learned the hard way.** Reading the HSI/SAGE doorbell registers
> (`0x311004`/`0x312004`) from userspace hangs the GISB bus until reboot: that
> block is clock-gated and only valid when the kernel BHSI driver enables the
> domain. Some BMRC checker fields are reserved and reading them wedges the core.
> `regtool bmrc` reads only the known-valid fields.

File: `poc/mmio/regtool.c` (32-bit; dlopens the device's `libnexus.so`).
