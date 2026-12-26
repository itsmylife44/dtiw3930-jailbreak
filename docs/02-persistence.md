# Untethered persistence: root at every boot, no PC

The V3D chain ([01-v3d-gpu-dma.md](01-v3d-gpu-dma.md)) is RAM-only, so a reboot
wipes it. The key observation is that the exploit needs no privileges at all,
so it can be packaged as an ordinary app that re-runs itself on every boot.

## Why an ordinary app is enough

- `/dev/dri/card0` is `crw-rw-rw-` and labelled `gmem_device`.
- The stock SELinux CIL grants `untrusted_app` every ioctl on `gmem_device`,
  with no per-ioctl whitelist and no `neverallow` guard.

So a normal third-party APK can run the entire `create_ext` + TFU primitive
in-process and reach uid=0 + Permissive without any root helper, su binary, or PC.

## Flow

```
BOOT_COMPLETED  ->  BootReceiver  ->  BootService (background thread)
                                        -> JNI libtimroot.so : Native.run()
                                           = the V3D GPU-DMA exploit, in-process
```

Because the exploit thread is a JNI thread (not in the kernel task list under a
findable name), it locates its own task by matching `cred->uid == getuid()`, then
patches `uid=0` and `selinux_enforcing=0`. After `BootService` returns, the app's
process is running as root in a Permissive context.

## Build notes

- The device runs 32-bit apps only, so the JNI lib is `armeabi-v7a`.
- The GPU carveout sits above 4 GB, so the native code uses `mmap64()` for the
  map token offset.
- The APK is self-signed with a throwaway debug keystore (`build_apk.sh` generates
  it). No special signing is required; this is not a privileged/platform app.

## Files

```
poc/apk/
  AndroidManifest.xml                 RECEIVE_BOOT_COMPLETED + receiver/service
  build_apk.sh                        SDK/NDK build (set ANDROID_SDK / ANDROID_NDK)
  timroot32.c                         JNI (-DBUILD_JNI) + standalone root helper
  tfuread32.c                         32-bit TFU read helper
  src/com/timr/boot/
    BootReceiver.java                 starts BootService on BOOT_COMPLETED
    BootService.java                  runs Native.run() on a background thread
    Native.java                       JNI binding
    MainActivity.java                 manual trigger (first run / grant boot receiver)
```

`timroot32.c` doubles as a standalone root helper when built as an executable:
`timroot32 sh` → root shell, `timroot32 -c '<cmd>'` → run a command as root. Useful
because `adb` is `uid=2000 shell` on this device and many Nexus tools must run as
root to join the nexus client.

Recovery from any state is a power-cycle: the APK re-arms root on the next boot.
