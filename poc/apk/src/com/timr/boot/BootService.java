package com.timr.boot;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;

/**
 * Started from BootReceiver on BOOT_COMPLETED.
 * Runs the V3D GPU-DMA exploit in-process (JNI) to patch the current
 * task's creds to uid=0 and flip selinux_enforcing -> 0 (Permissive).
 * No root, no PC, no privileged helper required: the exploit works from
 * an ordinary untrusted_app because /dev/dri/card0 is world-RW and the
 * SELinux policy allows untrusted_app every ioctl on it.
 */
public class BootService extends Service {
    public IBinder onBind(Intent i) { return null; }

    public int onStartCommand(Intent intent, int flags, int startId) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    String r = Native.run();
                    Log.i("TimRoot", "boot result:\n" + r);
                } catch (Throwable t) {
                    Log.e("TimRoot", "boot error", t);
                }
                stopSelf();
            }
        }).start();
        return START_NOT_STICKY;
    }
}
