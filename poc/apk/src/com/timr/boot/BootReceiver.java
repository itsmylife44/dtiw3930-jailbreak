package com.timr.boot;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class BootReceiver extends BroadcastReceiver {
    public void onReceive(Context c, Intent i) {
        try {
            c.startService(new Intent(c, BootService.class));
        } catch (Throwable t) {
            // last resort: run inline
            try { Native.run(); } catch (Throwable ignored) {}
        }
    }
}
