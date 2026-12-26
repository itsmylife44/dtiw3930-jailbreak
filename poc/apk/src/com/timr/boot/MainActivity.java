package com.timr.boot;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {
    public void onCreate(Bundle b) {
        super.onCreate(b);
        final TextView tv = new TextView(this);
        tv.setText("TimRoot: running exploit...");
        setContentView(tv);
        new Thread(new Runnable() {
            public void run() {
                String r;
                try { r = Native.run(); }
                catch (Throwable t) { r = "error: " + t; }
                Log.i("TimRoot", "manual result:\n" + r);
                final String fr = r;
                runOnUiThread(new Runnable() { public void run() { tv.setText(fr); } });
            }
        }).start();
    }
}
