package com.timr.boot;

public class Native {
    static { System.loadLibrary("timroot"); }
    public static native String run();
}
