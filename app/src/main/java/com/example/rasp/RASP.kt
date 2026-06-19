package com.example.rasp

object RASP {
    /** Initializes the watchdog (spawned automatically via JNI_OnLoad). */
    external fun init()

    /** Returns non-zero bitmask if root detection fires. */
    external fun checkRoot(): Int

    /** Returns non-zero bitmask if debugger detection fires. */
    external fun checkDebugger(): Int
}
