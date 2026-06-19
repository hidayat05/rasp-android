package com.example.rasp

object NativeBridge {
    private var threatCallback: ((Int) -> Unit)? = null

    init {
        System.loadLibrary("rasp_core")
    }

    fun setThreatCallback(cb: (Int) -> Unit) {
        threatCallback = cb
    }

    external fun nativeDispatch(data: ByteArray): ByteArray

    @JvmStatic
    fun onThreatDetected(score: Int) {
        threatCallback?.invoke(score)
    }
}
