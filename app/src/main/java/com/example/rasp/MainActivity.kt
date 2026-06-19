package com.example.rasp

import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var resultsText: TextView

    private val threatLog = StringBuilder()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusText = findViewById(R.id.status_text)
        resultsText = findViewById(R.id.results_text)

        statusText.text = "RASP watchdog started via JNI_OnLoad"

        NativeBridge.setThreatCallback { score ->
            runOnUiThread {
                val label = buildString {
                    if (score and 1 != 0) append("ROOT ")
                    if (score and 2 != 0) append("EMULATOR ")
                    if (score and 4 != 0) append("DEBUGGER ")
                    if (score and 8 != 0) append("HOOKING ")
                    if (score and 16 != 0) append("EBPF ")
                    if (score and 32 != 0) append("PIF ")
                    if (isEmpty()) append("UNKNOWN($score) ")
                }
                threatLog.append("[${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())}] Threat: $label\n")
                resultsText.text = threatLog.toString()
            }
        }

        runOnUiThread {
            resultsText.text = "Watchdog is running in background.\nThreat alerts will appear here.\n\n--- Manual Dispatch Test ---\n"
        }

        testDispatch()
    }

    private fun testDispatch() {
        val results = StringBuilder()

        val tests = listOf(
            0x1A3B to "Root Check",
            0x4C7D to "Emulator Check",
            0x9E2F to "Hook/Timing Check",
            0xB1A4 to "eBPF Check",
            0xD5C8 to "PIF Spoof Check",
        )

        for ((cmd, label) in tests) {
            val payload = ByteArray(4).apply {
                this[0] = (cmd and 0xFF).toByte()
                this[1] = ((cmd shr 8) and 0xFF).toByte()
                this[2] = ((cmd shr 16) and 0xFF).toByte()
                this[3] = ((cmd shr 24) and 0xFF).toByte()
            }
            val response = NativeBridge.nativeDispatch(payload)
            val threatScore = if (response.size >= 8) {
                response.take(8).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }
            } else {
                -1L
            }
            results.append("$label -> score=0x${threatScore.toString(16)}\n")
        }

        results.append("\n--- Direct FFI checks ---\n")
        results.append("checkRoot:    0x${RASP.checkRoot().toString(16)}\n")
        results.append("checkDebugger: 0x${RASP.checkDebugger().toString(16)}\n")

        resultsText.append(results.toString())
    }
}
