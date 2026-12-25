package dev.sharbh.app.ffi

import java.io.Closeable
import java.nio.charset.StandardCharsets

/** Host lifecycle phase passed to `srx_mobile_lifecycle`. */
enum class LifecyclePhase(val raw: Int) {
    FOREGROUND(0),
    BACKGROUND_GRACE(1),
    SUSPEND_NOW(2),
    NETWORK_CHANGE(3),
}

/**
 * Kotlin JNI bridge binding all 8 frozen `srx_mobile.h` C-ABI symbols:
 * `srx_abi_version`, `srx_mobile_create`, `srx_mobile_destroy`,
 * `srx_mobile_send_frame`, `srx_mobile_poll_event`, `srx_mobile_lifecycle`,
 * `srx_mobile_last_error`, and `srx_mobile_free_buf` (invoked inside `srx_jni.c`).
 */
class SrxMobileBridge private constructor(
    private var handle: Long,
) : Closeable {
    companion object {
        init {
            System.loadLibrary("srx_jni")
        }

        @JvmStatic
        external fun nativeAbiVersion(): Int

        @JvmStatic
        external fun nativeCreate(): Long

        @JvmStatic
        external fun nativeDestroy(handle: Long): Int

        @JvmStatic
        external fun nativeSendFrame(handle: Long, payload: ByteArray): ByteArray?

        @JvmStatic
        external fun nativePollEvent(handle: Long): ByteArray?

        @JvmStatic
        external fun nativeLifecycle(handle: Long, phase: Int): Int

        @JvmStatic
        external fun nativeLastError(handle: Long): ByteArray?

        fun abiVersion(): Int = nativeAbiVersion()

        fun open(): SrxMobileBridge {
            val created = nativeCreate()
            check(created != 0L) { "srx_mobile_create failed" }
            return SrxMobileBridge(created)
        }
    }

    private val lock = Any()

    val isOpen: Boolean
        get() = synchronized(lock) { handle != 0L }

    fun sendFrame(payload: ByteArray): ByteArray = synchronized(lock) {
        check(handle != 0L) { "srx_mobile handle is closed" }
        nativeSendFrame(handle, payload)
            ?: error(lastErrorLocked() ?: "srx_mobile_send_frame failed")
    }

    fun pollEvent(): ByteArray? = synchronized(lock) {
        check(handle != 0L) { "srx_mobile handle is closed" }
        nativePollEvent(handle)
    }

    fun setLifecycle(phase: LifecyclePhase) = synchronized(lock) {
        check(handle != 0L) { "srx_mobile handle is closed" }
        val rc = nativeLifecycle(handle, phase.raw)
        check(rc == 0) { lastErrorLocked() ?: "srx_mobile_lifecycle failed ($rc)" }
    }

    fun lastError(): String? = synchronized(lock) {
        lastErrorLocked()
    }

    private fun lastErrorLocked(): String? {
        if (handle == 0L) return null
        val raw = nativeLastError(handle) ?: return null
        return String(raw, StandardCharsets.UTF_8)
    }

    override fun close() {
        val current = synchronized(lock) {
            val h = handle
            handle = 0L
            h
        }
        if (current != 0L) {
            nativeDestroy(current)
        }
    }
}
