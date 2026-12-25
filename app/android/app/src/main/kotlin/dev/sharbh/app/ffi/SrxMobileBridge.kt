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

/** Sanitized terminal row carried in tail-only `ApplyTerminalGridPatch` / `TerminalGridPatch`. */
data class TerminalGridRow(
    val row: Int,
    val text: String,
)

/** Response returned by `MobileRequest::IngestSseChunk` and `ApplyTerminalGridPatch`. */
data class SseChunkApplied(
    val lastSeq: Long,
    val resyncRequired: Boolean,
)

/** Decoded `MobileEvent` frame emitted by `srx_mobile_poll_event`. */
sealed class MobileEvent {
    data class LifecycleChanged(val phase: LifecyclePhase) : MobileEvent()
    data class ApprovalReady(val requestId: ByteArray) : MobileEvent()
    data object NetworkResetRequired : MobileEvent()
    data object SuspendedCleanly : MobileEvent()
    data class QuotaRevisionChanged(val revision: Long, val alertActive: Boolean) : MobileEvent()
    data class SessionDeltaBatch(val sessionId: ByteArray, val seq: Long, val opsJson: ByteArray) : MobileEvent()
    data class TerminalGridPatch(val sessionId: ByteArray, val rows: List<TerminalGridRow>) : MobileEvent()
    data class Unknown(val tag: ULong, val raw: ByteArray) : MobileEvent()
}

/** Pure JVM-testable `postcard` codec matching frozen tail-only `srx-mobile` discriminants. */
object SrxTailPostcardCodec {
    const val REQ_INGEST_SSE_CHUNK: ULong = 25UL
    const val REQ_APPLY_TERMINAL_GRID_PATCH: ULong = 26UL
    const val RESP_SSE_CHUNK_APPLIED: ULong = 21UL

    const val EV_LIFECYCLE_CHANGED: ULong = 0UL
    const val EV_APPROVAL_READY: ULong = 1UL
    const val EV_NETWORK_RESET_REQUIRED: ULong = 3UL
    const val EV_SUSPENDED_CLEANLY: ULong = 4UL
    const val EV_QUOTA_REVISION_CHANGED: ULong = 5UL
    const val EV_SESSION_DELTA_BATCH: ULong = 6UL
    const val EV_TERMINAL_GRID_PATCH: ULong = 7UL

    fun encodeIngestSseChunk(chunk: ByteArray): ByteArray =
        SrxPostcardEncoder()
            .writeVarint(REQ_INGEST_SSE_CHUNK)
            .writeBytes(chunk)
            .toByteArray()

    fun encodeApplyTerminalGridPatch(
        sessionId: ByteArray,
        rows: List<TerminalGridRow>,
    ): ByteArray {
        val enc = SrxPostcardEncoder()
            .writeVarint(REQ_APPLY_TERMINAL_GRID_PATCH)
            .writeFixed16(sessionId)
            .writeVarint(rows.size.toULong())
        for (row in rows) {
            require(row.row in 0..UShort.MAX_VALUE.toInt()) { "row index out of u16 bounds" }
            enc.writeVarint(row.row.toULong())
            enc.writeString(row.text)
        }
        return enc.toByteArray()
    }

    fun decodeSseChunkApplied(payload: ByteArray): SseChunkApplied {
        val dec = SrxPostcardDecoder(payload)
        val tag = dec.readVarint()
        require(tag == RESP_SSE_CHUNK_APPLIED) { "unexpected SseChunkApplied tag: $tag" }
        val lastSeq = dec.readVarint().toLong()
        val resyncRequired = dec.readBool()
        dec.requireEnd()
        return SseChunkApplied(lastSeq = lastSeq, resyncRequired = resyncRequired)
    }

    fun decodeMobileEvent(payload: ByteArray): MobileEvent {
        val dec = SrxPostcardDecoder(payload)
        val tag = dec.readVarint()
        return when (tag) {
            EV_LIFECYCLE_CHANGED -> {
                val rawPhase = dec.readU8().toInt()
                val phase = LifecyclePhase.entries.firstOrNull { it.raw == rawPhase }
                    ?: error("invalid lifecycle phase: $rawPhase")
                dec.requireEnd()
                MobileEvent.LifecycleChanged(phase)
            }
            EV_APPROVAL_READY -> {
                val requestId = dec.readFixed16()
                dec.requireEnd()
                MobileEvent.ApprovalReady(requestId)
            }
            EV_NETWORK_RESET_REQUIRED -> {
                dec.requireEnd()
                MobileEvent.NetworkResetRequired
            }
            EV_SUSPENDED_CLEANLY -> {
                dec.requireEnd()
                MobileEvent.SuspendedCleanly
            }
            EV_QUOTA_REVISION_CHANGED -> {
                val revision = dec.readVarint().toLong()
                val alertActive = dec.readBool()
                dec.requireEnd()
                MobileEvent.QuotaRevisionChanged(revision = revision, alertActive = alertActive)
            }
            EV_SESSION_DELTA_BATCH -> {
                val sessionId = dec.readFixed16()
                val seq = dec.readVarint().toLong()
                val opsJson = dec.readBytes()
                dec.requireEnd()
                MobileEvent.SessionDeltaBatch(sessionId = sessionId, seq = seq, opsJson = opsJson)
            }
            EV_TERMINAL_GRID_PATCH -> {
                val sessionId = dec.readFixed16()
                val count = dec.readVarint()
                require(count <= 4_096UL) { "terminal row count exceeds bound: $count" }
                val rows = ArrayList<TerminalGridRow>(count.toInt())
                repeat(count.toInt()) {
                    rows.add(TerminalGridRow(row = dec.readU16(), text = dec.readString()))
                }
                dec.requireEnd()
                MobileEvent.TerminalGridPatch(sessionId = sessionId, rows = rows)
            }
            else -> MobileEvent.Unknown(tag = tag, raw = payload)
        }
    }
}

fun SrxMobileBridge.ingestSseChunk(chunk: ByteArray): SseChunkApplied {
    val req = SrxTailPostcardCodec.encodeIngestSseChunk(chunk)
    return SrxTailPostcardCodec.decodeSseChunkApplied(sendFrame(req))
}

fun SrxMobileBridge.applyTerminalGridPatch(
    sessionId: ByteArray,
    rows: List<TerminalGridRow>,
): SseChunkApplied {
    val req = SrxTailPostcardCodec.encodeApplyTerminalGridPatch(sessionId, rows)
    return SrxTailPostcardCodec.decodeSseChunkApplied(sendFrame(req))
}

fun SrxMobileBridge.pollDecodedEvent(): MobileEvent? {
    val raw = pollEvent() ?: return null
    return SrxTailPostcardCodec.decodeMobileEvent(raw)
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
