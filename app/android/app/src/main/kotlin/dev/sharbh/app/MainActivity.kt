package dev.sharbh.app

import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import dev.sharbh.app.ffi.LifecyclePhase
import dev.sharbh.app.ffi.MobileEvent
import dev.sharbh.app.ffi.SrxMobileBridge
import dev.sharbh.app.ffi.ingestSseChunk
import dev.sharbh.app.ffi.pollDecodedEvent
import dev.sharbh.app.net.GatewayClient
import dev.sharbh.app.net.LiveSessionInfo
import dev.sharbh.app.net.MediaTempFileManager
import dev.sharbh.app.net.PairedDeviceRecord
import dev.sharbh.app.net.PendingApprovalRecord
import dev.sharbh.app.net.PlanListItem
import dev.sharbh.app.net.RunRecord
import dev.sharbh.app.net.SwarmEventRecord
import dev.sharbh.app.net.WorktreeRecord
import dev.sharbh.app.security.HardwareSecurity
import dev.sharbh.app.theme.SrxMorphSliderMode
import dev.sharbh.app.theme.SrxMorphTelemetry
import dev.sharbh.app.theme.SrxMorphThermalLevel
import dev.sharbh.app.ui.SharbhApp
import okhttp3.Call
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.roundToInt

private const val PREFS_NAME = "sharbh_prefs"
private const val PREF_GATEWAY_URL = "gateway_url"
private const val PREF_GATEWAY_TOKEN_ENC = "gateway_token_enc"
private const val PREF_MORPH_MODE = "morph_mode"

class MainActivity : FragmentActivity() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var bridge: SrxMobileBridge? = null
    private lateinit var client: GatewayClient
    private lateinit var mediaTempStore: MediaTempFileManager
    private val sseCall = AtomicReference<Call?>(null)
    private val sseStopped = AtomicBoolean(false)
    private val sseGeneration = AtomicInteger(0)
    private var lastSseEventId: String? = null
    private var lifecyclePhase by mutableStateOf(LifecyclePhase.FOREGROUND)
    private var statusBanner by mutableStateOf<String?>(null)

    private var worktrees by mutableStateOf<List<WorktreeRecord>>(emptyList())
    private var runs by mutableStateOf<List<RunRecord>>(emptyList())
    private var sessions by mutableStateOf<List<LiveSessionInfo>>(emptyList())
    private var approvals by mutableStateOf<List<PendingApprovalRecord>>(emptyList())
    private var pairs by mutableStateOf<List<PairedDeviceRecord>>(emptyList())
    private var planItems by mutableStateOf<List<PlanListItem>>(emptyList())
    private var planMermaid by mutableStateOf("")
    private var swarmEvents by mutableStateOf<List<SwarmEventRecord>>(emptyList())
    private var daemonConnected by mutableStateOf(false)
    private var quotaRefreshSeq by mutableIntStateOf(0)
    private var morphTelemetry by mutableStateOf(SrxMorphTelemetry())
    private var morphMode by mutableStateOf<SrxMorphSliderMode>(SrxMorphSliderMode.Auto)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        bridge = runCatching { SrxMobileBridge.open() }.getOrNull()

        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val savedUrl = prefs.getString(PREF_GATEWAY_URL, null)
            ?.takeIf { it.isNotBlank() }
            ?: "http://127.0.0.1:7840"
        val savedToken = prefs.getString(PREF_GATEWAY_TOKEN_ENC, null)
            ?.let { sealed -> runCatching { HardwareSecurity.decryptToken(sealed) }.getOrNull() }
            .orEmpty()
        client = GatewayClient(baseUrl = savedUrl, token = savedToken)
        mediaTempStore = MediaTempFileManager(cacheDir)
        morphTelemetry = readMorphTelemetry()
        morphMode = SrxMorphSliderMode.fromWireKey(prefs.getString(PREF_MORPH_MODE, null))

        lifecycle.addObserver(
            LifecycleEventObserver { _, event ->
                val phase = when (event) {
                    Lifecycle.Event.ON_RESUME -> {
                        morphTelemetry = readMorphTelemetry()
        morphMode = SrxMorphSliderMode.fromWireKey(prefs.getString(PREF_MORPH_MODE, null))
                        LifecyclePhase.FOREGROUND
                    }
                    Lifecycle.Event.ON_PAUSE -> LifecyclePhase.BACKGROUND_GRACE
                    Lifecycle.Event.ON_STOP -> LifecyclePhase.SUSPEND_NOW
                    else -> null
                }
                if (phase != null) {
                    lifecyclePhase = phase
                    runCatching { bridge?.setLifecycle(phase) }
                        .onFailure { statusBanner = it.message ?: "Lifecycle sync failed" }
                    if (phase == LifecyclePhase.SUSPEND_NOW) {
                        sseStopped.set(true)
                        sseGeneration.incrementAndGet()
                        sseCall.getAndSet(null)?.cancel()
                        mediaTempStore.wipeAll()
                    } else if (phase == LifecyclePhase.FOREGROUND && client.token.isNotEmpty() && sseCall.get() == null) {
                        restartLiveStream()
                    }
                }
            },
        )

        restartLiveStream()

        setContent {
            SharbhApp(
                client = client,
                worktrees = worktrees,
                runs = runs,
                sessions = sessions,
                approvals = approvals,
                pairs = pairs,
                planItems = planItems,
                planMermaid = planMermaid,
                swarmEvents = swarmEvents,
                daemonConnected = daemonConnected,
                quotaRefreshSeq = quotaRefreshSeq,
                morphTelemetry = morphTelemetry,
                initialMorphMode = morphMode,
                onPersistMorphMode = { next ->
                    morphMode = next
                    prefs.edit().putString(PREF_MORPH_MODE, next.wireKey).apply()
                },
                lifecyclePhase = lifecyclePhase,
                mediaTempStore = mediaTempStore,
                statusBanner = statusBanner,
                onDismissStatusBanner = { statusBanner = null },
                onDeviceRevoked = {
                    sseStopped.set(true)
                    sseCall.getAndSet(null)?.cancel()
                    mediaTempStore.wipeAll()
                    client.token = ""
                    prefs.edit().remove(PREF_GATEWAY_TOKEN_ENC).apply()
                    daemonConnected = false
                    statusBanner = "Device revoked; local media cache cleared"
                },
                onApproveBiometric = { approvalId, allow ->
                    if (allow) {
                        HardwareSecurity.promptBiometric(this) { ok, _ ->
                            if (ok) {
                                Thread {
                                    val deviceId = pairs.firstOrNull { !it.revoked && it.surface != "tv" }?.id
                                    val signedOk = if (deviceId != null) {
                                        runCatching {
                                            val nonce = UUID.randomUUID().toString()
                                            val payload = HardwareSecurity.canonicalApprovalPayload(
                                                approvalId = approvalId,
                                                allow = true,
                                                deviceId = deviceId,
                                                nonce = nonce,
                                            )
                                            val sigHex = HardwareSecurity.signChallenge(payload)
                                                .joinToString("") { "%02x".format(it) }
                                            val pubHex = HardwareSecurity.publicKeyHex()
                                            client.decideApprovalSigned(
                                                approvalId = approvalId,
                                                allow = true,
                                                deviceId = deviceId,
                                                nonce = nonce,
                                                keyAlg = "p256",
                                                pubkeyHex = pubHex,
                                                signatureHex = sigHex,
                                                biometricVerified = true,
                                            )
                                        }.isSuccess
                                    } else {
                                        false
                                    }
                                    // Fail closed: do not fall back to unsigned approval.
                                    if (!signedOk) {
                                        refreshSnapshot()
                                        return@Thread
                                    }
                                    refreshSnapshot()
                                }.start()
                            }
                        }
                    } else {
                        Thread {
                            runCatching { client.decideApproval(approvalId, false) }
                            refreshSnapshot()
                        }.start()
                    }
                },
                onConnectionSaved = { newUrl, newToken ->
                    val normalizedUrl = newUrl.ifBlank { "http://127.0.0.1:7840" }
                    client.baseUrl = normalizedUrl
                    client.token = newToken
                    val editor = prefs.edit().putString(PREF_GATEWAY_URL, normalizedUrl)
                    if (newToken.isEmpty()) {
                        editor.remove(PREF_GATEWAY_TOKEN_ENC)
                    } else {
                        runCatching { HardwareSecurity.encryptToken(newToken) }
                            .onSuccess { sealed -> editor.putString(PREF_GATEWAY_TOKEN_ENC, sealed) }
                    }
                    editor.apply()
                    restartLiveStream()
                },
                onRefresh = { refreshSnapshot() },
            )
        }
    }

    private fun readMorphTelemetry(): SrxMorphTelemetry = runCatching {
        val rawHz = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                display?.mode?.refreshRate ?: 60f
            } else {
                @Suppress("DEPRECATION")
                windowManager.defaultDisplay?.refreshRate ?: 60f
            }
        }.getOrDefault(60f)
        val refreshHz = if (rawHz > 0f) rawHz.roundToInt() else 60
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val lowPower = pm?.isPowerSaveMode ?: false
        val thermal = if (pm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            SrxMorphThermalLevel.fromAndroidThermalStatus(pm.currentThermalStatus)
        } else {
            SrxMorphThermalLevel.NOMINAL
        }
        val animScale = runCatching {
            Settings.Global.getFloat(
                contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            )
        }.getOrDefault(1f)
        SrxMorphTelemetry(
            refreshHz = refreshHz,
            lowPowerMode = lowPower,
            thermal = thermal,
            reduceMotion = animScale == 0f,
            tvKiosk = client.tvKiosk,
        )
    }.getOrDefault(SrxMorphTelemetry(tvKiosk = client.tvKiosk))

    private fun refreshSnapshot() {
        Thread {
            val healthOk = runCatching { client.health().optBoolean("daemon_connected", false) }
                .getOrDefault(false)
            val wtRes = runCatching { client.listWorktrees() }
            val runRes = runCatching { client.listRuns() }
            val sesRes = runCatching { client.listSessions() }
            val apRes = runCatching { client.listApprovals() }
            val prRes = runCatching { client.listPairs() }
            mainHandler.post {
                daemonConnected = healthOk
                wtRes.onSuccess { worktrees = it }
                runRes.onSuccess { runs = it }
                sesRes.onSuccess { sessions = it }
                apRes.onSuccess { approvals = it }
                prRes.onSuccess { pairs = it }
            }
        }.start()
    }

    private fun restartLiveStream() {
        val myGen = sseGeneration.incrementAndGet()
        sseStopped.set(false)
        sseCall.getAndSet(null)?.cancel()
        refreshSnapshot()
        if (client.token.isEmpty()) return
        Thread {
            var backoffMs = 1_000L
            while (!sseStopped.get() && sseGeneration.get() == myGen) {
                val call = runCatching {
                    client.openSseCall(lastEventId = lastSseEventId, protocolV2 = true)
                }.getOrNull() ?: break
                sseCall.getAndSet(call)?.cancel()
                if (sseStopped.get() || sseGeneration.get() != myGen) {
                    call.cancel()
                    sseCall.compareAndSet(call, null)
                    break
                }
                val sseResult = runCatching {
                    client.readSseV2(call) { block ->
                        backoffMs = 1_000L
                        val evId = block.eventId
                        if (!evId.isNullOrEmpty()) {
                            lastSseEventId = evId
                        }
                        if (GatewayClient.shouldRefreshUsageRollupForSseEvent(block.eventName, client.tvKiosk)) {
                            mainHandler.post { quotaRefreshSeq += 1 }
                        }
                        val applied = runCatching { bridge?.ingestSseChunk(block.rawBytes) }.getOrNull()
                        if (applied != null) {
                            if (applied.lastSeq > 0L) {
                                lastSseEventId = applied.lastSeq.toString()
                            }
                            var needsRefresh = applied.resyncRequired
                            if (applied.resyncRequired) {
                                mainHandler.post { statusBanner = "Stream resynced after lag" }
                            }
                            repeat(64) {
                                val ev = runCatching { bridge?.pollDecodedEvent() }.getOrNull() ?: return@repeat
                                when (ev) {
                                    is MobileEvent.ApprovalReady,
                                    is MobileEvent.SessionDeltaBatch,
                                    -> needsRefresh = true
                                    is MobileEvent.QuotaRevisionChanged -> {
                                        needsRefresh = true
                                        mainHandler.post { quotaRefreshSeq += 1 }
                                    }
                                    is MobileEvent.HostDiscoveryEpochChanged -> {
                                        if (!client.tvKiosk) {
                                            mainHandler.post { quotaRefreshSeq += 1 }
                                        }
                                    }
                                    is MobileEvent.NetworkResetRequired -> {
                                        mainHandler.post { statusBanner = "Network changed; reconnecting stream" }
                                    }
                                    else -> Unit
                                }
                            }
                            if (needsRefresh) {
                                refreshSnapshot()
                            }
                        }
                        val snap = block.snapshot
                        mainHandler.post {
                            if (sseStopped.get() || sseGeneration.get() != myGen) return@post
                            if (snap != null) {
                                worktrees = snap.worktrees
                                runs = snap.runs
                                sessions = snap.sessions
                                approvals = snap.approvals
                                if (snap.planItems.isNotEmpty() || planItems.isNotEmpty()) {
                                    planItems = snap.planItems
                                }
                                if (snap.planMermaid.isNotEmpty()) {
                                    planMermaid = snap.planMermaid
                                }
                                if (snap.swarmEvents.isNotEmpty()) {
                                    swarmEvents = snap.swarmEvents
                                }
                            }
                            daemonConnected = true
                        }
                    }
                }
                sseCall.compareAndSet(call, null)
                if (sseStopped.get() || sseGeneration.get() != myGen) break
                val err = sseResult.exceptionOrNull()
                if (err != null) {
                    val revoked = err.message?.contains("401") == true ||
                        err.message?.contains("DeviceRevoked") == true
                    if (revoked) {
                        mediaTempStore.wipeAll()
                        sseStopped.set(true)
                        mainHandler.post {
                            daemonConnected = false
                            statusBanner = "Device revoked; local media cache cleared"
                        }
                        break
                    }
                    mainHandler.post {
                        if (!sseStopped.get() && sseGeneration.get() == myGen) {
                            daemonConnected = false
                            statusBanner = err.message ?: "SSE disconnected"
                        }
                    }
                }
                if (runCatching { Thread.sleep(backoffMs) }.isFailure) break
                backoffMs = (backoffMs * 2L).coerceAtMost(30_000L)
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    override fun onDestroy() {
        sseStopped.set(true)
        sseGeneration.incrementAndGet()
        sseCall.getAndSet(null)?.cancel()
        if (::mediaTempStore.isInitialized) {
            mediaTempStore.wipeAll()
        }
        runCatching { client.close() }
        runCatching { bridge?.close() }
        bridge = null
        super.onDestroy()
    }
}
