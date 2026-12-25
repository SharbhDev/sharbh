package dev.sharbh.app

import android.content.Context
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import dev.sharbh.app.ffi.LifecyclePhase
import dev.sharbh.app.ffi.SrxMobileBridge
import dev.sharbh.app.net.GatewayClient
import dev.sharbh.app.net.LiveSessionInfo
import dev.sharbh.app.net.PairedDeviceRecord
import dev.sharbh.app.net.PendingApprovalRecord
import dev.sharbh.app.net.PlanListItem
import dev.sharbh.app.net.RunRecord
import dev.sharbh.app.net.SwarmEventRecord
import dev.sharbh.app.net.WorktreeRecord
import dev.sharbh.app.security.HardwareSecurity
import dev.sharbh.app.ui.SharbhApp
import okhttp3.Call
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

private const val PREFS_NAME = "sharbh_prefs"
private const val PREF_GATEWAY_URL = "gateway_url"
private const val PREF_GATEWAY_TOKEN_ENC = "gateway_token_enc"

class MainActivity : FragmentActivity() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var bridge: SrxMobileBridge? = null
    private lateinit var client: GatewayClient
    private val sseCall = AtomicReference<Call?>(null)
    private val sseStopped = AtomicBoolean(false)
    private val sseGeneration = AtomicInteger(0)

    private var worktrees by mutableStateOf<List<WorktreeRecord>>(emptyList())
    private var runs by mutableStateOf<List<RunRecord>>(emptyList())
    private var sessions by mutableStateOf<List<LiveSessionInfo>>(emptyList())
    private var approvals by mutableStateOf<List<PendingApprovalRecord>>(emptyList())
    private var pairs by mutableStateOf<List<PairedDeviceRecord>>(emptyList())
    private var planItems by mutableStateOf<List<PlanListItem>>(emptyList())
    private var planMermaid by mutableStateOf("")
    private var swarmEvents by mutableStateOf<List<SwarmEventRecord>>(emptyList())
    private var daemonConnected by mutableStateOf(false)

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

        lifecycle.addObserver(
            LifecycleEventObserver { _, event ->
                val phase = when (event) {
                    Lifecycle.Event.ON_RESUME -> LifecyclePhase.FOREGROUND
                    Lifecycle.Event.ON_PAUSE -> LifecyclePhase.BACKGROUND_GRACE
                    Lifecycle.Event.ON_STOP -> LifecyclePhase.SUSPEND_NOW
                    else -> null
                }
                if (phase != null) {
                    runCatching { bridge?.setLifecycle(phase) }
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
                onApproveBiometric = { approvalId, allow ->
                    if (allow) {
                        HardwareSecurity.promptBiometric(this) { ok, _ ->
                            if (ok) {
                                Thread {
                                    val deviceId = pairs.firstOrNull { !it.revoked && it.surface != "tv" }?.id
                                    if (deviceId != null) {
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
                                        }
                                    } else {
                                        runCatching { client.decideApproval(approvalId, true) }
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
                val call = runCatching { client.openSseCall() }.getOrNull() ?: break
                sseCall.getAndSet(call)?.cancel()
                if (sseStopped.get() || sseGeneration.get() != myGen) {
                    call.cancel()
                    sseCall.compareAndSet(call, null)
                    break
                }
                val ok = runCatching {
                    client.readSse(call) { snap ->
                        backoffMs = 1_000L
                        mainHandler.post {
                            if (sseStopped.get() || sseGeneration.get() != myGen) return@post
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
                            daemonConnected = true
                        }
                    }
                }.isSuccess
                sseCall.compareAndSet(call, null)
                if (sseStopped.get() || sseGeneration.get() != myGen) break
                if (!ok) {
                    mainHandler.post {
                        if (!sseStopped.get() && sseGeneration.get() == myGen) {
                            daemonConnected = false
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
        runCatching { client.close() }
        runCatching { bridge?.close() }
        bridge = null
        super.onDestroy()
    }
}
