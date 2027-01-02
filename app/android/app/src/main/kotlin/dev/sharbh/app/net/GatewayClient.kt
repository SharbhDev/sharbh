package dev.sharbh.app.net

import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID

/** Manages owner-only (`0600`) app-sandbox temp files for bounded media previews. */
class MediaTempFileManager(private val baseDir: File) {
    private val trackedFiles = mutableSetOf<File>()
    private val subdir: File
        get() = File(baseDir, "srx-media-tmp")

    @Synchronized
    fun writeTempFile(relPath: String, bytes: ByteArray): File {
        val dir = subdir
        if (!dir.exists()) {
            dir.mkdirs()
        }
        runCatching {
            Files.setPosixFilePermissions(
                dir.toPath(),
                PosixFilePermissions.fromString("rwx------"),
            )
        }
        val ext = relPath.substringAfterLast('.', "").takeIf {
            it.isNotEmpty() && !it.contains('/') && !it.contains('\\') && it.length <= 12
        }
        val name = if (ext != null) "${UUID.randomUUID()}.$ext" else UUID.randomUUID().toString()
        val file = File(dir, name)
        file.writeBytes(bytes)
        file.setReadable(false, false)
        file.setWritable(false, false)
        file.setExecutable(false, false)
        file.setReadable(true, true)
        file.setWritable(true, true)
        runCatching {
            Files.setPosixFilePermissions(
                file.toPath(),
                PosixFilePermissions.fromString("rw-------"),
            )
        }
        trackedFiles.add(file)
        return file
    }

    @Synchronized
    fun wipeAll() {
        for (file in trackedFiles) {
            runCatching { if (file.exists()) file.delete() }
        }
        trackedFiles.clear()
        val dir = subdir
        if (dir.exists()) {
            dir.listFiles()?.forEach { child ->
                runCatching { child.delete() }
            }
        }
    }
}

/** Authenticated REST, SSE, and WebSocket client for `srx-relay gateway`. */
class GatewayClient(
    var baseUrl: String,
    var token: String,
    var tvKiosk: Boolean = false,
    private val httpClient: OkHttpClient = OkHttpClient(),
) {
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()
    private val cleanBase: String
        get() = baseUrl.trimEnd('/')

    private fun ensureWritable() {
        check(!tvKiosk) { "TV kiosk mode is read-only" }
    }

    private fun buildUrl(path: String, query: Map<String, String> = emptyMap()): String {
        val builder = "$cleanBase$path".toHttpUrl().newBuilder()
        query.forEach { (k, v) -> builder.addQueryParameter(k, v) }
        return builder.build().toString()
    }

    private fun getRaw(path: String, query: Map<String, String> = emptyMap(), auth: Boolean = true): String {
        val req = Request.Builder().url(buildUrl(path, query))
        if (auth && token.isNotEmpty()) {
            req.addHeader("Authorization", "Bearer $token")
        }
        httpClient.newCall(req.build()).execute().use { resp ->
            val body = resp.body?.string().orEmpty()
            check(resp.isSuccessful) { "GET $path failed (${resp.code}): $body" }
            return body
        }
    }

    private fun postRaw(path: String, body: JSONObject, allowInKiosk: Boolean = false): String {
        if (!allowInKiosk) ensureWritable()
        val req = Request.Builder()
            .url(buildUrl(path))
            .post(body.toString().toRequestBody(jsonMedia))
            .addHeader("Content-Type", "application/json")
        if (token.isNotEmpty()) {
            req.addHeader("Authorization", "Bearer $token")
        }
        httpClient.newCall(req.build()).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            check(resp.isSuccessful) { "POST $path failed (${resp.code}): $raw" }
            return raw
        }
    }

    fun health(): JSONObject = JSONObject(getRaw("/api/v1/health", auth = false))
    fun status(): JSONObject = JSONObject(getRaw("/api/v1/status"))

    fun listWorktrees(): List<WorktreeRecord> = parseArray(getRaw("/api/v1/worktrees"), WorktreeRecord::fromJson)

    fun createWorktree(
        slug: String,
        branch: String? = null,
        baseRef: String? = null,
        cowSeed: Boolean = false,
    ): WorktreeRecord {
        val payload = JSONObject().put("slug", slug).put("cow_seed", cowSeed)
        if (branch != null) payload.put("branch", branch)
        if (baseRef != null) payload.put("base_ref", baseRef)
        return WorktreeRecord.fromJson(JSONObject(postRaw("/api/v1/worktrees", payload)))
    }

    fun updateWorktreeCard(id: String, cardState: String): WorktreeRecord =
        WorktreeRecord.fromJson(
            JSONObject(postRaw("/api/v1/worktrees/card", JSONObject().put("id", id).put("card_state", cardState))),
        )

    fun removeWorktree(id: String, force: Boolean = false) {
        postRaw("/api/v1/worktrees/remove", JSONObject().put("id", id).put("force", force))
    }

    fun worktreeDiff(id: String, cached: Boolean = false): WorktreeDiffResp =
        WorktreeDiffResp.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/worktrees/diff",
                    JSONObject().put("id", id).put("cached", cached),
                    allowInKiosk = true,
                ),
            ),
        )

    fun planGraph(): PlanGraphResp = PlanGraphResp.fromJson(JSONObject(getRaw("/api/v1/plan/graph")))
    fun listPlanItems(): PlanListResp = PlanListResp.fromJson(JSONObject(getRaw("/api/v1/plan/items")))
    fun getPlanItem(key: String): PlanDetailResp =
        PlanDetailResp.fromJson(JSONObject(getRaw("/api/v1/plan/item", query = mapOf("key" to key))))

    fun createPlanTask(
        key: String,
        title: String,
        priority: String? = null,
        dependsOn: List<String> = emptyList(),
    ): PlanMutationResp {
        val payload = JSONObject().put("op", "create_task").put("key", key).put("title", title)
        if (priority != null) payload.put("priority", priority)
        if (dependsOn.isNotEmpty()) payload.put("depends_on", JSONArray(dependsOn))
        return PlanMutationResp.fromJson(JSONObject(postRaw("/api/v1/plan/mutate", payload)))
    }

    fun updatePlanTask(
        key: String,
        title: String? = null,
        priority: String? = null,
        bodyMarkdown: String? = null,
        expectedBlake3Hex: String? = null,
    ): PlanMutationResp {
        val payload = JSONObject().put("op", "update_task").put("key", key)
        if (title != null) payload.put("title", title)
        if (priority != null) payload.put("priority", priority)
        if (bodyMarkdown != null) payload.put("body_markdown", bodyMarkdown)
        if (expectedBlake3Hex != null) payload.put("expected_blake3_hex", expectedBlake3Hex)
        return PlanMutationResp.fromJson(JSONObject(postRaw("/api/v1/plan/mutate", payload)))
    }

    fun deletePlanTask(key: String, expectedBlake3Hex: String? = null): PlanMutationResp {
        val payload = JSONObject().put("op", "delete_task").put("key", key)
        if (expectedBlake3Hex != null) payload.put("expected_blake3_hex", expectedBlake3Hex)
        return PlanMutationResp.fromJson(JSONObject(postRaw("/api/v1/plan/mutate", payload)))
    }

    fun mcpStatus(): McpStatusResp = McpStatusResp.fromJson(JSONObject(getRaw("/api/v1/mcp/status")))

    fun probeMcp(serverId: String? = null): McpProbeResp {
        val payload = JSONObject()
        if (serverId != null) payload.put("server_id", serverId)
        return McpProbeResp.fromJson(JSONObject(postRaw("/api/v1/mcp/probe", payload)))
    }

    fun listMcpGrants(sessionId: String? = null, serverId: String? = null): McpGrantsListResp {
        val query = mutableMapOf<String, String>()
        if (sessionId != null) query["session_id"] = sessionId
        if (serverId != null) query["server_id"] = serverId
        return McpGrantsListResp.fromJson(JSONObject(getRaw("/api/v1/mcp/grants", query)))
    }

    fun grantMcpTool(
        sessionId: String,
        serverId: String,
        toolName: String,
        maxRisk: Int = 0,
        ttlSecs: Int = 3600,
    ): McpGrantDto {
        val payload = JSONObject()
            .put("session_id", sessionId)
            .put("server_id", serverId)
            .put("tool_name", toolName)
            .put("max_risk", maxRisk)
            .put("ttl_secs", ttlSecs)
        return McpGrantDto.fromJson(JSONObject(postRaw("/api/v1/mcp/grant", payload)))
    }

    fun revokeMcpTool(
        sessionId: String,
        serverId: String? = null,
        toolName: String? = null,
    ): McpRevokeResp {
        val payload = JSONObject().put("session_id", sessionId)
        if (serverId != null) payload.put("server_id", serverId)
        if (toolName != null) payload.put("tool_name", toolName)
        return McpRevokeResp.fromJson(JSONObject(postRaw("/api/v1/mcp/revoke", payload)))
    }

    fun callMcpTool(
        sessionId: String,
        serverId: String,
        toolName: String,
        argumentsJson: String = "{}",
        agentMode: String = "build",
    ): McpCallResp {
        val payload = JSONObject()
            .put("session_id", sessionId)
            .put("server_id", serverId)
            .put("tool_name", toolName)
            .put("arguments_json", argumentsJson)
            .put("agent_mode", agentMode)
        return McpCallResp.fromJson(JSONObject(postRaw("/api/v1/mcp/call", payload)))
    }

    fun setPlanTaskStatus(key: String, status: String, expectedBlake3Hex: String? = null): PlanMutationResp {
        val payload = JSONObject().put("op", "set_status").put("key", key).put("status", status)
        if (expectedBlake3Hex != null) payload.put("expected_blake3_hex", expectedBlake3Hex)
        return PlanMutationResp.fromJson(JSONObject(postRaw("/api/v1/plan/mutate", payload)))
    }

    fun addPlanDependency(key: String, blockerKey: String, expectedBlake3Hex: String? = null): PlanMutationResp {
        val payload = JSONObject().put("op", "add_dep").put("key", key).put("blocker_key", blockerKey)
        if (expectedBlake3Hex != null) payload.put("expected_blake3_hex", expectedBlake3Hex)
        return PlanMutationResp.fromJson(JSONObject(postRaw("/api/v1/plan/mutate", payload)))
    }

    fun removePlanDependency(key: String, blockerKey: String, expectedBlake3Hex: String? = null): PlanMutationResp {
        val payload = JSONObject().put("op", "remove_dep").put("key", key).put("blocker_key", blockerKey)
        if (expectedBlake3Hex != null) payload.put("expected_blake3_hex", expectedBlake3Hex)
        return PlanMutationResp.fromJson(JSONObject(postRaw("/api/v1/plan/mutate", payload)))
    }

    fun listRuns(): List<RunRecord> = parseArray(getRaw("/api/v1/runs"), RunRecord::fromJson)

    fun createRun(name: String, worktreeId: String? = null, maxDepth: Int = 4): RunRecord {
        val payload = JSONObject().put("name", name).put("max_depth", maxDepth)
        if (worktreeId != null) payload.put("worktree_id", worktreeId)
        return RunRecord.fromJson(JSONObject(postRaw("/api/v1/runs", payload)))
    }

    fun updateRun(runId: String, status: String): RunRecord =
        RunRecord.fromJson(
            JSONObject(postRaw("/api/v1/runs/update", JSONObject().put("run_id", runId).put("status", status))),
        )

    fun listTasks(runId: String): List<TaskRecord> =
        parseArray(getRaw("/api/v1/tasks", mapOf("run_id" to runId)), TaskRecord::fromJson)

    fun listWorkers(runId: String): List<DispatchRecord> =
        parseArray(getRaw("/api/v1/workers", mapOf("run_id" to runId)), DispatchRecord::fromJson)

    fun createTask(runId: String, title: String, spec: String = ""): TaskRecord =
        TaskRecord.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/tasks",
                    JSONObject()
                        .put("run_id", runId)
                        .put("title", title)
                        .put("spec", spec)
                        .put("depends_on", JSONArray()),
                ),
            ),
        )

    fun updateTask(taskId: String, status: String, note: String? = null): TaskRecord {
        val payload = JSONObject().put("task_id", taskId).put("status", status)
        if (note != null) payload.put("note", note)
        return TaskRecord.fromJson(JSONObject(postRaw("/api/v1/tasks/update", payload)))
    }

    fun startWorker(
        runId: String,
        taskId: String,
        agent: String,
        targetServer: String? = null,
        injectPrompt: String? = null,
    ): JSONObject {
        val payload = JSONObject()
            .put("run_id", runId)
            .put("task_id", taskId)
            .put("agent", agent)
            .put("command", JSONArray())
            .put("parent_depth", 0)
        if (targetServer != null) payload.put("target_server", targetServer)
        if (injectPrompt != null) payload.put("inject_prompt", injectPrompt)
        return JSONObject(postRaw("/api/v1/workers/start", payload))
    }

    fun finishWorker(taskId: String, dispatchId: String, outcome: String, summary: String): JSONObject = JSONObject(
        postRaw(
            "/api/v1/workers/done",
            JSONObject()
                .put("task_id", taskId)
                .put("dispatch_id", dispatchId)
                .put("outcome", outcome)
                .put("summary", summary),
        ),
    )

    fun sendInbox(runId: String, sender: String, recipient: String, body: String) {
        postRaw(
            "/api/v1/inbox/send",
            JSONObject()
                .put("run_id", runId)
                .put("sender", sender)
                .put("recipient", recipient)
                .put("body", body),
        )
    }

    fun checkInbox(runId: String, recipient: String, markRead: Boolean = false): JSONArray = JSONArray(
        postRaw(
            "/api/v1/inbox/check",
            JSONObject()
                .put("run_id", runId)
                .put("recipient", recipient)
                .put("mark_read", markRead),
            allowInKiosk = !markRead,
        ),
    )

    fun listGates(runId: String): List<GateRecord> =
        parseArray(getRaw("/api/v1/gates", mapOf("run_id" to runId)), GateRecord::fromJson)

    fun createGate(runId: String, question: String, options: List<String>): GateRecord = GateRecord.fromJson(
        JSONObject(
            postRaw(
                "/api/v1/gates",
                JSONObject().put("run_id", runId).put("question", question).put("options", JSONArray(options)),
            ),
        ),
    )

    fun resolveGate(gateId: String, decision: String, actor: String = "android-operator"): JSONObject = JSONObject(
        postRaw(
            "/api/v1/gates/resolve",
            JSONObject().put("gate_id", gateId).put("actor", actor).put("decision", decision),
        ),
    )

    fun listSessions(): List<LiveSessionInfo> = parseArray(getRaw("/api/v1/sessions"), LiveSessionInfo::fromJson)

    fun spawnSession(worktreeId: String? = null, program: String? = null): LiveSessionInfo {
        val payload = JSONObject().put("args", JSONArray()).put("cols", 100).put("rows", 30)
        if (worktreeId != null) payload.put("worktree_id", worktreeId)
        if (program != null) payload.put("program", program)
        return LiveSessionInfo.fromJson(JSONObject(postRaw("/api/v1/sessions", payload)))
    }

    fun writeSession(sessionId: String, dataUtf8: String) {
        postRaw("/api/v1/sessions/write", JSONObject().put("session_id", sessionId).put("data_utf8", dataUtf8))
    }

    fun readSession(sessionId: String, afterSeq: Int = 0): JSONObject = JSONObject(
        postRaw(
            "/api/v1/sessions/read",
            JSONObject().put("session_id", sessionId).put("after_seq", afterSeq),
            allowInKiosk = true,
        ),
    )

    fun resizeSession(sessionId: String, cols: Int, rows: Int) {
        postRaw("/api/v1/sessions/resize", JSONObject().put("session_id", sessionId).put("cols", cols).put("rows", rows))
    }

    fun killSession(sessionId: String) {
        postRaw("/api/v1/sessions/kill", JSONObject().put("session_id", sessionId))
    }

    fun listApprovals(): List<PendingApprovalRecord> =
        parseArray(getRaw("/api/v1/approvals"), PendingApprovalRecord::fromJson)

    fun decideApproval(
        approvalId: String,
        allow: Boolean,
        actor: String = "android-operator",
    ): PendingApprovalRecord = PendingApprovalRecord.fromJson(
        JSONObject(
            postRaw(
                "/api/v1/approvals/decide",
                JSONObject().put("approval_id", approvalId).put("allow", allow).put("actor", actor),
            ),
        ),
    )

    fun listPairs(): List<PairedDeviceRecord> = parseArray(getRaw("/api/v1/pairs"), PairedDeviceRecord::fromJson)

    fun createPair(surface: String, ttlSecs: Int = 120): PairedDeviceRecord = PairedDeviceRecord.fromJson(
        JSONObject(postRaw("/api/v1/pairs", JSONObject().put("surface", surface).put("ttl_secs", ttlSecs))),
    )

    fun revokePair(deviceId: String) {
        postRaw("/api/v1/pairs/revoke", JSONObject().put("device_id", deviceId))
    }

    fun voiceSession(
        sessionId: String? = null,
        action: String,
        transcriptUtf8: String? = null,
        confidenceBps: Int = 9_500,
    ): VoiceSessionResp {
        val payload = JSONObject().put("action", action).put("confidence_bps", confidenceBps)
        if (sessionId != null) payload.put("session_id", sessionId)
        if (transcriptUtf8 != null) payload.put("transcript_utf8", transcriptUtf8)
        return VoiceSessionResp.fromJson(JSONObject(postRaw("/api/v1/voice/session", payload)))
    }

    fun openSseCall(lastEventId: String? = null, protocolV2: Boolean = true): okhttp3.Call {
        val query = if (protocolV2) mapOf("protocol" to "v2") else emptyMap()
        val builder = Request.Builder()
            .url(buildUrl("/api/v1/events/sse", query))
            .addHeader("Accept", "text/event-stream")
        if (token.isNotEmpty()) {
            builder.addHeader("Authorization", "Bearer $token")
        }
        if (!lastEventId.isNullOrEmpty()) {
            builder.addHeader("Last-Event-ID", lastEventId)
        }
        return httpClient.newCall(builder.build())
    }

    fun readSseV2(call: okhttp3.Call, onBlock: (SseV2Block) -> Unit): Response {
        val resp = call.execute()
        check(resp.isSuccessful) { "SSE v2 connect failed (${resp.code})" }
        val source = resp.body?.source() ?: return resp
        val block = StringBuilder()
        while (!call.isCanceled() && !source.exhausted()) {
            val line = source.readUtf8Line() ?: break
            if (line.isEmpty()) {
                if (block.isNotEmpty()) {
                    val rawText = block.toString()
                    block.setLength(0)
                    onBlock(
                        SseV2Block(
                            rawBytes = (rawText + "\n").toByteArray(Charsets.UTF_8),
                            eventId = extractSseEventId(rawText),
                            eventName = extractSseEventName(rawText),
                            snapshot = parseSseSnapshotBlock(rawText),
                        ),
                    )
                }
            } else {
                block.append(line).append('\n')
            }
        }
        return resp
    }

    fun readSse(call: okhttp3.Call, onSnapshot: (GatewaySnapshot) -> Unit): Response =
        readSseV2(call) { block -> block.snapshot?.let(onSnapshot) }

    fun connectSse(onSnapshot: (GatewaySnapshot) -> Unit): Response = readSse(openSseCall(), onSnapshot)

    fun close() {
        httpClient.dispatcher.cancelAll()
        httpClient.dispatcher.executorService.shutdown()
        httpClient.connectionPool.evictAll()
    }

    fun buildTerminalWsRequest(sessionId: String): Request {
        val wsBase = cleanBase
            .replaceFirst("https://", "wss://")
            .replaceFirst("http://", "ws://")
        val httpUrl = "$wsBase/api/v1/sessions/ws"
            .replaceFirst("wss://", "https://")
            .replaceFirst("ws://", "http://")
            .toHttpUrl()
            .newBuilder()
            .addQueryParameter("id", sessionId)
            .build()
        val builder = Request.Builder().url(
            httpUrl.toString()
                .replaceFirst("https://", "wss://")
                .replaceFirst("http://", "ws://"),
        )
        if (token.isNotEmpty()) {
            builder.addHeader("Authorization", "Bearer $token")
        }
        return builder.build()
    }

    fun connectTerminalWs(sessionId: String, listener: WebSocketListener): WebSocket =
        httpClient.newWebSocket(buildTerminalWsRequest(sessionId), listener)

    private fun <T> parseArray(raw: String, mapper: (JSONObject) -> T): List<T> {
        val arr = JSONArray(raw)
        return (0 until arr.length()).mapNotNull { idx -> arr.optJSONObject(idx)?.let(mapper) }
    }

    fun listChatSessions(includeArchived: Boolean = false): List<ChatSessionRecord> =
        parseArray(
            getRaw("/api/v1/chat/sessions" + if (includeArchived) "?include_archived=1" else ""),
            ChatSessionRecord::fromJson,
        )

    fun updateChatSession(
        sessionId: String,
        title: String? = null,
        archived: Boolean? = null,
        agentMode: String? = null,
    ): ChatSessionRecord {
        ensureWritable()
        val payload = JSONObject().put("session_id", sessionId)
        if (title != null) payload.put("title", title)
        if (archived != null) payload.put("archived", archived)
        if (agentMode != null) payload.put("agent_mode", agentMode)
        return ChatSessionRecord.fromJson(JSONObject(postRaw("/api/v1/chat/sessions/update", payload)))
    }

    fun createChatSession(
        agentMode: String = "Build",
        repoId: String? = null,
        parentSessionId: String? = null,
    ): ChatSessionRecord {
        val payload = JSONObject().put("agent_mode", agentMode)
        if (repoId != null) payload.put("repo_id", repoId)
        if (parentSessionId != null) payload.put("parent_session_id", parentSessionId)
        return ChatSessionRecord.fromJson(JSONObject(postRaw("/api/v1/chat/sessions", payload)))
    }

    fun getChatSession(sessionId: String): ChatSessionDetailResp =
        ChatSessionDetailResp.fromJson(
            JSONObject(postRaw("/api/v1/chat/sessions/get", JSONObject().put("session_id", sessionId), allowInKiosk = true)),
        )

    fun sendChatPrompt(
        sessionId: String,
        prompt: String,
        delivery: Int = 0,
        agentMode: String = "Build",
        btw: Boolean = false,
        modelId: String? = null,
    ): ChatPromptResp {
        val payload = JSONObject()
            .put("session_id", sessionId)
            .put("prompt", prompt)
            .put("delivery", delivery)
            .put("agent_mode", agentMode)
            .put("btw", btw)
        if (modelId != null) payload.put("model_id", modelId)
        return ChatPromptResp.fromJson(JSONObject(postRaw("/api/v1/chat/prompt", payload)))
    }

    fun revertChat(sessionId: String, phase: Int): JSONObject =
        JSONObject(postRaw("/api/v1/chat/revert", JSONObject().put("session_id", sessionId).put("phase", phase)))

    fun compactChat(sessionId: String): JSONObject =
        JSONObject(postRaw("/api/v1/chat/compact", JSONObject().put("session_id", sessionId)))

    fun interruptChat(sessionId: String): JSONObject =
        JSONObject(postRaw("/api/v1/chat/interrupt", JSONObject().put("session_id", sessionId)))

    fun deleteChatSession(sessionId: String): JSONObject =
        JSONObject(postRaw("/api/v1/chat/sessions/delete", JSONObject().put("session_id", sessionId)))

    fun exportChatSession(sessionId: String): ChatSessionExportResp =
        ChatSessionExportResp.fromJson(
            JSONObject(postRaw("/api/v1/chat/sessions/export", JSONObject().put("session_id", sessionId))),
        )

    fun moveChatSession(sessionId: String, targetRepoId: String): JSONObject =
        JSONObject(
            postRaw(
                "/api/v1/chat/sessions/move",
                JSONObject().put("session_id", sessionId).put("target_repo_id", targetRepoId),
            ),
        )

    fun importChatSession(snapshotJson: String): JSONObject =
        JSONObject(postRaw("/api/v1/chat/sessions/import", JSONObject(snapshotJson)))

    fun cancelChatInbox(sessionId: String, inboxId: Long): JSONObject =
        JSONObject(
            postRaw(
                "/api/v1/chat/inbox/cancel",
                JSONObject().put("session_id", sessionId).put("inbox_id", inboxId),
            ),
        )

    fun listAuthProviders(): AuthProviderResp =
        AuthProviderResp.fromJson(
            JSONObject(postRaw("/api/v1/auth/provider", JSONObject().put("action", "list"), allowInKiosk = true)),
        )

    fun registerAuthProvider(provider: String, label: String, keyringRef: String): AuthProviderResp {
        require(keyringRef.startsWith("keychain://")) {
            "Provider credentials must use keychain:// references only."
        }
        val payload = JSONObject()
            .put("action", "login")
            .put("provider_id", provider)
            .put("account_label", label)
            .put("keyring_ref", keyringRef)
        return AuthProviderResp.fromJson(
            JSONObject(postRaw("/api/v1/auth/provider", payload, allowInKiosk = false)),
        )
    }

    fun switchAuthProvider(provider: String, label: String): AuthProviderResp {
        val payload = JSONObject()
            .put("action", "switch")
            .put("provider_id", provider)
            .put("account_label", label)
        return AuthProviderResp.fromJson(
            JSONObject(postRaw("/api/v1/auth/provider", payload, allowInKiosk = false)),
        )
    }

    fun logoutAuthProvider(provider: String, label: String): AuthProviderResp {
        val payload = JSONObject()
            .put("action", "logout")
            .put("provider_id", provider)
            .put("account_label", label)
        return AuthProviderResp.fromJson(
            JSONObject(postRaw("/api/v1/auth/provider", payload, allowInKiosk = false)),
        )
    }

    fun getPins(): PinSyncResp = PinSyncResp.fromJson(JSONObject(getRaw("/api/v1/pins")))

    fun syncPins(action: Int, sessionIds: List<String>): PinSyncResp {
        val arr = JSONArray()
        sessionIds.forEach(arr::put)
        return PinSyncResp.fromJson(
            JSONObject(postRaw("/api/v1/pins", JSONObject().put("action", action).put("session_ids", arr))),
        )
    }

    fun listDiffComments(filePath: String? = null): List<DiffCommentRecord> {
        val query = if (filePath != null) mapOf("file_path" to filePath) else emptyMap()
        return parseArray(getRaw("/api/v1/diffs/comments", query), DiffCommentRecord::fromJson)
    }

    fun addDiffComment(
        filePath: String,
        contentHash: String,
        lineStart: Int,
        lineEnd: Int,
        body: String,
        author: String = "android-reviewer",
    ): DiffCommentRecord = DiffCommentRecord.fromJson(
        JSONObject(
            postRaw(
                "/api/v1/diffs/comments",
                JSONObject()
                    .put("file_path", filePath)
                    .put("content_hash", contentHash)
                    .put("line_start", lineStart)
                    .put("line_end", lineEnd)
                    .put("author", author)
                    .put("body", body),
            ),
        ),
    )

    fun resolveDiffComment(
        annotationId: String,
        resolved: Boolean,
    ): JSONObject {
        ensureWritable()
        return JSONObject(
            postRaw(
                "/api/v1/diffs/comments/resolve",
                JSONObject()
                    .put("annotation_id", annotationId)
                    .put("resolved", resolved),
            ),
        )
    }

    fun exchangePair(
        ticketCode: String,
        deviceName: String,
        devicePubkeyHex: String,
        pushToken: String? = null,
        platform: String = "android",
    ): JSONObject {
        val payload = JSONObject()
            .put("ticket_code", ticketCode)
            .put("device_name", deviceName)
            .put("device_pubkey_hex", devicePubkeyHex)
            .put("platform", platform)
        if (pushToken != null) payload.put("push_token", pushToken)
        return JSONObject(postRaw("/api/v1/pairs/exchange", payload))
    }

    fun decideApprovalSigned(
        approvalId: String,
        allow: Boolean,
        actor: String = "android-operator",
        deviceId: String,
        nonce: String,
        keyAlg: String = "p256",
        pubkeyHex: String,
        signatureHex: String,
        biometricVerified: Boolean,
    ): JSONObject = JSONObject(
        postRaw(
            "/api/v1/approvals/decide-signed",
            JSONObject()
                .put("approval_id", approvalId)
                .put("allow", allow)
                .put("actor", actor)
                .put("device_id", deviceId)
                .put("nonce", nonce)
                .put("key_alg", keyAlg)
                .put("pubkey_hex", pubkeyHex)
                .put("signature_hex", signatureHex)
                .put("biometric_verified", biometricVerified),
        ),
    )

    fun registerPush(
        deviceId: String,
        platform: String = "android",
        pushToken: String,
        x25519PubkeyHex: String,
        muted: Boolean = false,
    ) {
        postRaw(
            "/api/v1/push/register",
            JSONObject()
                .put("device_id", deviceId)
                .put("platform", platform)
                .put("push_token", pushToken)
                .put("x25519_pubkey_hex", x25519PubkeyHex)
                .put("muted", muted),
        )
    }

    fun clearPush(eventIds: List<String>, actorDeviceId: String) {
        postRaw(
            "/api/v1/push/clear",
            JSONObject()
                .put("event_ids", JSONArray(eventIds))
                .put("actor_device_id", actorDeviceId),
        )
    }

    fun listMachines(): List<MachineRecord> =
        parseArray(getRaw("/api/v1/machines"), MachineRecord::fromJson)

    fun manageMachine(
        action: String,
        label: String = "",
        transport: String = "ssh",
        host: String = "",
        user: String? = null,
        machineId: String? = null,
    ): List<MachineRecord> {
        val payload = JSONObject()
            .put("action", action)
            .put("label", label)
            .put("transport", transport)
            .put("host", host)
        if (user != null) payload.put("user", user)
        if (machineId != null) payload.put("machine_id", machineId)
        return parseArray(postRaw("/api/v1/machines", payload), MachineRecord::fromJson)
    }

    fun fetchModelsCatalog(): List<ProviderCatalogItem> {
        val arr = JSONObject(getRaw("/api/v1/models")).optJSONArray("providers") ?: JSONArray()
        return (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(ProviderCatalogItem::fromJson) }
    }

    fun fetchSettingsSnapshot(): GatewaySettingsResp =
        GatewaySettingsResp.fromJson(JSONObject(getRaw("/api/v1/settings")))

    // T3 Code Thread Hub & Control-Plane Parity (`FF-188`..`FF-194`).
    fun listThreads(): List<ThreadRecord> =
        parseArray(getRaw("/api/v1/threads"), ThreadRecord::fromJson)

    fun createThread(
        title: String,
        provider: String = "claude",
        model: String = "default",
        envMode: String = "worktree",
        worktreeId: String? = null,
    ): ThreadRecord {
        val body = JSONObject()
            .put("title", title)
            .put("provider", provider)
            .put("model", model)
            .put("env_mode", envMode)
        if (worktreeId != null) body.put("worktree_id", worktreeId)
        return ThreadRecord.fromJson(JSONObject(postRaw("/api/v1/threads", body)))
    }

    fun switchThreadModel(threadId: String, provider: String, model: String = "default"): ThreadRecord =
        ThreadRecord.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/threads/model",
                    JSONObject().put("thread_id", threadId).put("provider", provider).put("model", model),
                ),
            ),
        )

    fun queueThreadPrompt(threadId: String, mode: String, prompt: String): ThreadQueueItem =
        ThreadQueueItem.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/threads/queue",
                    JSONObject().put("thread_id", threadId).put("mode", mode).put("prompt", prompt),
                ),
            ),
        )

    fun handoffThread(sourceThreadId: String, targetProvider: String, targetModel: String = "default"): ThreadHandoffResp =
        ThreadHandoffResp.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/threads/handoff",
                    JSONObject()
                        .put("source_thread_id", sourceThreadId)
                        .put("target_provider", targetProvider)
                        .put("target_model", targetModel),
                ),
            ),
        )

    fun createThreadCheckpoint(threadId: String, turnIndex: Int, label: String? = null): ThreadCheckpointRecord {
        val body = JSONObject().put("thread_id", threadId).put("turn_index", turnIndex)
        if (label != null) body.put("label", label)
        return ThreadCheckpointRecord.fromJson(JSONObject(postRaw("/api/v1/threads/checkpoints", body)))
    }

    fun revertThreadCheckpoint(
        threadId: String,
        checkpointId: String,
        revertFiles: Boolean = true,
        expectedTreeOid: String? = null,
    ): ThreadCheckpointRevertResp {
        val body = JSONObject()
            .put("thread_id", threadId)
            .put("checkpoint_id", checkpointId)
            .put("revert_files", revertFiles)
        if (expectedTreeOid != null) body.put("expected_tree_oid", expectedTreeOid)
        return ThreadCheckpointRevertResp.fromJson(JSONObject(postRaw("/api/v1/threads/checkpoints/revert", body)))
    }

    fun archiveThread(threadId: String): ThreadRecord =
        ThreadRecord.fromJson(
            JSONObject(postRaw("/api/v1/threads/archive", JSONObject().put("thread_id", threadId))),
        )

    fun settleThread(threadId: String): ThreadRecord =
        ThreadRecord.fromJson(
            JSONObject(postRaw("/api/v1/threads/settle", JSONObject().put("thread_id", threadId))),
        )

    fun unsettleThread(threadId: String): ThreadRecord =
        ThreadRecord.fromJson(
            JSONObject(postRaw("/api/v1/threads/unsettle", JSONObject().put("thread_id", threadId))),
        )

    fun commitWorktree(worktreeId: String, message: String, stageAll: Boolean = true): WorktreeCommitResp =
        WorktreeCommitResp.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/worktrees/commit",
                    JSONObject().put("worktree_id", worktreeId).put("message", message).put("stage_all", stageAll),
                ),
            ),
        )

    fun draftWorktreePr(worktreeId: String, baseBranch: String = "main"): WorktreePrDraftResp =
        WorktreePrDraftResp.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/worktrees/pr-draft",
                    JSONObject().put("worktree_id", worktreeId).put("base_branch", baseBranch),
                ),
            ),
        )

    fun listThreadCheckpoints(threadId: String): List<ThreadCheckpointRecord> {
        val arr = JSONArray(getRaw("/api/v1/threads/checkpoints", mapOf("thread_id" to threadId)))
        return (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(ThreadCheckpointRecord::fromJson) }
    }

    fun listThreadQueue(threadId: String): List<ThreadQueueItem> {
        val arr = JSONArray(getRaw("/api/v1/threads/queue", mapOf("thread_id" to threadId)))
        return (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(ThreadQueueItem::fromJson) }
    }

    fun pushWorktree(
        worktreeId: String,
        remote: String? = "origin",
        setUpstream: Boolean = false,
        approvalActor: String = "android-ui",
    ): WorktreePushResp {
        val body = JSONObject()
            .put("worktree_id", worktreeId)
            .put("set_upstream", setUpstream)
            .put("approval_actor", approvalActor)
        if (remote != null) body.put("remote", remote)
        return WorktreePushResp.fromJson(JSONObject(postRaw("/api/v1/worktrees/push", body)))
    }

    fun approvePairDevice(deviceId: String, approve: Boolean = true, actor: String = "android-ui"): PairedDeviceRecord =
        PairedDeviceRecord.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/pairs/approve",
                    JSONObject().put("device_id", deviceId).put("approve", approve).put("actor", actor),
                ),
            ),
        )

    fun getAntigravitySettings(): AntigravitySettings =
        AntigravitySettings.fromJson(JSONObject(getRaw("/api/v1/settings/antigravity")))

    fun updateAntigravitySettings(settings: AntigravitySettings, projectScoped: Boolean = false): AntigravitySettings =
        AntigravitySettings.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/settings/antigravity",
                    JSONObject()
                        .put("active_model", settings.activeModel)
                        .put("thinking_level", settings.thinkingLevel)
                        .put("preset", settings.preset)
                        .put("sandbox_enabled", settings.sandboxEnabled)
                        .put("non_workspace_file_access", settings.nonWorkspaceFileAccess)
                        .put("internet_access", settings.internetAccess)
                        .put("notifications_enabled", settings.notificationsEnabled)
                        .put("keep_awake", settings.keepAwake)
                        .put("default_thread_provider", settings.defaultThreadProvider)
                        .put("default_thread_env_mode", settings.defaultThreadEnvMode)
                        .put("default_prompt_delivery", settings.defaultPromptDelivery)
                        .put("auto_checkpoint_per_turn", settings.autoCheckpointPerTurn)
                        .put("default_pr_base_branch", settings.defaultPrBaseBranch)
                        .put("control_plane_port", settings.controlPlanePort)
                        .put("control_plane_port_offset", settings.controlPlanePortOffset)
                        .put("t3_untrusted_hooks_blocked", settings.t3UntrustedHooksBlocked)
                        .put("require_approval_for_new_devices", settings.requireApprovalForNewDevices)
                        .put("show_byo_quota_telemetry", settings.showByoQuotaTelemetry)
                        .put("default_agent_mode", settings.defaultAgentMode)
                        .put("compaction_buffer_pct", settings.compactionBufferPct)
                        .put("theme_slug", settings.themeSlug)
                        .put("diff_mode", settings.diffMode)
                        .put("show_thinking", settings.showThinking)
                        .put("keymap_mode", settings.keymapMode)
                        .put("two_phase_revert", settings.twoPhaseRevert)
                        .put("voice_safety_gate", settings.voiceSafetyGate)
                        .put("roam_start_app", settings.roamStartApp)
                        .put("roam_chat_mode_default", settings.roamChatModeDefault)
                        .put("roam_transcript_detail_level", settings.roamTranscriptDetailLevel)
                        .put("roam_text_zoom_pct", settings.roamTextZoomPct)
                        .put("roam_show_all_things", settings.roamShowAllThings)
                        .put("roam_place_inherit_default", settings.roamPlaceInheritDefault)
                        .put("roam_public_hosts", JSONArray(settings.roamPublicHosts))
                        .put("roam_a2a_enabled", settings.roamA2aEnabled)
                        .put("roam_canvas_follow_enabled", settings.roamCanvasFollowEnabled)
                        .put("roam_widgets_sandbox_only", settings.roamWidgetsSandboxOnly)
                        .put("roam_backup_target", settings.roamBackupTarget)
                        .put("roam_onboarding_completed", settings.roamOnboardingCompleted)
                        .put("project_scoped", projectScoped)
                        .put("trusted_workspace", !projectScoped),
                ),
            ),
        )

    fun listSubagents(): List<SubagentItem> {
        val arr = JSONArray(getRaw("/api/v1/subagents"))
        return (0 until arr.length()).map { SubagentItem.fromJson(arr.getJSONObject(it)) }
    }

    fun spawnSubagent(typeName: String, role: String, prompt: String): SubagentItem =
        SubagentItem.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/subagents/spawn",
                    JSONObject()
                        .put("type_name", typeName)
                        .put("role", role)
                        .put("prompt", prompt)
                        .put("workspace_mode", "inherit"),
                ),
            ),
        )

    fun messageSubagent(conversationId: String, message: String) {
        postRaw(
            "/api/v1/subagents/message",
            JSONObject()
                .put("conversation_id", conversationId)
                .put("message", message),
        )
    }

    fun killSubagent(conversationId: String) {
        postRaw(
            "/api/v1/subagents/kill",
            JSONObject()
                .put("conversation_id", conversationId)
                .put("kill_all", false),
        )
    }

    fun listSchedules(): List<ScheduleItem> {
        val arr = JSONArray(getRaw("/api/v1/schedules"))
        return (0 until arr.length()).map { ScheduleItem.fromJson(arr.getJSONObject(it)) }
    }

    fun createSchedule(cronExpr: String, promptText: String): ScheduleItem =
        ScheduleItem.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/schedules",
                    JSONObject()
                        .put("repo_root", ".")
                        .put("cron_expr", cronExpr)
                        .put("prompt_text", promptText)
                        .put("enabled", true),
                ),
            ),
        )

    fun toggleSchedule(automationId: String, enabled: Boolean): ScheduleItem =
        ScheduleItem.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/schedules/toggle",
                    JSONObject()
                        .put("automation_id", automationId)
                        .put("enabled", enabled),
                ),
            ),
        )

    fun runScheduleNow(automationId: String): ScheduleItem =
        ScheduleItem.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/schedules/run-now",
                    JSONObject().put("automation_id", automationId),
                ),
            ),
        )

    fun deleteSchedule(automationId: String) {
        postRaw(
            "/api/v1/schedules/delete",
            JSONObject().put("automation_id", automationId),
        )
    }

    fun listCustomizations(): CustomizationList =
        CustomizationList.fromJson(JSONObject(getRaw("/api/v1/customizations")))

    fun draftLearn(kind: String, slug: String, body: String): LearnDraft =
        LearnDraft.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/learn/draft",
                    JSONObject()
                        .put("kind", kind)
                        .put("slug", slug)
                        .put("title", slug.replace("-", " "))
                        .put("body", body),
                ),
            ),
        )

    fun applyLearn(kind: String, slug: String, markdown: String, confirmedSha256Hex: String) {
        postRaw(
            "/api/v1/learn/apply",
            JSONObject()
                .put("kind", kind)
                .put("slug", slug)
                .put("markdown", markdown)
                .put("confirmed_sha256_hex", confirmedSha256Hex),
        )
    }

    fun fetchUsageSummary(): UsageSummary =
        UsageSummary.fromJson(JSONObject(getRaw("/api/v1/usage")))

    fun forkSession(sessionId: String) {
        postRaw(
            "/api/v1/sessions/fork",
            JSONObject()
                .put("session_id", sessionId)
                .put("isolated_worktree", false),
        )
    }

    fun browserOpen(profile: String = "default") {
        postRaw(
            "/api/v1/browser/open",
            JSONObject()
                .put("profile", profile)
                .put("preview_proxy_only", true)
                .put("allow_downloads", false),
        )
    }

    fun browserNavigate(url: String, profile: String = "default") {
        postRaw(
            "/api/v1/browser/navigate",
            JSONObject().put("profile", profile).put("url", url).put("elements", JSONArray()),
        )
    }

    fun browserSnapshot(profile: String = "default"): BrowserSnapshot =
        BrowserSnapshot.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/browser/snapshot",
                    JSONObject().put("profile", profile).put("max_tokens", 1500),
                ),
            ),
        )

    fun browserAct(
        profile: String = "default",
        handle: String,
        frameEpoch: Long = 0L,
        actionJson: String = """{"kind":"click"}""",
    ) {
        postRaw(
            "/api/v1/browser/act",
            JSONObject()
                .put("profile", profile)
                .put(
                    "target",
                    JSONObject()
                        .put("handle", handle)
                        .put("frame_epoch", frameEpoch)
                        .put("role", "button")
                        .put("accessible_name", ""),
                )
                .put("action_json", actionJson),
        )
    }

    fun browserAddToChat(profile: String = "default", handle: String, frameEpoch: Long = 0L) {
        postRaw(
            "/api/v1/browser/add-to-chat",
            JSONObject()
                .put("profile", profile)
                .put("handle", handle)
                .put("frame_epoch", frameEpoch),
        )
    }

    fun browserLogs(profile: String = "default"): JSONObject =
        JSONObject(
            postRaw(
                "/api/v1/browser/logs",
                JSONObject().put("profile", profile),
            ),
        )

    fun listPlugins(): PluginListResponse =
        PluginListResponse.fromJson(JSONObject(getRaw("/api/v1/plugins")))

    fun explainPlugin(id: String): PluginExplainResponse =
        PluginExplainResponse.fromJson(JSONObject(getRaw("/api/v1/plugins/explain", query = mapOf("id" to id))))

    fun listPluginSlots(): PluginUiSlotListResponse =
        PluginUiSlotListResponse.fromJson(JSONObject(getRaw("/api/v1/plugins/slots")))

    fun meshStatus(): MeshStatusResponse =
        MeshStatusResponse.fromJson(JSONObject(getRaw("/api/v1/mesh/status")))

    fun meshPeers(): MeshPeersResponse =
        MeshPeersResponse.fromJson(JSONObject(getRaw("/api/v1/mesh/peers")))

    fun enableMesh(): MeshStatusResponse {
        ensureWritable()
        return MeshStatusResponse.fromJson(JSONObject(postRaw("/api/v1/mesh/enable", JSONObject())))
    }

    fun disableMesh(): MeshStatusResponse {
        ensureWritable()
        return MeshStatusResponse.fromJson(JSONObject(postRaw("/api/v1/mesh/disable", JSONObject())))
    }

    fun pauseMesh(durationSecs: Long = 900L): MeshStatusResponse {
        ensureWritable()
        require(durationSecs in 1L..86_400L) { "duration_secs must be between 1 and 86400" }
        return MeshStatusResponse.fromJson(
            JSONObject(postRaw("/api/v1/mesh/pause", JSONObject().put("duration_secs", durationSecs))),
        )
    }

    fun identityStatus(): IdentityStatusResponse =
        IdentityStatusResponse.fromJson(JSONObject(getRaw("/api/v1/identity/status")))

    fun initIdentity(
        deviceLabel: String,
        exportRecoveryKit: Boolean = true,
    ): IdentityInitResponse {
        ensureWritable()
        return IdentityInitResponse.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/identity/init",
                    JSONObject()
                        .put("device_label", deviceLabel)
                        .put("export_recovery_kit", exportRecoveryKit),
                ),
            ),
        )
    }

    fun unlinkIdentity(): IdentityUnlinkResponse {
        ensureWritable()
        return IdentityUnlinkResponse.fromJson(JSONObject(postRaw("/api/v1/identity/unlink", JSONObject())))
    }

    fun identityDevices(): IdentityDeviceListResponse {
        ensureWritable()
        return IdentityDeviceListResponse.fromJson(JSONObject(getRaw("/api/v1/identity/devices")))
    }

    fun addIdentityDevice(
        nodeIdHex: String,
        deviceLabel: String,
        surfaceKind: IdentitySurfaceKind = IdentitySurfaceKind.MOBILE,
        vaultMask: Int? = null,
    ): IdentityDeviceAddResponse {
        ensureWritable()
        val body = buildAddIdentityDeviceBody(
            nodeIdHex = nodeIdHex,
            deviceLabel = deviceLabel,
            surfaceKind = surfaceKind,
            vaultMask = vaultMask,
        )
        return IdentityDeviceAddResponse.fromJson(JSONObject(postRaw("/api/v1/identity/devices/add", body)))
    }

    fun revokeIdentityDevice(
        nodeIdHex: String,
        reason: String? = "android-revoke",
    ): IdentityDeviceRevokeResponse {
        ensureWritable()
        val body = JSONObject().put("node_id_hex", nodeIdHex)
        if (reason != null) body.put("reason", reason)
        return IdentityDeviceRevokeResponse.fromJson(JSONObject(postRaw("/api/v1/identity/devices/revoke", body)))
    }

    fun linkTvDevice(
        pairingCode: String,
        deviceLabel: String,
        tvNodeIdHex: String? = null,
    ): IdentityLinkTvResponse {
        ensureWritable()
        val body = JSONObject()
            .put("pairing_code", pairingCode)
            .put("device_label", deviceLabel)
        if (tvNodeIdHex != null) body.put("tv_node_id_hex", tvNodeIdHex)
        return IdentityLinkTvResponse.fromJson(JSONObject(postRaw("/api/v1/identity/link-tv", body)))
    }

    fun exportIdentityRecovery(): IdentityRecoveryExportResponse {
        ensureWritable()
        return IdentityRecoveryExportResponse.fromJson(JSONObject(getRaw("/api/v1/identity/recovery/export")))
    }

    fun syncIdentityVaults(
        vaultId: IdentityVaultId? = null,
        actorSurface: IdentitySurfaceKind? = IdentitySurfaceKind.MOBILE,
        writeIntent: Boolean = false,
    ): IdentityVaultSyncResponse {
        ensureWritable()
        val body = buildSyncIdentityVaultsBody(
            vaultId = vaultId,
            actorSurface = actorSurface,
            writeIntent = writeIntent,
        )
        return IdentityVaultSyncResponse.fromJson(JSONObject(postRaw("/api/v1/identity/sync", body)))
    }

    fun rotateIdentityRecovery(
        newPkRecX25519Hex: String,
        minEnvelopeVer: Int = 1,
        activeSecretProviders: List<String> = emptyList(),
    ): IdentityRecoveryRotateResponse {
        ensureWritable()
        val body = buildRotateIdentityRecoveryBody(
            newPkRecX25519Hex = newPkRecX25519Hex,
            minEnvelopeVer = minEnvelopeVer,
            activeSecretProviders = activeSecretProviders,
        )
        return IdentityRecoveryRotateResponse.fromJson(
            JSONObject(postRaw("/api/v1/identity/recovery/rotate", body)),
        )
    }

    fun purgeIdentityVaultChunk(
        vaultEpoch: Long,
        chunkHashHex: String,
    ): IdentityVaultPurgeChunkResponse {
        ensureWritable()
        val body = buildPurgeIdentityVaultChunkBody(
            vaultEpoch = vaultEpoch,
            chunkHashHex = chunkHashHex,
        )
        return IdentityVaultPurgeChunkResponse.fromJson(
            JSONObject(postRaw("/api/v1/identity/vault/purge", body)),
        )
    }

    fun applyIdentityPolicyVault(
        vaultEpoch: Long,
        policyDigestHex: String,
        approvalReceipt: JSONObject? = null,
    ): IdentityPolicyApplyResponse {
        ensureWritable()
        val body = buildApplyIdentityPolicyVaultBody(
            vaultEpoch = vaultEpoch,
            policyDigestHex = policyDigestHex,
            approvalReceipt = approvalReceipt,
        )
        return IdentityPolicyApplyResponse.fromJson(
            JSONObject(postRaw("/api/v1/identity/policy/apply", body)),
        )
    }

    fun bindIdentityFederation(
        jwt: String,
        jwksJson: String,
        expectedIssuer: String,
        expectedAudience: String,
        expectedDidWeb: String? = null,
        actorSurface: IdentitySurfaceKind? = IdentitySurfaceKind.MOBILE,
        sourceTrustRank: Int = 4,
    ): IdentityFederationBindResponse {
        ensureWritable()
        val body = JSONObject()
            .put("jwt", jwt)
            .put("jwks_json", jwksJson)
            .put("expected_issuer", expectedIssuer)
            .put("expected_audience", expectedAudience)
            .put("source_trust_rank", sourceTrustRank)
        if (expectedDidWeb != null) body.put("expected_did_web", expectedDidWeb)
        if (actorSurface != null) body.put("actor_surface", actorSurface.wire)
        return IdentityFederationBindResponse.fromJson(
            JSONObject(postRaw("/api/v1/identity/federation/bind", body)),
        )
    }

    fun listIdentityFederation(): IdentityFederationListResponse {
        ensureWritable()
        return IdentityFederationListResponse.fromJson(
            JSONObject(getRaw("/api/v1/identity/federation/list")),
        )
    }

    fun revokeIdentityFederation(attestationIdHex: String): IdentityFederationRevokeResponse {
        ensureWritable()
        val body = JSONObject().put("attestation_id_hex", attestationIdHex)
        return IdentityFederationRevokeResponse.fromJson(
            JSONObject(postRaw("/api/v1/identity/federation/revoke", body)),
        )
    }

    fun listIdentityProfiles(): IdentityProfileListResponse {
        ensureWritable()
        return IdentityProfileListResponse.fromJson(
            JSONObject(getRaw("/api/v1/identity/profiles")),
        )
    }

    fun enablePlugin(id: String): PluginActionResponse =
        PluginActionResponse.fromJson(JSONObject(postRaw("/api/v1/plugins/enable", JSONObject().put("plugin_id", id))))

    fun disablePlugin(id: String): PluginActionResponse =
        PluginActionResponse.fromJson(JSONObject(postRaw("/api/v1/plugins/disable", JSONObject().put("plugin_id", id))))

    fun removePlugin(id: String): PluginActionResponse =
        PluginActionResponse.fromJson(JSONObject(postRaw("/api/v1/plugins/remove", JSONObject().put("plugin_id", id))))

    fun revokePlugin(
        id: String,
        reason: String,
        epoch: Long = 1L,
        tapId: String = "local",
    ): PluginActionResponse =
        PluginActionResponse.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/plugins/revoke",
                    JSONObject()
                        .put("target_kind", "PluginId")
                        .put("target_value", id)
                        .put("epoch", epoch)
                        .put("reason", reason)
                        .put("tap_id", tapId),
                ),
            ),
        )

    fun approvePlugin(
        repoRootHashHex: String,
        pluginId: String,
        bundleCasDigest: String,
        capabilitySetSha256: String,
        signerKeyPin: String? = null,
        approvalSurface: String = "Mobile",
        approvedBy: String,
    ): PluginActionResponse {
        ensureWritable()
        check(approvalSurface != "TvKiosk") { "TV kiosk mode is read-only" }
        val payload = JSONObject()
            .put("repo_root_hash_hex", repoRootHashHex)
            .put("plugin_id", pluginId)
            .put("bundle_cas_digest", bundleCasDigest)
            .put("capability_set_sha256", capabilitySetSha256)
            .put("approval_surface", approvalSurface)
            .put("approved_by", approvedBy)
            .put("principal_kind", "User")
        if (signerKeyPin != null) {
            payload.put("signer_key_pin", signerKeyPin)
        }
        return PluginActionResponse.fromJson(JSONObject(postRaw("/api/v1/plugins/approve", payload)))
    }

    fun fetchDeltaSnapshot(): DeltaSnapshotResponse =
        DeltaSnapshotResponse.fromJson(JSONObject(getRaw("/api/v1/daemon/delta")))

    fun blameDelta(filePath: String, line1Based: Int): DeltaBlameResponse =
        DeltaBlameResponse.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/daemon/delta/blame",
                    JSONObject()
                        .put("file_path", filePath)
                        .put("line_1based", line1Based),
                    allowInKiosk = true,
                ),
            ),
        )

    fun forkDeltaWorktree(
        name: String,
        fromOpId: Long = 0L,
        threadId: String = "thread-main",
    ): DeltaWorktreeDto {
        ensureWritable()
        return DeltaWorktreeDto.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/daemon/delta/fork",
                    JSONObject()
                        .put("name", name)
                        .put("from_op_id", fromOpId)
                        .put("thread_id", threadId),
                ),
            ),
        )
    }

    fun switchDeltaWorktree(worktreeId: String): DeltaWorktreeDto {
        ensureWritable()
        return DeltaWorktreeDto.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/daemon/delta/switch",
                    JSONObject().put("worktree_id", worktreeId),
                ),
            ),
        )
    }

    fun rewindDelta(worktreeId: String, targetOpId: Long): DeltaWorktreeDto {
        ensureWritable()
        return DeltaWorktreeDto.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/daemon/delta/rewind",
                    JSONObject()
                        .put("worktree_id", worktreeId)
                        .put("target_op_id", targetOpId),
                ),
            ),
        )
    }

    fun addDeltaComment(
        threadId: String,
        filePath: String,
        line1Based: Int,
        opId: Long,
        author: String,
        body: String,
    ): DeltaCommentDto {
        ensureWritable()
        return DeltaCommentDto.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/daemon/delta/comment",
                    JSONObject()
                        .put("action", "add")
                        .put("thread_id", threadId)
                        .put("file_path", filePath)
                        .put("line_1based", line1Based)
                        .put("op_id", opId)
                        .put("author", author)
                        .put("body", body)
                        .put("resolved", false),
                ),
            ),
        )
    }

    fun resolveDeltaComment(id: Long, resolved: Boolean = true): DeltaCommentDto {
        ensureWritable()
        return DeltaCommentDto.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/daemon/delta/comment",
                    JSONObject()
                        .put("action", "resolve")
                        .put("comment_id", id)
                        .put("thread_id", "")
                        .put("file_path", "")
                        .put("line_1based", 0)
                        .put("op_id", 0L)
                        .put("author", "")
                        .put("body", "")
                        .put("resolved", resolved),
                ),
            ),
        )
    }

    fun shareDeltaThread(threadId: String, relayUrl: String): DeltaShareResponse {
        ensureWritable()
        val validatedRelay = validateSelfHostedDeltaRelay(relayUrl)
        return DeltaShareResponse.fromJson(
            JSONObject(
                postRaw(
                    "/api/v1/daemon/delta/share",
                    JSONObject()
                        .put("thread_id", threadId)
                        .put("relay_url", validatedRelay),
                ),
            ),
        )
    }

    fun fetchCollabPeerCursors(roomId: String = ""): CollabPeerCursorsResponse {
        val trimmed = roomId.trim()
        if (trimmed.isNotEmpty()) {
            require(
                trimmed.length <= 128 &&
                    trimmed != "." &&
                    trimmed != ".." &&
                    !trimmed.contains("..") &&
                    trimmed.all { it in '0'..'9' || it in 'A'..'Z' || it in 'a'..'z' || it == '-' || it == '_' || it == '.' },
            ) {
                "invalid room_id"
            }
        }
        val path = if (trimmed.isEmpty()) {
            "/api/v1/daemon/collab/cursors"
        } else {
            "/api/v1/daemon/collab/cursors?room_id=$trimmed"
        }
        return CollabPeerCursorsResponse.fromJson(JSONObject(getRaw(path)))
    }
    fun getIdeState(): IdeStateSummary =
        IdeStateSummary.fromJson(JSONObject(getRaw("/api/v1/ide/state")))

    fun importVsCodeConfig(): IdeImportResult =
        IdeImportResult.fromJson(JSONObject(postRaw("/api/v1/ide/import-vscode", JSONObject())))

    fun fetchQuotaSummary(): QuotaSummaryDto =
        QuotaSummaryDto.fromJson(JSONObject(getRaw("/api/v1/quota/summary")))

    fun fetchPoolStatus(): PoolStatusDto =
        PoolStatusDto.fromJson(JSONObject(getRaw("/api/v1/auth/pool")))

    fun fetchHostDiscoveryStatus(): HostDiscoveryStatusDto {
        ensureWritable()
        return HostDiscoveryStatusDto.fromJson(JSONObject(getRaw("/api/v1/host-discovery/status")))
    }

    fun rescanHostDiscovery(): HostDiscoveryStatusDto {
        ensureWritable()
        return HostDiscoveryStatusDto.fromJson(JSONObject(postRaw("/api/v1/host-discovery/rescan", JSONObject())))
    }

    fun fetchHostUsageRollup(): HostUsageRollupRespDto {
        ensureWritable()
        return HostUsageRollupRespDto.fromJson(JSONObject(getRaw("/api/v1/host-discovery/usage")))
    }

    fun rescanHostUsageRollup(): HostUsageRollupRespDto {
        ensureWritable()
        return HostUsageRollupRespDto.fromJson(JSONObject(postRaw("/api/v1/host-discovery/usage/rescan", JSONObject())))
    }

    fun explainConfig(keys: List<String> = emptyList()): ConfigExplainRespDto {
        ensureWritable()
        require(keys.size <= 64) { "config explain keys exceed 64" }
        val arr = JSONArray()
        keys.forEach { arr.put(it) }
        val body = JSONObject().put("keys", arr)
        return ConfigExplainRespDto.fromJson(JSONObject(postRaw("/api/v1/config/explain", body)))
    }

    fun runPoolAction(
        action: String,
        provider: String,
        accountFp: String,
        trustRing: String? = null,
        scope: String? = null,
        sessionId: String? = null,
    ): PoolActionResp {
        ensureWritable()
        val body = JSONObject()
            .put("action", action)
            .put("provider", provider)
            .put("account_fp", accountFp)
            .put("surface_kind", "mobile")
        if (trustRing != null) body.put("trust_ring", trustRing)
        if (scope != null) body.put("scope", scope)
        if (sessionId != null) body.put("session_id", sessionId)
        return PoolActionResp.fromJson(JSONObject(postRaw("/api/v1/auth/pool/action", body)))
    }

    fun applyWorktreePatch(
        worktreeId: String,
        patch: String,
        checkOnly: Boolean = false,
    ): ApplyPatchResp {
        ensureWritable()
        val body = JSONObject()
            .put("worktree_id", worktreeId)
            .put("patch", patch)
            .put("check_only", checkOnly)
        return ApplyPatchResp.fromJson(JSONObject(postRaw("/api/v1/worktrees/apply-patch", body)))
    }

    fun listWorkspaceFiles(worktreeId: String? = null): List<WorkspaceFileListItemDto> {
        val raw = if (worktreeId != null) {
            getRaw("/api/v1/files", mapOf("worktree_id" to worktreeId))
        } else {
            getRaw("/api/v1/files")
        }
        val arr = JSONObject(raw).optJSONArray("entries") ?: org.json.JSONArray()
        return (0 until arr.length()).map { WorkspaceFileListItemDto.fromJson(arr.getJSONObject(it)) }
    }

    fun listWorkspaceFilesPost(
        worktreeId: String? = null,
        relDir: String = "",
        limit: Int = 256,
    ): List<WorkspaceFileListItemDto> {
        val body = JSONObject()
            .put("worktree_id", worktreeId ?: "")
            .put("rel_dir", relDir)
            .put("limit", limit)
        val raw = postRaw("/api/v1/files/list", body)
        val arr = JSONObject(raw).optJSONArray("entries") ?: JSONArray()
        return (0 until arr.length()).map { WorkspaceFileListItemDto.fromJson(arr.getJSONObject(it)) }
    }

    fun readWorkspaceFile(
        relPath: String,
        worktreeId: String? = null,
        offsetBytes: Long = 0L,
        maxBytes: Int = 48 * 1024,
    ): WorkspaceFileReadResponse {
        val body = JSONObject()
            .put("worktree_id", worktreeId ?: "")
            .put("rel_path", relPath)
            .put("offset", offsetBytes)
            .put("max_bytes", maxBytes.coerceAtMost(48 * 1024))
        return WorkspaceFileReadResponse.fromJson(JSONObject(postRaw("/api/v1/files/read", body)))
    }

    fun checkDeviceApproval(
        deviceId: ByteArray,
        requestId: ByteArray,
        nonce: ByteArray,
        sigDer: ByteArray,
    ): DeviceApprovalCheckResponse {
        val body = JSONObject()
            .put("device_id", JSONArray(deviceId.map { it.toInt() and 0xFF }))
            .put("request_id", JSONArray(requestId.map { it.toInt() and 0xFF }))
            .put("nonce", JSONArray(nonce.map { it.toInt() and 0xFF }))
            .put("sig_der", JSONArray(sigDer.map { it.toInt() and 0xFF }))
        return DeviceApprovalCheckResponse.fromJson(
            JSONObject(postRaw("/api/v1/approvals/device-check", body)),
        )
    }

    fun fetchMediaBlob(
        relPath: String,
        worktreeId: String? = null,
        tempStore: MediaTempFileManager,
    ): MediaBlobHandle {
        val query = buildMap {
            put("rel_path", relPath)
            if (!worktreeId.isNullOrEmpty()) put("worktree_id", worktreeId)
        }
        val reqBuilder = Request.Builder().url(buildUrl("/api/v1/media/blob", query))
        if (token.isNotEmpty()) {
            reqBuilder.addHeader("Authorization", "Bearer $token")
        }
        httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            check(resp.isSuccessful) { "GET /api/v1/media/blob failed (${resp.code})" }
            val bytes = resp.body?.bytes() ?: ByteArray(0)
            check(bytes.size <= MAX_MEDIA_BLOB_BYTES) { "media blob exceeds 10 MiB cap" }
            val contentType = resp.header("Content-Type") ?: "application/octet-stream"
            val file = tempStore.writeTempFile(relPath, bytes)
            return MediaBlobHandle(
                relPath = relPath,
                contentType = contentType,
                byteCount = bytes.size,
                localFile = file,
            )
        }
    }

    fun fetchBgTasksSummary(
        includeCompleted: Boolean = false,
        limit: Int = 64,
    ): BgTasksSummaryDto {
        val bounded = limit.coerceIn(1, 512)
        val raw = getRaw(
            "/api/v1/tasks/summary",
            mapOf(
                "include_completed" to if (includeCompleted) "true" else "false",
                "limit" to bounded.toString(),
            ),
        )
        return BgTasksSummaryDto.fromJson(JSONObject(raw))
    }

    fun fetchWorkerHealth(): WorkerHealthDto =
        WorkerHealthDto.fromJson(JSONObject(getRaw("/api/v1/workers/health")))

    fun restartWorker(resetCircuitBreaker: Boolean = false): WorkerRestartRespDto {
        ensureWritable()
        val body = JSONObject().put("reset_circuit_breaker", resetCircuitBreaker)
        return WorkerRestartRespDto.fromJson(JSONObject(postRaw("/api/v1/workers/restart", body)))
    }

    fun openWorkspaceMedia(
        worktreeId: String = "",
        relPath: String,
    ): MediaOpenRespDto {
        ensureWritable()
        val body = JSONObject()
            .put("worktree_id", worktreeId)
            .put("rel_path", relPath)
        return MediaOpenRespDto.fromJson(JSONObject(postRaw("/api/v1/media/open", body)))
    }

    fun invokePluginSlotAction(
        pluginId: String,
        slotId: String,
        actionId: String,
        payloadJson: String? = null,
    ): PluginUiSlotActionRespDto {
        ensureWritable()
        val body = JSONObject()
            .put("plugin_id", pluginId)
            .put("slot_id", slotId)
            .put("action_id", actionId)
        if (payloadJson != null) body.put("payload_json", payloadJson)
        return PluginUiSlotActionRespDto.fromJson(JSONObject(postRaw("/api/v1/plugins/slot-action", body)))
    }

    fun fetchRoamPlaces(includeArchived: Boolean = false, includeConfigThings: Boolean = false): String {
        val params = mutableListOf<String>()
        if (includeArchived) params.add("include_archived=1")
        if (includeConfigThings) params.add("all=1")
        val path = if (params.isEmpty()) "/api/v1/roam/places" else "/api/v1/roam/places?${params.joinToString("&")}"
        return getRaw(path)
    }

    fun fetchRoamInbox(): String = getRaw("/api/v1/roam/inbox")

    fun createRoamInvite(
        scopePlaceId: String = "global",
        role: Int = 2,
        ttlSecs: Long = 3600L,
        maxUses: Int = 0,
    ): RoamInviteDto {
        ensureWritable()
        val body = JSONObject()
            .put("scope_place_id", scopePlaceId)
            .put("role", role)
            .put("ttl_secs", ttlSecs)
            .put("max_uses", maxUses)
            .put("is_tv_kiosk", false)
        return RoamInviteDto.fromJson(JSONObject(postRaw("/api/v1/roam/invites", body)))
    }

    fun respondRoamInbox(requestId: String, decision: String, responseText: String = ""): String {
        ensureWritable()
        val body = JSONObject()
            .put("request_id", requestId)
            .put("decision", decision)
            .put("response_text", responseText)
            .put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/inbox/respond", body)
    }

    fun fetchRoamPlugins(): String = getRaw("/api/v1/roam/plugins")

    fun toggleRoamPlugin(name: String, enabled: Boolean): String {
        ensureWritable()
        val body = JSONObject()
            .put("name", name)
            .put("enabled", enabled)
            .put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/plugins/toggle", body)
    }

    fun fetchRoamInvites(): String {
        ensureWritable()
        return getRaw("/api/v1/roam/invites")
    }

    fun revokeRoamInvite(inviteId: String): String {
        ensureWritable()
        val body = JSONObject()
            .put("invite_id", inviteId)
            .put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/invites/revoke", body)
    }

    fun applyRoamPlugins(): String {
        ensureWritable()
        return postRaw("/api/v1/roam/plugins/apply", JSONObject())
    }

    fun fetchRoamStepsInfo(sessionId: String = "default"): RoamStepsInfoDto {
        val body = JSONObject().put("session_id", sessionId)
        return RoamStepsInfoDto.fromJson(JSONObject(postRaw("/api/v1/roam/steps", body)))
    }

    fun syncRoamOnboarding(completedMask: Int, currentStep: Int, reset: Boolean = false): RoamOnboardingDto {
        ensureWritable()
        val body = JSONObject()
            .put("profile_id", "default")
            .put("completed_mask", completedMask)
            .put("current_step", currentStep)
            .put("dismissed", false)
            .put("reset", reset)
            .put("updated_ns", 0L)
        return RoamOnboardingDto.fromJson(JSONObject(postRaw("/api/v1/roam/onboarding", body)))
    }

    fun canvasOp(placeId: String = "global", action: String = "list", text: String = "", tool: Int = 5): String {
        ensureWritable()
        val payload = if (text.isEmpty()) "" else JSONObject().put("text", text).toString()
        val body = JSONObject()
            .put("place_id", placeId)
            .put("author_id", "android-mobile")
            .put("action", action)
            .put("tool", tool)
            .put("payload_json", payload)
            .put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/canvas", body)
    }

    fun listRoamCanvasOps(placeId: String = "global"): String {
        val body = JSONObject()
            .put("place_id", placeId)
            .put("author_id", "android-mobile")
            .put("action", "list")
            .put("tool", 5)
            .put("payload_json", "")
            .put("is_tv_kiosk", tvKiosk)
        return postRaw("/api/v1/roam/canvas", body)
    }

    fun searchRoamMessages(query: String, placeId: String? = null): String {
        val body = JSONObject()
            .put("query", query)
            .put("limit", 20)
        if (!placeId.isNullOrBlank()) {
            body.put("place_id", placeId)
        }
        return postRaw("/api/v1/roam/search", body)
    }

    fun redeemRoamInvite(slug: String, principalId: String): String {
        ensureWritable()
        val body = JSONObject()
            .put("place_id", "global")
            .put("principal_id", principalId)
            .put("principal_kind", "person")
            .put("role", 2)
            .put("invite_slug", slug)
            .put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/invites/redeem", body)
    }

    fun createRoamInboxRequest(title: String, kind: Int = 0, placeId: String = "global"): String {
        ensureWritable()
        val body = JSONObject()
            .put("request_id", "")
            .put("decision", "create")
            .put("title", title)
            .put("kind", kind)
            .put("place_id", placeId)
            .put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/inbox/respond", body)
    }

    fun fetchRoamPresence(sessionId: String = "default"): String {
        val body = JSONObject().put("session_id", sessionId)
        return postRaw("/api/v1/roam/presence", body)
    }

    fun fetchRoamDocs(doc: String? = null, outline: Boolean = false, section: String? = null): RoamDocsRespDto {
        val body = JSONObject().put("outline", outline)
        if (!doc.isNullOrBlank()) {
            body.put("doc", doc)
        }
        if (!section.isNullOrBlank()) {
            body.put("section", section)
        }
        return RoamDocsRespDto.fromJson(JSONObject(postRaw("/api/v1/roam/docs", body)))
    }

    fun handoffRoamSession(sessionId: String = "default", summary: String): String {
        ensureWritable()
        val body = JSONObject()
            .put("session_id", sessionId)
            .put("summary", summary)
            .put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/handoff", body)
    }

    fun joinRoamPresence(displayName: String = "Mobile", sessionId: String = "default"): String {
        ensureWritable()
        val member = JSONObject()
            .put("principal_id", "mobile-${displayName.lowercase()}")
            .put("display_name", displayName)
            .put("is_agent", false)
            .put("role", 2)
            .put("last_seen_ns", 0L)
        val body = JSONObject()
            .put("session_id", sessionId)
            .put("member", member)
        return postRaw("/api/v1/roam/presence", body)
    }

    fun createRoamPlace(placeId: String, title: String, parentId: String = "global"): String {
        ensureWritable()
        val body = JSONObject().put("place_id", placeId).put("parent_id", parentId).put("kind", 1)
            .put("title", title).put("private_flag", false).put("inherit_things", true)
            .put("pinned", false).put("archived", false).put("updated_ns", 0L)
        return postRaw("/api/v1/roam/places", body)
    }

    fun archiveRoamPlace(placeId: String, restore: Boolean = false): String {
        ensureWritable()
        val body = JSONObject().put("place_id", placeId).put("restore", restore).put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/places/archive", body)
    }

    fun upsertRoamThing(thingId: String, placeId: String, title: String, kind: String = "document"): String {
        ensureWritable()
        val k = when (kind) { "instructions" -> 3; "widget" -> 2; "canvas" -> 1; else -> 0 }
        val payload = if (kind == "instructions") JSONObject().put("body", title).toString() else "{}"
        val body = JSONObject().put("thing_id", thingId).put("place_id", placeId).put("kind", k)
            .put("inherit_mode", 1).put("title", title).put("payload_json", payload).put("updated_ns", 0L)
        return postRaw("/api/v1/roam/things", body)
    }

    fun markRoamRead(sessionId: String = "default", principalId: String = "mobile-android"): String {
        ensureWritable()
        val ns = System.currentTimeMillis() * 1_000_000L
        val body = JSONObject().put("session_id", sessionId).put("principal_id", principalId).put("last_answered_ns", ns)
        return postRaw("/api/v1/roam/read-mark", body)
    }

    fun leaveRoamPresence(sessionId: String = "default", principalId: String = "mobile-android"): String {
        ensureWritable()
        val member = JSONObject().put("principal_id", principalId).put("display_name", "")
            .put("is_agent", false).put("role", 2).put("last_seen_ns", -1L)
        return postRaw("/api/v1/roam/presence", JSONObject().put("session_id", sessionId).put("member", member))
    }

    fun moveRoamPlace(placeId: String, targetParentId: String = "global", dryRun: Boolean = false): String {
        ensureWritable()
        val body = JSONObject().put("place_id", placeId).put("target_parent_id", targetParentId)
            .put("dry_run", dryRun).put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/places/move", body)
    }

    fun setRoamRole(placeId: String, principalId: String, role: Int = 2): String {
        ensureWritable()
        val body = JSONObject().put("place_id", placeId).put("principal_id", principalId)
            .put("principal_kind", "person").put("role", role).put("is_tv_kiosk", false)
        return postRaw("/api/v1/roam/roles", body)
    }

    companion object {
        const val MAX_MEDIA_BLOB_BYTES: Int = 10 * 1024 * 1024
        private val FORBIDDEN_DELTA_CLOUD_HOSTS = listOf("delta.dev", "zed.dev", "zed.industries")

        fun shouldRefreshUsageRollupForSseEvent(eventName: String?, tvKiosk: Boolean): Boolean =
            !tvKiosk && eventName == "host_usage_rollup.updated"

        fun buildAddIdentityDeviceBody(
            nodeIdHex: String,
            deviceLabel: String,
            surfaceKind: IdentitySurfaceKind = IdentitySurfaceKind.MOBILE,
            vaultMask: Int? = null,
        ): JSONObject {
            val body = JSONObject()
                .put("node_id_hex", nodeIdHex)
                .put("device_label", deviceLabel)
                .put("surface_kind", surfaceKind.wire)
            if (vaultMask != null) body.put("vault_mask", vaultMask)
            return body
        }

        fun buildSyncIdentityVaultsBody(
            vaultId: IdentityVaultId? = null,
            actorSurface: IdentitySurfaceKind? = IdentitySurfaceKind.MOBILE,
            writeIntent: Boolean = false,
        ): JSONObject {
            val body = JSONObject().put("write_intent", writeIntent)
            if (vaultId != null) body.put("vault_id", vaultId.wire)
            if (actorSurface != null) body.put("actor_surface", actorSurface.wire)
            return body
        }

        fun buildRotateIdentityRecoveryBody(
            newPkRecX25519Hex: String,
            minEnvelopeVer: Int = 1,
            activeSecretProviders: List<String> = emptyList(),
        ): JSONObject {
            val providers = org.json.JSONArray()
            for (provider in activeSecretProviders) providers.put(provider)
            return JSONObject()
                .put("new_pk_rec_x25519_hex", newPkRecX25519Hex)
                .put("min_envelope_ver", minEnvelopeVer)
                .put("active_secret_providers", providers)
        }

        fun buildPurgeIdentityVaultChunkBody(
            vaultEpoch: Long,
            chunkHashHex: String,
        ): JSONObject = JSONObject()
            .put("vault_epoch", vaultEpoch)
            .put("chunk_hash_hex", chunkHashHex)

        fun buildApplyIdentityPolicyVaultBody(
            vaultEpoch: Long,
            policyDigestHex: String,
            approvalReceipt: JSONObject? = null,
        ): JSONObject {
            val body = JSONObject()
                .put("vault_epoch", vaultEpoch)
                .put("policy_digest_hex", policyDigestHex)
            if (approvalReceipt != null) body.put("approval_receipt", approvalReceipt)
            return body
        }

        private fun isForbiddenIPv4(o: IntArray): Boolean {
            if (o.size != 4) return true
            return o[0] == 0 ||
                o[0] == 10 ||
                o[0] == 127 ||
                (o[0] == 100 && (o[1] and 0xC0) == 64) ||
                (o[0] == 169 && o[1] == 254) ||
                (o[0] == 172 && (o[1] and 0xF0) == 16) ||
                (o[0] == 192 && o[1] == 0 && o[2] == 0) ||
                (o[0] == 192 && o[1] == 168) ||
                o[0] >= 224
        }

        private fun parseIPv4Octets(host: String): IntArray? {
            val parts = host.split('.')
            if (parts.size != 4) return null
            val out = IntArray(4)
            for (i in 0..3) {
                val p = parts[i]
                if (p.isEmpty() || !p.all { it in '0'..'9' }) return null
                val v = p.toIntOrNull() ?: return null
                if (v < 0 || v > 255) return null
                out[i] = v
            }
            return out
        }

        private fun parseIPv6Segments(raw: String): IntArray? {
            var text = raw.lowercase()
            val tail = mutableListOf<Int>()
            val lastColon = text.lastIndexOf(':')
            if (lastColon >= 0 && text.substring(lastColon + 1).contains('.')) {
                val o = parseIPv4Octets(text.substring(lastColon + 1)) ?: return null
                tail.add((o[0] shl 8) or o[1])
                tail.add((o[2] shl 8) or o[3])
                text = text.substring(0, lastColon)
                if (text.endsWith(':')) text += ':'
            }
            val halves = text.split("::")
            if (halves.size > 2) return null
            fun parsePart(s: String): List<Int>? {
                if (s.isEmpty()) return emptyList()
                val toks = s.split(':')
                val out = mutableListOf<Int>()
                for (tok in toks) {
                    if (tok.isEmpty() || tok.length > 4) return null
                    val v = tok.toIntOrNull(16) ?: return null
                    out.add(v)
                }
                return out
            }
            val left = parsePart(halves[0]) ?: return null
            if (halves.size == 1) {
                val all = left + tail
                return if (all.size == 8) all.toIntArray() else null
            }
            val right = parsePart(halves[1]) ?: return null
            val filled = left.size + right.size + tail.size
            if (filled >= 8) return null
            val out = mutableListOf<Int>()
            out.addAll(left)
            repeat(8 - filled) { out.add(0) }
            out.addAll(right)
            out.addAll(tail)
            return out.toIntArray()
        }

        private fun isForbiddenRelayIpLiteral(hostNorm: String): Boolean {
            val v4 = parseIPv4Octets(hostNorm)
            if (v4 != null) return isForbiddenIPv4(v4)
            val s = parseIPv6Segments(hostNorm) ?: return false
            val isUnspecified = s.all { it == 0 }
            val isLoopback = (0 until 7).all { s[it] == 0 } && s[7] == 1
            val isUla = (s[0] and 0xFE00) == 0xFC00
            val isLinkLocal = (s[0] and 0xFFC0) == 0xFE80
            val isMulticast = (s[0] and 0xFF00) == 0xFF00
            val isV4Mapped = (0 until 5).all { s[it] == 0 } && s[5] == 0xFFFF
            if (isV4Mapped) {
                return isForbiddenIPv4(
                    intArrayOf(
                        (s[6] ushr 8) and 0xFF,
                        s[6] and 0xFF,
                        (s[7] ushr 8) and 0xFF,
                        s[7] and 0xFF,
                    ),
                )
            }
            return isUnspecified || isLoopback || isUla || isLinkLocal || isMulticast
        }

        private fun isInvisibleOrControl(ch: Char): Boolean {
            val v = ch.code
            return v <= 0x1F ||
                v in 0x7F..0x9F ||
                v == 0x061C ||
                v in 0x200B..0x200F ||
                v in 0x202A..0x202E ||
                v in 0x2060..0x206F ||
                v == 0xFEFF
        }

        fun validateSelfHostedDeltaRelay(relayUrl: String): String {
            val trimmed = relayUrl.trim()
            require(trimmed.isNotEmpty() && trimmed.length <= 2048 && !trimmed.contains('\\')) {
                "relay URL must be 1..=2048 chars without backslashes"
            }
            require(trimmed.none { isInvisibleOrControl(it) || it.isWhitespace() }) {
                "relay URL contains forbidden characters"
            }
            val uri = try {
                java.net.URI(trimmed)
            } catch (_: Exception) {
                throw IllegalArgumentException("Invalid relay URL")
            }
            val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("Invalid relay URL")
            require(scheme == "https" || scheme == "wss") {
                "relay URL must use https:// or wss://"
            }
            require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null) {
                "credentialed or query-bearing relay URLs are refused"
            }
            val rawAuthority = uri.rawAuthority ?: throw IllegalArgumentException("Invalid relay authority")
            require(!rawAuthority.contains('%') && !rawAuthority.contains('@') && !rawAuthority.contains('\\')) {
                "invalid relay authority"
            }
            val hostRaw = uri.host?.lowercase() ?: throw IllegalArgumentException("Invalid relay host")
            require(!hostRaw.contains("..")) { "Invalid relay host" }
            val host = hostRaw.trim('[', ']').trimEnd('.')
            require(host.isNotEmpty()) { "Invalid relay host" }
            require(FORBIDDEN_DELTA_CLOUD_HOSTS.none { host == it || host.endsWith(".$it") }) {
                "proprietary Zed/Delta Cloud endpoints are refused"
            }
            require(host != "localhost" && !host.endsWith(".localhost") && !isForbiddenRelayIpLiteral(host)) {
                "loopback, private, link-local, or reserved IP relay hosts are refused"
            }
            return trimmed
        }

        fun extractSseEventId(block: String): String? {
            for (rawLine in block.split('\n')) {
                val line = rawLine.trimEnd('\r')
                if (line.startsWith("id:")) {
                    val value = line.substring(3).trim()
                    return value.ifEmpty { null }
                }
            }
            return null
        }

        fun extractSseEventName(block: String): String? {
            for (rawLine in block.split('\n')) {
                val line = rawLine.trimEnd('\r')
                if (line.startsWith("event:")) {
                    val value = line.substring(6).trim()
                    return value.ifEmpty { null }
                }
            }
            return null
        }

        fun parseSseSnapshotBlock(block: String): GatewaySnapshot? {
            var eventName: String? = null
            val dataLines = mutableListOf<String>()
            for (rawLine in block.split('\n')) {
                val line = rawLine.trimEnd('\r')
                if (line.startsWith("event:")) {
                    eventName = line.substring(6).trim()
                } else if (line.startsWith("data:")) {
                    dataLines.add(line.substring(5).trim())
                }
            }
            if (eventName != "snapshot" || dataLines.isEmpty()) return null
            return GatewaySnapshot.fromJson(JSONObject(dataLines.joinToString("\n")))
        }
    }
}
