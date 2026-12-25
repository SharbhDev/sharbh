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

    fun createWorktree(slug: String, branch: String? = null, baseRef: String? = null): WorktreeRecord {
        val payload = JSONObject().put("slug", slug).put("cow_seed", false)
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

    fun startWorker(runId: String, taskId: String, agent: String): JSONObject = JSONObject(
        postRaw(
            "/api/v1/workers/start",
            JSONObject()
                .put("run_id", runId)
                .put("task_id", taskId)
                .put("agent", agent)
                .put("command", JSONArray())
                .put("parent_depth", 0),
        ),
    )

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
            allowInKiosk = true,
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

    fun openSseCall(lastEventId: String? = null): okhttp3.Call {
        val query = if (token.isNotEmpty()) mapOf("token" to token) else emptyMap()
        val builder = Request.Builder().url(buildUrl("/api/v1/events/sse", query))
        if (!lastEventId.isNullOrEmpty()) {
            builder.addHeader("Last-Event-ID", lastEventId)
        }
        return httpClient.newCall(builder.build())
    }

    fun readSse(call: okhttp3.Call, onSnapshot: (GatewaySnapshot) -> Unit): Response {
        val resp = call.execute()
        check(resp.isSuccessful) { "SSE connect failed (${resp.code})" }
        val source = resp.body?.source() ?: return resp
        val block = StringBuilder()
        while (!call.isCanceled() && !source.exhausted()) {
            val line = source.readUtf8Line() ?: break
            if (line.isEmpty()) {
                parseSseSnapshotBlock(block.toString())?.let(onSnapshot)
                block.setLength(0)
            } else {
                block.append(line).append('\n')
            }
        }
        return resp
    }

    fun connectSse(onSnapshot: (GatewaySnapshot) -> Unit): Response = readSse(openSseCall(), onSnapshot)

    fun close() {
        httpClient.dispatcher.cancelAll()
        httpClient.dispatcher.executorService.shutdown()
        httpClient.connectionPool.evictAll()
    }

    fun connectTerminalWs(sessionId: String, listener: WebSocketListener): WebSocket {
        val wsBase = cleanBase
            .replaceFirst("https://", "wss://")
            .replaceFirst("http://", "ws://")
        val query = buildMap {
            put("id", sessionId)
            if (token.isNotEmpty()) put("token", token)
        }
        val req = Request.Builder()
            .url("$wsBase/api/v1/sessions/ws".replaceFirst("wss://", "https://").replaceFirst("ws://", "http://")
                .toHttpUrl().newBuilder()
                .apply { query.forEach { (k, v) -> addQueryParameter(k, v) } }
                .build()
                .toString()
                .replaceFirst("https://", "wss://")
                .replaceFirst("http://", "ws://"))
            .build()
        return httpClient.newWebSocket(req, listener)
    }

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

    fun listPlugins(): PluginListResponse =
        PluginListResponse.fromJson(JSONObject(getRaw("/api/v1/plugins")))

    fun explainPlugin(id: String): PluginExplainResponse =
        PluginExplainResponse.fromJson(JSONObject(getRaw("/api/v1/plugins/explain", query = mapOf("id" to id))))

    fun listPluginSlots(): PluginUiSlotListResponse =
        PluginUiSlotListResponse.fromJson(JSONObject(getRaw("/api/v1/plugins/slots")))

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

    companion object {
        private val FORBIDDEN_DELTA_CLOUD_HOSTS = listOf("delta.dev", "zed.dev", "zed.industries")

        fun validateSelfHostedDeltaRelay(relayUrl: String): String {
            val trimmed = relayUrl.trim()
            require(
                trimmed.isNotEmpty() &&
                    !trimmed.contains('\\') &&
                    trimmed.none { it.isISOControl() || it.isWhitespace() },
            ) { "Invalid relay URL" }
            val uri = try {
                java.net.URI(trimmed)
            } catch (_: Exception) {
                throw IllegalArgumentException("Invalid relay URL")
            }
            require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null) {
                "relay URL must not embed credentials, query parameters, or fragments"
            }
            val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("Invalid relay URL")
            val hostRaw = uri.host?.lowercase() ?: throw IllegalArgumentException("Invalid relay host")
            require(!hostRaw.contains("..")) { "Invalid relay host" }
            val host = hostRaw.trimEnd('.')
            require(host.isNotEmpty()) { "Invalid relay host" }
            require(FORBIDDEN_DELTA_CLOUD_HOSTS.none { host == it || host.endsWith(".$it") }) {
                "proprietary Zed/Delta Cloud endpoints are refused"
            }
            val isLoopback = host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
            require(scheme == "https" || (scheme == "http" && isLoopback)) {
                "relay URL must use https:// or loopback http://"
            }
            return trimmed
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
