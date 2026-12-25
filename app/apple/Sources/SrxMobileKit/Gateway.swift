import Foundation

/// Errors thrown by `GatewayClient`.
public enum GatewayError: Error, LocalizedError, Equatable, Sendable {
    case readOnlyTvKiosk
    case invalidUrl(String)
    case httpStatus(Int, String)
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .readOnlyTvKiosk:
            return "TV kiosk mode is read-only"
        case .invalidUrl(let raw):
            return "Invalid gateway URL: \(raw)"
        case .httpStatus(let code, let body):
            return "Gateway request failed (\(code)): \(body)"
        case .invalidResponse:
            return "Gateway returned an invalid response"
        }
    }
}

/// Live handle wrapping an authenticated WebSocket PTY stream.
public final class TerminalSocket: @unchecked Sendable {
    private let task: URLSessionWebSocketTask

    init(task: URLSessionWebSocketTask) {
        self.task = task
        self.task.resume()
    }

    public func outputStream() -> AsyncThrowingStream<String, Error> {
        AsyncThrowingStream { continuation in
            Task {
                do {
                    while true {
                        let message = try await task.receive()
                        switch message {
                        case .string(let text):
                            continuation.yield(text)
                        case .data(let data):
                            continuation.yield(String(decoding: data, as: UTF8.self))
                        @unknown default:
                            break
                        }
                    }
                } catch {
                    continuation.finish(throwing: error)
                }
            }
        }
    }

    public func sendInput(_ data: String) async throws {
        try await task.send(.string(data))
    }

    public func sendResize(cols: Int, rows: Int) async throws {
        let payload = try JSONSerialization.data(withJSONObject: ["type": "resize", "cols": cols, "rows": rows])
        try await task.send(.string(String(decoding: payload, as: UTF8.self)))
    }

    public func close() {
        task.cancel(with: .normalClosure, reason: nil)
    }
}

/// Authenticated REST, SSE, and WebSocket client for `srx-relay gateway`.
public final class GatewayClient: @unchecked Sendable {
    public var baseUrl: String
    public var token: String
    public var tvKiosk: Bool

    private let session: URLSession
    private let decoder = JSONDecoder()

    public init(
        baseUrl: String,
        token: String,
        tvKiosk: Bool = false,
        session: URLSession = .shared
    ) {
        self.baseUrl = baseUrl
        self.token = token
        self.tvKiosk = tvKiosk
        self.session = session
    }

    private var cleanBase: String {
        var trimmed = baseUrl
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        return trimmed
    }

    private func ensureWritable() throws {
        if tvKiosk {
            throw GatewayError.readOnlyTvKiosk
        }
    }

    private func makeUrl(_ path: String, query: [String: String] = [:]) throws -> URL {
        guard var components = URLComponents(string: "\(cleanBase)\(path)") else {
            throw GatewayError.invalidUrl("\(cleanBase)\(path)")
        }
        if !query.isEmpty {
            components.queryItems = query.sorted(by: { $0.key < $1.key }).map {
                URLQueryItem(name: $0.key, value: $0.value)
            }
        }
        guard let url = components.url else {
            throw GatewayError.invalidUrl("\(cleanBase)\(path)")
        }
        return url
    }

    private func getData(_ path: String, query: [String: String] = [:], auth: Bool = true) async throws -> Data {
        var request = URLRequest(url: try makeUrl(path, query: query))
        request.httpMethod = "GET"
        if auth && !token.isEmpty {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw GatewayError.invalidResponse
        }
        guard (200..<300).contains(http.statusCode) else {
            throw GatewayError.httpStatus(http.statusCode, String(decoding: data, as: UTF8.self))
        }
        return data
    }

    private func postData(_ path: String, body: [String: Any], allowInKiosk: Bool = false) async throws -> Data {
        if !allowInKiosk {
            try ensureWritable()
        }
        var request = URLRequest(url: try makeUrl(path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !token.isEmpty {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw GatewayError.invalidResponse
        }
        guard (200..<300).contains(http.statusCode) else {
            throw GatewayError.httpStatus(http.statusCode, String(decoding: data, as: UTF8.self))
        }
        return data
    }

    private func decodeJsonObject(_ data: Data) throws -> [String: Any] {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw GatewayError.invalidResponse
        }
        return obj
    }

    public func health() async throws -> [String: Any] {
        try decodeJsonObject(await getData("/api/v1/health", auth: false))
    }

    public func status() async throws -> [String: Any] {
        try decodeJsonObject(await getData("/api/v1/status"))
    }

    public func listWorktrees() async throws -> [WorktreeRecord] {
        try decoder.decode([WorktreeRecord].self, from: await getData("/api/v1/worktrees"))
    }

    public func createWorktree(slug: String, branch: String? = nil, baseRef: String? = nil) async throws -> WorktreeRecord {
        var body: [String: Any] = ["slug": slug, "cow_seed": false]
        if let branch { body["branch"] = branch }
        if let baseRef { body["base_ref"] = baseRef }
        return try decoder.decode(WorktreeRecord.self, from: await postData("/api/v1/worktrees", body: body))
    }

    public func updateWorktreeCard(id: String, cardState: String) async throws -> WorktreeRecord {
        try decoder.decode(
            WorktreeRecord.self,
            from: await postData("/api/v1/worktrees/card", body: ["id": id, "card_state": cardState])
        )
    }

    public func removeWorktree(id: String, force: Bool = false) async throws {
        _ = try await postData("/api/v1/worktrees/remove", body: ["id": id, "force": force])
    }

    /// Reads a bounded unified Git diff for one worktree (allowed in TV kiosk mode).
    public func worktreeDiff(id: String, cached: Bool = false) async throws -> WorktreeDiffResp {
        try decoder.decode(
            WorktreeDiffResp.self,
            from: await postData("/api/v1/worktrees/diff", body: ["id": id, "cached": cached], allowInKiosk: true)
        )
    }

    /// Reads the live sanitized Mermaid `plan/` dependency graph (allowed in TV kiosk mode).
    public func planGraph() async throws -> PlanGraphResp {
        try decoder.decode(PlanGraphResp.self, from: await getData("/api/v1/plan/graph"))
    }

    /// Lists structured `plan/tasks/*.md` items (allowed in TV kiosk mode).
    public func listPlanItems() async throws -> PlanListResp {
        try decoder.decode(PlanListResp.self, from: await getData("/api/v1/plan/items"))
    }

    /// Reads one `plan/tasks/*.md` item and its bounded Markdown body (allowed in TV kiosk mode).
    public func getPlanItem(key: String) async throws -> PlanDetailResp {
        try decoder.decode(PlanDetailResp.self, from: await getData("/api/v1/plan/item", query: ["key": key]))
    }

    public func createPlanTask(key: String, title: String, priority: String? = nil, dependsOn: [String] = []) async throws -> PlanMutationResp {
        var body: [String: Any] = ["op": "create_task", "key": key, "title": title]
        if let priority { body["priority"] = priority }
        if !dependsOn.isEmpty { body["depends_on"] = dependsOn }
        return try decoder.decode(PlanMutationResp.self, from: await postData("/api/v1/plan/mutate", body: body))
    }

    public func updatePlanTask(
        key: String,
        title: String? = nil,
        priority: String? = nil,
        bodyMarkdown: String? = nil,
        expectedBlake3Hex: String? = nil
    ) async throws -> PlanMutationResp {
        var body: [String: Any] = ["op": "update_task", "key": key]
        if let title { body["title"] = title }
        if let priority { body["priority"] = priority }
        if let bodyMarkdown { body["body_markdown"] = bodyMarkdown }
        if let expectedBlake3Hex { body["expected_blake3_hex"] = expectedBlake3Hex }
        return try decoder.decode(PlanMutationResp.self, from: await postData("/api/v1/plan/mutate", body: body))
    }

    public func deletePlanTask(key: String, expectedBlake3Hex: String? = nil) async throws -> PlanMutationResp {
        var body: [String: Any] = ["op": "delete_task", "key": key]
        if let expectedBlake3Hex { body["expected_blake3_hex"] = expectedBlake3Hex }
        return try decoder.decode(PlanMutationResp.self, from: await postData("/api/v1/plan/mutate", body: body))
    }

    public func setPlanTaskStatus(key: String, status: String, expectedBlake3Hex: String? = nil) async throws -> PlanMutationResp {
        var body: [String: Any] = ["op": "set_status", "key": key, "status": status]
        if let expectedBlake3Hex { body["expected_blake3_hex"] = expectedBlake3Hex }
        return try decoder.decode(PlanMutationResp.self, from: await postData("/api/v1/plan/mutate", body: body))
    }

    public func addPlanDependency(key: String, blockerKey: String, expectedBlake3Hex: String? = nil) async throws -> PlanMutationResp {
        var body: [String: Any] = ["op": "add_dep", "key": key, "blocker_key": blockerKey]
        if let expectedBlake3Hex { body["expected_blake3_hex"] = expectedBlake3Hex }
        return try decoder.decode(PlanMutationResp.self, from: await postData("/api/v1/plan/mutate", body: body))
    }

    public func removePlanDependency(key: String, blockerKey: String, expectedBlake3Hex: String? = nil) async throws -> PlanMutationResp {
        var body: [String: Any] = ["op": "remove_dep", "key": key, "blocker_key": blockerKey]
        if let expectedBlake3Hex { body["expected_blake3_hex"] = expectedBlake3Hex }
        return try decoder.decode(PlanMutationResp.self, from: await postData("/api/v1/plan/mutate", body: body))
    }

    /// Reads MCP stdio server diagnostics and cached tool stubs (allowed in TV kiosk mode).
    public func mcpStatus() async throws -> McpStatusResp {
        try decoder.decode(McpStatusResp.self, from: await getData("/api/v1/mcp/status"))
    }

    /// Runs live pinned stdio MCP handshakes on `srxd` (blocked in TV kiosk mode).
    public func probeMcp(serverId: String? = nil) async throws -> McpProbeResp {
        var body: [String: Any] = [:]
        if let serverId { body["server_id"] = serverId }
        return try decoder.decode(McpProbeResp.self, from: await postData("/api/v1/mcp/probe", body: body))
    }

    /// Lists active non-expired per-session MCP tool grants (allowed in TV kiosk mode).
    public func listMcpGrants(sessionId: String? = nil, serverId: String? = nil) async throws -> McpGrantsListResp {
        var query: [String: String] = [:]
        if let sessionId { query["session_id"] = sessionId }
        if let serverId { query["server_id"] = serverId }
        return try decoder.decode(McpGrantsListResp.self, from: await getData("/api/v1/mcp/grants", query: query))
    }

    /// Grants one session access to a probed MCP tool (blocked in TV kiosk mode).
    public func grantMcpTool(
        sessionId: String,
        serverId: String,
        toolName: String,
        maxRisk: Int = 0,
        ttlSecs: Int = 3600
    ) async throws -> McpGrantDto {
        let body: [String: Any] = [
            "session_id": sessionId,
            "server_id": serverId,
            "tool_name": toolName,
            "max_risk": maxRisk,
            "ttl_secs": ttlSecs,
        ]
        return try decoder.decode(McpGrantDto.self, from: await postData("/api/v1/mcp/grant", body: body))
    }

    /// Revokes matching per-session MCP tool grants (blocked in TV kiosk mode).
    public func revokeMcpTool(
        sessionId: String,
        serverId: String? = nil,
        toolName: String? = nil
    ) async throws -> McpRevokeResp {
        var body: [String: Any] = ["session_id": sessionId]
        if let serverId { body["server_id"] = serverId }
        if let toolName { body["tool_name"] = toolName }
        return try decoder.decode(McpRevokeResp.self, from: await postData("/api/v1/mcp/revoke", body: body))
    }

    /// Calls a granted MCP tool through Cedar policy enforcement (blocked in TV kiosk mode).
    public func callMcpTool(
        sessionId: String,
        serverId: String,
        toolName: String,
        argumentsJson: String = "{}",
        agentMode: String = "build"
    ) async throws -> McpCallResp {
        let body: [String: Any] = [
            "session_id": sessionId,
            "server_id": serverId,
            "tool_name": toolName,
            "arguments_json": argumentsJson,
            "agent_mode": agentMode,
        ]
        return try decoder.decode(McpCallResp.self, from: await postData("/api/v1/mcp/call", body: body))
    }

    public func listRuns() async throws -> [RunRecord] {
        try decoder.decode([RunRecord].self, from: await getData("/api/v1/runs"))
    }

    public func createRun(name: String, worktreeId: String? = nil, maxDepth: Int = 4) async throws -> RunRecord {
        var body: [String: Any] = ["name": name, "max_depth": maxDepth]
        if let worktreeId { body["worktree_id"] = worktreeId }
        return try decoder.decode(RunRecord.self, from: await postData("/api/v1/runs", body: body))
    }

    public func updateRun(runId: String, status: String) async throws -> RunRecord {
        try decoder.decode(RunRecord.self, from: await postData("/api/v1/runs/update", body: ["run_id": runId, "status": status]))
    }

    public func listTasks(runId: String) async throws -> [TaskRecord] {
        try decoder.decode([TaskRecord].self, from: await getData("/api/v1/tasks", query: ["run_id": runId]))
    }

    public func createTask(runId: String, title: String, spec: String = "") async throws -> TaskRecord {
        try decoder.decode(
            TaskRecord.self,
            from: await postData("/api/v1/tasks", body: ["run_id": runId, "title": title, "spec": spec, "depends_on": [String]()])
        )
    }

    public func updateTask(taskId: String, status: String, note: String? = nil) async throws -> TaskRecord {
        var body: [String: Any] = ["task_id": taskId, "status": status]
        if let note { body["note"] = note }
        return try decoder.decode(TaskRecord.self, from: await postData("/api/v1/tasks/update", body: body))
    }

    public func startWorker(runId: String, taskId: String, agent: String) async throws -> [String: Any] {
        try decodeJsonObject(await postData("/api/v1/workers/start", body: [
            "run_id": runId,
            "task_id": taskId,
            "agent": agent,
            "command": [String](),
            "parent_depth": 0,
        ]))
    }

    public func finishWorker(taskId: String, dispatchId: String, outcome: String, summary: String) async throws -> [String: Any] {
        try decodeJsonObject(await postData("/api/v1/workers/done", body: [
            "task_id": taskId,
            "dispatch_id": dispatchId,
            "outcome": outcome,
            "summary": summary,
        ]))
    }

    public func sendInbox(runId: String, sender: String, recipient: String, body: String) async throws {
        _ = try await postData("/api/v1/inbox/send", body: [
            "run_id": runId,
            "sender": sender,
            "recipient": recipient,
            "body": body,
        ])
    }

    public func checkInbox(runId: String, recipient: String, markRead: Bool = false) async throws -> [[String: Any]] {
        let data = try await postData("/api/v1/inbox/check", body: [
            "run_id": runId,
            "recipient": recipient,
            "mark_read": markRead,
        ], allowInKiosk: true)
        guard let arr = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            throw GatewayError.invalidResponse
        }
        return arr
    }

    public func listGates(runId: String) async throws -> [GateRecord] {
        try decoder.decode([GateRecord].self, from: await getData("/api/v1/gates", query: ["run_id": runId]))
    }

    public func createGate(runId: String, question: String, options: [String]) async throws -> GateRecord {
        try decoder.decode(GateRecord.self, from: await postData("/api/v1/gates", body: [
            "run_id": runId,
            "question": question,
            "options": options,
        ]))
    }

    public func resolveGate(gateId: String, actor: String = "apple-operator", decision: String) async throws -> [String: Any] {
        try decodeJsonObject(await postData("/api/v1/gates/resolve", body: [
            "gate_id": gateId,
            "actor": actor,
            "decision": decision,
        ]))
    }

    public func listSessions() async throws -> [LiveSessionInfo] {
        try decoder.decode([LiveSessionInfo].self, from: await getData("/api/v1/sessions"))
    }

    public func spawnSession(worktreeId: String? = nil, program: String? = nil) async throws -> LiveSessionInfo {
        var body: [String: Any] = ["args": [String](), "cols": 100, "rows": 30]
        if let worktreeId { body["worktree_id"] = worktreeId }
        if let program { body["program"] = program }
        return try decoder.decode(LiveSessionInfo.self, from: await postData("/api/v1/sessions", body: body))
    }

    public func writeSession(sessionId: String, dataUtf8: String) async throws {
        _ = try await postData("/api/v1/sessions/write", body: ["session_id": sessionId, "data_utf8": dataUtf8])
    }

    public func readSession(sessionId: String, afterSeq: Int = 0) async throws -> [String: Any] {
        try decodeJsonObject(await postData("/api/v1/sessions/read", body: ["session_id": sessionId, "after_seq": afterSeq], allowInKiosk: true))
    }

    public func resizeSession(sessionId: String, cols: Int, rows: Int) async throws {
        _ = try await postData("/api/v1/sessions/resize", body: ["session_id": sessionId, "cols": cols, "rows": rows])
    }

    public func killSession(sessionId: String) async throws {
        _ = try await postData("/api/v1/sessions/kill", body: ["session_id": sessionId])
    }

    public func listApprovals() async throws -> [PendingApprovalRecord] {
        try decoder.decode([PendingApprovalRecord].self, from: await getData("/api/v1/approvals"))
    }

    public func decideApproval(approvalId: String, allow: Bool, actor: String = "apple-operator") async throws -> PendingApprovalRecord {
        try decoder.decode(PendingApprovalRecord.self, from: await postData("/api/v1/approvals/decide", body: [
            "approval_id": approvalId,
            "allow": allow,
            "actor": actor,
        ]))
    }

    public func listPairs() async throws -> [PairedDeviceRecord] {
        try decoder.decode([PairedDeviceRecord].self, from: await getData("/api/v1/pairs"))
    }

    public func createPair(surface: String, ttlSecs: Int = 120) async throws -> PairedDeviceRecord {
        try decoder.decode(PairedDeviceRecord.self, from: await postData("/api/v1/pairs", body: [
            "surface": surface,
            "ttl_secs": ttlSecs,
        ]))
    }

    public func revokePair(deviceId: String) async throws {
        _ = try await postData("/api/v1/pairs/revoke", body: ["device_id": deviceId])
    }

    public func listChatSessions(includeArchived: Bool = false) async throws -> [ChatSessionRecord] {
        let path = "/api/v1/chat/sessions" + (includeArchived ? "?include_archived=1" : "")
        return try decoder.decode([ChatSessionRecord].self, from: await getData(path))
    }

    public func updateChatSession(
        sessionId: String,
        title: String? = nil,
        archived: Bool? = nil,
        agentMode: String? = nil
    ) async throws -> ChatSessionRecord {
        guard !tvKiosk else { throw GatewayError.readOnlyTvKiosk }
        var body: [String: Any] = ["session_id": sessionId]
        if let title { body["title"] = title }
        if let archived { body["archived"] = archived }
        if let agentMode { body["agent_mode"] = agentMode }
        return try decoder.decode(ChatSessionRecord.self, from: await postData("/api/v1/chat/sessions/update", body: body))
    }

    public func createChatSession(
        repoId: String? = nil,
        agentMode: String? = nil,
        parentSessionId: String? = nil
    ) async throws -> ChatSessionRecord {
        var body: [String: Any] = [:]
        if let repoId { body["repo_id"] = repoId }
        if let agentMode { body["agent_mode"] = agentMode }
        if let parentSessionId { body["parent_session_id"] = parentSessionId }
        return try decoder.decode(ChatSessionRecord.self, from: await postData("/api/v1/chat/sessions", body: body))
    }

    public func sendChatPrompt(
        sessionId: String,
        prompt: String,
        delivery: Int = 0,
        agentMode: String = "Build",
        modelId: String? = nil,
        btw: Bool = false
    ) async throws -> ChatPromptResp {
        var body: [String: Any] = [
            "session_id": sessionId,
            "prompt": prompt,
            "delivery": delivery,
            "agent_mode": agentMode,
            "btw": btw,
        ]
        if let modelId { body["model_id"] = modelId }
        return try decoder.decode(ChatPromptResp.self, from: await postData("/api/v1/chat/prompt", body: body))
    }

    public func cancelChatInbox(sessionId: String, inboxId: Int64) async throws {
        _ = try await postData("/api/v1/chat/inbox/cancel", body: ["session_id": sessionId, "inbox_id": inboxId])
    }

    public func interruptChat(sessionId: String) async throws {
        _ = try await postData("/api/v1/chat/interrupt", body: ["session_id": sessionId])
    }

    public func revertChat(sessionId: String, phase: Int = 0) async throws -> [String: Any] {
        try decodeJsonObject(await postData("/api/v1/chat/revert", body: ["session_id": sessionId, "phase": phase]))
    }

    public func compactChat(sessionId: String) async throws -> [String: Any] {
        try decodeJsonObject(await postData("/api/v1/chat/compact", body: ["session_id": sessionId]))
    }

    public func getPins() async throws -> PinSyncResp {
        try decoder.decode(PinSyncResp.self, from: await getData("/api/v1/pins"))
    }

    public func syncPins(action: Int, sessionIds: [String]) async throws -> PinSyncResp {
        try decoder.decode(
            PinSyncResp.self,
            from: await postData("/api/v1/pins", body: ["action": action, "session_ids": sessionIds])
        )
    }

    public func listDiffComments(filePath: String? = nil) async throws -> [DiffCommentRecord] {
        var query: [String: String] = [:]
        if let filePath { query["file_path"] = filePath }
        return try decoder.decode([DiffCommentRecord].self, from: await getData("/api/v1/diffs/comments", query: query))
    }

    public func addDiffComment(
        filePath: String,
        contentHash: String,
        lineStart: Int,
        lineEnd: Int,
        author: String = "apple-reviewer",
        body: String
    ) async throws -> DiffCommentRecord {
        let payload: [String: Any] = [
            "file_path": filePath,
            "content_hash": contentHash,
            "line_start": lineStart,
            "line_end": lineEnd,
            "author": author,
            "body": body,
        ]
        return try decoder.decode(DiffCommentRecord.self, from: await postData("/api/v1/diffs/comments", body: payload))
    }

    public func resolveDiffComment(annotationId: String, resolved: Bool) async throws {
        guard !tvKiosk else { throw GatewayError.readOnlyTvKiosk }
        let payload: [String: Any] = [
            "annotation_id": annotationId,
            "resolved": resolved,
        ]
        _ = try await postData("/api/v1/diffs/comments/resolve", body: payload)
    }

    public func exchangePair(
        ticketCode: String,
        deviceName: String,
        devicePubkeyHex: String,
        pushToken: String? = nil,
        platform: String = "ios"
    ) async throws -> PairExchangeResp {
        var body: [String: Any] = [
            "ticket_code": ticketCode,
            "device_name": deviceName,
            "device_pubkey_hex": devicePubkeyHex,
            "platform": platform,
        ]
        if let pushToken { body["push_token"] = pushToken }
        return try decoder.decode(PairExchangeResp.self, from: await postData("/api/v1/pairs/exchange", body: body))
    }

    public func decideApprovalSigned(
        approvalId: String,
        allow: Bool,
        actor: String = "apple-operator",
        deviceId: String,
        nonce: String,
        keyAlg: String = "p256",
        pubkeyHex: String,
        signatureHex: String,
        biometricVerified: Bool
    ) async throws -> ApprovalDecideResp {
        let body: [String: Any] = [
            "approval_id": approvalId,
            "allow": allow,
            "actor": actor,
            "device_id": deviceId,
            "nonce": nonce,
            "key_alg": keyAlg,
            "pubkey_hex": pubkeyHex,
            "signature_hex": signatureHex,
            "biometric_verified": biometricVerified,
        ]
        return try decoder.decode(ApprovalDecideResp.self, from: await postData("/api/v1/approvals/decide-signed", body: body))
    }

    public func registerPush(
        deviceId: String,
        platform: String = "ios",
        pushToken: String,
        x25519PubkeyHex: String,
        muted: Bool = false
    ) async throws {
        _ = try await postData("/api/v1/push/register", body: [
            "device_id": deviceId,
            "platform": platform,
            "push_token": pushToken,
            "x25519_pubkey_hex": x25519PubkeyHex,
            "muted": muted,
        ])
    }

    public func clearPush(eventIds: [String], actorDeviceId: String) async throws {
        _ = try await postData("/api/v1/push/clear", body: [
            "event_ids": eventIds,
            "actor_device_id": actorDeviceId,
        ])
    }

    public func voiceSession(
        sessionId: String? = nil,
        action: String,
        transcriptUtf8: String? = nil,
        confidenceBps: Int = 9_500
    ) async throws -> VoiceSessionResp {
        var body: [String: Any] = ["action": action, "confidence_bps": confidenceBps]
        if let sessionId { body["session_id"] = sessionId }
        if let transcriptUtf8 { body["transcript_utf8"] = transcriptUtf8 }
        return try decoder.decode(VoiceSessionResp.self, from: await postData("/api/v1/voice/session", body: body))
    }

    public func listMachines() async throws -> [MachineRecord] {
        try decoder.decode([MachineRecord].self, from: await getData("/api/v1/machines"))
    }

    public func manageMachine(
        action: String,
        label: String = "",
        transport: String = "ssh",
        host: String = "",
        user: String? = nil,
        machineId: String? = nil
    ) async throws -> [MachineRecord] {
        var body: [String: Any] = [
            "action": action,
            "label": label,
            "transport": transport,
            "host": host,
        ]
        if let user { body["user"] = user }
        if let machineId { body["machine_id"] = machineId }
        return try decoder.decode([MachineRecord].self, from: await postData("/api/v1/machines", body: body))
    }

    /// Extracts an SSE `id:` field from one raw SSE event block.
    public static func parseSseEventId(_ block: String) -> String? {
        for rawLine in block.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if line.hasPrefix("id:") {
                let value = line.dropFirst(3).trimmingCharacters(in: .whitespaces)
                return value.isEmpty ? nil : value
            }
        }
        return nil
    }

    /// Parses one raw SSE block into a `GatewaySnapshot` when `event: snapshot`.
    public static func parseSseSnapshotBlock(_ block: String) -> GatewaySnapshot? {
        var eventName: String?
        var dataLines: [String] = []
        for rawLine in block.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if line.hasPrefix("event:") {
                eventName = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("data:") {
                dataLines.append(line.dropFirst(5).trimmingCharacters(in: .whitespaces))
            }
        }
        guard eventName == "snapshot", !dataLines.isEmpty else {
            return nil
        }
        let json = dataLines.joined(separator: "\n")
        return try? JSONDecoder().decode(GatewaySnapshot.self, from: Data(json.utf8))
    }

    /// Streams live daemon snapshots from `/api/v1/events/sse` with optional `Last-Event-ID`.
    public func connectSse(lastEventId: String? = nil) -> AsyncThrowingStream<GatewaySnapshot, Error> {
        AsyncThrowingStream { continuation in
            Task {
                do {
                    let query = token.isEmpty ? [:] : ["token": token]
                    let url = try makeUrl("/api/v1/events/sse", query: query)
                    var request = URLRequest(url: url)
                    if let lastEventId, !lastEventId.isEmpty {
                        request.setValue(lastEventId, forHTTPHeaderField: "Last-Event-ID")
                    }
                    let (bytes, response) = try await session.bytes(for: request)
                    guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                        let code = (response as? HTTPURLResponse)?.statusCode ?? -1
                        throw GatewayError.httpStatus(code, "SSE connect failed")
                    }
                    var blockLines: [String] = []
                    for try await line in bytes.lines {
                        if line.isEmpty {
                            let block = blockLines.joined(separator: "\n")
                            blockLines.removeAll(keepingCapacity: true)
                            if let snap = Self.parseSseSnapshotBlock(block) {
                                continuation.yield(snap)
                            }
                        } else {
                            blockLines.append(line)
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
        }
    }

    /// Opens a bidirectional RFC 6455 WebSocket stream to one live PTY session.
    public func connectTerminalWs(sessionId: String) throws -> TerminalSocket {
        let wsBase = cleanBase
            .replacingOccurrences(of: "https://", with: "wss://")
            .replacingOccurrences(of: "http://", with: "ws://")
        var query = ["id": sessionId]
        if !token.isEmpty {
            query["token"] = token
        }
        guard var components = URLComponents(string: "\(wsBase)/api/v1/sessions/ws") else {
            throw GatewayError.invalidUrl("\(wsBase)/api/v1/sessions/ws")
        }
        components.queryItems = query.sorted(by: { $0.key < $1.key }).map {
            URLQueryItem(name: $0.key, value: $0.value)
        }
        guard let url = components.url else {
            throw GatewayError.invalidUrl("\(wsBase)/api/v1/sessions/ws")
        }
        return TerminalSocket(task: session.webSocketTask(with: url))
    }

    /// Fetches one chat session with transcript nodes.
    public func getChatSession(sessionId: String) async throws -> ChatSessionDetailResp {
        let data = try await postData("/api/v1/chat/sessions/get", body: ["session_id": sessionId])
        return try decoder.decode(ChatSessionDetailResp.self, from: data)
    }

    /// Fetches the 42-provider offline catalog from the gateway.
    public func fetchModelsCatalog() async throws -> ModelsCatalogResp {
        let data = try await getData("/api/v1/models")
        return try decoder.decode(ModelsCatalogResp.self, from: data)
    }

    /// Fetches runtime settings metadata from the gateway (allowed in TV kiosk mode).
    public func fetchSettingsSnapshot() async throws -> GatewaySettingsResp {
        let data = try await getData("/api/v1/settings")
        return try decoder.decode(GatewaySettingsResp.self, from: data)
    }

    /// Archives/deletes a durable chat session (blocked in TV kiosk mode).
    public func deleteChatSession(sessionId: String) async throws {
        _ = try await postData("/api/v1/chat/sessions/delete", body: ["session_id": sessionId])
    }

    /// Exports a secret-sanitized chat session snapshot (blocked in TV kiosk mode).
    public func exportChatSession(sessionId: String) async throws -> ChatSessionExportResp {
        let data = try await postData("/api/v1/chat/sessions/export", body: ["session_id": sessionId])
        return try decoder.decode(ChatSessionExportResp.self, from: data)
    }

    /// Moves a durable chat session to another repo (blocked in TV kiosk mode).
    public func moveChatSession(sessionId: String, targetRepoId: String) async throws {
        _ = try await postData(
            "/api/v1/chat/sessions/move",
            body: ["session_id": sessionId, "target_repo_id": targetRepoId]
        )
    }

    /// Imports a secret-sanitized chat session snapshot (blocked in TV kiosk mode).
    public func importChatSession(snapshot: [String: Any]) async throws -> ChatSessionRecord {
        let data = try await postData("/api/v1/chat/sessions/import", body: snapshot)
        return try decoder.decode(ChatSessionRecord.self, from: data)
    }

    /// Lists OS-keychain provider account references (read-only list action).
    public func listAuthProviders() async throws -> AuthProviderResp {
        let data = try await postData("/api/v1/auth/provider", body: ["action": "list"], allowInKiosk: true)
        return try decoder.decode(AuthProviderResp.self, from: data)
    }

    /// Registers an OS-keychain provider account reference (`keychain://` only; blocked in TV kiosk mode).
    public func registerAuthProvider(
        provider: String,
        label: String,
        keyringRef: String
    ) async throws -> AuthProviderResp {
        guard keyringRef.hasPrefix("keychain://") else {
            throw GatewayError.httpStatus(400, "Provider credentials must use keychain:// references only.")
        }
        let body: [String: Any] = [
            "action": "login",
            "provider_id": provider,
            "account_label": label,
            "keyring_ref": keyringRef,
        ]
        let data = try await postData("/api/v1/auth/provider", body: body)
        return try decoder.decode(AuthProviderResp.self, from: data)
    }

    /// Switches the active OS-keychain account reference (blocked in TV kiosk mode).
    public func switchAuthProvider(provider: String, label: String) async throws -> AuthProviderResp {
        let body: [String: Any] = [
            "action": "switch",
            "provider_id": provider,
            "account_label": label,
        ]
        let data = try await postData("/api/v1/auth/provider", body: body)
        return try decoder.decode(AuthProviderResp.self, from: data)
    }

    /// Removes an OS-keychain provider account reference (blocked in TV kiosk mode).
    public func logoutAuthProvider(provider: String, label: String) async throws -> AuthProviderResp {
        let body: [String: Any] = [
            "action": "logout",
            "provider_id": provider,
            "account_label": label,
        ]
        let data = try await postData("/api/v1/auth/provider", body: body)
        return try decoder.decode(AuthProviderResp.self, from: data)
    }

    // MARK: - T3 Code Thread Hub & Control-Plane Parity (`FF-188`..`FF-194`)

    public func listThreads() async throws -> [ThreadRecord] {
        let data = try await getData("/api/v1/threads")
        return try decoder.decode([ThreadRecord].self, from: data)
    }

    public func createThread(
        title: String,
        provider: String,
        model: String = "default",
        envMode: String = "worktree",
        worktreeId: String? = nil
    ) async throws -> ThreadRecord {
        var body: [String: Any] = [
            "title": title,
            "provider": provider,
            "model": model,
            "env_mode": envMode,
        ]
        if let worktreeId { body["worktree_id"] = worktreeId }
        let data = try await postData("/api/v1/threads", body: body)
        return try decoder.decode(ThreadRecord.self, from: data)
    }

    public func switchThreadModel(threadId: String, provider: String, model: String = "default") async throws -> ThreadRecord {
        let body: [String: Any] = [
            "thread_id": threadId,
            "provider": provider,
            "model": model,
        ]
        let data = try await postData("/api/v1/threads/model", body: body)
        return try decoder.decode(ThreadRecord.self, from: data)
    }

    public func queueThreadPrompt(threadId: String, mode: String, prompt: String) async throws -> ThreadQueueItem {
        let body: [String: Any] = [
            "thread_id": threadId,
            "mode": mode,
            "prompt": prompt,
        ]
        let data = try await postData("/api/v1/threads/queue", body: body)
        return try decoder.decode(ThreadQueueItem.self, from: data)
    }

    public func handoffThread(sourceThreadId: String, targetProvider: String, targetModel: String = "default") async throws -> ThreadHandoffResp {
        let body: [String: Any] = [
            "source_thread_id": sourceThreadId,
            "target_provider": targetProvider,
            "target_model": targetModel,
        ]
        let data = try await postData("/api/v1/threads/handoff", body: body)
        return try decoder.decode(ThreadHandoffResp.self, from: data)
    }

    public func createThreadCheckpoint(threadId: String, turnIndex: Int, label: String? = nil) async throws -> ThreadCheckpointRecord {
        var body: [String: Any] = [
            "thread_id": threadId,
            "turn_index": turnIndex,
        ]
        if let label { body["label"] = label }
        let data = try await postData("/api/v1/threads/checkpoints", body: body)
        return try decoder.decode(ThreadCheckpointRecord.self, from: data)
    }

    public func revertThreadCheckpoint(threadId: String, checkpointId: String, revertFiles: Bool = true, expectedTreeOid: String? = nil) async throws -> ThreadCheckpointRevertResp {
        var body: [String: Any] = [
            "thread_id": threadId,
            "checkpoint_id": checkpointId,
            "revert_files": revertFiles,
        ]
        if let expectedTreeOid { body["expected_tree_oid"] = expectedTreeOid }
        let data = try await postData("/api/v1/threads/checkpoints/revert", body: body)
        return try decoder.decode(ThreadCheckpointRevertResp.self, from: data)
    }

    public func archiveThread(threadId: String) async throws -> ThreadRecord {
        let data = try await postData("/api/v1/threads/archive", body: ["thread_id": threadId])
        return try decoder.decode(ThreadRecord.self, from: data)
    }

    public func commitWorktree(worktreeId: String, message: String, stageAll: Bool = true) async throws -> WorktreeCommitResp {
        let body: [String: Any] = [
            "worktree_id": worktreeId,
            "message": message,
            "stage_all": stageAll,
        ]
        let data = try await postData("/api/v1/worktrees/commit", body: body)
        return try decoder.decode(WorktreeCommitResp.self, from: data)
    }

    public func draftWorktreePr(worktreeId: String, baseBranch: String = "main") async throws -> WorktreePrDraftResp {
        let body: [String: Any] = [
            "worktree_id": worktreeId,
            "base_branch": baseBranch,
        ]
        let data = try await postData("/api/v1/worktrees/pr-draft", body: body)
        return try decoder.decode(WorktreePrDraftResp.self, from: data)
    }

    public func listThreadCheckpoints(threadId: String) async throws -> [ThreadCheckpointRecord] {
        let data = try await getData("/api/v1/threads/checkpoints", query: ["thread_id": threadId])
        return try decoder.decode([ThreadCheckpointRecord].self, from: data)
    }

    public func listThreadQueue(threadId: String) async throws -> [ThreadQueueItem] {
        let data = try await getData("/api/v1/threads/queue", query: ["thread_id": threadId])
        return try decoder.decode([ThreadQueueItem].self, from: data)
    }

    public func pushWorktree(
        worktreeId: String,
        remote: String? = "origin",
        setUpstream: Bool = false,
        approvalActor: String = "apple-ui"
    ) async throws -> WorktreePushResp {
        var body: [String: Any] = [
            "worktree_id": worktreeId,
            "set_upstream": setUpstream,
            "approval_actor": approvalActor,
        ]
        if let remote { body["remote"] = remote }
        let data = try await postData("/api/v1/worktrees/push", body: body)
        return try decoder.decode(WorktreePushResp.self, from: data)
    }

    public func approvePairDevice(deviceId: String, approve: Bool = true, actor: String = "apple-ui") async throws -> PairedDeviceRecord {
        let body: [String: Any] = [
            "device_id": deviceId,
            "approve": approve,
            "actor": actor,
        ]
        let data = try await postData("/api/v1/pairs/approve", body: body)
        return try decoder.decode(PairedDeviceRecord.self, from: data)
    }

    public func fetchUsageSummary() async throws -> UsageSummary {
        let data = try await getData("/api/v1/usage")
        return try decoder.decode(UsageSummary.self, from: data)
    }

    public func listSubagents() async throws -> [SubagentItem] {
        let data = try await getData("/api/v1/subagents")
        return try decoder.decode([SubagentItem].self, from: data)
    }

    public func spawnSubagent(typeName: String, role: String, prompt: String) async throws -> SubagentItem {
        let data = try await postData("/api/v1/subagents/spawn", body: [
            "type_name": typeName,
            "role": role,
            "prompt": prompt,
            "workspace_mode": "inherit",
        ])
        return try decoder.decode(SubagentItem.self, from: data)
    }

    public func messageSubagent(conversationId: String, message: String) async throws {
        _ = try await postData("/api/v1/subagents/message", body: [
            "conversation_id": conversationId,
            "message": message,
        ])
    }

    public func killSubagent(conversationId: String) async throws {
        _ = try await postData("/api/v1/subagents/kill", body: [
            "conversation_id": conversationId,
            "kill_all": false,
        ])
    }

    public func listSchedules() async throws -> [ScheduleItem] {
        let data = try await getData("/api/v1/schedules")
        return try decoder.decode([ScheduleItem].self, from: data)
    }

    public func createSchedule(cronExpr: String, promptText: String) async throws -> ScheduleItem {
        let data = try await postData("/api/v1/schedules", body: [
            "repo_root": ".",
            "cron_expr": cronExpr,
            "prompt_text": promptText,
            "enabled": true,
        ])
        return try decoder.decode(ScheduleItem.self, from: data)
    }

    public func toggleSchedule(automationId: String, enabled: Bool) async throws -> ScheduleItem {
        let data = try await postData("/api/v1/schedules/toggle", body: [
            "automation_id": automationId,
            "enabled": enabled,
        ])
        return try decoder.decode(ScheduleItem.self, from: data)
    }

    public func runScheduleNow(automationId: String) async throws -> ScheduleItem {
        let data = try await postData("/api/v1/schedules/run-now", body: [
            "automation_id": automationId,
        ])
        return try decoder.decode(ScheduleItem.self, from: data)
    }

    public func deleteSchedule(automationId: String) async throws {
        _ = try await postData("/api/v1/schedules/delete", body: ["automation_id": automationId])
    }

    public func listCustomizations() async throws -> CustomizationList {
        let data = try await getData("/api/v1/customizations")
        return try decoder.decode(CustomizationList.self, from: data)
    }

    public func draftLearn(kind: String, slug: String, body: String) async throws -> LearnDraft {
        let data = try await postData("/api/v1/learn/draft", body: [
            "kind": kind,
            "slug": slug,
            "title": slug.replacingOccurrences(of: "-", with: " "),
            "body": body,
        ])
        return try decoder.decode(LearnDraft.self, from: data)
    }

    public func applyLearn(kind: String, slug: String, markdown: String, confirmedSha256Hex: String) async throws {
        _ = try await postData("/api/v1/learn/apply", body: [
            "kind": kind,
            "slug": slug,
            "markdown": markdown,
            "confirmed_sha256_hex": confirmedSha256Hex,
        ])
    }

    public func forkSession(sessionId: String) async throws {
        _ = try await postData("/api/v1/sessions/fork", body: [
            "session_id": sessionId,
            "isolated_worktree": false,
        ])
    }

    public func getAntigravitySettings() async throws -> AntigravitySettings {
        let data = try await getData("/api/v1/settings/antigravity")
        return try decoder.decode(AntigravitySettings.self, from: data)
    }

    public func updateAntigravitySettings(_ settings: AntigravitySettings, projectScoped: Bool = false) async throws -> AntigravitySettings {
        let body: [String: Any] = [
            "active_model": settings.activeModel,
            "thinking_level": settings.thinkingLevel,
            "preset": settings.preset,
            "sandbox_enabled": settings.sandboxEnabled,
            "non_workspace_file_access": settings.nonWorkspaceFileAccess,
            "internet_access": settings.internetAccess,
            "notifications_enabled": settings.notificationsEnabled,
            "keep_awake": settings.keepAwake,
            "browser_allowlist": settings.browserAllowlist,
            "default_thread_provider": settings.defaultThreadProvider,
            "default_thread_env_mode": settings.defaultThreadEnvMode,
            "default_prompt_delivery": settings.defaultPromptDelivery,
            "auto_checkpoint_per_turn": settings.autoCheckpointPerTurn,
            "default_pr_base_branch": settings.defaultPrBaseBranch,
            "control_plane_port": settings.controlPlanePort,
            "control_plane_port_offset": settings.controlPlanePortOffset,
            "t3_untrusted_hooks_blocked": settings.t3UntrustedHooksBlocked,
            "require_approval_for_new_devices": settings.requireApprovalForNewDevices,
            "show_byo_quota_telemetry": settings.showByoQuotaTelemetry,
            "project_scoped": projectScoped,
            "trusted_workspace": !projectScoped,
        ]
        let data = try await postData("/api/v1/settings/antigravity", body: body)
        return try decoder.decode(AntigravitySettings.self, from: data)
    }

    public func browserNavigate(url: String, profile: String = "default") async throws {
        _ = try await postData("/api/v1/browser/navigate", body: [
            "profile": profile,
            "url": url,
            "elements": [],
        ])
    }

    public func browserSnapshot(profile: String = "default") async throws -> BrowserSnapshot {
        let data = try await postData("/api/v1/browser/snapshot", body: [
            "profile": profile,
            "max_tokens": 1500,
        ])
        return try decoder.decode(BrowserSnapshot.self, from: data)
    }

    public func listPlugins() async throws -> PluginListResponse {
        try decoder.decode(PluginListResponse.self, from: await getData("/api/v1/plugins"))
    }

    public func explainPlugin(id: String) async throws -> PluginExplainResponse {
        let data = try await getData("/api/v1/plugins/explain", query: ["id": id])
        return try decoder.decode(PluginExplainResponse.self, from: data)
    }

    public func listPluginSlots() async throws -> PluginUiSlotListResponse {
        try decoder.decode(PluginUiSlotListResponse.self, from: await getData("/api/v1/plugins/slots"))
    }

    public func enablePlugin(id: String) async throws -> PluginActionResponse {
        let data = try await postData("/api/v1/plugins/enable", body: ["plugin_id": id])
        return try decoder.decode(PluginActionResponse.self, from: data)
    }

    public func disablePlugin(id: String) async throws -> PluginActionResponse {
        let data = try await postData("/api/v1/plugins/disable", body: ["plugin_id": id])
        return try decoder.decode(PluginActionResponse.self, from: data)
    }

    public func removePlugin(id: String) async throws -> PluginActionResponse {
        let data = try await postData("/api/v1/plugins/remove", body: ["plugin_id": id])
        return try decoder.decode(PluginActionResponse.self, from: data)
    }

    public func revokePlugin(
        id: String,
        reason: String,
        epoch: UInt64 = 1,
        tapId: String = "local"
    ) async throws -> PluginActionResponse {
        let data = try await postData("/api/v1/plugins/revoke", body: [
            "target_kind": "PluginId",
            "target_value": id,
            "epoch": epoch,
            "reason": reason,
            "tap_id": tapId,
        ])
        return try decoder.decode(PluginActionResponse.self, from: data)
    }

    public func approvePlugin(
        repoRootHashHex: String,
        pluginId: String,
        bundleCasDigest: String,
        capabilitySetSha256: String,
        signerKeyPin: String? = nil,
        approvalSurface: String = "Mobile",
        approvedBy: String
    ) async throws -> PluginActionResponse {
        try ensureWritable()
        if approvalSurface == "TvKiosk" {
            throw GatewayError.readOnlyTvKiosk
        }
        var body: [String: Any] = [
            "repo_root_hash_hex": repoRootHashHex,
            "plugin_id": pluginId,
            "bundle_cas_digest": bundleCasDigest,
            "capability_set_sha256": capabilitySetSha256,
            "approval_surface": approvalSurface,
            "approved_by": approvedBy,
            "principal_kind": "User",
        ]
        if let signerKeyPin {
            body["signer_key_pin"] = signerKeyPin
        }
        let data = try await postData("/api/v1/plugins/approve", body: body)
        return try decoder.decode(PluginActionResponse.self, from: data)
    }

    // MARK: - Zed Delta Provenance & Virtual Worktrees

    private static let forbiddenDeltaCloudHosts = ["delta.dev", "zed.dev", "zed.industries"]

    private static func validateSelfHostedDeltaRelay(_ relayUrl: String) throws -> String {
        let trimmed = relayUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty
            || trimmed.contains("\\")
            || trimmed.unicodeScalars.contains(where: {
                $0.value < 0x20 || $0.value == 0x7F || CharacterSet.whitespacesAndNewlines.contains($0)
            })
        {
            throw GatewayError.invalidUrl(relayUrl)
        }
        guard let components = URLComponents(string: trimmed),
              let url = components.url,
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty
        else {
            throw GatewayError.invalidUrl(relayUrl)
        }
        if components.user != nil
            || components.password != nil
            || components.percentEncodedQuery != nil
            || components.percentEncodedFragment != nil
            || url.user != nil
            || url.password != nil
            || host.contains("..")
        {
            throw GatewayError.invalidUrl(relayUrl)
        }
        var hostNorm = host
        while hostNorm.hasSuffix(".") {
            hostNorm.removeLast()
        }
        guard !hostNorm.isEmpty else {
            throw GatewayError.invalidUrl(relayUrl)
        }
        if forbiddenDeltaCloudHosts.contains(where: { hostNorm == $0 || hostNorm.hasSuffix(".\($0)") }) {
            throw GatewayError.invalidUrl("proprietary Zed/Delta Cloud endpoints are refused")
        }
        let isLoopback = hostNorm == "localhost" || hostNorm == "127.0.0.1" || hostNorm == "::1"
        guard scheme == "https" || (scheme == "http" && isLoopback) else {
            throw GatewayError.invalidUrl("relay URL must use https:// or loopback http://")
        }
        return trimmed
    }

    public func fetchDeltaSnapshot() async throws -> DeltaSnapshotResponse {
        let data = try await getData("/api/v1/daemon/delta")
        return try decoder.decode(DeltaSnapshotResponse.self, from: data)
    }

    public func blameDelta(filePath: String, line1Based: Int) async throws -> DeltaBlameResponse {
        let data = try await postData("/api/v1/daemon/delta/blame", body: [
            "file_path": filePath,
            "line_1based": line1Based,
        ], allowInKiosk: true)
        return try decoder.decode(DeltaBlameResponse.self, from: data)
    }

    public func forkDeltaWorktree(
        name: String,
        fromOpId: UInt64 = 0,
        threadId: String = "thread-main"
    ) async throws -> DeltaWorktreeDto {
        try ensureWritable()
        let data = try await postData("/api/v1/daemon/delta/fork", body: [
            "name": name,
            "from_op_id": fromOpId,
            "thread_id": threadId,
        ])
        return try decoder.decode(DeltaWorktreeDto.self, from: data)
    }

    public func switchDeltaWorktree(worktreeId: String) async throws -> DeltaWorktreeDto {
        try ensureWritable()
        let data = try await postData("/api/v1/daemon/delta/switch", body: [
            "worktree_id": worktreeId,
        ])
        return try decoder.decode(DeltaWorktreeDto.self, from: data)
    }

    public func rewindDelta(worktreeId: String, targetOpId: UInt64) async throws -> DeltaWorktreeDto {
        try ensureWritable()
        let data = try await postData("/api/v1/daemon/delta/rewind", body: [
            "worktree_id": worktreeId,
            "target_op_id": targetOpId,
        ])
        return try decoder.decode(DeltaWorktreeDto.self, from: data)
    }

    public func addDeltaComment(
        threadId: String,
        filePath: String,
        line1Based: Int,
        opId: UInt64,
        author: String,
        body: String
    ) async throws -> DeltaCommentDto {
        try ensureWritable()
        let data = try await postData("/api/v1/daemon/delta/comment", body: [
            "action": "add",
            "thread_id": threadId,
            "file_path": filePath,
            "line_1based": line1Based,
            "op_id": opId,
            "author": author,
            "body": body,
            "resolved": false,
        ])
        return try decoder.decode(DeltaCommentDto.self, from: data)
    }

    public func resolveDeltaComment(id: UInt64, resolved: Bool = true) async throws -> DeltaCommentDto {
        try ensureWritable()
        let data = try await postData("/api/v1/daemon/delta/comment", body: [
            "action": "resolve",
            "comment_id": id,
            "thread_id": "",
            "file_path": "",
            "line_1based": 0,
            "op_id": 0,
            "author": "",
            "body": "",
            "resolved": resolved,
        ])
        return try decoder.decode(DeltaCommentDto.self, from: data)
    }

    public func shareDeltaThread(threadId: String, relayUrl: String) async throws -> DeltaShareResponse {
        try ensureWritable()
        let validatedRelay = try Self.validateSelfHostedDeltaRelay(relayUrl)
        let data = try await postData("/api/v1/daemon/delta/share", body: [
            "thread_id": threadId,
            "relay_url": validatedRelay,
        ])
        return try decoder.decode(DeltaShareResponse.self, from: data)
    }
}
