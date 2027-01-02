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

    var cleanBase: String {
        var cleaned = baseUrl
        while cleaned.hasSuffix("/") {
            cleaned.removeLast()
        }
        return cleaned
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

    public func createWorktree(
        slug: String,
        branch: String? = nil,
        baseRef: String? = nil,
        cowSeed: Bool = false
    ) async throws -> WorktreeRecord {
        var body: [String: Any] = ["slug": slug, "cow_seed": cowSeed]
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

    public func listWorkers(runId: String) async throws -> [DispatchRecord] {
        try decoder.decode([DispatchRecord].self, from: await getData("/api/v1/workers", query: ["run_id": runId]))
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

    public func startWorker(
        runId: String,
        taskId: String,
        agent: String,
        targetServer: String? = nil,
        injectPrompt: String? = nil
    ) async throws -> [String: Any] {
        var body: [String: Any] = [
            "run_id": runId,
            "task_id": taskId,
            "agent": agent,
            "command": [String](),
            "parent_depth": 0,
        ]
        if let targetServer { body["target_server"] = targetServer }
        if let injectPrompt { body["inject_prompt"] = injectPrompt }
        return try decodeJsonObject(await postData("/api/v1/workers/start", body: body))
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
        ], allowInKiosk: !markRead)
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

    /// Maximum bounded size for downloaded media previews (`10 MiB`).
    public static let maxMediaBlobBytes: Int = 10 * 1024 * 1024

    /// Extracts the `id:` field from a raw SSE event block.
    public static func extractSseEventId(_ block: String) -> String? {
        for rawLine in block.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if line.hasPrefix("id:") {
                let value = line.dropFirst(3).trimmingCharacters(in: .whitespaces)
                return value.isEmpty ? nil : value
            }
        }
        return nil
    }

    /// Extracts the `event:` field from a raw SSE event block.
    public static func extractSseEventName(_ block: String) -> String? {
        for rawLine in block.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if line.hasPrefix("event:") {
                let value = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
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

    /// Builds an authenticated SSE v2 request using `Authorization: Bearer` (no `?token=`).
    public func makeSseV2Request(lastEventId: String? = nil) throws -> URLRequest {
        let url = try makeUrl("/api/v1/events/sse", query: ["protocol": "v2"])
        var request = URLRequest(url: url)
        request.setValue("text/event-stream", forHTTPHeaderField: "Accept")
        if !token.isEmpty {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let lastEventId, !lastEventId.isEmpty {
            request.setValue(lastEventId, forHTTPHeaderField: "Last-Event-ID")
        }
        return request
    }

    /// Streams raw SSE v2 event blocks from `/api/v1/events/sse?protocol=v2`.
    public func connectSseV2(lastEventId: String? = nil) -> AsyncThrowingStream<SseV2Chunk, Error> {
        AsyncThrowingStream { continuation in
            Task {
                do {
                    let request = try makeSseV2Request(lastEventId: lastEventId)
                    let (bytes, response) = try await session.bytes(for: request)
                    guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                        let code = (response as? HTTPURLResponse)?.statusCode ?? -1
                        throw GatewayError.httpStatus(code, "SSE v2 connect failed")
                    }
                    var blockLines: [String] = []
                    for try await line in bytes.lines {
                        if line.isEmpty {
                            let block = blockLines.joined(separator: "\n")
                            blockLines.removeAll(keepingCapacity: true)
                            guard !block.isEmpty else { continue }
                            let raw = Data((block + "\n\n").utf8)
                            let evId = Self.extractSseEventId(block)
                            let evName = Self.extractSseEventName(block)
                            let snap = Self.parseSseSnapshotBlock(block)
                            continuation.yield(SseV2Chunk(
                                rawBlock: raw,
                                lastEventId: evId,
                                eventName: evName,
                                snapshot: snap
                            ))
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

    /// Streams live daemon snapshots from `/api/v1/events/sse?protocol=v2` with `Bearer` auth.
    public func connectSse(lastEventId: String? = nil) -> AsyncThrowingStream<GatewaySnapshot, Error> {
        AsyncThrowingStream { continuation in
            Task {
                do {
                    for try await chunk in connectSseV2(lastEventId: lastEventId) {
                        if let snap = chunk.snapshot {
                            continuation.yield(snap)
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
        }
    }

    /// Builds an authenticated RFC 6455 WebSocket upgrade request without `?token=`.
    public func makeTerminalWsRequest(sessionId: String) throws -> URLRequest {
        let wsBase = cleanBase
            .replacingOccurrences(of: "https://", with: "wss://")
            .replacingOccurrences(of: "http://", with: "ws://")
        guard var components = URLComponents(string: "\(wsBase)/api/v1/sessions/ws") else {
            throw GatewayError.invalidUrl("\(wsBase)/api/v1/sessions/ws")
        }
        components.queryItems = [URLQueryItem(name: "id", value: sessionId)]
        guard let url = components.url else {
            throw GatewayError.invalidUrl("\(wsBase)/api/v1/sessions/ws")
        }
        var request = URLRequest(url: url)
        if !token.isEmpty {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        return request
    }

    /// Opens a bidirectional RFC 6455 WebSocket stream to one live PTY session.
    public func connectTerminalWs(sessionId: String) throws -> TerminalSocket {
        let request = try makeTerminalWsRequest(sessionId: sessionId)
        return TerminalSocket(task: session.webSocketTask(with: request))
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

    public func settleThread(threadId: String) async throws -> ThreadRecord {
        let data = try await postData("/api/v1/threads/settle", body: ["thread_id": threadId])
        return try decoder.decode(ThreadRecord.self, from: data)
    }

    public func unsettleThread(threadId: String) async throws -> ThreadRecord {
        let data = try await postData("/api/v1/threads/unsettle", body: ["thread_id": threadId])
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
            "default_agent_mode": settings.defaultAgentMode,
            "compaction_buffer_pct": settings.compactionBufferPct,
            "theme_slug": settings.themeSlug,
            "diff_mode": settings.diffMode,
            "show_thinking": settings.showThinking,
            "keymap_mode": settings.keymapMode,
            "two_phase_revert": settings.twoPhaseRevert,
            "voice_safety_gate": settings.voiceSafetyGate,
            "roam_start_app": settings.roamStartApp,
            "roam_chat_mode_default": settings.roamChatModeDefault,
            "roam_transcript_detail_level": settings.roamTranscriptDetailLevel,
            "roam_text_zoom_pct": settings.roamTextZoomPct,
            "roam_show_all_things": settings.roamShowAllThings,
            "roam_place_inherit_default": settings.roamPlaceInheritDefault,
            "roam_public_hosts": settings.roamPublicHosts,
            "roam_a2a_enabled": settings.roamA2aEnabled,
            "roam_canvas_follow_enabled": settings.roamCanvasFollowEnabled,
            "roam_widgets_sandbox_only": settings.roamWidgetsSandboxOnly,
            "roam_backup_target": settings.roamBackupTarget,
            "roam_onboarding_completed": settings.roamOnboardingCompleted,
            "project_scoped": projectScoped,
            "trusted_workspace": !projectScoped,
        ]
        let data = try await postData("/api/v1/settings/antigravity", body: body)
        return try decoder.decode(AntigravitySettings.self, from: data)
    }

    public func browserOpen(profile: String = "default") async throws {
        _ = try await postData("/api/v1/browser/open", body: [
            "profile": profile,
            "preview_proxy_only": true,
            "allow_downloads": false,
        ])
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

    public func browserAct(profile: String = "default", handle: String, frameEpoch: UInt64 = 0, actionJson: String = "{\"kind\":\"click\"}") async throws {
        _ = try await postData("/api/v1/browser/act", body: [
            "profile": profile,
            "target": [
                "handle": handle,
                "frame_epoch": frameEpoch,
                "role": "button",
                "accessible_name": "",
            ],
            "action_json": actionJson,
        ])
    }

    public func browserAddToChat(profile: String = "default", handle: String, frameEpoch: UInt64 = 0) async throws {
        _ = try await postData("/api/v1/browser/add-to-chat", body: [
            "profile": profile,
            "handle": handle,
            "frame_epoch": frameEpoch,
        ])
    }

    public func browserLogs(profile: String = "default") async throws -> Data {
        try await postData("/api/v1/browser/logs", body: [
            "profile": profile,
        ])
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

    private static func isForbiddenIPv4(_ o: [UInt8]) -> Bool {
        guard o.count == 4 else { return true }
        return o[0] == 0
            || o[0] == 10
            || o[0] == 127
            || (o[0] == 100 && (o[1] & 0xC0) == 64)
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 172 && (o[1] & 0xF0) == 16)
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            || (o[0] == 192 && o[1] == 168)
            || o[0] >= 224
    }

    private static func parseIPv4Octets(_ host: String) -> [UInt8]? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(4)
        for p in parts {
            guard !p.isEmpty, p.allSatisfy({ $0.isASCII && $0.isNumber }), let v = UInt8(p) else {
                return nil
            }
            out.append(v)
        }
        return out
    }

    private static func parseIPv6Segments(_ raw: String) -> [UInt16]? {
        var text = raw.lowercased()
        var tailIPv4: [UInt16] = []
        if let lastColon = text.lastIndex(of: ":"), text[text.index(after: lastColon)...].contains(".") {
            let v4Str = String(text[text.index(after: lastColon)...])
            guard let o = parseIPv4Octets(v4Str) else { return nil }
            tailIPv4 = [
                (UInt16(o[0]) << 8) | UInt16(o[1]),
                (UInt16(o[2]) << 8) | UInt16(o[3]),
            ]
            text = String(text[..<lastColon])
            if text.hasSuffix(":") {
                text += ":"
            }
        }
        let halves = text.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }
        func parsePart(_ s: String) -> [UInt16]? {
            if s.isEmpty { return [] }
            let toks = s.split(separator: ":", omittingEmptySubsequences: false)
            var out: [UInt16] = []
            for tok in toks {
                guard !tok.isEmpty, tok.count <= 4, let val = UInt16(tok, radix: 16) else { return nil }
                out.append(val)
            }
            return out
        }
        guard let left = parsePart(halves[0]) else { return nil }
        if halves.count == 1 {
            let all = left + tailIPv4
            return all.count == 8 ? all : nil
        }
        guard let right = parsePart(halves[1]) else { return nil }
        let filled = left.count + right.count + tailIPv4.count
        guard filled < 8 else { return nil }
        return left + Array(repeating: 0, count: 8 - filled) + right + tailIPv4
    }

    private static func isForbiddenRelayIpLiteral(_ hostNorm: String) -> Bool {
        if let v4 = parseIPv4Octets(hostNorm) {
            return isForbiddenIPv4(v4)
        }
        if let s = parseIPv6Segments(hostNorm) {
            let isUnspecified = s.allSatisfy { $0 == 0 }
            let isLoopback = s[0..<7].allSatisfy { $0 == 0 } && s[7] == 1
            let isUla = (s[0] & 0xFE00) == 0xFC00
            let isLinkLocal = (s[0] & 0xFFC0) == 0xFE80
            let isMulticast = (s[0] & 0xFF00) == 0xFF00
            let isV4Mapped = s[0..<5].allSatisfy { $0 == 0 } && s[5] == 0xFFFF
            if isV4Mapped {
                let o: [UInt8] = [
                    UInt8((s[6] >> 8) & 0xFF),
                    UInt8(s[6] & 0xFF),
                    UInt8((s[7] >> 8) & 0xFF),
                    UInt8(s[7] & 0xFF),
                ]
                return isForbiddenIPv4(o)
            }
            return isUnspecified || isLoopback || isUla || isLinkLocal || isMulticast
        }
        return false
    }

    private static func isInvisibleOrControl(_ scalar: Unicode.Scalar) -> Bool {
        let v = scalar.value
        return v <= 0x1F
            || (v >= 0x7F && v <= 0x9F)
            || v == 0x00AD
            || v == 0x034F
            || v == 0x061C
            || (v >= 0x115F && v <= 0x1160)
            || (v >= 0x200B && v <= 0x200F)
            || (v >= 0x2028 && v <= 0x202E)
            || (v >= 0x2060 && v <= 0x206F)
            || v == 0x3164
            || v == 0xFEFF
            || v == 0xFFA0
            || (v >= 0xE0000 && v <= 0xE007F)
    }

    public static func validateSelfHostedDeltaRelay(_ relayUrl: String) throws -> String {
        if relayUrl.unicodeScalars.contains(where: { isInvisibleOrControl($0) }) {
            throw GatewayError.invalidUrl("relay URL contains forbidden characters")
        }
        let trimmed = relayUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 2048 else {
            throw GatewayError.invalidUrl("relay URL must be 1..=2048 bytes")
        }
        if trimmed.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }) {
            throw GatewayError.invalidUrl("relay URL contains forbidden characters")
        }
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased()
        else {
            throw GatewayError.invalidUrl(relayUrl)
        }
        guard scheme == "https" || scheme == "wss" else {
            throw GatewayError.invalidUrl("relay URL must use https:// or wss://")
        }
        guard url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else {
            throw GatewayError.invalidUrl("credentialed or query-bearing relay URLs are refused")
        }
        if let rawAfterScheme = trimmed.components(separatedBy: "://").dropFirst().first {
            let authority = rawAfterScheme.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            if authority.contains("%") || authority.contains("@") || authority.contains("\\") {
                throw GatewayError.invalidUrl("invalid relay authority")
            }
        }
        let hostNorm = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .replacingOccurrences(of: #"\.+$"#, with: "", options: .regularExpression)
        if hostNorm.isEmpty {
            throw GatewayError.invalidUrl("invalid relay host")
        }
        if host.contains("..") || hostNorm.contains("..") {
            throw GatewayError.invalidUrl("invalid relay host")
        }
        if forbiddenDeltaCloudHosts.contains(where: { hostNorm == $0 || hostNorm.hasSuffix(".\($0)") }) {
            throw GatewayError.invalidUrl("proprietary Zed/Delta Cloud endpoints are refused")
        }
        if hostNorm == "localhost" || hostNorm.hasSuffix(".localhost") || isForbiddenRelayIpLiteral(hostNorm) {
            throw GatewayError.invalidUrl("loopback, private, link-local, or reserved IP relay hosts are refused")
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

    public func fetchCollabPeerCursors(roomId: String = "") async throws -> CollabPeerCursorsResponse {
        let trimmed = roomId.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            guard trimmed.count <= 128,
                  trimmed != ".",
                  trimmed != "..",
                  !trimmed.contains(".."),
                  trimmed.unicodeScalars.allSatisfy({
                      ($0.value >= 0x30 && $0.value <= 0x39)
                          || ($0.value >= 0x41 && $0.value <= 0x5A)
                          || ($0.value >= 0x61 && $0.value <= 0x7A)
                          || $0 == "-" || $0 == "_" || $0 == "."
                  })
            else {
                throw GatewayError.invalidUrl("invalid room_id")
            }
        }
        let path = trimmed.isEmpty
            ? "/api/v1/daemon/collab/cursors"
            : "/api/v1/daemon/collab/cursors?room_id=\(trimmed)"
        let data = try await getData(path)
        return try decoder.decode(CollabPeerCursorsResponse.self, from: data)
    }

    public func meshStatus() async throws -> MeshStatusResponse {
        try decoder.decode(MeshStatusResponse.self, from: await getData("/api/v1/mesh/status"))
    }

    public func meshPeers() async throws -> MeshPeersResponse {
        try decoder.decode(MeshPeersResponse.self, from: await getData("/api/v1/mesh/peers"))
    }

    public func enableMesh() async throws -> MeshStatusResponse {
        try ensureWritable()
        let data = try await postData("/api/v1/mesh/enable", body: [:])
        return try decoder.decode(MeshStatusResponse.self, from: data)
    }

    public func disableMesh() async throws -> MeshStatusResponse {
        try ensureWritable()
        let data = try await postData("/api/v1/mesh/disable", body: [:])
        return try decoder.decode(MeshStatusResponse.self, from: data)
    }

    public func pauseMesh(durationSecs: UInt64 = 900) async throws -> MeshStatusResponse {
        try ensureWritable()
        guard (1...86_400).contains(durationSecs) else {
            throw GatewayError.httpStatus(400, "duration_secs must be between 1 and 86400")
        }
        let data = try await postData("/api/v1/mesh/pause", body: ["duration_secs": durationSecs])
        return try decoder.decode(MeshStatusResponse.self, from: data)
    }

    public func identityStatus() async throws -> IdentityStatusResponse {
        try decoder.decode(IdentityStatusResponse.self, from: await getData("/api/v1/identity/status"))
    }

    public func initIdentity(
        deviceLabel: String,
        exportRecoveryKit: Bool = true
    ) async throws -> IdentityInitResponse {
        try ensureWritable()
        let data = try await postData("/api/v1/identity/init", body: [
            "device_label": deviceLabel,
            "export_recovery_kit": exportRecoveryKit,
        ])
        return try decoder.decode(IdentityInitResponse.self, from: data)
    }

    public func unlinkIdentity() async throws -> IdentityUnlinkResponse {
        try ensureWritable()
        let data = try await postData("/api/v1/identity/unlink", body: [:])
        return try decoder.decode(IdentityUnlinkResponse.self, from: data)
    }

    public func identityDevices() async throws -> IdentityDeviceListResponse {
        try ensureWritable()
        return try decoder.decode(IdentityDeviceListResponse.self, from: await getData("/api/v1/identity/devices"))
    }

    public static func identityDeviceAddBody(
        nodeIdHex: String,
        deviceLabel: String,
        surfaceKind: IdentitySurfaceKind = .mobile,
        vaultMask: UInt8? = nil
    ) -> [String: Any] {
        var body: [String: Any] = [
            "node_id_hex": nodeIdHex,
            "device_label": deviceLabel,
            "surface_kind": Int(surfaceKind.rawValue),
        ]
        if let vaultMask { body["vault_mask"] = Int(vaultMask) }
        return body
    }

    public static func identityVaultSyncBody(
        vaultId: IdentityVaultId? = nil,
        actorSurface: IdentitySurfaceKind? = .mobile,
        writeIntent: Bool = false
    ) -> [String: Any] {
        var body: [String: Any] = ["write_intent": writeIntent]
        if let vaultId { body["vault_id"] = Int(vaultId.rawValue) }
        if let actorSurface { body["actor_surface"] = Int(actorSurface.rawValue) }
        return body
    }

    public func addIdentityDevice(
        nodeIdHex: String,
        deviceLabel: String,
        surfaceKind: IdentitySurfaceKind = .mobile,
        vaultMask: UInt8? = nil
    ) async throws -> IdentityDeviceAddResponse {
        try ensureWritable()
        let body = Self.identityDeviceAddBody(
            nodeIdHex: nodeIdHex,
            deviceLabel: deviceLabel,
            surfaceKind: surfaceKind,
            vaultMask: vaultMask
        )
        let data = try await postData("/api/v1/identity/devices/add", body: body)
        return try decoder.decode(IdentityDeviceAddResponse.self, from: data)
    }

    public func revokeIdentityDevice(
        nodeIdHex: String,
        reason: String? = "mobile-revoke"
    ) async throws -> IdentityDeviceRevokeResponse {
        try ensureWritable()
        var body: [String: Any] = ["node_id_hex": nodeIdHex]
        if let reason { body["reason"] = reason }
        let data = try await postData("/api/v1/identity/devices/revoke", body: body)
        return try decoder.decode(IdentityDeviceRevokeResponse.self, from: data)
    }

    public func linkTvDevice(
        pairingCode: String,
        deviceLabel: String,
        tvNodeIdHex: String? = nil
    ) async throws -> IdentityLinkTvResponse {
        try ensureWritable()
        var body: [String: Any] = [
            "pairing_code": pairingCode,
            "device_label": deviceLabel,
        ]
        if let tvNodeIdHex { body["tv_node_id_hex"] = tvNodeIdHex }
        let data = try await postData("/api/v1/identity/link-tv", body: body)
        return try decoder.decode(IdentityLinkTvResponse.self, from: data)
    }

    public func exportIdentityRecovery() async throws -> IdentityRecoveryExportResponse {
        try ensureWritable()
        return try decoder.decode(
            IdentityRecoveryExportResponse.self,
            from: await getData("/api/v1/identity/recovery/export")
        )
    }

    public func syncIdentityVaults(
        vaultId: IdentityVaultId? = nil,
        actorSurface: IdentitySurfaceKind? = .mobile,
        writeIntent: Bool = false
    ) async throws -> IdentityVaultSyncResponse {
        try ensureWritable()
        let body = Self.identityVaultSyncBody(
            vaultId: vaultId,
            actorSurface: actorSurface,
            writeIntent: writeIntent
        )
        let data = try await postData("/api/v1/identity/sync", body: body)
        return try decoder.decode(IdentityVaultSyncResponse.self, from: data)
    }

    public static func identityRecoveryRotateBody(
        newPkRecX25519Hex: String,
        minEnvelopeVer: UInt16 = 1,
        activeSecretProviders: [String] = []
    ) -> [String: Any] {
        [
            "new_pk_rec_x25519_hex": newPkRecX25519Hex,
            "min_envelope_ver": Int(minEnvelopeVer),
            "active_secret_providers": activeSecretProviders,
        ]
    }

    public static func identityVaultPurgeChunkBody(
        vaultEpoch: UInt64,
        chunkHashHex: String
    ) -> [String: Any] {
        [
            "vault_epoch": vaultEpoch,
            "chunk_hash_hex": chunkHashHex,
        ]
    }

    public static func identityPolicyApplyBody(
        vaultEpoch: UInt64,
        policyDigestHex: String,
        approvalReceiptJson: String? = nil
    ) throws -> [String: Any] {
        var body: [String: Any] = [
            "vault_epoch": vaultEpoch,
            "policy_digest_hex": policyDigestHex,
        ]
        if let approvalReceiptJson {
            let obj = try JSONSerialization.jsonObject(with: Data(approvalReceiptJson.utf8))
            guard let dict = obj as? [String: Any] else {
                throw GatewayError.invalidResponse
            }
            body["approval_receipt"] = dict
        }
        return body
    }

    public func rotateIdentityRecovery(
        newPkRecX25519Hex: String,
        minEnvelopeVer: UInt16 = 1,
        activeSecretProviders: [String] = []
    ) async throws -> IdentityRecoveryRotateResponse {
        try ensureWritable()
        let body = Self.identityRecoveryRotateBody(
            newPkRecX25519Hex: newPkRecX25519Hex,
            minEnvelopeVer: minEnvelopeVer,
            activeSecretProviders: activeSecretProviders
        )
        let data = try await postData("/api/v1/identity/recovery/rotate", body: body)
        return try decoder.decode(IdentityRecoveryRotateResponse.self, from: data)
    }

    public func purgeIdentityVaultChunk(
        vaultEpoch: UInt64,
        chunkHashHex: String
    ) async throws -> IdentityVaultPurgeChunkResponse {
        try ensureWritable()
        let body = Self.identityVaultPurgeChunkBody(
            vaultEpoch: vaultEpoch,
            chunkHashHex: chunkHashHex
        )
        let data = try await postData("/api/v1/identity/vault/purge", body: body)
        return try decoder.decode(IdentityVaultPurgeChunkResponse.self, from: data)
    }

    public func applyIdentityPolicyVault(
        vaultEpoch: UInt64,
        policyDigestHex: String,
        approvalReceiptJson: String? = nil
    ) async throws -> IdentityPolicyApplyResponse {
        try ensureWritable()
        let body = try Self.identityPolicyApplyBody(
            vaultEpoch: vaultEpoch,
            policyDigestHex: policyDigestHex,
            approvalReceiptJson: approvalReceiptJson
        )
        let data = try await postData("/api/v1/identity/policy/apply", body: body)
        return try decoder.decode(IdentityPolicyApplyResponse.self, from: data)
    }

    public func bindIdentityFederation(
        jwt: String,
        jwksJson: String,
        expectedIssuer: String,
        expectedAudience: String,
        expectedDidWeb: String? = nil,
        actorSurface: IdentitySurfaceKind? = .mobile,
        sourceTrustRank: UInt8 = 4
    ) async throws -> IdentityFederationBindResponse {
        try ensureWritable()
        var body: [String: Any] = [
            "jwt": jwt,
            "jwks_json": jwksJson,
            "expected_issuer": expectedIssuer,
            "expected_audience": expectedAudience,
            "source_trust_rank": Int(sourceTrustRank),
        ]
        if let expectedDidWeb { body["expected_did_web"] = expectedDidWeb }
        if let actorSurface { body["actor_surface"] = Int(actorSurface.rawValue) }
        let data = try await postData("/api/v1/identity/federation/bind", body: body)
        return try decoder.decode(IdentityFederationBindResponse.self, from: data)
    }

    public func listIdentityFederation() async throws -> IdentityFederationListResponse {
        try ensureWritable()
        return try decoder.decode(
            IdentityFederationListResponse.self,
            from: await getData("/api/v1/identity/federation/list")
        )
    }

    public func revokeIdentityFederation(attestationIdHex: String) async throws -> IdentityFederationRevokeResponse {
        try ensureWritable()
        let data = try await postData(
            "/api/v1/identity/federation/revoke",
            body: ["attestation_id_hex": attestationIdHex]
        )
        return try decoder.decode(IdentityFederationRevokeResponse.self, from: data)
    }

    public func listIdentityProfiles() async throws -> IdentityProfileListResponse {
        try ensureWritable()
        return try decoder.decode(
            IdentityProfileListResponse.self,
            from: await getData("/api/v1/identity/profiles")
        )
    }

    public func getIdeState() async throws -> IdeStateSummary {
        let data = try await getData("/api/v1/ide/state")
        return try decoder.decode(IdeStateSummary.self, from: data)
    }

    public func importVsCodeConfig() async throws -> IdeImportResult {
        let data = try await postData("/api/v1/ide/import-vscode", body: [:])
        return try decoder.decode(IdeImportResult.self, from: data)
    }

    /// Reads rolling-window quota summary (`GET /api/v1/quota/summary`, allowed in TV kiosk mode).
    public func fetchQuotaSummary() async throws -> QuotaSummaryDto {
        try decoder.decode(QuotaSummaryDto.self, from: await getData("/api/v1/quota/summary"))
    }

    /// Reads non-PII credential pool status (`GET /api/v1/auth/pool`, allowed in TV kiosk mode).
    public func fetchPoolStatus() async throws -> PoolStatusDto {
        try decoder.decode(PoolStatusDto.self, from: await getData("/api/v1/auth/pool"))
    }

    /// Reads offline host discovery status (`GET /api/v1/host-discovery/status`, blocked in TV kiosk mode).
    public func fetchHostDiscoveryStatus() async throws -> HostDiscoveryStatusDto {
        try ensureWritable()
        return try decoder.decode(
            HostDiscoveryStatusDto.self,
            from: await getData("/api/v1/host-discovery/status")
        )
    }

    /// Triggers an offline host discovery rescan (`POST /api/v1/host-discovery/rescan`, blocked in TV kiosk mode).
    public func rescanHostDiscovery() async throws -> HostDiscoveryStatusDto {
        try ensureWritable()
        let data = try await postData("/api/v1/host-discovery/rescan", body: [:])
        return try decoder.decode(HostDiscoveryStatusDto.self, from: data)
    }

    /// Explains resolved configuration provenance (`POST /api/v1/config/explain`, blocked in TV kiosk mode).
    public func explainConfig(keys: [String] = []) async throws -> ConfigExplainRespDto {
        try ensureWritable()
        guard keys.count <= 64 else {
            throw GatewayError.invalidResponse
        }
        let data = try await postData("/api/v1/config/explain", body: ["keys": keys])
        return try decoder.decode(ConfigExplainRespDto.self, from: data)
    }

    /// Reads opt-in offline session usage rollups (`GET /api/v1/host-discovery/usage`, blocked in TV kiosk mode).
    public func fetchHostUsageRollup() async throws -> HostUsageRollupRespDto {
        try ensureWritable()
        return try decoder.decode(
            HostUsageRollupRespDto.self,
            from: await getData("/api/v1/host-discovery/usage")
        )
    }

    /// Triggers an opt-in offline session usage rollup rescan (`POST /api/v1/host-discovery/usage/rescan`, blocked in TV kiosk mode).
    public func rescanHostUsageRollup() async throws -> HostUsageRollupRespDto {
        try ensureWritable()
        let data = try await postData("/api/v1/host-discovery/usage/rescan", body: [:])
        return try decoder.decode(HostUsageRollupRespDto.self, from: data)
    }

    /// Executes an operator credential pool action (`POST /api/v1/auth/pool/action`, blocked in TV kiosk mode).
    public func runPoolAction(
        action: String,
        provider: String,
        accountFp: String,
        trustRing: String? = nil,
        scope: String? = nil,
        sessionId: String? = nil
    ) async throws -> PoolActionResp {
        try ensureWritable()
        var body: [String: Any] = [
            "action": action,
            "provider": provider,
            "account_fp": accountFp,
            "surface_kind": "mobile",
        ]
        if let trustRing { body["trust_ring"] = trustRing }
        if let scope { body["scope"] = scope }
        if let sessionId { body["session_id"] = sessionId }
        let data = try await postData("/api/v1/auth/pool/action", body: body)
        return try decoder.decode(PoolActionResp.self, from: data)
    }

    /// Checks or applies a unified patch against a confined worktree (`POST /api/v1/worktrees/apply-patch`).
    public func applyWorktreePatch(
        worktreeId: String,
        patch: String,
        checkOnly: Bool = false
    ) async throws -> ApplyPatchResp {
        try ensureWritable()
        let body: [String: Any] = [
            "worktree_id": worktreeId,
            "patch": patch,
            "check_only": checkOnly,
        ]
        let data = try await postData("/api/v1/worktrees/apply-patch", body: body)
        return try decoder.decode(ApplyPatchResp.self, from: data)
    }

    /// Lists confined worktree files (`GET /api/v1/files`, kiosk-compatible).
    public func listWorkspaceFiles(worktreeId: String? = nil) async throws -> [WorkspaceFileListItemDto] {
        var query: [String: String] = [:]
        if let worktreeId { query["worktree_id"] = worktreeId }
        let data = try await getData("/api/v1/files", query: query)
        struct DirPayload: Codable {
            let entries: [WorkspaceFileListItemDto]?
        }
        let decoded = try decoder.decode(DirPayload.self, from: data)
        return decoded.entries ?? []
    }

    /// Lists confined worktree files via daemon RPC (`POST /api/v1/files/list`).
    public func listWorkspaceFilesPost(
        worktreeId: String? = nil,
        relDir: String = "",
        limit: UInt16 = 256
    ) async throws -> [WorkspaceFileListItemDto] {
        let body: [String: Any] = [
            "worktree_id": worktreeId ?? "",
            "rel_dir": relDir,
            "limit": Int(limit),
        ]
        let data = try await postData("/api/v1/files/list", body: body)
        struct DirPayload: Codable {
            let entries: [WorkspaceFileListItemDto]?
        }
        let decoded = try decoder.decode(DirPayload.self, from: data)
        return decoded.entries ?? []
    }

    /// Reads one confined text file page (`POST /api/v1/files/read`, `<= 48 KiB`).
    public func readWorkspaceFile(
        relPath: String,
        worktreeId: String? = nil,
        offsetBytes: UInt64 = 0,
        maxBytes: UInt32 = 48 * 1024
    ) async throws -> WorkspaceFileReadResponse {
        let body: [String: Any] = [
            "worktree_id": worktreeId ?? "",
            "rel_path": relPath,
            "offset": offsetBytes,
            "max_bytes": Int(min(maxBytes, 48 * 1024)),
        ]
        let data = try await postData("/api/v1/files/read", body: body)
        return try decoder.decode(WorkspaceFileReadResponse.self, from: data)
    }

    /// Verifies a device-signed approval assertion via `POST /api/v1/approvals/device-check`.
    public func checkDeviceApproval(
        deviceId: [UInt8],
        requestId: [UInt8],
        nonce: [UInt8],
        sigDer: [UInt8]
    ) async throws -> DeviceApprovalCheckResponse {
        let body: [String: Any] = [
            "device_id": deviceId.map(Int.init),
            "request_id": requestId.map(Int.init),
            "nonce": nonce.map(Int.init),
            "sig_der": sigDer.map(Int.init),
        ]
        let data = try await postData("/api/v1/approvals/device-check", body: body)
        return try decoder.decode(DeviceApprovalCheckResponse.self, from: data)
    }

    /// Downloads `GET /api/v1/media/blob` (`<= 10 MiB`) into a `0600` app-sandbox temp file.
    public func fetchMediaBlob(
        relPath: String,
        worktreeId: String? = nil,
        tempDirectory: URL? = nil
    ) async throws -> MediaBlobHandle {
        var query: [String: String] = ["rel_path": relPath]
        if let worktreeId, !worktreeId.isEmpty {
            query["worktree_id"] = worktreeId
        }
        var request = URLRequest(url: try makeUrl("/api/v1/media/blob", query: query))
        request.httpMethod = "GET"
        if !token.isEmpty {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw GatewayError.invalidResponse
        }
        guard (200..<300).contains(http.statusCode) else {
            throw GatewayError.httpStatus(http.statusCode, String(decoding: data, as: UTF8.self))
        }
        guard data.count <= Self.maxMediaBlobBytes else {
            throw GatewayError.httpStatus(413, "media blob exceeds 10 MiB cap")
        }
        let contentType = http.value(forHTTPHeaderField: "Content-Type") ?? "application/octet-stream"
        let dir = tempDirectory
            ?? FileManager.default.temporaryDirectory.appendingPathComponent("srx-media-tmp", isDirectory: true)
        let fm = FileManager.default
        try fm.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let ext = (relPath as NSString).pathExtension
        let fileName = ext.isEmpty ? UUID().uuidString : "\(UUID().uuidString).\(ext)"
        let fileUrl = dir.appendingPathComponent(fileName)
        try data.write(to: fileUrl, options: [.atomic])
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileUrl.path)
        return MediaBlobHandle(
            relPath: relPath,
            contentType: contentType,
            byteCount: data.count,
            localFileUrl: fileUrl
        )
    }

    /// Reads background task summary (`GET /api/v1/tasks/summary`, allowed in TV kiosk mode).
    public func fetchBgTasksSummary(
        includeCompleted: Bool = false,
        limit: UInt16 = 64
    ) async throws -> BgTasksSummaryDto {
        let query: [String: String] = [
            "include_completed": includeCompleted ? "true" : "false",
            "limit": String(max(1, min(limit, 512))),
        ]
        return try decoder.decode(BgTasksSummaryDto.self, from: await getData("/api/v1/tasks/summary", query: query))
    }

    /// Reads lazy `srx-webview` worker health (`GET /api/v1/workers/health`, allowed in TV kiosk mode).
    public func fetchWorkerHealth() async throws -> WorkerHealthDto {
        try decoder.decode(WorkerHealthDto.self, from: await getData("/api/v1/workers/health"))
    }

    /// Requests lazy `srx-webview` worker restart (`POST /api/v1/workers/restart`, blocked in TV kiosk mode).
    public func restartWorker(resetCircuitBreaker: Bool = false) async throws -> WorkerRestartRespDto {
        try ensureWritable()
        let data = try await postData(
            "/api/v1/workers/restart",
            body: ["reset_circuit_breaker": resetCircuitBreaker]
        )
        return try decoder.decode(WorkerRestartRespDto.self, from: data)
    }

    /// Requests confined workspace media metadata (`POST /api/v1/media/open`, blocked in TV kiosk mode).
    public func openWorkspaceMedia(
        worktreeId: String = "",
        relPath: String
    ) async throws -> MediaOpenRespDto {
        try ensureWritable()
        let data = try await postData(
            "/api/v1/media/open",
            body: ["worktree_id": worktreeId, "rel_path": relPath]
        )
        return try decoder.decode(MediaOpenRespDto.self, from: data)
    }

    /// Dispatches an active plugin UI slot action (`POST /api/v1/plugins/slot-action`, blocked in TV kiosk mode).
    public func invokePluginSlotAction(
        pluginId: String,
        slotId: String,
        actionId: String,
        payloadJson: String? = nil
    ) async throws -> PluginUiSlotActionRespDto {
        try ensureWritable()
        var body: [String: Any] = [
            "plugin_id": pluginId,
            "slot_id": slotId,
            "action_id": actionId,
        ]
        if let payloadJson { body["payload_json"] = payloadJson }
        let data = try await postData("/api/v1/plugins/slot-action", body: body)
        return try decoder.decode(PluginUiSlotActionRespDto.self, from: data)
    }

    /// Lists Roam Places & Things (`GET /api/v1/roam/places`).
    public func fetchRoamPlaces(includeArchived: Bool = false, includeConfigThings: Bool = false) async throws -> Data {
        var params: [String] = []
        if includeArchived { params.append("include_archived=1") }
        if includeConfigThings { params.append("all=1") }
        let path = params.isEmpty ? "/api/v1/roam/places" : "/api/v1/roam/places?\(params.joined(separator: "&"))"
        return try await getData(path)
    }

    /// Lists Roam Unified Inbox requests (`GET /api/v1/roam/inbox`).
    public func fetchRoamInbox() async throws -> [RoamInboxItemDto] {
        try decoder.decode([RoamInboxItemDto].self, from: await getData("/api/v1/roam/inbox"))
    }

    /// Creates a scoped Roam Invite link (`POST /api/v1/roam/invites`, blocked in TV kiosk mode).
    public func createRoamInvite(
        scopePlaceId: String = "global",
        role: UInt8 = 2,
        ttlSecs: UInt64 = 3600,
        maxUses: UInt32 = 0
    ) async throws -> RoamInviteDto {
        try ensureWritable()
        let data = try await postData(
            "/api/v1/roam/invites",
            body: [
                "scope_place_id": scopePlaceId,
                "role": role,
                "ttl_secs": ttlSecs,
                "max_uses": maxUses,
                "is_tv_kiosk": false,
            ]
        )
        return try decoder.decode(RoamInviteDto.self, from: data)
    }

    /// Resolves a Roam Inbox request (`POST /api/v1/roam/inbox/respond`, blocked in TV kiosk mode).
    public func respondRoamInbox(requestId: String, decision: String, responseText: String = "") async throws -> Data {
        try ensureWritable()
        return try await postData(
            "/api/v1/roam/inbox/respond",
            body: [
                "request_id": requestId,
                "decision": decision,
                "response_text": responseText,
                "is_tv_kiosk": false,
            ]
        )
    }

    /// Lists discovered Roam plugins (`GET /api/v1/roam/plugins`).
    public func fetchRoamPlugins() async throws -> Data {
        try await getData("/api/v1/roam/plugins")
    }

    /// Toggles an optional Roam plugin (`POST /api/v1/roam/plugins/toggle`, blocked in TV kiosk mode).
    public func toggleRoamPlugin(name: String, enabled: Bool) async throws -> Data {
        try ensureWritable()
        return try await postData(
            "/api/v1/roam/plugins/toggle",
            body: [
                "name": name,
                "enabled": enabled,
                "is_tv_kiosk": false,
            ]
        )
    }

    /// Lists scoped Roam invites (`GET /api/v1/roam/invites`, blocked in TV kiosk mode).
    public func fetchRoamInvites() async throws -> [RoamInviteDto] {
        try ensureWritable()
        let data = try await getData("/api/v1/roam/invites")
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let arr = obj["invites"],
           let raw = try? JSONSerialization.data(withJSONObject: arr) {
            return (try? decoder.decode([RoamInviteDto].self, from: raw)) ?? []
        }
        return []
    }

    /// Revokes a scoped Roam invite (`POST /api/v1/roam/invites/revoke`, blocked in TV kiosk mode).
    public func revokeRoamInvite(inviteId: String) async throws -> Data {
        try ensureWritable()
        return try await postData(
            "/api/v1/roam/invites/revoke",
            body: [
                "invite_id": inviteId,
                "is_tv_kiosk": false,
            ]
        )
    }

    /// Reloads Roam plugins without restarting `srxd` (`POST /api/v1/roam/plugins/apply`, blocked in TV kiosk mode).
    public func applyRoamPlugins() async throws -> Data {
        try ensureWritable()
        return try await postData("/api/v1/roam/plugins/apply", body: [:])
    }

    /// Fetches live Steps and 6-tab Session Info (`POST /api/v1/roam/steps`).
    public func fetchRoamStepsInfo(sessionId: String = "default") async throws -> RoamStepsInfoDto {
        let data = try await postData("/api/v1/roam/steps", body: ["session_id": sessionId])
        return try decoder.decode(RoamStepsInfoDto.self, from: data)
    }

    /// Syncs or resets 12-step onboarding state (`POST /api/v1/roam/onboarding`, blocked in TV kiosk mode).
    public func syncRoamOnboarding(completedMask: UInt32, currentStep: UInt8, reset: Bool = false) async throws -> RoamOnboardingDto {
        try ensureWritable()
        let data = try await postData(
            "/api/v1/roam/onboarding",
            body: [
                "profile_id": "default",
                "completed_mask": completedMask,
                "current_step": currentStep,
                "dismissed": false,
                "reset": reset,
                "updated_ns": 0,
            ]
        )
        return try decoder.decode(RoamOnboardingDto.self, from: data)
    }

    /// Lists or mutates Roam collaborative canvas ops (`POST /api/v1/roam/canvas`, blocked in TV kiosk mode).
    public func canvasOp(placeId: String = "global", action: String = "list", text: String = "", tool: Int = 5) async throws -> [RoamCanvasOpDto] {
        try ensureWritable()
        var payload = ""
        if !text.isEmpty,
           let encoded = try? JSONSerialization.data(withJSONObject: ["text": text]),
           let json = String(data: encoded, encoding: .utf8) {
            payload = json
        }
        let data = try await postData(
            "/api/v1/roam/canvas",
            body: [
                "place_id": placeId,
                "author_id": "apple-mobile",
                "action": action,
                "tool": tool,
                "payload_json": payload,
                "is_tv_kiosk": false,
            ]
        )
        return try decoder.decode([RoamCanvasOpDto].self, from: data)
    }

    /// Lists Roam collaborative canvas ops (`POST /api/v1/roam/canvas` with `action: "list"`, allowed on TV kiosk).
    public func listRoamCanvasOps(placeId: String = "global") async throws -> [RoamCanvasOpDto] {
        let data = try await postData(
            "/api/v1/roam/canvas",
            body: [
                "place_id": placeId,
                "author_id": "apple-mobile",
                "action": "list",
                "tool": 5,
                "payload_json": "",
                "is_tv_kiosk": tvKiosk,
            ]
        )
        return try decoder.decode([RoamCanvasOpDto].self, from: data)
    }

    /// Searches scrubbed committed Roam messages (`POST /api/v1/roam/search`).
    public func searchRoamMessages(query: String, placeId: String? = nil) async throws -> [RoamMessageHitDto] {
        var body: [String: Any] = [
            "query": query,
            "limit": 20,
        ]
        if let placeId = placeId, !placeId.isEmpty {
            body["place_id"] = placeId
        }
        let data = try await postData("/api/v1/roam/search", body: body)
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let arr = obj["hits"],
           let raw = try? JSONSerialization.data(withJSONObject: arr) {
            return (try? decoder.decode([RoamMessageHitDto].self, from: raw)) ?? []
        }
        return []
    }

    /// Redeems a scoped invite slug (`POST /api/v1/roam/invites/redeem`, blocked in TV kiosk mode).
    public func redeemRoamInvite(slug: String, principalId: String) async throws -> Data {
        try ensureWritable()
        return try await postData(
            "/api/v1/roam/invites/redeem",
            body: [
                "place_id": "global",
                "principal_id": principalId,
                "principal_kind": "person",
                "role": 2,
                "invite_slug": slug,
                "is_tv_kiosk": false,
            ]
        )
    }

    /// Creates a pending Unified Request Inbox item (`POST /api/v1/roam/inbox/respond`, blocked in TV kiosk mode).
    public func createRoamInboxRequest(title: String, kind: UInt8 = 0, placeId: String = "global") async throws -> Data {
        try ensureWritable()
        return try await postData(
            "/api/v1/roam/inbox/respond",
            body: [
                "request_id": "",
                "decision": "create",
                "title": title,
                "kind": kind,
                "place_id": placeId,
                "is_tv_kiosk": false,
            ]
        )
    }

    /// Fetches live Roam presence members (`POST /api/v1/roam/presence`).
    public func fetchRoamPresence(sessionId: String = "default") async throws -> [RoamPresenceDto] {
        let data = try await postData("/api/v1/roam/presence", body: ["session_id": sessionId])
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let arr = obj["members"],
           let raw = try? JSONSerialization.data(withJSONObject: arr) {
            return (try? decoder.decode([RoamPresenceDto].self, from: raw)) ?? []
        }
        return []
    }

    /// Reads plugin documentation outline, section, or body (`POST /api/v1/roam/docs`).
    public func fetchRoamDocs(doc: String? = nil, outline: Bool = false, section: String? = nil) async throws -> RoamDocsRespDto {
        var body: [String: Any] = ["outline": outline]
        if let doc, !doc.isEmpty {
            body["doc"] = doc
        }
        if let section, !section.isEmpty {
            body["section"] = section
        }
        let data = try await postData("/api/v1/roam/docs", body: body)
        return try decoder.decode(RoamDocsRespDto.self, from: data)
    }

    /// Creates a scrubbed transcript-preserving handoff (`POST /api/v1/roam/handoff`, blocked in TV kiosk mode).
    public func handoffRoamSession(sessionId: String = "default", summary: String) async throws -> Data {
        try ensureWritable()
        return try await postData(
            "/api/v1/roam/handoff",
            body: [
                "session_id": sessionId,
                "summary": summary,
                "is_tv_kiosk": false,
            ]
        )
    }

    /// Checks this mobile participant into Roam presence (`POST /api/v1/roam/presence`, blocked in TV kiosk mode).
    public func joinRoamPresence(displayName: String = "Mobile", sessionId: String = "default") async throws -> Data {
        try ensureWritable()
        return try await postData(
            "/api/v1/roam/presence",
            body: [
                "session_id": sessionId,
                "member": [
                    "principal_id": "mobile-\(displayName.lowercased())",
                    "display_name": displayName,
                    "is_agent": false,
                    "role": 2,
                    "last_seen_ns": 0,
                ],
            ]
        )
    }

    /// Creates a Roam place (`POST /api/v1/roam/places`, blocked in TV kiosk mode).
    public func createRoamPlace(placeId: String, title: String, parentId: String = "global") async throws -> Data {
        try ensureWritable()
        return try await postData("/api/v1/roam/places", body: [
            "place_id": placeId, "parent_id": parentId, "kind": 1, "title": title,
            "private_flag": false, "inherit_things": true, "pinned": false, "archived": false, "updated_ns": 0,
        ])
    }

    /// Archives or restores a Roam place (`POST /api/v1/roam/places/archive`, blocked in TV kiosk mode).
    public func archiveRoamPlace(placeId: String, restore: Bool = false) async throws -> Data {
        try ensureWritable()
        return try await postData("/api/v1/roam/places/archive", body: [
            "place_id": placeId, "restore": restore, "is_tv_kiosk": false,
        ])
    }

    /// Creates or updates a Roam thing (`POST /api/v1/roam/things`, blocked in TV kiosk mode).
    public func upsertRoamThing(thingId: String, placeId: String, title: String, kind: String = "document") async throws -> Data {
        try ensureWritable()
        let kindCode: Int = kind == "instructions" ? 3 : (kind == "widget" ? 2 : (kind == "canvas" ? 1 : 0))
        let payloadJson: String
        if kind == "instructions",
           let data = try? JSONSerialization.data(withJSONObject: ["body": title]),
           let encoded = String(data: data, encoding: .utf8)
        {
            payloadJson = encoded
        } else {
            payloadJson = "{}"
        }
        return try await postData("/api/v1/roam/things", body: [
            "thing_id": thingId, "place_id": placeId, "kind": kindCode, "inherit_mode": 1,
            "title": title, "payload_json": payloadJson, "updated_ns": 0,
        ])
    }

    /// Records a Roam read mark (`POST /api/v1/roam/read-mark`, blocked in TV kiosk mode).
    public func markRoamRead(sessionId: String = "default", principalId: String = "mobile-ios") async throws -> Data {
        try ensureWritable()
        let ns = Int64(Date().timeIntervalSince1970 * 1_000_000_000)
        return try await postData("/api/v1/roam/read-mark", body: [
            "session_id": sessionId, "principal_id": principalId, "last_answered_ns": ns,
        ])
    }

    /// Checks this mobile participant out of Roam presence (`POST /api/v1/roam/presence`, blocked in TV kiosk mode).
    public func leaveRoamPresence(sessionId: String = "default", principalId: String = "mobile-ios") async throws -> Data {
        try ensureWritable()
        return try await postData("/api/v1/roam/presence", body: [
            "session_id": sessionId,
            "member": ["principal_id": principalId, "display_name": "", "is_agent": false, "role": 2, "last_seen_ns": -1],
        ])
    }

    /// Moves a Roam place to a new parent (`POST /api/v1/roam/places/move`, blocked in TV kiosk mode).
    public func moveRoamPlace(placeId: String, targetParentId: String = "global", dryRun: Bool = false) async throws -> Data {
        try ensureWritable()
        return try await postData("/api/v1/roam/places/move", body: [
            "place_id": placeId, "target_parent_id": targetParentId, "dry_run": dryRun, "is_tv_kiosk": false,
        ])
    }

    /// Sets a principal's role inside a Roam place (`POST /api/v1/roam/roles`, blocked in TV kiosk mode).
    public func setRoamRole(placeId: String, principalId: String, role: Int = 2) async throws -> Data {
        try ensureWritable()
        return try await postData("/api/v1/roam/roles", body: [
            "place_id": placeId, "principal_id": principalId, "principal_kind": "person", "role": role, "is_tv_kiosk": false,
        ])
    }
}
