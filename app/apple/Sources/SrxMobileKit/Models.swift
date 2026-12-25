import Foundation

/// Git worktree record returned by `srx-relay gateway`.
public struct WorktreeRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let slug: String
    public let branch: String
    public let path: String
    public let baseRef: String
    public let cardState: String

    enum CodingKeys: String, CodingKey {
        case id, slug, branch, path
        case baseRef = "base_ref"
        case cardState = "card_state"
    }

    public init(id: String, slug: String, branch: String, path: String, baseRef: String = "HEAD", cardState: String = "todo") {
        self.id = id
        self.slug = slug
        self.branch = branch
        self.path = path
        self.baseRef = baseRef
        self.cardState = cardState
    }
}

/// Orchestration run record.
public struct RunRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let maxDepth: Int
    public let status: String

    enum CodingKeys: String, CodingKey {
        case id, name, status
        case maxDepth = "max_depth"
    }

    public init(id: String, name: String, maxDepth: Int = 4, status: String = "active") {
        self.id = id
        self.name = name
        self.maxDepth = maxDepth
        self.status = status
    }
}

/// Orchestration task record.
public struct TaskRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let runId: String
    public let title: String
    public let status: String
    public let note: String?

    enum CodingKeys: String, CodingKey {
        case id, title, status, note
        case runId = "run_id"
    }
}

/// Live PTY session metadata.
public struct LiveSessionInfo: Codable, Identifiable, Equatable, Sendable {
    public var id: String { sessionId }
    public let sessionId: String
    public let program: String
    public let cwd: String
    public let pid: Int
    public let cols: Int
    public let rows: Int
    public let alive: Bool
    public let exitCode: Int?

    enum CodingKeys: String, CodingKey {
        case program, cwd, pid, cols, rows, alive
        case sessionId = "session_id"
        case exitCode = "exit_code"
    }
}

/// Pending Cedar policy approval request.
public struct PendingApprovalRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let scope: String
    public let status: String
    public let sessionId: String?
    public let threadId: String?
    public let actionDigest: String?
    public let actionRisk: String?

    public init(
        id: String,
        title: String,
        scope: String,
        status: String,
        sessionId: String? = nil,
        threadId: String? = nil,
        actionDigest: String? = nil,
        actionRisk: String? = nil
    ) {
        self.id = id
        self.title = title
        self.scope = scope
        self.status = status
        self.sessionId = sessionId
        self.threadId = threadId
        self.actionDigest = actionDigest
        self.actionRisk = actionRisk
    }

    public var isNonReversible: Bool {
        guard let normalized = actionRisk?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return false
        }
        return normalized == "non-reversible"
            || normalized == "non_reversible"
            || normalized == "nonreversible"
            || normalized == "destructive"
    }

    public var bindingSummary: String {
        let thread = threadId ?? sessionId ?? "unbound"
        let digest = actionDigest ?? "none"
        let risk = actionRisk ?? "unspecified"
        return "id=\(id) · thread=\(thread) · digest=\(digest) · risk=\(risk)"
    }

    enum CodingKeys: String, CodingKey {
        case id, title, scope, status
        case sessionId = "session_id"
        case threadId = "thread_id"
        case actionDigest = "action_digest"
        case actionRisk = "action_risk"
    }
}

/// Interactive human gate record.
public struct GateRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let runId: String
    public let question: String
    public let options: [String]
    public let status: String
    public let decision: String?

    enum CodingKeys: String, CodingKey {
        case id, question, options, status, decision
        case runId = "run_id"
    }
}

/// Paired companion device entry.
public struct PairedDeviceRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let surface: String
    public let ticketCode: String
    public let revoked: Bool
    public let approved: Bool

    public init(id: String, surface: String, ticketCode: String, revoked: Bool, approved: Bool = false) {
        self.id = id
        self.surface = surface
        self.ticketCode = ticketCode
        self.revoked = revoked
        self.approved = approved
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.surface = try c.decode(String.self, forKey: .surface)
        self.ticketCode = try c.decode(String.self, forKey: .ticketCode)
        self.revoked = try c.decode(Bool.self, forKey: .revoked)
        self.approved = try c.decodeIfPresent(Bool.self, forKey: .approved) ?? false
    }

    enum CodingKeys: String, CodingKey {
        case id, surface, revoked, approved
        case ticketCode = "ticket_code"
    }
}

/// Bounded unified Git diff response.
public struct WorktreeDiffResp: Codable, Equatable, Sendable {
    public let worktreeId: String
    public let diffUtf8: String
    public let truncated: Bool

    enum CodingKeys: String, CodingKey {
        case truncated
        case worktreeId = "worktree_id"
        case diffUtf8 = "diff_utf8"
    }
}

/// Parsed Mermaid DAG node.
public struct PlanDagNode: Identifiable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let status: String
    public let layer: Int
    public let order: Int
}

/// Parsed Mermaid DAG edge.
public struct PlanDagEdge: Equatable, Sendable {
    public let from: String
    public let to: String
    public let cycleConflict: Bool
}

/// Bounded layered DAG parsed from sanitized Mermaid flowchart text.
public struct PlanDagGraph: Equatable, Sendable {
    public let nodes: [PlanDagNode]
    public let edges: [PlanDagEdge]
    public let cycleEdges: Int
    public let sanitizedMermaid: String
    public let autoCollapsed: Bool
}

/// Sanitized Mermaid `plan/` dependency graph response.
public struct PlanGraphResp: Codable, Equatable, Sendable {
    public static let maxNodes = 250
    public static let maxEdges = 1_000
    public static let maxBytes = 32 * 1024

    public let mermaid: String
    public let markdown: String

    public init(mermaid: String, markdown: String = "") {
        self.mermaid = mermaid
        self.markdown = markdown
    }

    /// Strips unsafe Mermaid directives and produces a bounded layered DAG.
    public func parseDag() -> PlanDagGraph {
        let source = mermaid.isEmpty ? markdown : mermaid
        let stripped = Self.stripFence(source)
        let bounded = Self.truncateUtf8(stripped, maxBytes: Self.maxBytes)

        var safeLines: [String] = []
        for line in bounded.split(separator: "\n", omittingEmptySubsequences: false).map(String.init) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if Self.isDangerousLine(trimmed) {
                continue
            }
            safeLines.append(line)
        }

        var nodeIds: [String] = []
        var labels: [String: String] = [:]
        var statuses: [String: String] = [:]
        var rawEdges: [(String, String)] = []

        func upsert(_ id: String, label: String?, status: String?) {
            if labels[id] == nil {
                guard nodeIds.count < Self.maxNodes else { return }
                nodeIds.append(id)
                labels[id] = label ?? id
                statuses[id] = status ?? "todo"
            } else {
                if let label { labels[id] = label }
                if let status { statuses[id] = status }
            }
        }

        for rawLine in safeLines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            let lower = trimmed.lowercased()
            if trimmed.isEmpty
                || trimmed.hasPrefix("%%")
                || lower.hasPrefix("flowchart ")
                || lower == "flowchart"
                || lower.hasPrefix("graph ")
                || lower == "graph"
                || lower.hasPrefix("subgraph ")
                || lower == "end"
            {
                continue
            }

            if let arrowRange = trimmed.range(of: "-->") ?? trimmed.range(of: "-.->") {
                let left = String(trimmed[..<arrowRange.lowerBound]).trimmingCharacters(in: .whitespaces)
                var right = String(trimmed[arrowRange.upperBound...]).trimmingCharacters(in: .whitespaces)
                if right.hasPrefix("|"), let endPipe = right.dropFirst().firstIndex(of: "|") {
                    right = String(right[right.index(after: endPipe)...]).trimmingCharacters(in: .whitespaces)
                }
                if let lhs = Self.parseNodeToken(left), let rhs = Self.parseNodeToken(right) {
                    upsert(lhs.id, label: lhs.label, status: lhs.status)
                    upsert(rhs.id, label: rhs.label, status: rhs.status)
                    if labels[lhs.id] != nil && labels[rhs.id] != nil && rawEdges.count < Self.maxEdges {
                        rawEdges.append((lhs.id, rhs.id))
                    }
                }
            } else if let solo = Self.parseNodeToken(trimmed) {
                upsert(solo.id, label: solo.label, status: solo.status)
            }
        }

        // Compute layers with cycle detection via Kahn's algorithm.
        var indegree: [String: Int] = [:]
        var outgoing: [String: [String]] = [:]
        for id in nodeIds {
            indegree[id] = 0
            outgoing[id] = []
        }
        for (from, to) in rawEdges {
            outgoing[from, default: []].append(to)
            indegree[to, default: 0] += 1
        }
        var layer: [String: Int] = [:]
        var queue = nodeIds.filter { (indegree[$0] ?? 0) == 0 }
        var visited = Set<String>()
        var cursor = 0
        while cursor < queue.count {
            let current = queue[cursor]
            cursor += 1
            visited.insert(current)
            let nextLayer = (layer[current] ?? 0) + 1
            for dst in outgoing[current] ?? [] {
                layer[dst] = max(layer[dst] ?? 0, nextLayer)
                let updated = (indegree[dst] ?? 1) - 1
                indegree[dst] = updated
                if updated == 0 {
                    queue.append(dst)
                }
            }
        }

        var cycleCount = 0
        let edges: [PlanDagEdge] = rawEdges.map { from, to in
            let isCycle = !visited.contains(from) || !visited.contains(to)
            if isCycle { cycleCount += 1 }
            return PlanDagEdge(from: from, to: to, cycleConflict: isCycle)
        }

        var layerCounts: [Int: Int] = [:]
        let nodes: [PlanDagNode] = nodeIds.map { id in
            let lyr = layer[id] ?? 0
            let ord = layerCounts[lyr] ?? 0
            layerCounts[lyr] = ord + 1
            return PlanDagNode(
                id: id,
                label: labels[id] ?? id,
                status: statuses[id] ?? "todo",
                layer: lyr,
                order: ord
            )
        }

        return PlanDagGraph(
            nodes: nodes,
            edges: edges,
            cycleEdges: cycleCount,
            sanitizedMermaid: safeLines.joined(separator: "\n"),
            autoCollapsed: nodes.count > 40
        )
    }

    private static func stripFence(_ source: String) -> String {
        if let start = source.range(of: "```mermaid") {
            let after = source[start.upperBound...]
            if let end = after.range(of: "```") {
                return String(after[..<end.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return source
    }

    private static func truncateUtf8(_ text: String, maxBytes: Int) -> String {
        guard text.utf8.count > maxBytes else { return text }
        var end = text.startIndex
        var used = 0
        for scalar in text.unicodeScalars {
            let len = scalar.utf8.count
            if used + len > maxBytes { break }
            used += len
            end = text.unicodeScalars.index(after: end)
        }
        return String(text[..<end])
    }

    private static func startsWithDirectiveKeyword(_ lower: String, _ keyword: String) -> Bool {
        guard lower.hasPrefix(keyword) else { return false }
        let idx = lower.index(lower.startIndex, offsetBy: keyword.count)
        return idx < lower.endIndex && lower[idx].isWhitespace
    }

    private static func isDangerousLine(_ trimmed: String) -> Bool {
        let lower = trimmed.lowercased()
        let compact = lower.filter { !$0.isWhitespace }
        let withoutArrows = lower
            .replacingOccurrences(of: "-.->", with: "")
            .replacingOccurrences(of: "-->", with: "")
        return startsWithDirectiveKeyword(lower, "click")
            || startsWithDirectiveKeyword(lower, "style")
            || startsWithDirectiveKeyword(lower, "classdef")
            || startsWithDirectiveKeyword(lower, "linkstyle")
            || compact.contains("%%{")
            || compact.contains("javascript:")
            || compact.contains("vbscript:")
            || compact.contains("data:text/html")
            || compact.contains("href=")
            || compact.contains("onclick=")
            || compact.contains("onerror=")
            || lower.contains("<")
            || withoutArrows.contains(">")
    }

    private static func parseNodeToken(_ token: String) -> (id: String, label: String?, status: String?)? {
        var idPart = token
        var rawLabel: String?
        if let brk = token.firstIndex(of: "[") {
            idPart = String(token[..<brk])
            var inner = String(token[token.index(after: brk)...])
            if inner.hasSuffix("]") { inner.removeLast() }
            inner = inner.trimmingCharacters(in: .whitespaces)
            if inner.hasPrefix("\"") && inner.hasSuffix("\"") && inner.count >= 2 {
                inner.removeFirst()
                inner.removeLast()
            }
            rawLabel = inner
        } else if let paren = token.firstIndex(of: "(") {
            idPart = String(token[..<paren])
            var inner = String(token[token.index(after: paren)...])
            if inner.hasSuffix(")") { inner.removeLast() }
            inner = inner.trimmingCharacters(in: .whitespaces)
            if inner.hasPrefix("\"") && inner.hasSuffix("\"") && inner.count >= 2 {
                inner.removeFirst()
                inner.removeLast()
            }
            rawLabel = inner
        }

        let id = idPart.trimmingCharacters(in: .whitespaces)
        guard !id.isEmpty, id.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else {
            return nil
        }
        guard let trimmedLabel = rawLabel?.trimmingCharacters(in: .whitespaces) else {
            return (id, nil, nil)
        }
        if trimmedLabel.hasPrefix("["), let endTag = trimmedLabel.firstIndex(of: "]") {
            let status = String(trimmedLabel[trimmedLabel.index(after: trimmedLabel.startIndex)..<endTag])
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
            let label = String(trimmedLabel[trimmedLabel.index(after: endTag)...])
                .trimmingCharacters(in: .whitespaces)
            return (id, label.isEmpty ? trimmedLabel : label, status)
        }
        return (id, trimmedLabel, "todo")
    }
}

/// One structured item inside `plan/tasks/*.md`.
public struct PlanListItem: Codable, Identifiable, Equatable, Sendable {
    public var id: String { key }
    public let key: String
    public let kind: String
    public let title: String
    public let status: String
    public let priority: String
    public let epic: String?
    public let dependsOn: [String]
    public let labels: [String]
    public let contentBlake3Hex: String

    enum CodingKeys: String, CodingKey {
        case key, kind, title, status, priority, epic, labels
        case dependsOn = "depends_on"
        case contentBlake3Hex = "content_blake3_hex"
    }
}

/// Response from `GET /api/v1/plan/items`.
public struct PlanListResp: Codable, Equatable, Sendable {
    public let items: [PlanListItem]
}

/// Response from `GET /api/v1/plan/item`.
public struct PlanDetailResp: Codable, Equatable, Sendable {
    public let item: PlanListItem
    public let bodyMarkdown: String
    public let truncated: Bool

    enum CodingKeys: String, CodingKey {
        case item, truncated
        case bodyMarkdown = "body_markdown"
    }

    public init(item: PlanListItem, bodyMarkdown: String, truncated: Bool = false) {
        self.item = item
        self.bodyMarkdown = bodyMarkdown
        self.truncated = truncated
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        item = try container.decode(PlanListItem.self, forKey: .item)
        bodyMarkdown = try container.decode(String.self, forKey: .bodyMarkdown)
        truncated = try container.decodeIfPresent(Bool.self, forKey: .truncated) ?? false
    }
}

/// Response from `POST /api/v1/plan/mutate`.
public struct PlanMutationResp: Codable, Equatable, Sendable {
    public let item: PlanListItem
    public let readmeSynced: Bool
    public let deleted: Bool

    enum CodingKeys: String, CodingKey {
        case item, deleted
        case readmeSynced = "readme_synced"
    }

    public init(item: PlanListItem, readmeSynced: Bool, deleted: Bool = false) {
        self.item = item
        self.readmeSynced = readmeSynced
        self.deleted = deleted
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        item = try container.decode(PlanListItem.self, forKey: .item)
        readmeSynced = try container.decode(Bool.self, forKey: .readmeSynced)
        deleted = try container.decodeIfPresent(Bool.self, forKey: .deleted) ?? false
    }
}

/// Swarm event entry emitted inside SSE snapshots.
public struct SwarmEventRecord: Codable, Equatable, Sendable {
    public let kind: String

    public var isPlanEvent: Bool {
        kind.hasPrefix("plan_")
    }

    public init(kind: String) {
        self.kind = kind
    }
}

/// Live snapshot delivered over `/api/v1/events/sse`.
public struct GatewaySnapshot: Codable, Equatable, Sendable {
    public let worktrees: [WorktreeRecord]
    public let runs: [RunRecord]
    public let sessions: [LiveSessionInfo]
    public let approvals: [PendingApprovalRecord]
    public let planItems: [PlanListItem]
    public let planMermaid: String
    public let swarmEvents: [SwarmEventRecord]

    enum CodingKeys: String, CodingKey {
        case worktrees, runs, sessions, approvals
        case planItems = "plan_items"
        case planMermaid = "plan_mermaid"
        case swarmEvents = "swarm_events"
    }

    public var pendingApprovalCount: Int {
        approvals.filter { $0.status == "pending" }.count
    }

    public init(
        worktrees: [WorktreeRecord] = [],
        runs: [RunRecord] = [],
        sessions: [LiveSessionInfo] = [],
        approvals: [PendingApprovalRecord] = [],
        planItems: [PlanListItem] = [],
        planMermaid: String = "",
        swarmEvents: [SwarmEventRecord] = []
    ) {
        self.worktrees = worktrees
        self.runs = runs
        self.sessions = sessions
        self.approvals = approvals
        self.planItems = planItems
        self.planMermaid = planMermaid
        self.swarmEvents = swarmEvents
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        worktrees = try container.decodeIfPresent([WorktreeRecord].self, forKey: .worktrees) ?? []
        runs = try container.decodeIfPresent([RunRecord].self, forKey: .runs) ?? []
        sessions = try container.decodeIfPresent([LiveSessionInfo].self, forKey: .sessions) ?? []
        approvals = try container.decodeIfPresent([PendingApprovalRecord].self, forKey: .approvals) ?? []
        planItems = try container.decodeIfPresent([PlanListItem].self, forKey: .planItems) ?? []
        planMermaid = try container.decodeIfPresent(String.self, forKey: .planMermaid) ?? ""
        swarmEvents = try container.decodeIfPresent([SwarmEventRecord].self, forKey: .swarmEvents) ?? []
    }
}

/// Per-server MCP stdio diagnostic snapshot.
public struct McpServerStatusDto: Codable, Identifiable, Equatable, Sendable {
    public var id: String { serverId }
    public let serverId: String
    public let pinned: Bool
    public let binaryPresent: Bool
    public let lifecycle: String
    public let toolCount: Int
    public let lastProbeOk: Bool?
    public let lastElapsedMs: Int?
    public let lastError: String?
    public let stderrTail: String?

    enum CodingKeys: String, CodingKey {
        case pinned, lifecycle
        case serverId = "server_id"
        case binaryPresent = "binary_present"
        case toolCount = "tool_count"
        case lastProbeOk = "last_probe_ok"
        case lastElapsedMs = "last_elapsed_ms"
        case lastError = "last_error"
        case stderrTail = "stderr_tail"
    }
}

/// Scrubbed MCP tool stub returned by `GET /api/v1/mcp/status` and `POST /api/v1/mcp/probe`.
public struct McpToolStubDto: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(serverId)/\(name)" }
    public let serverId: String
    public let name: String
    public let description: String

    enum CodingKeys: String, CodingKey {
        case name, description
        case serverId = "server_id"
    }
}

/// Response from `GET /api/v1/mcp/status`.
public struct McpStatusResp: Codable, Equatable, Sendable {
    public let protocolVersion: String
    public let serverCount: Int
    public let healthyCount: Int
    public let totalTools: Int
    public let servers: [McpServerStatusDto]
    public let tools: [McpToolStubDto]
    public let lastDiagnostic: String?

    enum CodingKeys: String, CodingKey {
        case servers, tools
        case protocolVersion = "protocol_version"
        case serverCount = "server_count"
        case healthyCount = "healthy_count"
        case totalTools = "total_tools"
        case lastDiagnostic = "last_diagnostic"
    }
}

/// Response from `POST /api/v1/mcp/probe`.
public struct McpProbeResp: Codable, Equatable, Sendable {
    public let ok: Bool
    public let protocolVersion: String
    public let probedCount: Int
    public let healthyCount: Int
    public let totalTools: Int
    public let elapsedMs: Int
    public let summary: String
    public let servers: [McpServerStatusDto]
    public let tools: [McpToolStubDto]

    enum CodingKeys: String, CodingKey {
        case ok, summary, servers, tools
        case protocolVersion = "protocol_version"
        case probedCount = "probed_count"
        case healthyCount = "healthy_count"
        case totalTools = "total_tools"
        case elapsedMs = "elapsed_ms"
    }
}

/// Active per-session MCP tool grant pinned to schema and fingerprint.
public struct McpGrantDto: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(sessionId)/\(serverId)/\(toolName)" }
    public let sessionId: String
    public let serverId: String
    public let toolName: String
    public let schemaDigestHex: String
    public let toolFingerprintHex: String
    public let maxRisk: Int
    public let grantedNs: Int64
    public let expiresNs: Int64

    public var riskLabel: String {
        switch maxRisk {
        case 0: return "read-only"
        case 1: return "local-reversible"
        case 2: return "local-state-write"
        case 3: return "network-read"
        case 4: return "external-mutation"
        case 5: return "destructive"
        default: return "risk-\(maxRisk)"
        }
    }

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case serverId = "server_id"
        case toolName = "tool_name"
        case schemaDigestHex = "schema_digest_hex"
        case toolFingerprintHex = "tool_fingerprint_hex"
        case maxRisk = "max_risk"
        case grantedNs = "granted_ns"
        case expiresNs = "expires_ns"
    }
}

/// Response from `GET /api/v1/mcp/grants`.
public struct McpGrantsListResp: Codable, Equatable, Sendable {
    public let grants: [McpGrantDto]
}

/// Response from `POST /api/v1/mcp/revoke`.
public struct McpRevokeResp: Codable, Equatable, Sendable {
    public let revokedCount: Int
    public let remainingGrants: Int

    enum CodingKeys: String, CodingKey {
        case revokedCount = "revoked_count"
        case remainingGrants = "remaining_grants"
    }
}

/// Response from `POST /api/v1/mcp/call`.
public struct McpCallResp: Codable, Equatable, Sendable {
    public let ok: Bool
    public let serverId: String
    public let toolName: String
    public let sessionId: String
    public let schemaDigestHex: String
    public let toolFingerprintHex: String
    public let trustRank: Int
    public let policyVerdict: String
    public let resultJson: String
    public let truncated: Bool
    public let redactedSecrets: Int
    public let elapsedMs: Int
    public let error: String?
    public let stderrTail: String?

    enum CodingKeys: String, CodingKey {
        case ok, truncated, error
        case serverId = "server_id"
        case toolName = "tool_name"
        case sessionId = "session_id"
        case schemaDigestHex = "schema_digest_hex"
        case toolFingerprintHex = "tool_fingerprint_hex"
        case trustRank = "trust_rank"
        case policyVerdict = "policy_verdict"
        case resultJson = "result_json"
        case redactedSecrets = "redacted_secrets"
        case elapsedMs = "elapsed_ms"
        case stderrTail = "stderr_tail"
    }
}

/// Persisted OpenCode chat session summary.
public struct ChatSessionRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { sessionId }
    public let sessionId: String
    public let parentSessionId: String?
    public let repoId: String
    public let title: String
    public let agentMode: String
    public let autonomyMode: String
    public let sandboxTier: String
    public let egressTier: String
    public let tainted: Bool
    public let archived: Bool
    public let createdNs: Int64
    public let updatedNs: Int64

    public init(
        sessionId: String,
        parentSessionId: String? = nil,
        repoId: String,
        title: String = "",
        agentMode: String,
        autonomyMode: String,
        sandboxTier: String,
        egressTier: String,
        tainted: Bool,
        archived: Bool,
        createdNs: Int64,
        updatedNs: Int64
    ) {
        self.sessionId = sessionId
        self.parentSessionId = parentSessionId
        self.repoId = repoId
        self.title = title
        self.agentMode = agentMode
        self.autonomyMode = autonomyMode
        self.sandboxTier = sandboxTier
        self.egressTier = egressTier
        self.tainted = tainted
        self.archived = archived
        self.createdNs = createdNs
        self.updatedNs = updatedNs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        sessionId = try c.decode(String.self, forKey: .sessionId)
        parentSessionId = try c.decodeIfPresent(String.self, forKey: .parentSessionId)
        repoId = try c.decode(String.self, forKey: .repoId)
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        agentMode = try c.decode(String.self, forKey: .agentMode)
        autonomyMode = try c.decode(String.self, forKey: .autonomyMode)
        sandboxTier = try c.decode(String.self, forKey: .sandboxTier)
        egressTier = try c.decode(String.self, forKey: .egressTier)
        tainted = try c.decode(Bool.self, forKey: .tainted)
        archived = try c.decode(Bool.self, forKey: .archived)
        createdNs = try c.decode(Int64.self, forKey: .createdNs)
        updatedNs = try c.decode(Int64.self, forKey: .updatedNs)
    }

    enum CodingKeys: String, CodingKey {
        case title, tainted, archived
        case sessionId = "session_id"
        case parentSessionId = "parent_session_id"
        case repoId = "repo_id"
        case agentMode = "agent_mode"
        case autonomyMode = "autonomy_mode"
        case sandboxTier = "sandbox_tier"
        case egressTier = "egress_tier"
        case createdNs = "created_ns"
        case updatedNs = "updated_ns"
    }
}

/// One persisted chat turn node.
public struct ChatNodeRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { nodeId }
    public let nodeId: String
    public let sessionId: String
    public let turnIndex: Int
    public let role: String
    public let content: String
    public let modelId: String?
    public let reasoning: String?
    public let trustRank: Int
    public let tainted: Bool
    public let payloadCasHex: String
    public let createdNs: Int64

    enum CodingKeys: String, CodingKey {
        case role, content, reasoning, tainted
        case nodeId = "node_id"
        case sessionId = "session_id"
        case turnIndex = "turn_index"
        case modelId = "model_id"
        case trustRank = "trust_rank"
        case payloadCasHex = "payload_cas_hex"
        case createdNs = "created_ns"
    }
}

/// Response from `POST /api/v1/chat/prompt`.
public struct ChatPromptResp: Codable, Equatable, Sendable {
    public let sessionId: String
    public let inboxId: Int64?
    public let delivery: String
    public let btw: Bool
    public let assistantText: String
    public let turnIndex: Int?
    public let modelId: String
    public let tainted: Bool

    enum CodingKeys: String, CodingKey {
        case delivery, btw, tainted
        case sessionId = "session_id"
        case inboxId = "inbox_id"
        case assistantText = "assistant_text"
        case turnIndex = "turn_index"
        case modelId = "model_id"
    }
}

/// Response from `GET` / `POST /api/v1/pins`.
public struct PinSyncResp: Codable, Equatable, Sendable {
    public let pinnedIds: [String]
    public let revision: Int64

    enum CodingKeys: String, CodingKey {
        case revision
        case pinnedIds = "pinned_ids"
    }
}

/// Persisted hash-anchored diff comment.
public struct DiffCommentRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { annotationId }
    public let annotationId: String
    public let filePath: String
    public let baseOidHex: String
    public let lineStart: Int
    public let lineEnd: Int
    public let lineBlake3PrefixHex: String
    public let trustRank: Int
    public let author: String
    public let body: String
    public let createdNs: Int64
    public let resolved: Bool

    enum CodingKeys: String, CodingKey {
        case author, body, resolved
        case annotationId = "annotation_id"
        case filePath = "file_path"
        case baseOidHex = "base_oid_hex"
        case lineStart = "line_start"
        case lineEnd = "line_end"
        case lineBlake3PrefixHex = "line_blake3_prefix_hex"
        case trustRank = "trust_rank"
        case createdNs = "created_ns"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        annotationId = try c.decode(String.self, forKey: .annotationId)
        filePath = try c.decode(String.self, forKey: .filePath)
        baseOidHex = try c.decode(String.self, forKey: .baseOidHex)
        lineStart = try c.decode(Int.self, forKey: .lineStart)
        lineEnd = try c.decode(Int.self, forKey: .lineEnd)
        lineBlake3PrefixHex = try c.decode(String.self, forKey: .lineBlake3PrefixHex)
        trustRank = try c.decode(Int.self, forKey: .trustRank)
        author = try c.decode(String.self, forKey: .author)
        body = try c.decode(String.self, forKey: .body)
        createdNs = try c.decode(Int64.self, forKey: .createdNs)
        resolved = try c.decodeIfPresent(Bool.self, forKey: .resolved) ?? false
    }
}

/// Response from `POST /api/v1/pairs/exchange`.
public struct PairExchangeResp: Codable, Equatable, Sendable {
    public let deviceId: String
    public let sessionToken: String
    public let expiresAtUnix: Int64
    public let qrUri: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case sessionToken = "session_token"
        case expiresAtUnix = "expires_at_unix"
        case qrUri = "qr_uri"
    }
}

/// Remote machine record from `GET` / `POST /api/v1/machines`.
public struct MachineRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { machineId }
    public let machineId: String
    public let label: String
    public let transport: String
    public let host: String
    public let user: String?
    public let verified: Bool

    enum CodingKeys: String, CodingKey {
        case label, transport, host, user, verified
        case machineId = "machine_id"
    }
}

/// Response from `POST /api/v1/voice/session`.
public struct VoiceSessionResp: Codable, Equatable, Sendable {
    public let status: String
    public let requiresConfirmation: Bool
    public let sanitizedTranscript: String
    public let blockedReason: String?

    enum CodingKeys: String, CodingKey {
        case status
        case requiresConfirmation = "requires_confirmation"
        case sanitizedTranscript = "sanitized_transcript"
        case blockedReason = "blocked_reason"
    }
}

/// Response from `POST /api/v1/approvals/decide-signed`.
public struct ApprovalDecideResp: Codable, Equatable, Sendable {
    public let approval: PendingApprovalRecord
    public let verifiedSignature: Bool
    public let keyAlg: String
    public let biometricVerified: Bool

    enum CodingKeys: String, CodingKey {
        case approval
        case verifiedSignature = "verified_signature"
        case keyAlg = "key_alg"
        case biometricVerified = "biometric_verified"
    }
}

/// Multi-host gateway profile stored locally (token remains in Keychain).
public struct HostProfile: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let baseUrl: String
    public let deviceId: String?

    public init(id: String = UUID().uuidString, label: String, baseUrl: String, deviceId: String? = nil) {
        self.id = id
        self.label = label
        self.baseUrl = baseUrl
        self.deviceId = deviceId
    }
}

/// Inbox delivery mode matching `srx-proto::InboxDeliveryMode`.
public enum InboxDeliveryMode: Int, Codable, CaseIterable, Identifiable, Sendable {
    case steer = 0
    case queue = 1

    public var id: Int { rawValue }
    public var label: String {
        switch self {
        case .steer: return "Steer"
        case .queue: return "Queue"
        }
    }
}

/// Pending `session_inbox` item returned by `POST /api/v1/chat/sessions/get`.
public struct ChatInboxItemDto: Codable, Equatable, Sendable {
    public let inboxId: Int64
    public let sessionId: String
    public let mode: String
    public let payloadJson: String
    public let consumed: Bool

    enum CodingKeys: String, CodingKey {
        case mode, consumed
        case inboxId = "inbox_id"
        case sessionId = "session_id"
        case payloadJson = "payload_json"
    }
}

/// Detailed session snapshot returned by `POST /api/v1/chat/sessions/get`.
public struct ChatSessionDetailResp: Codable, Equatable, Sendable {
    public let session: ChatSessionRecord
    public let nodes: [ChatNodeRecord]
    public let inbox: [ChatInboxItemDto]

    public init(session: ChatSessionRecord, nodes: [ChatNodeRecord], inbox: [ChatInboxItemDto] = []) {
        self.session = session
        self.nodes = nodes
        self.inbox = inbox
    }

    enum CodingKeys: String, CodingKey {
        case session, nodes, inbox
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        session = try c.decode(ChatSessionRecord.self, forKey: .session)
        nodes = try c.decodeIfPresent([ChatNodeRecord].self, forKey: .nodes) ?? []
        inbox = try c.decodeIfPresent([ChatInboxItemDto].self, forKey: .inbox) ?? []
    }
}

/// Response from `POST /api/v1/daemon/chat/revert`.
public struct ChatRevertResp: Codable, Equatable, Sendable {
    public let sessionId: String
    public let phase: String
    public let status: String
    public let affectedTurns: Int

    enum CodingKeys: String, CodingKey {
        case phase, status
        case sessionId = "session_id"
        case affectedTurns = "affected_turns"
    }
}

/// Response from `POST /api/v1/daemon/chat/compact`.
public struct ChatCompactResp: Codable, Equatable, Sendable {
    public let sessionId: String
    public let compactedNodes: Int
    public let savedTokens: Int

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case compactedNodes = "compacted_nodes"
        case savedTokens = "saved_tokens"
    }
}

/// Offline curated provider catalog entry returned by `GET /api/v1/models`.
public struct ProviderCatalogItem: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let category: String
    public let capabilities: [String]

    public init(id: String, category: String, capabilities: [String] = []) {
        self.id = id
        self.category = category
        self.capabilities = capabilities
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        category = try container.decode(String.self, forKey: .category)
        capabilities = try container.decodeIfPresent([String].self, forKey: .capabilities) ?? []
    }
}

/// Response from `GET /api/v1/models`.
public struct ModelsCatalogResp: Codable, Equatable, Sendable {
    public let count: Int
    public let providers: [ProviderCatalogItem]
}

/// Runtime settings metadata returned by `GET /api/v1/settings`.
public struct GatewaySettingsResp: Codable, Equatable, Sendable {
    public let categories: [String]
    public let categoryCount: Int
    public let slashCommands: [String]
    public let slashCommandCount: Int
    public let compactionBufferPct: Int
    public let secretStorage: String
    public let ctLogLeaks: Bool

    enum CodingKeys: String, CodingKey {
        case categories
        case categoryCount = "category_count"
        case slashCommands = "slash_commands"
        case slashCommandCount = "slash_command_count"
        case compactionBufferPct = "compaction_buffer_pct"
        case secretStorage = "secret_storage"
        case ctLogLeaks = "ct_log_leaks"
    }
}

/// Response from `POST /api/v1/chat/sessions/export`.
public struct ChatSessionExportResp: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let sanitized: Bool
    public let session: ChatSessionRecord
    public let nodes: [ChatNodeRecord]
    public let sha256Hex: String

    enum CodingKeys: String, CodingKey {
        case sanitized, session, nodes
        case schemaVersion = "schema_version"
        case sha256Hex = "sha256_hex"
    }
}

/// One OS-keychain provider account reference returned by `POST /api/v1/auth/provider`.
public struct AuthAccountSummaryDto: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(provider)/\(handleLabel)" }
    public let provider: String
    public let handleLabel: String
    public let authKind: String
    public let status: String

    enum CodingKeys: String, CodingKey {
        case provider, status
        case handleLabel = "handle_label"
        case authKind = "auth_kind"
    }
}

/// Response from `POST /api/v1/auth/provider`.
public struct AuthProviderResp: Codable, Equatable, Sendable {
    public let status: String
    public let accounts: [AuthAccountSummaryDto]
}

/// Mobile settings profile synced in parity with Desktop, Web, and TUI.
public struct MobileSettingsState: Equatable, Sendable {
    public var defaultModel: String = "claude-sonnet-4"
    public var defaultAgentMode: String = "Build"
    public var reasoningEffort: String = "medium"
    public var compactionBufferPct: Int = 20
    public var requireBiometricTier3: Bool = true
    public var pushAlertsEnabled: Bool = true
    public var voiceSafetyGate: Bool = true
    public var diffStyle: String = "unified"
    public var defaultThreadProvider: String = "claude"
    public var defaultThreadEnvMode: String = "worktree"
    public var defaultPromptDelivery: String = "steer"
    public var autoCheckpointPerTurn: Bool = true
    public var defaultPrBaseBranch: String = "main"
    public var requireApprovalForNewDevices: Bool = true
    public var t3UntrustedHooksBlocked: Bool = true
    public var showByoQuotaTelemetry: Bool = true
    public var controlPlanePort: Int = 3773
    public var controlPlanePortOffset: Int = 0

    public init() {}
}

/// Multi-Agent Thread Hub record matching `srx-relay` `/api/v1/threads` (`FF-189`).
public struct ThreadRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let provider: String
    public let model: String
    public let envMode: String
    public let worktreeId: String?
    public let sessionId: String?
    public let status: String
    public let turnCount: Int
    public let queuedCount: Int

    enum CodingKeys: String, CodingKey {
        case id, title, provider, model, status
        case envMode = "env_mode"
        case worktreeId = "worktree_id"
        case sessionId = "session_id"
        case turnCount = "turn_count"
        case queuedCount = "queued_count"
    }
}

/// Queued or steering prompt returned by `POST /api/v1/threads/queue`.
public struct ThreadQueueItem: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let threadId: String
    public let mode: String
    public let prompt: String
    public let delivered: Bool

    enum CodingKeys: String, CodingKey {
        case id, mode, prompt, delivered
        case threadId = "thread_id"
    }
}

/// Cross-agent handoff response returned by `POST /api/v1/threads/handoff`.
public struct ThreadHandoffResp: Codable, Equatable, Sendable {
    public let sourceThreadId: String
    public let targetThread: ThreadRecord
    public let scrubbedSummary: String

    enum CodingKeys: String, CodingKey {
        case sourceThreadId = "source_thread_id"
        case targetThread = "target_thread"
        case scrubbedSummary = "scrubbed_summary"
    }
}

/// Persisted turn-by-turn Git checkpoint returned by `POST /api/v1/threads/checkpoints`.
public struct ThreadCheckpointRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let threadId: String
    public let turnIndex: Int
    public let label: String
    public let treeOid: String
    public let diffSummary: String
    public let reverted: Bool

    enum CodingKeys: String, CodingKey {
        case id, label, reverted
        case threadId = "thread_id"
        case turnIndex = "turn_index"
        case treeOid = "tree_oid"
        case diffSummary = "diff_summary"
    }
}

/// Checkpoint revert response returned by `POST /api/v1/threads/checkpoints/revert`.
public struct ThreadCheckpointRevertResp: Codable, Equatable, Sendable {
    public let checkpointId: String
    public let threadId: String
    public let revertedFiles: Bool
    public let restoredTreeOid: String

    enum CodingKeys: String, CodingKey {
        case checkpointId = "checkpoint_id"
        case threadId = "thread_id"
        case revertedFiles = "reverted_files"
        case restoredTreeOid = "restored_tree_oid"
    }
}

/// Worktree commit response returned by `POST /api/v1/worktrees/commit`.
public struct WorktreeCommitResp: Codable, Equatable, Sendable {
    public let worktreeId: String
    public let commitOid: String
    public let branch: String
    public let summary: String

    enum CodingKeys: String, CodingKey {
        case branch, summary
        case worktreeId = "worktree_id"
        case commitOid = "commit_oid"
    }
}

/// Worktree push response returned by `POST /api/v1/worktrees/push`.
public struct WorktreePushResp: Codable, Equatable, Sendable {
    public let worktreeId: String
    public let remote: String
    public let branch: String
    public let pushed: Bool
    public let message: String

    enum CodingKeys: String, CodingKey {
        case remote, branch, pushed, message
        case worktreeId = "worktree_id"
    }
}

/// Offline PR draft response returned by `POST /api/v1/worktrees/pr-draft`.
public struct WorktreePrDraftResp: Codable, Equatable, Sendable {
    public let worktreeId: String
    public let headBranch: String
    public let baseBranch: String
    public let title: String
    public let bodyMarkdown: String
    public let filesChanged: Int
    public let insertions: Int
    public let deletions: Int

    enum CodingKeys: String, CodingKey {
        case title, insertions, deletions
        case worktreeId = "worktree_id"
        case headBranch = "head_branch"
        case baseBranch = "base_branch"
        case bodyMarkdown = "body_markdown"
        case filesChanged = "files_changed"
    }
}

/// Persisted Antigravity ADE settings mirrored from `GET`/`POST /api/v1/settings/antigravity`.
public struct AntigravitySettings: Codable, Equatable, Sendable {
    public var activeModel: String
    public var thinkingLevel: String
    public var preset: String
    public var sandboxEnabled: Bool
    public var nonWorkspaceFileAccess: String
    public var internetAccess: String
    public var notificationsEnabled: Bool
    public var keepAwake: Bool
    public var browserAllowlist: [String]
    public var defaultThreadProvider: String
    public var defaultThreadEnvMode: String
    public var defaultPromptDelivery: String
    public var autoCheckpointPerTurn: Bool
    public var defaultPrBaseBranch: String
    public var controlPlanePort: Int
    public var controlPlanePortOffset: Int
    public var t3UntrustedHooksBlocked: Bool
    public var requireApprovalForNewDevices: Bool
    public var showByoQuotaTelemetry: Bool
    public var defaultAgentMode: String
    public var compactionBufferPct: Int
    public var themeSlug: String
    public var diffMode: String
    public var showThinking: Bool
    public var keymapMode: String
    public var twoPhaseRevert: Bool
    public var voiceSafetyGate: Bool
    public var roamStartApp: String
    public var roamChatModeDefault: String
    public var roamTranscriptDetailLevel: Int
    public var roamTextZoomPct: Int
    public var roamShowAllThings: Bool
    public var roamPlaceInheritDefault: Bool
    public var roamPublicHosts: [String]
    public var roamA2aEnabled: Bool
    public var roamCanvasFollowEnabled: Bool
    public var roamWidgetsSandboxOnly: Bool
    public var roamBackupTarget: String
    public var roamOnboardingCompleted: Bool

    enum CodingKeys: String, CodingKey {
        case preset
        case activeModel = "active_model"
        case thinkingLevel = "thinking_level"
        case sandboxEnabled = "sandbox_enabled"
        case nonWorkspaceFileAccess = "non_workspace_file_access"
        case internetAccess = "internet_access"
        case notificationsEnabled = "notifications_enabled"
        case keepAwake = "keep_awake"
        case browserAllowlist = "browser_allowlist"
        case defaultThreadProvider = "default_thread_provider"
        case defaultThreadEnvMode = "default_thread_env_mode"
        case defaultPromptDelivery = "default_prompt_delivery"
        case autoCheckpointPerTurn = "auto_checkpoint_per_turn"
        case defaultPrBaseBranch = "default_pr_base_branch"
        case controlPlanePort = "control_plane_port"
        case controlPlanePortOffset = "control_plane_port_offset"
        case t3UntrustedHooksBlocked = "t3_untrusted_hooks_blocked"
        case requireApprovalForNewDevices = "require_approval_for_new_devices"
        case showByoQuotaTelemetry = "show_byo_quota_telemetry"
        case defaultAgentMode = "default_agent_mode"
        case compactionBufferPct = "compaction_buffer_pct"
        case themeSlug = "theme_slug"
        case diffMode = "diff_mode"
        case showThinking = "show_thinking"
        case keymapMode = "keymap_mode"
        case twoPhaseRevert = "two_phase_revert"
        case voiceSafetyGate = "voice_safety_gate"
        case roamStartApp = "roam_start_app"
        case roamChatModeDefault = "roam_chat_mode_default"
        case roamTranscriptDetailLevel = "roam_transcript_detail_level"
        case roamTextZoomPct = "roam_text_zoom_pct"
        case roamShowAllThings = "roam_show_all_things"
        case roamPlaceInheritDefault = "roam_place_inherit_default"
        case roamPublicHosts = "roam_public_hosts"
        case roamA2aEnabled = "roam_a2a_enabled"
        case roamCanvasFollowEnabled = "roam_canvas_follow_enabled"
        case roamWidgetsSandboxOnly = "roam_widgets_sandbox_only"
        case roamBackupTarget = "roam_backup_target"
        case roamOnboardingCompleted = "roam_onboarding_completed"
    }

    public init(
        activeModel: String = "local-default",
        thinkingLevel: String = "high",
        preset: String = "request_review",
        sandboxEnabled: Bool = true,
        nonWorkspaceFileAccess: String = "ask",
        internetAccess: String = "ask",
        notificationsEnabled: Bool = true,
        keepAwake: Bool = false,
        browserAllowlist: [String] = [],
        defaultThreadProvider: String = "claude",
        defaultThreadEnvMode: String = "worktree",
        defaultPromptDelivery: String = "steer",
        autoCheckpointPerTurn: Bool = true,
        defaultPrBaseBranch: String = "main",
        controlPlanePort: Int = 3773,
        controlPlanePortOffset: Int = 0,
        t3UntrustedHooksBlocked: Bool = true,
        requireApprovalForNewDevices: Bool = true,
        showByoQuotaTelemetry: Bool = true,
        defaultAgentMode: String = "Build",
        compactionBufferPct: Int = 20,
        themeSlug: String = "sharbh-dark",
        diffMode: String = "unified",
        showThinking: Bool = false,
        keymapMode: String = "cua",
        twoPhaseRevert: Bool = true,
        voiceSafetyGate: Bool = true,
        roamStartApp: String = "home",
        roamChatModeDefault: String = "auto",
        roamTranscriptDetailLevel: Int = 2,
        roamTextZoomPct: Int = 100,
        roamShowAllThings: Bool = false,
        roamPlaceInheritDefault: Bool = true,
        roamPublicHosts: [String] = [],
        roamA2aEnabled: Bool = false,
        roamCanvasFollowEnabled: Bool = true,
        roamWidgetsSandboxOnly: Bool = true,
        roamBackupTarget: String = "local-only",
        roamOnboardingCompleted: Bool = false
    ) {
        self.activeModel = activeModel
        self.thinkingLevel = thinkingLevel
        self.preset = preset
        self.sandboxEnabled = sandboxEnabled
        self.nonWorkspaceFileAccess = nonWorkspaceFileAccess
        self.internetAccess = internetAccess
        self.notificationsEnabled = notificationsEnabled
        self.keepAwake = keepAwake
        self.browserAllowlist = browserAllowlist
        self.defaultThreadProvider = defaultThreadProvider
        self.defaultThreadEnvMode = defaultThreadEnvMode
        self.defaultPromptDelivery = defaultPromptDelivery
        self.autoCheckpointPerTurn = autoCheckpointPerTurn
        self.defaultPrBaseBranch = defaultPrBaseBranch
        self.controlPlanePort = controlPlanePort
        self.controlPlanePortOffset = controlPlanePortOffset
        self.t3UntrustedHooksBlocked = t3UntrustedHooksBlocked
        self.requireApprovalForNewDevices = requireApprovalForNewDevices
        self.showByoQuotaTelemetry = showByoQuotaTelemetry
        self.defaultAgentMode = defaultAgentMode
        self.compactionBufferPct = compactionBufferPct
        self.themeSlug = themeSlug
        self.diffMode = diffMode
        self.showThinking = showThinking
        self.keymapMode = keymapMode
        self.twoPhaseRevert = twoPhaseRevert
        self.voiceSafetyGate = voiceSafetyGate
        self.roamStartApp = roamStartApp
        self.roamChatModeDefault = roamChatModeDefault
        self.roamTranscriptDetailLevel = roamTranscriptDetailLevel
        self.roamTextZoomPct = roamTextZoomPct
        self.roamShowAllThings = roamShowAllThings
        self.roamPlaceInheritDefault = roamPlaceInheritDefault
        self.roamPublicHosts = roamPublicHosts
        self.roamA2aEnabled = roamA2aEnabled
        self.roamCanvasFollowEnabled = roamCanvasFollowEnabled
        self.roamWidgetsSandboxOnly = roamWidgetsSandboxOnly
        self.roamBackupTarget = roamBackupTarget
        self.roamOnboardingCompleted = roamOnboardingCompleted
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        activeModel = try c.decodeIfPresent(String.self, forKey: .activeModel) ?? "local-default"
        thinkingLevel = try c.decodeIfPresent(String.self, forKey: .thinkingLevel) ?? "high"
        preset = try c.decodeIfPresent(String.self, forKey: .preset) ?? "request_review"
        sandboxEnabled = try c.decodeIfPresent(Bool.self, forKey: .sandboxEnabled) ?? true
        nonWorkspaceFileAccess = try c.decodeIfPresent(String.self, forKey: .nonWorkspaceFileAccess) ?? "ask"
        internetAccess = try c.decodeIfPresent(String.self, forKey: .internetAccess) ?? "ask"
        notificationsEnabled = try c.decodeIfPresent(Bool.self, forKey: .notificationsEnabled) ?? true
        keepAwake = try c.decodeIfPresent(Bool.self, forKey: .keepAwake) ?? false
        browserAllowlist = try c.decodeIfPresent([String].self, forKey: .browserAllowlist) ?? []
        defaultThreadProvider = try c.decodeIfPresent(String.self, forKey: .defaultThreadProvider) ?? "claude"
        defaultThreadEnvMode = try c.decodeIfPresent(String.self, forKey: .defaultThreadEnvMode) ?? "worktree"
        defaultPromptDelivery = try c.decodeIfPresent(String.self, forKey: .defaultPromptDelivery) ?? "steer"
        autoCheckpointPerTurn = try c.decodeIfPresent(Bool.self, forKey: .autoCheckpointPerTurn) ?? true
        defaultPrBaseBranch = try c.decodeIfPresent(String.self, forKey: .defaultPrBaseBranch) ?? "main"
        controlPlanePort = try c.decodeIfPresent(Int.self, forKey: .controlPlanePort) ?? 3773
        controlPlanePortOffset = try c.decodeIfPresent(Int.self, forKey: .controlPlanePortOffset) ?? 0
        t3UntrustedHooksBlocked = try c.decodeIfPresent(Bool.self, forKey: .t3UntrustedHooksBlocked) ?? true
        requireApprovalForNewDevices = try c.decodeIfPresent(Bool.self, forKey: .requireApprovalForNewDevices) ?? true
        showByoQuotaTelemetry = try c.decodeIfPresent(Bool.self, forKey: .showByoQuotaTelemetry) ?? true
        defaultAgentMode = try c.decodeIfPresent(String.self, forKey: .defaultAgentMode) ?? "Build"
        compactionBufferPct = try c.decodeIfPresent(Int.self, forKey: .compactionBufferPct) ?? 20
        themeSlug = try c.decodeIfPresent(String.self, forKey: .themeSlug) ?? "sharbh-dark"
        diffMode = try c.decodeIfPresent(String.self, forKey: .diffMode) ?? "unified"
        showThinking = try c.decodeIfPresent(Bool.self, forKey: .showThinking) ?? false
        keymapMode = try c.decodeIfPresent(String.self, forKey: .keymapMode) ?? "cua"
        twoPhaseRevert = try c.decodeIfPresent(Bool.self, forKey: .twoPhaseRevert) ?? true
        voiceSafetyGate = try c.decodeIfPresent(Bool.self, forKey: .voiceSafetyGate) ?? true
        roamStartApp = try c.decodeIfPresent(String.self, forKey: .roamStartApp) ?? "home"
        roamChatModeDefault = try c.decodeIfPresent(String.self, forKey: .roamChatModeDefault) ?? "auto"
        roamTranscriptDetailLevel = try c.decodeIfPresent(Int.self, forKey: .roamTranscriptDetailLevel) ?? 2
        roamTextZoomPct = try c.decodeIfPresent(Int.self, forKey: .roamTextZoomPct) ?? 100
        roamShowAllThings = try c.decodeIfPresent(Bool.self, forKey: .roamShowAllThings) ?? false
        roamPlaceInheritDefault = try c.decodeIfPresent(Bool.self, forKey: .roamPlaceInheritDefault) ?? true
        roamPublicHosts = try c.decodeIfPresent([String].self, forKey: .roamPublicHosts) ?? []
        roamA2aEnabled = try c.decodeIfPresent(Bool.self, forKey: .roamA2aEnabled) ?? false
        roamCanvasFollowEnabled = try c.decodeIfPresent(Bool.self, forKey: .roamCanvasFollowEnabled) ?? true
        roamWidgetsSandboxOnly = try c.decodeIfPresent(Bool.self, forKey: .roamWidgetsSandboxOnly) ?? true
        roamBackupTarget = try c.decodeIfPresent(String.self, forKey: .roamBackupTarget) ?? "local-only"
        roamOnboardingCompleted = try c.decodeIfPresent(Bool.self, forKey: .roamOnboardingCompleted) ?? false
    }

    public func clampedForUntrustedWorkspace(baseline: AntigravitySettings) -> AntigravitySettings {
        var copy = self
        if baseline.twoPhaseRevert { copy.twoPhaseRevert = true }
        if baseline.voiceSafetyGate { copy.voiceSafetyGate = true }
        if baseline.sandboxEnabled { copy.sandboxEnabled = true }
        if baseline.t3UntrustedHooksBlocked { copy.t3UntrustedHooksBlocked = true }
        if baseline.requireApprovalForNewDevices { copy.requireApprovalForNewDevices = true }
        copy.roamWidgetsSandboxOnly = true
        copy.roamA2aEnabled = false
        copy.roamPublicHosts = baseline.roamPublicHosts
        copy.roamTranscriptDetailLevel = min(max(copy.roamTranscriptDetailLevel, 1), 4)
        copy.roamTextZoomPct = min(max(copy.roamTextZoomPct, 75), 175)
        return copy
    }
}

/// Live `srxd` subagent entry returned by `GET /api/v1/subagents`.
public struct SubagentItem: Codable, Equatable, Identifiable, Sendable {
    public var id: String { conversationId }
    public let conversationId: String
    public let typeName: String
    public let role: String
    public let state: String

    enum CodingKeys: String, CodingKey {
        case role, state
        case conversationId = "conversation_id"
        case typeName = "type_name"
    }
}

/// Scheduled cron or one-shot task returned by `GET /api/v1/schedules`.
public struct ScheduleItem: Codable, Equatable, Identifiable, Sendable {
    public var id: String { automationId }
    public let automationId: String
    public let cronExpr: String
    public let promptText: String
    public let enabled: Bool

    enum CodingKeys: String, CodingKey {
        case enabled
        case automationId = "automation_id"
        case cronExpr = "cron_expr"
        case promptText = "prompt_text"
    }
}

/// Discovered `.agents/` customization entry.
public struct CustomizationItem: Codable, Equatable, Identifiable, Sendable {
    public var id: String { "\(scope):\(path)" }
    public let name: String
    public let path: String
    public let scope: String
    public let trigger: String?
    public let enabled: Bool
}

/// Grouped customization response from `GET /api/v1/customizations`.
public struct CustomizationList: Codable, Equatable, Sendable {
    public var rules: [CustomizationItem]
    public var skills: [CustomizationItem]
    public var plugins: [CustomizationItem]
    public var hooks: [CustomizationItem]
    public var sidecars: [CustomizationItem]
    public var mcpServers: [CustomizationItem]

    enum CodingKeys: String, CodingKey {
        case rules, skills, plugins, hooks, sidecars
        case mcpServers = "mcp_servers"
    }

    public init(
        rules: [CustomizationItem] = [],
        skills: [CustomizationItem] = [],
        plugins: [CustomizationItem] = [],
        hooks: [CustomizationItem] = [],
        sidecars: [CustomizationItem] = [],
        mcpServers: [CustomizationItem] = []
    ) {
        self.rules = rules
        self.skills = skills
        self.plugins = plugins
        self.hooks = hooks
        self.sidecars = sidecars
        self.mcpServers = mcpServers
    }
}

/// Digest-pinned `/learn` draft returned by `POST /api/v1/learn/draft`.
public struct LearnDraft: Codable, Equatable, Sendable {
    public let kind: String
    public let slug: String
    public let targetRelPath: String
    public let markdown: String
    public let contentSha256Hex: String

    enum CodingKeys: String, CodingKey {
        case kind, slug, markdown
        case targetRelPath = "target_rel_path"
        case contentSha256Hex = "content_sha256_hex"
    }
}

/// Browser element ref snapshot item.
public struct BrowserRefItem: Codable, Equatable, Identifiable, Sendable {
    public var id: String { handle }
    public let handle: String
    public let role: String
    public let accessibleName: String

    enum CodingKeys: String, CodingKey {
        case handle, role
        case accessibleName = "accessible_name"
    }
}

/// Snapshot payload returned by `POST /api/v1/browser/snapshot`.
public struct BrowserSnapshot: Codable, Equatable, Sendable {
    public let elements: [BrowserRefItem]
    public let url: String
    public let frameEpoch: UInt64

    public init(elements: [BrowserRefItem] = [], url: String = "", frameEpoch: UInt64 = 0) {
        self.elements = elements
        self.url = url
        self.frameEpoch = frameEpoch
    }

    enum CodingKeys: String, CodingKey {
        case elements, url
        case frameEpoch = "frame_epoch"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.elements = try c.decodeIfPresent([BrowserRefItem].self, forKey: .elements) ?? []
        self.url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        self.frameEpoch = try c.decodeIfPresent(UInt64.self, forKey: .frameEpoch) ?? 0
    }
}

/// Live usage telemetry summary returned by `GET /api/v1/usage`.
public struct UsageSummary: Codable, Equatable, Sendable {
    public let activeModel: String
    public let promptTokens: Int64
    public let completionTokens: Int64
    public let activeSessions: Int
    public let activeSchedules: Int
    public let circuitBreakerState: String

    enum CodingKeys: String, CodingKey {
        case activeModel = "active_model"
        case promptTokens = "prompt_tokens"
        case completionTokens = "completion_tokens"
        case activeSessions = "active_sessions"
        case activeSchedules = "active_schedules"
        case circuitBreakerState = "circuit_breaker_state"
    }
}

/// Interactive single- or multi-select AskQuestion card.
public struct AskQuestionCard: Equatable, Sendable {
    public let question: String
    public let options: [String]
    public let multiSelect: Bool

    public init(question: String, options: [String], multiSelect: Bool = false) {
        self.question = question
        self.options = options
        self.multiSelect = multiSelect
    }
}

public let antigravityMobileWorkflows: [String] = [
    "/plan", "/fast", "/btw", "/goal", "/compact", "/schedule",
    "/browser", "/grill-me", "/teamwork", "/learn", "/boost", "/ask",
]

/// Summary record for one installed plugin (`GET /api/v1/plugins`).
public struct PluginSummary: Codable, Equatable, Identifiable, Sendable {
    public var id: String { pluginId }
    public let pluginId: String
    public let bundleCasDigest: String
    public let scope: String
    public let state: String
    public let trustRank: String
    public let licenseSpdx: String
    public let sourceUri: String
    public let tapId: String?
    public let crlState: String

    enum CodingKeys: String, CodingKey {
        case pluginId = "plugin_id"
        case bundleCasDigest = "bundle_cas_digest"
        case scope, state
        case trustRank = "trust_rank"
        case licenseSpdx = "license_spdx"
        case sourceUri = "source_uri"
        case tapId = "tap_id"
        case crlState = "crl_state"
    }
}

/// Response returned by `GET /api/v1/plugins`.
public struct PluginListResponse: Codable, Equatable, Sendable {
    public let safeMode: Bool
    public let plugins: [PluginSummary]

    enum CodingKeys: String, CodingKey {
        case safeMode = "safe_mode"
        case plugins
    }
}

/// Response returned by mutating `/api/v1/plugins/*` routes.
public struct PluginActionResponse: Codable, Equatable, Sendable {
    public let pluginId: String
    public let state: String
    public let revokedCount: UInt64

    enum CodingKeys: String, CodingKey {
        case pluginId = "plugin_id"
        case state
        case revokedCount = "revoked_count"
    }
}

/// Response returned by `GET /api/v1/plugins/explain`.
public struct PluginExplainResponse: Codable, Equatable, Sendable {
    public let plugin: PluginSummary
    public let cedarDecision: String
    public let policyIds: [String]
    public let quarantinedReason: String?

    enum CodingKeys: String, CodingKey {
        case plugin
        case cedarDecision = "cedar_decision"
        case policyIds = "policy_ids"
        case quarantinedReason = "quarantined_reason"
    }
}

/// Summary projection for one active plugin `UiSlotTree` (`GET /api/v1/plugins/slots`).
public struct PluginUiSlotSummary: Codable, Equatable, Identifiable, Sendable {
    public var id: String { "\(pluginId):\(slotId)" }
    public let schemaVersion: UInt16
    public let pluginId: String
    public let slotId: String
    public let title: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case pluginId = "plugin_id"
        case slotId = "slot_id"
        case title
    }
}

/// Response returned by `GET /api/v1/plugins/slots`.
public struct PluginUiSlotListResponse: Codable, Equatable, Sendable {
    public let safeMode: Bool
    public let slots: [PluginUiSlotSummary]

    enum CodingKeys: String, CodingKey {
        case safeMode = "safe_mode"
        case slots
    }
}

/// Immutable causal Zed Delta provenance operation (`GET /api/v1/daemon/delta`).
public struct DeltaOpDto: Codable, Equatable, Identifiable, Sendable {
    public var id: UInt64 { opId }
    public let opId: UInt64
    public let parentOpIds: [UInt64]
    public let threadId: String
    public let turnId: UInt64
    public let worktreeId: String
    public let authorKind: String
    public let authorLabel: String
    public let acpSource: String?
    public let changeIdHex: String
    public let patchHashHex: String
    public let promptDigestHex: String
    public let filePath: String
    public let lineStart: Int
    public let lineEnd: Int
    public let lineDelta: Int
    public let summary: String
    public let timestampNs: UInt64

    enum CodingKeys: String, CodingKey {
        case opId = "op_id"
        case parentOpIds = "parent_op_ids"
        case threadId = "thread_id"
        case turnId = "turn_id"
        case worktreeId = "worktree_id"
        case authorKind = "author_kind"
        case authorLabel = "author_label"
        case acpSource = "acp_source"
        case changeIdHex = "change_id_hex"
        case patchHashHex = "patch_hash_hex"
        case promptDigestHex = "prompt_digest_hex"
        case filePath = "file_path"
        case lineStart = "line_start"
        case lineEnd = "line_end"
        case lineDelta = "line_delta"
        case summary
        case timestampNs = "timestamp_ns"
    }
}

/// Virtual worktree metadata returned by `/api/v1/daemon/delta*`.
public struct DeltaWorktreeDto: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let baseOpId: UInt64
    public let headOpId: UInt64
    public let parentWorktreeId: String?
    public let threadId: String
    public let activeFiles: [String]
    public let materializedGitBranch: String?

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case baseOpId = "base_op_id"
        case headOpId = "head_op_id"
        case parentWorktreeId = "parent_worktree_id"
        case threadId = "thread_id"
        case activeFiles = "active_files"
        case materializedGitBranch = "materialized_git_branch"
    }
}

/// Line-anchored review comment returned by `/api/v1/daemon/delta*`.
public struct DeltaCommentDto: Codable, Equatable, Identifiable, Sendable {
    public let id: UInt64
    public let threadId: String
    public let filePath: String
    public let line1Based: Int
    public let opId: UInt64
    public let author: String
    public let body: String
    public let resolved: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case threadId = "thread_id"
        case filePath = "file_path"
        case line1Based = "line_1based"
        case opId = "op_id"
        case author
        case body
        case resolved
    }
}

/// Snapshot returned by `GET /api/v1/daemon/delta`.
public struct DeltaSnapshotResponse: Codable, Equatable, Sendable {
    public let activeWorktreeId: String
    public let ops: [DeltaOpDto]
    public let worktrees: [DeltaWorktreeDto]
    public let comments: [DeltaCommentDto]

    enum CodingKeys: String, CodingKey {
        case activeWorktreeId = "active_worktree_id"
        case ops
        case worktrees
        case comments
    }
}

/// Response returned by `POST /api/v1/daemon/delta/blame`.
public struct DeltaBlameResponse: Codable, Equatable, Sendable {
    public let op: DeltaOpDto?
}

/// Response returned by `POST /api/v1/daemon/delta/share`.
public struct DeltaShareResponse: Codable, Equatable, Sendable {
    public let link: String
}

/// One bounded remote peer cursor entry (`GET /api/v1/daemon/collab/cursors`).
public struct CollabPeerCursorDto: Codable, Equatable, Sendable {
    public let nodeId: [UInt8]
    public let deviceLabel: String
    public let docId: String
    public let line: UInt32
    public let col: UInt32
    public let updatedLamport: UInt64

    enum CodingKeys: String, CodingKey {
        case nodeId = "node_id"
        case deviceLabel = "device_label"
        case docId = "doc_id"
        case line
        case col
        case updatedLamport = "updated_lamport"
    }
}

/// Read-only response returned by `GET /api/v1/daemon/collab/cursors`.
public struct CollabPeerCursorsResponse: Codable, Equatable, Sendable {
    public let cursors: [CollabPeerCursorDto]
}

/// Snapshot returned by `GET /api/v1/mesh/status`.
public struct MeshStatusResponse: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let donorProfile: String?
    public let pausedUntilNs: Int64?
    public let relayUtcDay: String?
    public let relayBytesToday: UInt64?
    public let activeLeases: Int?
    public let pairedPeers: Int?

    enum CodingKeys: String, CodingKey {
        case enabled
        case donorProfile = "donor_profile"
        case pausedUntilNs = "paused_until_ns"
        case relayUtcDay = "relay_utc_day"
        case relayBytesToday = "relay_bytes_today"
        case activeLeases = "active_leases"
        case pairedPeers = "paired_peers"
    }
}

/// One paired peer returned by `GET /api/v1/mesh/peers`.
public struct MeshPeerDto: Codable, Equatable, Identifiable, Sendable {
    public let peerShortId: String
    public let deviceId: String
    public let trustTier: String
    public let allowCompute: Bool
    public let allowInfer: Bool
    public let maxCacheMib: UInt64
    public let online: Bool
    public let activeDevice: String?

    public var id: String { deviceId }

    enum CodingKeys: String, CodingKey {
        case peerShortId = "peer_short_id"
        case deviceId = "device_id"
        case trustTier = "trust_tier"
        case allowCompute = "allow_compute"
        case allowInfer = "allow_infer"
        case maxCacheMib = "max_cache_mib"
        case online
        case activeDevice = "active_device"
    }
}

/// Response returned by `GET /api/v1/mesh/peers`.
public struct MeshPeersResponse: Codable, Equatable, Sendable {
    public let peers: [MeshPeerDto]
}

/// Canonical `serde_repr` `u8` vault identifiers matching `srx-proto::identity::VaultId`.
public enum IdentityVaultId: UInt8, Codable, Equatable, Sendable {
    case appearanceWallboard = 0
    case workspace = 1
    case securityPolicy = 2
    case secrets = 3
    case historyMemory = 4

    public var displayName: String {
        switch self {
        case .appearanceWallboard: return "AppearanceWallboard"
        case .workspace: return "Workspace"
        case .securityPolicy: return "SecurityPolicy"
        case .secrets: return "Secrets"
        case .historyMemory: return "HistoryMemory"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let raw = try? container.decode(UInt8.self) {
            guard let parsed = Self(rawValue: raw) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Unknown IdentityVaultId wire value: \(raw)"
                )
            }
            self = parsed
            return
        }
        let text = try container.decode(String.self)
        switch text.lowercased() {
        case "0", "appearancewallboard", "appearance_wallboard":
            self = .appearanceWallboard
        case "1", "workspace":
            self = .workspace
        case "2", "securitypolicy", "security_policy":
            self = .securityPolicy
        case "3", "secrets":
            self = .secrets
        case "4", "historymemory", "history_memory":
            self = .historyMemory
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown IdentityVaultId value: \(text)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Canonical `serde_repr` `u8` egress tiers matching `srx-proto::policy::EgressTier`.
public enum IdentityEgressTier: UInt8, Codable, Equatable, Sendable {
    case airgapLocal = 0
    case lanVpnMesh = 1
    case internetRelay = 2

    public var displayName: String {
        switch self {
        case .airgapLocal: return "AirgapLocal"
        case .lanVpnMesh: return "LanVpnMesh"
        case .internetRelay: return "InternetRelay"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let raw = try? container.decode(UInt8.self) {
            guard let parsed = Self(rawValue: raw) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Unknown IdentityEgressTier wire value: \(raw)"
                )
            }
            self = parsed
            return
        }
        let text = try container.decode(String.self)
        switch text.lowercased() {
        case "0", "airgaplocal", "airgap_local":
            self = .airgapLocal
        case "1", "lanvpnmesh", "lan_vpn_mesh":
            self = .lanVpnMesh
        case "2", "internetrelay", "internet_relay":
            self = .internetRelay
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown IdentityEgressTier value: \(text)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Canonical `serde_repr` `u8` surface kinds matching `srx-proto::surfaces::SurfaceKind`.
public enum IdentitySurfaceKind: UInt8, Codable, Equatable, Sendable {
    case cli = 1
    case tui = 2
    case desktopGui = 3
    case web = 4
    case mobile = 5
    case tablet = 6
    case tvKiosk = 7

    public var displayName: String {
        switch self {
        case .cli: return "Cli"
        case .tui: return "Tui"
        case .desktopGui: return "DesktopGui"
        case .web: return "Web"
        case .mobile: return "Mobile"
        case .tablet: return "Tablet"
        case .tvKiosk: return "TvKiosk"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let raw = try? container.decode(UInt8.self) {
            guard let parsed = Self(rawValue: raw) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Unknown IdentitySurfaceKind wire value: \(raw)"
                )
            }
            self = parsed
            return
        }
        let text = try container.decode(String.self)
        switch text.lowercased() {
        case "1", "cli":
            self = .cli
        case "2", "tui":
            self = .tui
        case "3", "desktopgui", "desktop_gui":
            self = .desktopGui
        case "4", "web":
            self = .web
        case "5", "mobile":
            self = .mobile
        case "6", "tablet":
            self = .tablet
        case "7", "tvkiosk", "tv_kiosk":
            self = .tvKiosk
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown IdentitySurfaceKind value: \(text)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Canonical `serde_repr` `u8` signer roles matching `srx-proto::identity::SignerRole`.
public enum IdentitySignerRole: UInt8, Codable, Equatable, Sendable {
    case offlineRoot = 0
    case deviceAdmin = 1
    case operational = 2

    public var displayName: String {
        switch self {
        case .offlineRoot: return "OfflineRoot"
        case .deviceAdmin: return "DeviceAdmin"
        case .operational: return "Operational"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let raw = try? container.decode(UInt8.self) {
            guard let parsed = Self(rawValue: raw) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Unknown IdentitySignerRole wire value: \(raw)"
                )
            }
            self = parsed
            return
        }
        let text = try container.decode(String.self)
        switch text.lowercased() {
        case "0", "offlineroot", "offline_root":
            self = .offlineRoot
        case "1", "deviceadmin", "device_admin":
            self = .deviceAdmin
        case "2", "operational":
            self = .operational
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown IdentitySignerRole value: \(text)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Canonical `serde_repr` `u8` failure codes matching `srx-proto::identity::IdentityFailureCode`.
public enum IdentityFailureCode: UInt8, Codable, Equatable, Sendable {
    case aeadTagMismatch = 1
    case epochRollbackRejected = 2
    case keyEquivocationDetected = 3
    case tvWriteRejected = 4
    case airgapBlocked = 5
    case approvalReceiptRequired = 6
    case attestationRequired = 7
    case secretLeakBlocked = 8
    case purgedChunkRejected = 9
    case envelopeDowngradeRejected = 10
    case federationTokenInvalid = 11
    case profileIsolationViolation = 12

    public var displayName: String {
        switch self {
        case .aeadTagMismatch: return "ID_AEAD_TAG_MISMATCH"
        case .epochRollbackRejected: return "ID_EPOCH_ROLLBACK_REJECTED"
        case .keyEquivocationDetected: return "ID_KEY_EQUIVOCATION_DETECTED"
        case .tvWriteRejected: return "ID_TV_WRITE_REJECTED"
        case .airgapBlocked: return "ID_AIRGAP_BLOCKED"
        case .approvalReceiptRequired: return "ID_APPROVAL_RECEIPT_REQUIRED"
        case .attestationRequired: return "ID_ATTESTATION_REQUIRED"
        case .secretLeakBlocked: return "ID_SECRET_LEAK_BLOCKED"
        case .purgedChunkRejected: return "ID_PURGED_CHUNK_REJECTED"
        case .envelopeDowngradeRejected: return "ID_ENVELOPE_DOWNGRADE_REJECTED"
        case .federationTokenInvalid: return "ID_FEDERATION_TOKEN_INVALID"
        case .profileIsolationViolation: return "ID_PROFILE_ISOLATION_VIOLATION"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let raw = try? container.decode(UInt8.self) {
            guard let parsed = Self(rawValue: raw) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Unknown IdentityFailureCode wire value: \(raw)"
                )
            }
            self = parsed
            return
        }
        let text = try container.decode(String.self)
        switch text.lowercased() {
        case "1", "aeadtagmismatch", "aead_tag_mismatch", "id_aead_tag_mismatch":
            self = .aeadTagMismatch
        case "2", "epochrollbackrejected", "epoch_rollback_rejected", "id_epoch_rollback_rejected":
            self = .epochRollbackRejected
        case "3", "keyequivocationdetected", "key_equivocation_detected", "id_key_equivocation_detected":
            self = .keyEquivocationDetected
        case "4", "tvwriterejected", "tv_write_rejected", "id_tv_write_rejected":
            self = .tvWriteRejected
        case "5", "airgapblocked", "airgap_blocked", "id_airgap_blocked":
            self = .airgapBlocked
        case "6", "approvalreceiptrequired", "approval_receipt_required", "id_approval_receipt_required":
            self = .approvalReceiptRequired
        case "7", "attestationrequired", "attestation_required", "id_attestation_required":
            self = .attestationRequired
        case "8", "secretleakblocked", "secret_leak_blocked", "id_secret_leak_blocked":
            self = .secretLeakBlocked
        case "9", "purgedchunkrejected", "purged_chunk_rejected", "id_purged_chunk_rejected":
            self = .purgedChunkRejected
        case "10", "envelopedowngraderejected", "envelope_downgrade_rejected", "id_envelope_downgrade_rejected":
            self = .envelopeDowngradeRejected
        case "11", "federationtokeninvalid", "federation_token_invalid", "id_federation_token_invalid":
            self = .federationTokenInvalid
        case "12", "profileisolationviolation", "profile_isolation_violation", "id_profile_isolation_violation":
            self = .profileIsolationViolation
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown IdentityFailureCode value: \(text)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Summary of one vault epoch inside `IdentityStatusResponse`.
public struct VaultEpochSummaryDto: Codable, Equatable, Identifiable, Sendable {
    public let vaultId: IdentityVaultId
    public let currentEpoch: UInt64
    public let envelopeVer: UInt16

    public var id: UInt8 { vaultId.rawValue }
    public var vaultDisplayName: String { vaultId.displayName }

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case currentEpoch = "current_epoch"
        case envelopeVer = "envelope_ver"
    }
}

/// Response returned by `GET /api/v1/identity/status`.
public struct IdentityStatusResponse: Codable, Equatable, Sendable {
    public let active: Bool
    public let srxId: String?
    public let egressTier: IdentityEgressTier
    public let deviceCount: UInt32
    public let revokedCount: UInt32
    public let vaultEpochs: [VaultEpochSummaryDto]

    public var egressDisplayName: String { egressTier.displayName }

    enum CodingKeys: String, CodingKey {
        case active
        case srxId = "srx_id"
        case egressTier = "egress_tier"
        case deviceCount = "device_count"
        case revokedCount = "revoked_count"
        case vaultEpochs = "vault_epochs"
    }
}

/// Response returned by `POST /api/v1/identity/init`.
public struct IdentityInitResponse: Codable, Equatable, Sendable {
    public let srxId: String
    public let nodeIdHex: String
    public let genesisEntryHashHex: String
    public let recoveryKit: String?
    public let createdNs: Int64

    enum CodingKeys: String, CodingKey {
        case srxId = "srx_id"
        case nodeIdHex = "node_id_hex"
        case genesisEntryHashHex = "genesis_entry_hash_hex"
        case recoveryKit = "recovery_kit"
        case createdNs = "created_ns"
    }
}

/// Response returned by `POST /api/v1/identity/unlink`.
public struct IdentityUnlinkResponse: Codable, Equatable, Sendable {
    public let unlinked: Bool
    public let previousSrxId: String?

    enum CodingKeys: String, CodingKey {
        case unlinked
        case previousSrxId = "previous_srx_id"
    }
}

/// Paired or revoked device entry returned by `GET /api/v1/identity/devices`.
public struct IdentityDeviceDto: Codable, Equatable, Identifiable, Sendable {
    public let nodeIdHex: String
    public let deviceLabel: String
    public let surfaceKind: IdentitySurfaceKind
    public let vaultMask: UInt8
    public let role: IdentitySignerRole
    public let revoked: Bool

    public var id: String { nodeIdHex }
    public var surfaceDisplayName: String { surfaceKind.displayName }
    public var roleDisplayName: String { role.displayName }

    enum CodingKeys: String, CodingKey {
        case nodeIdHex = "node_id_hex"
        case deviceLabel = "device_label"
        case surfaceKind = "surface_kind"
        case vaultMask = "vault_mask"
        case role
        case revoked
    }
}

/// Response returned by `GET /api/v1/identity/devices`.
public struct IdentityDeviceListResponse: Codable, Equatable, Sendable {
    public let srxId: String?
    public let devices: [IdentityDeviceDto]

    enum CodingKeys: String, CodingKey {
        case srxId = "srx_id"
        case devices
    }
}

/// Response returned by `POST /api/v1/identity/devices/add`.
public struct IdentityDeviceAddResponse: Codable, Equatable, Sendable {
    public let entryHashHex: String
    public let device: IdentityDeviceDto

    enum CodingKeys: String, CodingKey {
        case entryHashHex = "entry_hash_hex"
        case device
    }
}

/// Response returned by `POST /api/v1/identity/devices/revoke`.
public struct IdentityDeviceRevokeResponse: Codable, Equatable, Sendable {
    public let entryHashHex: String
    public let revokedNodeIdHex: String
    public let rotatedVaults: [VaultEpochSummaryDto]

    enum CodingKeys: String, CodingKey {
        case entryHashHex = "entry_hash_hex"
        case revokedNodeIdHex = "revoked_node_id_hex"
        case rotatedVaults = "rotated_vaults"
    }
}

/// Response returned by `POST /api/v1/identity/link-tv`.
public struct IdentityLinkTvResponse: Codable, Equatable, Sendable {
    public let entryHashHex: String
    public let tvNodeIdHex: String
    public let vaultMask: UInt8
    public let readOnly: Bool

    enum CodingKeys: String, CodingKey {
        case entryHashHex = "entry_hash_hex"
        case tvNodeIdHex = "tv_node_id_hex"
        case vaultMask = "vault_mask"
        case readOnly = "read_only"
    }
}

/// Response returned by `GET /api/v1/identity/recovery/export`.
public struct IdentityRecoveryExportResponse: Codable, Equatable, Sendable {
    public let srxId: String
    public let keyPrefix: String
    public let pkRecX25519Hex: String
    public let minEnvelopeVer: UInt16
    public let warning: String

    enum CodingKeys: String, CodingKey {
        case srxId = "srx_id"
        case keyPrefix = "key_prefix"
        case pkRecX25519Hex = "pk_rec_x25519_hex"
        case minEnvelopeVer = "min_envelope_ver"
        case warning
    }
}

/// Response returned by `POST /api/v1/identity/sync`.
public struct IdentityVaultSyncResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let syncedVaults: [VaultEpochSummaryDto]
    public let failureCode: IdentityFailureCode?

    public var failureCodeDisplayName: String? { failureCode?.displayName }

    enum CodingKeys: String, CodingKey {
        case ok
        case syncedVaults = "synced_vaults"
        case failureCode = "failure_code"
    }
}

/// Response returned by `POST /api/v1/identity/recovery/rotate`.
public struct IdentityRecoveryRotateResponse: Codable, Equatable, Sendable {
    public let entryHashHex: String
    public let newPkRecX25519Hex: String
    public let minEnvelopeVer: UInt16
    public let rotationChecklist: [String]

    enum CodingKeys: String, CodingKey {
        case entryHashHex = "entry_hash_hex"
        case newPkRecX25519Hex = "new_pk_rec_x25519_hex"
        case minEnvelopeVer = "min_envelope_ver"
        case rotationChecklist = "rotation_checklist"
    }
}

/// Response returned by `POST /api/v1/identity/vault/purge`.
public struct IdentityVaultPurgeChunkResponse: Codable, Equatable, Sendable {
    public let purged: Bool
    public let chunkHashHex: String
    public let vaultEpoch: UInt64
    public let purgedNs: Int64

    enum CodingKeys: String, CodingKey {
        case purged
        case chunkHashHex = "chunk_hash_hex"
        case vaultEpoch = "vault_epoch"
        case purgedNs = "purged_ns"
    }
}

/// Response returned by `POST /api/v1/identity/policy/apply`.
public struct IdentityPolicyApplyResponse: Codable, Equatable, Sendable {
    public let applied: Bool
    public let vaultEpoch: UInt64
    public let failureCode: IdentityFailureCode?

    public var failureCodeDisplayName: String? { failureCode?.displayName }

    enum CodingKeys: String, CodingKey {
        case applied
        case vaultEpoch = "vault_epoch"
        case failureCode = "failure_code"
    }
}

/// Canonical `serde_repr` `u8` federation kinds matching `srx-proto::identity::FederationKind`.
public enum IdentityFederationKind: UInt8, Codable, Equatable, Sendable {
    case oidcJwks = 1
    case didWeb = 2
    case sigstoreFulcio = 3

    public var displayName: String {
        switch self {
        case .oidcJwks: return "OidcJwks"
        case .didWeb: return "DidWeb"
        case .sigstoreFulcio: return "SigstoreFulcio"
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Verified federation binding record (`ADR-0031`).
public struct FederatedAttestationRecordDto: Codable, Equatable, Identifiable, Sendable {
    public let attestationIdHex: String
    public let kind: IdentityFederationKind
    public let issuer: String
    public let subject: String
    public let audience: String
    public let jwksKid: String
    public let didWeb: String?
    public let issuedNs: Int64
    public let expiresNs: Int64
    public let revoked: Bool

    public var id: String { attestationIdHex }

    enum CodingKeys: String, CodingKey {
        case attestationIdHex = "attestation_id_hex"
        case kind
        case issuer
        case subject
        case audience
        case jwksKid = "jwks_kid"
        case didWeb = "did_web"
        case issuedNs = "issued_ns"
        case expiresNs = "expires_ns"
        case revoked
    }
}

/// Response returned by `POST /api/v1/identity/federation/bind`.
public struct IdentityFederationBindResponse: Codable, Equatable, Sendable {
    public let bound: Bool
    public let record: FederatedAttestationRecordDto?
    public let failureCode: IdentityFailureCode?

    enum CodingKeys: String, CodingKey {
        case bound
        case record
        case failureCode = "failure_code"
    }
}

/// Response returned by `GET /api/v1/identity/federation/list`.
public struct IdentityFederationListResponse: Codable, Equatable, Sendable {
    public let bindings: [FederatedAttestationRecordDto]
}

/// Response returned by `POST /api/v1/identity/federation/revoke`.
public struct IdentityFederationRevokeResponse: Codable, Equatable, Sendable {
    public let revoked: Bool
    public let attestationIdHex: String

    enum CodingKeys: String, CodingKey {
        case revoked
        case attestationIdHex = "attestation_id_hex"
    }
}

/// Summary of one isolated local `SrxId` profile (`ADR-0031`).
public struct IdentityProfileSummaryDto: Codable, Equatable, Identifiable, Sendable {
    public let slug: String
    public let active: Bool
    public let isDefault: Bool

    public var id: String { slug }

    enum CodingKeys: String, CodingKey {
        case slug
        case active
        case isDefault = "is_default"
    }
}

/// Response returned by `GET /api/v1/identity/profiles`.
public struct IdentityProfileListResponse: Codable, Equatable, Sendable {
    public let profiles: [IdentityProfileSummaryDto]
}

/// Summary returned by `GET /api/v1/ide/state`.
public struct IdeStateSummary: Codable, Equatable, Sendable {
    public let trustDefault: String
    public let settingsSchemaCount: Int
    public let keybindingCount: Int
    public let keybindingConflictCount: Int
    public let activeLocale: String
    public let locales: [String]
    public let srxTasksToml: Bool
    public let vscodeSettings: Bool
    public let vscodeKeybindings: Bool
    public let vscodeTasks: Bool

    enum CodingKeys: String, CodingKey {
        case trustDefault = "trust_default"
        case settingsSchemaCount = "settings_schema_count"
        case keybindingCount = "keybinding_count"
        case keybindingConflictCount = "keybinding_conflict_count"
        case activeLocale = "active_locale"
        case locales
        case srxTasksToml = "srx_tasks_toml"
        case vscodeSettings = "vscode_settings"
        case vscodeKeybindings = "vscode_keybindings"
        case vscodeTasks = "vscode_tasks"
    }
}

/// Dry-run response returned by `POST /api/v1/ide/import-vscode`.
public struct IdeImportResult: Codable, Equatable, Sendable {
    public let applied: Bool
    public let autoRunDenied: Bool
    public let settingsImported: [String]
    public let settingsSkipped: [String]
    public let blockedSecurityKeys: [String]
    public let keybindingsImported: Int

    enum CodingKeys: String, CodingKey {
        case applied
        case autoRunDenied = "auto_run_denied"
        case settingsImported = "settings_imported"
        case settingsSkipped = "settings_skipped"
        case blockedSecurityKeys = "blocked_security_keys"
        case keybindingsImported = "keybindings_imported"
    }
}

/// Rolling-window quota entry returned by `GET /api/v1/quota/summary`.
public struct QuotaWindowDto: Codable, Equatable, Sendable {
    public let accountFp: String
    public let provider: String
    public let handleLabel: String
    public let windowKind: String
    public let billingClass: String
    public let trustRing: String
    public let source: String
    public let draining: Bool
    public let limitRequests: UInt64?
    public let remainingRequests: UInt64?
    public let limitTokens: UInt64?
    public let remainingTokens: UInt64?
    public let resetAtNs: Int64?
    public let stalenessMs: UInt64
    public let updatedNs: Int64

    enum CodingKeys: String, CodingKey {
        case provider, source, draining
        case accountFp = "account_fp"
        case handleLabel = "handle_label"
        case windowKind = "window_kind"
        case billingClass = "billing_class"
        case trustRing = "trust_ring"
        case limitRequests = "limit_requests"
        case remainingRequests = "remaining_requests"
        case limitTokens = "limit_tokens"
        case remainingTokens = "remaining_tokens"
        case resetAtNs = "reset_at_ns"
        case stalenessMs = "staleness_ms"
        case updatedNs = "updated_ns"
    }
}

/// Subscription quota summary returned by `GET /api/v1/quota/summary`.
public struct QuotaSummaryDto: Codable, Equatable, Sendable {
    public let quotaRevision: UInt64
    public let activeProvider: String?
    public let activeAccountFp: String?
    public let quarantinedAccounts: UInt32
    public let drainingAccounts: UInt32
    public let windows: [QuotaWindowDto]

    enum CodingKeys: String, CodingKey {
        case windows
        case quotaRevision = "quota_revision"
        case activeProvider = "active_provider"
        case activeAccountFp = "active_account_fp"
        case quarantinedAccounts = "quarantined_accounts"
        case drainingAccounts = "draining_accounts"
    }
}

/// Non-PII credential pool account row returned by `GET /api/v1/auth/pool`.
public struct PoolAccountDto: Codable, Equatable, Sendable {
    public let accountFp: String
    public let provider: String
    public let handleLabel: String
    public let authKind: String
    public let trustRing: String
    public let status: String
    public let draining: Bool
    public let reasonCode: String?
    public let consecutiveFaults: UInt8
    public let weight: UInt32
    public let tokenEpoch: UInt64
    public let cooldownUntilNs: Int64?
    public let updatedNs: Int64

    enum CodingKeys: String, CodingKey {
        case provider, status, draining, weight
        case accountFp = "account_fp"
        case handleLabel = "handle_label"
        case authKind = "auth_kind"
        case trustRing = "trust_ring"
        case reasonCode = "reason_code"
        case consecutiveFaults = "consecutive_faults"
        case tokenEpoch = "token_epoch"
        case cooldownUntilNs = "cooldown_until_ns"
        case updatedNs = "updated_ns"
    }
}

/// Credential pool status returned by `GET /api/v1/auth/pool`.
public struct PoolStatusDto: Codable, Equatable, Sendable {
    public let quotaRevision: UInt64
    public let accounts: [PoolAccountDto]

    enum CodingKeys: String, CodingKey {
        case accounts
        case quotaRevision = "quota_revision"
    }
}

/// Response returned by `POST /api/v1/auth/pool/action`.
public struct PoolActionResp: Codable, Equatable, Sendable {
    public let ok: Bool
    public let action: String
    public let accountFp: String
    public let tokenEpoch: UInt64
    public let quotaRevision: UInt64
    public let detail: String

    enum CodingKeys: String, CodingKey {
        case ok, action, detail
        case accountFp = "account_fp"
        case tokenEpoch = "token_epoch"
        case quotaRevision = "quota_revision"
    }
}

/// Touch terminal extra-key bar definitions and plain-language host connection labels.
public enum TerminalExtraKeys {
    public struct KeyItem: Identifiable, Equatable, Sendable {
        public let id: String
        public let label: String
        public let sequence: String

        public init(id: String, label: String, sequence: String) {
            self.id = id
            self.label = label
            self.sequence = sequence
        }
    }

    public static let all: [KeyItem] = [
        KeyItem(id: "esc", label: "Esc", sequence: "\u{1B}"),
        KeyItem(id: "tab", label: "Tab", sequence: "\t"),
        KeyItem(id: "ctrl_c", label: "Ctrl+C", sequence: "\u{03}"),
        KeyItem(id: "ctrl_d", label: "Ctrl+D", sequence: "\u{04}"),
        KeyItem(id: "up", label: "↑", sequence: "\u{1B}[A"),
        KeyItem(id: "down", label: "↓", sequence: "\u{1B}[B"),
        KeyItem(id: "left", label: "←", sequence: "\u{1B}[D"),
        KeyItem(id: "right", label: "→", sequence: "\u{1B}[C"),
    ]

    public static func hostConnectionLabel(baseUrl: String, connected: Bool, rttMs: Int? = nil) -> String {
        let host = URL(string: baseUrl)?.host.flatMap { $0.isEmpty ? nil : $0 } ?? "local host"
        if connected {
            if let rttMs {
                return "Connected · \(rttMs)ms · Proxied via \(host)"
            }
            return "Connected · Proxied via \(host)"
        }
        return "Host offline — Retry · \(host)"
    }
}

/// Shared non-PII formatting helpers for quota ETAs, fault classes, and exhaustion banners.
public enum QuotaFormatting {
    public static func currentNowNs(pool: PoolStatusDto?, summary: QuotaSummaryDto?) -> Int64 {
        let sysNowNs = Int64(max(0, Date().timeIntervalSince1970 * 1_000_000_000.0))
        let maxWindow = summary?.windows.map(\.updatedNs).max() ?? 0
        let maxAcct = pool?.accounts.map(\.updatedNs).max() ?? 0
        return max(sysNowNs, max(maxWindow, maxAcct))
    }

    public static func formatDurationRemaining(targetNs: Int64, nowNs: Int64) -> String? {
        let deltaNs = targetNs &- nowNs
        if deltaNs <= 0 {
            return nil
        }
        let totalSecs = max(1, deltaNs / 1_000_000_000)
        let days = totalSecs / 86_400
        let hours = (totalSecs % 86_400) / 3_600
        let mins = (totalSecs % 3_600) / 60
        let secs = totalSecs % 60
        if days > 0 {
            return "\(days)d \(hours)h"
        } else if hours > 0 {
            return "\(hours)h \(mins)m"
        } else if mins > 0 {
            return "\(mins)m \(secs)s"
        } else {
            return "\(secs)s"
        }
    }

    public static func accountFaultSummary(_ acct: PoolAccountDto, nowNs: Int64) -> String {
        var parts = ["ring \(acct.trustRing)", "faults \(acct.consecutiveFaults)/3"]
        if let reason = acct.reasonCode, !reason.isEmpty {
            parts.append(reason)
        }
        if acct.draining {
            parts.append("draining")
        }
        if let cd = acct.cooldownUntilNs, let eta = formatDurationRemaining(targetNs: cd, nowNs: nowNs) {
            parts.append("cooldown \(eta)")
        }
        return parts.joined(separator: " · ")
    }

    public static func poolExhaustionSummary(
        pool: PoolStatusDto,
        summary: QuotaSummaryDto?,
        nowNs: Int64
    ) -> String? {
        if pool.accounts.isEmpty {
            return nil
        }
        var quarantined = 0
        var cooldown = 0
        var reauth = 0
        var draining = 0
        var exhausted = 0
        var earliestNs: Int64?

        for acct in pool.accounts {
            let acctWindows = summary?.windows.filter { $0.accountFp == acct.accountFp } ?? []
            let anyEmpty = acctWindows.contains { w in
                let reqEmpty = (w.remainingRequests == 0 && (w.limitRequests ?? 0) > 0)
                let tokEmpty = (w.remainingTokens == 0 && (w.limitTokens ?? 0) > 0)
                return reqEmpty || tokEmpty
            }
            if (acct.status == "active" || acct.status == "healthy") && !acct.draining && !anyEmpty {
                return nil
            }
            switch acct.status {
            case "quarantined": quarantined += 1
            case "cooldown": cooldown += 1
            case "reauth_required", "auth_expired": reauth += 1
            default:
                if acct.draining {
                    draining += 1
                } else {
                    exhausted += 1
                }
            }
            if let cd = acct.cooldownUntilNs, cd > nowNs {
                earliestNs = min(earliestNs ?? cd, cd)
            }
            for w in acctWindows {
                if let reset = w.resetAtNs, reset > nowNs {
                    earliestNs = min(earliestNs ?? reset, reset)
                }
            }
        }

        var parts: [String] = []
        if cooldown > 0 { parts.append("\(cooldown) cooldown") }
        if quarantined > 0 { parts.append("\(quarantined) quarantined") }
        if reauth > 0 { parts.append("\(reauth) re-auth") }
        if draining > 0 { parts.append("\(draining) draining") }
        if exhausted > 0 { parts.append("\(exhausted) exhausted") }
        let breakdown = parts.isEmpty ? "" : " (\(parts.joined(separator: ", ")))"
        let etaSuffix = earliestNs
            .flatMap { formatDurationRemaining(targetNs: $0, nowNs: nowNs) }
            .map { " · earliest reset in \($0)" } ?? ""
        return "All \(pool.accounts.count) accounts unavailable\(breakdown)\(etaSuffix)"
    }
}

/// Worktree file entry returned by `GET /api/v1/files` or `POST /api/v1/files/list`.
public struct WorkspaceFileListItemDto: Codable, Equatable, Sendable {
    public let name: String
    public let isDir: Bool
    public let sizeBytes: UInt64

    public init(name: String, isDir: Bool, sizeBytes: UInt64) {
        self.name = name
        self.isDir = isDir
        self.sizeBytes = sizeBytes
    }

    enum CodingKeys: String, CodingKey {
        case name
        case relPath = "rel_path"
        case isDir = "is_dir"
        case sizeBytes = "size_bytes"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let relPath = try c.decodeIfPresent(String.self, forKey: .relPath), !relPath.isEmpty {
            self.name = relPath
        } else {
            self.name = try c.decode(String.self, forKey: .name)
        }
        self.isDir = try c.decodeIfPresent(Bool.self, forKey: .isDir) ?? false
        self.sizeBytes = try c.decodeIfPresent(UInt64.self, forKey: .sizeBytes) ?? 0
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(isDir, forKey: .isDir)
        try c.encode(sizeBytes, forKey: .sizeBytes)
    }
}

/// Paginated file read response returned by `POST /api/v1/files/read` (`CMD_WORKSPACE_FILE_READ`).
public struct WorkspaceFileReadResponse: Codable, Equatable, Sendable {
    public let relPath: String
    public let offset: UInt64
    public let totalBytes: UInt64
    public let eof: Bool
    public let contentUtf8: String

    public init(
        relPath: String,
        offset: UInt64 = 0,
        totalBytes: UInt64 = 0,
        eof: Bool = true,
        contentUtf8: String = ""
    ) {
        self.relPath = relPath
        self.offset = offset
        self.totalBytes = totalBytes
        self.eof = eof
        self.contentUtf8 = contentUtf8
    }

    enum CodingKeys: String, CodingKey {
        case offset, eof
        case relPath = "rel_path"
        case totalBytes = "total_bytes"
        case contentUtf8 = "content_utf8"
    }
}

/// Response returned by `POST /api/v1/approvals/device-check` (`CMD_DEVICE_APPROVAL_CHECK`).
public struct DeviceApprovalCheckResponse: Codable, Equatable, Sendable {
    public let accepted: Bool
    public let reason: String?

    public init(accepted: Bool, reason: String? = nil) {
        self.accepted = accepted
        self.reason = reason
    }
}

/// Bounded media blob materialized into a `0600` app-sandbox temp file.
public struct MediaBlobHandle: Equatable, Sendable {
    public let relPath: String
    public let contentType: String
    public let byteCount: Int
    public let localFileUrl: URL

    public init(relPath: String, contentType: String, byteCount: Int, localFileUrl: URL) {
        self.relPath = relPath
        self.contentType = contentType
        self.byteCount = byteCount
        self.localFileUrl = localFileUrl
    }
}

/// One raw SSE v2 event block streamed from `/api/v1/events/sse?protocol=v2`.
public struct SseV2Chunk: Sendable {
    public let rawBlock: Data
    public let lastEventId: String?
    public let eventName: String?
    public let snapshot: GatewaySnapshot?

    public init(
        rawBlock: Data,
        lastEventId: String?,
        eventName: String?,
        snapshot: GatewaySnapshot?
    ) {
        self.rawBlock = rawBlock
        self.lastEventId = lastEventId
        self.eventName = eventName
        self.snapshot = snapshot
    }
}

/// Single background task rollup row returned by `GET /api/v1/tasks/summary`.
public struct BgTaskRollupEntryDto: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let kind: String
    public let label: String
    public let state: String
    public let failed: Bool
}

/// Background task summary returned by `GET /api/v1/tasks/summary`.
public struct BgTasksSummaryDto: Codable, Equatable, Sendable {
    public let activeCount: UInt16
    public let failedCount: UInt16
    public let entries: [BgTaskRollupEntryDto]
    public let truncated: Bool

    enum CodingKeys: String, CodingKey {
        case entries, truncated
        case activeCount = "active_count"
        case failedCount = "failed_count"
    }
}

/// Lazy `srx-webview` worker health returned by `GET /api/v1/workers/health`.
public struct WorkerHealthDto: Codable, Equatable, Sendable {
    public let state: String
    public let pid: UInt32?
    public let lastHeartbeatMs: UInt64
    public let crashTrips: UInt8
    public let pssKib: UInt64
    public let availableInBuild: Bool

    enum CodingKeys: String, CodingKey {
        case state, pid
        case lastHeartbeatMs = "last_heartbeat_ms"
        case crashTrips = "crash_trips"
        case pssKib = "pss_kib"
        case availableInBuild = "available_in_build"
    }
}

/// Response returned by `POST /api/v1/workers/restart`.
public struct WorkerRestartRespDto: Codable, Equatable, Sendable {
    public let accepted: Bool
    public let state: String
}

/// Response returned by `POST /api/v1/media/open`.
public struct MediaOpenRespDto: Codable, Equatable, Sendable {
    public let relPath: String
    public let mimeType: String
    public let sizeBytes: UInt64
    public let inlinePreviewAllowed: Bool
    public let osHandoffRequired: Bool
    public let tokenId: String?

    enum CodingKeys: String, CodingKey {
        case relPath = "rel_path"
        case mimeType = "mime_type"
        case sizeBytes = "size_bytes"
        case inlinePreviewAllowed = "inline_preview_allowed"
        case osHandoffRequired = "os_handoff_required"
        case tokenId = "token_id"
    }
}

/// Response returned by `POST /api/v1/files/read`.
public struct WorkspaceFileReadRespDto: Codable, Equatable, Sendable {
    public let relPath: String
    public let offset: UInt64
    public let totalBytes: UInt64
    public let eof: Bool
    public let contentUtf8: String

    enum CodingKeys: String, CodingKey {
        case offset, eof
        case relPath = "rel_path"
        case totalBytes = "total_bytes"
        case contentUtf8 = "content_utf8"
    }
}

/// Response returned by `POST /api/v1/plugins/slot-action`.
public struct PluginUiSlotActionRespDto: Codable, Equatable, Sendable {
    public let pluginId: String
    public let slotId: String
    public let actionId: String
    public let accepted: Bool
    public let message: String

    enum CodingKeys: String, CodingKey {
        case accepted, message
        case pluginId = "plugin_id"
        case slotId = "slot_id"
        case actionId = "action_id"
    }
}

/// Response returned by `POST /api/v1/worktrees/apply-patch`.
public struct ApplyPatchResp: Codable, Equatable, Sendable {
    public let ok: Bool
    public let applied: Bool
    public let worktreeId: String

    enum CodingKeys: String, CodingKey {
        case ok, applied
        case worktreeId = "worktree_id"
    }
}

/// Touch quick-command palette entries and case-insensitive filtering helper.
public enum QuickCommandPalette {
    public struct CommandItem: Identifiable, Equatable, Sendable {
        public let id: String
        public let title: String
        public let subtitle: String
        public let destination: String

        public init(id: String, title: String, subtitle: String, destination: String) {
            self.id = id
            self.title = title
            self.subtitle = subtitle
            self.destination = destination
        }
    }

    public static let all: [CommandItem] = [
        CommandItem(id: "files", title: "Open Files", subtitle: "Browse confined worktree files", destination: "files"),
        CommandItem(id: "diff", title: "Review Diff", subtitle: "Inspect unified diffs and apply patches", destination: "diff"),
        CommandItem(id: "terminal", title: "Open Terminal", subtitle: "Attach to live PTY sessions", destination: "terminal"),
        CommandItem(id: "roam", title: "Roam Places & Inbox", subtitle: "Places, Invites, Canvas, Steps, Info", destination: "roam"),
        CommandItem(id: "quota", title: "Subscription Quota", subtitle: "Inspect rolling windows and account pool", destination: "quota"),
        CommandItem(id: "approvals", title: "Pending Approvals", subtitle: "Triage gated agent actions", destination: "approvals"),
        CommandItem(id: "refresh", title: "Refresh Daemon", subtitle: "Sync latest worktrees and status", destination: "refresh"),
    ]

    public static func filter(_ query: String) -> [CommandItem] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if needle.isEmpty {
            return all
        }
        return all.filter {
            $0.title.lowercased().contains(needle) || $0.subtitle.lowercased().contains(needle)
        }
    }
}

/// Pi Roam Place summary synced via `/api/v1/roam/places`.
public struct RoamPlaceDto: Identifiable, Codable, Equatable, Sendable {
    public let placeId: String
    public let parentId: String?
    public let title: String
    public let privateFlag: Bool
    public let inheritThings: Bool
    public let pinned: Bool
    public let archived: Bool
    public var id: String { placeId }

    enum CodingKeys: String, CodingKey {
        case placeId = "place_id"
        case parentId = "parent_id"
        case title
        case privateFlag = "private_flag"
        case inheritThings = "inherit_things"
        case pinned, archived
    }
}

/// Pi Roam Thing summary synced via `/api/v1/roam/places`.
public struct RoamThingDto: Identifiable, Codable, Equatable, Sendable {
    public let thingId: String
    public let placeId: String
    public let kind: Int
    public let inheritMode: Int
    public let title: String
    public let payloadJson: String
    public var id: String { thingId }

    enum CodingKeys: String, CodingKey {
        case thingId = "thing_id"
        case placeId = "place_id"
        case kind
        case inheritMode = "inherit_mode"
        case title
        case payloadJson = "payload_json"
    }
}

/// Pi Roam Invite summary synced via `/api/v1/roam/invites`.
public struct RoamInviteDto: Identifiable, Codable, Equatable, Sendable {
    public let inviteId: String
    public let slug: String
    public let scopePlaceId: String
    public let maxUses: UInt32
    public let usedCount: UInt32
    public var id: String { inviteId }

    enum CodingKeys: String, CodingKey {
        case inviteId = "invite_id"
        case slug
        case scopePlaceId = "scope_place_id"
        case maxUses = "max_uses"
        case usedCount = "used_count"
    }
}

/// Pi Roam Unified Inbox item synced via `/api/v1/roam/inbox`.
public struct RoamInboxItemDto: Identifiable, Codable, Equatable, Sendable {
    public let requestId: String
    public let placeId: String
    public let sessionId: String
    public let title: String
    public let detailJson: String
    public let status: String
    public let createdNs: Int64
    public let resolvedNs: Int64?
    public var id: String { requestId }

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case placeId = "place_id"
        case sessionId = "session_id"
        case title
        case detailJson = "detail_json"
        case status
        case createdNs = "created_ns"
        case resolvedNs = "resolved_ns"
    }
}

/// 12 Roam parity settings mirrored from `AntigravitySettingsDto`.
public struct RoamSettingsDto: Codable, Equatable, Sendable {
    public var startApp: String = "home"
    public var chatModeDefault: String = "normal"
    public var transcriptDetailLevel: UInt8 = 1
    public var textZoomPct: UInt16 = 100
    public var showAllThings: Bool = false
    public var placeInheritDefault: Bool = true
    public var publicHosts: [String] = []
    public var a2aEnabled: Bool = false
    public var canvasFollowEnabled: Bool = true
    public var widgetsSandboxOnly: Bool = true
    public var backupTarget: String = "local-only"
    public var onboardingCompleted: Bool = false
}

/// Canonical segmented chip strip for Pi Roam mobile views.
public let ROAM_MOBILE_CHIP_STRIP: [String] = [
    "Chat", "Steps", "Files", "Diff", "Canvas", "Info", "Terminal",
]

/// Pi Roam plugin row synced via `/api/v1/roam/plugins`.
public struct RoamPluginRowDto: Identifiable, Codable, Equatable, Sendable {
    public let name: String
    public let title: String
    public let description: String
    public let version: String?
    public let source: UInt8
    public let path: String
    public let required: Bool
    public let enabled: Bool
    public let verdict: UInt8
    public let reason: String?
    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name, title, description, version, source, path, required, enabled, verdict, reason
    }
}

/// One step entry in the Roam Steps timeline.
public struct RoamStepDto: Identifiable, Codable, Equatable, Sendable {
    public let stepIndex: UInt32
    public let kind: String
    public let label: String
    public let status: String
    public let durationMs: UInt64
    public var id: UInt32 { stepIndex }

    enum CodingKeys: String, CodingKey {
        case stepIndex = "step_index"
        case kind, label, status
        case durationMs = "duration_ms"
    }
}

/// Live Roam Steps and 6-tab Session Info response from `/api/v1/roam/steps`.
public struct RoamStepsInfoDto: Codable, Equatable, Sendable {
    public let sessionId: String
    public let steps: [RoamStepDto]
    public let overview: String
    public let traceSummary: String
    public let promptSummary: String
    public let contextSummary: String
    public let dataSummary: String
    public let tasksSummary: String

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case steps, overview
        case traceSummary = "trace_summary"
        case promptSummary = "prompt_summary"
        case contextSummary = "context_summary"
        case dataSummary = "data_summary"
        case tasksSummary = "tasks_summary"
    }
}

/// Persisted 12-step onboarding state from `/api/v1/roam/onboarding`.
public struct RoamOnboardingDto: Codable, Equatable, Sendable {
    public let profileId: String
    public let completedMask: UInt32
    public let currentStep: UInt8
    public let dismissed: Bool
    public let reset: Bool

    enum CodingKeys: String, CodingKey {
        case profileId = "profile_id"
        case completedMask = "completed_mask"
        case currentStep = "current_step"
        case dismissed, reset
    }
}

/// One Roam collaborative canvas operation from `/api/v1/roam/canvas`.
public struct RoamCanvasOpDto: Identifiable, Codable, Equatable, Sendable {
    public let opId: String
    public let placeId: String
    public let authorId: String
    public let tool: UInt8
    public let payloadJson: String
    public let undone: Bool
    public let createdNs: Int64
    public var id: String { opId }

    enum CodingKeys: String, CodingKey {
        case opId = "op_id"
        case placeId = "place_id"
        case authorId = "author_id"
        case tool
        case payloadJson = "payload_json"
        case undone
        case createdNs = "created_ns"
    }
}

/// One scrubbed message search hit from `/api/v1/roam/search`.
public struct RoamMessageHitDto: Identifiable, Codable, Equatable, Sendable {
    public let msgId: String
    public let sessionId: String
    public let placeId: String
    public let senderLabel: String
    public let snippet: String
    public var id: String { msgId }

    enum CodingKeys: String, CodingKey {
        case msgId = "msg_id"
        case sessionId = "session_id"
        case placeId = "place_id"
        case senderLabel = "sender_label"
        case snippet
    }
}

/// One live Roam participant from `/api/v1/roam/presence`.
public struct RoamPresenceDto: Identifiable, Codable, Equatable, Sendable {
    public let principalId: String
    public let displayName: String
    public let isAgent: Bool
    public let role: UInt8
    public var id: String { principalId }

    enum CodingKeys: String, CodingKey {
        case principalId = "principal_id"
        case displayName = "display_name"
        case isAgent = "is_agent"
        case role
    }
}

/// Documentation response payload from `/api/v1/roam/docs`.
public struct RoamDocsRespDto: Codable, Equatable, Sendable {
    public let headings: [String]
    public let body: String
}
