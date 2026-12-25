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

    enum CodingKeys: String, CodingKey {
        case id, title, scope, status
        case sessionId = "session_id"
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
        showByoQuotaTelemetry: Bool = true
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
