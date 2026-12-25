package dev.sharbh.app.net

import org.json.JSONArray
import org.json.JSONObject

data class WorktreeRecord(
    val id: String,
    val slug: String,
    val branch: String,
    val path: String,
    val baseRef: String = "HEAD",
    val cardState: String = "todo",
) {
    companion object {
        fun fromJson(json: JSONObject): WorktreeRecord = WorktreeRecord(
            id = json.optString("id"),
            slug = json.optString("slug"),
            branch = json.optString("branch"),
            path = json.optString("path"),
            baseRef = json.optString("base_ref", "HEAD"),
            cardState = json.optString("card_state", "todo"),
        )
    }
}

data class RunRecord(
    val id: String,
    val name: String,
    val maxDepth: Int = 4,
    val status: String = "active",
) {
    companion object {
        fun fromJson(json: JSONObject): RunRecord = RunRecord(
            id = json.optString("id"),
            name = json.optString("name"),
            maxDepth = json.optInt("max_depth", 4),
            status = json.optString("status", "active"),
        )
    }
}

data class TaskRecord(
    val id: String,
    val runId: String,
    val title: String,
    val status: String,
    val note: String? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): TaskRecord = TaskRecord(
            id = json.optString("id"),
            runId = json.optString("run_id"),
            title = json.optString("title"),
            status = json.optString("status", "pending"),
            note = if (json.isNull("note")) null else json.optString("note"),
        )
    }
}

data class LiveSessionInfo(
    val sessionId: String,
    val program: String,
    val cwd: String,
    val pid: Int,
    val cols: Int,
    val rows: Int,
    val alive: Boolean,
    val exitCode: Int? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): LiveSessionInfo = LiveSessionInfo(
            sessionId = json.optString("session_id"),
            program = json.optString("program", "/bin/sh"),
            cwd = json.optString("cwd"),
            pid = json.optInt("pid", 0),
            cols = json.optInt("cols", 80),
            rows = json.optInt("rows", 24),
            alive = json.optBoolean("alive", false),
            exitCode = if (json.isNull("exit_code")) null else json.optInt("exit_code"),
        )
    }
}

data class PendingApprovalRecord(
    val id: String,
    val title: String,
    val scope: String,
    val status: String,
    val sessionId: String? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): PendingApprovalRecord = PendingApprovalRecord(
            id = json.optString("id"),
            title = json.optString("title"),
            scope = json.optString("scope"),
            status = json.optString("status", "pending"),
            sessionId = if (json.isNull("session_id")) null else json.optString("session_id"),
        )
    }
}

data class GateRecord(
    val id: String,
    val runId: String,
    val question: String,
    val options: List<String>,
    val status: String,
    val decision: String? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): GateRecord {
            val arr = json.optJSONArray("options") ?: JSONArray()
            val opts = (0 until arr.length()).map { arr.optString(it) }
            return GateRecord(
                id = json.optString("id"),
                runId = json.optString("run_id"),
                question = json.optString("question"),
                options = opts,
                status = json.optString("status", "open"),
                decision = if (json.isNull("decision")) null else json.optString("decision"),
            )
        }
    }
}

data class PairedDeviceRecord(
    val id: String,
    val surface: String,
    val ticketCode: String,
    val revoked: Boolean,
    val approved: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): PairedDeviceRecord = PairedDeviceRecord(
            id = json.optString("id"),
            surface = json.optString("surface", "mobile"),
            ticketCode = json.optString("ticket_code"),
            revoked = json.optBoolean("revoked", false),
            approved = json.optBoolean("approved", false),
        )
    }
}

data class WorktreeDiffResp(
    val worktreeId: String,
    val diffUtf8: String,
    val truncated: Boolean,
) {
    companion object {
        fun fromJson(json: JSONObject): WorktreeDiffResp = WorktreeDiffResp(
            worktreeId = json.optString("worktree_id"),
            diffUtf8 = json.optString("diff_utf8"),
            truncated = json.optBoolean("truncated", false),
        )
    }
}

data class PlanListItem(
    val key: String,
    val kind: String,
    val title: String,
    val status: String,
    val priority: String,
    val epic: String? = null,
    val dependsOn: List<String> = emptyList(),
    val labels: List<String> = emptyList(),
    val contentBlake3Hex: String = "",
) {
    companion object {
        fun fromJson(json: JSONObject): PlanListItem {
            val deps = json.optJSONArray("depends_on") ?: JSONArray()
            val lbls = json.optJSONArray("labels") ?: JSONArray()
            return PlanListItem(
                key = json.optString("key"),
                kind = json.optString("kind", "task"),
                title = json.optString("title"),
                status = json.optString("status", "todo"),
                priority = json.optString("priority", "p2"),
                epic = if (json.isNull("epic")) null else json.optString("epic"),
                dependsOn = (0 until deps.length()).map { deps.optString(it) },
                labels = (0 until lbls.length()).map { lbls.optString(it) },
                contentBlake3Hex = json.optString("content_blake3_hex"),
            )
        }
    }
}

data class PlanListResp(
    val items: List<PlanListItem> = emptyList(),
) {
    companion object {
        fun fromJson(json: JSONObject): PlanListResp {
            val arr = json.optJSONArray("items") ?: JSONArray()
            return PlanListResp(
                items = (0 until arr.length()).mapNotNull { idx ->
                    arr.optJSONObject(idx)?.let(PlanListItem::fromJson)
                },
            )
        }
    }
}

data class PlanDetailResp(
    val item: PlanListItem,
    val bodyMarkdown: String = "",
    val truncated: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): PlanDetailResp = PlanDetailResp(
            item = PlanListItem.fromJson(json.optJSONObject("item") ?: JSONObject()),
            bodyMarkdown = json.optString("body_markdown", ""),
            truncated = json.optBoolean("truncated", false),
        )
    }
}

data class PlanMutationResp(
    val item: PlanListItem,
    val readmeSynced: Boolean = false,
    val deleted: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): PlanMutationResp = PlanMutationResp(
            item = PlanListItem.fromJson(json.optJSONObject("item") ?: JSONObject()),
            readmeSynced = json.optBoolean("readme_synced", false),
            deleted = json.optBoolean("deleted", false),
        )
    }
}

data class PlanDagNode(
    val id: String,
    val label: String,
    val status: String,
    val layer: Int,
    val order: Int,
)

data class PlanDagEdge(
    val from: String,
    val to: String,
    val cycleConflict: Boolean = false,
)

data class PlanDagGraph(
    val nodes: List<PlanDagNode>,
    val edges: List<PlanDagEdge>,
    val cycleEdges: Int,
    val sanitizedMermaid: String,
    val autoCollapsed: Boolean,
)

data class PlanGraphResp(
    val mermaid: String,
    val markdown: String = "",
) {
    companion object {
        const val MAX_NODES = 250
        const val MAX_EDGES = 1_000
        const val MAX_BYTES = 32 * 1024
        private val VALID_ID = Regex("^[A-Za-z0-9_-]+$")

        fun fromJson(json: JSONObject): PlanGraphResp = PlanGraphResp(
            mermaid = json.optString("mermaid"),
            markdown = json.optString("markdown"),
        )
    }

    fun parseDag(): PlanDagGraph {
        val raw = if (mermaid.isNotEmpty()) mermaid else markdown
        val stripped = stripFence(raw)
        val bounded = truncateSafely(stripped, MAX_BYTES)
        val safeLines = mutableListOf<String>()
        for (line in bounded.split('\n')) {
            val trimmed = line.trim()
            if (isDangerousLine(trimmed)) continue
            safeLines.add(line)
        }

        val nodeIds = mutableListOf<String>()
        val labels = mutableMapOf<String, String>()
        val statuses = mutableMapOf<String, String>()
        val rawEdges = mutableListOf<Pair<String, String>>()

        fun upsert(id: String, label: String?, status: String?) {
            if (!labels.containsKey(id)) {
                if (nodeIds.size >= MAX_NODES) return
                nodeIds.add(id)
                labels[id] = label ?: id
                statuses[id] = status ?: "todo"
            } else {
                if (label != null) labels[id] = label
                if (status != null) statuses[id] = status
            }
        }

        for (rawLine in safeLines) {
            val trimmed = rawLine.trim()
            val lower = trimmed.lowercase()
            if (trimmed.isEmpty() ||
                trimmed.startsWith("%%") ||
                lower.startsWith("flowchart ") ||
                lower == "flowchart" ||
                lower.startsWith("graph ") ||
                lower == "graph" ||
                lower.startsWith("subgraph ") ||
                lower == "end"
            ) {
                continue
            }
            val arrow = when {
                trimmed.contains("-->") -> "-->"
                trimmed.contains("-.->") -> "-.->"
                else -> null
            }
            if (arrow != null) {
                val idx = trimmed.indexOf(arrow)
                val left = trimmed.substring(0, idx).trim()
                var right = trimmed.substring(idx + arrow.length).trim()
                if (right.startsWith("|")) {
                    val endPipe = right.indexOf('|', 1)
                    if (endPipe > 0) right = right.substring(endPipe + 1).trim()
                }
                val lhs = parseNodeToken(left)
                val rhs = parseNodeToken(right)
                if (lhs != null && rhs != null) {
                    upsert(lhs.first, lhs.second, lhs.third)
                    upsert(rhs.first, rhs.second, rhs.third)
                    if (labels.containsKey(lhs.first) && labels.containsKey(rhs.first) && rawEdges.size < MAX_EDGES) {
                        rawEdges.add(lhs.first to rhs.first)
                    }
                }
            } else {
                val solo = parseNodeToken(trimmed)
                if (solo != null) {
                    upsert(solo.first, solo.second, solo.third)
                }
            }
        }

        val indegree = nodeIds.associateWith { 0 }.toMutableMap()
        val outgoing = nodeIds.associateWith { mutableListOf<String>() }.toMutableMap()
        for ((from, to) in rawEdges) {
            outgoing[from]?.add(to)
            indegree[to] = (indegree[to] ?: 0) + 1
        }
        val layer = mutableMapOf<String, Int>()
        val queue = ArrayDeque(nodeIds.filter { (indegree[it] ?: 0) == 0 })
        val visited = mutableSetOf<String>()
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            visited.add(current)
            val nextLayer = (layer[current] ?: 0) + 1
            for (dst in outgoing[current].orEmpty()) {
                layer[dst] = maxOf(layer[dst] ?: 0, nextLayer)
                val updated = (indegree[dst] ?: 1) - 1
                indegree[dst] = updated
                if (updated == 0) queue.addLast(dst)
            }
        }

        var cycleCount = 0
        val edges = rawEdges.map { (from, to) ->
            val cycle = !visited.contains(from) || !visited.contains(to)
            if (cycle) cycleCount++
            PlanDagEdge(from, to, cycle)
        }
        val layerCounts = mutableMapOf<Int, Int>()
        val nodes = nodeIds.map { id ->
            val lyr = layer[id] ?: 0
            val ord = layerCounts[lyr] ?: 0
            layerCounts[lyr] = ord + 1
            PlanDagNode(id, labels[id] ?: id, statuses[id] ?: "todo", lyr, ord)
        }
        return PlanDagGraph(
            nodes = nodes,
            edges = edges,
            cycleEdges = cycleCount,
            sanitizedMermaid = safeLines.joinToString("\n"),
            autoCollapsed = nodes.size > 40,
        )
    }

    private fun stripFence(source: String): String {
        val marker = "```mermaid"
        val start = source.indexOf(marker)
        if (start < 0) return source
        val after = source.substring(start + marker.length)
        val end = after.indexOf("```")
        return if (end >= 0) after.substring(0, end).trim() else source
    }

    private fun truncateSafely(text: String, maxChars: Int): String {
        if (text.length <= maxChars) return text
        var end = maxChars
        if (end > 0 && Character.isHighSurrogate(text[end - 1])) {
            end -= 1
        }
        return text.substring(0, end)
    }

    private fun startsWithDirectiveKeyword(lower: String, keyword: String): Boolean =
        lower.length > keyword.length && lower.startsWith(keyword) && lower[keyword.length].isWhitespace()

    private fun isDangerousLine(trimmed: String): Boolean {
        val lower = trimmed.lowercase()
        val compact = lower.filterNot { it.isWhitespace() }
        val withoutArrows = lower.replace("-.->", "").replace("-->", "")
        return startsWithDirectiveKeyword(lower, "click") ||
            startsWithDirectiveKeyword(lower, "style") ||
            startsWithDirectiveKeyword(lower, "classdef") ||
            startsWithDirectiveKeyword(lower, "linkstyle") ||
            compact.contains("%%{") ||
            compact.contains("javascript:") ||
            compact.contains("vbscript:") ||
            compact.contains("data:text/html") ||
            compact.contains("href=") ||
            compact.contains("onclick=") ||
            compact.contains("onerror=") ||
            lower.contains("<") ||
            withoutArrows.contains(">")
    }

    private fun parseNodeToken(token: String): Triple<String, String?, String?>? {
        var idPart = token
        var rawLabel: String? = null
        val brk = token.indexOf('[')
        val paren = token.indexOf('(')
        if (brk >= 0) {
            idPart = token.substring(0, brk)
            var inner = token.substring(brk + 1)
            if (inner.endsWith("]")) inner = inner.dropLast(1)
            inner = inner.trim().removeSurrounding("\"")
            rawLabel = inner
        } else if (paren >= 0) {
            idPart = token.substring(0, paren)
            var inner = token.substring(paren + 1)
            if (inner.endsWith(")")) inner = inner.dropLast(1)
            inner = inner.trim().removeSurrounding("\"")
            rawLabel = inner
        }
        val id = idPart.trim()
        if (id.isEmpty() || !VALID_ID.matches(id)) return null
        val trimmedLabel = rawLabel?.trim() ?: return Triple(id, null, null)
        if (trimmedLabel.startsWith("[")) {
            val endTag = trimmedLabel.indexOf(']')
            if (endTag > 1) {
                val status = trimmedLabel.substring(1, endTag).trim().lowercase()
                val label = trimmedLabel.substring(endTag + 1).trim()
                return Triple(id, if (label.isEmpty()) trimmedLabel else label, status)
            }
        }
        return Triple(id, trimmedLabel, "todo")
    }
}

data class SwarmEventRecord(
    val kind: String,
) {
    val isPlanEvent: Boolean
        get() = kind.startsWith("plan_")

    companion object {
        fun fromJson(json: JSONObject): SwarmEventRecord = SwarmEventRecord(
            kind = json.optString("kind"),
        )
    }
}

data class GatewaySnapshot(
    val worktrees: List<WorktreeRecord> = emptyList(),
    val runs: List<RunRecord> = emptyList(),
    val sessions: List<LiveSessionInfo> = emptyList(),
    val approvals: List<PendingApprovalRecord> = emptyList(),
    val planItems: List<PlanListItem> = emptyList(),
    val planMermaid: String = "",
    val swarmEvents: List<SwarmEventRecord> = emptyList(),
) {
    val pendingApprovalCount: Int
        get() = approvals.count { it.status == "pending" }

    companion object {
        fun fromJson(json: JSONObject): GatewaySnapshot = GatewaySnapshot(
            worktrees = jsonArrayObjects(json.optJSONArray("worktrees"), WorktreeRecord::fromJson),
            runs = jsonArrayObjects(json.optJSONArray("runs"), RunRecord::fromJson),
            sessions = jsonArrayObjects(json.optJSONArray("sessions"), LiveSessionInfo::fromJson),
            approvals = jsonArrayObjects(json.optJSONArray("approvals"), PendingApprovalRecord::fromJson),
            planItems = jsonArrayObjects(json.optJSONArray("plan_items"), PlanListItem::fromJson),
            planMermaid = json.optString("plan_mermaid"),
            swarmEvents = jsonArrayObjects(json.optJSONArray("swarm_events"), SwarmEventRecord::fromJson),
        )

        private fun <T> jsonArrayObjects(arr: JSONArray?, mapper: (JSONObject) -> T): List<T> {
            if (arr == null) return emptyList()
            return (0 until arr.length()).mapNotNull { idx -> arr.optJSONObject(idx)?.let(mapper) }
        }
    }
}

data class McpServerStatusDto(
    val serverId: String,
    val pinned: Boolean = false,
    val binaryPresent: Boolean = false,
    val lifecycle: String = "ready",
    val toolCount: Int = 0,
    val lastProbeOk: Boolean? = null,
    val lastElapsedMs: Long? = null,
    val lastError: String? = null,
    val stderrTail: String? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): McpServerStatusDto = McpServerStatusDto(
            serverId = json.optString("server_id"),
            pinned = json.optBoolean("pinned", false),
            binaryPresent = json.optBoolean("binary_present", false),
            lifecycle = json.optString("lifecycle", "ready"),
            toolCount = json.optInt("tool_count", 0),
            lastProbeOk = if (json.isNull("last_probe_ok")) null else json.optBoolean("last_probe_ok"),
            lastElapsedMs = if (json.isNull("last_elapsed_ms")) null else json.optLong("last_elapsed_ms"),
            lastError = if (json.isNull("last_error")) null else json.optString("last_error"),
            stderrTail = if (json.isNull("stderr_tail")) null else json.optString("stderr_tail"),
        )
    }
}

data class McpToolStubDto(
    val serverId: String,
    val name: String,
    val description: String = "",
) {
    companion object {
        fun fromJson(json: JSONObject): McpToolStubDto = McpToolStubDto(
            serverId = json.optString("server_id"),
            name = json.optString("name"),
            description = json.optString("description", ""),
        )
    }
}

data class McpStatusResp(
    val protocolVersion: String = "2025-03-26",
    val serverCount: Int = 0,
    val healthyCount: Int = 0,
    val totalTools: Int = 0,
    val servers: List<McpServerStatusDto> = emptyList(),
    val tools: List<McpToolStubDto> = emptyList(),
    val lastDiagnostic: String? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): McpStatusResp {
            val srvs = json.optJSONArray("servers") ?: JSONArray()
            val tls = json.optJSONArray("tools") ?: JSONArray()
            return McpStatusResp(
                protocolVersion = json.optString("protocol_version", "2025-03-26"),
                serverCount = json.optInt("server_count", 0),
                healthyCount = json.optInt("healthy_count", 0),
                totalTools = json.optInt("total_tools", 0),
                servers = (0 until srvs.length()).mapNotNull { srvs.optJSONObject(it)?.let(McpServerStatusDto::fromJson) },
                tools = (0 until tls.length()).mapNotNull { tls.optJSONObject(it)?.let(McpToolStubDto::fromJson) },
                lastDiagnostic = if (json.isNull("last_diagnostic")) null else json.optString("last_diagnostic"),
            )
        }
    }
}

data class McpProbeResp(
    val ok: Boolean = false,
    val protocolVersion: String = "2025-03-26",
    val probedCount: Int = 0,
    val healthyCount: Int = 0,
    val totalTools: Int = 0,
    val elapsedMs: Long = 0,
    val summary: String = "",
    val servers: List<McpServerStatusDto> = emptyList(),
    val tools: List<McpToolStubDto> = emptyList(),
) {
    companion object {
        fun fromJson(json: JSONObject): McpProbeResp {
            val srvs = json.optJSONArray("servers") ?: JSONArray()
            val tls = json.optJSONArray("tools") ?: JSONArray()
            return McpProbeResp(
                ok = json.optBoolean("ok", false),
                protocolVersion = json.optString("protocol_version", "2025-03-26"),
                probedCount = json.optInt("probed_count", 0),
                healthyCount = json.optInt("healthy_count", 0),
                totalTools = json.optInt("total_tools", 0),
                elapsedMs = json.optLong("elapsed_ms", 0),
                summary = json.optString("summary", ""),
                servers = (0 until srvs.length()).mapNotNull { srvs.optJSONObject(it)?.let(McpServerStatusDto::fromJson) },
                tools = (0 until tls.length()).mapNotNull { tls.optJSONObject(it)?.let(McpToolStubDto::fromJson) },
            )
        }
    }
}

data class McpGrantDto(
    val sessionId: String,
    val serverId: String,
    val toolName: String,
    val schemaDigestHex: String = "",
    val toolFingerprintHex: String = "",
    val maxRisk: Int = 0,
    val grantedNs: Long = 0,
    val expiresNs: Long = 0,
) {
    fun riskLabel(): String = when (maxRisk) {
        0 -> "read-only"
        1 -> "local-reversible"
        2 -> "local-state-write"
        3 -> "network-read"
        4 -> "external-mutation"
        5 -> "destructive"
        else -> "risk-$maxRisk"
    }

    companion object {
        fun fromJson(json: JSONObject): McpGrantDto = McpGrantDto(
            sessionId = json.optString("session_id"),
            serverId = json.optString("server_id"),
            toolName = json.optString("tool_name"),
            schemaDigestHex = json.optString("schema_digest_hex", ""),
            toolFingerprintHex = json.optString("tool_fingerprint_hex", ""),
            maxRisk = json.optInt("max_risk", 0),
            grantedNs = json.optLong("granted_ns", 0),
            expiresNs = json.optLong("expires_ns", 0),
        )
    }
}

data class McpGrantsListResp(
    val grants: List<McpGrantDto> = emptyList(),
) {
    companion object {
        fun fromJson(json: JSONObject): McpGrantsListResp {
            val arr = json.optJSONArray("grants") ?: JSONArray()
            return McpGrantsListResp(
                grants = (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(McpGrantDto::fromJson) },
            )
        }
    }
}

data class McpRevokeResp(
    val revokedCount: Int = 0,
    val remainingGrants: Int = 0,
) {
    companion object {
        fun fromJson(json: JSONObject): McpRevokeResp = McpRevokeResp(
            revokedCount = json.optInt("revoked_count", 0),
            remainingGrants = json.optInt("remaining_grants", 0),
        )
    }
}

data class McpCallResp(
    val ok: Boolean = false,
    val serverId: String = "",
    val toolName: String = "",
    val sessionId: String = "",
    val schemaDigestHex: String = "",
    val toolFingerprintHex: String = "",
    val trustRank: Int = 2,
    val policyVerdict: String = "",
    val resultJson: String = "{}",
    val truncated: Boolean = false,
    val redactedSecrets: Int = 0,
    val elapsedMs: Long = 0,
    val error: String? = null,
    val stderrTail: String? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): McpCallResp = McpCallResp(
            ok = json.optBoolean("ok", false),
            serverId = json.optString("server_id", ""),
            toolName = json.optString("tool_name", ""),
            sessionId = json.optString("session_id", ""),
            schemaDigestHex = json.optString("schema_digest_hex", ""),
            toolFingerprintHex = json.optString("tool_fingerprint_hex", ""),
            trustRank = json.optInt("trust_rank", 2),
            policyVerdict = json.optString("policy_verdict", ""),
            resultJson = json.optString("result_json", "{}"),
            truncated = json.optBoolean("truncated", false),
            redactedSecrets = json.optInt("redacted_secrets", 0),
            elapsedMs = json.optLong("elapsed_ms", 0),
            error = if (json.isNull("error")) null else json.optString("error"),
            stderrTail = if (json.isNull("stderr_tail")) null else json.optString("stderr_tail"),
        )
    }
}

data class ChatSessionRecord(
    val sessionId: String,
    val repoId: String = "",
    val title: String = "",
    val parentSessionId: String? = null,
    val agentMode: String,
    val egressTier: String,
    val archived: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): ChatSessionRecord = ChatSessionRecord(
            sessionId = json.optString("session_id"),
            repoId = json.optString("repo_id", ""),
            title = json.optString("title", ""),
            parentSessionId = if (json.isNull("parent_session_id")) null else json.optString("parent_session_id").ifEmpty { null },
            agentMode = json.optString("agent_mode", "Build"),
            egressTier = json.optString("egress_tier", "AirgapLocal"),
            archived = json.optBoolean("archived", false),
        )
    }
}

data class ChatNodeRecord(
    val nodeId: String,
    val role: String,
    val content: String,
    val tainted: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): ChatNodeRecord = ChatNodeRecord(
            nodeId = json.optString("node_id"),
            role = json.optString("role", "assistant"),
            content = json.optString("content", ""),
            tainted = json.optBoolean("tainted", false),
        )
    }
}

data class ChatInboxItemDto(
    val inboxId: Long,
    val sessionId: String,
    val mode: String,
    val payloadJson: String,
    val consumed: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): ChatInboxItemDto = ChatInboxItemDto(
            inboxId = json.optLong("inbox_id", 0L),
            sessionId = json.optString("session_id"),
            mode = json.optString("mode", "steer"),
            payloadJson = json.optString("payload_json", ""),
            consumed = json.optBoolean("consumed", false),
        )
    }
}

data class ChatSessionDetailResp(
    val session: ChatSessionRecord,
    val nodes: List<ChatNodeRecord> = emptyList(),
    val inbox: List<ChatInboxItemDto> = emptyList(),
) {
    companion object {
        fun fromJson(json: JSONObject): ChatSessionDetailResp {
            val arr = json.optJSONArray("nodes") ?: JSONArray()
            val inboxArr = json.optJSONArray("inbox") ?: JSONArray()
            return ChatSessionDetailResp(
                session = ChatSessionRecord.fromJson(json.getJSONObject("session")),
                nodes = (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(ChatNodeRecord::fromJson) },
                inbox = (0 until inboxArr.length()).mapNotNull { inboxArr.optJSONObject(it)?.let(ChatInboxItemDto::fromJson) },
            )
        }
    }
}

data class ChatPromptResp(
    val sessionId: String,
    val assistantText: String,
    val btw: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): ChatPromptResp = ChatPromptResp(
            sessionId = json.optString("session_id"),
            assistantText = json.optString("assistant_text", ""),
            btw = json.optBoolean("btw", false),
        )
    }
}

data class PinSyncResp(
    val revision: Long = 0,
    val pinnedIds: List<String> = emptyList(),
) {
    companion object {
        fun fromJson(json: JSONObject): PinSyncResp {
            val arr = json.optJSONArray("pinned_ids") ?: JSONArray()
            return PinSyncResp(
                revision = json.optLong("revision", 0),
                pinnedIds = (0 until arr.length()).map { arr.optString(it) },
            )
        }
    }
}

data class DiffCommentRecord(
    val annotationId: String,
    val filePath: String,
    val lineStart: Int,
    val lineEnd: Int,
    val author: String,
    val body: String,
    val resolved: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): DiffCommentRecord = DiffCommentRecord(
            annotationId = json.optString("annotation_id"),
            filePath = json.optString("file_path"),
            lineStart = json.optInt("line_start", 1),
            lineEnd = json.optInt("line_end", 1),
            author = json.optString("author", "reviewer"),
            body = json.optString("body", ""),
            resolved = json.optBoolean("resolved", false),
        )
    }
}

data class MachineRecord(
    val machineId: String,
    val label: String,
    val transport: String,
    val host: String,
    val verified: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): MachineRecord = MachineRecord(
            machineId = json.optString("machine_id"),
            label = json.optString("label"),
            transport = json.optString("transport", "ssh"),
            host = json.optString("host"),
            verified = json.optBoolean("verified", false),
        )
    }
}

data class ProviderCatalogItem(
    val id: String,
    val category: String,
) {
    companion object {
        fun fromJson(json: JSONObject): ProviderCatalogItem = ProviderCatalogItem(
            id = json.optString("id"),
            category = json.optString("category"),
        )
    }
}

data class VoiceSessionResp(
    val status: String,
    val requiresConfirmation: Boolean = false,
    val sanitizedTranscript: String = "",
    val blockedReason: String? = null,
) {
    companion object {
        fun fromJson(json: JSONObject): VoiceSessionResp = VoiceSessionResp(
            status = json.optString("status", "ok"),
            requiresConfirmation = json.optBoolean("requires_confirmation", false),
            sanitizedTranscript = json.optString("sanitized_transcript", ""),
            blockedReason = if (json.isNull("blocked_reason")) null else json.optString("blocked_reason").takeIf { it.isNotEmpty() },
        )
    }
}

data class GatewaySettingsResp(
    val categories: List<String> = emptyList(),
    val categoryCount: Int = 0,
    val slashCommands: List<String> = emptyList(),
    val slashCommandCount: Int = 0,
    val compactionBufferPct: Int = 20,
    val secretStorage: String = "os_keyring_only",
    val ctLogLeaks: Boolean = false,
) {
    companion object {
        fun fromJson(json: JSONObject): GatewaySettingsResp {
            val cats = json.optJSONArray("categories") ?: JSONArray()
            val cmds = json.optJSONArray("slash_commands") ?: JSONArray()
            return GatewaySettingsResp(
                categories = (0 until cats.length()).map { cats.optString(it) },
                categoryCount = json.optInt("category_count", cats.length()),
                slashCommands = (0 until cmds.length()).map { cmds.optString(it) },
                slashCommandCount = json.optInt("slash_command_count", cmds.length()),
                compactionBufferPct = json.optInt("compaction_buffer_pct", 20),
                secretStorage = json.optString("secret_storage", "os_keyring_only"),
                ctLogLeaks = json.optBoolean("ct_log_leaks", false),
            )
        }
    }
}

data class ChatSessionExportResp(
    val schemaVersion: Int = 1,
    val sanitized: Boolean = true,
    val sha256Hex: String = "",
    val nodeCount: Int = 0,
) {
    companion object {
        fun fromJson(json: JSONObject): ChatSessionExportResp = ChatSessionExportResp(
            schemaVersion = json.optInt("schema_version", 1),
            sanitized = json.optBoolean("sanitized", true),
            sha256Hex = json.optString("sha256_hex", ""),
            nodeCount = json.optJSONArray("nodes")?.length() ?: 0,
        )
    }
}

data class AuthAccountSummaryDto(
    val provider: String,
    val handleLabel: String,
    val authKind: String,
    val status: String,
) {
    companion object {
        fun fromJson(json: JSONObject): AuthAccountSummaryDto = AuthAccountSummaryDto(
            provider = json.optString("provider"),
            handleLabel = json.optString("handle_label"),
            authKind = json.optString("auth_kind"),
            status = json.optString("status"),
        )
    }
}

data class AuthProviderResp(
    val status: String = "ok",
    val accounts: List<AuthAccountSummaryDto> = emptyList(),
) {
    companion object {
        fun fromJson(json: JSONObject): AuthProviderResp {
            val arr = json.optJSONArray("accounts") ?: JSONArray()
            return AuthProviderResp(
                status = json.optString("status", "ok"),
                accounts = (0 until arr.length()).mapNotNull {
                    arr.optJSONObject(it)?.let(AuthAccountSummaryDto::fromJson)
                },
            )
        }
    }
}

data class MobileSettingsState(
    val defaultModel: String = "claude-sonnet-4",
    val defaultAgentMode: String = "Build",
    val reasoningEffort: String = "medium",
    val compactionBufferPct: Int = 20,
    val requireBiometricTier3: Boolean = true,
    val pushAlertsEnabled: Boolean = true,
    val voiceSafetyGate: Boolean = true,
    val diffStyle: String = "unified",
    val defaultThreadProvider: String = "claude",
    val defaultThreadEnvMode: String = "worktree",
    val defaultPromptDelivery: String = "steer",
    val autoCheckpointPerTurn: Boolean = true,
    val defaultPrBaseBranch: String = "main",
    val controlPlanePort: Int = 3773,
    val controlPlanePortOffset: Int = 0,
    val requireApprovalForNewDevices: Boolean = true,
    val t3UntrustedHooksBlocked: Boolean = true,
    val showByoQuotaTelemetry: Boolean = true,
)

data class ThreadRecord(
    val id: String,
    val title: String,
    val provider: String,
    val model: String,
    val envMode: String,
    val worktreeId: String?,
    val status: String,
    val turnCount: Int,
    val queuedCount: Int,
) {
    companion object {
        fun fromJson(json: JSONObject): ThreadRecord = ThreadRecord(
            id = json.optString("id"),
            title = json.optString("title"),
            provider = json.optString("provider", "claude"),
            model = json.optString("model", "default"),
            envMode = json.optString("env_mode", "worktree"),
            worktreeId = json.optString("worktree_id").ifEmpty { null },
            status = json.optString("status", "Active"),
            turnCount = json.optInt("turn_count", 0),
            queuedCount = json.optInt("queued_count", 0),
        )
    }
}

data class ThreadQueueItem(
    val id: String,
    val threadId: String,
    val mode: String,
    val prompt: String,
    val delivered: Boolean,
) {
    companion object {
        fun fromJson(json: JSONObject): ThreadQueueItem = ThreadQueueItem(
            id = json.optString("id"),
            threadId = json.optString("thread_id"),
            mode = json.optString("mode", "steer"),
            prompt = json.optString("prompt"),
            delivered = json.optBoolean("delivered", false),
        )
    }
}

data class ThreadHandoffResp(
    val sourceThreadId: String,
    val targetThread: ThreadRecord,
    val scrubbedSummary: String,
) {
    companion object {
        fun fromJson(json: JSONObject): ThreadHandoffResp = ThreadHandoffResp(
            sourceThreadId = json.optString("source_thread_id"),
            targetThread = ThreadRecord.fromJson(json.getJSONObject("target_thread")),
            scrubbedSummary = json.optString("scrubbed_summary"),
        )
    }
}

data class ThreadCheckpointRecord(
    val id: String,
    val threadId: String,
    val turnIndex: Int,
    val label: String,
    val treeOid: String,
    val reverted: Boolean,
) {
    companion object {
        fun fromJson(json: JSONObject): ThreadCheckpointRecord = ThreadCheckpointRecord(
            id = json.optString("id"),
            threadId = json.optString("thread_id"),
            turnIndex = json.optInt("turn_index", 0),
            label = json.optString("label"),
            treeOid = json.optString("tree_oid"),
            reverted = json.optBoolean("reverted", false),
        )
    }
}

data class ThreadCheckpointRevertResp(
    val checkpointId: String,
    val threadId: String,
    val revertedFiles: Boolean,
    val restoredTreeOid: String,
) {
    companion object {
        fun fromJson(json: JSONObject): ThreadCheckpointRevertResp = ThreadCheckpointRevertResp(
            checkpointId = json.optString("checkpoint_id"),
            threadId = json.optString("thread_id"),
            revertedFiles = json.optBoolean("reverted_files", false),
            restoredTreeOid = json.optString("restored_tree_oid"),
        )
    }
}

data class WorktreeCommitResp(
    val worktreeId: String,
    val commitOid: String,
    val branch: String,
    val summary: String,
) {
    companion object {
        fun fromJson(json: JSONObject): WorktreeCommitResp = WorktreeCommitResp(
            worktreeId = json.optString("worktree_id"),
            commitOid = json.optString("commit_oid"),
            branch = json.optString("branch"),
            summary = json.optString("summary"),
        )
    }
}

data class WorktreePushResp(
    val worktreeId: String,
    val remote: String,
    val branch: String,
    val pushed: Boolean,
    val message: String,
) {
    companion object {
        fun fromJson(json: JSONObject): WorktreePushResp = WorktreePushResp(
            worktreeId = json.optString("worktree_id"),
            remote = json.optString("remote"),
            branch = json.optString("branch"),
            pushed = json.optBoolean("pushed", false),
            message = json.optString("message"),
        )
    }
}

data class WorktreePrDraftResp(
    val worktreeId: String,
    val headBranch: String,
    val baseBranch: String,
    val title: String,
    val bodyMarkdown: String,
    val filesChanged: Int,
    val insertions: Int,
    val deletions: Int,
) {
    companion object {
        fun fromJson(json: JSONObject): WorktreePrDraftResp = WorktreePrDraftResp(
            worktreeId = json.optString("worktree_id"),
            headBranch = json.optString("head_branch"),
            baseBranch = json.optString("base_branch"),
            title = json.optString("title"),
            bodyMarkdown = json.optString("body_markdown"),
            filesChanged = json.optInt("files_changed", 0),
            insertions = json.optInt("insertions", 0),
            deletions = json.optInt("deletions", 0),
        )
    }
}

fun movePinUp(pins: List<String>, id: String): List<String> {
    val idx = pins.indexOf(id)
    if (idx <= 0) return pins
    val next = pins.toMutableList()
    val tmp = next[idx - 1]
    next[idx - 1] = next[idx]
    next[idx] = tmp
    return next
}

fun movePinDown(pins: List<String>, id: String): List<String> {
    val idx = pins.indexOf(id)
    if (idx < 0 || idx + 1 >= pins.size) return pins
    val next = pins.toMutableList()
    val tmp = next[idx + 1]
    next[idx + 1] = next[idx]
    next[idx] = tmp
    return next
}

val antigravityMobileWorkflows = listOf(
    "/plan", "/fast", "/btw", "/goal", "/compact", "/schedule",
    "/browser", "/grill-me", "/teamwork", "/learn", "/boost", "/ask",
)

data class AntigravitySettings(
    val activeModel: String = "local-default",
    val thinkingLevel: String = "high",
    val preset: String = "request_review",
    val sandboxEnabled: Boolean = true,
    val nonWorkspaceFileAccess: String = "ask",
    val internetAccess: String = "ask",
    val notificationsEnabled: Boolean = true,
    val keepAwake: Boolean = false,
    val browserAllowlist: List<String> = emptyList(),
    val defaultThreadProvider: String = "claude",
    val defaultThreadEnvMode: String = "worktree",
    val defaultPromptDelivery: String = "steer",
    val autoCheckpointPerTurn: Boolean = true,
    val defaultPrBaseBranch: String = "main",
    val controlPlanePort: Int = 3773,
    val controlPlanePortOffset: Int = 0,
    val t3UntrustedHooksBlocked: Boolean = true,
    val requireApprovalForNewDevices: Boolean = true,
    val showByoQuotaTelemetry: Boolean = true,
) {
    companion object {
        private fun presetRank(p: String): Int = when (p) {
            "strict" -> 3
            "request_review" -> 2
            "proceed_in_sandbox" -> 1
            else -> 0
        }

        private fun accessRank(a: String): Int = when (a) {
            "deny" -> 2
            "ask" -> 1
            else -> 0
        }

        fun fromJson(json: JSONObject): AntigravitySettings {
            val allow = json.optJSONArray("browser_allowlist")?.let { arr ->
                (0 until arr.length()).map { arr.optString(it) }
            } ?: emptyList()
            return AntigravitySettings(
                activeModel = json.optString("active_model", "local-default"),
                thinkingLevel = json.optString("thinking_level", "high"),
                preset = json.optString("preset", "request_review"),
                sandboxEnabled = json.optBoolean("sandbox_enabled", true),
                nonWorkspaceFileAccess = json.optString("non_workspace_file_access", "ask"),
                internetAccess = json.optString("internet_access", "ask"),
                notificationsEnabled = json.optBoolean("notifications_enabled", true),
                keepAwake = json.optBoolean("keep_awake", false),
                browserAllowlist = allow,
                defaultThreadProvider = json.optString("default_thread_provider", "claude"),
                defaultThreadEnvMode = json.optString("default_thread_env_mode", "worktree"),
                defaultPromptDelivery = json.optString("default_prompt_delivery", "steer"),
                autoCheckpointPerTurn = json.optBoolean("auto_checkpoint_per_turn", true),
                defaultPrBaseBranch = json.optString("default_pr_base_branch", "main"),
                controlPlanePort = json.optInt("control_plane_port", 3773),
                controlPlanePortOffset = json.optInt("control_plane_port_offset", 0),
                t3UntrustedHooksBlocked = json.optBoolean("t3_untrusted_hooks_blocked", true),
                requireApprovalForNewDevices = json.optBoolean("require_approval_for_new_devices", true),
                showByoQuotaTelemetry = json.optBoolean("show_byo_quota_telemetry", true),
            )
        }
    }

    fun applyClamped(incoming: AntigravitySettings, trustedWorkspace: Boolean): AntigravitySettings {
        if (trustedWorkspace) return incoming
        return copy(
            activeModel = incoming.activeModel,
            thinkingLevel = incoming.thinkingLevel,
            preset = if (presetRank(incoming.preset) >= presetRank(preset)) incoming.preset else preset,
            sandboxEnabled = sandboxEnabled || incoming.sandboxEnabled,
            nonWorkspaceFileAccess = if (accessRank(incoming.nonWorkspaceFileAccess) >= accessRank(nonWorkspaceFileAccess)) incoming.nonWorkspaceFileAccess else nonWorkspaceFileAccess,
            internetAccess = if (accessRank(incoming.internetAccess) >= accessRank(internetAccess)) incoming.internetAccess else internetAccess,
            notificationsEnabled = incoming.notificationsEnabled,
            keepAwake = incoming.keepAwake,
            defaultThreadProvider = incoming.defaultThreadProvider,
            defaultThreadEnvMode = incoming.defaultThreadEnvMode,
            defaultPromptDelivery = incoming.defaultPromptDelivery,
            autoCheckpointPerTurn = incoming.autoCheckpointPerTurn,
            defaultPrBaseBranch = incoming.defaultPrBaseBranch,
            t3UntrustedHooksBlocked = t3UntrustedHooksBlocked || incoming.t3UntrustedHooksBlocked,
            requireApprovalForNewDevices = requireApprovalForNewDevices || incoming.requireApprovalForNewDevices,
        )
    }
}

data class SubagentItem(
    val conversationId: String,
    val typeName: String,
    val role: String,
    val state: String,
) {
    companion object {
        fun fromJson(json: JSONObject) = SubagentItem(
            conversationId = json.optString("conversation_id"),
            typeName = json.optString("type_name"),
            role = json.optString("role"),
            state = json.optString("state"),
        )
    }
}

data class ScheduleItem(
    val automationId: String,
    val cronExpr: String,
    val promptText: String,
    val enabled: Boolean,
) {
    companion object {
        fun fromJson(json: JSONObject) = ScheduleItem(
            automationId = json.optString("automation_id"),
            cronExpr = json.optString("cron_expr"),
            promptText = json.optString("prompt_text"),
            enabled = json.optBoolean("enabled", true),
        )
    }
}

data class AskQuestionCard(
    val question: String,
    val options: List<String>,
    val multiSelect: Boolean = false,
)

data class CustomizationItem(
    val name: String,
    val path: String,
    val scope: String,
    val trigger: String? = null,
    val enabled: Boolean = true,
) {
    companion object {
        fun fromJson(json: JSONObject) = CustomizationItem(
            name = json.optString("name"),
            path = json.optString("path"),
            scope = json.optString("scope"),
            trigger = json.optString("trigger").ifEmpty { null },
            enabled = json.optBoolean("enabled", true),
        )
    }
}

data class CustomizationList(
    val rules: List<CustomizationItem> = emptyList(),
    val skills: List<CustomizationItem> = emptyList(),
    val plugins: List<CustomizationItem> = emptyList(),
    val hooks: List<CustomizationItem> = emptyList(),
    val sidecars: List<CustomizationItem> = emptyList(),
    val mcpServers: List<CustomizationItem> = emptyList(),
) {
    companion object {
        private fun parseItems(json: JSONObject, key: String): List<CustomizationItem> {
            val arr = json.optJSONArray(key) ?: org.json.JSONArray()
            return (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(CustomizationItem::fromJson) }
        }

        fun fromJson(json: JSONObject) = CustomizationList(
            rules = parseItems(json, "rules"),
            skills = parseItems(json, "skills"),
            plugins = parseItems(json, "plugins"),
            hooks = parseItems(json, "hooks"),
            sidecars = parseItems(json, "sidecars"),
            mcpServers = parseItems(json, "mcp_servers"),
        )
    }
}

data class LearnDraft(
    val kind: String,
    val slug: String,
    val targetRelPath: String,
    val markdown: String,
    val contentSha256Hex: String,
) {
    companion object {
        fun fromJson(json: JSONObject) = LearnDraft(
            kind = json.optString("kind"),
            slug = json.optString("slug"),
            targetRelPath = json.optString("target_rel_path"),
            markdown = json.optString("markdown"),
            contentSha256Hex = json.optString("content_sha256_hex"),
        )
    }
}

data class BrowserRefItem(
    val handle: String,
    val role: String,
    val accessibleName: String,
) {
    companion object {
        fun fromJson(json: JSONObject) = BrowserRefItem(
            handle = json.optString("handle"),
            role = json.optString("role"),
            accessibleName = json.optString("accessible_name"),
        )
    }
}

data class BrowserSnapshot(
    val elements: List<BrowserRefItem> = emptyList(),
) {
    companion object {
        fun fromJson(json: JSONObject): BrowserSnapshot {
            val arr = json.optJSONArray("elements") ?: org.json.JSONArray()
            return BrowserSnapshot(
                elements = (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(BrowserRefItem::fromJson) },
            )
        }
    }
}

data class UsageSummary(
    val activeModel: String,
    val promptTokens: Long,
    val completionTokens: Long,
    val activeSessions: Int,
    val activeSchedules: Int,
    val circuitBreakerState: String,
) {
    companion object {
        fun fromJson(json: JSONObject) = UsageSummary(
            activeModel = json.optString("active_model"),
            promptTokens = json.optLong("prompt_tokens", 0L),
            completionTokens = json.optLong("completion_tokens", 0L),
            activeSessions = json.optInt("active_sessions", 0),
            activeSchedules = json.optInt("active_schedules", 0),
            circuitBreakerState = json.optString("circuit_breaker_state"),
        )
    }
}

data class HostProfile(
    val id: String,
    val label: String,
    val baseUrl: String,
    val deviceId: String? = null,
)

data class PluginSummary(
    val pluginId: String,
    val bundleCasDigest: String,
    val scope: String,
    val state: String,
    val trustRank: String,
    val licenseSpdx: String,
    val sourceUri: String,
    val tapId: String?,
    val crlState: String,
) {
    companion object {
        fun fromJson(json: JSONObject) = PluginSummary(
            pluginId = json.optString("plugin_id"),
            bundleCasDigest = json.optString("bundle_cas_digest"),
            scope = json.optString("scope"),
            state = json.optString("state"),
            trustRank = json.optString("trust_rank"),
            licenseSpdx = json.optString("license_spdx"),
            sourceUri = json.optString("source_uri"),
            tapId = json.optString("tap_id").ifEmpty { null },
            crlState = json.optString("crl_state"),
        )
    }
}

data class PluginListResponse(
    val safeMode: Boolean,
    val plugins: List<PluginSummary>,
) {
    companion object {
        fun fromJson(json: JSONObject): PluginListResponse {
            val arr = json.optJSONArray("plugins") ?: org.json.JSONArray()
            val items = (0 until arr.length()).map { PluginSummary.fromJson(arr.getJSONObject(it)) }
            return PluginListResponse(
                safeMode = json.optBoolean("safe_mode", false),
                plugins = items,
            )
        }
    }
}

data class PluginActionResponse(
    val pluginId: String,
    val state: String,
    val revokedCount: Long,
) {
    companion object {
        fun fromJson(json: JSONObject) = PluginActionResponse(
            pluginId = json.optString("plugin_id"),
            state = json.optString("state"),
            revokedCount = json.optLong("revoked_count", 0L),
        )
    }
}

data class PluginExplainResponse(
    val plugin: PluginSummary,
    val cedarDecision: String,
    val policyIds: List<String>,
    val quarantinedReason: String?,
) {
    companion object {
        fun fromJson(json: JSONObject): PluginExplainResponse {
            val ids = json.optJSONArray("policy_ids") ?: org.json.JSONArray()
            val policyIds = (0 until ids.length()).map { ids.optString(it) }
            return PluginExplainResponse(
                plugin = PluginSummary.fromJson(json.getJSONObject("plugin")),
                cedarDecision = json.optString("cedar_decision"),
                policyIds = policyIds,
                quarantinedReason = json.optString("quarantined_reason").ifEmpty { null },
            )
        }
    }
}

data class PluginUiSlotSummary(
    val schemaVersion: Int,
    val pluginId: String,
    val slotId: String,
    val title: String,
) {
    companion object {
        fun fromJson(json: JSONObject) = PluginUiSlotSummary(
            schemaVersion = json.optInt("schema_version", 1),
            pluginId = json.optString("plugin_id"),
            slotId = json.optString("slot_id"),
            title = json.optString("title"),
        )
    }
}

data class PluginUiSlotListResponse(
    val safeMode: Boolean,
    val slots: List<PluginUiSlotSummary>,
) {
    companion object {
        fun fromJson(json: JSONObject): PluginUiSlotListResponse {
            val arr = json.optJSONArray("slots") ?: org.json.JSONArray()
            val items = (0 until arr.length()).map { PluginUiSlotSummary.fromJson(arr.getJSONObject(it)) }
            return PluginUiSlotListResponse(
                safeMode = json.optBoolean("safe_mode", false),
                slots = items,
            )
        }
    }
}

data class DeltaOpDto(
    val opId: Long,
    val parentOpIds: List<Long>,
    val threadId: String,
    val turnId: Long,
    val worktreeId: String,
    val authorKind: String,
    val authorLabel: String,
    val acpSource: String?,
    val changeIdHex: String,
    val patchHashHex: String,
    val promptDigestHex: String,
    val filePath: String,
    val lineStart: Int,
    val lineEnd: Int,
    val lineDelta: Int,
    val summary: String,
    val timestampNs: Long,
) {
    companion object {
        fun fromJson(json: JSONObject): DeltaOpDto {
            val parentsArr = json.optJSONArray("parent_op_ids") ?: org.json.JSONArray()
            val parents = (0 until parentsArr.length()).map { parentsArr.optLong(it) }
            return DeltaOpDto(
                opId = json.optLong("op_id", 0L),
                parentOpIds = parents,
                threadId = json.optString("thread_id"),
                turnId = json.optLong("turn_id", 0L),
                worktreeId = json.optString("worktree_id"),
                authorKind = json.optString("author_kind"),
                authorLabel = json.optString("author_label"),
                acpSource = json.optString("acp_source").ifEmpty { null },
                changeIdHex = json.optString("change_id_hex"),
                patchHashHex = json.optString("patch_hash_hex"),
                promptDigestHex = json.optString("prompt_digest_hex"),
                filePath = json.optString("file_path"),
                lineStart = json.optInt("line_start", 1),
                lineEnd = json.optInt("line_end", 1),
                lineDelta = json.optInt("line_delta", 0),
                summary = json.optString("summary"),
                timestampNs = json.optLong("timestamp_ns", 0L),
            )
        }
    }
}

data class DeltaWorktreeDto(
    val id: String,
    val name: String,
    val baseOpId: Long,
    val headOpId: Long,
    val parentWorktreeId: String?,
    val threadId: String,
    val activeFiles: List<String>,
    val materializedGitBranch: String?,
) {
    companion object {
        fun fromJson(json: JSONObject): DeltaWorktreeDto {
            val filesArr = json.optJSONArray("active_files") ?: org.json.JSONArray()
            val files = (0 until filesArr.length()).map { filesArr.optString(it) }
            return DeltaWorktreeDto(
                id = json.optString("id"),
                name = json.optString("name"),
                baseOpId = json.optLong("base_op_id", 0L),
                headOpId = json.optLong("head_op_id", 0L),
                parentWorktreeId = json.optString("parent_worktree_id").ifEmpty { null },
                threadId = json.optString("thread_id"),
                activeFiles = files,
                materializedGitBranch = json.optString("materialized_git_branch").ifEmpty { null },
            )
        }
    }
}

data class DeltaCommentDto(
    val id: Long,
    val threadId: String,
    val filePath: String,
    val line1Based: Int,
    val opId: Long,
    val author: String,
    val body: String,
    val resolved: Boolean,
) {
    companion object {
        fun fromJson(json: JSONObject) = DeltaCommentDto(
            id = json.optLong("id", 0L),
            threadId = json.optString("thread_id"),
            filePath = json.optString("file_path"),
            line1Based = json.optInt("line_1based", 1),
            opId = json.optLong("op_id", 0L),
            author = json.optString("author"),
            body = json.optString("body"),
            resolved = json.optBoolean("resolved", false),
        )
    }
}

data class DeltaSnapshotResponse(
    val activeWorktreeId: String,
    val ops: List<DeltaOpDto>,
    val worktrees: List<DeltaWorktreeDto>,
    val comments: List<DeltaCommentDto>,
) {
    companion object {
        fun fromJson(json: JSONObject): DeltaSnapshotResponse {
            val opsArr = json.optJSONArray("ops") ?: org.json.JSONArray()
            val wtsArr = json.optJSONArray("worktrees") ?: org.json.JSONArray()
            val cmtsArr = json.optJSONArray("comments") ?: org.json.JSONArray()
            return DeltaSnapshotResponse(
                activeWorktreeId = json.optString("active_worktree_id"),
                ops = (0 until opsArr.length()).map { DeltaOpDto.fromJson(opsArr.getJSONObject(it)) },
                worktrees = (0 until wtsArr.length()).map { DeltaWorktreeDto.fromJson(wtsArr.getJSONObject(it)) },
                comments = (0 until cmtsArr.length()).map { DeltaCommentDto.fromJson(cmtsArr.getJSONObject(it)) },
            )
        }
    }
}

data class DeltaBlameResponse(
    val op: DeltaOpDto?,
) {
    companion object {
        fun fromJson(json: JSONObject): DeltaBlameResponse = DeltaBlameResponse(
            op = json.optJSONObject("op")?.let { DeltaOpDto.fromJson(it) },
        )
    }
}

data class DeltaShareResponse(
    val link: String,
) {
    companion object {
        fun fromJson(json: JSONObject) = DeltaShareResponse(
            link = json.optString("link"),
        )
    }
}
