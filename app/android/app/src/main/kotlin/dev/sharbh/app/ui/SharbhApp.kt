package dev.sharbh.app.ui

import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.sharbh.app.net.AntigravitySettings
import dev.sharbh.app.net.AskQuestionCard
import dev.sharbh.app.net.AuthAccountSummaryDto
import dev.sharbh.app.net.ChatSessionDetailResp
import dev.sharbh.app.net.GatewaySettingsResp
import dev.sharbh.app.net.HostProfile
import dev.sharbh.app.net.ScheduleItem
import dev.sharbh.app.net.SubagentItem
import dev.sharbh.app.net.ThreadCheckpointRecord
import dev.sharbh.app.net.ThreadQueueItem
import dev.sharbh.app.net.ThreadRecord
import dev.sharbh.app.net.WorktreePrDraftResp
import dev.sharbh.app.net.BrowserSnapshot
import dev.sharbh.app.net.ChatSessionRecord
import dev.sharbh.app.net.CustomizationList
import dev.sharbh.app.net.DiffCommentRecord
import dev.sharbh.app.net.GateRecord
import dev.sharbh.app.net.GatewayClient
import dev.sharbh.app.net.LearnDraft
import dev.sharbh.app.net.LiveSessionInfo
import dev.sharbh.app.net.MachineRecord
import dev.sharbh.app.net.McpCallResp
import dev.sharbh.app.net.McpGrantDto
import dev.sharbh.app.net.McpStatusResp
import dev.sharbh.app.net.MobileSettingsState
import dev.sharbh.app.net.PairedDeviceRecord
import dev.sharbh.app.net.PendingApprovalRecord
import java.security.MessageDigest
import dev.sharbh.app.net.PlanDetailResp
import dev.sharbh.app.net.PlanGraphResp
import dev.sharbh.app.net.PlanListItem
import dev.sharbh.app.net.DeltaSnapshotResponse
import dev.sharbh.app.net.PluginSummary
import dev.sharbh.app.net.PluginUiSlotSummary
import dev.sharbh.app.net.RunRecord
import dev.sharbh.app.net.SwarmEventRecord
import dev.sharbh.app.net.UsageSummary
import dev.sharbh.app.net.WorktreeDiffResp
import dev.sharbh.app.net.WorktreeRecord
import dev.sharbh.app.net.antigravityMobileWorkflows
import dev.sharbh.app.net.movePinDown
import dev.sharbh.app.net.movePinUp
import dev.sharbh.app.theme.SrxPalette
import dev.sharbh.app.theme.SrxThemeId
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

private const val MAX_TERMINAL_BUFFER_CHARS = 32_768
private const val MAX_DIFF_LINES = 1_500

private fun appendBoundedTerminal(prev: String, chunk: String): String {
    val combined = prev + chunk
    return if (combined.length > MAX_TERMINAL_BUFFER_CHARS) {
        combined.takeLast(MAX_TERMINAL_BUFFER_CHARS)
    } else {
        combined
    }
}

private fun nextWorktreeState(current: String): String = when (current) {
    "todo" -> "in-progress"
    "in-progress" -> "in-review"
    "in-review" -> "completed"
    else -> "todo"
}

@Composable
fun SharbhApp(
    client: GatewayClient,
    worktrees: List<WorktreeRecord>,
    runs: List<RunRecord>,
    sessions: List<LiveSessionInfo>,
    approvals: List<PendingApprovalRecord>,
    daemonConnected: Boolean,
    onApproveBiometric: (String, Boolean) -> Unit,
    pairs: List<PairedDeviceRecord> = emptyList(),
    planItems: List<PlanListItem> = emptyList(),
    planMermaid: String = "",
    swarmEvents: List<SwarmEventRecord> = emptyList(),
    onConnectionSaved: (String, String) -> Unit = { _, _ -> },
    onRefresh: () -> Unit = {},
) {
    var themeId by remember { mutableStateOf(SrxThemeId.SHARBH_DARK) }
    var cvdSafe by remember { mutableStateOf(false) }
    var settings by remember { mutableStateOf(MobileSettingsState()) }
    var selectedTab by remember { mutableIntStateOf(0) }
    val labels = listOf("Board", "Chat", "Terminal", "Diff", "Roadmap", "Approvals", "ADE", "Pair", "Settings")

    MaterialTheme(colorScheme = SrxPalette.colorScheme(themeId, cvdSafe)) {
        if (client.tvKiosk) {
            TvWallboardScreen(worktrees, runs, approvals, daemonConnected)
            return@MaterialTheme
        }
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val isWide = maxWidth >= 600.dp
            val content: @Composable (Modifier) -> Unit = { mod ->
                when (selectedTab) {
                    0 -> BoardScreen(mod, client, worktrees, runs, onRefresh)
                    1 -> ChatScreen(mod, client, settings)
                    2 -> TerminalScreen(mod, client, sessions, onRefresh)
                    3 -> DiffScreen(mod, client, worktrees)
                    4 -> RoadmapScreen(mod, client, planItems, planMermaid, swarmEvents)
                    5 -> ApprovalsScreen(mod, client, approvals, runs, onApproveBiometric, onRefresh)
                    6 -> AdeScreen(mod, client)
                    7 -> PairScreen(
                        modifier = mod,
                        client = client,
                        daemonConnected = daemonConnected,
                        pairs = pairs,
                        themeId = themeId,
                        cvdSafe = cvdSafe,
                        onThemeChange = { themeId = it },
                        onCvdChange = { cvdSafe = it },
                        onConnectionSaved = onConnectionSaved,
                        onRefresh = onRefresh,
                    )
                    else -> SettingsScreen(
                        modifier = mod,
                        client = client,
                        themeId = themeId,
                        cvdSafe = cvdSafe,
                        settings = settings,
                        onThemeChange = { themeId = it },
                        onCvdChange = { cvdSafe = it },
                        onSettingsChange = { settings = it },
                    )
                }
            }
            if (isWide) {
                Row(modifier = Modifier.fillMaxSize()) {
                    NavigationRail {
                        labels.forEachIndexed { idx, label ->
                            NavigationRailItem(
                                selected = selectedTab == idx,
                                onClick = { selectedTab = idx },
                                icon = { Text(label.take(1)) },
                                label = { Text(label) },
                            )
                        }
                    }
                    content(Modifier.weight(1f).fillMaxSize())
                }
            } else {
                Scaffold(
                    bottomBar = {
                        NavigationBar {
                            labels.forEachIndexed { idx, label ->
                                NavigationBarItem(
                                    selected = selectedTab == idx,
                                    onClick = { selectedTab = idx },
                                    icon = { Text(label.take(1)) },
                                    label = { Text(label) },
                                )
                            }
                        }
                    },
                ) { padding ->
                    content(Modifier.padding(padding).fillMaxSize())
                }
            }
        }
    }
}

@Composable
private fun TvWallboardScreen(
    worktrees: List<WorktreeRecord>,
    runs: List<RunRecord>,
    approvals: List<PendingApprovalRecord>,
    connected: Boolean,
) {
    // Enforce >= 5% overscan safe area margin for 10-foot Android TV displays.
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 48.dp, vertical = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth()) {
            Text("Sharbh Wallboard", fontSize = 40.sp)
            Spacer(Modifier.weight(1f))
            Text(if (connected) "LIVE" else "STALE", fontSize = 24.sp)
        }
        Text(
            "Read-only kiosk. Protected approvals require companion biometric confirmation.",
            fontSize = 24.sp,
        )
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            WallboardCard(Modifier.weight(1f), "Worktrees (${worktrees.size})", worktrees.map { "${it.slug} [${it.cardState}]" })
            WallboardCard(Modifier.weight(1f), "Runs (${runs.size})", runs.map { "${it.name} (${it.status})" })
            WallboardCard(Modifier.weight(1f), "Approvals (${approvals.size})", approvals.map { "${it.title} [${it.status}]" })
        }
    }
}

@Composable
private fun WallboardCard(modifier: Modifier, title: String, lines: List<String>) {
    Card(modifier = modifier) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, fontSize = 28.sp)
            lines.take(6).forEach { Text(it, fontSize = 24.sp) }
        }
    }
}

@Composable
private fun BoardScreen(
    modifier: Modifier,
    client: GatewayClient,
    worktrees: List<WorktreeRecord>,
    runs: List<RunRecord>,
    onRefresh: () -> Unit,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var newSlug by remember { mutableStateOf("") }
    var boardError by remember { mutableStateOf<String?>(null) }
    var mcpStatus by remember { mutableStateOf<McpStatusResp?>(null) }
    var mcpGrants by remember { mutableStateOf<List<McpGrantDto>>(emptyList()) }
    var lastMcpCall by remember { mutableStateOf<McpCallResp?>(null) }
    var mcpError by remember { mutableStateOf<String?>(null) }

    fun refreshMcp() {
        Thread {
            val statusRes = runCatching { client.mcpStatus() }
            val grantsRes = runCatching { client.listMcpGrants().grants }
            mainHandler.post {
                statusRes
                    .onSuccess {
                        mcpStatus = it
                        mcpError = null
                    }
                    .onFailure { mcpError = it.message ?: "MCP status unavailable" }
                grantsRes.onSuccess { mcpGrants = it }
            }
        }.start()
    }

    LaunchedEffect(client.baseUrl, client.token) {
        refreshMcp()
    }

    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Worktrees (${worktrees.size})", style = MaterialTheme.typography.titleLarge) }
        if (!client.tvKiosk) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Create Worktree", style = MaterialTheme.typography.titleMedium)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            OutlinedTextField(
                                value = newSlug,
                                onValueChange = { newSlug = it },
                                label = { Text("Slug") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                enabled = newSlug.isNotBlank(),
                                onClick = {
                                    val slug = newSlug.trim()
                                    Thread {
                                        val res = runCatching { client.createWorktree(slug) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    newSlug = ""
                                                    boardError = null
                                                    onRefresh()
                                                }
                                                .onFailure { boardError = it.message ?: "Create worktree failed" }
                                        }
                                    }.start()
                                },
                            ) { Text("Create") }
                        }
                        if (boardError != null) {
                            Text(
                                boardError.orEmpty(),
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }
        items(worktrees) { wt ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(wt.slug, style = MaterialTheme.typography.titleMedium)
                    Text("${wt.branch} · ${wt.cardState}", style = MaterialTheme.typography.bodySmall)
                    if (!client.tvKiosk) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    val next = nextWorktreeState(wt.cardState)
                                    Thread {
                                        val res = runCatching { client.updateWorktreeCard(wt.id, next) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    boardError = null
                                                    onRefresh()
                                                }
                                                .onFailure { boardError = it.message ?: "Update card failed" }
                                        }
                                    }.start()
                                },
                            ) { Text("Next State") }
                            OutlinedButton(
                                onClick = {
                                    Thread {
                                        val res = runCatching { client.removeWorktree(wt.id, force = true) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    boardError = null
                                                    onRefresh()
                                                }
                                                .onFailure { boardError = it.message ?: "Remove worktree failed" }
                                        }
                                    }.start()
                                },
                            ) { Text("Remove") }
                        }
                    }
                }
            }
        }
        item { Text("Runs (${runs.size})", style = MaterialTheme.typography.titleLarge) }
        items(runs) { run ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(run.name, style = MaterialTheme.typography.titleMedium)
                    Text("Status: ${run.status}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("MCP Diagnostics", style = MaterialTheme.typography.titleMedium)
                    val mcp = mcpStatus
                    if (mcp != null) {
                        Text(
                            "Proto ${mcp.protocolVersion} · Healthy ${mcp.healthyCount}/${mcp.serverCount} · Tools ${mcp.totalTools}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        mcp.servers.take(6).forEach { srv ->
                            Text(
                                "${srv.serverId} [${srv.lifecycle}] · ${srv.toolCount} tools",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            val tail = srv.stderrTail
                            if (!tail.isNullOrEmpty()) {
                                Text(
                                    "stderr: $tail",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                        mcp.tools.take(6).forEach { tool ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("${tool.serverId}/${tool.name}", style = MaterialTheme.typography.bodySmall)
                                    if (tool.description.isNotEmpty()) {
                                        Text(tool.description, style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                                if (!client.tvKiosk) {
                                    OutlinedButton(onClick = {
                                        Thread {
                                            val res = runCatching {
                                                client.grantMcpTool(
                                                    sessionId = "android-session",
                                                    serverId = tool.serverId,
                                                    toolName = tool.name,
                                                )
                                            }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        mcpError = null
                                                        refreshMcp()
                                                    }
                                                    .onFailure { mcpError = it.message ?: "MCP grant failed" }
                                            }
                                        }.start()
                                    }) { Text("Grant") }
                                }
                            }
                        }
                    } else {
                        Text("No MCP diagnostics loaded.", style = MaterialTheme.typography.bodySmall)
                    }
                    if (mcpGrants.isNotEmpty()) {
                        Text("Active Grants (${mcpGrants.size})", style = MaterialTheme.typography.titleSmall)
                        mcpGrants.take(6).forEach { grant ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("${grant.serverId}/${grant.toolName}", style = MaterialTheme.typography.bodySmall)
                                    Text("${grant.sessionId} · ${grant.riskLabel()}", style = MaterialTheme.typography.bodySmall)
                                }
                                if (!client.tvKiosk) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        OutlinedButton(onClick = {
                                            Thread {
                                                val res = runCatching {
                                                    client.callMcpTool(
                                                        sessionId = grant.sessionId,
                                                        serverId = grant.serverId,
                                                        toolName = grant.toolName,
                                                    )
                                                }
                                                mainHandler.post {
                                                    res
                                                        .onSuccess {
                                                            lastMcpCall = it
                                                            mcpError = null
                                                        }
                                                        .onFailure { mcpError = it.message ?: "MCP call failed" }
                                                }
                                            }.start()
                                        }) { Text("Call") }
                                        OutlinedButton(onClick = {
                                            Thread {
                                                val res = runCatching {
                                                    client.revokeMcpTool(
                                                        sessionId = grant.sessionId,
                                                        serverId = grant.serverId,
                                                        toolName = grant.toolName,
                                                    )
                                                }
                                                mainHandler.post {
                                                    res
                                                        .onSuccess {
                                                            mcpError = null
                                                            refreshMcp()
                                                        }
                                                        .onFailure { mcpError = it.message ?: "MCP revoke failed" }
                                                }
                                            }.start()
                                        }) { Text("Revoke") }
                                    }
                                }
                            }
                        }
                    }
                    val call = lastMcpCall
                    if (call != null) {
                        Text(
                            "Last Call: ok=${call.ok} · ${call.serverId}/${call.toolName} · ${call.policyVerdict} · redacted=${call.redactedSecrets} · ${call.elapsedMs} ms",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            call.resultJson.take(400),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        val callErr = call.error
                        if (!callErr.isNullOrEmpty()) {
                            Text(callErr, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    if (mcpError != null) {
                        Text(
                            mcpError.orEmpty(),
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (!client.tvKiosk) {
                        OutlinedButton(onClick = {
                            Thread {
                                val res = runCatching {
                                    client.probeMcp()
                                    client.mcpStatus()
                                }
                                mainHandler.post {
                                    res
                                        .onSuccess {
                                            mcpStatus = it
                                            mcpError = null
                                        }
                                        .onFailure { mcpError = it.message ?: "MCP probe failed" }
                                }
                            }.start()
                        }) { Text("Probe MCP") }
                    }
                }
            }
        }
    }
}

@Composable
private fun TerminalScreen(
    modifier: Modifier,
    client: GatewayClient,
    sessions: List<LiveSessionInfo>,
    onRefresh: () -> Unit,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var selectedId by remember { mutableStateOf<String?>(sessions.firstOrNull()?.sessionId) }
    var commandInput by remember { mutableStateOf("") }
    var outputBuffer by remember { mutableStateOf("") }
    var wsStatus by remember { mutableStateOf("Idle") }
    var terminalError by remember { mutableStateOf<String?>(null) }
    var activeSocket by remember { mutableStateOf<WebSocket?>(null) }

    DisposableEffect(selectedId, client.baseUrl, client.token) {
        val targetId = selectedId
        val socket = if (targetId != null) {
            outputBuffer = ""
            wsStatus = "Connecting"
            terminalError = null
            runCatching {
                client.connectTerminalWs(
                    targetId,
                    object : WebSocketListener() {
                        override fun onOpen(webSocket: WebSocket, response: Response) {
                            mainHandler.post {
                                wsStatus = "Connected"
                                terminalError = null
                            }
                        }

                        override fun onMessage(webSocket: WebSocket, text: String) {
                            mainHandler.post {
                                outputBuffer = appendBoundedTerminal(outputBuffer, text)
                            }
                        }

                        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                            mainHandler.post { wsStatus = "Closed" }
                        }

                        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                            mainHandler.post {
                                wsStatus = "Disconnected"
                                terminalError = t.message ?: "WebSocket failed"
                            }
                        }
                    },
                )
            }.onFailure { err ->
                wsStatus = "Disconnected"
                terminalError = err.message ?: "Failed to open terminal stream"
            }.getOrNull()
        } else {
            wsStatus = "Idle"
            null
        }
        activeSocket = socket
        onDispose {
            socket?.close(1000, "screen disposed")
            if (activeSocket === socket) {
                activeSocket = null
            }
        }
    }

    Column(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Terminal Sessions (${sessions.size})", style = MaterialTheme.typography.titleLarge)
            Text(wsStatus, style = MaterialTheme.typography.bodySmall)
        }
        if (!client.tvKiosk) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        Thread {
                            val res = runCatching { client.spawnSession() }
                            mainHandler.post {
                                res
                                    .onSuccess { spawned ->
                                        selectedId = spawned.sessionId
                                        terminalError = null
                                        onRefresh()
                                    }
                                    .onFailure { terminalError = it.message ?: "Spawn session failed" }
                            }
                        }.start()
                    },
                ) { Text("Spawn") }
                OutlinedButton(
                    enabled = selectedId != null,
                    onClick = {
                        val id = selectedId ?: return@OutlinedButton
                        Thread {
                            val res = runCatching { client.killSession(id) }
                            mainHandler.post {
                                res
                                    .onSuccess {
                                        selectedId = null
                                        outputBuffer = ""
                                        terminalError = null
                                        onRefresh()
                                    }
                                    .onFailure { terminalError = it.message ?: "Kill session failed" }
                            }
                        }.start()
                    },
                ) { Text("Kill") }
                TextButton(onClick = { outputBuffer = "" }) { Text("Clear") }
            }
        }
        if (terminalError != null) {
            Text(
                terminalError.orEmpty(),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        LazyColumn(modifier = Modifier.weight(0.35f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(sessions) { s ->
                val isSelected = s.sessionId == selectedId
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { selectedId = s.sessionId },
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("${s.program} (pid ${s.pid}) · ${if (s.alive) "alive" else "exited"}")
                        if (isSelected) {
                            Text("Selected", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }
        Card(modifier = Modifier.weight(0.65f).fillMaxWidth()) {
            LazyColumn(modifier = Modifier.fillMaxSize().padding(10.dp)) {
                item {
                    Text(
                        if (outputBuffer.isEmpty()) "Select or spawn a live PTY session." else outputBuffer,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
        if (!client.tvKiosk) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = commandInput,
                    onValueChange = { commandInput = it },
                    label = { Text("Command") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Button(
                    enabled = selectedId != null && commandInput.isNotBlank(),
                    onClick = {
                        val id = selectedId ?: return@Button
                        val line = commandInput + "\n"
                        commandInput = ""
                        val socket = activeSocket
                        if (socket != null) {
                            socket.send(line)
                        } else {
                            Thread {
                                runCatching { client.writeSession(id, line) }
                                    .onFailure { err ->
                                        mainHandler.post { terminalError = err.message ?: "Write failed" }
                                    }
                            }.start()
                        }
                    },
                ) { Text("Send") }
            }
        }
    }
}

@Composable
private fun DiffScreen(
    modifier: Modifier,
    client: GatewayClient,
    worktrees: List<WorktreeRecord>,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var selectedWorktreeId by remember(worktrees) {
        mutableStateOf<String?>(worktrees.firstOrNull()?.id)
    }
    var stagedOnly by remember { mutableStateOf(false) }
    var diffResp by remember { mutableStateOf<WorktreeDiffResp?>(null) }
    var diffError by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(false) }
    var comments by remember { mutableStateOf<List<DiffCommentRecord>>(emptyList()) }
    var newCommentPath by remember { mutableStateOf("src/lib.rs") }
    var newCommentBody by remember { mutableStateOf("") }

    fun loadComments() {
        Thread {
            val loaded = runCatching { client.listDiffComments() }.getOrDefault(emptyList())
            mainHandler.post { comments = loaded }
        }.start()
    }

    fun loadDiff(id: String, cached: Boolean) {
        loading = true
        diffError = null
        Thread {
            val res = runCatching { client.worktreeDiff(id, cached) }
            mainHandler.post {
                loading = false
                res
                    .onSuccess {
                        diffResp = it
                        diffError = null
                    }
                    .onFailure { diffError = it.message ?: "Load diff failed" }
            }
        }.start()
    }

    LaunchedEffect(selectedWorktreeId, stagedOnly, client.baseUrl, client.token) {
        val id = selectedWorktreeId
        if (id != null) {
            loadDiff(id, stagedOnly)
        }
        if (client.token.isNotEmpty()) {
            loadComments()
        }
    }

    Column(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Worktree Diffs", style = MaterialTheme.typography.titleLarge)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Staged")
                Switch(checked = stagedOnly, onCheckedChange = { stagedOnly = it })
            }
            OutlinedButton(
                enabled = selectedWorktreeId != null && !loading,
                onClick = { selectedWorktreeId?.let { loadDiff(it, stagedOnly) } },
            ) { Text(if (loading) "Loading..." else "Refresh") }
        }
        LazyColumn(modifier = Modifier.weight(0.28f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(worktrees) { wt ->
                val isSelected = wt.id == selectedWorktreeId
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { selectedWorktreeId = wt.id },
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("${wt.slug} (${wt.branch})")
                        if (isSelected) {
                            Text("Selected", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }
        if (diffError != null) {
            Text(
                diffError.orEmpty(),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (diffResp?.truncated == true) {
            Text(
                "Diff truncated to bounded ceiling.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Card(modifier = Modifier.weight(0.72f).fillMaxWidth()) {
            val raw = diffResp?.diffUtf8.orEmpty()
            val lines = if (raw.isEmpty()) emptyList() else raw.lines().take(MAX_DIFF_LINES)
            LazyColumn(modifier = Modifier.fillMaxSize().padding(10.dp)) {
                if (lines.isEmpty()) {
                    item {
                        Text(
                            if (selectedWorktreeId == null) {
                                "Select a worktree to inspect unified diffs."
                            } else if (loading) {
                                "Loading diff..."
                            } else {
                                "No diff changes."
                            },
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                } else {
                    items(lines) { line ->
                        Text(
                            line,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }
        Text("Inline Diff Comments (${comments.size})", style = MaterialTheme.typography.titleSmall)
        if (comments.isNotEmpty()) {
            LazyColumn(modifier = Modifier.weight(0.22f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                items(comments) { c ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                val resTag = if (c.resolved) " [resolved]" else ""
                                Text("${c.filePath}:${c.lineStart}-${c.lineEnd} [${c.author}]$resTag", style = MaterialTheme.typography.labelSmall)
                                Text(c.body, style = MaterialTheme.typography.bodySmall)
                            }
                            if (!client.tvKiosk) {
                                OutlinedButton(onClick = {
                                    Thread {
                                        val res = runCatching { client.resolveDiffComment(c.annotationId, !c.resolved) }
                                        mainHandler.post { res.onSuccess { loadComments() } }
                                    }.start()
                                }) { Text(if (c.resolved) "Reopen" else "Resolve") }
                            }
                        }
                    }
                }
            }
        }
        if (!client.tvKiosk) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = newCommentPath,
                    onValueChange = { newCommentPath = it },
                    label = { Text("File") },
                    singleLine = true,
                    modifier = Modifier.weight(0.35f),
                )
                OutlinedTextField(
                    value = newCommentBody,
                    onValueChange = { newCommentBody = it },
                    label = { Text("Comment") },
                    singleLine = true,
                    modifier = Modifier.weight(0.45f),
                )
                Button(onClick = {
                    val path = newCommentPath.trim()
                    val body = newCommentBody.trim()
                    if (path.isEmpty() || body.isEmpty()) return@Button
                    newCommentBody = ""
                    Thread {
                        val res = runCatching {
                            client.addDiffComment(
                                filePath = path,
                                contentHash = "0".repeat(64),
                                lineStart = 1,
                                lineEnd = 1,
                                body = body,
                            )
                        }
                        mainHandler.post { res.onSuccess { loadComments() } }
                    }.start()
                }) { Text("Post") }
            }
        }
    }
}

@Composable
private fun RoadmapScreen(
    modifier: Modifier,
    client: GatewayClient,
    livePlanItems: List<PlanListItem> = emptyList(),
    livePlanMermaid: String = "",
    liveSwarmEvents: List<SwarmEventRecord> = emptyList(),
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var items by remember { mutableStateOf(livePlanItems) }
    var cycleEdges by remember { mutableIntStateOf(0) }
    var swarmEvents by remember { mutableStateOf(liveSwarmEvents) }
    var newKey by remember { mutableStateOf("") }
    var newTitle by remember { mutableStateOf("") }
    var newPriority by remember { mutableStateOf("p2") }
    var selectedDetail by remember { mutableStateOf<PlanDetailResp?>(null) }
    var editTitle by remember { mutableStateOf("") }
    var editPriority by remember { mutableStateOf("p2") }
    var editBody by remember { mutableStateOf("") }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    fun refreshRoadmap() {
        Thread {
            val loadedItems = runCatching { client.listPlanItems().items }.getOrNull()
            val loadedCycles = runCatching { client.planGraph().parseDag().cycleEdges }.getOrNull()
            mainHandler.post {
                if (loadedItems != null) items = loadedItems
                if (loadedCycles != null) cycleEdges = loadedCycles
            }
        }.start()
    }

    LaunchedEffect(client.baseUrl, client.token) {
        refreshRoadmap()
    }

    LaunchedEffect(livePlanItems, livePlanMermaid, liveSwarmEvents) {
        if (livePlanItems.isNotEmpty()) {
            items = livePlanItems
        }
        if (livePlanMermaid.isNotEmpty()) {
            cycleEdges = PlanGraphResp(mermaid = livePlanMermaid).parseDag().cycleEdges
        }
        if (liveSwarmEvents.isNotEmpty()) {
            swarmEvents = liveSwarmEvents.takeLast(6)
        }
    }

    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Roadmap Tasks (${items.size})", style = MaterialTheme.typography.titleLarge)
            if (cycleEdges > 0) {
                Text(
                    "Detected $cycleEdges dependency cycle edge(s).",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (errorMessage != null) {
                Text(
                    errorMessage.orEmpty(),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (swarmEvents.isNotEmpty()) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Live Swarm Events (${swarmEvents.size})", style = MaterialTheme.typography.titleSmall)
                        swarmEvents.forEach { ev ->
                            Text(
                                if (ev.isPlanEvent) "[plan] ${ev.kind}" else ev.kind,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }
        items(items, key = { it.key }) { task ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        Thread {
                            val result = runCatching { client.getPlanItem(task.key) }
                            mainHandler.post {
                                result
                                    .onSuccess { detail ->
                                        editTitle = detail.item.title
                                        editPriority = detail.item.priority
                                        editBody = detail.bodyMarkdown
                                        errorMessage = null
                                        selectedDetail = detail
                                    }
                                    .onFailure { err ->
                                        errorMessage = err.message ?: "Failed to load task detail"
                                    }
                            }
                        }.start()
                    },
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text("${task.key} · ${task.title}", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Status: ${task.status} · Priority: ${task.priority}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
        if (!client.tvKiosk) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Create Task", style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(
                            value = newKey,
                            onValueChange = { newKey = it },
                            label = { Text("Task key (e.g. t-100)") },
                            singleLine = true,
                        )
                        OutlinedTextField(
                            value = newTitle,
                            onValueChange = { newTitle = it },
                            label = { Text("Task title") },
                            singleLine = true,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("p0", "p1", "p2", "p3").forEach { level ->
                                OutlinedButton(onClick = { newPriority = level }) {
                                    Text(if (newPriority == level) "${level.uppercase()}*" else level.uppercase())
                                }
                            }
                        }
                        Button(onClick = {
                            val key = newKey.trim()
                            val title = newTitle.trim()
                            if (key.isEmpty() || title.isEmpty()) {
                                errorMessage = "Task key and title are required."
                            } else {
                                Thread {
                                    val res = runCatching {
                                        client.createPlanTask(
                                            key = key,
                                            title = title,
                                            priority = newPriority,
                                        )
                                    }
                                    mainHandler.post {
                                        res
                                            .onSuccess {
                                                newKey = ""
                                                newTitle = ""
                                                newPriority = "p2"
                                                errorMessage = null
                                                refreshRoadmap()
                                            }
                                            .onFailure { err ->
                                                errorMessage = err.message ?: "Failed to create task"
                                            }
                                    }
                                }.start()
                            }
                        }) {
                            Text("Add Task")
                        }
                    }
                }
            }
        }
    }

    val detail = selectedDetail
    if (detail != null) {
        AlertDialog(
            onDismissRequest = { selectedDetail = null },
            title = { Text("${detail.item.key} · ${detail.item.status}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (detail.truncated) {
                        Text(
                            "Preview truncated to 32 KiB.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Text(
                        detail.bodyMarkdown.ifEmpty { "No Markdown body." },
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (!client.tvKiosk) {
                        OutlinedTextField(
                            value = editTitle,
                            onValueChange = { editTitle = it },
                            label = { Text("Title") },
                            singleLine = true,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("p0", "p1", "p2", "p3").forEach { level ->
                                OutlinedButton(onClick = { editPriority = level }) {
                                    Text(if (editPriority == level) "${level.uppercase()}*" else level.uppercase())
                                }
                            }
                        }
                        OutlinedTextField(
                            value = editBody,
                            onValueChange = { editBody = it },
                            label = { Text("Markdown Body") },
                            minLines = 3,
                        )
                    }
                }
            },
            confirmButton = {
                if (!client.tvKiosk) {
                    Button(onClick = {
                        Thread {
                            val res = runCatching {
                                client.updatePlanTask(
                                    key = detail.item.key,
                                    title = editTitle,
                                    priority = editPriority,
                                    bodyMarkdown = editBody,
                                    expectedBlake3Hex = detail.item.contentBlake3Hex,
                                )
                            }
                            mainHandler.post {
                                res
                                    .onSuccess {
                                        errorMessage = null
                                        selectedDetail = null
                                        refreshRoadmap()
                                    }
                                    .onFailure { err ->
                                        errorMessage = err.message ?: "Failed to update task"
                                    }
                            }
                        }.start()
                    }) {
                        Text("Save")
                    }
                } else {
                    TextButton(onClick = { selectedDetail = null }) { Text("Close") }
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (!client.tvKiosk) {
                        OutlinedButton(onClick = {
                            Thread {
                                val res = runCatching {
                                    client.deletePlanTask(
                                        key = detail.item.key,
                                        expectedBlake3Hex = detail.item.contentBlake3Hex,
                                    )
                                }
                                mainHandler.post {
                                    res
                                        .onSuccess {
                                            errorMessage = null
                                            selectedDetail = null
                                            refreshRoadmap()
                                        }
                                        .onFailure { err ->
                                            errorMessage = err.message ?: "Failed to delete task"
                                        }
                                }
                            }.start()
                        }) {
                            Text("Delete")
                        }
                        TextButton(onClick = { selectedDetail = null }) { Text("Close") }
                    }
                }
            },
        )
    }
}

@Composable
private fun ApprovalsScreen(
    modifier: Modifier,
    client: GatewayClient,
    approvals: List<PendingApprovalRecord>,
    runs: List<RunRecord>,
    onApproveBiometric: (String, Boolean) -> Unit,
    onRefresh: () -> Unit,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var gates by remember { mutableStateOf<List<GateRecord>>(emptyList()) }
    var gateError by remember { mutableStateOf<String?>(null) }

    fun refreshGates() {
        Thread {
            val loaded = runs.flatMap { run ->
                runCatching { client.listGates(run.id) }.getOrDefault(emptyList())
            }
            mainHandler.post {
                gates = loaded
            }
        }.start()
    }

    LaunchedEffect(runs, client.baseUrl, client.token) {
        refreshGates()
    }

    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Cedar Approvals (${approvals.size})", style = MaterialTheme.typography.titleLarge) }
        items(approvals) { ap ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(ap.title, style = MaterialTheme.typography.titleMedium)
                    Text("Scope: ${ap.scope} · ${ap.status}", style = MaterialTheme.typography.bodySmall)
                    if (ap.status == "pending") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = { onApproveBiometric(ap.id, true) }) { Text("Approve") }
                            OutlinedButton(onClick = { onApproveBiometric(ap.id, false) }) { Text("Deny") }
                        }
                    }
                }
            }
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Decision Gates (${gates.size})", style = MaterialTheme.typography.titleLarge)
                OutlinedButton(onClick = { refreshGates() }) { Text("Refresh") }
            }
        }
        if (gateError != null) {
            item {
                Text(
                    gateError.orEmpty(),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (gates.isEmpty()) {
            item {
                Text("No decision gates.", style = MaterialTheme.typography.bodySmall)
            }
        }
        items(gates) { gate ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(gate.question, style = MaterialTheme.typography.titleMedium)
                    val decisionLabel = gate.decision?.let { " · $it" }.orEmpty()
                    Text("Status: ${gate.status}$decisionLabel", style = MaterialTheme.typography.bodySmall)
                    if (!client.tvKiosk && gate.status == "open") {
                        val opts = gate.options.ifEmpty { listOf("approve", "reject") }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            opts.take(3).forEach { opt ->
                                Button(
                                    onClick = {
                                        Thread {
                                            val res = runCatching { client.resolveGate(gate.id, opt) }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        gateError = null
                                                        refreshGates()
                                                        onRefresh()
                                                    }
                                                    .onFailure { gateError = it.message ?: "Resolve gate failed" }
                                            }
                                        }.start()
                                    },
                                ) { Text(opt) }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PairScreen(
    modifier: Modifier,
    client: GatewayClient,
    daemonConnected: Boolean,
    pairs: List<PairedDeviceRecord>,
    themeId: SrxThemeId,
    cvdSafe: Boolean,
    onThemeChange: (SrxThemeId) -> Unit,
    onCvdChange: (Boolean) -> Unit,
    onConnectionSaved: (String, String) -> Unit,
    onRefresh: () -> Unit,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var url by remember(client.baseUrl) { mutableStateOf(client.baseUrl) }
    var token by remember(client.token) { mutableStateOf(client.token) }
    var localPairs by remember(pairs) { mutableStateOf(pairs) }
    var freshTicket by remember { mutableStateOf<String?>(null) }
    var pairStatus by remember { mutableStateOf<String?>(null) }
    var pairError by remember { mutableStateOf<String?>(null) }

    fun refreshPairs() {
        Thread {
            val res = runCatching { client.listPairs() }
            mainHandler.post {
                res
                    .onSuccess {
                        localPairs = it
                        pairError = null
                    }
                    .onFailure { pairError = it.message ?: "Load pairs failed" }
            }
        }.start()
    }

    LaunchedEffect(client.baseUrl, client.token) {
        refreshPairs()
    }

    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text("Pairing & Appearance", style = MaterialTheme.typography.titleLarge) }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        if (daemonConnected) "Daemon: Connected" else "Daemon: Disconnected",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it },
                        label = { Text("Gateway URL") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = token,
                        onValueChange = { token = it },
                        label = { Text("Bearer Token") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            onConnectionSaved(url.trim(), token.trim())
                            pairStatus = "Connection saved to Keystore."
                            refreshPairs()
                        },
                    ) { Text("Connect & Save") }
                    if (pairStatus != null) {
                        Text(pairStatus.orEmpty(), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Appearance (22 Schema v2 Themes)", style = MaterialTheme.typography.titleMedium)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Theme: ${themeId.slug}")
                        Button(onClick = {
                            val next = SrxThemeId.entries[(themeId.ordinal + 1) % SrxThemeId.entries.size]
                            onThemeChange(next)
                        }) { Text("Cycle Theme") }
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("CVD-Safe Mode")
                        Switch(checked = cvdSafe, onCheckedChange = onCvdChange)
                    }
                }
            }
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Paired Devices (${localPairs.size})", style = MaterialTheme.typography.titleLarge)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (!client.tvKiosk) {
                        Button(
                            onClick = {
                                Thread {
                                    val res = runCatching { client.createPair("tv", 120) }
                                    mainHandler.post {
                                        res
                                            .onSuccess { pair ->
                                                freshTicket = pair.ticketCode
                                                pairError = null
                                                refreshPairs()
                                                onRefresh()
                                            }
                                            .onFailure { pairError = it.message ?: "Create pair failed" }
                                    }
                                }.start()
                            },
                        ) { Text("Pair TV (Read-Only)") }
                    }
                    OutlinedButton(onClick = { refreshPairs() }) { Text("Refresh") }
                }
            }
        }
        if (freshTicket != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("One-Time TV Ticket (not saved)", style = MaterialTheme.typography.titleSmall)
                        Text(freshTicket.orEmpty(), fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }
        if (pairError != null) {
            item {
                Text(
                    pairError.orEmpty(),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        items(localPairs) { pair ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(pair.surface, style = MaterialTheme.typography.titleMedium)
                        Text(
                            when {
                                pair.revoked -> "Revoked"
                                pair.approved -> "Active"
                                else -> "Pending approval"
                            },
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (!pair.revoked && !client.tvKiosk) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (!pair.approved) {
                                Button(
                                    onClick = {
                                        Thread {
                                            val res = runCatching { client.approvePairDevice(pair.id) }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        pairError = null
                                                        refreshPairs()
                                                        onRefresh()
                                                    }
                                                    .onFailure { pairError = it.message ?: "Approve failed" }
                                            }
                                        }.start()
                                    },
                                ) { Text("Approve") }
                            }
                            OutlinedButton(
                                onClick = {
                                    Thread {
                                        val res = runCatching { client.revokePair(pair.id) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    pairError = null
                                                    refreshPairs()
                                                    onRefresh()
                                                }
                                                .onFailure { pairError = it.message ?: "Revoke failed" }
                                        }
                                    }.start()
                                },
                            ) { Text("Revoke") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ChatScreen(
    modifier: Modifier,
    client: GatewayClient,
    settings: MobileSettingsState,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var sessions by remember { mutableStateOf<List<ChatSessionRecord>>(emptyList()) }
    var pinnedIds by remember { mutableStateOf<List<String>>(emptyList()) }
    var activeSessionId by remember { mutableStateOf<String?>(null) }
    var activeDetail by remember { mutableStateOf<ChatSessionDetailResp?>(null) }
    var timelineQuery by remember { mutableStateOf("") }
    var btwAnswer by remember { mutableStateOf<String?>(null) }
    var voiceStatus by remember { mutableStateOf<String?>(null) }
    var promptText by remember { mutableStateOf("") }
    var delivery by remember { mutableIntStateOf(0) }
    var btwMode by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Ready") }
    var threads by remember { mutableStateOf<List<ThreadRecord>>(emptyList()) }
    var activeThreadId by remember { mutableStateOf<String?>(null) }
    var threadCheckpoints by remember { mutableStateOf<List<ThreadCheckpointRecord>>(emptyList()) }
    var threadQueue by remember { mutableStateOf<List<ThreadQueueItem>>(emptyList()) }
    var threadProviderFilter by remember { mutableStateOf("all") }
    var prDraft by remember { mutableStateOf<WorktreePrDraftResp?>(null) }
    var usageSummary by remember { mutableStateOf<UsageSummary?>(null) }
    var showArchived by remember { mutableStateOf(false) }

    fun loadDetail(sid: String) {
        Thread {
            val detail = runCatching { client.getChatSession(sid) }.getOrNull()
            mainHandler.post { if (detail != null) activeDetail = detail }
        }.start()
    }

    fun refreshChat() {
        Thread {
            val s = runCatching { client.listChatSessions(includeArchived = showArchived) }.getOrDefault(emptyList())
            val p = runCatching { client.getPins().pinnedIds }.getOrDefault(emptyList())
            val t = runCatching { client.listThreads() }.getOrDefault(emptyList())
            val tid = activeThreadId ?: t.firstOrNull()?.id
            val cps = if (tid != null) runCatching { client.listThreadCheckpoints(tid) }.getOrDefault(emptyList()) else emptyList()
            val q = if (tid != null) runCatching { client.listThreadQueue(tid) }.getOrDefault(emptyList()) else emptyList()
            val u = runCatching { client.fetchUsageSummary() }.getOrNull()
            mainHandler.post {
                sessions = s
                pinnedIds = p
                threads = t
                threadCheckpoints = cps
                threadQueue = q
                usageSummary = u
                val chosen = activeSessionId ?: s.firstOrNull()?.sessionId
                activeSessionId = chosen
                if (chosen != null) loadDetail(chosen)
                if (activeThreadId == null) activeThreadId = t.firstOrNull()?.id
            }
        }.start()
    }

    LaunchedEffect(client.baseUrl, client.token) {
        if (client.token.isNotEmpty()) refreshChat()
    }

    var sessionQuery by remember { mutableStateOf("") }
    var renameTitle by remember { mutableStateOf("") }
    var selectedAgentMode by remember { mutableStateOf(settings.defaultAgentMode) }
    var importSnapshotJson by remember { mutableStateOf("") }
    val agentModes = listOf("Build", "Plan", "General", "Explore")
    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            OutlinedTextField(
                value = sessionQuery,
                onValueChange = { sessionQuery = it },
                label = { Text("Filter sessions") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Chat (${sessions.size}) · Pins (${pinnedIds.size})", style = MaterialTheme.typography.titleLarge)
                if (!client.tvKiosk) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(onClick = {
                            val idx = agentModes.indexOf(selectedAgentMode).coerceAtLeast(0)
                            selectedAgentMode = agentModes[(idx + 1) % agentModes.size]
                            val sid = activeSessionId
                            if (sid != null) {
                                Thread {
                                    runCatching { client.updateChatSession(sid, agentMode = selectedAgentMode) }
                                    mainHandler.post { refreshChat() }
                                }.start()
                            }
                        }) { Text(selectedAgentMode) }
                        OutlinedButton(onClick = {
                            showArchived = !showArchived
                            refreshChat()
                        }) { Text(if (showArchived) "Hide Archived" else "Show Archived") }
                        Button(onClick = {
                            Thread {
                                val res = runCatching { client.createChatSession(selectedAgentMode) }
                                mainHandler.post {
                                    res.onSuccess {
                                        activeSessionId = it.sessionId
                                        status = "Created ${it.sessionId} ($selectedAgentMode)"
                                        refreshChat()
                                    }.onFailure { status = it.message ?: "Create failed" }
                                }
                            }.start()
                        }) { Text("New Session") }
                    }
                }
            }
        }
        item { Text(status, style = MaterialTheme.typography.bodySmall) }
        if (pinnedIds.isNotEmpty()) {
            items(pinnedIds) { pinId ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(pinId, fontFamily = FontFamily.Monospace)
                        if (!client.tvKiosk) {
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                TextButton(onClick = {
                                    val next = movePinUp(pinnedIds, pinId)
                                    pinnedIds = next
                                    Thread { runCatching { client.syncPins(1, next) } }.start()
                                }) { Text("Up") }
                                TextButton(onClick = {
                                    val next = movePinDown(pinnedIds, pinId)
                                    pinnedIds = next
                                    Thread { runCatching { client.syncPins(1, next) } }.start()
                                }) { Text("Down") }
                            }
                        }
                    }
                }
            }
        }
        val sq = sessionQuery.trim().lowercase()
        val filteredSessions = if (sq.isEmpty()) sessions else sessions.filter {
            it.sessionId.lowercase().contains(sq) ||
                it.title.lowercase().contains(sq) ||
                it.repoId.lowercase().contains(sq) ||
                it.agentMode.lowercase().contains(sq) ||
                it.egressTier.lowercase().contains(sq)
        }
        items(filteredSessions) { chat ->
            Card(modifier = Modifier.fillMaxWidth().clickable {
                activeSessionId = chat.sessionId
                loadDetail(chat.sessionId)
            }) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(chat.title.ifEmpty { chat.sessionId }, fontFamily = FontFamily.Monospace)
                        val parentPrefix = chat.parentSessionId?.takeIf { it.isNotEmpty() }?.take(8)
                        val archTag = if (chat.archived) " · [archived]" else ""
                        val meta = if (parentPrefix != null) {
                            "${chat.agentMode} · ${chat.egressTier} · forked from $parentPrefix$archTag"
                        } else {
                            "${chat.agentMode} · ${chat.egressTier}$archTag"
                        }
                        Text(meta, style = MaterialTheme.typography.bodySmall)
                    }
                    if (!client.tvKiosk) {
                        if (chat.archived) {
                            OutlinedButton(onClick = {
                                Thread {
                                    val res = runCatching { client.updateChatSession(chat.sessionId, archived = false) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            activeSessionId = it.sessionId
                                            status = "Restored ${it.sessionId}"
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Restore failed" }
                                    }
                                }.start()
                            }) { Text("Restore") }
                        } else {
                            OutlinedButton(onClick = {
                                Thread {
                                    val res = runCatching { client.syncPins(2, listOf(chat.sessionId)) }
                                    mainHandler.post { res.onSuccess { pinnedIds = it.pinnedIds } }
                                }.start()
                            }) { Text(if (pinnedIds.contains(chat.sessionId)) "Unpin" else "Pin") }
                        }
                    }
                }
            }
        }
        if (!client.tvKiosk && activeSessionId != null) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = renameTitle,
                        onValueChange = { renameTitle = it },
                        label = { Text("Rename active session") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(onClick = {
                        val sid = activeSessionId ?: return@OutlinedButton
                        val next = renameTitle.trim()
                        if (next.isEmpty()) return@OutlinedButton
                        renameTitle = ""
                        Thread {
                            val res = runCatching { client.updateChatSession(sid, title = next) }
                            mainHandler.post {
                                res.onSuccess {
                                    status = "Renamed ${it.sessionId} -> ${it.title}"
                                    refreshChat()
                                }.onFailure { status = it.message ?: "Rename failed" }
                            }
                        }.start()
                    }) { Text("Rename") }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("T3 Code Thread Hub (${threads.size})", style = MaterialTheme.typography.titleMedium)
                        if (!client.tvKiosk) {
                            Button(onClick = {
                                Thread {
                                    val res = runCatching {
                                        client.createThread(
                                            title = "Thread ${threads.size + 1}",
                                            provider = settings.defaultThreadProvider,
                                            envMode = settings.defaultThreadEnvMode,
                                        )
                                    }
                                    mainHandler.post {
                                        res.onSuccess {
                                            activeThreadId = it.id
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Create thread failed" }
                                    }
                                }.start()
                            }) { Text("+ Thread") }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        listOf("all", "claude", "codex", "opencode", "local").forEach { pf ->
                            OutlinedButton(onClick = { threadProviderFilter = pf }) {
                                Text(if (threadProviderFilter == pf) "[$pf]" else pf)
                            }
                        }
                    }
                    threads.filter { threadProviderFilter == "all" || it.provider == threadProviderFilter }.take(6).forEach { thr ->
                        Row(
                            modifier = Modifier.fillMaxWidth().clickable { activeThreadId = thr.id },
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text("${thr.title} [${thr.provider}/${thr.model}]", style = MaterialTheme.typography.bodySmall)
                            Text("t=${thr.turnCount} q=${thr.queuedCount}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    val curTid = activeThreadId
                    if (!client.tvKiosk && curTid != null) {
                        val providers = listOf("claude", "codex", "opencode", "cursor", "grok", "antigravity", "local")
                        val curProv = threads.firstOrNull { it.id == curTid }?.provider ?: settings.defaultThreadProvider
                        val nextProv = providers[(providers.indexOf(curProv).coerceAtLeast(0) + 1) % providers.size]
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                Thread {
                                    runCatching { client.switchThreadModel(curTid, nextProv, "default") }
                                    mainHandler.post { refreshChat() }
                                }.start()
                            }) { Text("Swap") }
                            OutlinedButton(onClick = {
                                val text = promptText.trim().ifEmpty { "Continue" }
                                Thread {
                                    runCatching { client.queueThreadPrompt(curTid, settings.defaultPromptDelivery, text) }
                                    mainHandler.post { refreshChat() }
                                }.start()
                            }) { Text(if (settings.defaultPromptDelivery == "queue") "Queue" else "Steer") }
                            OutlinedButton(onClick = {
                                Thread {
                                    runCatching { client.handoffThread(curTid, nextProv) }
                                    mainHandler.post { refreshChat() }
                                }.start()
                            }) { Text("Handoff") }
                            OutlinedButton(onClick = {
                                val turn = (threads.firstOrNull { it.id == curTid }?.turnCount ?: 0) + 1
                                Thread {
                                    runCatching { client.createThreadCheckpoint(curTid, turn, "mobile") }
                                    mainHandler.post { refreshChat() }
                                }.start()
                            }) { Text("Ckpt") }
                            OutlinedButton(onClick = {
                                Thread {
                                    runCatching { client.archiveThread(curTid) }
                                    mainHandler.post { refreshChat() }
                                }.start()
                            }) { Text("Archive") }
                        }
                        val wtId = threads.firstOrNull { it.id == curTid }?.worktreeId
                        if (wtId != null) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = {
                                    Thread {
                                        val res = runCatching { client.commitWorktree(wtId, "feat: mobile commit") }
                                        mainHandler.post {
                                            res.onSuccess { status = "Committed ${it.commitOid}" }
                                                .onFailure { status = it.message ?: "Commit failed" }
                                        }
                                    }.start()
                                }) { Text("Commit") }
                                OutlinedButton(onClick = {
                                    Thread {
                                        val res = runCatching { client.pushWorktree(wtId, "origin") }
                                        mainHandler.post {
                                            res.onSuccess { status = "Pushed ${it.branch} -> ${it.remote}" }
                                                .onFailure { status = it.message ?: "Push failed" }
                                        }
                                    }.start()
                                }) { Text("Push") }
                                OutlinedButton(onClick = {
                                    Thread {
                                        val res = runCatching { client.draftWorktreePr(wtId, settings.defaultPrBaseBranch) }
                                        mainHandler.post {
                                            res.onSuccess { prDraft = it }
                                                .onFailure { status = it.message ?: "PR draft failed" }
                                        }
                                    }.start()
                                }) { Text("PR Draft") }
                            }
                        }
                    }
                    threadCheckpoints.take(4).forEach { cp ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Checkpoint t${cp.turnIndex} · ${cp.label} · ${cp.treeOid.take(10)}", style = MaterialTheme.typography.bodySmall)
                            val curTidForCp = activeThreadId
                            if (!client.tvKiosk && curTidForCp != null) {
                                OutlinedButton(onClick = {
                                    Thread {
                                        runCatching { client.revertThreadCheckpoint(curTidForCp, cp.id, true, cp.treeOid) }
                                        mainHandler.post { refreshChat() }
                                    }.start()
                                }) { Text("Revert") }
                            }
                        }
                    }
                    if (settings.showByoQuotaTelemetry) {
                        val u = usageSummary
                        val label = if (u != null) {
                            "BYO: ${u.activeModel} · ${u.promptTokens} in / ${u.completionTokens} out · breaker=${u.circuitBreakerState}"
                        } else {
                            "BYO Quota Telemetry: Enabled"
                        }
                        Text(label, style = MaterialTheme.typography.bodySmall)
                    }
                    threadQueue.take(4).forEach { item ->
                        Text("[${item.mode}] ${item.prompt}", style = MaterialTheme.typography.bodySmall)
                    }
                    prDraft?.let { draft ->
                        Text("PR: ${draft.title} (${draft.headBranch} -> ${draft.baseBranch})", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        if (activeSessionId != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Timeline · ${activeSessionId.orEmpty()}", style = MaterialTheme.typography.titleSmall)
                        OutlinedTextField(
                            value = timelineQuery,
                            onValueChange = { timelineQuery = it },
                            label = { Text("Find in timeline") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        val q = timelineQuery.trim().lowercase()
                        val nodes = activeDetail?.nodes.orEmpty().filter {
                            q.isEmpty() || it.content.lowercase().contains(q)
                        }
                        nodes.forEach { n ->
                            val taintTag = if (n.tainted) " [tainted]" else ""
                            Text("[${n.role}$taintTag] ${n.content}", style = MaterialTheme.typography.bodySmall)
                        }
                        if (!client.tvKiosk) {
                            activeDetail?.inbox.orEmpty().filter { !it.consumed }.forEach { pending ->
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        "Pending #${pending.inboxId} [${pending.mode}]",
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                    OutlinedButton(onClick = {
                                        val sid = activeSessionId ?: return@OutlinedButton
                                        Thread {
                                            val res = runCatching { client.cancelChatInbox(sid, pending.inboxId) }
                                            mainHandler.post {
                                                res.onSuccess {
                                                    status = "Cancelled inbox #${pending.inboxId}"
                                                    loadDetail(sid)
                                                }.onFailure { status = it.message ?: "Cancel failed" }
                                            }
                                        }.start()
                                    }) { Text("Cancel") }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (!client.tvKiosk && activeSessionId != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Composer · ${settings.defaultModel} · ${settings.reasoningEffort}", style = MaterialTheme.typography.titleSmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedButton(onClick = { delivery = if (delivery == 0) 1 else 0 }) {
                                Text(if (delivery == 0) "Steer" else "Queue")
                            }
                            Text("Read-Only /btw")
                            Switch(checked = btwMode, onCheckedChange = { btwMode = it })
                        }
                        if (!btwAnswer.isNullOrEmpty()) {
                            Text("/btw: ${btwAnswer.orEmpty()}", style = MaterialTheme.typography.bodySmall)
                        }
                        if (!voiceStatus.isNullOrEmpty()) {
                            Text("Voice: ${voiceStatus.orEmpty()}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                        OutlinedTextField(
                            value = promptText,
                            onValueChange = { promptText = it },
                            label = { Text("Prompt, /slash, or @mention") },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            items(antigravityMobileWorkflows) { wf ->
                                OutlinedButton(onClick = {
                                    promptText = when {
                                        promptText.trim().isEmpty() -> "$wf "
                                        promptText.startsWith(wf) -> promptText
                                        else -> "$wf $promptText"
                                    }
                                }) { Text(wf, fontFamily = FontFamily.Monospace) }
                            }
                        }
                        var pendingQuestion by remember {
                            mutableStateOf<AskQuestionCard?>(null)
                        }
                        var adeModel by remember { mutableStateOf("local-default") }
                        var adeThinking by remember { mutableStateOf("high") }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                adeModel = when (adeModel) {
                                    "local-default" -> "gemini-4-neon"
                                    "gemini-4-neon" -> "gemini-4-carbon"
                                    else -> "local-default"
                                }
                            }) { Text("Model: $adeModel") }
                            OutlinedButton(onClick = {
                                adeThinking = when (adeThinking) {
                                    "low" -> "medium"
                                    "medium" -> "high"
                                    "high" -> "xhigh"
                                    else -> "low"
                                }
                            }) { Text("Thinking: $adeThinking") }
                        }
                        pendingQuestion?.let { q ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text(q.question, style = MaterialTheme.typography.bodySmall)
                                    LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        items(q.options) { opt ->
                                            OutlinedButton(onClick = {
                                                promptText = if (q.multiSelect && promptText.isNotEmpty()) {
                                                    "$promptText, $opt"
                                                } else {
                                                    opt
                                                }
                                            }) { Text(opt) }
                                        }
                                    }
                                }
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Button(onClick = {
                                val sid = activeSessionId ?: return@Button
                                val txt = promptText.trim()
                                if (txt.isEmpty()) return@Button
                                promptText = ""
                                Thread {
                                    val res = runCatching {
                                        client.sendChatPrompt(sid, txt, delivery, settings.defaultAgentMode, btwMode)
                                    }
                                    mainHandler.post {
                                        res.onSuccess {
                                            if (it.btw) {
                                                btwAnswer = it.assistantText
                                            } else {
                                                btwAnswer = null
                                                loadDetail(sid)
                                            }
                                            status = it.assistantText
                                        }.onFailure { status = it.message ?: "Prompt failed" }
                                    }
                                }.start()
                            }) { Text("Send") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                val txt = promptText.trim().ifEmpty { "status check" }
                                Thread {
                                    val res = runCatching {
                                        client.voiceSession(sessionId = sid, action = "dictate", transcriptUtf8 = txt)
                                    }
                                    mainHandler.post {
                                        res.onSuccess {
                                            voiceStatus = when {
                                                !it.blockedReason.isNullOrEmpty() -> "Blocked: ${it.blockedReason}"
                                                it.requiresConfirmation -> "Confirm: ${it.sanitizedTranscript}"
                                                else -> "${it.status}: ${it.sanitizedTranscript}"
                                            }
                                        }.onFailure { voiceStatus = it.message ?: "Voice check failed" }
                                    }
                                }.start()
                            }) { Text("Voice Check") }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread { runCatching { client.revertChat(sid, 0) } }.start()
                            }) { Text("Stage") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread { runCatching { client.revertChat(sid, 1) } }.start()
                            }) { Text("Clear") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread { runCatching { client.revertChat(sid, 2) } }.start()
                            }) { Text("Commit") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread { runCatching { client.revertChat(sid, 3) } }.start()
                            }) { Text("Undo") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread { runCatching { client.revertChat(sid, 4) } }.start()
                            }) { Text("Redo") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread { runCatching { client.compactChat(sid) } }.start()
                            }) { Text("Compact") }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread {
                                    val res = runCatching { client.moveChatSession(sid, "repo-alt") }
                                    mainHandler.post {
                                        res.onSuccess {
                                            status = "Moved $sid -> repo-alt"
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Move failed" }
                                    }
                                }.start()
                            }) { Text("Move") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread {
                                    val res = runCatching { client.createChatSession(parentSessionId = sid) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            activeSessionId = it.sessionId
                                            status = "Forked $sid -> ${it.sessionId}"
                                            loadDetail(it.sessionId)
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Fork failed" }
                                    }
                                }.start()
                            }) { Text("Fork") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread {
                                    val res = runCatching { client.interruptChat(sid) }
                                    mainHandler.post {
                                        res.onSuccess { status = "Interrupted $sid" }
                                            .onFailure { status = it.message ?: "Interrupt failed" }
                                    }
                                }.start()
                            }) { Text("Interrupt") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread {
                                    val res = runCatching { client.exportChatSession(sid) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            status = "sanitized=${it.sanitized} nodes=${it.nodeCount} sha256=${it.sha256Hex.take(12)}"
                                        }.onFailure { status = it.message ?: "Export failed" }
                                    }
                                }.start()
                            }) { Text("Export") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                Thread {
                                    val res = runCatching { client.deleteChatSession(sid) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            activeSessionId = null
                                            activeDetail = null
                                            status = "Archived $sid"
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Archive failed" }
                                    }
                                }.start()
                            }) { Text("Archive") }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            OutlinedTextField(
                                value = importSnapshotJson,
                                onValueChange = { importSnapshotJson = it },
                                label = { Text("Import Snapshot JSON") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedButton(onClick = {
                                val raw = importSnapshotJson.trim()
                                if (raw.isEmpty()) return@OutlinedButton
                                importSnapshotJson = ""
                                Thread {
                                    val res = runCatching { client.importChatSession(raw) }
                                    mainHandler.post {
                                        res.onSuccess { obj ->
                                            val importedId = obj.optString("session_id")
                                            if (importedId.isNotEmpty()) {
                                                activeSessionId = importedId
                                                loadDetail(importedId)
                                            }
                                            status = "Imported snapshot (tainted)."
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Import failed" }
                                    }
                                }.start()
                            }) { Text("Import") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    modifier: Modifier,
    client: GatewayClient,
    themeId: SrxThemeId,
    cvdSafe: Boolean,
    settings: MobileSettingsState,
    onThemeChange: (SrxThemeId) -> Unit,
    onCvdChange: (Boolean) -> Unit,
    onSettingsChange: (MobileSettingsState) -> Unit,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var machines by remember { mutableStateOf<List<MachineRecord>>(emptyList()) }
    var providerCount by remember { mutableIntStateOf(42) }
    var runtimeSettings by remember { mutableStateOf<GatewaySettingsResp?>(null) }
    var authAccounts by remember { mutableStateOf<List<AuthAccountSummaryDto>>(emptyList()) }
    var newLabel by remember { mutableStateOf("") }
    var newHost by remember { mutableStateOf("") }
    var hostProfiles by remember { mutableStateOf<List<HostProfile>>(emptyList()) }
    var newProfileLabel by remember { mutableStateOf("") }
    var newProfileUrl by remember { mutableStateOf("") }
    var authProvider by remember { mutableStateOf("openai") }
    var authLabel by remember { mutableStateOf("default") }
    var authKeyringRef by remember { mutableStateOf("") }
    var pairedDevices by remember { mutableStateOf<List<PairedDeviceRecord>>(emptyList()) }

    LaunchedEffect(client.baseUrl, client.token) {
        if (client.token.isNotEmpty()) {
            Thread {
                val m = runCatching { client.listMachines() }.getOrDefault(emptyList())
                val count = runCatching { client.fetchModelsCatalog().size }.getOrDefault(42)
                val rt = runCatching { client.fetchSettingsSnapshot() }.getOrNull()
                val auth = runCatching { client.listAuthProviders().accounts }.getOrDefault(emptyList())
                val pairs = runCatching { client.listPairs() }.getOrDefault(emptyList())
                mainHandler.post {
                    machines = m
                    providerCount = count
                    runtimeSettings = rt
                    authAccounts = auth
                    pairedDevices = pairs
                }
            }.start()
        }
    }

    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Settings (14 Categories Parity)", style = MaterialTheme.typography.titleLarge) }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Appearance (22 Schema v2 Themes)", style = MaterialTheme.typography.titleMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Theme: ${themeId.slug}")
                        Button(onClick = {
                            onThemeChange(SrxThemeId.entries[(themeId.ordinal + 1) % SrxThemeId.entries.size])
                        }) { Text("Cycle") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("CVD-Safe Mode")
                        Switch(checked = cvdSafe, onCheckedChange = onCvdChange)
                    }
                    OutlinedButton(onClick = {
                        onSettingsChange(settings.copy(diffStyle = if (settings.diffStyle == "unified") "split" else "unified"))
                    }) { Text("Diff Style: ${settings.diffStyle}") }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Models & Compaction ($providerCount Providers)", style = MaterialTheme.typography.titleMedium)
                    Text("Model: ${settings.defaultModel} | Agent: ${settings.defaultAgentMode} | Effort: ${settings.reasoningEffort} | Buffer: ${settings.compactionBufferPct}%")
                    runtimeSettings?.let { rt ->
                        Text(
                            "${rt.categoryCount} categories · ${rt.slashCommandCount} slash cmds · ${rt.compactionBufferPct}% buffer · ${rt.secretStorage} · ct_log_leaks=${rt.ctLogLeaks}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (authAccounts.isNotEmpty()) {
                        Text("OS-Keychain Provider Refs (${authAccounts.size})", style = MaterialTheme.typography.titleSmall)
                        authAccounts.forEach { a ->
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    "${a.provider}/${a.handleLabel} (${a.authKind}) [${a.status}]",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (!client.tvKiosk) {
                                    OutlinedButton(onClick = {
                                        Thread {
                                            val res = runCatching { client.switchAuthProvider(a.provider, a.handleLabel) }
                                            mainHandler.post { res.onSuccess { authAccounts = it.accounts } }
                                        }.start()
                                    }) { Text("Switch") }
                                    OutlinedButton(onClick = {
                                        Thread {
                                            val res = runCatching { client.logoutAuthProvider(a.provider, a.handleLabel) }
                                            mainHandler.post { res.onSuccess { authAccounts = it.accounts } }
                                        }.start()
                                    }) { Text("Logout") }
                                }
                            }
                        }
                    }
                    if (!client.tvKiosk) {
                        OutlinedTextField(value = authProvider, onValueChange = { authProvider = it }, label = { Text("Provider") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = authLabel, onValueChange = { authLabel = it }, label = { Text("Account label") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = authKeyringRef, onValueChange = { authKeyringRef = it }, label = { Text("keychain://provider/label") }, modifier = Modifier.fillMaxWidth())
                        Button(onClick = {
                            val p = authProvider.trim()
                            val l = authLabel.trim()
                            val r = authKeyringRef.trim()
                            if (p.isEmpty() || l.isEmpty() || !r.startsWith("keychain://")) return@Button
                            authKeyringRef = ""
                            Thread {
                                val res = runCatching { client.registerAuthProvider(p, l, r) }
                                mainHandler.post { res.onSuccess { authAccounts = it.accounts } }
                            }.start()
                        }) { Text("Save Keychain Ref") }
                    }
                    OutlinedButton(onClick = {
                        val next = when (settings.reasoningEffort) {
                            "low" -> "medium"
                            "medium" -> "high"
                            "high" -> "max"
                            else -> "low"
                        }
                        onSettingsChange(settings.copy(reasoningEffort = next))
                    }) { Text("Cycle Reasoning Effort") }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Remote Machines (${machines.size})", style = MaterialTheme.typography.titleMedium)
                    machines.forEach { m ->
                        Text("${m.label} (${m.transport}) · ${m.host}", fontFamily = FontFamily.Monospace)
                    }
                    if (!client.tvKiosk) {
                        OutlinedTextField(value = newLabel, onValueChange = { newLabel = it }, label = { Text("Label") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = newHost, onValueChange = { newHost = it }, label = { Text("Host") }, modifier = Modifier.fillMaxWidth())
                        Button(onClick = {
                            val lbl = newLabel.trim()
                            val hst = newHost.trim()
                            if (lbl.isEmpty() || hst.isEmpty()) return@Button
                            newLabel = ""
                            newHost = ""
                            Thread {
                                val res = runCatching { client.manageMachine("add", lbl, "ssh", hst) }
                                mainHandler.post { res.onSuccess { machines = it } }
                            }.start()
                        }) { Text("Add SSH Machine") }
                    }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Multi-Host Profiles (${hostProfiles.size})", style = MaterialTheme.typography.titleMedium)
                    Text("Active: ${client.baseUrl}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    hostProfiles.forEach { profile ->
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text("${profile.label} · ${profile.baseUrl}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            OutlinedButton(onClick = { client.baseUrl = profile.baseUrl }) { Text("Use") }
                        }
                    }
                    if (!client.tvKiosk) {
                        OutlinedTextField(value = newProfileLabel, onValueChange = { newProfileLabel = it }, label = { Text("Profile label") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = newProfileUrl, onValueChange = { newProfileUrl = it }, label = { Text("Gateway URL") }, modifier = Modifier.fillMaxWidth())
                        Button(onClick = {
                            val lbl = newProfileLabel.trim()
                            val url = newProfileUrl.trim()
                            if (lbl.isEmpty() || url.isEmpty()) return@Button
                            hostProfiles = hostProfiles + HostProfile(id = "hp-${hostProfiles.size + 1}", label = lbl, baseUrl = url)
                            newProfileLabel = ""
                            newProfileUrl = ""
                        }) { Text("Add Host Profile") }
                    }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("T3 Code Control Plane (127.0.0.1:${settings.controlPlanePort + settings.controlPlanePortOffset})", style = MaterialTheme.typography.titleMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Provider: ${settings.defaultThreadProvider}")
                        OutlinedButton(onClick = {
                            val list = listOf("claude", "codex", "opencode", "cursor", "grok", "antigravity", "local")
                            val next = list[(list.indexOf(settings.defaultThreadProvider).coerceAtLeast(0) + 1) % list.size]
                            onSettingsChange(settings.copy(defaultThreadProvider = next))
                        }) { Text("Cycle") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Env: ${settings.defaultThreadEnvMode}")
                        OutlinedButton(onClick = {
                            val next = if (settings.defaultThreadEnvMode == "worktree") "local" else "worktree"
                            onSettingsChange(settings.copy(defaultThreadEnvMode = next))
                        }) { Text("Toggle") }
                        Text("Delivery: ${settings.defaultPromptDelivery}")
                        OutlinedButton(onClick = {
                            val next = if (settings.defaultPromptDelivery == "steer") "queue" else "steer"
                            onSettingsChange(settings.copy(defaultPromptDelivery = next))
                        }) { Text("Toggle") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Auto Checkpoint Per Turn")
                        Switch(
                            checked = settings.autoCheckpointPerTurn,
                            onCheckedChange = { onSettingsChange(settings.copy(autoCheckpointPerTurn = it)) },
                        )
                    }
                    OutlinedTextField(
                        value = settings.defaultPrBaseBranch,
                        onValueChange = { onSettingsChange(settings.copy(defaultPrBaseBranch = it)) },
                        label = { Text("Default PR Base Branch") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Port Offset: +${settings.controlPlanePortOffset}")
                        OutlinedButton(onClick = {
                            val next = when (settings.controlPlanePortOffset) {
                                0 -> 10
                                10 -> 100
                                else -> 0
                            }
                            onSettingsChange(settings.copy(controlPlanePortOffset = next))
                        }) { Text("Cycle") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Require Approval For New Devices")
                        Switch(
                            checked = settings.requireApprovalForNewDevices,
                            onCheckedChange = { onSettingsChange(settings.copy(requireApprovalForNewDevices = it)) },
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Block Untrusted t3.json Hooks")
                        Switch(
                            checked = settings.t3UntrustedHooksBlocked,
                            onCheckedChange = { onSettingsChange(settings.copy(t3UntrustedHooksBlocked = it)) },
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Show BYO Quota Telemetry")
                        Switch(
                            checked = settings.showByoQuotaTelemetry,
                            onCheckedChange = { onSettingsChange(settings.copy(showByoQuotaTelemetry = it)) },
                        )
                    }
                    val pendingPairs = pairedDevices.filter { !it.revoked && !it.approved }
                    if (pendingPairs.isNotEmpty()) {
                        Text("Pending Device Approvals (${pendingPairs.size})", style = MaterialTheme.typography.titleSmall)
                        pendingPairs.forEach { dev ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("${dev.surface} · ${dev.id}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                if (!client.tvKiosk) {
                                    OutlinedButton(onClick = {
                                        Thread {
                                            runCatching { client.approvePairDevice(dev.id) }
                                            val refreshed = runCatching { client.listPairs() }.getOrDefault(pairedDevices)
                                            mainHandler.post { pairedDevices = refreshed }
                                        }.start()
                                    }) { Text("Approve") }
                                }
                            }
                        }
                    }
                    if (!client.tvKiosk) {
                        Button(onClick = {
                            val req = AntigravitySettings(
                                defaultThreadProvider = settings.defaultThreadProvider,
                                defaultThreadEnvMode = settings.defaultThreadEnvMode,
                                defaultPromptDelivery = settings.defaultPromptDelivery,
                                autoCheckpointPerTurn = settings.autoCheckpointPerTurn,
                                defaultPrBaseBranch = settings.defaultPrBaseBranch,
                                controlPlanePort = settings.controlPlanePort,
                                controlPlanePortOffset = settings.controlPlanePortOffset,
                                t3UntrustedHooksBlocked = settings.t3UntrustedHooksBlocked,
                                requireApprovalForNewDevices = settings.requireApprovalForNewDevices,
                                showByoQuotaTelemetry = settings.showByoQuotaTelemetry,
                            )
                            Thread {
                                val res = runCatching { client.updateAntigravitySettings(req) }
                                mainHandler.post {
                                    res.onSuccess { saved ->
                                        onSettingsChange(
                                            settings.copy(
                                                defaultThreadProvider = saved.defaultThreadProvider,
                                                defaultThreadEnvMode = saved.defaultThreadEnvMode,
                                                defaultPromptDelivery = saved.defaultPromptDelivery,
                                                autoCheckpointPerTurn = saved.autoCheckpointPerTurn,
                                                defaultPrBaseBranch = saved.defaultPrBaseBranch,
                                                controlPlanePort = saved.controlPlanePort,
                                                controlPlanePortOffset = saved.controlPlanePortOffset,
                                                t3UntrustedHooksBlocked = saved.t3UntrustedHooksBlocked,
                                                requireApprovalForNewDevices = saved.requireApprovalForNewDevices,
                                                showByoQuotaTelemetry = saved.showByoQuotaTelemetry,
                                            ),
                                        )
                                    }
                                }
                            }.start()
                        }) { Text("Save T3 Settings") }
                    }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Security, Push & Voice", style = MaterialTheme.typography.titleMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Tier-3 Biometric Step-Up")
                        Switch(checked = settings.requireBiometricTier3, onCheckedChange = { onSettingsChange(settings.copy(requireBiometricTier3 = it)) })
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("E2EE Push Alerts")
                        Switch(checked = settings.pushAlertsEnabled, onCheckedChange = { onSettingsChange(settings.copy(pushAlertsEnabled = it)) })
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Voice Safety Gate")
                        Switch(checked = settings.voiceSafetyGate, onCheckedChange = { onSettingsChange(settings.copy(voiceSafetyGate = it)) })
                    }
                    Text("Keystore only · Zero CT-log leaks · Frozen 8-symbol C-ABI", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item {
            var adeModel by remember { mutableStateOf("local-default") }
            var adePreset by remember { mutableStateOf("request_review") }
            var adeThinking by remember { mutableStateOf("high") }
            var adeSandbox by remember { mutableStateOf(true) }
            var adeFiles by remember { mutableStateOf("ask") }
            var adeInternet by remember { mutableStateOf("ask") }
            var adeNotif by remember { mutableStateOf(true) }
            var adeKeepAwake by remember { mutableStateOf(false) }
            var adeProjectScoped by remember { mutableStateOf(false) }
            var adeStatus by remember { mutableStateOf("Workflows: ${antigravityMobileWorkflows.joinToString(" ")}") }
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Antigravity ADE Settings", style = MaterialTheme.typography.titleMedium)
                    Text(adeStatus, style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(
                        value = adeModel,
                        onValueChange = { adeModel = it },
                        label = { Text("Active Model") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(onClick = {
                            adePreset = when (adePreset) {
                                "strict" -> "request_review"
                                "request_review" -> "proceed_in_sandbox"
                                "proceed_in_sandbox" -> "auto"
                                else -> "strict"
                            }
                        }) { Text("Preset: $adePreset") }
                        OutlinedButton(onClick = {
                            adeThinking = when (adeThinking) {
                                "low" -> "medium"
                                "medium" -> "high"
                                "high" -> "xhigh"
                                else -> "low"
                            }
                        }) { Text("Think: $adeThinking") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(onClick = {
                            adeFiles = when (adeFiles) {
                                "deny" -> "ask"
                                "ask" -> "allow"
                                else -> "deny"
                            }
                        }) { Text("Files: $adeFiles") }
                        OutlinedButton(onClick = {
                            adeInternet = when (adeInternet) {
                                "deny" -> "ask"
                                "ask" -> "allow"
                                else -> "deny"
                            }
                        }) { Text("Net: $adeInternet") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Sandbox")
                        Switch(checked = adeSandbox, onCheckedChange = { adeSandbox = it })
                        Text("Notify")
                        Switch(checked = adeNotif, onCheckedChange = { adeNotif = it })
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Keep Awake")
                        Switch(checked = adeKeepAwake, onCheckedChange = { adeKeepAwake = it })
                        Text("Project-scoped")
                        Switch(checked = adeProjectScoped, onCheckedChange = { adeProjectScoped = it })
                    }
                    if (!client.tvKiosk) {
                        Button(onClick = {
                            val req = AntigravitySettings(
                                activeModel = adeModel,
                                thinkingLevel = adeThinking,
                                preset = adePreset,
                                sandboxEnabled = adeSandbox,
                                nonWorkspaceFileAccess = adeFiles,
                                internetAccess = adeInternet,
                                notificationsEnabled = adeNotif,
                                keepAwake = adeKeepAwake,
                                defaultThreadProvider = settings.defaultThreadProvider,
                                defaultThreadEnvMode = settings.defaultThreadEnvMode,
                                defaultPromptDelivery = settings.defaultPromptDelivery,
                                controlPlanePort = settings.controlPlanePort,
                                t3UntrustedHooksBlocked = settings.t3UntrustedHooksBlocked,
                                requireApprovalForNewDevices = settings.requireApprovalForNewDevices,
                            )
                            Thread {
                                val res = runCatching {
                                    client.updateAntigravitySettings(req, projectScoped = adeProjectScoped)
                                }
                                mainHandler.post {
                                    res.onSuccess { saved ->
                                        adePreset = saved.preset
                                        adeSandbox = saved.sandboxEnabled
                                        adeFiles = saved.nonWorkspaceFileAccess
                                        adeInternet = saved.internetAccess
                                        adeStatus = "Saved: preset=${saved.preset} sandbox=${saved.sandboxEnabled}"
                                    }.onFailure {
                                        adeStatus = it.message ?: "save failed"
                                    }
                                }
                            }.start()
                        }) { Text("Save ADE Settings") }
                    }
                }
            }
        }
    }
}

@Composable
private fun AdeScreen(
    modifier: Modifier,
    client: GatewayClient,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var section by remember { mutableIntStateOf(0) }
    var status by remember { mutableStateOf("Tap Refresh ADE to sync subagents, schedules, and browser state.") }
    var urlInput by remember { mutableStateOf("https://example.com") }
    var subagentMsg by remember { mutableStateOf("") }
    var scheduleCron by remember { mutableStateOf("0 * * * *") }
    var schedulePrompt by remember { mutableStateOf("Run checks") }
    var learnSlug by remember { mutableStateOf("team-note") }
    var learnBody by remember { mutableStateOf("Keep checks green.") }
    var subagents by remember { mutableStateOf(emptyList<SubagentItem>()) }
    var schedules by remember { mutableStateOf(emptyList<ScheduleItem>()) }
    var customizations by remember { mutableStateOf(CustomizationList()) }
    var lastDraft by remember { mutableStateOf<LearnDraft?>(null) }
    var browserSnap by remember { mutableStateOf<BrowserSnapshot?>(null) }
    var usage by remember { mutableStateOf<UsageSummary?>(null) }
    var pluginsSafeMode by remember { mutableStateOf(false) }
    var plugins by remember { mutableStateOf(emptyList<PluginSummary>()) }
    var deltaSnapshot by remember { mutableStateOf<DeltaSnapshotResponse?>(null) }
    var pluginSlots by remember { mutableStateOf(emptyList<PluginUiSlotSummary>()) }
    fun refreshPlugins() {
        val pl = client.listPlugins()
        pluginsSafeMode = pl.safeMode
        plugins = pl.plugins
        pluginSlots = client.listPluginSlots().slots
    }
    fun refreshAde() {
        Thread {
            val res = runCatching {
                val sa = client.listSubagents()
                val sc = client.listSchedules()
                val cu = runCatching { client.listCustomizations() }.getOrDefault(CustomizationList())
                val us = runCatching { client.fetchUsageSummary() }.getOrNull()
                val pl = client.listPlugins()
                val slots = client.listPluginSlots().slots
                Triple(Triple(sa, sc, cu), Pair(pl, slots), us)
            }
            mainHandler.post {
                res.onSuccess { (triple, plPair, us) ->
                    subagents = triple.first
                    schedules = triple.second
                    customizations = triple.third
                    pluginsSafeMode = plPair.first.safeMode
                    plugins = plPair.first.plugins
                    pluginSlots = plPair.second
                    usage = us
                    status = "Loaded ${subagents.size} subagent(s), ${schedules.size} schedule(s), ${plugins.size} plugin(s)."
                }.onFailure { status = it.message ?: "sync failed" }
            }
        }.start()
    }
    LazyColumn(
        modifier = modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Antigravity ADE", style = MaterialTheme.typography.titleMedium)
                    Text(status, style = MaterialTheme.typography.bodySmall)
                    Button(onClick = { refreshAde() }) { Text("Refresh ADE") }
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val tabs = listOf("Subagents", "Schedules", "Custom", "Browser", "Usage")
                        items(tabs.size) { idx ->
                            if (section == idx) {
                                Button(onClick = { section = idx }) { Text(tabs[idx]) }
                            } else {
                                OutlinedButton(onClick = { section = idx }) { Text(tabs[idx]) }
                            }
                        }
                    }
                }
            }
        }
        if (section == 0) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Subagents (${subagents.size}/16)", style = MaterialTheme.typography.titleMedium)
                        if (!client.tvKiosk) {
                            OutlinedTextField(
                                value = subagentMsg,
                                onValueChange = { subagentMsg = it },
                                label = { Text("Message for subagent") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(onClick = {
                                Thread {
                                    val res = runCatching {
                                        client.spawnSubagent("research", "Code Researcher", "Inspect workspace context")
                                    }
                                    mainHandler.post {
                                        res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "spawn failed" }
                                    }
                                }.start()
                            }) { Text("Spawn Research Subagent") }
                        }
                        subagents.forEach { sa ->
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("${sa.role} [${sa.typeName}] (${sa.state})", style = MaterialTheme.typography.bodySmall)
                                if (!client.tvKiosk) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        OutlinedButton(onClick = {
                                            val msg = subagentMsg.trim().ifEmpty { "Status please" }
                                            subagentMsg = ""
                                            Thread {
                                                val res = runCatching { client.messageSubagent(sa.conversationId, msg) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "message failed" }
                                                }
                                            }.start()
                                        }) { Text("Send") }
                                        OutlinedButton(onClick = {
                                            Thread {
                                                val res = runCatching { client.killSubagent(sa.conversationId) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "kill failed" }
                                                }
                                            }.start()
                                        }) { Text("Kill") }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (section == 1) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Scheduled Tasks (${schedules.size})", style = MaterialTheme.typography.titleMedium)
                        if (!client.tvKiosk) {
                            OutlinedTextField(value = scheduleCron, onValueChange = { scheduleCron = it }, label = { Text("Cron expression") })
                            OutlinedTextField(value = schedulePrompt, onValueChange = { schedulePrompt = it }, label = { Text("Task prompt") })
                            Button(onClick = {
                                Thread {
                                    val res = runCatching { client.createSchedule(scheduleCron, schedulePrompt) }
                                    mainHandler.post {
                                        res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "create failed" }
                                    }
                                }.start()
                            }) { Text("Create Schedule") }
                        }
                        schedules.forEach { sc ->
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("${sc.cronExpr} · enabled=${sc.enabled}: ${sc.promptText}", style = MaterialTheme.typography.bodySmall)
                                if (!client.tvKiosk) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        OutlinedButton(onClick = {
                                            Thread {
                                                val res = runCatching { client.toggleSchedule(sc.automationId, !sc.enabled) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "toggle failed" }
                                                }
                                            }.start()
                                        }) { Text(if (sc.enabled) "Pause" else "Resume") }
                                        OutlinedButton(onClick = {
                                            Thread {
                                                val res = runCatching { client.runScheduleNow(sc.automationId) }
                                                mainHandler.post {
                                                    res.onSuccess { status = "Triggered ${sc.automationId}" }.onFailure { status = it.message ?: "run failed" }
                                                }
                                            }.start()
                                        }) { Text("Run Now") }
                                        OutlinedButton(onClick = {
                                            Thread {
                                                val res = runCatching { client.deleteSchedule(sc.automationId) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "delete failed" }
                                                }
                                            }.start()
                                        }) { Text("Delete") }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (section == 3) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Isolated Browser Worker", style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(value = urlInput, onValueChange = { urlInput = it }, label = { Text("URL") })
                        if (!client.tvKiosk) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(onClick = {
                                    Thread {
                                        val res = runCatching { client.browserNavigate(urlInput) }
                                        mainHandler.post {
                                            res.onSuccess { status = "Browser navigated." }.onFailure { status = it.message ?: "navigation blocked" }
                                        }
                                    }.start()
                                }) { Text("Navigate (Vault-Blocked)") }
                                OutlinedButton(onClick = {
                                    Thread {
                                        val res = runCatching { client.browserSnapshot() }
                                        mainHandler.post {
                                            res.onSuccess {
                                                browserSnap = it
                                                status = "Captured ${it.elements.size} @eN ref(s)."
                                            }.onFailure { status = it.message ?: "snapshot failed" }
                                        }
                                    }.start()
                                }) { Text("Snapshot @eN") }
                            }
                        }
                        browserSnap?.elements?.forEach { el ->
                            Text("${el.handle} [${el.role}] ${el.accessibleName}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        if (section == 4) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Models & Usage", style = MaterialTheme.typography.titleMedium)
                        val u = usage
                        if (u == null) {
                            Text("Tap Refresh ADE to load usage telemetry.", style = MaterialTheme.typography.bodySmall)
                        } else {
                            Text("Model: ${u.activeModel}", style = MaterialTheme.typography.bodySmall)
                            Text("Tokens: ${u.promptTokens} / ${u.completionTokens}", style = MaterialTheme.typography.bodySmall)
                            Text("Sessions: ${u.activeSessions} · Schedules: ${u.activeSchedules}", style = MaterialTheme.typography.bodySmall)
                            Text("Breaker: ${u.circuitBreakerState}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        if (section == 2) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Customizations", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Rules: ${customizations.rules.size} · Skills: ${customizations.skills.size} · Plugins: ${customizations.plugins.size}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            "Hooks: ${customizations.hooks.size} · Sidecars: ${customizations.sidecars.size} · MCP: ${customizations.mcpServers.size}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        if (!client.tvKiosk) {
                            OutlinedTextField(value = learnSlug, onValueChange = { learnSlug = it }, label = { Text("/learn Slug") })
                            OutlinedTextField(value = learnBody, onValueChange = { learnBody = it }, label = { Text("/learn Body") })
                            Button(onClick = {
                                Thread {
                                    val res = runCatching { client.draftLearn("rule", learnSlug, learnBody) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            lastDraft = it
                                            status = "Drafted ${it.targetRelPath}"
                                        }.onFailure { status = it.message ?: "draft failed" }
                                    }
                                }.start()
                            }) { Text("Draft Rule") }
                            lastDraft?.let { draft ->
                                Text("SHA-256: ${draft.contentSha256Hex.take(16)}…", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Button(onClick = {
                                    Thread {
                                        val res = runCatching {
                                            client.applyLearn(draft.kind, draft.slug, draft.markdown, draft.contentSha256Hex)
                                        }
                                        mainHandler.post {
                                            res.onSuccess {
                                                status = "Applied ${draft.targetRelPath}"
                                                refreshAde()
                                            }.onFailure { status = it.message ?: "apply failed" }
                                        }
                                    }.start()
                                }) { Text("Confirm & Apply") }
                            }
                        }
                    }
                }
            }
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    val heading = if (pluginsSafeMode) {
                        "Plugins (${plugins.size}) · SAFE MODE"
                    } else {
                        "Plugins (${plugins.size})"
                    }
                    Text(heading, style = MaterialTheme.typography.titleMedium)
                    if (plugins.isEmpty()) {
                        Text("No plugins installed.", style = MaterialTheme.typography.bodySmall)
                    } else {
                        plugins.forEach { plugin ->
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    "${plugin.pluginId} [${plugin.state}] (${plugin.licenseSpdx}, CRL: ${plugin.crlState})",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (!client.tvKiosk) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        if (plugin.state == "Active") {
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.disablePlugin(plugin.pluginId)
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "disable failed" }
                                            }) { Text("Disable") }
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.revokePlugin(plugin.pluginId, "android-revoke")
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "revoke failed" }
                                            }) { Text("Revoke") }
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.removePlugin(plugin.pluginId)
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "remove failed" }
                                            }) { Text("Remove") }
                                        } else if (plugin.state == "Revoked" || plugin.state == "Quarantined") {
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.removePlugin(plugin.pluginId)
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "remove failed" }
                                            }) { Text("Remove") }
                                        } else if (plugin.state == "Dormant" || plugin.state == "PendingApproval") {
                                            if (!pluginsSafeMode) {
                                                OutlinedButton(onClick = {
                                                    runCatching {
                                                        val repoRootHashHex = sha256LowerHex(client.baseUrl)
                                                        val capabilitySetSha256 = "sha256:${sha256LowerHex("${plugin.pluginId}:${plugin.bundleCasDigest}")}"
                                                        client.approvePlugin(
                                                            repoRootHashHex = repoRootHashHex,
                                                            pluginId = plugin.pluginId,
                                                            bundleCasDigest = plugin.bundleCasDigest,
                                                            capabilitySetSha256 = capabilitySetSha256,
                                                            approvalSurface = "Mobile",
                                                            approvedBy = "android-operator",
                                                        )
                                                        refreshPlugins()
                                                    }.onFailure { status = it.message ?: "approve failed" }
                                                }) { Text("Approve") }
                                                OutlinedButton(onClick = {
                                                    runCatching {
                                                        client.enablePlugin(plugin.pluginId)
                                                        refreshPlugins()
                                                    }.onFailure { status = it.message ?: "enable failed" }
                                                }) { Text("Enable") }
                                            }
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.revokePlugin(plugin.pluginId, "android-revoke")
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "revoke failed" }
                                            }) { Text("Revoke") }
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.removePlugin(plugin.pluginId)
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "remove failed" }
                                            }) { Text("Remove") }
                                        } else {
                                            if (!pluginsSafeMode) {
                                                OutlinedButton(onClick = {
                                                    runCatching {
                                                        client.enablePlugin(plugin.pluginId)
                                                        refreshPlugins()
                                                    }.onFailure { status = it.message ?: "enable failed" }
                                                }) { Text("Enable") }
                                            }
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.revokePlugin(plugin.pluginId, "android-revoke")
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "revoke failed" }
                                            }) { Text("Revoke") }
                                            OutlinedButton(onClick = {
                                                runCatching {
                                                    client.removePlugin(plugin.pluginId)
                                                    refreshPlugins()
                                                }.onFailure { status = it.message ?: "remove failed" }
                                            }) { Text("Remove") }
                                        }
                                    }
                                } else {
                                    Text("TV kiosk mode is read-only.", style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                    if (pluginSlots.isNotEmpty()) {
                        pluginSlots.forEach { slot ->
                            Text("${slot.pluginId}: ${slot.title}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                    Text("Zed Delta Provenance & Worktrees", style = MaterialTheme.typography.titleSmall)
                    val snap = deltaSnapshot
                    if (snap != null) {
                        Text(
                            "Active worktree: ${snap.activeWorktreeId} · Ops: ${snap.ops.size} · Comments: ${snap.comments.size}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        snap.worktrees.forEach { wt ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text("${wt.id} (${wt.name}, head=${wt.headOpId})", style = MaterialTheme.typography.bodySmall)
                                if (!client.tvKiosk && wt.id != snap.activeWorktreeId) {
                                    OutlinedButton(onClick = {
                                        runCatching {
                                            client.switchDeltaWorktree(wt.id)
                                            deltaSnapshot = client.fetchDeltaSnapshot()
                                        }.onFailure { status = it.message ?: "switch failed" }
                                    }) { Text("Switch") }
                                }
                            }
                        }
                        snap.comments.take(5).forEach { c ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text("${c.filePath}:${c.line1Based} ${c.body}", style = MaterialTheme.typography.bodySmall)
                                if (!client.tvKiosk && !c.resolved) {
                                    OutlinedButton(onClick = {
                                        runCatching {
                                            client.resolveDeltaComment(c.id, true)
                                            deltaSnapshot = client.fetchDeltaSnapshot()
                                        }.onFailure { status = it.message ?: "resolve failed" }
                                    }) { Text("Resolve") }
                                }
                            }
                        }
                    } else {
                        Text("Refresh to load live Zed Delta provenance.", style = MaterialTheme.typography.bodySmall)
                    }
                    if (!client.tvKiosk) {
                        OutlinedButton(onClick = {
                            runCatching {
                                deltaSnapshot = client.fetchDeltaSnapshot()
                            }.onFailure { status = it.message ?: "delta refresh failed" }
                        }) { Text("Refresh Delta") }
                    } else {
                        Text("TV kiosk mode is read-only.", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        }
    }
}

private fun sha256LowerHex(input: String): String =
    MessageDigest.getInstance("SHA-256")
        .digest(input.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
