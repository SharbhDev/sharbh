import SrxMobileKit
import SwiftUI

struct BoardScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    let onInspectDiff: (String) -> Void

    @State private var newSlug = ""
    @State private var newRunName = ""
    @State private var mcpStatus: McpStatusResp?
    @State private var mcpGrants: [McpGrantDto] = []
    @State private var lastMcpCall: McpCallResp?
    @State private var mcpError: String?

    var body: some View {
        NavigationStack {
            List {
                Section("Worktrees (\(store.worktrees.count))") {
                    if store.worktrees.isEmpty {
                        Text("No active worktrees.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.worktrees) { wt in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(wt.slug).font(.headline)
                                    Text("\(wt.branch) · \(wt.cardState)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("Diff") { onInspectDiff(wt.id) }
                                    .buttonStyle(.bordered)
                                if !store.client.tvKiosk {
                                    Button("Next State") {
                                        let next = SharbhStore.nextWorktreeCardState(wt.cardState)
                                        Task {
                                            _ = try? await store.client.updateWorktreeCard(id: wt.id, cardState: next)
                                            await store.refresh()
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    Button("Remove", role: .destructive) {
                                        Task {
                                            try? await store.client.removeWorktree(id: wt.id, force: true)
                                            await store.refresh()
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                    if !store.client.tvKiosk {
                        HStack {
                            TextField("New worktree slug", text: $newSlug)
                            Button("Create") {
                                let slug = newSlug.trimmingCharacters(in: .whitespaces)
                                guard !slug.isEmpty else { return }
                                Task {
                                    _ = try? await store.client.createWorktree(slug: slug)
                                    newSlug = ""
                                    await store.refresh()
                                }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                }
                Section("Runs (\(store.runs.count))") {
                    ForEach(store.runs) { run in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(run.name).font(.headline)
                                Text("Status: \(run.status) · max depth \(run.maxDepth)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if !store.client.tvKiosk && run.status == "active" {
                                Button("Stop") {
                                    Task {
                                        _ = try? await store.client.updateRun(runId: run.id, status: "stopped")
                                        await store.refresh()
                                    }
                                }
                                .buttonStyle(.bordered)
                                Button("Complete") {
                                    Task {
                                        _ = try? await store.client.updateRun(runId: run.id, status: "completed")
                                        await store.refresh()
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                    }
                    if !store.client.tvKiosk {
                        HStack {
                            TextField("New run name", text: $newRunName)
                            Button("Create") {
                                let name = newRunName.trimmingCharacters(in: .whitespaces)
                                guard !name.isEmpty else { return }
                                Task {
                                    _ = try? await store.client.createRun(name: name)
                                    newRunName = ""
                                    await store.refresh()
                                }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                }
                Section("MCP Diagnostics") {
                    if let mcp = mcpStatus {
                        Text("Proto \(mcp.protocolVersion) · Healthy \(mcp.healthyCount)/\(mcp.serverCount) · Tools \(mcp.totalTools)")
                            .font(.subheadline)
                        ForEach(mcp.servers) { srv in
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(srv.serverId) [\(srv.lifecycle)] · \(srv.toolCount) tools")
                                    .font(.caption)
                                if let err = srv.lastError, !err.isEmpty {
                                    Text(err)
                                        .font(.caption2)
                                        .foregroundStyle(Color(srxHex: palette.errorHex))
                                }
                                if let tail = srv.stderrTail, !tail.isEmpty {
                                    Text("stderr: \(tail)")
                                        .font(.system(.caption2, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        ForEach(Array(mcp.tools.prefix(6))) { tool in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(tool.serverId)/\(tool.name)")
                                        .font(.caption.bold())
                                    if !tool.description.isEmpty {
                                        Text(tool.description)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(2)
                                    }
                                }
                                Spacer()
                                if !store.client.tvKiosk {
                                    Button("Grant") {
                                        Task {
                                            do {
                                                _ = try await store.client.grantMcpTool(
                                                    sessionId: "apple-session",
                                                    serverId: tool.serverId,
                                                    toolName: tool.name
                                                )
                                                await loadMcp()
                                            } catch {
                                                mcpError = error.localizedDescription
                                            }
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    } else {
                        Text("No MCP diagnostics loaded.")
                            .foregroundStyle(.secondary)
                    }
                    if !mcpGrants.isEmpty {
                        Text("Active Grants (\(mcpGrants.count))")
                            .font(.subheadline.bold())
                        ForEach(Array(mcpGrants.prefix(6))) { grant in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(grant.serverId)/\(grant.toolName)")
                                        .font(.caption.bold())
                                    Text("\(grant.sessionId) · \(grant.riskLabel)")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if !store.client.tvKiosk {
                                    Button("Call") {
                                        Task {
                                            do {
                                                lastMcpCall = try await store.client.callMcpTool(
                                                    sessionId: grant.sessionId,
                                                    serverId: grant.serverId,
                                                    toolName: grant.toolName
                                                )
                                                mcpError = nil
                                            } catch {
                                                mcpError = error.localizedDescription
                                            }
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    Button("Revoke", role: .destructive) {
                                        Task {
                                            do {
                                                _ = try await store.client.revokeMcpTool(
                                                    sessionId: grant.sessionId,
                                                    serverId: grant.serverId,
                                                    toolName: grant.toolName
                                                )
                                                await loadMcp()
                                            } catch {
                                                mcpError = error.localizedDescription
                                            }
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                    if let call = lastMcpCall {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Last Call: ok=\(call.ok ? "true" : "false") · \(call.serverId)/\(call.toolName) · \(call.policyVerdict) · redacted=\(call.redactedSecrets) · \(call.elapsedMs) ms")
                                .font(.caption2.bold())
                            Text(String(call.resultJson.prefix(400)))
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                            if let err = call.error, !err.isEmpty {
                                Text(err)
                                    .font(.caption2)
                                    .foregroundStyle(Color(srxHex: palette.errorHex))
                            }
                            if let tail = call.stderrTail, !tail.isEmpty {
                                Text("stderr: \(tail)")
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    if let mcpError {
                        Text(mcpError)
                            .font(.caption)
                            .foregroundStyle(Color(srxHex: palette.errorHex))
                    }
                    if !store.client.tvKiosk {
                        Button("Probe MCP") {
                            Task {
                                do {
                                    _ = try await store.client.probeMcp()
                                    mcpStatus = try await store.client.mcpStatus()
                                    mcpError = nil
                                } catch {
                                    mcpError = error.localizedDescription
                                }
                            }
                        }
                        .buttonStyle(.bordered)
                    }
                }
                Section("Chat Sessions (\(store.chatSessions.count)) · Pinned (\(store.pinnedIds.count))") {
                    ForEach(store.chatSessions) { chat in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(chat.sessionId).font(.caption.monospaced()).lineLimit(1)
                                Text("\(chat.agentMode) · \(chat.egressTier)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if !store.client.tvKiosk {
                                let pinned = store.pinnedIds.contains(chat.sessionId)
                                Button(pinned ? "Unpin" : "Pin") {
                                    Task { await store.togglePin(sessionId: chat.sessionId) }
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                    if !store.client.tvKiosk {
                        Button("New Chat Session") {
                            Task {
                                _ = try? await store.client.createChatSession()
                                await store.refresh()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                Section("Diff Comments (\(store.diffComments.count))") {
                    ForEach(store.diffComments) { comment in
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(comment.filePath):\(comment.lineStart)-\(comment.lineEnd)")
                                .font(.caption.bold())
                            Text(comment.body)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                Section("Remote Machines (\(store.machines.count))") {
                    ForEach(store.machines) { machine in
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(machine.label) (\(machine.transport))")
                                .font(.caption.bold())
                            Text(machine.host)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Board")
            .task { await loadMcp() }
            .toolbar {
                Button {
                    Task {
                        await store.refresh()
                        await loadMcp()
                    }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
            }
        }
    }

    private func loadMcp() async {
        do {
            mcpStatus = try await store.client.mcpStatus()
            if let grantsResp = try? await store.client.listMcpGrants() {
                mcpGrants = grantsResp.grants
            }
            mcpError = nil
        } catch {
            mcpError = error.localizedDescription
        }
    }
}

struct TerminalScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var selectedId: String?
    @State private var commandInput = ""
    @State private var outputBuffer = ""
    @State private var activeSocket: TerminalSocket?
    @State private var streamTask: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                HStack {
                    Picker("Session", selection: $selectedId) {
                        Text("Select session").tag(String?.none)
                        ForEach(store.sessions) { session in
                            Text("\(session.program) (\(session.pid))")
                                .tag(String?.some(session.sessionId))
                        }
                    }
                    if !store.client.tvKiosk {
                        Button("Spawn") {
                            Task {
                                if let spawned = try? await store.client.spawnSession() {
                                    selectedId = spawned.sessionId
                                    await store.refresh()
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Kill", role: .destructive) {
                            guard let id = selectedId else { return }
                            Task {
                                try? await store.client.killSession(sessionId: id)
                                streamTask?.cancel()
                                streamTask = nil
                                activeSocket?.close()
                                activeSocket = nil
                                selectedId = nil
                                outputBuffer = ""
                                await store.refresh()
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(selectedId == nil)
                        Button("Clear") {
                            outputBuffer = ""
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(.horizontal)

                ScrollView {
                    Text(outputBuffer.isEmpty ? "Attach to a live PTY session." : outputBuffer)
                        .font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                }
                .background(Color(srxHex: palette.surfaceHex))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .padding(.horizontal)

                if !store.client.tvKiosk {
                    HStack {
                        TextField("Send command", text: $commandInput)
                            .textFieldStyle(.roundedBorder)
                        Button("Send") {
                            let line = commandInput + "\n"
                            commandInput = ""
                            Task {
                                if let socket = activeSocket {
                                    try? await socket.sendInput(line)
                                } else if let id = selectedId {
                                    try? await store.client.writeSession(sessionId: id, dataUtf8: line)
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .padding([.horizontal, .bottom])
                }
            }
            .navigationTitle("Terminal")
            .onChange(of: selectedId) { _, next in
                streamTask?.cancel()
                streamTask = nil
                activeSocket?.close()
                activeSocket = nil
                outputBuffer = ""
                guard let id = next, let socket = try? store.client.connectTerminalWs(sessionId: id) else {
                    return
                }
                activeSocket = socket
                streamTask = Task {
                    do {
                        for try await chunk in socket.outputStream() {
                            guard !Task.isCancelled, activeSocket === socket else { break }
                            outputBuffer.append(chunk)
                            if outputBuffer.count > 32_768 {
                                outputBuffer = String(outputBuffer.suffix(32_768))
                            }
                        }
                    } catch {
                        // Stream closed or cancelled during session switch.
                    }
                }
            }
            .onDisappear {
                streamTask?.cancel()
                streamTask = nil
                activeSocket?.close()
                activeSocket = nil
            }
        }
    }
}

struct DiffScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var diffText = ""
    @State private var truncated = false
    @State private var newCommentPath = "src/lib.rs"
    @State private var newCommentBody = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                Picker("Worktree", selection: $store.selectedDiffWorktreeId) {
                    Text("Select worktree").tag(String?.none)
                    ForEach(store.worktrees) { wt in
                        Text(wt.slug).tag(String?.some(wt.id))
                    }
                }
                .padding(.horizontal)

                ScrollView {
                    Text(diffText.isEmpty ? "Select a worktree to inspect its unified diff." : diffText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                }
                .background(Color(srxHex: palette.surfaceHex))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .padding(.horizontal)

                if truncated {
                    Text("Diff truncated to bounded ceiling.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if !store.diffComments.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Inline Comments (\(store.diffComments.count))")
                            .font(.caption.bold())
                        ForEach(store.diffComments.prefix(8)) { comment in
                            HStack {
                                Text("\(comment.filePath):\(comment.lineStart)-\(comment.lineEnd)\(comment.resolved ? " [resolved]" : "") — \(comment.body)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(comment.resolved ? Color.green : Color.secondary)
                                Spacer()
                                if !store.client.tvKiosk {
                                    Button(comment.resolved ? "Reopen" : "Resolve") {
                                        Task {
                                            await store.resolveDiffComment(
                                                annotationId: comment.annotationId,
                                                resolved: !comment.resolved
                                            )
                                        }
                                    }
                                    .font(.caption2)
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                    .padding(.horizontal)
                }

                if !store.client.tvKiosk {
                    HStack {
                        TextField("File path", text: $newCommentPath)
                        TextField("Add diff comment", text: $newCommentBody)
                        Button("Post") {
                            let body = newCommentBody.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !body.isEmpty else { return }
                            let path = newCommentPath
                            newCommentBody = ""
                            Task {
                                await store.addDiffComment(
                                    filePath: path,
                                    contentHash: String(repeating: "0", count: 64),
                                    lineStart: 1,
                                    lineEnd: 1,
                                    body: body
                                )
                            }
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(.horizontal)
                }
            }
            .padding(.bottom)
            .navigationTitle("Diff")
            .task(id: store.selectedDiffWorktreeId) {
                guard let id = store.selectedDiffWorktreeId else {
                    diffText = ""
                    return
                }
                if let resp = try? await store.client.worktreeDiff(id: id) {
                    diffText = resp.diffUtf8
                    truncated = resp.truncated
                }
            }
        }
    }
}

private struct PlanDetailSheetItem: Identifiable {
    let detail: PlanDetailResp
    var id: String { detail.item.key }
}

struct RoadmapScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var items: [PlanListItem] = []
    @State private var cycleEdges = 0
    @State private var newKey = ""
    @State private var newTitle = ""
    @State private var newPriority = "p2"
    @State private var selectedSheet: PlanDetailSheetItem?
    @State private var editTitle = ""
    @State private var editPriority = "p2"
    @State private var editBody = ""
    @State private var errorMessage: String?

    private let priorities = ["p0", "p1", "p2", "p3"]

    var body: some View {
        NavigationStack {
            List {
                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(Color(srxHex: palette.errorHex))
                    }
                }
                if cycleEdges > 0 {
                    Section {
                        Text("Detected \(cycleEdges) dependency cycle edge(s).")
                            .foregroundStyle(Color(srxHex: palette.errorHex))
                    }
                }
                if !store.swarmEvents.isEmpty {
                    Section("Live Swarm Events (\(store.swarmEvents.count))") {
                        ForEach(Array(store.swarmEvents.suffix(6).enumerated()), id: \.offset) { _, event in
                            let label = event.isPlanEvent ? "[plan] \(event.kind)" : event.kind
                            let foreground: Color = event.isPlanEvent ? Color(srxHex: palette.primaryHex) : Color.secondary
                            Text(label)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(foreground)
                        }
                    }
                }
                Section("Plan Tasks (\(items.count))") {
                    ForEach(items) { item in
                        Button {
                            Task { await openDetail(for: item.key) }
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(item.key) · \(item.title)").font(.headline)
                                Text("Status: \(item.status) · Priority: \(item.priority)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                if !store.client.tvKiosk {
                    Section("Create Task") {
                        TextField("Task key (e.g. T-100)", text: $newKey)
                        TextField("Task title", text: $newTitle)
                        Picker("Priority", selection: $newPriority) {
                            ForEach(priorities, id: \.self) { level in
                                Text(level.uppercased()).tag(level)
                            }
                        }
                        Button("Add Task") {
                            Task {
                                await createTask()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
            .navigationTitle("Roadmap")
            .task {
                store.startSse()
                await loadRoadmap()
            }
            .onChange(of: store.planItems) { _, updated in
                items = updated
            }
            .onChange(of: store.planMermaid) { _, updated in
                if !updated.isEmpty {
                    cycleEdges = PlanGraphResp(mermaid: updated).parseDag().cycleEdges
                }
            }
            .sheet(item: $selectedSheet) { sheet in
                NavigationStack {
                    Form {
                        Section("Task") {
                            Text("\(sheet.detail.item.key) · \(sheet.detail.item.status)")
                                .font(.headline)
                            Text("Priority: \(sheet.detail.item.priority)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Section("Markdown Body Preview") {
                            if sheet.detail.truncated {
                                Text("Preview truncated to 32 KiB.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Text(sheet.detail.bodyMarkdown.isEmpty ? "No Markdown body." : sheet.detail.bodyMarkdown)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        if !store.client.tvKiosk {
                            Section("Edit Task") {
                                TextField("Task title", text: $editTitle)
                                Picker("Priority", selection: $editPriority) {
                                    ForEach(priorities, id: \.self) { level in
                                        Text(level.uppercased()).tag(level)
                                    }
                                }
                                TextEditor(text: $editBody)
                                    .font(.system(.caption, design: .monospaced))
                                    .frame(minHeight: 120)
                                Button("Save Changes") {
                                    Task {
                                        await saveEdit(detail: sheet.detail)
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                            }
                            Section {
                                Button("Delete Task", role: .destructive) {
                                    Task {
                                        await deleteTask(detail: sheet.detail)
                                    }
                                }
                            }
                        }
                    }
                    .navigationTitle(sheet.detail.item.key)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Close") {
                                selectedSheet = nil
                            }
                        }
                    }
                }
            }
        }
    }

    private func loadRoadmap() async {
        if let list = try? await store.client.listPlanItems() {
            items = list.items
            store.planItems = list.items
        }
        if let graph = try? await store.client.planGraph() {
            cycleEdges = graph.parseDag().cycleEdges
            store.planMermaid = graph.mermaid
        }
    }

    private func createTask() async {
        let key = newKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = newTitle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty, !title.isEmpty else {
            errorMessage = "Task key and title are required."
            return
        }
        do {
            _ = try await store.client.createPlanTask(key: key, title: title, priority: newPriority)
            newKey = ""
            newTitle = ""
            newPriority = "p2"
            errorMessage = nil
            await loadRoadmap()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func openDetail(for key: String) async {
        do {
            let detail = try await store.client.getPlanItem(key: key)
            editTitle = detail.item.title
            editPriority = detail.item.priority
            editBody = detail.bodyMarkdown
            errorMessage = nil
            selectedSheet = PlanDetailSheetItem(detail: detail)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func saveEdit(detail: PlanDetailResp) async {
        do {
            _ = try await store.client.updatePlanTask(
                key: detail.item.key,
                title: editTitle,
                priority: editPriority,
                bodyMarkdown: editBody,
                expectedBlake3Hex: detail.item.contentBlake3Hex
            )
            errorMessage = nil
            selectedSheet = nil
            await loadRoadmap()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func deleteTask(detail: PlanDetailResp) async {
        do {
            _ = try await store.client.deletePlanTask(
                key: detail.item.key,
                expectedBlake3Hex: detail.item.contentBlake3Hex
            )
            errorMessage = nil
            selectedSheet = nil
            await loadRoadmap()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

struct ApprovalsScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var gateError: String?

    var body: some View {
        NavigationStack {
            List {
                Section("Cedar Approvals (\(store.approvals.count))") {
                    if store.approvals.isEmpty {
                        Text("No pending approvals.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.approvals) { approval in
                            VStack(alignment: .leading, spacing: 6) {
                                Text(approval.title).font(.headline)
                                Text("Scope: \(approval.scope) · \(approval.status)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if !store.client.tvKiosk && approval.status == "pending" {
                                    HStack {
                                        Button("Approve (Biometric)") {
                                            Task { await store.decideApproval(id: approval.id, allow: true) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        Button("Deny", role: .destructive) {
                                            Task { await store.decideApproval(id: approval.id, allow: false) }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                        }
                    }
                }
                Section("Gates (\(store.gates.count))") {
                    if let gateError {
                        Text(gateError)
                            .font(.caption)
                            .foregroundStyle(Color(srxHex: palette.errorHex))
                    }
                    ForEach(store.gates) { gate in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(gate.question).font(.headline)
                            Text("Status: \(gate.status)\(gate.decision.map { " · \($0)" } ?? "")")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if !store.client.tvKiosk && gate.status == "open" {
                                let opts = gate.options.isEmpty ? ["approve", "reject"] : Array(gate.options.prefix(3))
                                HStack {
                                    ForEach(opts, id: \.self) { opt in
                                        Button(opt) {
                                            Task {
                                                do {
                                                    _ = try await store.client.resolveGate(gateId: gate.id, decision: opt)
                                                    gateError = nil
                                                    await store.refresh()
                                                } catch {
                                                    gateError = error.localizedDescription
                                                }
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Approvals")
        }
    }
}

struct PairScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var gatewayUrl = ""
    @State private var token = ""
    @State private var freshTicket: String?
    @State private var pairError: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Daemon Connection") {
                    Text(store.daemonConnected ? "Connected" : "Disconnected")
                        .foregroundStyle(store.daemonConnected ? Color(srxHex: palette.secondaryHex) : Color(srxHex: palette.errorHex))
                    TextField("Gateway URL", text: $gatewayUrl)
                    SecureField("Bearer token (stored in Keychain)", text: $token)
                    Button("Connect & Save to Keychain") {
                        Task {
                            await store.updateConnection(baseUrl: gatewayUrl, token: token, persistInKeychain: true)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }

                Section("Appearance (22 Schema v2 Themes)") {
                    Picker("Theme", selection: $store.themeId) {
                        ForEach(SrxThemeId.allCases) { theme in
                            Text(theme.slug).tag(theme)
                        }
                    }
                    Toggle("CVD-Safe Signal Colors", isOn: $store.cvdSafe)
                }

                Section("Paired Devices (\(store.pairs.count))") {
                    if !store.client.tvKiosk {
                        Button("Pair TV (Read-Only)") {
                            Task {
                                do {
                                    let pair = try await store.client.createPair(surface: "tv", ttlSecs: 120)
                                    freshTicket = pair.ticketCode
                                    pairError = nil
                                    await store.refresh()
                                } catch {
                                    pairError = error.localizedDescription
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    if let freshTicket {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("One-Time TV Ticket (not saved)")
                                .font(.caption.bold())
                            Text(freshTicket)
                                .font(.system(.caption, design: .monospaced))
                        }
                    }
                    if let pairError {
                        Text(pairError)
                            .font(.caption)
                            .foregroundStyle(Color(srxHex: palette.errorHex))
                    }
                    ForEach(store.pairs) { pair in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(pair.surface).font(.headline)
                                Text(pair.revoked ? "Revoked" : (pair.approved ? "Active" : "Pending approval"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if !pair.revoked && !pair.approved && !store.client.tvKiosk {
                                Button("Approve") {
                                    Task { await store.approveDevice(deviceId: pair.id) }
                                }
                                .buttonStyle(.borderedProminent)
                            }
                            if !pair.revoked && !store.client.tvKiosk {
                                Button("Revoke", role: .destructive) {
                                    Task {
                                        try? await store.client.revokePair(deviceId: pair.id)
                                        await store.refresh()
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Pair")
            .onAppear {
                gatewayUrl = store.client.baseUrl
                token = store.client.token
            }
        }
    }
}

struct ChatScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var promptText = ""
    @State private var delivery: InboxDeliveryMode = .steer
    @State private var btwMode = false
    @State private var timelineSearch = ""
    @State private var sessionSearch = ""
    @State private var newAgentMode = "Build"
    @State private var threadProviderFilter = "all"
    @State private var importSnapshotJson = ""
    @State private var renameTitle = ""

    private let agentModes = ["Build", "Plan", "General", "Explore"]

    var body: some View {
        NavigationStack {
            List {
                if !store.pinnedIds.isEmpty {
                    Section("Pinned Sessions (Drag to Reorder)") {
                        ForEach(store.pinnedIds, id: \.self) { pinId in
                            HStack {
                                Text(pinId).font(.caption.monospaced()).lineLimit(1)
                                Spacer()
                                Button("Open") {
                                    Task { await store.openChatSession(sessionId: pinId) }
                                }
                            }
                        }
                        .onMove(perform: store.client.tvKiosk ? nil : { from, to in
                            Task { await store.reorderPins(fromOffsets: from, toOffset: to) }
                        })
                    }
                }

                Section("Sessions (\(store.chatSessions.count))") {
                    TextField("Filter sessions...", text: $sessionSearch)
                    if !store.client.tvKiosk {
                        HStack {
                            Picker("Mode", selection: $newAgentMode) {
                                ForEach(agentModes, id: \.self) { Text($0).tag($0) }
                            }
                            Button("New") {
                                Task { await store.createChatSession(agentMode: newAgentMode) }
                            }
                            .buttonStyle(.borderedProminent)
                            Button(store.showArchivedSessions ? "Hide Archived" : "Show Archived") {
                                Task { await store.toggleShowArchivedSessions() }
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    let q = sessionSearch.trimmingCharacters(in: .whitespaces)
                    let visibleSessions = q.isEmpty ? store.chatSessions : store.chatSessions.filter {
                        $0.sessionId.localizedCaseInsensitiveContains(q)
                            || $0.title.localizedCaseInsensitiveContains(q)
                            || $0.agentMode.localizedCaseInsensitiveContains(q)
                            || $0.repoId.localizedCaseInsensitiveContains(q)
                    }
                    ForEach(visibleSessions) { chat in
                        HStack {
                            Button {
                                Task { await store.openChatSession(sessionId: chat.sessionId) }
                            } label: {
                                VStack(alignment: .leading) {
                                    Text(chat.title.isEmpty ? chat.sessionId : chat.title).font(.caption.monospaced()).lineLimit(1)
                                    let archTag = chat.archived ? " · [archived]" : ""
                                    if let parent = chat.parentSessionId, !parent.isEmpty {
                                        Text("\(chat.agentMode) · \(chat.egressTier) · forked from \(parent.prefix(8))\(archTag)").font(.caption2).foregroundStyle(.secondary)
                                    } else {
                                        Text("\(chat.agentMode) · \(chat.egressTier)\(archTag)").font(.caption2).foregroundStyle(.secondary)
                                    }
                                }
                            }
                            Spacer()
                            if !store.client.tvKiosk {
                                if chat.archived {
                                    Button("Restore") {
                                        Task { await store.unarchiveChat(sessionId: chat.sessionId) }
                                    }
                                    .buttonStyle(.bordered)
                                } else {
                                    Button(store.pinnedIds.contains(chat.sessionId) ? "Unpin" : "Pin") {
                                        Task { await store.togglePin(sessionId: chat.sessionId) }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                }

                Section("T3 Code Thread Hub (\(store.threads.count))") {
                    if !store.client.tvKiosk {
                        HStack {
                            Button("+ New Thread") {
                                Task { await store.createThread(title: "Thread \(store.threads.count + 1)") }
                            }
                            .buttonStyle(.borderedProminent)
                            Button("Refresh") {
                                Task { await store.refreshThreads() }
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    Picker("Provider Filter", selection: $threadProviderFilter) {
                        ForEach(["all", "claude", "codex", "opencode", "local"], id: \.self) { p in
                            Text(p).tag(p)
                        }
                    }
                    .pickerStyle(.segmented)
                    let visibleThreads = store.threads.filter {
                        threadProviderFilter == "all" || $0.provider == threadProviderFilter
                    }
                    ForEach(visibleThreads) { thr in
                        Button {
                            store.activeThreadId = thr.id
                            Task { await store.refreshActiveThreadDetails() }
                        } label: {
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(thr.title).font(.caption.bold())
                                    Text("\(thr.provider)/\(thr.model) · \(thr.envMode) · t=\(thr.turnCount) q=\(thr.queuedCount)")
                                        .font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if store.activeThreadId == thr.id {
                                    Text("Active").font(.caption2.bold())
                                }
                            }
                        }
                    }
                    if !store.client.tvKiosk && store.activeThreadId != nil {
                        HStack {
                            Button("Swap") { Task { await store.cycleActiveThreadProvider() } }
                            Button(store.settings.defaultPromptDelivery == "queue" ? "Queue" : "Steer") {
                                Task { await store.sendThreadPrompt(prompt: promptText.isEmpty ? "Continue" : promptText) }
                            }
                            Button("Handoff") { Task { await store.handoffActiveThread() } }
                            Button("Ckpt") { Task { await store.saveActiveThreadCheckpoint() } }
                            Button("Archive") { Task { await store.archiveActiveThread() } }
                        }
                        .buttonStyle(.bordered)
                    }
                    if !store.client.tvKiosk, let wtId = store.threads.first(where: { $0.id == store.activeThreadId })?.worktreeId ?? store.worktrees.first?.id {
                        HStack {
                            Button("Commit") { Task { await store.commitWorktree(worktreeId: wtId, message: "feat: mobile commit") } }
                            Button("Push") { Task { await store.pushWorktree(worktreeId: wtId) } }
                            Button("PR Draft") { Task { await store.draftWorktreePr(worktreeId: wtId) } }
                        }
                        .buttonStyle(.bordered)
                    }
                    if !store.threadCheckpoints.isEmpty {
                        ForEach(store.threadCheckpoints.prefix(4)) { cp in
                            HStack {
                                Text("Checkpoint t\(cp.turnIndex) · \(cp.label) · \(cp.diffSummary)")
                                    .font(.caption2).foregroundStyle(.secondary)
                                Spacer()
                                if !store.client.tvKiosk {
                                    Button("Revert") {
                                        Task {
                                            await store.revertThreadCheckpoint(
                                                checkpointId: cp.id,
                                                expectedTreeOid: cp.treeOid
                                            )
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .font(.caption2)
                                }
                            }
                        }
                    }
                    if store.settings.showByoQuotaTelemetry, let u = store.usageSummary {
                        Text("BYO: \(u.activeModel) · \(u.promptTokens) in / \(u.completionTokens) out · breaker=\(u.circuitBreakerState)")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                    if !store.threadQueue.isEmpty {
                        ForEach(store.threadQueue.prefix(4)) { item in
                            Text("[\(item.mode)] \(item.prompt)")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    if let pr = store.lastPrDraft {
                        Text("PR Draft: \(pr.title) (\(pr.headBranch) -> \(pr.baseBranch))")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }

                if let activeId = store.selectedChatSessionId ?? store.chatSessions.first?.sessionId {
                    Section("Timeline & Controls") {
                        TextField("Find in timeline...", text: $timelineSearch)
                        if let detail = store.activeChatDetail {
                            let nodes = detail.nodes.filter {
                                timelineSearch.trimmingCharacters(in: .whitespaces).isEmpty
                                    || $0.content.localizedCaseInsensitiveContains(timelineSearch)
                            }
                            ForEach(nodes) { node in
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(node.tainted ? "\(node.role.uppercased()) [TAINTED]" : node.role.uppercased())
                                        .font(.caption2.bold())
                                        .foregroundStyle(node.tainted ? Color.orange : Color.secondary)
                                    Text(node.content).font(.caption)
                                }
                            }
                            if !store.client.tvKiosk {
                                ForEach(detail.inbox.filter { !$0.consumed }, id: \.inboxId) { pending in
                                    HStack {
                                        Text("Pending #\(pending.inboxId) [\(pending.mode)]")
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                        Spacer()
                                        Button("Cancel") {
                                            Task { await store.cancelInbox(sessionId: activeId, inboxId: pending.inboxId) }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                        }
                        if !store.client.tvKiosk {
                            Picker("Delivery", selection: $delivery) {
                                ForEach(InboxDeliveryMode.allCases) { mode in
                                    Text(mode.label).tag(mode)
                                }
                            }
                            .pickerStyle(.segmented)
                            Toggle("Read-Only /btw Sidecar", isOn: $btwMode)
                            if let btwAnswer = store.btwAnswer, !btwAnswer.isEmpty {
                                Text("/btw: \(btwAnswer)")
                                    .font(.caption)
                                    .padding(6)
                                    .foregroundStyle(Color(srxHex: palette.primaryHex))
                            }
                            if let voiceStatus = store.lastVoiceStatus, !voiceStatus.isEmpty {
                                Text("Voice: \(voiceStatus)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            TextField("Prompt, /slash, or @mention...", text: $promptText)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(antigravityMobileWorkflows, id: \.self) { wf in
                                        Button(wf) {
                                            if promptText.trimmingCharacters(in: .whitespaces).isEmpty {
                                                promptText = "\(wf) "
                                            } else if !promptText.hasPrefix(wf) {
                                                promptText = "\(wf) \(promptText)"
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .font(.caption.monospaced())
                                    }
                                }
                            }
                            if !store.client.tvKiosk {
                                HStack {
                                    Picker("Model", selection: $store.antigravitySettings.activeModel) {
                                        Text("local-default").tag("local-default")
                                        Text("gemini-4-neon").tag("gemini-4-neon")
                                        Text("gemini-4-carbon").tag("gemini-4-carbon")
                                    }
                                    Picker("Thinking", selection: $store.antigravitySettings.thinkingLevel) {
                                        Text("low").tag("low")
                                        Text("medium").tag("medium")
                                        Text("high").tag("high")
                                        Text("xhigh").tag("xhigh")
                                    }
                                }
                                .font(.caption)
                                if let q = store.pendingQuestion {
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(q.question).font(.caption.bold())
                                        ScrollView(.horizontal, showsIndicators: false) {
                                            HStack(spacing: 6) {
                                                ForEach(q.options, id: \.self) { opt in
                                                    Button(opt) {
                                                        promptText = q.multiSelect
                                                            ? (promptText.isEmpty ? opt : "\(promptText), \(opt)")
                                                            : opt
                                                    }
                                                    .buttonStyle(.bordered)
                                                    .font(.caption2)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            HStack {
                                Button("Send") {
                                    let text = promptText.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard !text.isEmpty else { return }
                                    promptText = ""
                                    Task { await store.sendChatPrompt(sessionId: activeId, prompt: text, btw: btwMode) }
                                }
                                .buttonStyle(.borderedProminent)
                                Button("Voice Check") {
                                    let text = promptText.trimmingCharacters(in: .whitespacesAndNewlines)
                                    Task { await store.sendVoiceCheck(sessionId: activeId, transcript: text.isEmpty ? "status check" : text) }
                                }
                            }
                            .buttonStyle(.bordered)
                            HStack {
                                Button("Stage") { Task { await store.revertChat(sessionId: activeId, phase: 0) } }
                                Button("Clear") { Task { await store.revertChat(sessionId: activeId, phase: 1) } }
                                Button("Commit") { Task { await store.revertChat(sessionId: activeId, phase: 2) } }
                                Button("Undo") { Task { await store.revertChat(sessionId: activeId, phase: 3) } }
                                Button("Redo") { Task { await store.revertChat(sessionId: activeId, phase: 4) } }
                                Button("Compact") { Task { await store.compactChat(sessionId: activeId) } }
                            }
                            .buttonStyle(.bordered)
                            HStack {
                                Button("Move") { Task { await store.moveChat(sessionId: activeId, targetRepoId: "repo-alt") } }
                                Button("Fork") { Task { await store.forkChat(sessionId: activeId) } }
                                Button("Interrupt") { Task { await store.interruptChat(sessionId: activeId) } }
                                Button("Export") { Task { await store.exportChat(sessionId: activeId) } }
                                Button("Archive", role: .destructive) { Task { await store.archiveChat(sessionId: activeId) } }
                            }
                            .buttonStyle(.bordered)
                            HStack {
                                TextField("Rename session...", text: $renameTitle)
                                    .font(.caption)
                                Button("Rename") {
                                    let next = renameTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard !next.isEmpty else { return }
                                    renameTitle = ""
                                    Task { await store.renameChat(sessionId: activeId, title: next) }
                                }
                                .buttonStyle(.bordered)
                            }
                            HStack {
                                TextField("Import Snapshot JSON", text: $importSnapshotJson)
                                    .font(.caption.monospaced())
                                Button("Import") {
                                    let raw = importSnapshotJson.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard !raw.isEmpty else { return }
                                    importSnapshotJson = ""
                                    Task { await store.importChat(snapshotJson: raw) }
                                }
                                .buttonStyle(.bordered)
                            }
                            if let summary = store.lastExportSummary, !summary.isEmpty {
                                Text(summary)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Chat")
        }
    }
}

struct SettingsScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var newMachineLabel = ""
    @State private var newMachineHost = ""
    @State private var newMachineTransport = "ssh"
    @State private var newHostLabel = ""
    @State private var newHostUrl = ""
    @State private var authProvider = "openai"
    @State private var authLabel = "default"
    @State private var authKeyringRef = ""

    private let efforts = ["low", "medium", "high", "max"]
    private let modes = ["Build", "Plan", "General", "Explore"]

    var body: some View {
        NavigationStack {
            Form {
                Section("Appearance (22 Schema v2 Themes)") {
                    Picker("Theme", selection: $store.themeId) {
                        ForEach(SrxThemeId.allCases) { Text($0.slug).tag($0) }
                    }
                    Toggle("CVD-Safe Signal Colors", isOn: $store.cvdSafe)
                    Picker("Diff Style", selection: $store.settings.diffStyle) {
                        Text("Unified").tag("unified")
                        Text("Split").tag("split")
                    }
                    if !store.client.tvKiosk {
                        let intent = store.activeMorphIntent
                        Picker(
                            "Morph Level",
                            selection: Binding(
                                get: { store.morphMode },
                                set: { store.setMorphMode($0) }
                            )
                        ) {
                            ForEach(SrxMorphSliderMode.allSteps) { step in
                                Text(step.label).tag(step)
                            }
                        }
                        Text("Active: \(intent.profile.displayName) · \(intent.targetRefreshHz) Hz · Glass \(intent.glassBlurEnabled ? "On" : "Off") · Zone-0 Opaque")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Models & Compaction (\(store.providerCatalog.count) Providers)") {
                    TextField("Default Model", text: $store.settings.defaultModel)
                    Picker("Default Agent Mode", selection: $store.settings.defaultAgentMode) {
                        ForEach(modes, id: \.self) { Text($0).tag($0) }
                    }
                    Picker("Reasoning Effort", selection: $store.settings.reasoningEffort) {
                        ForEach(efforts, id: \.self) { Text($0).tag($0) }
                    }
                    Stepper(
                        "Compaction Buffer: \(store.settings.compactionBufferPct)%",
                        value: $store.settings.compactionBufferPct,
                        in: 5...50,
                        step: 5
                    )
                    Button("Refresh 42-Provider Catalog") {
                        Task { await store.refreshModelsCatalog() }
                    }
                    Button("Refresh Runtime Settings") {
                        Task { await store.refreshRuntimeSettings() }
                    }
                    Button("Refresh Keyring Auth Refs") {
                        Task { await store.refreshAuthProviders() }
                    }
                    if !store.authAccounts.isEmpty {
                        ForEach(store.authAccounts) { acct in
                            HStack {
                                Text("\(acct.provider)/\(acct.handleLabel) (\(acct.authKind)) [\(acct.status)]")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                                Spacer()
                                if !store.client.tvKiosk {
                                    Button("Switch") {
                                        Task { await store.switchAuthProvider(provider: acct.provider, label: acct.handleLabel) }
                                    }
                                    .buttonStyle(.bordered)
                                    Button("Logout", role: .destructive) {
                                        Task { await store.logoutAuthProvider(provider: acct.provider, label: acct.handleLabel) }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                    if !store.client.tvKiosk {
                        TextField("Provider (e.g. openai)", text: $authProvider)
                        TextField("Account label", text: $authLabel)
                        TextField("keychain://provider/label", text: $authKeyringRef)
                        Button("Save Keychain Ref") {
                            let p = authProvider.trimmingCharacters(in: .whitespaces)
                            let l = authLabel.trimmingCharacters(in: .whitespaces)
                            let r = authKeyringRef.trimmingCharacters(in: .whitespaces)
                            guard !p.isEmpty, !l.isEmpty, !r.isEmpty else { return }
                            authKeyringRef = ""
                            Task { await store.registerAuthProvider(provider: p, label: l, keyringRef: r) }
                        }
                    }
                    if let rt = store.runtimeSettings {
                        Text("\(rt.categoryCount) categories · \(rt.slashCommandCount) slash cmds · \(rt.compactionBufferPct)% buffer · \(rt.secretStorage) · ct_log_leaks=\(rt.ctLogLeaks)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Remote Machines (\(store.machines.count))") {
                    ForEach(store.machines) { machine in
                        HStack {
                            VStack(alignment: .leading) {
                                Text("\(machine.label) (\(machine.transport))").font(.headline)
                                Text(machine.host).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if !store.client.tvKiosk {
                                Button("Remove", role: .destructive) {
                                    Task {
                                        await store.manageMachine(
                                            action: "remove",
                                            label: machine.label,
                                            transport: machine.transport,
                                            host: machine.host
                                        )
                                    }
                                }
                            }
                        }
                    }
                    if !store.client.tvKiosk {
                        TextField("Machine label", text: $newMachineLabel)
                        TextField("Host", text: $newMachineHost)
                        Picker("Transport", selection: $newMachineTransport) {
                            Text("ssh").tag("ssh")
                            Text("wsl").tag("wsl")
                            Text("iroh").tag("iroh")
                        }
                        Button("Add Machine") {
                            let lbl = newMachineLabel.trimmingCharacters(in: .whitespaces)
                            let hst = newMachineHost.trimmingCharacters(in: .whitespaces)
                            guard !lbl.isEmpty, !hst.isEmpty else { return }
                            newMachineLabel = ""
                            newMachineHost = ""
                            Task {
                                await store.manageMachine(
                                    action: "add",
                                    label: lbl,
                                    transport: newMachineTransport,
                                    host: hst
                                )
                            }
                        }
                    }
                }

                Section("Multi-Host Profiles") {
                    Text("Active: \(store.client.baseUrl)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    ForEach(store.hostProfiles) { profile in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(profile.label)
                                Text(profile.baseUrl)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Use") {
                                Task { await store.switchHostProfile(profile) }
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    if !store.client.tvKiosk {
                        TextField("Profile label", text: $newHostLabel)
                        TextField("Gateway URL", text: $newHostUrl)
                        Button("Add Host Profile") {
                            let lbl = newHostLabel.trimmingCharacters(in: .whitespaces)
                            let url = newHostUrl.trimmingCharacters(in: .whitespaces)
                            guard !lbl.isEmpty, !url.isEmpty else { return }
                            newHostLabel = ""
                            newHostUrl = ""
                            let profile = HostProfile(label: lbl, baseUrl: url)
                            store.hostProfiles.append(profile)
                        }
                    }
                }

                Section("T3 Code Control Plane (127.0.0.1:\(store.settings.controlPlanePort + store.settings.controlPlanePortOffset))") {
                    Picker("Default Provider", selection: $store.settings.defaultThreadProvider) {
                        ForEach(["claude", "codex", "opencode", "cursor", "grok", "antigravity", "local"], id: \.self) {
                            Text($0).tag($0)
                        }
                    }
                    Picker("Default Environment", selection: $store.settings.defaultThreadEnvMode) {
                        Text("worktree").tag("worktree")
                        Text("local").tag("local")
                    }
                    Picker("Prompt Delivery", selection: $store.settings.defaultPromptDelivery) {
                        Text("steer").tag("steer")
                        Text("queue").tag("queue")
                    }
                    Toggle("Auto Checkpoint Per Turn", isOn: $store.settings.autoCheckpointPerTurn)
                    TextField("Default PR Base Branch", text: $store.settings.defaultPrBaseBranch)
                    Picker("Control-Plane Port", selection: $store.settings.controlPlanePort) {
                        Text("3773").tag(3773)
                        Text("3873").tag(3873)
                        Text("4773").tag(4773)
                    }
                    Picker("Port Offset", selection: $store.settings.controlPlanePortOffset) {
                        Text("+0").tag(0)
                        Text("+10").tag(10)
                        Text("+100").tag(100)
                    }
                    Toggle("Require Approval For New Devices", isOn: $store.settings.requireApprovalForNewDevices)
                    Toggle("Block Untrusted t3.json Hooks", isOn: $store.settings.t3UntrustedHooksBlocked)
                    Toggle("Show BYO Quota Telemetry", isOn: $store.settings.showByoQuotaTelemetry)
                    Text("Pending device approvals: \(store.pendingDeviceApprovalCount)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if !store.client.tvKiosk {
                        ForEach(store.pairs.filter { !$0.revoked && !$0.approved }) { dev in
                            HStack {
                                Text("\(dev.surface) · \(dev.id)")
                                    .font(.caption2.monospaced())
                                Spacer()
                                Button("Approve") {
                                    Task { await store.approveDevice(deviceId: dev.id) }
                                }
                                .buttonStyle(.bordered)
                                .font(.caption2)
                            }
                        }
                        Button("Save T3 Settings") {
                            Task { await store.saveT3Settings() }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                Section("Security, Push & Voice") {
                    Toggle("Tier-3 Biometric P-256 Step-Up", isOn: $store.settings.requireBiometricTier3)
                    Toggle("E2EE Push Notifications", isOn: $store.settings.pushAlertsEnabled)
                    Toggle("Voice Safety Gate", isOn: $store.settings.voiceSafetyGate)
                    Text("Secrets: OS Keychain only · Zero CT-log leaks · Frozen 8-symbol C-ABI")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Section("Antigravity ADE Settings") {
                    Picker("Preset", selection: $store.antigravitySettings.preset) {
                        Text("strict").tag("strict")
                        Text("request_review").tag("request_review")
                        Text("proceed_in_sandbox").tag("proceed_in_sandbox")
                        Text("auto").tag("auto")
                    }
                    Picker("Thinking Level", selection: $store.antigravitySettings.thinkingLevel) {
                        Text("low").tag("low")
                        Text("medium").tag("medium")
                        Text("high").tag("high")
                        Text("xhigh").tag("xhigh")
                    }
                    Picker("Non-Workspace Files", selection: $store.antigravitySettings.nonWorkspaceFileAccess) {
                        Text("deny").tag("deny")
                        Text("ask").tag("ask")
                        Text("allow").tag("allow")
                    }
                    Picker("Internet Access", selection: $store.antigravitySettings.internetAccess) {
                        Text("deny").tag("deny")
                        Text("ask").tag("ask")
                        Text("allow").tag("allow")
                    }
                    TextField("Active Model", text: $store.antigravitySettings.activeModel)
                    Toggle("Terminal Sandbox", isOn: $store.antigravitySettings.sandboxEnabled)
                    Toggle("Project-Scoped (tighten-only)", isOn: $store.antigravityProjectScoped)
                    Toggle("Notifications", isOn: $store.antigravitySettings.notificationsEnabled)
                    Toggle("Keep Awake", isOn: $store.antigravitySettings.keepAwake)
                    Picker("Default Agent Mode", selection: $store.antigravitySettings.defaultAgentMode) {
                        Text("Build").tag("Build")
                        Text("Plan").tag("Plan")
                        Text("General").tag("General")
                        Text("Explore").tag("Explore")
                    }
                    Stepper("Compaction Buffer: \(store.antigravitySettings.compactionBufferPct)%", value: $store.antigravitySettings.compactionBufferPct, in: 5...50)
                    TextField("Theme Slug", text: $store.antigravitySettings.themeSlug)
                    Picker("Diff Mode", selection: $store.antigravitySettings.diffMode) {
                        Text("unified").tag("unified")
                        Text("split").tag("split")
                    }
                    Picker("Keymap Mode", selection: $store.antigravitySettings.keymapMode) {
                        Text("cua").tag("cua")
                        Text("vim").tag("vim")
                        Text("helix").tag("helix")
                        Text("sublime").tag("sublime")
                        Text("vscode").tag("vscode")
                    }
                    Toggle("Show Thinking Blocks", isOn: $store.antigravitySettings.showThinking)
                    Toggle("Two-Phase Revert", isOn: $store.antigravitySettings.twoPhaseRevert)
                    Toggle("Voice Safety Gate (Persisted)", isOn: $store.antigravitySettings.voiceSafetyGate)
                    if !store.client.tvKiosk {
                        Button("Save Antigravity Settings") {
                            Task { await store.saveAntigravitySettings() }
                        }
                    }
                }

                Section("Shortcuts & Diagnostics") {
                    Text("Slash Commands: /new /compact /undo /redo /stage-revert /clear-revert /commit-revert /btw /models /agent /themes /sessions /find /fork /move /delete /import /export /cancel-inbox /interrupt /pins /review /diff-comments /machines /pair /auth /stats /voice /settings")
                        .font(.caption2.monospaced())
                    Text("Diagnostics: privacy-safe local replay · automated tests enabled")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Settings")
        }
    }
}

struct AdeScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    @State private var section = 0
    @State private var navUrl = "https://example.com"
    @State private var learnSlug = "team-note"
    @State private var learnBody = "Keep checks green."
    @State private var subagentMsg = ""
    @State private var scheduleCron = "0 * * * *"
    @State private var schedulePrompt = "Run checks"

    var body: some View {
        NavigationStack {
            List {
                Picker("Section", selection: $section) {
                    Text("Subagents").tag(0)
                    Text("Schedules").tag(1)
                    Text("Custom").tag(2)
                    Text("Browser").tag(3)
                    Text("Usage").tag(4)
                }
                .pickerStyle(.segmented)

                if section == 0 {
                    Section("Subagents (\(store.subagents.count)/16)") {
                        if !store.client.tvKiosk {
                            TextField("Message for subagent", text: $subagentMsg)
                        }
                        ForEach(store.subagents) { sa in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(sa.role).font(.subheadline.bold())
                                    Text("\(sa.typeName) · \(sa.state)").font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if !store.client.tvKiosk {
                                    Button("Send") {
                                        let body = subagentMsg.trimmingCharacters(in: .whitespacesAndNewlines)
                                        guard !body.isEmpty else { return }
                                        subagentMsg = ""
                                        Task {
                                            try? await store.client.messageSubagent(conversationId: sa.conversationId, message: body)
                                            await store.refreshAde()
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    Button("Kill", role: .destructive) {
                                        Task {
                                            try? await store.client.killSubagent(conversationId: sa.conversationId)
                                            await store.refreshAde()
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                        if !store.client.tvKiosk {
                            Button("Spawn Research Subagent") {
                                Task {
                                    _ = try? await store.client.spawnSubagent(
                                        typeName: "research",
                                        role: "Code Researcher",
                                        prompt: "Inspect workspace context"
                                    )
                                    await store.refreshAde()
                                }
                            }
                        }
                    }
                } else if section == 1 {
                    Section("Scheduled Tasks (\(store.schedules.count))") {
                        if !store.client.tvKiosk {
                            TextField("Cron expression", text: $scheduleCron)
                            TextField("Task prompt", text: $schedulePrompt)
                            Button("Create Schedule") {
                                Task {
                                    _ = try? await store.client.createSchedule(cronExpr: scheduleCron, promptText: schedulePrompt)
                                    await store.refreshAde()
                                }
                            }
                        }
                        ForEach(store.schedules) { sc in
                            VStack(alignment: .leading, spacing: 4) {
                                Text("\(sc.cronExpr) · enabled=\(sc.enabled)").font(.caption.monospaced())
                                Text(sc.promptText).font(.subheadline)
                                if !store.client.tvKiosk {
                                    HStack(spacing: 8) {
                                        Button(sc.enabled ? "Pause" : "Resume") {
                                            Task {
                                                _ = try? await store.client.toggleSchedule(automationId: sc.automationId, enabled: !sc.enabled)
                                                await store.refreshAde()
                                            }
                                        }
                                        Button("Run Now") {
                                            Task {
                                                _ = try? await store.client.runScheduleNow(automationId: sc.automationId)
                                                await store.refreshAde()
                                            }
                                        }
                                        Button("Delete", role: .destructive) {
                                            Task {
                                                try? await store.client.deleteSchedule(automationId: sc.automationId)
                                                await store.refreshAde()
                                            }
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                } else if section == 2 {
                    Section("Customizations") {
                        Text("Rules: \(store.customizations.rules.count) · Skills: \(store.customizations.skills.count) · Plugins: \(store.customizations.plugins.count)")
                        Text("Hooks: \(store.customizations.hooks.count) · Sidecars: \(store.customizations.sidecars.count) · MCP: \(store.customizations.mcpServers.count)")
                    }
                    Section(store.pluginsSafeMode ? "Plugins (\(store.plugins.count)) · SAFE MODE" : "Plugins (\(store.plugins.count))") {
                        if store.plugins.isEmpty {
                            Text("No plugins installed.").font(.caption)
                        } else {
                            ForEach(store.plugins) { plugin in
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(plugin.pluginId).font(.subheadline.monospaced())
                                    Text("\(plugin.state) · \(plugin.licenseSpdx) · CRL: \(plugin.crlState)")
                                        .font(.caption)
                                    if !store.client.tvKiosk {
                                        HStack(spacing: 8) {
                                            if plugin.state == "Active" {
                                                Button("Disable") {
                                                    Task { await store.disablePlugin(id: plugin.pluginId) }
                                                }
                                                Button("Revoke") {
                                                    Task { await store.revokePlugin(id: plugin.pluginId) }
                                                }
                                                Button("Remove") {
                                                    Task { await store.removePlugin(id: plugin.pluginId) }
                                                }
                                            } else if plugin.state == "Revoked" || plugin.state == "Quarantined" {
                                                Button("Remove") {
                                                    Task { await store.removePlugin(id: plugin.pluginId) }
                                                }
                                            } else if plugin.state == "Dormant" || plugin.state == "PendingApproval" {
                                                if !store.pluginsSafeMode {
                                                    Button("Approve") {
                                                        Task { await store.approvePlugin(plugin) }
                                                    }
                                                    Button("Enable") {
                                                        Task { await store.enablePlugin(id: plugin.pluginId) }
                                                    }
                                                }
                                                Button("Revoke") {
                                                    Task { await store.revokePlugin(id: plugin.pluginId) }
                                                }
                                                Button("Remove") {
                                                    Task { await store.removePlugin(id: plugin.pluginId) }
                                                }
                                            } else {
                                                if !store.pluginsSafeMode {
                                                    Button("Enable") {
                                                        Task { await store.enablePlugin(id: plugin.pluginId) }
                                                    }
                                                }
                                                Button("Revoke") {
                                                    Task { await store.revokePlugin(id: plugin.pluginId) }
                                                }
                                                Button("Remove") {
                                                    Task { await store.removePlugin(id: plugin.pluginId) }
                                                }
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                    } else {
                                        Text("TV kiosk mode is read-only").font(.caption2)
                                    }
                                }
                            }
                        }
                        if !store.pluginSlots.isEmpty {
                            ForEach(store.pluginSlots) { slot in
                                Text("\(slot.pluginId): \(slot.title)").font(.caption.monospaced())
                            }
                        }
                    }
                    if !store.client.tvKiosk {
                        Section("/learn Draft") {
                            TextField("Slug", text: $learnSlug)
                            TextField("Body", text: $learnBody)
                            Button("Draft Rule") {
                                Task {
                                    store.lastLearnDraft = try? await store.client.draftLearn(kind: "rule", slug: learnSlug, body: learnBody)
                                }
                            }
                            if let draft = store.lastLearnDraft {
                                Text("SHA-256: \(String(draft.contentSha256Hex.prefix(16)))…")
                                    .font(.caption.monospaced())
                                Button("Confirm & Apply") {
                                    Task {
                                        try? await store.client.applyLearn(
                                            kind: draft.kind,
                                            slug: draft.slug,
                                            markdown: draft.markdown,
                                            confirmedSha256Hex: draft.contentSha256Hex
                                        )
                                        await store.refreshAde()
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                    }
                } else if section == 3 {
                    Section("Isolated Browser Worker") {
                        TextField("URL", text: $navUrl)
                        if !store.client.tvKiosk {
                            Button("Open Profile") {
                                Task { try? await store.client.browserOpen() }
                            }
                            Button("Navigate (Vault-Blocked)") {
                                Task { try? await store.client.browserNavigate(url: navUrl) }
                            }
                            Button("Snapshot @eN") {
                                Task { store.browserSnapshot = try? await store.client.browserSnapshot() }
                            }
                            Button("Logs") {
                                Task { _ = try? await store.client.browserLogs() }
                            }
                        }
                        if let snap = store.browserSnapshot {
                            ForEach(snap.elements) { el in
                                HStack {
                                    Text("\(el.handle) [\(el.role)] \(el.accessibleName)")
                                        .font(.caption.monospaced())
                                    Spacer()
                                    if !store.client.tvKiosk {
                                        Button("Add to Chat") {
                                            Task { try? await store.client.browserAddToChat(handle: el.handle) }
                                        }
                                        .buttonStyle(.bordered)
                                        .font(.caption2)
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Section("Models & Usage") {
                        if let u = store.usageSummary {
                            Text("Model: \(u.activeModel)")
                            Text("Tokens: \(u.promptTokens) / \(u.completionTokens)")
                            Text("Sessions: \(u.activeSessions) · Schedules: \(u.activeSchedules)")
                            Text("Breaker: \(u.circuitBreakerState)")
                        } else {
                            Text("Refresh to load live usage summary.")
                        }
                    }
                }

                Section("Zed Delta Provenance & Worktrees") {
                    if let snap = store.deltaSnapshot {
                        Text("Active worktree: \(snap.activeWorktreeId) · Ops: \(snap.ops.count) · Comments: \(snap.comments.count)")
                            .font(.caption.monospaced())
                        ForEach(snap.worktrees) { wt in
                            HStack {
                                Text("\(wt.id) (\(wt.name), head=\(wt.headOpId))")
                                    .font(.caption.monospaced())
                                Spacer()
                                if !store.client.tvKiosk && wt.id != snap.activeWorktreeId {
                                    Button("Switch") {
                                        Task { await store.switchDeltaWorktree(worktreeId: wt.id) }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                        ForEach(snap.comments.prefix(5)) { c in
                            HStack {
                                Text("\(c.filePath):\(c.line1Based) \(c.body)")
                                    .font(.caption)
                                Spacer()
                                if !store.client.tvKiosk && !c.resolved {
                                    Button("Resolve") {
                                        Task { await store.resolveDeltaComment(id: c.id, resolved: true) }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    } else {
                        Text("Refresh to load live Zed Delta provenance.")
                            .font(.caption)
                    }
                    if !store.client.tvKiosk {
                        Button("Refresh Delta") {
                            Task { await store.refreshDelta() }
                        }
                    } else {
                        Text("TV kiosk mode is read-only").font(.caption2)
                    }
                }

                Section("12 Workflows") {
                    Text(antigravityMobileWorkflows.joined(separator: " "))
                        .font(.caption2.monospaced())
                }
            }
            .navigationTitle("Antigravity ADE")
            .task { await store.refreshAde() }
            .refreshable { await store.refreshAde() }
        }
    }
}
