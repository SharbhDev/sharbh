import AVFoundation
import AVKit
import ImageIO
import PDFKit
import SrxMobileKit
import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

struct SrxMorphSurfaceModifier: ViewModifier {
    let intent: SrxMorphEffectIntent
    let palette: SrxThemeColors

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: intent.cardCornerRadius)
        let strokeOpacity: Double = intent.specularGlowEnabled ? 0.62 : (intent.glassBlurEnabled ? 0.36 : 0.18)
        let strokeWidth: CGFloat = intent.specularGlowEnabled ? 1.75 : (intent.glassBlurEnabled ? 1.25 : 1.0)
        content
            .background(Color(srxHex: palette.surfaceHex))
            .clipShape(shape)
            .overlay(
                shape.stroke(
                    Color(srxHex: palette.primaryHex).opacity(strokeOpacity),
                    style: StrokeStyle(
                        lineWidth: strokeWidth,
                        dash: intent.profile == .f0 ? [4, 3] : []
                    )
                )
            )
            .shadow(
                color: intent.cardShadowRadius > 0
                    ? Color(srxHex: palette.primaryHex).opacity(intent.specularGlowEnabled ? 0.32 : (intent.glassBlurEnabled ? 0.2 : 0.14))
                    : .clear,
                radius: intent.cardShadowRadius,
                y: intent.cardShadowRadius > 0 ? 4 : 0
            )
    }
}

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
                                            await store.updateWorktreeCard(id: wt.id, cardState: next)
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    Button("Remove", role: .destructive) {
                                        Task {
                                            await store.removeWorktree(id: wt.id, force: false)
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
                                        await store.updateOrcaRun(runId: run.id, status: "stopped")
                                    }
                                }
                                .buttonStyle(.bordered)
                                Button("Complete") {
                                    Task {
                                        await store.updateOrcaRun(runId: run.id, status: "completed")
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                            } else if !store.client.tvKiosk && run.status == "stopped" {
                                Button("Resume") {
                                    Task {
                                        await store.updateOrcaRun(runId: run.id, status: "active")
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                Button("Complete") {
                                    Task {
                                        await store.updateOrcaRun(runId: run.id, status: "completed")
                                    }
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                    if !store.client.tvKiosk {
                        HStack {
                            TextField("New run name", text: $newRunName)
                            Button("Create") {
                                let name = newRunName.trimmingCharacters(in: .whitespacesAndNewlines)
                                guard !name.isEmpty else { return }
                                Task {
                                    await store.createOrcaRun(name: name)
                                    newRunName = ""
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
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        NavigationStack {
            VStack(spacing: 12) {
                HStack(spacing: 8) {
                    Text(
                        TerminalExtraKeys.hostConnectionLabel(
                            baseUrl: store.client.baseUrl,
                            connected: activeSocket != nil,
                            rttMs: nil
                        )
                    )
                    .font(.caption.monospaced())
                    .foregroundStyle(activeSocket != nil ? .secondary : Color(srxHex: palette.errorHex))
                    Spacer()
                    if activeSocket == nil {
                        Button("Retry") {
                            Task { await store.refresh() }
                        }
                        .buttonStyle(.bordered)
                        .frame(minHeight: minTarget)
                    }
                }
                .padding(.horizontal)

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
                                do {
                                    let spawned = try await store.client.spawnSession()
                                    selectedId = spawned.sessionId
                                    await store.refresh()
                                } catch {
                                    store.statusBanner = "Spawn failed: \(error.localizedDescription)"
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Kill", role: .destructive) {
                            guard let id = selectedId else { return }
                            Task {
                                do {
                                    try await store.client.killSession(sessionId: id)
                                } catch {
                                    store.statusBanner = "Kill failed: \(error.localizedDescription)"
                                }
                                store.registerTerminalSocket(nil)
                                streamTask?.cancel()
                                streamTask = nil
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
                .modifier(SrxMorphSurfaceModifier(intent: store.activeMorphIntent, palette: palette))
                .padding(.horizontal)

                if !store.client.tvKiosk {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(TerminalExtraKeys.all) { item in
                                Button(item.label) {
                                    Task {
                                        do {
                                            if let socket = activeSocket {
                                                try await socket.sendInput(item.sequence)
                                            } else if let id = selectedId {
                                                try await store.client.writeSession(sessionId: id, dataUtf8: item.sequence)
                                            }
                                        } catch {
                                            store.statusBanner = "Terminal key failed: \(error.localizedDescription)"
                                        }
                                    }
                                }
                                .buttonStyle(.bordered)
                                .font(.caption.monospaced())
                                .frame(minWidth: minTarget, minHeight: minTarget)
                            }
                        }
                        .padding(.horizontal)
                    }

                    HStack {
                        TextField("Send command", text: $commandInput)
                            .textFieldStyle(.roundedBorder)
                        Button("Send") {
                            let line = commandInput + "\n"
                            commandInput = ""
                            Task {
                                do {
                                    if let socket = activeSocket {
                                        try await socket.sendInput(line)
                                    } else if let id = selectedId {
                                        try await store.client.writeSession(sessionId: id, dataUtf8: line)
                                    }
                                } catch {
                                    store.statusBanner = "Terminal send failed: \(error.localizedDescription)"
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .padding([.horizontal, .bottom])
                }
            }
            .navigationTitle("Terminal")
            .onChange(of: store.terminalPausedForBackground) { _, paused in
                if paused {
                    streamTask?.cancel()
                    streamTask = nil
                    store.pauseActiveTerminalSocket()
                    activeSocket = nil
                }
            }
            .onChange(of: selectedId) { _, next in
                streamTask?.cancel()
                streamTask = nil
                store.registerTerminalSocket(nil)
                activeSocket = nil
                outputBuffer = ""
                guard let id = next else { return }
                do {
                    let socket = try store.client.connectTerminalWs(sessionId: id)
                    activeSocket = socket
                    store.registerTerminalSocket(socket)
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
                            guard !Task.isCancelled, activeSocket === socket else { return }
                            store.statusBanner = "Terminal stream ended: \(error.localizedDescription)"
                        }
                    }
                } catch {
                    store.statusBanner = "Terminal WS failed: \(error.localizedDescription)"
                }
            }
            .onDisappear {
                streamTask?.cancel()
                streamTask = nil
                store.registerTerminalSocket(nil)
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
                .modifier(SrxMorphSurfaceModifier(intent: store.activeMorphIntent, palette: palette))
                .padding(.horizontal)

                if truncated {
                    Text("Diff truncated to bounded ceiling.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if !store.client.tvKiosk, let wtId = store.selectedDiffWorktreeId, !diffText.isEmpty {
                    let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
                    HStack(spacing: 8) {
                        Button("Check Patch") {
                            Task {
                                do {
                                    let res = try await store.client.applyWorktreePatch(worktreeId: wtId, patch: diffText, checkOnly: true)
                                    store.statusBanner = res.ok ? "Patch check passed." : "Patch check failed."
                                } catch {
                                    store.statusBanner = "Patch check failed: \(error.localizedDescription)"
                                }
                            }
                        }
                        .buttonStyle(.bordered)
                        .frame(minHeight: minTarget)
                        Button("Apply Patch") {
                            Task {
                                do {
                                    let res = try await store.client.applyWorktreePatch(worktreeId: wtId, patch: diffText, checkOnly: false)
                                    store.statusBanner = res.applied ? "Patch applied." : "Patch not applied."
                                } catch {
                                    store.statusBanner = "Apply patch failed: \(error.localizedDescription)"
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .frame(minHeight: minTarget)
                    }
                    .padding(.horizontal)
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
    @State private var orcaRunId = ""
    @State private var orcaTaskId = ""
    @State private var orcaTaskTitle = ""
    @State private var orcaGateQuestion = ""
    @State private var orcaAgent = "claude"
    @State private var orcaTargetServer = ""
    @State private var orcaInjectPrompt = ""
    @State private var orcaRecipient = "@all"
    @State private var orcaMessage = ""
    @State private var orcaCowSlug = ""
    @State private var orcaDispatchId = ""
    @State private var orcaOutcome = "completed"
    @State private var orcaSummary = ""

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
                                Text(approval.bindingSummary)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                if approval.isNonReversible {
                                    Text("NON-REVERSIBLE")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(Color(srxHex: palette.errorHex))
                                }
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
                Section("Orca Tasks (\(store.orcaTasks.count))") {
                    if store.orcaTasks.isEmpty {
                        Text("No orchestration tasks.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.orcaTasks) { task in
                            VStack(alignment: .leading, spacing: 6) {
                                Text(task.title).font(.headline)
                                Text(verbatim: "ID: \(task.id) · Status: \(task.status)\(task.note.map { " · \($0)" } ?? "")")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if !store.client.tvKiosk && task.status != "completed" {
                                    HStack {
                                        if task.status == "ready" || task.status == "blocked" || task.status == "failed" {
                                            Button("Run") {
                                                Task {
                                                    await store.startOrcaWorker(
                                                        runId: task.runId,
                                                        taskId: task.id,
                                                        agent: "claude"
                                                    )
                                                }
                                            }
                                            .buttonStyle(.borderedProminent)
                                        }
                                        Button("Done") {
                                            Task {
                                                await store.updateOrcaTask(taskId: task.id, status: "completed")
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        if task.status != "blocked" {
                                            Button("Block") {
                                                Task {
                                                    await store.updateOrcaTask(taskId: task.id, status: "blocked")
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
                Section("Orca Workers (\(store.orcaDispatches.count))") {
                    if store.orcaDispatches.isEmpty {
                        Text("No worker dispatches.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.orcaDispatches) { disp in
                            VStack(alignment: .leading, spacing: 6) {
                                Text(verbatim: "\(disp.agent) · \(disp.dispatchId)").font(.headline)
                                Text(verbatim: "Task: \(disp.taskId) · Status: \(disp.status)\(disp.summary.map { " · \($0)" } ?? "")")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if !store.client.tvKiosk && disp.status == "dispatched" {
                                    HStack {
                                        Button("Complete") {
                                            Task {
                                                await store.finishOrcaWorker(
                                                    taskId: disp.taskId,
                                                    dispatchId: disp.dispatchId,
                                                    outcome: "completed",
                                                    summary: "settled"
                                                )
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        Button("Fail") {
                                            Task {
                                                await store.finishOrcaWorker(
                                                    taskId: disp.taskId,
                                                    dispatchId: disp.dispatchId,
                                                    outcome: "failed",
                                                    summary: "failed"
                                                )
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                        }
                    }
                }
                Section("Orca Mailbox Reader") {
                    TextField("Run ID (optional; defaults to first run)", text: $orcaRunId)
                    TextField("Recipient (@all, @idle, @worktree:id)", text: $orcaRecipient)
                    Button("Check Inbox (Read-Only)") {
                        let targetRun = orcaRunId.trimmingCharacters(in: .whitespacesAndNewlines)
                        let effectiveRun = targetRun.isEmpty ? (store.runs.first?.id ?? "") : targetRun
                        Task {
                            await store.checkOrcaInbox(
                                runId: effectiveRun,
                                recipient: orcaRecipient,
                                markRead: false
                            )
                        }
                    }
                    .buttonStyle(.bordered)
                    if !store.inboxPreview.isEmpty {
                        Text(store.inboxPreview)
                            .font(.system(.caption, design: .monospaced))
                    }
                }
                if !store.client.tvKiosk {
                    Section("Orca Orchestration") {
                        HStack {
                            TextField("CoW worktree slug", text: $orcaCowSlug)
                            Button("Create CoW Worktree") {
                                Task {
                                    await store.createWorktreeCow(slug: orcaCowSlug)
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                        TextField("Run ID", text: $orcaRunId)
                        HStack {
                            TextField("Task title", text: $orcaTaskTitle)
                            Button("Create Task") {
                                Task {
                                    await store.createOrcaTask(runId: orcaRunId, title: orcaTaskTitle)
                                    orcaTaskTitle = ""
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                        HStack {
                            TextField("Decision gate question", text: $orcaGateQuestion)
                            Button("Create Gate") {
                                Task {
                                    await store.createOrcaGate(runId: orcaRunId, question: orcaGateQuestion)
                                    orcaGateQuestion = ""
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                        TextField("Task ID", text: $orcaTaskId)
                        TextField("Agent (claude)", text: $orcaAgent)
                        TextField("Target Server (--on, optional)", text: $orcaTargetServer)
                        TextField("Inject Prompt (--inject, optional)", text: $orcaInjectPrompt)
                        Button("Start Worker") {
                            let srv = orcaTargetServer.trimmingCharacters(in: .whitespacesAndNewlines)
                            let prompt = orcaInjectPrompt.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task {
                                await store.startOrcaWorker(
                                    runId: orcaRunId,
                                    taskId: orcaTaskId,
                                    agent: orcaAgent,
                                    targetServer: srv.isEmpty ? nil : srv,
                                    injectPrompt: prompt.isEmpty ? nil : prompt
                                )
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        TextField("Dispatch ID", text: $orcaDispatchId)
                        Picker("Outcome", selection: $orcaOutcome) {
                            Text("completed").tag("completed")
                            Text("failed").tag("failed")
                            Text("blocked").tag("blocked")
                        }
                        TextField("Settlement summary (optional)", text: $orcaSummary)
                        Button("Settle Worker") {
                            Task {
                                await store.finishOrcaWorker(
                                    taskId: orcaTaskId,
                                    dispatchId: orcaDispatchId,
                                    outcome: orcaOutcome,
                                    summary: orcaSummary
                                )
                            }
                        }
                        .buttonStyle(.bordered)
                        TextField("Recipient (@all, @idle, @worktree:id)", text: $orcaRecipient)
                        TextField("Mailbox message", text: $orcaMessage)
                        HStack {
                            Button("Send") {
                                Task {
                                    await store.sendOrcaInbox(runId: orcaRunId, recipient: orcaRecipient, body: orcaMessage)
                                }
                            }
                            .buttonStyle(.bordered)
                            Button("Check") {
                                Task {
                                    await store.checkOrcaInbox(runId: orcaRunId, recipient: orcaRecipient)
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                        if let notice = store.orcaNotice {
                            Text(notice)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if !store.inboxPreview.isEmpty {
                            Text(store.inboxPreview)
                                .font(.system(.caption, design: .monospaced))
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
    @State private var showThemePicker = false

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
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

                Section("Appearance (64 Built-In Themes)") {
                    Button {
                        showThemePicker = true
                    } label: {
                        HStack {
                            Text("Theme")
                            Spacer()
                            Text(store.appearance.themeSlug)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Image(systemName: "chevron.right")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, minHeight: minTarget, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(store.client.tvKiosk)
                    Toggle(
                        "CVD-Safe Signal Colors",
                        isOn: Binding(
                            get: { store.cvdSafe },
                            set: { store.applyAppearance(cvdSafe: $0) }
                        )
                    )
                    .disabled(store.client.tvKiosk)
                    .frame(minHeight: minTarget)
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
            .sheet(isPresented: $showThemePicker) {
                ThemePickerSheet(store: store)
            }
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
    var onOpenDrawer: (() -> Void)? = nil
    var onOpenPair: (() -> Void)? = nil
    var onOpenTool: ((ChatToolSheet) -> Void)? = nil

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
                if let onOpenTool {
                    Section("Tools") {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                if let onOpenDrawer {
                                    Button {
                                        onOpenDrawer()
                                    } label: {
                                        Label("Sessions", systemImage: "sidebar.left")
                                    }
                                    .buttonStyle(.bordered)
                                }
                                if let onOpenPair {
                                    Button {
                                        onOpenPair()
                                    } label: {
                                        Label("Pair", systemImage: "qrcode")
                                    }
                                    .buttonStyle(.bordered)
                                }
                                ForEach(ChatToolSheet.allCases) { tool in
                                    Button {
                                        onOpenTool(tool)
                                    } label: {
                                        Label(tool.title, systemImage: tool.systemImage)
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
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

struct WorkspaceScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    let onOpen: (WorkspaceDestination) -> Void

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        NavigationStack {
            List {
                Section("Secondary Views") {
                    ForEach(WorkspaceDestination.allCases) { dest in
                        Button {
                            onOpen(dest)
                        } label: {
                            HStack(spacing: CGFloat(store.appearance.densityItemGapPx) + 4) {
                                Image(systemName: dest.systemImage)
                                    .foregroundStyle(Color(srxHex: palette.primaryHex))
                                    .frame(width: 28)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(dest.title).font(.headline)
                                    Text(dest.subtitle)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, minHeight: minTarget, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .navigationTitle("Workspace")
        }
    }
}

struct ThemePickerSheet: View {
    @ObservedObject var store: SharbhStore
    @Environment(\.dismiss) private var dismiss
    @State private var query = ""
    @State private var groupFilter: SrxThemeGroupFilter = .all
    @State private var polarityFilter: SrxThemePolarityFilter = .all

    private var filteredThemes: [SrxMobileThemeEntry] {
        store.themeCatalog.filter {
            $0.matches(query: query, groupFilter: groupFilter, polarityFilter: polarityFilter)
        }
    }

    private var trinityThemes: [SrxMobileThemeEntry] {
        filteredThemes.filter { $0.group.lowercased() == "trinity" }
    }

    private var communityThemes: [SrxMobileThemeEntry] {
        filteredThemes.filter { $0.group.lowercased() == "community" }
    }

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        NavigationStack {
            List {
                Section {
                    Picker("Group", selection: $groupFilter) {
                        ForEach(SrxThemeGroupFilter.allCases) { item in
                            Text(item.rawValue).tag(item)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(minHeight: minTarget)
                    .contentShape(Rectangle())

                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(SrxThemePolarityFilter.allCases) { chip in
                                Button(chip.rawValue) {
                                    polarityFilter = chip
                                }
                                .buttonStyle(.bordered)
                                .tint(polarityFilter == chip ? Color(srxRgba: store.appearance.accentPrimaryRgba) : .secondary)
                                .frame(minHeight: minTarget)
                                .contentShape(Rectangle())
                            }
                        }
                    }
                }

                if !trinityThemes.isEmpty {
                    Section("Trinity") {
                        ForEach(trinityThemes) { entry in
                            themeRow(entry, minTarget: minTarget)
                        }
                    }
                }

                if !communityThemes.isEmpty {
                    Section("Community") {
                        ForEach(communityThemes) { entry in
                            themeRow(entry, minTarget: minTarget)
                        }
                    }
                }

                if trinityThemes.isEmpty && communityThemes.isEmpty {
                    Section {
                        Text("No themes match the filter.")
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .searchable(text: $query, prompt: "Search themes")
            .navigationTitle("Themes")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") {
                        dismiss()
                    }
                    .frame(minHeight: minTarget)
                    .contentShape(Rectangle())
                }
            }
        }
    }

    private func themeRow(_ entry: SrxMobileThemeEntry, minTarget: CGFloat) -> some View {
        let selected = store.appearance.themeSlug == entry.slug
        let swatchRadius = CGFloat(store.appearance.badgeRadiusPx)
        return Button {
            store.applyAppearance(themeSlug: entry.slug)
            dismiss()
        } label: {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: swatchRadius)
                        .fill(Color(srxRgba: entry.swatchBgRgba))
                        .frame(width: 32, height: 32)
                    Circle()
                        .fill(Color(srxRgba: entry.swatchAccentRgba))
                        .frame(width: 12, height: 12)
                }
                .overlay(
                    RoundedRectangle(cornerRadius: swatchRadius)
                        .stroke(Color(srxRgba: entry.swatchFgRgba).opacity(0.35), lineWidth: 1)
                )
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.displayName).font(.body)
                    Text("\(entry.slug) · \(entry.isDark ? "Dark" : "Light")\(entry.isHighContrast ? " · HC" : "")")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if selected {
                    Image(systemName: "checkmark")
                        .foregroundStyle(Color(srxRgba: store.appearance.accentPrimaryRgba))
                }
            }
            .frame(maxWidth: .infinity, minHeight: minTarget, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

struct SettingsScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var showThemePicker = false
    @State private var newMachineLabel = ""
    @State private var newMachineHost = ""
    @State private var newMachineTransport = "ssh"
    @State private var newHostLabel = ""
    @State private var newHostUrl = ""
    @State private var authProvider = "openai"
    @State private var authLabel = "default"
    @Environment(\.colorScheme) private var systemColorScheme
    @State private var authKeyringRef = ""

    private let efforts = ["low", "medium", "high", "max"]
    private let modes = ["Build", "Plan", "General", "Explore"]

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        NavigationStack {
            Form {
                Section("Appearance") {
                    Picker(
                        "Color Mode",
                        selection: Binding(
                            get: { store.themePolarity },
                            set: { store.setThemePolarity($0, isSystemDark: systemColorScheme == .dark) }
                        )
                    ) {
                        ForEach(SrxThemePolarityMode.allCases) { mode in
                            Text(mode.label).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(minHeight: minTarget)
                    .contentShape(Rectangle())
                    .disabled(store.client.tvKiosk)

                    Button {
                        showThemePicker = true
                    } label: {
                        HStack {
                            Text("Theme")
                            Spacer()
                            Text(store.appearance.themeSlug)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Image(systemName: "chevron.right")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, minHeight: minTarget, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(store.client.tvKiosk)

                    Picker(
                        "Density",
                        selection: Binding(
                            get: { store.density },
                            set: { store.applyAppearance(density: $0) }
                        )
                    ) {
                        ForEach(SrxUiDensity.allCases) { preset in
                            Text(preset.label).tag(preset)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(minHeight: minTarget)
                    .contentShape(Rectangle())
                    .disabled(store.client.tvKiosk)

                    if let reason = store.appearance.clampReason {
                        Text("Clamped: \(reason)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    Toggle(
                        "CVD-Safe Signal Colors",
                        isOn: Binding(
                            get: { store.cvdSafe },
                            set: { store.applyAppearance(cvdSafe: $0) }
                        )
                    )
                    .disabled(store.client.tvKiosk)
                    .frame(minHeight: minTarget)

                    Picker("Diff Style", selection: $store.settings.diffStyle) {
                        Text("Unified").tag("unified")
                        Text("Split").tag("split")
                    }
                    if store.client.tvKiosk {
                        Text("FX: \(store.activeMorphIntent.profile.shortLabel)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    } else {
                        let intent = store.activeMorphIntent
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Button {
                                    store.setMorphMode(.auto)
                                } label: {
                                    Text("Auto")
                                        .font(.caption.bold())
                                        .padding(.horizontal, 12)
                                        .frame(minHeight: minTarget)
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(store.morphMode == .auto ? Color(srxHex: palette.primaryHex) : Color(srxHex: palette.surfaceHex))
                                Spacer()
                                Text("Active: \(intent.profile.displayName) · \(intent.targetRefreshHz) Hz")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            HStack(spacing: 4) {
                                ForEach(SrxMorphSliderMode.fixedSteps) { profile in
                                    let selected = store.morphMode == .fixed(profile)
                                    Button {
                                        store.setMorphMode(.fixed(profile))
                                    } label: {
                                        Text(profile.shortLabel)
                                            .font(.caption2.monospaced().bold())
                                            .frame(maxWidth: .infinity, minHeight: minTarget)
                                    }
                                    .buttonStyle(.bordered)
                                    .tint(selected ? Color(srxHex: palette.primaryHex) : .secondary)
                                }
                            }
                        }
                        Text("Glass \(intent.glassBlurEnabled ? "On" : "Off") · Glow \(intent.specularGlowEnabled ? "On" : "Off") · Zone-0 Opaque")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(intent.profile.displayName)
                                .font(.caption.bold())
                            Text("Target \(intent.targetRefreshHz) Hz · Radius \(Int(intent.cardCornerRadius)) pt · Shadow \(Int(intent.cardShadowRadius)) pt")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(CGFloat(store.appearance.densityCardPadPx))
                        .modifier(SrxMorphSurfaceModifier(intent: intent, palette: palette))
                        .padding(.vertical, 4)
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
                        Text(verbatim: "\(rt.categoryCount) categories · \(rt.slashCommandCount) slash cmds · \(rt.compactionBufferPct)% buffer · \(rt.secretStorage) · ct_log_leaks=\(rt.ctLogLeaks)")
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
            .sheet(isPresented: $showThemePicker) {
                ThemePickerSheet(store: store)
            }
        }
    }
}

struct AdeScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    @State private var section = 0
    @State private var navUrl = "https://example.com"
    @State private var learnSlug = "team-note"
    @State private var tvPairingCode = ""
    @State private var tvDeviceLabel = "Living Room TV"
    @State private var rotatePkRecHex = ""
    @State private var rotateProvidersCsv = ""
    @State private var rotateRequireXWing = true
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
                                Text(verbatim: "\(sc.cronExpr) · enabled=\(sc.enabled)").font(.caption.monospaced())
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
                    Section("Compute Mesh") {
                        let meshLabel: String = {
                            guard let st = store.meshStatus, st.enabled else { return "Off" }
                            if st.pausedUntilNs != nil { return "Paused" }
                            return "Active"
                        }()
                        Text("Status: \(meshLabel) · Peers: \(store.meshPeers.count)")
                            .font(.subheadline.monospaced())
                        if !store.meshPeers.isEmpty {
                            ForEach(store.meshPeers) { peer in
                                Text("\(peer.peerShortId) · \(peer.trustTier) · \(peer.online ? "online" : "offline")")
                                    .font(.caption.monospaced())
                            }
                        }
                        if !store.client.tvKiosk {
                            HStack(spacing: 8) {
                                Button("Enable") {
                                    Task { await store.enableMesh() }
                                }
                                Button("Pause 15m") {
                                    Task { await store.pauseMesh(durationSecs: 900) }
                                }
                                Button("Disable") {
                                    Task { await store.disableMesh() }
                                }
                            }
                            .buttonStyle(.bordered)
                        } else {
                            Text("TV kiosk mode is read-only").font(.caption2)
                        }
                    }
                    Section("Sovereign Identity") {
                        let idActive = store.identityStatus?.active == true
                        let egressLabel = store.identityStatus?.egressDisplayName ?? IdentityEgressTier.airgapLocal.displayName
                        Text("Status: \(idActive ? "Active" : "Unlinked") · Egress: \(egressLabel) · Devices: \(store.identityStatus?.deviceCount ?? 0) · Revoked: \(store.identityStatus?.revokedCount ?? 0)")
                            .font(.subheadline.monospaced())
                        if let srxId = store.identityStatus?.srxId {
                            Text(srxId).font(.caption.monospaced())
                        }
                        if let epochs = store.identityStatus?.vaultEpochs {
                            let visibleVaults = store.client.tvKiosk
                                ? epochs.filter { $0.vaultId == .appearanceWallboard }
                                : epochs
                            ForEach(visibleVaults) { v in
                                Text("Vault \(v.vaultId.rawValue) (\(v.vaultId.displayName)) · ep \(v.currentEpoch) · v\(v.envelopeVer)\(v.envelopeVer >= 2 ? " X-Wing" : "")")
                                    .font(.caption2.monospaced())
                            }
                        }
                        if !store.client.tvKiosk {
                            ForEach(store.identityDevices) { dev in
                                HStack(spacing: 8) {
                                    Text("\(dev.deviceLabel) · \(dev.surfaceDisplayName) · \(dev.roleDisplayName)\(dev.revoked ? " · revoked" : "")")
                                        .font(.caption.monospaced())
                                    if !dev.revoked {
                                        Button("Revoke") {
                                            Task { await store.revokeIdentityDevice(nodeIdHex: dev.nodeIdHex) }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                            if let rec = store.identityRecoverySummary {
                                Text("Recovery prefix: \(rec.keyPrefix) (min v\(rec.minEnvelopeVer))")
                                    .font(.caption2.monospaced())
                            }
                            HStack(spacing: 8) {
                                Button("Init Identity") {
                                    Task { await store.initIdentity() }
                                }
                                Button("Sync Vaults") {
                                    Task { await store.syncIdentityVaults() }
                                }
                                Button("Export Recovery") {
                                    Task { await store.exportIdentityRecovery() }
                                }
                                Button("Unlink") {
                                    Task { await store.unlinkIdentity() }
                                }
                            }
                            .buttonStyle(.bordered)
                            TextField("TV Pairing Code", text: $tvPairingCode)
                            TextField("TV Label", text: $tvDeviceLabel)
                            Button("Link TV") {
                                Task { await store.linkTvDevice(pairingCode: tvPairingCode, deviceLabel: tvDeviceLabel) }
                            }
                            .buttonStyle(.bordered)
                            TextField("New Recovery X25519 Hex", text: $rotatePkRecHex)
                            TextField("BYOK Providers (comma-separated)", text: $rotateProvidersCsv)
                            Toggle("Require X-Wing (v2)", isOn: $rotateRequireXWing)
                            Button("Rotate Recovery Key") {
                                let providers = rotateProvidersCsv
                                    .split(separator: ",")
                                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                    .filter { !$0.isEmpty }
                                Task {
                                    await store.rotateIdentityRecovery(
                                        newPkRecX25519Hex: rotatePkRecHex,
                                        minEnvelopeVer: rotateRequireXWing ? 2 : 1,
                                        activeSecretProviders: providers
                                    )
                                }
                            }
                            .buttonStyle(.bordered)
                            ForEach(store.identityRotationChecklist, id: \.self) { item in
                                Text("• \(item)").font(.caption2.monospaced())
                            }
                            Text("Federation Bindings").font(.caption.bold())
                            ForEach(store.identityFederationBindings) { binding in
                                HStack(spacing: 8) {
                                    Text("\(binding.kind.displayName) · \(binding.issuer) · \(binding.subject)\(binding.revoked ? " · revoked" : "")")
                                        .font(.caption2.monospaced())
                                    if !binding.revoked {
                                        Button("Revoke") {
                                            Task { await store.revokeIdentityFederation(attestationIdHex: binding.attestationIdHex) }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                            Text("Isolated Profiles").font(.caption.bold())
                            ForEach(store.identityProfiles) { profile in
                                Text("\(profile.slug)\(profile.isDefault ? " (default)" : "")\(profile.active ? " · active" : "")")
                                    .font(.caption2.monospaced())
                            }
                        } else {
                            Text("TV kiosk mode is read-only").font(.caption2)
                        }
                    }
                    Section("IDE Workbench & Trust") {
                        if let ide = store.ideState {
                            Text("Trust: \(ide.trustDefault) · Locale: \(ide.activeLocale) (\(ide.locales.count))")
                                .font(.caption)
                            Text("Schemas: \(ide.settingsSchemaCount) · Keybindings: \(ide.keybindingCount) (conflicts: \(ide.keybindingConflictCount))")
                                .font(.caption)
                            Text(".srx/tasks.toml: \(ide.srxTasksToml ? "present" : "absent") · .vscode settings/keys/tasks: \(ide.vscodeSettings ? "Y" : "N")/\(ide.vscodeKeybindings ? "Y" : "N")/\(ide.vscodeTasks ? "Y" : "N")")
                                .font(.caption2.monospaced())
                        } else {
                            Text("Tap Refresh to load IDE state.").font(.caption)
                        }
                        if !store.client.tvKiosk {
                            Button("Preview .vscode/* Import") {
                                Task { await store.importVsCodeConfig() }
                            }
                            .buttonStyle(.bordered)
                            if let imp = store.lastIdeImport {
                                Text(verbatim: "Dry-run applied=\(imp.applied) auto_run_denied=\(imp.autoRunDenied) · settings +\(imp.settingsImported.count)/~\(imp.settingsSkipped.count)/blocked \(imp.blockedSecurityKeys.count) · keys \(imp.keybindingsImported)")
                                    .font(.caption2.monospaced())
                            }
                        } else {
                            Text("TV kiosk mode is read-only").font(.caption2)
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

                Section("Multiplayer Thread Provenance & Worktrees") {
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
                        Text("Refresh to load live Multiplayer Thread provenance.")
                            .font(.caption)
                    }
                    if !store.client.tvKiosk {
                        Button("Refresh Thread") {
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

struct FilesScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    var onOpenMedia: ((String) -> Void)? = nil

    private static let mediaExtensions: Set<String> = [
        "png", "jpg", "jpeg", "webp", "gif", "pdf", "mp3", "wav", "m4a", "mp4", "mov", "webm",
    ]

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        List {
            if let file = store.selectedFileContent {
                Section("Open File: \(file.relPath)") {
                    Text("offset \(file.offset) / \(file.totalBytes) B · eof=\(file.eof ? "yes" : "no")")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    Text(file.contentUtf8)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                    Button("Close File") {
                        store.selectedFileContent = nil
                    }
                    .buttonStyle(.bordered)
                }
            }
            if store.workspaceFiles.isEmpty {
                Text("No files loaded. Pull to refresh.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(store.workspaceFiles, id: \.name) { entry in
                    Button {
                        guard !entry.isDir else { return }
                        let ext = (entry.name as NSString).pathExtension.lowercased()
                        if Self.mediaExtensions.contains(ext) {
                            Task {
                                await store.loadMediaBlob(relPath: entry.name)
                                onOpenMedia?(entry.name)
                            }
                        } else {
                            Task { await store.openWorkspaceFile(relPath: entry.name) }
                        }
                    } label: {
                        HStack {
                            Image(systemName: entry.isDir ? "folder" : "doc.text")
                                .foregroundStyle(Color(srxHex: palette.primaryHex))
                            Text(entry.name)
                                .font(.body.monospaced())
                            Spacer()
                            if !entry.isDir {
                                Text("\(entry.sizeBytes) B")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .frame(minHeight: minTarget)
                }
            }
        }
        .navigationTitle("Files")
        .task { await store.loadWorkspaceFiles() }
        .refreshable { await store.loadWorkspaceFiles() }
    }
}

struct PreviewBrowserSheet: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    var body: some View {
        List {
            Section("Preview Browser (Fail-Closed AirgapLocal)") {
                HStack {
                    TextField("http://127.0.0.1:3000", text: $store.browserUrlInput)
                        .textFieldStyle(.roundedBorder)
                    Button("Open") {
                        Task { await store.navigateBrowser(url: store.browserUrlInput) }
                    }
                    .buttonStyle(.borderedProminent)
                }
                Button("Snapshot @eN") {
                    Task { await store.loadBrowserSnapshot() }
                }
                .buttonStyle(.bordered)
            }
            if let snap = store.browserSnapshot {
                Section("Accessibility Snapshot (\(snap.elements.count))") {
                    if !snap.url.isEmpty {
                        Text(snap.url)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    ForEach(Array(snap.elements.enumerated()), id: \.offset) { _, el in
                        HStack {
                            Text("\(el.handle) · \(el.role)")
                                .font(.caption.monospaced())
                            Spacer()
                            if !el.accessibleName.isEmpty {
                                Text(el.accessibleName)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            if !store.client.tvKiosk {
                                Button("Click") {
                                    Task {
                                        await store.actBrowser(handle: el.handle, frameEpoch: snap.frameEpoch)
                                    }
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("Preview Browser")
        .task { await store.loadBrowserSnapshot() }
    }
}

struct MediaPreviewSheet: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    @State private var relPathInput = ""
    @State private var player: AVPlayer?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                TextField("path/to/file.png or .pdf or .mp4", text: $relPathInput)
                    .textFieldStyle(.roundedBorder)
                Button("Load") {
                    let target = relPathInput.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !target.isEmpty else { return }
                    Task { await store.loadMediaBlob(relPath: target) }
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(.horizontal)

            if let blob = store.activeMediaBlob {
                Text("\(blob.relPath) · \(blob.contentType) · \(blob.byteCount) B (0600 temp)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .padding(.horizontal)

                if blob.contentType.hasPrefix("image/") {
                    if let cgImage = loadImageIOThumbnail(url: blob.localFileUrl) {
                        Image(decorative: cgImage, scale: 1.0)
                            .resizable()
                            .scaledToFit()
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .padding()
                    } else {
                        Text("ImageIO could not decode image preview.")
                            .font(.caption)
                            .padding()
                    }
                } else if blob.contentType == "application/pdf" {
                    PdfKitPreviewView(url: blob.localFileUrl)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if blob.contentType.hasPrefix("audio/") || blob.contentType.hasPrefix("video/") {
                    if let player {
                        VideoPlayer(player: player)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        Text("Preparing AVPlayer...")
                            .font(.caption)
                            .padding()
                    }
                } else {
                    Text("Preview not supported for \(blob.contentType).")
                        .font(.caption)
                        .padding()
                }

                Button("Wipe Temp Files", role: .destructive) {
                    player?.pause()
                    player = nil
                    store.wipeMediaTempFiles()
                }
                .buttonStyle(.bordered)
                .padding([.horizontal, .bottom])
            } else {
                Text("Select a media file from Files or enter a confined path (<= 10 MiB).")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding()
                Spacer()
            }
        }
        .navigationTitle("Media")
        .onChange(of: store.activeMediaBlob) { _, next in
            player?.pause()
            if let next, next.contentType.hasPrefix("audio/") || next.contentType.hasPrefix("video/") {
                player = AVPlayer(url: next.localFileUrl)
            } else {
                player = nil
            }
        }
        .onAppear {
            if let blob = store.activeMediaBlob,
               blob.contentType.hasPrefix("audio/") || blob.contentType.hasPrefix("video/")
            {
                player = AVPlayer(url: blob.localFileUrl)
            }
        }
        .onDisappear {
            player?.pause()
            player = nil
        }
    }

    private func loadImageIOThumbnail(url: URL) -> CGImage? {
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else {
            return nil
        }
        let opts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: 1_280,
            kCGImageSourceCreateThumbnailWithTransform: true,
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, opts as CFDictionary)
    }
}

#if canImport(UIKit)
private struct PdfKitPreviewView: UIViewRepresentable {
    let url: URL

    func makeUIView(context: Context) -> PDFView {
        let view = PDFView()
        view.autoScales = true
        view.document = PDFDocument(url: url)
        return view
    }

    func updateUIView(_ uiView: PDFView, context: Context) {
        if uiView.document?.documentURL != url {
            uiView.document = PDFDocument(url: url)
        }
    }
}
#elseif canImport(AppKit)
private struct PdfKitPreviewView: NSViewRepresentable {
    let url: URL

    func makeNSView(context: Context) -> PDFView {
        let view = PDFView()
        view.autoScales = true
        view.document = PDFDocument(url: url)
        return view
    }

    func updateNSView(_ nsView: PDFView, context: Context) {
        if nsView.document?.documentURL != url {
            nsView.document = PDFDocument(url: url)
        }
    }
}
#endif

struct QuotaScreen: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    @State private var switchScope: String = "default"

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        let nowNs = QuotaFormatting.currentNowNs(pool: store.poolStatus, summary: store.quotaSummary)
        let activeSessionId = store.selectedChatSessionId ?? store.chatSessions.first?.sessionId
        List {
            Section("Subscription Quota") {
                if let q = store.quotaSummary {
                    Text("rev \(q.quotaRevision) · draining \(q.drainingAccounts) · quarantined \(q.quarantinedAccounts)")
                        .font(.caption.monospaced())
                    ForEach(Array(q.windows.enumerated()), id: \.offset) { _, w in
                        let expired = QuotaFormatting.isWindowExpired(w, nowNs: nowNs)
                        let pctTxt: String = {
                            if expired {
                                return "reset (awaiting sync)"
                            }
                            if let rem = w.remainingRequests, let lim = w.limitRequests, lim > 0 {
                                return "\((rem &* 100) / lim)% (\(rem)/\(lim))"
                            }
                            if let rem = w.remainingTokens, let lim = w.limitTokens, lim > 0 {
                                return "\((rem &* 100) / lim)% tok"
                            }
                            return "tracking"
                        }()
                        let resetSuffix = expired
                            ? " · reset"
                            : (w.resetAtNs
                                .flatMap { QuotaFormatting.formatDurationRemaining(targetNs: $0, nowNs: nowNs) }
                                .map { " · resets in \($0)" } ?? "")
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(w.provider) · \(w.handleLabel) (\(w.accountFp)) · \(pctTxt)")
                                .font(.subheadline.bold())
                            let src = w.source == "official_header" ? "Measured" : (w.source == "reconciled" ? "Reconciled" : "Estimated")
                            Text("\(w.windowKind) · \(src) · \(w.stalenessMs)ms · ring \(w.trustRing)\(resetSuffix)")
                                .font(.caption.monospaced())
                                .foregroundStyle(w.draining ? Color(srxHex: palette.errorHex) : .secondary)
                        }
                        .frame(minHeight: minTarget, alignment: .leading)
                    }
                } else {
                    Text("Quota telemetry unavailable on this daemon (N-4 fallback).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Section("Account Pool") {
                if let notice = store.quotaRotationNotice {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Rotated \(notice.fromLabel) -> \(notice.toLabel) (\(notice.trigger))")
                            .font(.caption.bold())
                            .foregroundStyle(Color(srxHex: palette.warningHex))
                        HStack(spacing: 8) {
                            if !store.client.tvKiosk {
                                Button("Pin Back") {
                                    Task { await store.pinBackRotatedQuotaAccount() }
                                }
                                .buttonStyle(.borderedProminent)
                                .frame(minHeight: minTarget)
                                Button("Pause") {
                                    Task { await store.pauseRotatedQuotaAccount() }
                                }
                                .buttonStyle(.bordered)
                                .frame(minHeight: minTarget)
                            }
                            Button("Dismiss") {
                                store.dismissQuotaRotationNotice()
                            }
                            .buttonStyle(.bordered)
                            .frame(minHeight: minTarget)
                        }
                    }
                    .frame(minHeight: minTarget, alignment: .leading)
                }
                if let pool = store.poolStatus {
                    if let exhausted = QuotaFormatting.poolExhaustionSummary(
                        pool: pool,
                        summary: store.quotaSummary,
                        nowNs: nowNs
                    ) {
                        Text(exhausted)
                            .font(.caption.bold())
                            .foregroundStyle(Color(srxHex: palette.errorHex))
                            .frame(minHeight: minTarget, alignment: .leading)
                    }
                    if !store.client.tvKiosk, activeSessionId != nil {
                        switchScopeBar(minTarget: minTarget)
                    }
                    ForEach(pool.accounts, id: \.accountFp) { acct in
                        let effStatus = QuotaFormatting.effectiveAccountStatus(acct, nowNs: nowNs)
                        let activeOverride = activeSessionId.flatMap { sid in
                            pool.sessionOverrides.first { ov in
                                ov.sessionId == sid
                                    && ov.provider.caseInsensitiveCompare(acct.provider) == .orderedSame
                                    && ov.accountFp == acct.accountFp
                            }
                        }
                        let drainLabel = acct.draining ? "Undrain" : "Drain"
                        let drainAction = acct.draining ? "undrain" : "drain"
                        let resetLabel = ((effStatus != "active" && effStatus != "healthy") || acct.consecutiveFaults > 0) ? "Test & Restore" : "Reset"
                        VStack(alignment: .leading, spacing: 6) {
                            Text("\(acct.provider) · \(acct.handleLabel) (\(acct.accountFp))")
                                .font(.subheadline.bold())
                            Text("\(effStatus) · \(QuotaFormatting.accountFaultSummary(acct, nowNs: nowNs))")
                                .font(.caption.monospaced())
                            if let ov = activeOverride {
                                Text(ov.scope == "next_turn" ? "Queued: Next turn" : "Pinned: This thread")
                                    .font(.caption.bold())
                                    .foregroundStyle(Color(srxHex: palette.warningHex))
                            }
                            if !store.client.tvKiosk {
                                HStack(spacing: 8) {
                                    Button(drainLabel) {
                                        Task { await store.runPoolAction(action: drainAction, provider: acct.provider, accountFp: acct.accountFp) }
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(minHeight: minTarget)
                                    Button(resetLabel) {
                                        Task { await store.runPoolAction(action: "reset", provider: acct.provider, accountFp: acct.accountFp) }
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(minHeight: minTarget)
                                    Button("Switch") {
                                        let resolvedScope = (activeSessionId != nil) ? switchScope : "default"
                                        let resolvedSid = (resolvedScope == "default") ? nil : activeSessionId
                                        Task {
                                            await store.runPoolAction(
                                                action: "switch",
                                                provider: acct.provider,
                                                accountFp: acct.accountFp,
                                                scope: resolvedScope,
                                                sessionId: resolvedSid
                                            )
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .frame(minHeight: minTarget)
                                    if activeOverride != nil, let sid = activeSessionId {
                                        Button("Unpin") {
                                            Task {
                                                await store.runPoolAction(
                                                    action: "unpin",
                                                    provider: acct.provider,
                                                    accountFp: acct.accountFp,
                                                    sessionId: sid
                                                )
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .frame(minHeight: minTarget)
                                    }
                                }
                                Menu("Ring: \(acct.trustRing)") {
                                    ForEach(["local", "org_zdr", "personal", "mesh"], id: \.self) { ring in
                                        Button(ring) {
                                            Task {
                                                await store.runPoolAction(
                                                    action: "set_ring",
                                                    provider: acct.provider,
                                                    accountFp: acct.accountFp,
                                                    trustRing: ring
                                                )
                                            }
                                        }
                                    }
                                }
                                .frame(minHeight: minTarget, alignment: .leading)
                            } else {
                                Text("TV kiosk mode is read-only").font(.caption2)
                            }
                        }
                    }
                } else {
                    Text("No pool accounts synced.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            if !store.client.tvKiosk, let hd = store.hostDiscovery {
                Section("Host Discovery") {
                    let gitState = (hd.defaults.gitUserName != nil || hd.defaults.gitUserEmail != nil) ? "present" : "none"
                    Text("Shadow Defaults (HostDetected): stage \(hd.probeStage) · epoch \(hd.discoveryEpoch) · PATH \(hd.defaults.pathEntries.count) · SSH \(hd.defaults.sshPubKeys.count) · git \(gitState) · proxies \(hd.defaults.proxyHints.count)")
                        .font(.caption.monospaced())
                    Button("Rescan host accounts") {
                        Task { await store.refreshHostDiscovery(rescan: true) }
                    }
                    .buttonStyle(.bordered)
                    .frame(minHeight: minTarget)
                    Text("Detected Accounts (Live Inventory): \(hd.accounts.count)")
                        .font(.caption.bold())
                    let hasActive = hd.accounts.contains { acct in
                        (acct.observed == "ActiveLocal" || acct.observed == "Promoted") && acct.verdict == "Allowed"
                    }
                    ForEach(hd.accounts) { acct in
                        Text("\(acct.provider) · \(acct.accountFp) · \(acct.observed) · \(acct.verdict) · usage \(acct.usageSource)")
                            .font(.caption2.monospaced())
                    }
                    if !hasActive {
                        Text("No active accounts detected. Run srx auth activate or srx wrap.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if !store.client.tvKiosk, let ur = store.hostUsageRollup {
                hostUsageRollupSection(ur, minTarget: minTarget)
            }
        }
        .navigationTitle("Quota")
        .task { await store.refreshQuotaAndPool() }
        .refreshable { await store.refreshQuotaAndPool() }
    }

    private func switchScopeBar(minTarget: CGFloat) -> some View {
        let options: [(String, String)] = [
            ("default", "Default"),
            ("pin_thread", "This thread"),
            ("next_turn", "Next turn"),
        ]
        return HStack(spacing: 6) {
            ForEach(options, id: \.0) { option in
                let isSelected = switchScope == option.0
                Button(option.1) {
                    switchScope = option.0
                }
                .buttonStyle(.bordered)
                .tint(isSelected ? Color(srxHex: palette.primaryHex) : .secondary)
                .frame(minHeight: minTarget)
            }
        }
    }

    private func hostUsageRollupSection(_ ur: HostUsageRollupRespDto, minTarget: CGFloat) -> some View {
        Section {
            if !ur.enabled {
                Text("Disabled (opt in via [host_discovery].allow_session_usage_scan = true)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else {
                Button("Rescan usage rollups") {
                    Task { await store.refreshHostUsageRollup(rescan: true) }
                }
                .buttonStyle(.bordered)
                .frame(minHeight: minTarget)
                if ur.providers.isEmpty {
                    Text("No local Claude Code or Codex CLI JSONL usage found.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(ur.providers) { p in
                        Text("\(p.provider) (\(p.sourceKind)) · reqs \(p.requestCount) · today \(p.todayInputTokens)/\(p.todayOutputTokens) · 7d \(p.last7dInputTokens)/\(p.last7dOutputTokens) · 30d \(p.last30dInputTokens)/\(p.last30dOutputTokens)")
                            .font(.caption2.monospaced())
                    }
                }
            }
        } header: {
            Text("Offline Usage Rollups (Estimated)")
        }
    }
}

/// Touch quick-command palette sheet filtering destinations case-insensitively.
struct QuickCommandPaletteSheet: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    let onSelect: (String) -> Void
    @State private var query = ""

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        List {
            Section {
                TextField("Filter commands", text: $query)
                    .textFieldStyle(.roundedBorder)
            }
            Section("Commands") {
                ForEach(QuickCommandPalette.filter(query)) { item in
                    Button {
                        onSelect(item.destination)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .font(.subheadline.bold())
                            Text(item.subtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, minHeight: minTarget, alignment: .leading)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .navigationTitle("Command Palette")
    }
}

/// Minimal 7-tool launcher sheet (`Open File`, `Review`, `Terminal`, `Browser`, `Media`, `Plugins`, `Background Tasks`).
struct ShellToolsSheetView: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors
    let onNavigate: (WorkspaceDestination) -> Void

    var body: some View {
        let minTarget = CGFloat(max(44, Int(store.appearance.touchTargetIosPt)))
        List {
            Section("Internal Tools (7)") {
                toolRow(title: "Open File", subtitle: "Read confined worktree files", dest: .files, minTarget: minTarget)
                toolRow(title: "Review", subtitle: "Unified diffs and inline comments", dest: .diff, minTarget: minTarget)
                toolRow(title: "Terminal", subtitle: "Predictive echo PTY sessions", dest: .terminal, minTarget: minTarget)
                toolRow(title: "Browser", subtitle: "Worktree preview snapshots", dest: .board, minTarget: minTarget)
                toolRow(title: "Media", subtitle: "Image and PDF metadata preview", dest: .files, minTarget: minTarget)
                toolRow(title: "Plugins", subtitle: "Slots, policy, and lifecycle", dest: .ade, minTarget: minTarget)
            }

            Section("Background Tasks (\(store.bgTasksSummary?.activeCount ?? 0))") {
                if let entries = store.bgTasksSummary?.entries, !entries.isEmpty {
                    ForEach(entries) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.label).font(.subheadline.bold())
                            Text("\(entry.kind) · \(entry.state)")
                                .font(.caption.monospaced())
                                .foregroundStyle(entry.failed ? Color(srxHex: palette.errorHex) : .secondary)
                        }
                        .frame(minHeight: minTarget, alignment: .leading)
                    }
                } else {
                    Text("No active background tasks.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Section("Webview Worker Health") {
                let state = store.workerHealth?.state ?? "Dormant"
                Text("State: \(state) · trips \(store.workerHealth?.crashTrips ?? 0)")
                    .font(.caption.monospaced())
                if !store.client.tvKiosk {
                    Button("Restart Worker") {
                        Task { await store.restartWorker() }
                    }
                    .buttonStyle(.bordered)
                    .frame(minHeight: minTarget)
                } else {
                    Text("TV kiosk mode is read-only").font(.caption2)
                }
            }
        }
        .navigationTitle("Tools")
        .task { await store.refreshShellTools() }
        .refreshable { await store.refreshShellTools() }
    }

    private func toolRow(
        title: String,
        subtitle: String,
        dest: WorkspaceDestination,
        minTarget: CGFloat
    ) -> some View {
        Button {
            onNavigate(dest)
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(subtitle).font(.caption).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, minHeight: minTarget, alignment: .leading)
        }
        .buttonStyle(.plain)
    }
}

/// Pi Roam parity sheet covering Places/Things drawer, chip strip, Inbox, Invites, and Onboarding.
public struct RoamSheetView: View {
    @ObservedObject var store: SharbhStore
    @State private var selectedChip: String = "Chat"
    @State private var canvasNote: String = ""
    @State private var searchQuery: String = ""
    @State private var searchCurrentPlaceOnly: Bool = false
    @State private var inboxTitle: String = ""
    @State private var redeemPrincipal: String = ""
    @State private var handoffSummary: String = ""
    @State private var newPlaceTitle: String = ""
    @State private var newThingTitle: String = ""
    @State private var newThingKind: String = "document"
    @State private var newWidgetTitle: String = ""

    public init(store: SharbhStore) {
        self.store = store
    }

    public var body: some View {
        List {
            Section("Views") {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(ROAM_MOBILE_CHIP_STRIP, id: \.self) { chip in
                            Button(chip) { selectedChip = chip }
                                .buttonStyle(.bordered)
                        }
                    }
                }
                HStack(spacing: 8) {
                    Text("Mode:").font(.caption)
                    ForEach(["auto", "people", "agent"], id: \.self) { mode in
                        Button(mode.capitalized + (store.antigravitySettings.roamChatModeDefault == mode ? " *" : "")) {
                            Task { await store.setRoamChatMode(mode) }
                        }
                        .buttonStyle(.bordered)
                        .disabled(store.client.tvKiosk)
                    }
                }
            }
            if selectedChip == "Steps", let info = store.roamStepsInfo {
                Section("Steps (\(info.steps.count))") {
                    ForEach(info.steps) { step in
                        Text("#\(step.stepIndex) \(step.label) (\(step.status))").font(.caption)
                    }
                }
            }
            if selectedChip == "Info", let info = store.roamStepsInfo {
                Section("Session Info") {
                    Text(info.overview).font(.caption)
                    Text(info.traceSummary).font(.caption)
                    Text(info.promptSummary).font(.caption)
                    Text(info.contextSummary).font(.caption)
                    Text(info.dataSummary).font(.caption)
                    Text(info.tasksSummary).font(.caption)
                }
            }
            if selectedChip == "Canvas" {
                Section("Canvas (\(store.roamCanvasOps.count))") {
                    ForEach(store.roamCanvasOps) { op in
                        Text("\(op.authorId): \(op.payloadJson)").font(.caption)
                    }
                    if !store.client.tvKiosk {
                        TextField("Canvas note", text: $canvasNote)
                        HStack(spacing: 8) {
                            Button("Add Note") {
                                let note = canvasNote.trimmingCharacters(in: .whitespacesAndNewlines)
                                guard !note.isEmpty else { return }
                                canvasNote = ""
                                Task { await store.appendRoamCanvasNote(note) }
                            }
                            Button("+ Box") {
                                let trimmed = canvasNote.trimmingCharacters(in: .whitespacesAndNewlines)
                                let note = trimmed.isEmpty ? "Mobile box" : trimmed
                                canvasNote = ""
                                Task { await store.appendRoamCanvasNote(note, tool: 1) }
                            }
                            Button("Undo") {
                                Task { await store.undoRoamCanvasOp() }
                            }
                        }
                    }
                }
            }
            if selectedChip == "Widgets" {
                let widgets = store.roamThings.filter { $0.kind == 2 }
                Section("Widgets (\(widgets.count))") {
                    ForEach(widgets) { w in
                        Text("\(w.title) (\(w.placeId))").font(.caption)
                    }
                    if !store.client.tvKiosk {
                        HStack {
                            TextField("Widget title", text: $newWidgetTitle)
                            Button("+ Widget") {
                                let title = newWidgetTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                                guard !title.isEmpty else { return }
                                newWidgetTitle = ""
                                let wid = "widget-ios-\(UUID().uuidString.prefix(8).lowercased())"
                                Task { await store.upsertRoamThing(thingId: wid, placeId: store.selectedRoamPlaceId, title: title, kind: "widget") }
                            }
                            .disabled(newWidgetTitle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }
                }
            }
            if selectedChip == "Search" || !store.roamSearchHits.isEmpty {
                Section("Message Search") {
                    HStack {
                        TextField("Query", text: $searchQuery)
                        Button(searchCurrentPlaceOnly ? "This Place" : "All Places") {
                            searchCurrentPlaceOnly.toggle()
                        }
                        .buttonStyle(.bordered)
                        Button("Search") {
                            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !q.isEmpty else { return }
                            let scope = searchCurrentPlaceOnly ? store.selectedRoamPlaceId : nil
                            Task { await store.searchRoamMessages(query: q, placeId: scope) }
                        }
                    }
                    ForEach(store.roamSearchHits) { hit in
                        Text("[\(hit.senderLabel)] \(hit.snippet)").font(.caption)
                    }
                }
            }
            Section("Places & Presence") {
                Button(store.showArchivedRoamPlaces ? "Hide Archived" : "Show Archived") {
                    Task { await store.toggleShowArchivedRoamPlaces() }
                }
                .buttonStyle(.bordered)
                if store.roamPlaces.isEmpty {
                    Text("Global Place (inherited defaults)")
                } else {
                    ForEach(store.roamPlaces) { place in
                        HStack {
                            Button("\(place.title) (\(place.placeId))\(place.archived ? " [archived]" : "")\(store.selectedRoamPlaceId == place.placeId ? " *" : "")") {
                                Task { await store.selectRoamPlace(place.placeId) }
                            }
                            .buttonStyle(.plain)
                            .font(.subheadline)
                            Spacer()
                            if !store.client.tvKiosk && place.placeId != "global" {
                                if !place.archived {
                                    Button("Move") {
                                        Task { await store.moveRoamPlace(placeId: place.placeId, targetParentId: "global", dryRun: false) }
                                    }
                                }
                                Button(place.archived ? "Restore" : "Archive") {
                                    Task { await store.archiveRoamPlace(placeId: place.placeId, restore: place.archived) }
                                }
                            }
                        }
                    }
                }
                if !store.client.tvKiosk {
                    HStack {
                        TextField("New place title", text: $newPlaceTitle)
                        Button("+ Place") {
                            let title = newPlaceTitle.trimmingCharacters(in: .whitespaces)
                            guard !title.isEmpty else { return }
                            newPlaceTitle = ""
                            let pid = "place-ios-\(UUID().uuidString.prefix(8).lowercased())"
                            Task { await store.createRoamPlace(placeId: pid, title: title) }
                        }
                    }
                    HStack(spacing: 8) {
                        TextField("Thing title", text: $newThingTitle)
                        Button(newThingKind == "document" ? "Note *" : "Note") {
                            newThingKind = "document"
                        }
                        .buttonStyle(.bordered)
                        Button(newThingKind == "instructions" ? "Rule *" : "Rule") {
                            newThingKind = "instructions"
                        }
                        .buttonStyle(.bordered)
                    }
                    HStack(spacing: 8) {
                        Button("+ Thing") {
                            let title = newThingTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !title.isEmpty else { return }
                            let kind = newThingKind
                            newThingTitle = ""
                            let tid = "thing-ios-\(UUID().uuidString.prefix(8).lowercased())"
                            Task { await store.upsertRoamThing(thingId: tid, placeId: store.selectedRoamPlaceId, title: title, kind: kind) }
                        }
                        .disabled(newThingTitle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        Button("Check Out") {
                            Task { await store.leaveRoamPresence() }
                        }
                        Button("Mark Read") {
                            Task { await store.markRoamRead() }
                        }
                    }
                }
                Text("Active view: \(selectedChip) · Things: \(store.roamThings.count) · Presence: \(store.roamPresence.count)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("Invites & Inbox (\(store.roamInbox.count))") {
                if !store.client.tvKiosk {
                    TextField("Principal ID", text: $redeemPrincipal)
                }
                ForEach(store.roamInvites) { inv in
                    let nowNs = Int64(Date().timeIntervalSince1970 * 1_000_000_000)
                    let badge = inv.statusBadge(nowNs: nowNs).map { " \($0)" } ?? ""
                    HStack {
                        Text("/r/\(inv.slug) (\(inv.usedCount)/\(inv.maxUses))\(badge)").font(.caption)
                        Spacer()
                        if !store.client.tvKiosk {
                            if inv.isRedeemable(nowNs: nowNs) {
                                Button("Redeem") {
                                    let principal = redeemPrincipal.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard !principal.isEmpty else { return }
                                    Task { await store.redeemRoamInvite(slug: inv.slug, principalId: principal) }
                                }
                                .disabled(redeemPrincipal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            }
                            if !inv.isRevoked {
                                Button("Revoke") {
                                    Task { await store.revokeRoamInvite(inviteId: inv.inviteId) }
                                }
                            }
                        }
                    }
                }
                ForEach(store.roamInbox) { item in
                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(item.title) · \(item.status)")
                            .font(.subheadline)
                        if !store.client.tvKiosk && item.status == "pending" {
                            HStack(spacing: 8) {
                                Button("Approve") {
                                    Task { await store.respondRoamInbox(requestId: item.requestId, decision: "submitted") }
                                }
                                Button("Decline") {
                                    Task { await store.respondRoamInbox(requestId: item.requestId, decision: "declined") }
                                }
                            }
                        }
                    }
                }
                if !store.client.tvKiosk {
                    TextField("New inbox request", text: $inboxTitle)
                    Button("Create Request") {
                        let t = inboxTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !t.isEmpty else { return }
                        inboxTitle = ""
                        Task { await store.createRoamInboxRequest(title: t) }
                    }
                    TextField("Handoff summary", text: $handoffSummary)
                    Button("Save Handoff") {
                        let s = handoffSummary.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !s.isEmpty else { return }
                        handoffSummary = ""
                        Task { await store.handoffRoamSession(summary: s) }
                    }
                    Button("Create Participant Invite") {
                        Task { await store.createRoamInvite() }
                    }
                    Button("Set Editor") {
                        let principal = redeemPrincipal.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !principal.isEmpty else { return }
                        Task { await store.setRoamRole(placeId: store.selectedRoamPlaceId, principalId: principal, role: 3) }
                    }
                    .disabled(redeemPrincipal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button("Check In") {
                        Task { await store.joinRoamPresence() }
                    }
                    Button("Refresh Roam") {
                        Task { await store.refreshRoam() }
                    }
                } else {
                    Text("TV kiosk mode is read-only").font(.caption2)
                }
            }
            Section("Roam Plugins (\(store.roamPlugins.count))") {
                HStack(spacing: 8) {
                    Button("All Docs") {
                        Task { await store.loadRoamDoc(doc: nil, outline: false) }
                    }
                    Button("Plugins Guide") {
                        Task { await store.loadRoamDoc(doc: "roam.plugins", outline: false) }
                    }
                    Button("Apps Guide") {
                        Task { await store.loadRoamDoc(doc: "roam.apps", outline: false) }
                    }
                    Button("Places Guide") {
                        Task { await store.loadRoamDoc(doc: "roam.places", outline: false) }
                    }
                    if !store.client.tvKiosk {
                        Button("Apply Plugins") {
                            Task { await store.applyRoamPlugins() }
                        }
                    }
                }
                ForEach(store.roamPlugins) { plugin in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(plugin.title).font(.subheadline)
                            Text(plugin.name).font(.caption2).foregroundStyle(.secondary)
                            if let reason = plugin.reason, !reason.isEmpty {
                                Text(reason).font(.caption2).foregroundStyle(.orange)
                            }
                        }
                        Spacer()
                        Button("Docs") {
                            Task { await store.loadRoamDoc(doc: plugin.name, outline: false) }
                        }
                        if plugin.required {
                            Text("Required").font(.caption2)
                        } else if !store.client.tvKiosk && plugin.verdict != 2 && plugin.verdict != 3 && plugin.verdict != 4 {
                            Button(plugin.enabled ? "Disable" : "Enable") {
                                Task { await store.toggleRoamPlugin(name: plugin.name, enabled: !plugin.enabled) }
                            }
                        }
                    }
                }
                if let doc = store.roamDocPreview {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(store.roamDocTitle ?? "Docs").font(.caption).bold()
                            Spacer()
                            if store.roamDocTitle != "index" {
                                Button(store.roamDocOutline ? "Full" : "Outline") {
                                    if let title = store.roamDocTitle {
                                        Task { await store.loadRoamDoc(doc: title, outline: !store.roamDocOutline) }
                                    }
                                }
                                .font(.caption2)
                            }
                        }
                        ForEach(Array(doc.docs.prefix(12))) { entry in
                            Button("\(entry.id) (\(entry.state)) — \(entry.title)") {
                                Task { await store.loadRoamDoc(doc: entry.id, outline: false) }
                            }
                            .font(.caption2)
                        }
                        ForEach(Array(doc.headings.prefix(6)), id: \.self) { heading in
                            Button(heading) {
                                if let title = store.roamDocTitle {
                                    let sec = heading.trimmingCharacters(in: CharacterSet(charactersIn: "# "))
                                    Task { await store.loadRoamDoc(doc: title, outline: false, section: sec) }
                                }
                            }
                            .font(.caption2)
                        }
                        Text(String(doc.body.prefix(400))).font(.caption2)
                    }
                }
            }
            Section("Roam Settings") {
                HStack(spacing: 8) {
                    Text("Start:").font(.caption)
                    ForEach(["home", "coding"], id: \.self) { target in
                        Button(target.capitalized + (store.antigravitySettings.roamStartApp == target ? " *" : "")) {
                            Task { await store.updateRoamSettings { $0.roamStartApp = target } }
                        }
                        .buttonStyle(.bordered)
                        .disabled(store.client.tvKiosk)
                    }
                }
                Toggle("Show All Things", isOn: Binding(
                    get: { store.antigravitySettings.roamShowAllThings },
                    set: { val in Task { await store.updateRoamSettings { $0.roamShowAllThings = val } } }
                ))
                .disabled(store.client.tvKiosk)
                HStack(spacing: 6) {
                    Text("Detail:").font(.caption)
                    ForEach(1...4, id: \.self) { lvl in
                        Button("\(lvl)" + (store.antigravitySettings.roamTranscriptDetailLevel == lvl ? "*" : "")) {
                            Task { await store.updateRoamSettings { $0.roamTranscriptDetailLevel = lvl } }
                        }
                        .buttonStyle(.bordered)
                        .disabled(store.client.tvKiosk)
                    }
                }
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Text("Zoom:").font(.caption)
                        ForEach([75, 100, 125, 150, 175], id: \.self) { pct in
                            Button("\(pct)%" + (store.antigravitySettings.roamTextZoomPct == pct ? "*" : "")) {
                                Task { await store.updateRoamSettings { $0.roamTextZoomPct = pct } }
                            }
                            .buttonStyle(.bordered)
                            .disabled(store.client.tvKiosk)
                        }
                    }
                }
                Toggle("Place Inherit Default", isOn: Binding(
                    get: { store.antigravitySettings.roamPlaceInheritDefault },
                    set: { val in Task { await store.updateRoamSettings { $0.roamPlaceInheritDefault = val } } }
                ))
                .disabled(store.client.tvKiosk)
                Toggle("Canvas Follow", isOn: Binding(
                    get: { store.antigravitySettings.roamCanvasFollowEnabled },
                    set: { val in Task { await store.updateRoamSettings { $0.roamCanvasFollowEnabled = val } } }
                ))
                .disabled(store.client.tvKiosk)
                Toggle("A2A Enabled", isOn: Binding(
                    get: { store.antigravitySettings.roamA2aEnabled },
                    set: { val in Task { await store.updateRoamSettings { $0.roamA2aEnabled = val } } }
                ))
                .disabled(store.client.tvKiosk)
                Toggle("Widgets Sandbox Only", isOn: Binding(
                    get: { store.antigravitySettings.roamWidgetsSandboxOnly },
                    set: { val in Task { await store.updateRoamSettings { $0.roamWidgetsSandboxOnly = val } } }
                ))
                .disabled(store.client.tvKiosk)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Text("Backup:").font(.caption)
                        ForEach(["disabled", "local_dir", "relay_encrypted"], id: \.self) { target in
                            Button(target + (store.antigravitySettings.roamBackupTarget == target ? " *" : "")) {
                                Task { await store.updateRoamSettings { $0.roamBackupTarget = target } }
                            }
                            .buttonStyle(.bordered)
                            .disabled(store.client.tvKiosk)
                        }
                    }
                }
            }
            Section("Craft Your Sharbh (12 Steps)") {
                let step = Int(store.roamOnboarding?.currentStep ?? 0) + 1
                let mask = store.roamOnboarding?.completedMask ?? 0
                Text("Step \(min(step, 12))/12 · mask=\(String(mask, radix: 16))")
                    .font(.caption)
                if !store.client.tvKiosk {
                    HStack(spacing: 8) {
                        Button("Complete Step") {
                            Task { await store.completeRoamOnboardingStep() }
                        }
                        Button("Reset") {
                            Task { await store.resetRoamOnboarding() }
                        }
                    }
                }
            }
        }
        .navigationTitle("Roam")
        .task { await store.refreshRoam() }
    }
}
