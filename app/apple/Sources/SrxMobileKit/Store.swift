import Combine
import CryptoKit
import Foundation

/// Observable application state binding `SrxMobileBridge`, `GatewayClient`, and Keychain.
@MainActor
public final class SharbhStore: ObservableObject {
    public let bridge: SrxMobileBridge
    public let client: GatewayClient
    public let keychain: SrxKeychainStore

    @Published public var themeId: SrxThemeId = .sharbhDark
    @Published public var cvdSafe: Bool = false
    @Published public var morphMode: SrxMorphSliderMode = .auto
    @Published public var morphTelemetry: SrxMorphTelemetry
    @Published public var daemonConnected: Bool = false
    @Published public var selectedDiffWorktreeId: String?
    @Published public var lastErrorMessage: String?

    @Published public var worktrees: [WorktreeRecord] = []
    @Published public var runs: [RunRecord] = []
    @Published public var sessions: [LiveSessionInfo] = []
    @Published public var approvals: [PendingApprovalRecord] = []
    @Published public var gates: [GateRecord] = []
    @Published public var pairs: [PairedDeviceRecord] = []
    @Published public var planItems: [PlanListItem] = []
    @Published public var planMermaid: String = ""
    @Published public var swarmEvents: [SwarmEventRecord] = []
    @Published public var chatSessions: [ChatSessionRecord] = []
    @Published public var showArchivedSessions: Bool = false
    @Published public var activeChatDetail: ChatSessionDetailResp?
    @Published public var selectedChatSessionId: String?
    @Published public var btwAnswer: String?
    @Published public var timelineQuery: String = ""
    @Published public var pinnedIds: [String] = []
    @Published public var diffComments: [DiffCommentRecord] = []
    @Published public var machines: [MachineRecord] = []
    @Published public var hostProfiles: [HostProfile] = []
    @Published public var settings: MobileSettingsState = MobileSettingsState()
    @Published public var providerCatalog: [ProviderCatalogItem] = []
    @Published public var runtimeSettings: GatewaySettingsResp?
    @Published public var lastExportSummary: String?
    @Published public var authAccounts: [AuthAccountSummaryDto] = []
    @Published public var lastSseEventId: String?
    @Published public var lastVoiceStatus: String?
    @Published public var pairedDeviceId: String?
    @Published public var threads: [ThreadRecord] = []
    @Published public var activeThreadId: String?
    @Published public var threadCheckpoints: [ThreadCheckpointRecord] = []
    @Published public var threadQueue: [ThreadQueueItem] = []
    @Published public var lastPrDraft: WorktreePrDraftResp?
    @Published public var antigravitySettings: AntigravitySettings = AntigravitySettings()
    @Published public var antigravityProjectScoped: Bool = false
    @Published public var subagents: [SubagentItem] = []
    @Published public var schedules: [ScheduleItem] = []
    @Published public var customizations: CustomizationList = CustomizationList()
    @Published public var pluginsSafeMode: Bool = false
    @Published public var plugins: [PluginSummary] = []
    @Published public var pluginSlots: [PluginUiSlotSummary] = []
    @Published public var lastLearnDraft: LearnDraft?
    @Published public var browserSnapshot: BrowserSnapshot?
    @Published public var usageSummary: UsageSummary?
    @Published public var pendingQuestion: AskQuestionCard?
    @Published public var deltaSnapshot: DeltaSnapshotResponse?

    public var pendingDeviceApprovalCount: Int {
        pairs.filter { !$0.revoked && !$0.approved }.count
    }

    private static let t3Providers = ["claude", "codex", "opencode", "cursor", "grok", "antigravity", "local"]

    private var sseTask: Task<Void, Never>?

    public init(
        baseUrl: String = "http://127.0.0.1:7840",
        token: String = "",
        tvKiosk: Bool = false,
        bridge: SrxMobileBridge = SrxMobileBridge(),
        keychain: SrxKeychainStore = SrxKeychainStore()
    ) {
        self.bridge = bridge
        self.keychain = keychain
        self.morphTelemetry = SrxMorphTelemetry.currentHost(tvKiosk: tvKiosk)
        self.client = GatewayClient(baseUrl: baseUrl, token: token, tvKiosk: tvKiosk)
    }

    public var activeMorphIntent: SrxMorphEffectIntent {
        SrxMorphPolicy.evaluate(mode: morphMode, telemetry: morphTelemetry)
    }

    public func setMorphMode(_ next: SrxMorphSliderMode) {
        if client.tvKiosk {
            return
        }
        morphMode = next
    }

    public func updateMorphTelemetry(refreshHz: Int? = nil, reduceMotion: Bool? = nil) {
        let nextRefresh = refreshHz ?? morphTelemetry.refreshHz
        let nextReduceMotion = reduceMotion ?? morphTelemetry.reduceMotion
        morphTelemetry = SrxMorphTelemetry.currentHost(
            refreshHz: nextRefresh,
            reduceMotion: nextReduceMotion,
            tvKiosk: client.tvKiosk
        )
    }

    deinit {
        sseTask?.cancel()
    }

    public func handleLifecycle(_ phase: SrxLifecyclePhase) {
        do {
            try bridge.setLifecycle(phase)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func updateConnection(baseUrl: String, token: String, persistInKeychain: Bool = false) async {
        client.baseUrl = baseUrl
        client.token = token
        if persistInKeychain && !token.isEmpty {
            try? keychain.storeToken(account: "gateway", token: token)
        }
        await refresh()
        startSse()
    }

    public nonisolated static func nextWorktreeCardState(_ current: String) -> String {
        switch current {
        case "todo":
            return "in-progress"
        case "in-progress":
            return "in-review"
        case "in-review":
            return "completed"
        default:
            return "todo"
        }
    }

    public func refresh() async {
        do {
            let health = try await client.health()
            let connected = (health["daemon_connected"] as? Bool) == true
            daemonConnected = connected
            guard connected, !client.token.isEmpty else { return }

            async let wt = client.listWorktrees()
            async let rn = client.listRuns()
            async let ss = client.listSessions()
            async let ap = client.listApprovals()
            async let pr = client.listPairs()

            let (worktreesRes, runsRes, sessionsRes, approvalsRes, pairsRes) = try await (wt, rn, ss, ap, pr)
            worktrees = worktreesRes
            runs = runsRes
            sessions = sessionsRes
            approvals = approvalsRes
            pairs = pairsRes
            var allGates: [GateRecord] = []
            for run in runsRes {
                if allGates.count >= 128 { break }
                if let runGates = try? await client.listGates(runId: run.id) {
                    allGates.append(contentsOf: runGates)
                }
            }
            gates = Array(allGates.prefix(128))
            if let planResp = try? await client.listPlanItems() {
                planItems = planResp.items
            }
            if let graphResp = try? await client.planGraph() {
                planMermaid = graphResp.mermaid
            }
            if let chats = try? await client.listChatSessions(includeArchived: showArchivedSessions) {
                chatSessions = chats
            }
            if let pinResp = try? await client.getPins() {
                pinnedIds = pinResp.pinnedIds
            }
            if let comments = try? await client.listDiffComments() {
                diffComments = comments
            }
            if let hostList = try? await client.listMachines() {
                machines = hostList
            }
            lastErrorMessage = nil
        } catch {
            daemonConnected = false
            lastErrorMessage = error.localizedDescription
        }
    }

    public func startSse() {
        sseTask?.cancel()
        guard !client.token.isEmpty else { return }
        sseTask = Task { [weak self] in
            guard let self else { return }
            var backoffNs: UInt64 = 1_000_000_000
            let maxBackoffNs: UInt64 = 30_000_000_000
            while !Task.isCancelled {
                do {
                    for try await snapshot in self.client.connectSse(lastEventId: self.lastSseEventId) {
                        if Task.isCancelled { break }
                        backoffNs = 1_000_000_000
                        self.daemonConnected = true
                        self.worktrees = snapshot.worktrees
                        self.runs = snapshot.runs
                        self.sessions = snapshot.sessions
                        self.approvals = snapshot.approvals
                        if !snapshot.planItems.isEmpty || !self.planItems.isEmpty {
                            self.planItems = snapshot.planItems
                        }
                        if !snapshot.planMermaid.isEmpty {
                            self.planMermaid = snapshot.planMermaid
                        }
                        if !snapshot.swarmEvents.isEmpty {
                            self.swarmEvents = snapshot.swarmEvents
                        }
                    }
                } catch {
                    if !Task.isCancelled {
                        self.daemonConnected = false
                    }
                }
                if Task.isCancelled { break }
                try? await Task.sleep(nanoseconds: backoffNs)
                backoffNs = min(backoffNs * 2, maxBackoffNs)
            }
        }
    }

    public func sendChatPrompt(sessionId: String, prompt: String, btw: Bool = false) async {
        do {
            let resp = try await client.sendChatPrompt(sessionId: sessionId, prompt: prompt, btw: btw)
            if btw {
                btwAnswer = resp.assistantText
            } else {
                btwAnswer = nil
                await openChatSession(sessionId: sessionId)
            }
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func sendVoiceCheck(sessionId: String?, transcript: String) async {
        do {
            let resp = try await client.voiceSession(
                sessionId: sessionId,
                action: "dictate",
                transcriptUtf8: transcript
            )
            if let reason = resp.blockedReason, !reason.isEmpty {
                lastVoiceStatus = "Blocked: \(reason)"
            } else if resp.requiresConfirmation {
                lastVoiceStatus = "Confirm: \(resp.sanitizedTranscript)"
            } else {
                lastVoiceStatus = "\(resp.status): \(resp.sanitizedTranscript)"
            }
        } catch {
            lastVoiceStatus = error.localizedDescription
        }
    }

    public func togglePin(sessionId: String) async {
        do {
            let resp = try await client.syncPins(action: 2, sessionIds: [sessionId])
            pinnedIds = resp.pinnedIds
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func reorderPins(fromOffsets: IndexSet, toOffset: Int) async {
        var next = pinnedIds
        let validOffsets = IndexSet(fromOffsets.filter { $0 >= 0 && $0 < next.count })
        guard !validOffsets.isEmpty else { return }
        let moving = validOffsets.sorted().map { next[$0] }
        for idx in validOffsets.sorted(by: >) {
            next.remove(at: idx)
        }
        let adjusted = min(max(0, toOffset - validOffsets.filter { $0 < toOffset }.count), next.count)
        next.insert(contentsOf: moving, at: adjusted)
        pinnedIds = next
        if let resp = try? await client.syncPins(action: 1, sessionIds: next) {
            pinnedIds = resp.pinnedIds
        }
    }

    public func createChatSession(agentMode: String = "Build") async {
        do {
            let created = try await client.createChatSession(agentMode: agentMode)
            selectedChatSessionId = created.sessionId
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func openChatSession(sessionId: String) async {
        selectedChatSessionId = sessionId
        if let detail = try? await client.getChatSession(sessionId: sessionId) {
            activeChatDetail = detail
        }
    }

    public func revertChat(sessionId: String, phase: Int) async {
        do {
            _ = try await client.revertChat(sessionId: sessionId, phase: phase)
            await openChatSession(sessionId: sessionId)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func compactChat(sessionId: String) async {
        do {
            _ = try await client.compactChat(sessionId: sessionId)
            await openChatSession(sessionId: sessionId)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func interruptChat(sessionId: String) async {
        do {
            try await client.interruptChat(sessionId: sessionId)
            lastExportSummary = "Interrupted \(sessionId)"
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func exportChat(sessionId: String) async {
        do {
            let exp = try await client.exportChatSession(sessionId: sessionId)
            lastExportSummary = "sanitized=\(exp.sanitized) nodes=\(exp.nodes.count) sha256=\(exp.sha256Hex.prefix(12))"
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func importChat(snapshotJson: String) async {
        guard let data = snapshotJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            lastErrorMessage = "Invalid snapshot JSON."
            return
        }
        do {
            let imported = try await client.importChatSession(snapshot: obj)
            selectedChatSessionId = imported.sessionId
            await openChatSession(sessionId: imported.sessionId)
            await refresh()
            lastExportSummary = "Imported \(imported.sessionId) (tainted)"
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func archiveChat(sessionId: String) async {
        do {
            try await client.deleteChatSession(sessionId: sessionId)
            selectedChatSessionId = nil
            activeChatDetail = nil
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func renameChat(sessionId: String, title: String) async {
        do {
            let updated = try await client.updateChatSession(sessionId: sessionId, title: title)
            lastExportSummary = "Renamed \(updated.sessionId) -> \(updated.title)"
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func unarchiveChat(sessionId: String) async {
        do {
            let restored = try await client.updateChatSession(sessionId: sessionId, archived: false)
            selectedChatSessionId = restored.sessionId
            await openChatSession(sessionId: restored.sessionId)
            await refresh()
            lastExportSummary = "Restored \(restored.sessionId)"
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func setChatAgentMode(sessionId: String, agentMode: String) async {
        do {
            let updated = try await client.updateChatSession(sessionId: sessionId, agentMode: agentMode)
            lastExportSummary = "Mode \(updated.sessionId) -> \(updated.agentMode)"
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func toggleShowArchivedSessions() async {
        showArchivedSessions.toggle()
        await refresh()
    }

    public func moveChat(sessionId: String, targetRepoId: String) async {
        do {
            try await client.moveChatSession(sessionId: sessionId, targetRepoId: targetRepoId)
            lastExportSummary = "Moved \(sessionId) -> \(targetRepoId)"
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func cancelInbox(sessionId: String, inboxId: Int64) async {
        do {
            try await client.cancelChatInbox(sessionId: sessionId, inboxId: inboxId)
            await openChatSession(sessionId: sessionId)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func switchHostProfile(_ profile: HostProfile) async {
        if !hostProfiles.contains(where: { $0.id == profile.id }) {
            hostProfiles.append(profile)
        }
        await updateConnection(baseUrl: profile.baseUrl, token: client.token, persistInKeychain: false)
        lastExportSummary = "Switched host -> \(profile.label)"
    }

    public func forkChat(sessionId: String) async {
        do {
            let forked = try await client.createChatSession(parentSessionId: sessionId)
            selectedChatSessionId = forked.sessionId
            await openChatSession(sessionId: forked.sessionId)
            await refresh()
            lastExportSummary = "Forked \(sessionId) -> \(forked.sessionId)"
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func registerAuthProvider(provider: String, label: String, keyringRef: String) async {
        do {
            let resp = try await client.registerAuthProvider(
                provider: provider,
                label: label,
                keyringRef: keyringRef
            )
            authAccounts = resp.accounts
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func switchAuthProvider(provider: String, label: String) async {
        do {
            let resp = try await client.switchAuthProvider(provider: provider, label: label)
            authAccounts = resp.accounts
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func logoutAuthProvider(provider: String, label: String) async {
        do {
            let resp = try await client.logoutAuthProvider(provider: provider, label: label)
            authAccounts = resp.accounts
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshAuthProviders() async {
        if let resp = try? await client.listAuthProviders() {
            authAccounts = resp.accounts
        }
    }

    public func manageMachine(action: String, label: String, transport: String, host: String) async {
        do {
            machines = try await client.manageMachine(action: action, label: label, transport: transport, host: host)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshModelsCatalog() async {
        if let catalog = try? await client.fetchModelsCatalog() {
            providerCatalog = catalog.providers
        }
    }

    public func refreshRuntimeSettings() async {
        if let snapshot = try? await client.fetchSettingsSnapshot() {
            runtimeSettings = snapshot
            settings.compactionBufferPct = snapshot.compactionBufferPct
        }
    }

    public func addDiffComment(filePath: String, contentHash: String, lineStart: Int, lineEnd: Int, body: String) async {
        do {
            _ = try await client.addDiffComment(
                filePath: filePath,
                contentHash: contentHash,
                lineStart: lineStart,
                lineEnd: lineEnd,
                body: body
            )
            if let comments = try? await client.listDiffComments() {
                diffComments = comments
            }
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func resolveDiffComment(annotationId: String, resolved: Bool) async {
        do {
            try await client.resolveDiffComment(annotationId: annotationId, resolved: resolved)
            if let comments = try? await client.listDiffComments() {
                diffComments = comments
            }
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func addHostProfile(label: String, baseUrl: String, deviceId: String? = nil) {
        let profile = HostProfile(label: label, baseUrl: baseUrl, deviceId: deviceId)
        hostProfiles.append(profile)
    }

    public func decideApproval(id: String, allow: Bool, requireBiometric: Bool = true) async {
        do {
            if allow && requireBiometric {
                try await keychain.authenticateBiometric(reason: "Approve protected Sharbh agent action")
            }
            if let deviceId = pairedDeviceId, !deviceId.isEmpty,
               let pubHex = try? keychain.publicKeyHex()
            {
                let hasBadField: (String) -> Bool = { field in
                    field.isEmpty || field.contains("|") || field.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
                }
                if hasBadField(id) || hasBadField(deviceId) {
                    lastErrorMessage = "Invalid approval identifier or device ID."
                    return
                }
                let nonce = UUID().uuidString
                let msg = Data("srx-approve-v1|\(id)|\(allow)|\(deviceId)|\(nonce)".utf8)
                let sig = try keychain.signWithSecureEnclave(msg)
                let sigHex = sig.map { String(format: "%02x", $0) }.joined()
                _ = try await client.decideApprovalSigned(
                    approvalId: id,
                    allow: allow,
                    deviceId: deviceId,
                    nonce: nonce,
                    keyAlg: "p256",
                    pubkeyHex: pubHex,
                    signatureHex: sigHex,
                    biometricVerified: allow && requireBiometric
                )
            } else {
                _ = try await client.decideApproval(approvalId: id, allow: allow)
            }
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    // MARK: - T3 Code Thread Hub Actions (`FF-189`..`FF-194`)

    public func refreshThreads() async {
        do {
            let list = try await client.listThreads()
            threads = list
            if let active = activeThreadId, !threads.contains(where: { $0.id == active }) {
                activeThreadId = nil
            }
            if activeThreadId == nil {
                activeThreadId = threads.first?.id
            }
            await refreshActiveThreadDetails()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshActiveThreadDetails() async {
        guard let tid = activeThreadId else {
            threadCheckpoints = []
            threadQueue = []
            return
        }
        do {
            async let cps = client.listThreadCheckpoints(threadId: tid)
            async let q = client.listThreadQueue(threadId: tid)
            let (cpRes, qRes) = try await (cps, q)
            threadCheckpoints = cpRes
            threadQueue = qRes
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createThread(title: String) async {
        do {
            let t = try await client.createThread(
                title: title,
                provider: settings.defaultThreadProvider,
                model: "default",
                envMode: settings.defaultThreadEnvMode,
                worktreeId: worktrees.first?.id
            )
            threads.append(t)
            activeThreadId = t.id
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func cycleActiveThreadProvider() async {
        guard let tid = activeThreadId, let current = threads.first(where: { $0.id == tid }) else { return }
        let idx = Self.t3Providers.firstIndex(of: current.provider) ?? 0
        let next = Self.t3Providers[(idx + 1) % Self.t3Providers.count]
        do {
            let updated = try await client.switchThreadModel(threadId: tid, provider: next, model: "default")
            if let pos = threads.firstIndex(where: { $0.id == updated.id }) {
                threads[pos] = updated
            }
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func sendThreadPrompt(mode: String? = nil, prompt: String) async {
        guard let tid = activeThreadId else { return }
        let resolvedMode = mode ?? settings.defaultPromptDelivery
        do {
            _ = try await client.queueThreadPrompt(threadId: tid, mode: resolvedMode, prompt: prompt)
            await refreshThreads()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func handoffActiveThread() async {
        guard let tid = activeThreadId, let current = threads.first(where: { $0.id == tid }) else { return }
        let idx = Self.t3Providers.firstIndex(of: current.provider) ?? 0
        let next = Self.t3Providers[(idx + 1) % Self.t3Providers.count]
        do {
            let resp = try await client.handoffThread(sourceThreadId: tid, targetProvider: next)
            activeThreadId = resp.targetThread.id
            await refreshThreads()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func saveActiveThreadCheckpoint(label: String = "mobile checkpoint") async {
        guard let tid = activeThreadId, let current = threads.first(where: { $0.id == tid }) else { return }
        do {
            _ = try await client.createThreadCheckpoint(threadId: tid, turnIndex: current.turnCount + 1, label: label)
            await refreshThreads()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func revertThreadCheckpoint(checkpointId: String, expectedTreeOid: String) async {
        guard let tid = activeThreadId else { return }
        do {
            _ = try await client.revertThreadCheckpoint(
                threadId: tid,
                checkpointId: checkpointId,
                revertFiles: true,
                expectedTreeOid: expectedTreeOid
            )
            await refreshThreads()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func archiveActiveThread() async {
        guard let tid = activeThreadId else { return }
        do {
            _ = try await client.archiveThread(threadId: tid)
            await refreshThreads()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func commitWorktree(worktreeId: String, message: String) async {
        do {
            _ = try await client.commitWorktree(worktreeId: worktreeId, message: message)
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func pushWorktree(worktreeId: String, remote: String = "origin") async {
        do {
            _ = try await client.pushWorktree(worktreeId: worktreeId, remote: remote)
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func draftWorktreePr(worktreeId: String) async {
        do {
            lastPrDraft = try await client.draftWorktreePr(
                worktreeId: worktreeId,
                baseBranch: settings.defaultPrBaseBranch
            )
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func approveDevice(deviceId: String) async {
        do {
            _ = try await client.approvePairDevice(deviceId: deviceId)
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshAde() async {
        if let u = try? await client.fetchUsageSummary() { usageSummary = u }
        if let sa = try? await client.listSubagents() { subagents = sa }
        if let sc = try? await client.listSchedules() { schedules = sc }
        if let c = try? await client.listCustomizations() { customizations = c }
        if let pl = try? await client.listPlugins() {
            pluginsSafeMode = pl.safeMode
            plugins = pl.plugins
        }
        if let sl = try? await client.listPluginSlots() { pluginSlots = sl.slots }
        if let s = try? await client.getAntigravitySettings() {
            antigravitySettings = s
            syncT3Settings(from: s)
        }
    }

    private static func sha256LowerHex(_ input: String) -> String {
        SHA256.hash(data: Data(input.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public func approvePlugin(_ plugin: PluginSummary) async {
        guard !client.tvKiosk, !pluginsSafeMode else { return }
        do {
            let repoRootHashHex = Self.sha256LowerHex(client.baseUrl)
            let capabilitySetSha256 = "sha256:\(Self.sha256LowerHex("\(plugin.pluginId):\(plugin.bundleCasDigest)"))"
            _ = try await client.approvePlugin(
                repoRootHashHex: repoRootHashHex,
                pluginId: plugin.pluginId,
                bundleCasDigest: plugin.bundleCasDigest,
                capabilitySetSha256: capabilitySetSha256,
                approvalSurface: "Mobile",
                approvedBy: pairedDeviceId ?? "apple-operator"
            )
            await refreshAde()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func enablePlugin(id: String) async {
        do {
            _ = try await client.enablePlugin(id: id)
            await refreshAde()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func disablePlugin(id: String) async {
        do {
            _ = try await client.disablePlugin(id: id)
            await refreshAde()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func revokePlugin(id: String, reason: String = "mobile-revoke") async {
        do {
            _ = try await client.revokePlugin(id: id, reason: reason)
            await refreshAde()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func removePlugin(id: String) async {
        do {
            _ = try await client.removePlugin(id: id)
            await refreshAde()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func syncT3Settings(from s: AntigravitySettings) {
        settings.defaultThreadProvider = s.defaultThreadProvider
        settings.defaultThreadEnvMode = s.defaultThreadEnvMode
        settings.defaultPromptDelivery = s.defaultPromptDelivery
        settings.autoCheckpointPerTurn = s.autoCheckpointPerTurn
        settings.defaultPrBaseBranch = s.defaultPrBaseBranch
        settings.t3UntrustedHooksBlocked = s.t3UntrustedHooksBlocked
        settings.requireApprovalForNewDevices = s.requireApprovalForNewDevices
        settings.showByoQuotaTelemetry = s.showByoQuotaTelemetry
        settings.controlPlanePort = s.controlPlanePort
        settings.controlPlanePortOffset = s.controlPlanePortOffset
    }

    public func saveT3Settings() async {
        antigravitySettings.defaultThreadProvider = settings.defaultThreadProvider
        antigravitySettings.defaultThreadEnvMode = settings.defaultThreadEnvMode
        antigravitySettings.defaultPromptDelivery = settings.defaultPromptDelivery
        antigravitySettings.autoCheckpointPerTurn = settings.autoCheckpointPerTurn
        antigravitySettings.defaultPrBaseBranch = settings.defaultPrBaseBranch
        antigravitySettings.t3UntrustedHooksBlocked = settings.t3UntrustedHooksBlocked
        antigravitySettings.requireApprovalForNewDevices = settings.requireApprovalForNewDevices
        antigravitySettings.showByoQuotaTelemetry = settings.showByoQuotaTelemetry
        antigravitySettings.controlPlanePort = settings.controlPlanePort
        antigravitySettings.controlPlanePortOffset = settings.controlPlanePortOffset
        await saveAntigravitySettings()
    }

    public func saveAntigravitySettings() async {
        do {
            let updated = try await client.updateAntigravitySettings(
                antigravitySettings,
                projectScoped: antigravityProjectScoped
            )
            antigravitySettings = updated
            syncT3Settings(from: updated)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshDelta() async {
        do {
            deltaSnapshot = try await client.fetchDeltaSnapshot()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func forkDeltaWorktree(name: String, fromOpId: UInt64 = 0, threadId: String = "thread-main") async {
        do {
            _ = try await client.forkDeltaWorktree(name: name, fromOpId: fromOpId, threadId: threadId)
            await refreshDelta()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func switchDeltaWorktree(worktreeId: String) async {
        do {
            _ = try await client.switchDeltaWorktree(worktreeId: worktreeId)
            await refreshDelta()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func rewindDelta(worktreeId: String, targetOpId: UInt64) async {
        do {
            _ = try await client.rewindDelta(worktreeId: worktreeId, targetOpId: targetOpId)
            await refreshDelta()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func resolveDeltaComment(id: UInt64, resolved: Bool = true) async {
        do {
            _ = try await client.resolveDeltaComment(id: id, resolved: resolved)
            await refreshDelta()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }
}
