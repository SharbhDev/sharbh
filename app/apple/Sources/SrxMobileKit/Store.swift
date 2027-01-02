import Combine
import CryptoKit
import Foundation

/// Canonical color-mode preference matching `srx_kit::ThemePolarityMode` (`system` by default).
public enum SrxThemePolarityMode: String, CaseIterable, Identifiable, Sendable {
    case system
    case light
    case dark

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }
}

/// Observable application state binding `SrxMobileBridge`, `GatewayClient`, and Keychain.
@MainActor
public final class SharbhStore: ObservableObject {
    public let bridge: SrxMobileBridge
    public let client: GatewayClient
    public let keychain: SrxKeychainStore

    @Published public var themePolarity: SrxThemePolarityMode = .system
    @Published public var themeId: SrxThemeId = .sharbhDark
    @Published public var cvdSafe: Bool = false
    @Published public var density: SrxUiDensity = .normal
    @Published public var appearance: SrxMobileAppearanceDto
    @Published public var themeCatalog: [SrxMobileThemeEntry] = []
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
    @Published public var orcaTasks: [TaskRecord] = []
    @Published public var orcaDispatches: [DispatchRecord] = []
    @Published public var inboxPreview: String = ""
    @Published public var orcaNotice: String?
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
    @Published public var meshStatus: MeshStatusResponse?
    @Published public var meshPeers: [MeshPeerDto] = []
    @Published public var identityStatus: IdentityStatusResponse?
    @Published public var identityDevices: [IdentityDeviceDto] = []
    @Published public var identityRecoverySummary: IdentityRecoveryExportResponse?
    @Published public var identityFederationBindings: [FederatedAttestationRecordDto] = []
    @Published public var identityProfiles: [IdentityProfileSummaryDto] = []
    @Published public var identityRotationChecklist: [String] = []
    @Published public var ideState: IdeStateSummary?
    @Published public var lastIdeImport: IdeImportResult?
    @Published public var lastLearnDraft: LearnDraft?
    @Published public var browserSnapshot: BrowserSnapshot?
    @Published public var usageSummary: UsageSummary?
    @Published public var pendingQuestion: AskQuestionCard?
    @Published public var deltaSnapshot: DeltaSnapshotResponse?
    @Published public var quotaSummary: QuotaSummaryDto?
    @Published public var poolStatus: PoolStatusDto?
    @Published public var quotaRotationNotice: QuotaFormatting.QuotaRotationNotice?
    private var lastActiveQuotaAccount: (provider: String, fp: String, label: String)?
    @Published public var workspaceFiles: [WorkspaceFileListItemDto] = []
    @Published public var statusBanner: String?
    @Published public var terminalPausedForBackground: Bool = false
    @Published public var selectedFileContent: WorkspaceFileReadResponse?
    @Published public var activeMediaBlob: MediaBlobHandle?
    @Published public var browserUrlInput: String = "http://127.0.0.1:3000"
    @Published public var bgTasksSummary: BgTasksSummaryDto?
    @Published public var workerHealth: WorkerHealthDto?
    @Published public var lastMediaMeta: MediaOpenRespDto?
    @Published public var roamPlaces: [RoamPlaceDto] = []
    @Published public var selectedRoamPlaceId: String = "global"
    @Published public var showArchivedRoamPlaces: Bool = false
    @Published public var roamThings: [RoamThingDto] = []
    @Published public var roamInbox: [RoamInboxItemDto] = []
    @Published public var roamPlugins: [RoamPluginRowDto] = []
    @Published public var roamInvites: [RoamInviteDto] = []
    @Published public var roamStepsInfo: RoamStepsInfoDto?
    @Published public var roamOnboarding: RoamOnboardingDto?
    @Published public var roamCanvasOps: [RoamCanvasOpDto] = []
    @Published public var roamSearchHits: [RoamMessageHitDto] = []
    @Published public var roamPresence: [RoamPresenceDto] = []
    @Published public var roamDocPreview: RoamDocsRespDto?
    @Published public var roamDocTitle: String?
    @Published public var roamDocOutline: Bool = false
    @Published public var hostDiscovery: HostDiscoveryStatusDto?
    @Published public var hostUsageRollup: HostUsageRollupRespDto?
    @Published public var chromeScroll: SrxMobileChromeScrollState = SrxMobileChromeScrollState()

    public var isChromeCollapsed: Bool {
        chromeScroll.barsCollapsed && approvals.isEmpty && !client.tvKiosk
    }

    public var pendingDeviceApprovalCount: Int {
        pairs.filter { !$0.revoked && !$0.approved }.count
    }

    private static let t3Providers = ["claude", "codex", "opencode", "cursor", "grok", "antigravity", "local"]

    private static let morphModeDefaultsKey = "srx.morph.mode"
    private let defaults: UserDefaults
    private var sseTask: Task<Void, Never>?
    private var trackedMediaTempFiles: Set<URL> = []
    private var activeTerminalSocket: TerminalSocket?

    public init(
        baseUrl: String = "http://127.0.0.1:7840",
        token: String = "",
        tvKiosk: Bool = false,
        bridge: SrxMobileBridge = SrxMobileBridge(),
        keychain: SrxKeychainStore = SrxKeychainStore(),
        defaults: UserDefaults = .standard
    ) {
        self.bridge = bridge
        self.keychain = keychain
        self.defaults = defaults
        self.morphTelemetry = SrxMorphTelemetry.currentHost(tvKiosk: tvKiosk)
        self.morphMode = tvKiosk
            ? .auto
            : SrxMorphSliderMode.fromWireKey(defaults.string(forKey: Self.morphModeDefaultsKey))
        self.client = GatewayClient(baseUrl: baseUrl, token: token, tvKiosk: tvKiosk)
        var initWarnings: [String] = []
        do {
            try bridge.setSurface(tvKiosk: tvKiosk)
        } catch {
            initWarnings.append("Surface init: \(error.localizedDescription)")
        }
        do {
            let initial = try bridge.getAppearance()
            self.appearance = initial
            self.themeId = SrxThemeId.fromSlug(initial.themeSlug)
            self.cvdSafe = initial.cvdSafe
            self.density = initial.density
        } catch {
            initWarnings.append("Appearance fallback: \(error.localizedDescription)")
            self.appearance = SrxMobileAppearanceDto(
                themeSlug: SrxThemeId.sharbhDark.slug,
                isDark: true,
                cvdSafe: false,
                densityU8: tvKiosk ? SrxUiDensity.comfortable.rawValue : SrxUiDensity.normal.rawValue,
                densityCardPadPx: tvKiosk ? 16 : 12,
                densitySectionGapPx: tvKiosk ? 16 : 12,
                densityItemGapPx: tvKiosk ? 12 : 8,
                densityRowHPx: tvKiosk ? 44 : 36,
                touchTargetIosPt: 44,
                touchTargetAndroidDp: 48,
                tvTouchTargetPt: 64,
                fidelityU8: tvKiosk ? 2 : 3,
                cardRadiusPx: tvKiosk ? 8 : 12,
                controlRadiusPx: tvKiosk ? 8 : 10,
                innerRadiusPx: tvKiosk ? 5 : 7,
                badgeRadiusPx: tvKiosk ? 4 : 6,
                clampReason: tvKiosk ? "tv_kiosk_locked" : nil,
                bgCanvasRgba: 0,
                bgElevatedRgba: 0,
                bgRecessedRgba: 0,
                fgPrimaryRgba: 0xFFFFFFFF,
                fgMutedRgba: 0xFFFFFFFF,
                borderDefaultRgba: 0xFFFFFFFF,
                accentPrimaryRgba: 0xFFFFFFFF,
                statusPassRgba: 0xFFFFFFFF,
                statusWarnRgba: 0xFFFFFFFF,
                statusFailRgba: 0xFFFFFFFF,
                statusInfoRgba: 0xFFFFFFFF,
                capsuleCedarBgRgba: 0,
                capsuleCedarFgRgba: 0xFFFFFFFF,
                capsuleCedarBorderRgba: 0xFFFFFFFF,
                capsuleTaintedBgRgba: 0,
                capsuleTaintedFgRgba: 0xFFFFFFFF,
                capsuleTaintedBorderRgba: 0xFFFFFFFF,
                capsuleTvBgRgba: 0,
                capsuleTvFgRgba: 0xFFFFFFFF,
                capsuleTvBorderRgba: 0xFFFFFFFF
            )
        }
        do {
            self.themeCatalog = try bridge.listThemes()
        } catch {
            initWarnings.append("Theme catalog unavailable: \(error.localizedDescription)")
        }
        if !initWarnings.isEmpty {
            self.statusBanner = initWarnings.joined(separator: " | ")
        }
    }

    public func setThemePolarity(_ mode: SrxThemePolarityMode, isSystemDark: Bool = true) {
        if client.tvKiosk {
            return
        }
        themePolarity = mode
        let wantDark: Bool
        switch mode {
        case .system: wantDark = isSystemDark
        case .light: wantDark = false
        case .dark: wantDark = true
        }
        let nextSlug = counterpartSlug(for: appearance.themeSlug, wantDark: wantDark)
        if nextSlug != appearance.themeSlug {
            applyAppearance(themeSlug: nextSlug)
        }
    }

    public func syncSystemColorScheme(isDark: Bool) {
        guard !client.tvKiosk, themePolarity == .system else { return }
        let nextSlug = counterpartSlug(for: appearance.themeSlug, wantDark: isDark)
        if nextSlug != appearance.themeSlug {
            applyAppearance(themeSlug: nextSlug)
        }
    }

    private func counterpartSlug(for slug: String, wantDark: Bool) -> String {
        if slug.hasSuffix("-dark") && !wantDark {
            let candidate = String(slug.dropLast(5)) + "-light"
            if themeCatalog.isEmpty || themeCatalog.contains(where: { $0.slug == candidate }) {
                return candidate
            }
            return SrxThemeId.sharbhLight.slug
        }
        if slug.hasSuffix("-light") && wantDark {
            let candidate = String(slug.dropLast(6)) + "-dark"
            if themeCatalog.isEmpty || themeCatalog.contains(where: { $0.slug == candidate }) {
                return candidate
            }
            return SrxThemeId.sharbhDark.slug
        }
        if slug.hasPrefix("hc-") {
            return wantDark ? SrxThemeId.hcDark.slug : SrxThemeId.hcLight.slug
        }
        return wantDark ? SrxThemeId.sharbhDark.slug : SrxThemeId.sharbhLight.slug
    }

    public func applyAppearance(
        themeSlug: String? = nil,
        cvdSafe: Bool? = nil,
        density: SrxUiDensity? = nil,
        fidelityU8: UInt8? = nil
    ) {
        let nextSlug = themeSlug ?? appearance.themeSlug
        let nextCvd = cvdSafe ?? self.cvdSafe
        let nextDensity = density ?? self.density
        do {
            let updated = try bridge.setAppearance(
                themeSlug: nextSlug,
                cvdSafe: nextCvd,
                density: nextDensity,
                fidelityU8: fidelityU8
            )
            appearance = updated
            themeId = SrxThemeId.fromSlug(updated.themeSlug)
            self.cvdSafe = updated.cvdSafe
            self.density = updated.density
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public var activeMorphIntent: SrxMorphEffectIntent {
        SrxMorphPolicy.evaluate(mode: morphMode, telemetry: morphTelemetry)
    }

    public func setMorphMode(_ next: SrxMorphSliderMode) {
        if client.tvKiosk {
            return
        }
        morphMode = next
        defaults.set(next.wireKey, forKey: Self.morphModeDefaultsKey)
        applyAppearance(fidelityU8: UInt8(activeMorphIntent.profile.rank))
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
        activeTerminalSocket?.close()
    }

    public func registerTerminalSocket(_ socket: TerminalSocket?) {
        if activeTerminalSocket !== socket {
            activeTerminalSocket?.close()
        }
        activeTerminalSocket = socket
    }

    public func pauseActiveTerminalSocket() {
        activeTerminalSocket?.close()
        activeTerminalSocket = nil
    }

    public func registerMediaTempFile(_ url: URL) {
        trackedMediaTempFiles.insert(url)
    }

    public func wipeMediaTempFiles() {
        let fm = FileManager.default
        for url in trackedMediaTempFiles {
            if fm.fileExists(atPath: url.path) {
                do {
                    try fm.removeItem(at: url)
                } catch {
                    statusBanner = "Temp media cleanup failed: \(error.localizedDescription)"
                }
            }
        }
        trackedMediaTempFiles.removeAll()
        let defaultDir = fm.temporaryDirectory.appendingPathComponent("srx-media-tmp", isDirectory: true)
        if fm.fileExists(atPath: defaultDir.path),
           let entries = try? fm.contentsOfDirectory(at: defaultDir, includingPropertiesForKeys: nil)
        {
            for entry in entries {
                try? fm.removeItem(at: entry)
            }
        }
        activeMediaBlob = nil
    }

    public func handleDeviceRevoked() {
        sseTask?.cancel()
        sseTask = nil
        pauseActiveTerminalSocket()
        wipeMediaTempFiles()
        client.token = ""
        daemonConnected = false
        statusBanner = "Device revoked; local media cache cleared"
    }

    public func handleLifecycle(_ phase: SrxLifecyclePhase) {
        do {
            try bridge.setLifecycle(phase)
        } catch {
            lastErrorMessage = error.localizedDescription
            statusBanner = error.localizedDescription
        }
        switch phase {
        case .foreground:
            terminalPausedForBackground = false
            if !client.token.isEmpty && sseTask == nil {
                startSse()
            }
        case .backgroundGrace:
            terminalPausedForBackground = true
            pauseActiveTerminalSocket()
        case .suspendNow:
            terminalPausedForBackground = true
            pauseActiveTerminalSocket()
            sseTask?.cancel()
            sseTask = nil
            wipeMediaTempFiles()
        case .networkChange:
            statusBanner = "Network changed; reconnecting event stream"
        }
    }

    public func updateConnection(baseUrl: String, token: String, persistInKeychain: Bool = false) async {
        client.baseUrl = baseUrl
        client.token = token
        if persistInKeychain && !token.isEmpty {
            do {
                try keychain.storeToken(account: "gateway", token: token)
            } catch {
                statusBanner = "Keychain save failed: \(error.localizedDescription)"
            }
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
                do {
                    allGates.append(contentsOf: try await client.listGates(runId: run.id))
                } catch {
                    statusBanner = "Gates refresh degraded: \(error.localizedDescription)"
                }
            }
            gates = Array(allGates.prefix(128))
            var allTasks: [TaskRecord] = []
            for run in runsRes {
                if allTasks.count >= 128 { break }
                do {
                    allTasks.append(contentsOf: try await client.listTasks(runId: run.id))
                } catch {
                    statusBanner = "Tasks refresh degraded: \(error.localizedDescription)"
                }
            }
            orcaTasks = Array(allTasks.prefix(128))
            var allDispatches: [DispatchRecord] = []
            for run in runsRes {
                if allDispatches.count >= 128 { break }
                do {
                    allDispatches.append(contentsOf: try await client.listWorkers(runId: run.id))
                } catch {
                    statusBanner = "Workers refresh degraded: \(error.localizedDescription)"
                }
            }
            orcaDispatches = Array(allDispatches.prefix(128))
            do { planItems = try await client.listPlanItems().items } catch {
                statusBanner = "Plan items unavailable: \(error.localizedDescription)"
            }
            do { planMermaid = try await client.planGraph().mermaid } catch {
                statusBanner = "Plan graph unavailable: \(error.localizedDescription)"
            }
            do {
                chatSessions = try await client.listChatSessions(includeArchived: showArchivedSessions)
            } catch {
                statusBanner = "Chat sessions unavailable: \(error.localizedDescription)"
            }
            do { pinnedIds = try await client.getPins().pinnedIds } catch {
                statusBanner = "Pins unavailable: \(error.localizedDescription)"
            }
            do { diffComments = try await client.listDiffComments() } catch {
                statusBanner = "Diff comments unavailable: \(error.localizedDescription)"
            }
            do { machines = try await client.listMachines() } catch {
                statusBanner = "Machines unavailable: \(error.localizedDescription)"
            }
            await refreshQuotaAndPool()
            lastErrorMessage = nil
        } catch {
            daemonConnected = false
            lastErrorMessage = error.localizedDescription
            statusBanner = error.localizedDescription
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
                    for try await chunk in self.client.connectSseV2(lastEventId: self.lastSseEventId) {
                        if Task.isCancelled { break }
                        backoffNs = 1_000_000_000
                        self.daemonConnected = true
                        if let evId = chunk.lastEventId, !evId.isEmpty {
                            self.lastSseEventId = evId
                        }
                        if Self.shouldRefreshUsageRollupForSseEvent(eventName: chunk.eventName, tvKiosk: self.client.tvKiosk) {
                            await self.refreshHostUsageRollup(rescan: false)
                        }
                        do {
                            let applied = try self.bridge.ingestSseChunk(chunk.rawBlock)
                            if applied.lastSeq > 0 {
                                self.lastSseEventId = String(applied.lastSeq)
                            }
                            var needsRefresh = applied.resyncRequired
                            if applied.resyncRequired {
                                self.statusBanner = "Stream resynced after lag"
                            }
                            for _ in 0..<64 {
                                guard let ev = try self.bridge.pollDecodedEvent() else { break }
                                switch ev {
                                case .approvalReady, .sessionDeltaBatch, .quotaRevisionChanged:
                                    needsRefresh = true
                                case .hostDiscoveryEpochChanged:
                                    if !self.client.tvKiosk {
                                        await self.refreshHostDiscovery(rescan: false)
                                    }
                                case .networkResetRequired:
                                    self.statusBanner = "Network changed; reconnecting stream"
                                case .lifecycleChanged, .suspendedCleanly, .terminalGridPatch, .unknown:
                                    break
                                }
                            }
                            if needsRefresh {
                                await self.refresh()
                            }
                        } catch {
                            self.statusBanner = "SSE ingest error: \(error.localizedDescription)"
                        }
                        if let snapshot = chunk.snapshot {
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
                    }
                } catch {
                    if !Task.isCancelled {
                        self.daemonConnected = false
                        self.statusBanner = "SSE disconnected: \(error.localizedDescription)"
                    }
                }
                if Task.isCancelled { break }
                do {
                    try await Task.sleep(nanoseconds: backoffNs)
                } catch {
                    break
                }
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
        do {
            pinnedIds = try await client.syncPins(action: 1, sessionIds: next).pinnedIds
        } catch {
            statusBanner = "Pin sync failed: \(error.localizedDescription)"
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
        do {
            activeChatDetail = try await client.getChatSession(sessionId: sessionId)
        } catch {
            statusBanner = "Failed to open session: \(error.localizedDescription)"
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
        guard let data = snapshotJson.data(using: .utf8) else {
            lastErrorMessage = "Invalid snapshot JSON encoding."
            statusBanner = lastErrorMessage
            return
        }
        let obj: [String: Any]
        do {
            guard let parsed = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                lastErrorMessage = "Invalid snapshot JSON object."
                statusBanner = lastErrorMessage
                return
            }
            obj = parsed
        } catch {
            lastErrorMessage = "Invalid snapshot JSON: \(error.localizedDescription)"
            statusBanner = lastErrorMessage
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
        do { authAccounts = try await client.listAuthProviders().accounts } catch {
            statusBanner = "Auth providers unavailable: \(error.localizedDescription)"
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
        do { providerCatalog = try await client.fetchModelsCatalog().providers } catch {
            statusBanner = "Model catalog unavailable: \(error.localizedDescription)"
        }
    }

    public func refreshRuntimeSettings() async {
        do {
            let snapshot = try await client.fetchSettingsSnapshot()
            runtimeSettings = snapshot
            settings.compactionBufferPct = snapshot.compactionBufferPct
        } catch {
            statusBanner = "Settings unavailable: \(error.localizedDescription)"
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
            diffComments = try await client.listDiffComments()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func resolveDiffComment(annotationId: String, resolved: Bool) async {
        do {
            try await client.resolveDiffComment(annotationId: annotationId, resolved: resolved)
            diffComments = try await client.listDiffComments()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func addHostProfile(label: String, baseUrl: String, deviceId: String? = nil) {
        let profile = HostProfile(label: label, baseUrl: baseUrl, deviceId: deviceId)
        hostProfiles.append(profile)
    }

    private static func isValidApprovalPayloadField(_ raw: String) -> Bool {
        !raw.isEmpty
            && !raw.contains("|")
            && !raw.unicodeScalars.contains(where: { $0.value <= 0x1F || ($0.value >= 0x7F && $0.value <= 0x9F) })
    }

    public func decideApproval(id: String, allow: Bool, requireBiometric: Bool = true) async {
        guard Self.isValidApprovalPayloadField(id) else {
            lastErrorMessage = "Invalid approval ID"
            return
        }
        do {
            if allow && requireBiometric {
                try await keychain.authenticateBiometric(reason: "Approve protected Sharbh agent action")
            }
            if let deviceId = pairedDeviceId, !deviceId.isEmpty {
                guard Self.isValidApprovalPayloadField(deviceId) else {
                    lastErrorMessage = "Invalid paired device ID"
                    return
                }
                if let pubHex = try? keychain.publicKeyHex() {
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
        guard !client.tvKiosk else { return }
        let trimmedId = worktreeId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedMessage = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            lastErrorMessage = "Worktree ID is required."
            return
        }
        guard !trimmedMessage.isEmpty else {
            lastErrorMessage = "Commit message is required."
            return
        }
        do {
            _ = try await client.commitWorktree(worktreeId: trimmedId, message: trimmedMessage)
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func pushWorktree(worktreeId: String, remote: String = "origin") async {
        guard !client.tvKiosk else { return }
        let trimmedId = worktreeId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedRemote = remote.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            lastErrorMessage = "Worktree ID is required."
            return
        }
        let hasInvalidRemoteChar = trimmedRemote.unicodeScalars.contains {
            CharacterSet.whitespacesAndNewlines.contains($0)
                || CharacterSet.controlCharacters.contains($0)
        }
        guard !trimmedRemote.isEmpty, !trimmedRemote.hasPrefix("-"), !hasInvalidRemoteChar else {
            lastErrorMessage = "Invalid git remote name."
            return
        }
        do {
            _ = try await client.pushWorktree(worktreeId: trimmedId, remote: trimmedRemote)
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func draftWorktreePr(worktreeId: String) async {
        let trimmedId = worktreeId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            lastErrorMessage = "Worktree ID is required."
            return
        }
        do {
            lastPrDraft = try await client.draftWorktreePr(
                worktreeId: trimmedId,
                baseBranch: settings.defaultPrBaseBranch
            )
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func approveDevice(deviceId: String) async {
        guard !client.tvKiosk else { return }
        let trimmedId = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            lastErrorMessage = "Device ID is required."
            return
        }
        do {
            _ = try await client.approvePairDevice(deviceId: trimmedId)
            await refresh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func updateWorktreeCard(id: String, cardState: String) async {
        guard !client.tvKiosk else { return }
        let trimmedId = id.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedState = cardState.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            orcaNotice = "Worktree ID is required."
            lastErrorMessage = orcaNotice
            return
        }
        guard !trimmedState.isEmpty else {
            orcaNotice = "Card state is required."
            lastErrorMessage = orcaNotice
            return
        }
        do {
            let wt = try await client.updateWorktreeCard(id: trimmedId, cardState: trimmedState)
            orcaNotice = "Moved \(wt.slug) to \(wt.cardState)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func removeWorktree(id: String, force: Bool = false) async {
        guard !client.tvKiosk else { return }
        let trimmedId = id.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            orcaNotice = "Worktree ID is required."
            lastErrorMessage = orcaNotice
            return
        }
        do {
            try await client.removeWorktree(id: trimmedId, force: force)
            orcaNotice = "Removed worktree \(trimmedId)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshAde() async {
        do { usageSummary = try await client.fetchUsageSummary() } catch {
            statusBanner = "Usage unavailable: \(error.localizedDescription)"
        }
        do { subagents = try await client.listSubagents() } catch {
            statusBanner = "Subagents unavailable: \(error.localizedDescription)"
        }
        do { schedules = try await client.listSchedules() } catch {
            statusBanner = "Schedules unavailable: \(error.localizedDescription)"
        }
        do { customizations = try await client.listCustomizations() } catch {
            statusBanner = "Customizations unavailable: \(error.localizedDescription)"
        }
        do {
            let pl = try await client.listPlugins()
            pluginsSafeMode = pl.safeMode
            plugins = pl.plugins
        } catch {
            statusBanner = "Plugins unavailable: \(error.localizedDescription)"
        }
        do { pluginSlots = try await client.listPluginSlots().slots } catch {
            statusBanner = "Plugin slots unavailable: \(error.localizedDescription)"
        }
        await refreshMesh()
        await refreshIdentity()
        do { ideState = try await client.getIdeState() } catch {
            statusBanner = "IDE state unavailable: \(error.localizedDescription)"
        }
        do {
            let s = try await client.getAntigravitySettings()
            antigravitySettings = s
            syncT3Settings(from: s)
        } catch {
            statusBanner = "Runtime settings unavailable: \(error.localizedDescription)"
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

    public func importVsCodeConfig() async {
        do {
            lastIdeImport = try await client.importVsCodeConfig()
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

    public func refreshMesh() async {
        do { meshStatus = try await client.meshStatus() } catch {
            statusBanner = "Mesh status unavailable: \(error.localizedDescription)"
        }
        do { meshPeers = try await client.meshPeers().peers } catch {
            statusBanner = "Mesh peers unavailable: \(error.localizedDescription)"
        }
    }

    public func enableMesh() async {
        guard !client.tvKiosk else { return }
        do {
            meshStatus = try await client.enableMesh()
            await refreshMesh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func disableMesh() async {
        guard !client.tvKiosk else { return }
        do {
            meshStatus = try await client.disableMesh()
            await refreshMesh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func pauseMesh(durationSecs: UInt64 = 900) async {
        guard !client.tvKiosk else { return }
        do {
            meshStatus = try await client.pauseMesh(durationSecs: durationSecs)
            await refreshMesh()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshIdentity() async {
        do { identityStatus = try await client.identityStatus() } catch {
            statusBanner = "Identity status unavailable: \(error.localizedDescription)"
        }
        if !client.tvKiosk {
            do { identityDevices = try await client.identityDevices().devices } catch {
                statusBanner = "Identity devices unavailable: \(error.localizedDescription)"
            }
            if let fed = try? await client.listIdentityFederation() {
                identityFederationBindings = fed.bindings
            }
            if let prof = try? await client.listIdentityProfiles() {
                identityProfiles = prof.profiles
            }
        } else {
            identityDevices = []
            identityRecoverySummary = nil
            identityFederationBindings = []
            identityProfiles = []
            identityRotationChecklist = []
        }
    }

    public func initIdentity(deviceLabel: String = "Apple Mobile") async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.initIdentity(deviceLabel: deviceLabel, exportRecoveryKit: true)
            await refreshIdentity()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func unlinkIdentity() async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.unlinkIdentity()
            identityRecoverySummary = nil
            identityFederationBindings = []
            identityProfiles = []
            identityRotationChecklist = []
            await refreshIdentity()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func revokeIdentityDevice(nodeIdHex: String, reason: String = "mobile-revoke") async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.revokeIdentityDevice(nodeIdHex: nodeIdHex, reason: reason)
            await refreshIdentity()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func linkTvDevice(pairingCode: String, deviceLabel: String = "Living Room TV") async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.linkTvDevice(pairingCode: pairingCode, deviceLabel: deviceLabel)
            await refreshIdentity()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func syncIdentityVaults(writeIntent: Bool = false) async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.syncIdentityVaults(actorSurface: .mobile, writeIntent: writeIntent)
            await refreshIdentity()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func exportIdentityRecovery() async {
        guard !client.tvKiosk else { return }
        do {
            identityRecoverySummary = try await client.exportIdentityRecovery()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func rotateIdentityRecovery(
        newPkRecX25519Hex: String,
        minEnvelopeVer: UInt16 = 2,
        activeSecretProviders: [String] = []
    ) async {
        guard !client.tvKiosk else { return }
        do {
            let resp = try await client.rotateIdentityRecovery(
                newPkRecX25519Hex: newPkRecX25519Hex,
                minEnvelopeVer: minEnvelopeVer,
                activeSecretProviders: activeSecretProviders
            )
            identityRotationChecklist = resp.rotationChecklist
            statusBanner = "Recovery key rotated (min v\(resp.minEnvelopeVer))"
            await refreshIdentity()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func revokeIdentityFederation(attestationIdHex: String) async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.revokeIdentityFederation(attestationIdHex: attestationIdHex)
            await refreshIdentity()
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

    /// Gracefully fetches quota and pool state (`N-4` fallback keeps older daemons working).
    public func refreshQuotaAndPool() async {
        do {
            quotaSummary = try await client.fetchQuotaSummary()
        } catch {
            statusBanner = "Quota telemetry unavailable: \(error.localizedDescription)"
        }
        do {
            poolStatus = try await client.fetchPoolStatus()
        } catch {
            statusBanner = "Pool status unavailable: \(error.localizedDescription)"
        }
        if let q = quotaSummary {
            let detected = QuotaFormatting.detectRotation(
                previous: lastActiveQuotaAccount,
                summary: q,
                pool: poolStatus
            )
            lastActiveQuotaAccount = detected.nextActive
            if let notice = detected.notice {
                quotaRotationNotice = notice
            }
        }
        await refreshHostDiscovery(rescan: false)
    }

    /// Fetches or rescans offline host discovery state (disabled and cleared in TV kiosk mode).
    public func refreshHostDiscovery(rescan: Bool = false) async {
        guard !client.tvKiosk else {
            hostDiscovery = nil
            hostUsageRollup = nil
            return
        }
        do {
            let next = rescan
                ? try await client.rescanHostDiscovery()
                : try await client.fetchHostDiscoveryStatus()
            if let current = hostDiscovery, next.discoveryEpoch < current.discoveryEpoch {
                return
            }
            hostDiscovery = next
            let bridgeAccounts = next.accounts.prefix(64).map { acct in
                SrxHostDiscoveryAccount(
                    accountFp: acct.accountFp,
                    provider: acct.provider,
                    handleLabel: acct.handleLabel,
                    observed: acct.observed,
                    verdict: acct.verdict,
                    usageSource: acct.usageSource
                )
            }
            let bridgeSnap = SrxHostDiscoverySnapshot(
                discoveryEpoch: next.discoveryEpoch,
                probeStage: next.probeStage,
                pathEntryCount: UInt16(min(next.defaults.pathEntries.count, Int(UInt16.max))),
                sshKeyCount: UInt16(min(next.defaults.sshPubKeys.count, Int(UInt16.max))),
                proxyHintCount: UInt16(min(next.defaults.proxyHints.count, Int(UInt16.max))),
                gitIdentityPresent: next.defaults.gitUserName != nil || next.defaults.gitUserEmail != nil,
                accounts: bridgeAccounts
            )
            _ = try? bridge.syncHostDiscovery(bridgeSnap)
        } catch {
            // Best-effort for older relays/daemons that lack host_discovery_v1.
        }
        await refreshHostUsageRollup(rescan: rescan)
    }

    /// Returns true when an SSE v2 event should refresh opt-in offline usage rollups.
    public nonisolated static func shouldRefreshUsageRollupForSseEvent(eventName: String?, tvKiosk: Bool) -> Bool {
        !tvKiosk && eventName == "host_usage_rollup.updated"
    }

    /// Fetches or rescans opt-in offline session usage rollups (disabled and cleared in TV kiosk mode).
    public func refreshHostUsageRollup(rescan: Bool = false) async {
        guard !client.tvKiosk else {
            hostUsageRollup = nil
            return
        }
        do {
            let next = rescan
                ? try await client.rescanHostUsageRollup()
                : try await client.fetchHostUsageRollup()
            if let current = hostUsageRollup,
               current.enabled == next.enabled && next.rollupEpoch < current.rollupEpoch {
                return
            }
            hostUsageRollup = next
        } catch {
            // Best-effort for older relays/daemons that lack host_usage_rollup_v1.
        }
    }

    public func dismissQuotaRotationNotice() {
        quotaRotationNotice = nil
    }

    public func pinBackRotatedQuotaAccount() async {
        guard !client.tvKiosk, let notice = quotaRotationNotice else { return }
        if await runPoolAction(
            action: "switch",
            provider: notice.provider,
            accountFp: notice.fromAccountFp
        ) {
            quotaRotationNotice = nil
        }
    }

    public func pauseRotatedQuotaAccount() async {
        guard !client.tvKiosk, let notice = quotaRotationNotice else { return }
        if await runPoolAction(
            action: "drain",
            provider: notice.toProvider,
            accountFp: notice.toAccountFp
        ) {
            quotaRotationNotice = nil
        }
    }

    @discardableResult
    public func runPoolAction(
        action: String,
        provider: String,
        accountFp: String,
        trustRing: String? = nil,
        scope: String? = nil,
        sessionId: String? = nil
    ) async -> Bool {
        guard !client.tvKiosk else { return false }
        do {
            let resp = try await client.runPoolAction(
                action: action,
                provider: provider,
                accountFp: accountFp,
                trustRing: trustRing,
                scope: scope,
                sessionId: sessionId
            )
            if !resp.ok {
                lastErrorMessage = resp.detail
                statusBanner = "Pool action rejected: \(resp.detail)"
                await refreshQuotaAndPool()
                return false
            }
            lastErrorMessage = nil
            await refreshQuotaAndPool()
            return true
        } catch {
            lastErrorMessage = error.localizedDescription
            statusBanner = error.localizedDescription
            return false
        }
    }

    public func loadWorkspaceFiles(worktreeId: String? = nil) async {
        do {
            if client.tvKiosk {
                workspaceFiles = try await client.listWorkspaceFiles(worktreeId: worktreeId)
            } else {
                workspaceFiles = try await client.listWorkspaceFilesPost(worktreeId: worktreeId)
            }
        } catch {
            do {
                workspaceFiles = try await client.listWorkspaceFiles(worktreeId: worktreeId)
            } catch let fallbackError {
                statusBanner = "Files unavailable: \(fallbackError.localizedDescription)"
            }
        }
    }

    public func openWorkspaceFile(relPath: String, worktreeId: String? = nil) async {
        do {
            selectedFileContent = try await client.readWorkspaceFile(relPath: relPath, worktreeId: worktreeId)
        } catch {
            statusBanner = "Open file failed: \(error.localizedDescription)"
        }
    }

    public func loadMediaBlob(relPath: String, worktreeId: String? = nil) async {
        do {
            let handle = try await client.fetchMediaBlob(relPath: relPath, worktreeId: worktreeId)
            registerMediaTempFile(handle.localFileUrl)
            activeMediaBlob = handle
        } catch {
            statusBanner = "Media preview failed: \(error.localizedDescription)"
        }
    }

    public func loadBrowserSnapshot(profile: String = "default") async {
        do {
            browserSnapshot = try await client.browserSnapshot(profile: profile)
        } catch {
            statusBanner = "Preview browser unavailable: \(error.localizedDescription)"
        }
    }

    public func navigateBrowser(url: String, profile: String = "default") async {
        browserUrlInput = url
        do {
            try await client.browserOpen(profile: profile)
            try await client.browserNavigate(url: url, profile: profile)
            browserSnapshot = try await client.browserSnapshot(profile: profile)
        } catch {
            statusBanner = "Browser navigation blocked: \(error.localizedDescription)"
        }
    }

    public func actBrowser(handle: String, frameEpoch: UInt64 = 0, profile: String = "default") async {
        do {
            try await client.browserAct(profile: profile, handle: handle, frameEpoch: frameEpoch)
            browserSnapshot = try await client.browserSnapshot(profile: profile)
        } catch {
            statusBanner = "Browser action failed: \(error.localizedDescription)"
        }
    }

    /// Gracefully fetches background task rollups and worker health (`N-4` fallback keeps older daemons working).
    public func refreshShellTools() async {
        if let tasks = try? await client.fetchBgTasksSummary() {
            bgTasksSummary = tasks
        }
        if let health = try? await client.fetchWorkerHealth() {
            workerHealth = health
        }
    }

    public func restartWorker(resetCircuitBreaker: Bool = false) async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.restartWorker(resetCircuitBreaker: resetCircuitBreaker)
            await refreshShellTools()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func openWorkspaceMedia(worktreeId: String = "", relPath: String) async {
        guard !client.tvKiosk else { return }
        do {
            lastMediaMeta = try await client.openWorkspaceMedia(worktreeId: worktreeId, relPath: relPath)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func invokePluginSlotAction(
        pluginId: String,
        slotId: String,
        actionId: String,
        payloadJson: String? = nil
    ) async {
        guard !client.tvKiosk else { return }
        do {
            _ = try await client.invokePluginSlotAction(
                pluginId: pluginId,
                slotId: slotId,
                actionId: actionId,
                payloadJson: payloadJson
            )
            await refreshShellTools()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createWorktreeCow(slug: String, branch: String? = nil, baseRef: String? = nil) async {
        guard !client.tvKiosk else { return }
        let trimmedSlug = slug.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSlug.isEmpty else {
            orcaNotice = "Worktree slug is required."
            return
        }
        do {
            let wt = try await client.createWorktree(slug: trimmedSlug, branch: branch, baseRef: baseRef, cowSeed: true)
            orcaNotice = "Created CoW worktree \(wt.slug)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createOrcaRun(name: String, worktreeId: String? = nil) async {
        guard !client.tvKiosk else { return }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            orcaNotice = "Run name is required."
            return
        }
        let trimmedWorktree = worktreeId?.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let run = try await client.createRun(
                name: trimmedName,
                worktreeId: (trimmedWorktree?.isEmpty == false) ? trimmedWorktree : nil
            )
            orcaNotice = "Created run \(run.id)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func updateOrcaRun(runId: String, status: String) async {
        guard !client.tvKiosk else { return }
        let trimmedRunId = runId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedStatus = status.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmedRunId.isEmpty else {
            orcaNotice = "Run ID is required."
            return
        }
        guard ["active", "stopped", "completed"].contains(normalizedStatus) else {
            orcaNotice = "Run status must be active, stopped, or completed."
            return
        }
        do {
            let run = try await client.updateRun(runId: trimmedRunId, status: normalizedStatus)
            orcaNotice = "Updated run \(run.id) -> \(run.status)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func startOrcaWorker(
        runId: String,
        taskId: String,
        agent: String,
        targetServer: String? = nil,
        injectPrompt: String? = nil
    ) async {
        guard !client.tvKiosk else { return }
        let trimmedRunId = runId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedTaskId = taskId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedAgent = agent.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedRunId.isEmpty else {
            orcaNotice = "Run ID is required."
            return
        }
        guard !trimmedTaskId.isEmpty else {
            orcaNotice = "Task ID is required."
            return
        }
        guard !trimmedAgent.isEmpty else {
            orcaNotice = "Agent name is required."
            return
        }
        let trimmedServer = targetServer?.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPrompt = injectPrompt?.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let resp = try await client.startWorker(
                runId: trimmedRunId,
                taskId: trimmedTaskId,
                agent: trimmedAgent,
                targetServer: (trimmedServer?.isEmpty == false) ? trimmedServer : nil,
                injectPrompt: (trimmedPrompt?.isEmpty == false) ? trimmedPrompt : nil
            )
            let dispId = (resp["dispatch_id"] as? String) ?? "started"
            orcaNotice = "Worker \(dispId) started"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func finishOrcaWorker(
        taskId: String,
        dispatchId: String,
        outcome: String,
        summary: String = ""
    ) async {
        guard !client.tvKiosk else { return }
        let trimmedTaskId = taskId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDispatchId = dispatchId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedOutcome = outcome.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let trimmedSummary = summary.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTaskId.isEmpty else {
            orcaNotice = "Task ID is required."
            return
        }
        guard !trimmedDispatchId.isEmpty else {
            orcaNotice = "Dispatch ID is required."
            return
        }
        guard ["completed", "failed", "blocked"].contains(normalizedOutcome) else {
            orcaNotice = "Worker outcome must be completed, failed, or blocked."
            return
        }
        do {
            let resp = try await client.finishWorker(
                taskId: trimmedTaskId,
                dispatchId: trimmedDispatchId,
                outcome: normalizedOutcome,
                summary: trimmedSummary
            )
            let dispId = (resp["dispatch_id"] as? String) ?? trimmedDispatchId
            let status = (resp["status"] as? String) ?? normalizedOutcome
            orcaNotice = "Worker \(dispId) settled (\(status))"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func sendOrcaInbox(runId: String, recipient: String, body: String, sender: String = "apple-operator") async {
        guard !client.tvKiosk else { return }
        let trimmedRunId = runId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedRecipient = recipient.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedBody = body.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSender = sender.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedRunId.isEmpty else {
            orcaNotice = "Run ID is required."
            return
        }
        guard !trimmedRecipient.isEmpty else {
            orcaNotice = "Recipient is required."
            return
        }
        guard !trimmedBody.isEmpty else {
            orcaNotice = "Mailbox message is required."
            return
        }
        do {
            try await client.sendInbox(
                runId: trimmedRunId,
                sender: trimmedSender.isEmpty ? "apple-operator" : trimmedSender,
                recipient: trimmedRecipient,
                body: trimmedBody
            )
            orcaNotice = "Sent message to \(trimmedRecipient)"
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func checkOrcaInbox(runId: String, recipient: String, markRead: Bool = false) async {
        let trimmedRunId = runId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedRecipient = recipient.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedRunId.isEmpty else {
            orcaNotice = "Run ID is required."
            return
        }
        guard !trimmedRecipient.isEmpty else {
            orcaNotice = "Recipient is required."
            return
        }
        let effectiveMarkRead = client.tvKiosk ? false : markRead
        do {
            let msgs = try await client.checkInbox(runId: trimmedRunId, recipient: trimmedRecipient, markRead: effectiveMarkRead)
            inboxPreview = msgs.prefix(5).map { m in
                let from = (m["sender"] as? String) ?? "?"
                let text = (m["body"] as? String) ?? ""
                return "\(from): \(text)"
            }.joined(separator: " | ")
            orcaNotice = "Checked \(msgs.count) message(s) for \(trimmedRecipient)"
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createOrcaTask(runId: String, title: String, spec: String = "") async {
        guard !client.tvKiosk else { return }
        let trimmedRunId = runId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSpec = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedRunId.isEmpty else {
            orcaNotice = "Run ID is required."
            return
        }
        guard !trimmedTitle.isEmpty else {
            orcaNotice = "Task title is required."
            return
        }
        do {
            let task = try await client.createTask(runId: trimmedRunId, title: trimmedTitle, spec: trimmedSpec)
            orcaNotice = "Created task \(task.id)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func updateOrcaTask(taskId: String, status: String, note: String? = nil) async {
        guard !client.tvKiosk else { return }
        let trimmedTaskId = taskId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedStatus = status.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let trimmedNote = note?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTaskId.isEmpty else {
            orcaNotice = "Task ID is required."
            return
        }
        guard normalizedStatus != "dispatched" else {
            orcaNotice = "Task status cannot be set to dispatched directly."
            return
        }
        guard ["pending", "ready", "completed", "failed", "blocked"].contains(normalizedStatus) else {
            orcaNotice = "Task status must be pending, ready, completed, failed, or blocked."
            return
        }
        do {
            let task = try await client.updateTask(
                taskId: trimmedTaskId,
                status: normalizedStatus,
                note: (trimmedNote?.isEmpty == false) ? trimmedNote : nil
            )
            orcaNotice = "Updated task \(task.id) -> \(task.status)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createOrcaGate(runId: String, question: String, options: [String] = ["approve", "reject"]) async {
        guard !client.tvKiosk else { return }
        let trimmedRunId = runId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedQuestion = question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedRunId.isEmpty else {
            orcaNotice = "Run ID is required."
            return
        }
        guard !trimmedQuestion.isEmpty else {
            orcaNotice = "Gate question is required."
            return
        }
        do {
            let gate = try await client.createGate(runId: trimmedRunId, question: trimmedQuestion, options: options)
            orcaNotice = "Created gate \(gate.id)"
            await refresh()
        } catch {
            orcaNotice = error.localizedDescription
            lastErrorMessage = error.localizedDescription
        }
    }

    public func refreshRoam() async {
        do {
            let placesData = try await client.fetchRoamPlaces(
                includeArchived: showArchivedRoamPlaces,
                includeConfigThings: antigravitySettings.roamShowAllThings
            )
            if let obj = try? JSONSerialization.jsonObject(with: placesData) as? [String: Any] {
                if let arr = obj["places"],
                   let raw = try? JSONSerialization.data(withJSONObject: arr) {
                    roamPlaces = (try? JSONDecoder().decode([RoamPlaceDto].self, from: raw)) ?? []
                }
                if let tArr = obj["things"],
                   let tRaw = try? JSONSerialization.data(withJSONObject: tArr) {
                    roamThings = (try? JSONDecoder().decode([RoamThingDto].self, from: tRaw)) ?? []
                }
            }
            roamInbox = try await client.fetchRoamInbox()
            if !client.tvKiosk {
                roamInvites = (try? await client.fetchRoamInvites()) ?? []
            } else {
                roamInvites = []
            }
            roamStepsInfo = try? await client.fetchRoamStepsInfo()
            roamPresence = (try? await client.fetchRoamPresence()) ?? []
            let pluginsData = try await client.fetchRoamPlugins()
            if let obj = try? JSONSerialization.jsonObject(with: pluginsData) as? [String: Any],
               let arr = obj["plugins"],
               let raw = try? JSONSerialization.data(withJSONObject: arr) {
                roamPlugins = (try? JSONDecoder().decode([RoamPluginRowDto].self, from: raw)) ?? []
            }
            roamCanvasOps = (try? await client.listRoamCanvasOps(placeId: selectedRoamPlaceId)) ?? []
            if !client.tvKiosk {
                roamOnboarding = try? await client.syncRoamOnboarding(completedMask: 0, currentStep: 0, reset: false)
            } else {
                roamOnboarding = nil
            }
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func toggleRoamPlugin(name: String, enabled: Bool) async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.toggleRoamPlugin(name: name, enabled: enabled)
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func applyRoamPlugins() async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.applyRoamPlugins()
            orcaNotice = "Applied Roam plugins."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func respondRoamInbox(requestId: String, decision: String) async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.respondRoamInbox(requestId: requestId, decision: decision)
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createRoamInvite(scopePlaceId: String = "global", role: UInt8 = 2) async {
        guard !client.tvKiosk else { return }
        do {
            let inv = try await client.createRoamInvite(scopePlaceId: scopePlaceId, role: role)
            orcaNotice = "Created invite /r/\(inv.slug)"
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func revokeRoamInvite(inviteId: String) async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.revokeRoamInvite(inviteId: inviteId)
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func completeRoamOnboardingStep() async {
        guard !client.tvKiosk else { return }
        let curMask = roamOnboarding?.completedMask ?? 0
        let step = min(roamOnboarding?.currentStep ?? 0, 11)
        let nextMask = curMask | (UInt32(1) << UInt32(step))
        let nextStep = min(step + 1, 11)
        do {
            roamOnboarding = try await client.syncRoamOnboarding(completedMask: nextMask, currentStep: nextStep, reset: false)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func resetRoamOnboarding() async {
        guard !client.tvKiosk else { return }
        do {
            roamOnboarding = try await client.syncRoamOnboarding(completedMask: 0, currentStep: 0, reset: true)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func toggleShowArchivedRoamPlaces() async {
        showArchivedRoamPlaces.toggle()
        await refreshRoam()
    }

    public func selectRoamPlace(_ placeId: String) async {
        selectedRoamPlaceId = placeId
        roamCanvasOps = (try? await client.listRoamCanvasOps(placeId: placeId)) ?? []
    }

    public func setRoamChatMode(_ mode: String) async {
        guard !client.tvKiosk, ["auto", "people", "agent"].contains(mode) else { return }
        var updated = antigravitySettings
        updated.roamChatModeDefault = mode
        do {
            antigravitySettings = try await client.updateAntigravitySettings(updated)
            orcaNotice = "Chat mode: \(mode)"
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func appendRoamCanvasNote(_ text: String, tool: Int = 5) async {
        guard !client.tvKiosk, !text.isEmpty else { return }
        do {
            roamCanvasOps = try await client.canvasOp(placeId: selectedRoamPlaceId, action: "append", text: text, tool: tool)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func undoRoamCanvasOp() async {
        guard !client.tvKiosk else { return }
        do {
            roamCanvasOps = try await client.canvasOp(placeId: selectedRoamPlaceId, action: "undo")
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func updateRoamSettings(_ transform: (inout AntigravitySettings) -> Void) async {
        guard !client.tvKiosk else { return }
        let prevShowAll = antigravitySettings.roamShowAllThings
        var updated = antigravitySettings
        transform(&updated)
        do {
            antigravitySettings = try await client.updateAntigravitySettings(updated)
            orcaNotice = "Saved Roam settings."
            if antigravitySettings.roamShowAllThings != prevShowAll {
                await refreshRoam()
            }
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func searchRoamMessages(query: String, placeId: String? = nil) async {
        do {
            roamSearchHits = try await client.searchRoamMessages(query: query, placeId: placeId)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func redeemRoamInvite(slug: String, principalId: String) async {
        guard !client.tvKiosk, !slug.isEmpty, !principalId.isEmpty else { return }
        do {
            let _ = try await client.redeemRoamInvite(slug: slug, principalId: principalId)
            orcaNotice = "Redeemed /r/\(slug)"
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createRoamInboxRequest(title: String, placeId: String = "global") async {
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !client.tvKiosk, !trimmed.isEmpty else { return }
        do {
            let _ = try await client.createRoamInboxRequest(title: trimmed, placeId: placeId)
            orcaNotice = "Created inbox request."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func loadRoamDoc(doc: String? = nil, outline: Bool = false, section: String? = nil) async {
        do {
            roamDocPreview = try await client.fetchRoamDocs(doc: doc, outline: outline, section: section)
            roamDocTitle = (doc?.isEmpty == false) ? doc : "index"
            roamDocOutline = outline
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func handoffRoamSession(summary: String) async {
        let trimmed = summary.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !client.tvKiosk, !trimmed.isEmpty else { return }
        do {
            let _ = try await client.handoffRoamSession(summary: trimmed)
            orcaNotice = "Saved Roam handoff."
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func joinRoamPresence(displayName: String = "iOS") async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.joinRoamPresence(displayName: displayName)
            orcaNotice = "Checked in as \(displayName)."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func createRoamPlace(placeId: String, title: String, parentId: String = "global") async {
        guard !client.tvKiosk, !title.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        do {
            let _ = try await client.createRoamPlace(placeId: placeId, title: title, parentId: parentId)
            orcaNotice = "Created place \(title)."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func archiveRoamPlace(placeId: String, restore: Bool = false) async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.archiveRoamPlace(placeId: placeId, restore: restore)
            orcaNotice = restore ? "Restored place \(placeId)." : "Archived place \(placeId)."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func upsertRoamThing(thingId: String, placeId: String, title: String, kind: String = "document") async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.upsertRoamThing(thingId: thingId, placeId: placeId, title: title, kind: kind)
            orcaNotice = "Saved thing \(title)."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func markRoamRead(sessionId: String = "default", principalId: String = "mobile-ios") async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.markRoamRead(sessionId: sessionId, principalId: principalId)
            orcaNotice = "Marked \(sessionId) read."
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func leaveRoamPresence(sessionId: String = "default", principalId: String = "mobile-ios") async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.leaveRoamPresence(sessionId: sessionId, principalId: principalId)
            orcaNotice = "Checked out."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func moveRoamPlace(placeId: String, targetParentId: String = "global", dryRun: Bool = false) async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.moveRoamPlace(placeId: placeId, targetParentId: targetParentId, dryRun: dryRun)
            orcaNotice = "Moved \(placeId) to \(targetParentId)."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    @discardableResult
    public func setChromePosture(_ posture: SrxChromePosture, fromRepoConfig: Bool = false) -> Bool {
        guard !client.tvKiosk else { return false }
        return chromeScroll.setPosture(posture, fromRepoConfig: fromRepoConfig)
    }

    public func handleChromeScrollDelta(_ dy: Double) {
        chromeScroll.setZone0Active(!approvals.isEmpty)
        chromeScroll.onScrollDelta(dy)
    }

    public func handleChromeRevealDrag(startXPt: Double, deltaY: Double) {
        guard SrxMobileChromeScrollState.acceptsRevealDrag(startXPt: startXPt) else { return }
        handleChromeScrollDelta(deltaY)
    }

    public func setRoamRole(placeId: String, principalId: String, role: Int = 2) async {
        guard !client.tvKiosk else { return }
        do {
            let _ = try await client.setRoamRole(placeId: placeId, principalId: principalId, role: role)
            orcaNotice = "Updated role for \(principalId)."
            await refreshRoam()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }
}
