import SrxMobileKit
import SwiftUI

/// Primary mobile navigation destinations (`<= 4` tabs, booting directly into Chat).
public enum SharbhTab: Int, CaseIterable, Identifiable {
    case chat = 0
    case approvals = 1
    case workspace = 2
    case settings = 3

    public var id: Int { rawValue }

    public var title: String {
        switch self {
        case .chat: return "Chat"
        case .approvals: return "Approvals"
        case .workspace: return "Workspace"
        case .settings: return "Settings"
        }
    }

    public var systemImage: String {
        switch self {
        case .chat: return "bubble.left.and.text.bubble.right"
        case .approvals: return "checkmark.shield"
        case .workspace: return "square.grid.2x2"
        case .settings: return "gearshape"
        }
    }
}

/// Five isolated internal tool sheets opened directly from the Chat header.
public enum ChatToolSheet: String, CaseIterable, Identifiable {
    case previewBrowser
    case review
    case terminal
    case media
    case openFile

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .previewBrowser: return "Browser"
        case .review: return "Review"
        case .terminal: return "Terminal"
        case .media: return "Media"
        case .openFile: return "Files"
        }
    }

    public var systemImage: String {
        switch self {
        case .previewBrowser: return "globe"
        case .review: return "doc.text.magnifyingglass"
        case .terminal: return "terminal"
        case .media: return "photo.on.rectangle.angled"
        case .openFile: return "folder"
        }
    }
}

/// Secondary views opened inside the compact Workspace sheet.
public enum WorkspaceDestination: String, CaseIterable, Identifiable {
    case tools
    case palette
    case board
    case diff
    case terminal
    case files
    case quota
    case roadmap
    case ade
    case pair
    case browser
    case media

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .tools: return "Tools"
        case .palette: return "Command Palette"
        case .board: return "Board"
        case .diff: return "Diff"
        case .terminal: return "Terminal"
        case .files: return "Files"
        case .quota: return "Quota"
        case .roadmap: return "Roadmap"
        case .ade: return "ADE"
        case .pair: return "Pair"
        case .browser: return "Browser"
        case .media: return "Media"
        }
    }

    public var subtitle: String {
        switch self {
        case .tools: return "Open File, Review, Terminal, Browser, Media, Plugins, Tasks"
        case .palette: return "Jump to Files, Diff, Terminal, Quota, or Approvals"
        case .board: return "Worktrees, runs, and MCP diagnostics"
        case .diff: return "Unified diffs and inline review"
        case .terminal: return "Live PTY sessions"
        case .files: return "Confined worktree files"
        case .quota: return "Subscription quota and account pool"
        case .roadmap: return "Plan DAG and task list"
        case .ade: return "Plugins, mesh, and identity"
        case .pair: return "Device pairing and host link"
        case .browser: return "Sandboxed @eN preview browser"
        case .media: return "Bounded ImageIO, PDFKit, and AVKit preview"
        }
    }

    public var systemImage: String {
        switch self {
        case .tools: return "wrench.and.screwdriver"
        case .palette: return "command"
        case .board: return "rectangle.split.3x1"
        case .diff: return "doc.text.magnifyingglass"
        case .terminal: return "terminal"
        case .files: return "folder"
        case .quota: return "gauge.with.dots.needle.67percent"
        case .roadmap: return "point.3.connected.trianglepath.dotted"
        case .ade: return "sparkles.rectangle.stack"
        case .pair: return "qrcode"
        case .browser: return "globe"
        case .media: return "photo.on.rectangle.angled"
        }
    }
}

public extension Color {
    init(srxHex hex: UInt32) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(red: r, green: g, blue: b)
    }

    init(srxRgba rgba: UInt32) {
        let r = Double((rgba >> 24) & 0xFF) / 255.0
        let g = Double((rgba >> 16) & 0xFF) / 255.0
        let b = Double((rgba >> 8) & 0xFF) / 255.0
        let a = Double(rgba & 0xFF) / 255.0
        self.init(red: r, green: g, blue: b, opacity: a)
    }
}

/// Adaptive SwiftUI root shell for iPhone, iPad, macOS, and read-only TV kiosk.
public struct SharbhRootView: View {
    @ObservedObject private var store: SharbhStore
    @Environment(\.colorScheme) private var systemColorScheme
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var selectedTab: SharbhTab = .chat
    @State private var workspaceSheet: WorkspaceDestination?
    @State private var chatToolSheet: ChatToolSheet?
    @State private var showSessionDrawer: Bool = false

    public init(store: SharbhStore) {
        self.store = store
    }

    private var palette: SrxThemeColors {
        SrxThemeColors.fromAppearance(store.appearance)
    }

    public var body: some View {
        let morphIntent = store.activeMorphIntent
        Group {
            if store.client.tvKiosk {
                TvWallboardView(store: store, palette: palette)
            } else {
                GeometryReader { proxy in
                    if proxy.size.width >= 600 {
                        NavigationSplitView {
                            sessionDrawerSidebar
                                .navigationTitle("Sharbh")
                        } detail: {
                            VStack(spacing: 0) {
                                zoneZeroApprovalBeacon
                                statusBannerView
                                tabContent(selectedTab)
                            }
                        }
                    } else {
                        VStack(spacing: 0) {
                            zoneZeroApprovalBeacon
                            if !store.isChromeCollapsed {
                                statusBannerView
                            }
                            TabView(selection: $selectedTab) {
                                ForEach(SharbhTab.allCases) { tab in
                                    tabContent(tab)
                                        #if os(iOS)
                                        .toolbar(store.isChromeCollapsed ? .hidden : .visible, for: .tabBar)
                                        #endif
                                        .tabItem {
                                            Label(tab.title, systemImage: tab.systemImage)
                                        }
                                        .tag(tab)
                                }
                            }
                        }
                        .simultaneousGesture(
                            DragGesture(minimumDistance: 12)
                                .onChanged { value in
                                    store.handleChromeRevealDrag(
                                        startXPt: value.startLocation.x,
                                        deltaY: -value.translation.height
                                    )
                                }
                        )
                    }
                }
            }
        }
        .preferredColorScheme(store.themePolarity == .system ? nil : (palette.isDark ? .dark : .light))
        .onAppear {
            store.syncSystemColorScheme(isDark: systemColorScheme == .dark)
        }
        .onChange(of: systemColorScheme) { _, next in
            store.syncSystemColorScheme(isDark: next == .dark)
        }
        .tint(Color(srxHex: palette.primaryHex))
        .sheet(isPresented: $showSessionDrawer) {
            NavigationStack {
                sessionDrawerSidebar
                    .navigationTitle("Sessions")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Close") { showSessionDrawer = false }
                                .frame(minHeight: CGFloat(store.appearance.touchTargetIosPt))
                        }
                    }
            }
            .preferredColorScheme(palette.isDark ? .dark : .light)
            .tint(Color(srxHex: palette.primaryHex))
        }
        .sheet(item: $chatToolSheet) { tool in
            NavigationStack {
                chatToolContent(tool)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Close") {
                                chatToolSheet = nil
                            }
                            .frame(minHeight: CGFloat(store.appearance.touchTargetIosPt))
                            .contentShape(Rectangle())
                        }
                    }
            }
            .preferredColorScheme(palette.isDark ? .dark : .light)
            .tint(Color(srxHex: palette.primaryHex))
        }
        .sheet(item: $workspaceSheet) { dest in
            NavigationStack {
                workspaceContent(dest)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Close") {
                                workspaceSheet = nil
                            }
                            .frame(minHeight: CGFloat(store.appearance.touchTargetIosPt))
                            .contentShape(Rectangle())
                        }
                    }
            }
            .preferredColorScheme(palette.isDark ? .dark : .light)
            .tint(Color(srxHex: palette.primaryHex))
        }
        .onChange(of: scenePhase) { _, next in
            switch next {
            case .active:
                store.handleLifecycle(.foreground)
            case .inactive:
                store.handleLifecycle(.backgroundGrace)
            case .background:
                store.handleLifecycle(.suspendNow)
            @unknown default:
                break
            }
        }
        .onChange(of: reduceMotion) { _, next in
            store.updateMorphTelemetry(reduceMotion: next)
        }
        .onChange(of: store.approvals.count) { _, count in
            store.chromeScroll.setZone0Active(count > 0)
        }
        .task {
            store.updateMorphTelemetry(reduceMotion: reduceMotion)
            await store.refresh()
            guard !Task.isCancelled else { return }
            store.startSse()
        }
        .transaction { if !morphIntent.animationsEnabled { $0.animation = nil } }
    }

    private var sessionDrawerSidebar: some View {
        List {
            Section {
                Button {
                    showSessionDrawer = false
                    workspaceSheet = .pair
                } label: {
                    Label("Pair Host", systemImage: "qrcode")
                }
                .frame(minHeight: CGFloat(store.appearance.touchTargetIosPt), alignment: .leading)
            }
            Section("Navigate") {
                ForEach(SharbhTab.allCases) { tab in
                    Button {
                        selectedTab = tab
                        showSessionDrawer = false
                    } label: {
                        Label(tab.title, systemImage: tab.systemImage)
                    }
                    .frame(minHeight: CGFloat(store.appearance.touchTargetIosPt), alignment: .leading)
                }
            }
            if !store.client.tvKiosk {
                Section("Chrome Posture") {
                    ForEach(SrxChromePosture.allCases) { posture in
                        Button {
                            store.setChromePosture(posture)
                        } label: {
                            HStack {
                                Text(posture.displayName)
                                Spacer()
                                if store.chromeScroll.posture == posture {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                        .frame(
                            minHeight: CGFloat(max(Int(store.appearance.touchTargetIosPt), srxMobileIosMinTouchTargetPt)),
                            alignment: .leading
                        )
                    }
                }
            }
            Section("Sessions (\(store.chatSessions.count))") {
                if store.chatSessions.isEmpty {
                    Text("No active sessions.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(store.chatSessions.prefix(20)) { chat in
                        Button {
                            selectedTab = .chat
                            showSessionDrawer = false
                            Task { await store.openChatSession(sessionId: chat.sessionId) }
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(chat.title.isEmpty ? chat.sessionId : chat.title)
                                    .font(.caption.monospaced())
                                    .lineLimit(1)
                                Text(chat.agentMode)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .frame(minHeight: CGFloat(store.appearance.touchTargetIosPt), alignment: .leading)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var zoneZeroApprovalBeacon: some View {
        if !store.approvals.isEmpty {
            Button {
                selectedTab = .approvals
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                    Text("Zone 0 Approval Beacon: \(store.approvals.count) pending")
                        .font(.caption.weight(.semibold))
                    Spacer()
                    Text("Review")
                        .font(.caption2.monospaced())
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(
                    maxWidth: .infinity,
                    minHeight: CGFloat(max(Int(store.appearance.touchTargetIosPt), srxMobileIosMinTouchTargetPt)),
                    alignment: .leading
                )
                .background(Color(srxRgba: palette.capsuleTaintedBgRgba))
                .foregroundStyle(Color(srxRgba: palette.capsuleTaintedFgRgba))
                .overlay(
                    Rectangle().frame(height: 1).foregroundStyle(Color(srxRgba: palette.capsuleTaintedBorderRgba)),
                    alignment: .bottom
                )
            }
            .buttonStyle(.plain)
        }
    }

    @ViewBuilder
    private var statusBannerView: some View {
        if let banner = store.statusBanner, !banner.isEmpty {
            HStack(spacing: 8) {
                Image(systemName: "info.circle")
                    .font(.caption)
                Text(banner)
                    .font(.caption)
                    .lineLimit(2)
                Spacer()
                Button("Dismiss") {
                    store.statusBanner = nil
                }
                .font(.caption2)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(Color(srxHex: palette.surfaceHex))
            .foregroundStyle(Color(srxHex: palette.foregroundHex))
        }
    }

    @ViewBuilder
    private func tabContent(_ tab: SharbhTab) -> some View {
        switch tab {
        case .chat:
            ChatScreen(
                store: store,
                palette: palette,
                onOpenDrawer: { showSessionDrawer = true },
                onOpenPair: { workspaceSheet = .pair },
                onOpenTool: { tool in chatToolSheet = tool }
            )
        case .approvals:
            ApprovalsScreen(store: store, palette: palette)
        case .workspace:
            WorkspaceScreen(store: store, palette: palette) { destination in
                workspaceSheet = destination
            }
        case .settings:
            SettingsScreen(store: store, palette: palette)
        }
    }

    @ViewBuilder
    private func chatToolContent(_ tool: ChatToolSheet) -> some View {
        switch tool {
        case .previewBrowser:
            PreviewBrowserSheet(store: store, palette: palette)
        case .review:
            DiffScreen(store: store, palette: palette)
        case .terminal:
            TerminalScreen(store: store, palette: palette)
        case .media:
            MediaPreviewSheet(store: store, palette: palette)
        case .openFile:
            FilesScreen(store: store, palette: palette) { _ in
                chatToolSheet = .media
            }
        }
    }

    @ViewBuilder
    private func workspaceContent(_ dest: WorkspaceDestination) -> some View {
        switch dest {
        case .tools:
            ShellToolsSheetView(store: store, palette: palette) { next in
                workspaceSheet = next
            }
        case .palette:
            QuickCommandPaletteSheet(store: store, palette: palette) { dest in
                switch dest {
                case "files": workspaceSheet = .files
                case "diff": workspaceSheet = .diff
                case "terminal": workspaceSheet = .terminal
                case "quota": workspaceSheet = .quota
                case "approvals":
                    workspaceSheet = nil
                    selectedTab = .approvals
                case "refresh":
                    workspaceSheet = nil
                    Task { await store.refresh() }
                default:
                    workspaceSheet = nil
                }
            }
        case .board:
            BoardScreen(store: store, palette: palette) { id in
                store.selectedDiffWorktreeId = id
                workspaceSheet = .diff
            }
        case .diff:
            DiffScreen(store: store, palette: palette)
        case .terminal:
            TerminalScreen(store: store, palette: palette)
        case .files:
            FilesScreen(store: store, palette: palette) { _ in
                workspaceSheet = .media
            }
        case .quota:
            QuotaScreen(store: store, palette: palette)
        case .roadmap:
            RoadmapScreen(store: store, palette: palette)
        case .ade:
            AdeScreen(store: store, palette: palette)
        case .pair:
            PairScreen(store: store, palette: palette)
        case .browser:
            PreviewBrowserSheet(store: store, palette: palette)
        case .media:
            MediaPreviewSheet(store: store, palette: palette)
        }
    }
}

/// Read-only 10-foot wallboard with `5%` overscan safe-area inset (`INV-SURF-10, 11`).
struct TvWallboardView: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    var body: some View {
        let morphIntent = store.activeMorphIntent
        let minTarget = CGFloat(max(64, Int(store.appearance.tvTouchTargetPt)))
        let quotaStatus = QuotaFormatting.tvWallboardQuotaLine(
            summary: store.quotaSummary,
            pool: store.poolStatus,
            connected: store.daemonConnected,
            showTelemetry: store.settings.showByoQuotaTelemetry,
            nowNs: QuotaFormatting.currentNowNs(pool: store.poolStatus, summary: store.quotaSummary)
        )
        GeometryReader { proxy in
            let insetX = proxy.size.width * 0.05
            let insetY = proxy.size.height * 0.05
            VStack(alignment: .leading, spacing: CGFloat(store.appearance.densitySectionGapPx) + 4) {
                HStack {
                    Text("Sharbh Wallboard")
                        .font(.system(size: 40, weight: .bold))
                    Spacer()
                    if let alertBadge = quotaStatus.alertBadge {
                        Text(alertBadge)
                            .font(.system(size: 20, weight: .semibold, design: .monospaced))
                            .padding(.horizontal, 14)
                            .padding(.vertical, 6)
                            .background(Color(srxHex: palette.errorHex).opacity(0.25))
                            .foregroundStyle(Color(srxHex: palette.errorHex))
                            .clipShape(Capsule())
                    }
                    Text("READ-ONLY KIOSK")
                        .font(.system(size: 20, weight: .semibold, design: .monospaced))
                        .padding(.horizontal, 14)
                        .frame(minHeight: minTarget)
                        .background(Color(srxRgba: palette.capsuleTvBgRgba))
                        .foregroundStyle(Color(srxRgba: palette.capsuleTvFgRgba))
                        .overlay(
                            Capsule().stroke(Color(srxRgba: palette.capsuleTvBorderRgba), lineWidth: 1.5)
                        )
                        .clipShape(Capsule())
                    Text("FX \(morphIntent.profile.shortLabel)")
                        .font(.system(size: 20, weight: .semibold, design: .monospaced))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Color(srxHex: palette.surfaceHex))
                        .clipShape(Capsule())
                    Text(store.daemonConnected ? "LIVE" : "STALE")
                        .font(.system(size: 24, weight: .semibold, design: .monospaced))
                        .padding(.horizontal, 16)
                        .padding(.vertical, 6)
                        .background(Color(srxHex: store.daemonConnected ? palette.secondaryHex : palette.errorHex).opacity(0.2))
                        .clipShape(Capsule())
                }
                Text("Read-only kiosk. Protected approvals require companion biometric confirmation.")
                    .font(.system(size: 24))
                    .foregroundStyle(.secondary)

                // Unified read-only 2x2 NormalizedTileGrid (`INV-SURF-10, 11`).
                VStack(spacing: 20) {
                    HStack(alignment: .top, spacing: 20) {
                        wallboardColumn(title: "Worktrees", count: store.worktrees.count, lines: store.worktrees.map { "\($0.slug) [\($0.cardState)]" }, cornerRadius: morphIntent.cardCornerRadius)
                        wallboardColumn(title: "Runs", count: store.runs.count, lines: store.runs.map { "\($0.name) (\($0.status))" }, cornerRadius: morphIntent.cardCornerRadius)
                    }
                    HStack(alignment: .top, spacing: 20) {
                        wallboardColumn(title: "Approvals", count: store.approvals.count, lines: store.approvals.map { "\($0.title) [\($0.status)]" }, cornerRadius: morphIntent.cardCornerRadius)
                        let healthLines = (quotaStatus.line.map { [$0] } ?? []) + [
                            "Worker: \(store.workerHealth?.state ?? "Dormant")",
                            "Failed: \(store.bgTasksSummary?.failedCount ?? 0)",
                        ] + (store.bgTasksSummary?.entries.prefix(4).map { "\($0.label) [\($0.state)]" } ?? [])
                        wallboardColumn(
                            title: "Tasks & Health",
                            count: Int(store.bgTasksSummary?.activeCount ?? 0),
                            lines: healthLines,
                            cornerRadius: morphIntent.cardCornerRadius
                        )
                    }
                }
                Spacer()
            }
            .padding(.horizontal, insetX)
            .padding(.vertical, insetY)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Color(srxHex: palette.backgroundHex))
            .foregroundStyle(Color(srxHex: palette.foregroundHex))
        }
        .task { await store.refreshQuotaAndPool() }
    }

    private func wallboardColumn(title: String, count: Int, lines: [String], cornerRadius: Double) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("\(title) (\(count))")
                .font(.system(size: 28, weight: .semibold))
            ForEach(Array(lines.prefix(6).enumerated()), id: \.offset) { _, line in
                Text(line)
                    .font(.system(size: 24, design: .monospaced))
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(18)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Color(srxHex: palette.surfaceHex))
        .clipShape(RoundedRectangle(cornerRadius: cornerRadius))
    }
}
