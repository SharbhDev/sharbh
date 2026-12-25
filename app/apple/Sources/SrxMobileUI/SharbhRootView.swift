import SrxMobileKit
import SwiftUI

public enum SharbhTab: Int, CaseIterable, Identifiable {
    case board = 0
    case chat = 1
    case terminal = 2
    case diff = 3
    case roadmap = 4
    case approvals = 5
    case ade = 6
    case pair = 7
    case settings = 8

    public var id: Int { rawValue }

    public var title: String {
        switch self {
        case .board: return "Board"
        case .chat: return "Chat"
        case .terminal: return "Terminal"
        case .diff: return "Diff"
        case .roadmap: return "Roadmap"
        case .approvals: return "Approvals"
        case .ade: return "ADE"
        case .pair: return "Pair"
        case .settings: return "Settings"
        }
    }

    public var systemImage: String {
        switch self {
        case .board: return "square.grid.2x2"
        case .chat: return "bubble.left.and.text.bubble.right"
        case .terminal: return "terminal"
        case .diff: return "doc.text.magnifyingglass"
        case .roadmap: return "point.3.connected.trianglepath.dotted"
        case .approvals: return "checkmark.shield"
        case .ade: return "sparkles.rectangle.stack"
        case .pair: return "qrcode"
        case .settings: return "gearshape"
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
}

/// Adaptive SwiftUI root shell for iPhone, iPad, macOS, and read-only TV kiosk.
public struct SharbhRootView: View {
    @ObservedObject private var store: SharbhStore
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var selectedTab: SharbhTab = .board

    public init(store: SharbhStore) {
        self.store = store
    }

    private var palette: SrxThemeColors {
        SrxThemeColors.resolve(store.themeId, cvdSafe: store.cvdSafe)
    }

    public var body: some View {
        Group {
            if store.client.tvKiosk {
                TvWallboardView(store: store, palette: palette)
            } else {
                GeometryReader { proxy in
                    if proxy.size.width >= 600 {
                        NavigationSplitView {
                            List(SharbhTab.allCases, selection: Binding<SharbhTab?>(
                                get: { selectedTab },
                                set: { if let next = $0 { selectedTab = next } }
                            )) { tab in
                                Label(tab.title, systemImage: tab.systemImage)
                                    .tag(tab)
                            }
                            .navigationTitle("Sharbh")
                        } detail: {
                            tabContent(selectedTab)
                        }
                    } else {
                        TabView(selection: $selectedTab) {
                            ForEach(SharbhTab.allCases) { tab in
                                tabContent(tab)
                                    .tabItem {
                                        Label(tab.title, systemImage: tab.systemImage)
                                    }
                                    .tag(tab)
                            }
                        }
                    }
                }
            }
        }
        .preferredColorScheme(palette.isDark ? .dark : .light)
        .tint(Color(srxHex: palette.primaryHex))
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
        .task {
            store.updateMorphTelemetry(reduceMotion: reduceMotion)
            await store.refresh()
            guard !Task.isCancelled else { return }
            store.startSse()
        }
    }

    @ViewBuilder
    private func tabContent(_ tab: SharbhTab) -> some View {
        switch tab {
        case .board:
            BoardScreen(store: store, palette: palette) { id in
                store.selectedDiffWorktreeId = id
                selectedTab = .diff
            }
        case .chat:
            ChatScreen(store: store, palette: palette)
        case .terminal:
            TerminalScreen(store: store, palette: palette)
        case .diff:
            DiffScreen(store: store, palette: palette)
        case .roadmap:
            RoadmapScreen(store: store, palette: palette)
        case .approvals:
            ApprovalsScreen(store: store, palette: palette)
        case .ade:
            AdeScreen(store: store, palette: palette)
        case .pair:
            PairScreen(store: store, palette: palette)
        case .settings:
            SettingsScreen(store: store, palette: palette)
        }
    }
}

/// Read-only 10-foot wallboard with `5%` overscan safe-area inset (`INV-SURF-10, 11`).
struct TvWallboardView: View {
    @ObservedObject var store: SharbhStore
    let palette: SrxThemeColors

    var body: some View {
        GeometryReader { proxy in
            let insetX = proxy.size.width * 0.05
            let insetY = proxy.size.height * 0.05
            VStack(alignment: .leading, spacing: 20) {
                HStack {
                    Text("Sharbh Wallboard")
                        .font(.system(size: 40, weight: .bold))
                    Spacer()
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

                HStack(alignment: .top, spacing: 20) {
                    wallboardColumn(title: "Worktrees", count: store.worktrees.count, lines: store.worktrees.map { "\($0.slug) [\($0.cardState)]" })
                    wallboardColumn(title: "Runs", count: store.runs.count, lines: store.runs.map { "\($0.name) (\($0.status))" })
                    wallboardColumn(title: "Approvals", count: store.approvals.count, lines: store.approvals.map { "\($0.title) [\($0.status)]" })
                }
                Spacer()
            }
            .padding(.horizontal, insetX)
            .padding(.vertical, insetY)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Color(srxHex: palette.backgroundHex))
            .foregroundStyle(Color(srxHex: palette.foregroundHex))
        }
    }

    private func wallboardColumn(title: String, count: Int, lines: [String]) -> some View {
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
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }
}
