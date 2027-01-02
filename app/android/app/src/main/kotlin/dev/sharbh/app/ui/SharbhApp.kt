package dev.sharbh.app.ui

import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.ui.PlayerView
import coil3.compose.AsyncImage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.sharbh.app.net.AntigravitySettings
import dev.sharbh.app.net.AskQuestionCard
import dev.sharbh.app.net.AuthAccountSummaryDto
import dev.sharbh.app.net.BgTasksSummaryDto
import dev.sharbh.app.net.ChatSessionDetailResp
import dev.sharbh.app.net.GatewaySettingsResp
import dev.sharbh.app.net.HostDiscoveryStatusDto
import dev.sharbh.app.net.HostProfile
import dev.sharbh.app.net.HostUsageRollupRespDto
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
import dev.sharbh.app.net.FederatedAttestationRecordDto
import dev.sharbh.app.net.IdeImportResult
import dev.sharbh.app.net.IdeStateSummary
import dev.sharbh.app.net.IdentityDeviceDto
import dev.sharbh.app.net.IdentityProfileSummaryDto
import dev.sharbh.app.net.IdentityRecoveryExportResponse
import dev.sharbh.app.net.IdentityStatusResponse
import dev.sharbh.app.net.IdentityVaultId
import dev.sharbh.app.net.MeshPeerDto
import dev.sharbh.app.net.MeshStatusResponse
import dev.sharbh.app.net.PluginSummary
import dev.sharbh.app.net.PluginUiSlotSummary
import dev.sharbh.app.net.PoolStatusDto
import dev.sharbh.app.net.QuotaSummaryDto
import dev.sharbh.app.net.RunRecord
import dev.sharbh.app.net.SwarmEventRecord
import dev.sharbh.app.net.MediaBlobHandle
import dev.sharbh.app.net.MediaTempFileManager
import dev.sharbh.app.net.UsageSummary
import dev.sharbh.app.net.WorkerHealthDto
import dev.sharbh.app.net.WorkspaceFileListItemDto
import dev.sharbh.app.net.WorkspaceFileReadResponse
import dev.sharbh.app.net.WorktreeDiffResp
import dev.sharbh.app.net.WorktreeRecord
import dev.sharbh.app.net.antigravityMobileWorkflows
import dev.sharbh.app.net.movePinDown
import dev.sharbh.app.net.movePinUp
import dev.sharbh.app.net.DispatchRecord
import dev.sharbh.app.net.ROAM_MOBILE_CHIP_STRIP
import dev.sharbh.app.net.RoamCanvasOpDto
import dev.sharbh.app.net.RoamDocsRespDto
import dev.sharbh.app.net.RoamInboxItemDto
import dev.sharbh.app.net.RoamInviteDto
import dev.sharbh.app.net.RoamMessageHitDto
import dev.sharbh.app.net.RoamOnboardingDto
import dev.sharbh.app.net.RoamPlaceDto
import dev.sharbh.app.net.RoamPluginRowDto
import dev.sharbh.app.net.RoamPresenceDto
import dev.sharbh.app.net.RoamStepsInfoDto
import dev.sharbh.app.net.RoamThingDto
import dev.sharbh.app.net.TaskRecord
import dev.sharbh.app.ffi.LifecyclePhase
import dev.sharbh.app.ffi.MobileAppearanceDto
import dev.sharbh.app.ffi.MobileThemeEntry
import dev.sharbh.app.ffi.SrxMobileBridge
import dev.sharbh.app.ffi.SrxThemeGroupFilter
import dev.sharbh.app.ffi.SrxThemePolarityFilter
import dev.sharbh.app.ffi.SrxUiDensity
import dev.sharbh.app.ffi.getAppearance
import dev.sharbh.app.ffi.listThemes
import dev.sharbh.app.ffi.setAppearance
import dev.sharbh.app.ffi.setSurface
import dev.sharbh.app.theme.SRX_MOBILE_ANDROID_MIN_TOUCH_TARGET_DP
import dev.sharbh.app.theme.SRX_MOBILE_LEFT_EDGE_OS_EXCLUSION_DP
import dev.sharbh.app.theme.SrxChromePosture
import dev.sharbh.app.theme.SrxMobileChromeScrollState
import dev.sharbh.app.theme.SrxMorphEffectIntent
import dev.sharbh.app.theme.SrxMorphPolicy
import dev.sharbh.app.theme.SrxMorphProfile
import dev.sharbh.app.theme.SrxMorphSliderMode
import dev.sharbh.app.theme.SrxMorphTelemetry
import dev.sharbh.app.theme.SrxPalette
import dev.sharbh.app.theme.SrxThemeId
import dev.sharbh.app.theme.rgbaToComposeColor
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SharbhApp(
    client: GatewayClient,
    worktrees: List<WorktreeRecord>,
    runs: List<RunRecord>,
    sessions: List<LiveSessionInfo>,
    approvals: List<PendingApprovalRecord>,
    daemonConnected: Boolean,
    onApproveBiometric: (String, Boolean) -> Unit,
    quotaRefreshSeq: Int = 0,
    pairs: List<PairedDeviceRecord> = emptyList(),
    planItems: List<PlanListItem> = emptyList(),
    planMermaid: String = "",
    swarmEvents: List<SwarmEventRecord> = emptyList(),
    onConnectionSaved: (String, String) -> Unit = { _, _ -> },
    onRefresh: () -> Unit = {},
    morphTelemetry: SrxMorphTelemetry = SrxMorphTelemetry(),
    initialMorphMode: SrxMorphSliderMode = SrxMorphSliderMode.Auto,
    onPersistMorphMode: (SrxMorphSliderMode) -> Unit = {},
    lifecyclePhase: LifecyclePhase = LifecyclePhase.FOREGROUND,
    mediaTempStore: MediaTempFileManager? = null,
    statusBanner: String? = null,
    onDismissStatusBanner: () -> Unit = {},
    onDeviceRevoked: () -> Unit = {},
) {
    val bridge = remember { runCatching { SrxMobileBridge.open() }.getOrNull() }
    val appScope = rememberCoroutineScope()
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val context = LocalContext.current
    val resolvedMediaStore = remember(mediaTempStore, context) {
        mediaTempStore ?: MediaTempFileManager(context.cacheDir)
    }
    var activeMediaBlob by remember { mutableStateOf<MediaBlobHandle?>(null) }
    var localBanner by remember { mutableStateOf<String?>(null) }
    DisposableEffect(lifecyclePhase, resolvedMediaStore) {
        if (lifecyclePhase == LifecyclePhase.SUSPEND_NOW) {
            resolvedMediaStore.wipeAll()
            activeMediaBlob = null
        }
        onDispose {}
    }
    var appearance by remember {
        mutableStateOf<MobileAppearanceDto?>(
            runCatching {
                bridge?.setSurface(client.tvKiosk)
                bridge?.getAppearance()
            }.getOrNull(),
        )
    }
    var themeCatalog by remember {
        mutableStateOf<List<MobileThemeEntry>>(
            runCatching { bridge?.listThemes().orEmpty() }.getOrDefault(emptyList()),
        )
    }
    DisposableEffect(bridge) {
        onDispose { bridge?.close() }
    }
    var morphMode by remember(initialMorphMode, client.tvKiosk) {
        mutableStateOf<SrxMorphSliderMode>(
            if (client.tvKiosk) SrxMorphSliderMode.Auto else initialMorphMode,
        )
    }
    val morphIntent = SrxMorphPolicy.evaluate(
        mode = morphMode,
        telemetry = morphTelemetry.copy(tvKiosk = client.tvKiosk),
    )
    var chromeScroll by remember { mutableStateOf(SrxMobileChromeScrollState()) }
    LaunchedEffect(approvals.size) {
        chromeScroll = chromeScroll.withZone0Active(approvals.isNotEmpty())
    }
    val chromeNestedScroll = remember(approvals.size, chromeScroll.posture) {
        object : NestedScrollConnection {
            override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset {
                if (available.y < -4f || available.y > 4f) {
                    chromeScroll = chromeScroll.withScrollDelta(-available.y)
                }
                return Offset.Zero
            }
        }
    }

    val systemDark = isSystemInDarkTheme()
    var themePolarity by remember { mutableStateOf(SrxThemePolarityMode.SYSTEM) }
    var themeId by remember {
        mutableStateOf(appearance?.let { SrxThemeId.fromSlug(it.themeSlug) } ?: SrxThemeId.SHARBH_DARK)
    }
    var cvdSafe by remember { mutableStateOf(appearance?.cvdSafe ?: false) }
    var density by remember { mutableStateOf(appearance?.density ?: SrxUiDensity.NORMAL) }
    var settings by remember { mutableStateOf(MobileSettingsState()) }
    // Minimal <= 4-tab shell booting directly into Chat.
    var selectedTab by remember { mutableIntStateOf(0) }
    var workspaceSheetRoute by remember { mutableStateOf<String?>(null) }
    val labels = listOf("Chat", "Approvals", "Workspace", "Settings")

    fun applyAppearance(
        nextSlug: String = appearance?.themeSlug ?: themeId.slug,
        nextCvd: Boolean = cvdSafe,
        nextDensity: SrxUiDensity = density,
        nextFidelityU8: UByte? = null,
    ) {
        if (client.tvKiosk) return
        val updated = runCatching {
            bridge?.setAppearance(nextSlug, nextCvd, nextDensity, nextFidelityU8)
        }.getOrNull()
        if (updated != null) {
            appearance = updated
            themeId = SrxThemeId.fromSlug(updated.themeSlug)
            cvdSafe = updated.cvdSafe
            density = updated.density
        } else {
            themeId = SrxThemeId.fromSlug(nextSlug)
            cvdSafe = nextCvd
            density = nextDensity
        }
    }

    LaunchedEffect(systemDark, themePolarity, client.tvKiosk) {
        if (client.tvKiosk) return@LaunchedEffect
        val wantDark = when (themePolarity) {
            SrxThemePolarityMode.SYSTEM -> systemDark
            SrxThemePolarityMode.LIGHT -> false
            SrxThemePolarityMode.DARK -> true
        }
        val currentSlug = appearance?.themeSlug ?: themeId.slug
        val nextSlug = resolvePolarityCounterpartSlug(currentSlug, wantDark, themeCatalog)
        if (nextSlug != currentSlug) {
            applyAppearance(nextSlug = nextSlug)
        }
    }

    val colorScheme = appearance?.let { SrxPalette.fromAppearance(it) }
        ?: SrxPalette.colorScheme(themeId, cvdSafe)

    MaterialTheme(colorScheme = colorScheme) {
        if (client.tvKiosk) {
            TvWallboardScreen(
                worktrees = worktrees,
                runs = runs,
                approvals = approvals,
                connected = daemonConnected,
                appearance = appearance,
                morphIntent = morphIntent,
                client = client,
                quotaRefreshSeq = quotaRefreshSeq,
            )
            return@MaterialTheme
        }
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val isWide = maxWidth >= 600.dp
            val content: @Composable (Modifier) -> Unit = { mod ->
                Column(modifier = mod) {
                    if (approvals.isNotEmpty()) {
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = SRX_MOBILE_ANDROID_MIN_TOUCH_TARGET_DP.dp)
                                .padding(horizontal = 12.dp, vertical = 6.dp)
                                .clickable { selectedTab = 1 },
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    "Zone 0 Approval Beacon: ${approvals.size} pending",
                                    style = MaterialTheme.typography.labelLarge,
                                )
                                Text("Review", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                    val bannerText = statusBanner ?: localBanner
                    if (!bannerText.isNullOrEmpty() && (!chromeScroll.barsCollapsed || approvals.isNotEmpty())) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                bannerText,
                                modifier = Modifier.weight(1f),
                                style = MaterialTheme.typography.bodySmall,
                            )
                            TextButton(onClick = {
                                localBanner = null
                                onDismissStatusBanner()
                            }) { Text("Dismiss") }
                        }
                    }
                    val pageMod = Modifier.weight(1f).fillMaxWidth()
                    when (selectedTab) {
                        0 -> ChatScreen(
                            modifier = pageMod,
                            client = client,
                            settings = settings,
                            onOpenDrawer = { appScope.launch { drawerState.open() } },
                            onOpenPair = { workspaceSheetRoute = "Pair" },
                            onOpenTool = { workspaceSheetRoute = it },
                        )
                        1 -> ApprovalsScreen(pageMod, client, approvals, runs, onApproveBiometric, onRefresh)
                        2 -> WorkspaceScreen(
                            modifier = pageMod,
                            minTouchDp = (appearance?.touchTargetAndroidDp ?: 48).coerceAtLeast(48),
                            onOpen = { workspaceSheetRoute = it },
                        )
                        else -> SettingsScreen(
                            modifier = pageMod,
                            client = client,
                            themeId = themeId,
                            themePolarity = themePolarity,
                            cvdSafe = cvdSafe,
                            density = density,
                            appearance = appearance,
                            themeCatalog = themeCatalog,
                            settings = settings,
                            morphMode = morphMode,
                            morphIntent = morphIntent,
                            onThemePolarityChange = { if (!client.tvKiosk) themePolarity = it },
                            onThemeSlugChange = { applyAppearance(nextSlug = it) },
                            onCvdChange = { applyAppearance(nextCvd = it) },
                            onDensityChange = { applyAppearance(nextDensity = it) },
                            onSettingsChange = { settings = it },
                            onMorphModeChange = { next ->
                                if (!client.tvKiosk) {
                                    morphMode = next
                                    onPersistMorphMode(next)
                                    val resolved = SrxMorphPolicy.evaluate(
                                        mode = next,
                                        telemetry = morphTelemetry.copy(tvKiosk = false),
                                    )
                                    applyAppearance(nextFidelityU8 = resolved.profile.rank.toUByte())
                                }
                            },
                        )
                    }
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
                        NavigationRailItem(
                            selected = workspaceSheetRoute == "Pair",
                            onClick = { workspaceSheetRoute = "Pair" },
                            icon = { Text("P") },
                            label = { Text("Pair") },
                        )
                    }
                    content(Modifier.weight(1f).fillMaxSize())
                }
            } else {
                // Reserve >= 24 dp left-edge OS back-swipe exclusion when drawer is closed.
                val _leftEdgeExclusionDp = SRX_MOBILE_LEFT_EDGE_OS_EXCLUSION_DP
                ModalNavigationDrawer(
                    drawerState = drawerState,
                    gesturesEnabled = drawerState.isOpen,
                    drawerContent = {
                        ModalDrawerSheet {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text("Sharbh", style = MaterialTheme.typography.titleLarge)
                                Button(
                                    modifier = Modifier.fillMaxWidth(),
                                    onClick = {
                                        appScope.launch { drawerState.close() }
                                        workspaceSheetRoute = "Pair"
                                    },
                                ) { Text("Pair Host") }
                                labels.forEachIndexed { idx, label ->
                                    TextButton(
                                        modifier = Modifier.fillMaxWidth(),
                                        onClick = {
                                            selectedTab = idx
                                            appScope.launch { drawerState.close() }
                                        },
                                    ) { Text(label) }
                                }
                                if (!client.tvKiosk) {
                                    HorizontalDivider()
                                    Text("Chrome Posture", style = MaterialTheme.typography.labelLarge)
                                    SrxChromePosture.entries.forEach { posture ->
                                        TextButton(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .heightIn(min = SRX_MOBILE_ANDROID_MIN_TOUCH_TARGET_DP.dp),
                                            onClick = {
                                                chromeScroll = chromeScroll.withPosture(posture)
                                            },
                                        ) {
                                            val suffix = if (chromeScroll.posture == posture) " (Active)" else ""
                                            Text("${posture.label}$suffix")
                                        }
                                    }
                                }
                            }
                        }
                    },
                ) {
                    Scaffold(
                        bottomBar = {
                            if (!chromeScroll.barsCollapsed || approvals.isNotEmpty()) {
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
                            }
                        },
                    ) { padding ->
                        content(Modifier.padding(padding).fillMaxSize().nestedScroll(chromeNestedScroll))
                    }
                }
            }
        }

        val activeRoute = workspaceSheetRoute
        if (activeRoute != null) {
            ModalBottomSheet(onDismissRequest = { workspaceSheetRoute = null }) {
                Column(modifier = Modifier.fillMaxWidth().heightIn(min = 360.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(activeRoute, style = MaterialTheme.typography.titleMedium)
                        TextButton(
                            modifier = Modifier.minimumInteractiveComponentSize(),
                            onClick = { workspaceSheetRoute = null },
                        ) { Text("Close") }
                    }
                    val sheetMod = Modifier.fillMaxWidth().weight(1f, fill = false)
                    when (activeRoute) {
                        "Tools" -> ShellToolsSheetScreen(sheetMod, client) { next ->
                            workspaceSheetRoute = next
                        }
                        "Palette", "Command Palette" -> QuickCommandPaletteSheet(sheetMod) { dest ->
                            when (dest) {
                                "files" -> workspaceSheetRoute = "Files"
                                "diff" -> workspaceSheetRoute = "Diff"
                                "terminal" -> workspaceSheetRoute = "Terminal"
                                "quota" -> workspaceSheetRoute = "Quota"
                                "approvals" -> {
                                    workspaceSheetRoute = null
                                    selectedTab = 1
                                }
                                "refresh" -> {
                                    workspaceSheetRoute = null
                                    onRefresh()
                                }
                                else -> workspaceSheetRoute = null
                            }
                        }
                        "Board" -> BoardScreen(sheetMod, client, worktrees, runs, onRefresh)
                        "Diff", "Review" -> DiffScreen(sheetMod, client, worktrees, morphIntent)
                        "Terminal" -> TerminalScreen(sheetMod, client, sessions, morphIntent, onRefresh, lifecyclePhase)
                        "Files" -> FilesScreen(
                            modifier = sheetMod,
                            client = client,
                            mediaTempStore = resolvedMediaStore,
                            onMediaLoaded = { blob ->
                                activeMediaBlob = blob
                                workspaceSheetRoute = "Media"
                            },
                            onError = { localBanner = it },
                        )
                        "Browser" -> PreviewBrowserSheet(sheetMod, client) { localBanner = it }
                        "Media" -> MediaPreviewSheet(
                            modifier = sheetMod,
                            client = client,
                            mediaTempStore = resolvedMediaStore,
                            activeBlob = activeMediaBlob,
                            onBlobLoaded = { activeMediaBlob = it },
                            onWiped = {
                                resolvedMediaStore.wipeAll()
                                activeMediaBlob = null
                                localBanner = "Media temp cache cleared"
                            },
                            onError = { localBanner = it },
                        )
                        "Quota" -> QuotaScreen(sheetMod, client, quotaRefreshSeq)
                        "Roadmap" -> RoadmapScreen(sheetMod, client, planItems, planMermaid, swarmEvents)
                        "ADE" -> AdeScreen(sheetMod, client)
                        "Pair" -> PairScreen(
                            modifier = sheetMod,
                            client = client,
                            daemonConnected = daemonConnected,
                            pairs = pairs,
                            themeId = themeId,
                            activeThemeSlug = appearance?.themeSlug ?: themeId.slug,
                            cardCornerRadiusDp = appearance?.cardRadiusPx?.toInt() ?: morphIntent.cardCornerRadiusDp,
                            cvdSafe = cvdSafe,
                            onThemeChange = { applyAppearance(nextSlug = it.slug) },
                            onCvdChange = { applyAppearance(nextCvd = it) },
                            onConnectionSaved = onConnectionSaved,
                            onRefresh = onRefresh,
                            onDeviceRevoked = {
                                resolvedMediaStore.wipeAll()
                                activeMediaBlob = null
                                onDeviceRevoked()
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun WorkspaceScreen(
    modifier: Modifier,
    minTouchDp: Int,
    onOpen: (String) -> Unit,
) {
    val items = listOf(
        "Tools" to "Open File, Review, Terminal, Browser, Media, Plugins, Tasks",
        "Command Palette" to "Jump to Files, Diff, Terminal, Quota, or Approvals",
        "Board" to "Worktrees, runs, and MCP diagnostics",
        "Diff" to "Unified diffs and inline review",
        "Browser" to "Sandboxed @eN preview browser",
        "Terminal" to "Live PTY sessions",
        "Media" to "Bounded Coil, PdfRenderer, and Media3 preview",
        "Files" to "Confined worktree files",
        "Quota" to "Subscription quota and account pool",
        "Roadmap" to "Plan DAG and task list",
        "ADE" to "Plugins, mesh, and identity",
        "Pair" to "Device pairing and host link",
    )
    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Workspace", style = MaterialTheme.typography.titleLarge) }
        items(items) { (title, subtitle) ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = minTouchDp.dp)
                    .minimumInteractiveComponentSize()
                    .clickable { onOpen(title) },
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text(title, style = MaterialTheme.typography.titleMedium)
                    Text(subtitle, style = MaterialTheme.typography.bodySmall)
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
    appearance: MobileAppearanceDto? = null,
    morphIntent: SrxMorphEffectIntent,
    bgTasksSummary: dev.sharbh.app.net.BgTasksSummaryDto? = null,
    workerHealth: dev.sharbh.app.net.WorkerHealthDto? = null,
    client: GatewayClient? = null,
    quotaRefreshSeq: Int = 0,
) {
    var quotaSummary by remember { mutableStateOf<QuotaSummaryDto?>(null) }
    var poolStatus by remember { mutableStateOf<PoolStatusDto?>(null) }
    var showQuotaTelemetry by remember { mutableStateOf(true) }
    LaunchedEffect(client?.baseUrl, client?.token, quotaRefreshSeq, connected) {
        if (client != null && connected) {
            val (nextQuota, nextPool, nextShow) = withContext(Dispatchers.IO) {
                val q = runCatching { client.fetchQuotaSummary() }.getOrNull()
                val p = runCatching { client.fetchPoolStatus() }.getOrNull()
                val show = runCatching { client.getAntigravitySettings().showByoQuotaTelemetry }.getOrDefault(true)
                Triple(q, p, show)
            }
            quotaSummary = nextQuota
            poolStatus = nextPool
            showQuotaTelemetry = nextShow
        }
    }
    val quotaStatus = dev.sharbh.app.net.QuotaFormatting.tvWallboardQuotaLine(
        summary = quotaSummary,
        pool = poolStatus,
        connected = connected,
        showTelemetry = showQuotaTelemetry,
        nowNs = dev.sharbh.app.net.QuotaFormatting.currentNowNs(poolStatus, quotaSummary),
    )
    // Enforce >= 5% overscan safe area margin for 10-foot Android TV displays.
    val minTarget = (appearance?.tvTouchTargetPt ?: 64).coerceAtLeast(64).dp
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 48.dp, vertical = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("Sharbh Wallboard", fontSize = 40.sp)
            Spacer(Modifier.weight(1f))
            quotaStatus.alertBadge?.let { alertBadge ->
                Box(
                    modifier = Modifier
                        .background(MaterialTheme.colorScheme.error.copy(alpha = 0.2f), RoundedCornerShape(50))
                        .border(1.dp, MaterialTheme.colorScheme.error, RoundedCornerShape(50))
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        alertBadge,
                        color = MaterialTheme.colorScheme.error,
                        fontSize = 18.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Spacer(Modifier.size(12.dp))
            }
            Text(
                "FX ${morphIntent.profile.shortLabel} · ${morphIntent.targetRefreshHz} Hz",
                fontSize = 20.sp,
                fontFamily = FontFamily.Monospace,
            )
            Spacer(Modifier.size(12.dp))
            if (appearance != null) {
                Box(
                    modifier = Modifier
                        .heightIn(min = minTarget)
                        .background(rgbaToComposeColor(appearance.capsuleTvBgRgba), RoundedCornerShape(50))
                        .border(1.dp, rgbaToComposeColor(appearance.capsuleTvBorderRgba), RoundedCornerShape(50))
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        "READ-ONLY KIOSK",
                        color = rgbaToComposeColor(appearance.capsuleTvFgRgba),
                        fontSize = 18.sp,
                    )
                }
                Spacer(Modifier.size(12.dp))
            }
            Text(if (connected) "LIVE" else "STALE", fontSize = 24.sp)
        }
        Text(
            "Read-only kiosk. Protected approvals require companion biometric confirmation.",
            fontSize = 24.sp,
        )
        // Unified read-only 2x2 NormalizedTileGrid (`INV-SURF-10, 11`).
        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                WallboardCard(Modifier.weight(1f), "Worktrees (${worktrees.size})", worktrees.map { "${it.slug} [${it.cardState}]" }, morphIntent)
                WallboardCard(Modifier.weight(1f), "Runs (${runs.size})", runs.map { "${it.name} (${it.status})" }, morphIntent)
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                WallboardCard(Modifier.weight(1f), "Approvals (${approvals.size})", approvals.map { "${it.title} [${it.status}]" }, morphIntent)
                val taskLines = listOfNotNull(quotaStatus.line) + listOf(
                    "Worker: ${workerHealth?.state ?: "Dormant"}",
                    "Failed: ${bgTasksSummary?.failedCount ?: 0}",
                ) + (bgTasksSummary?.entries?.take(4)?.map { "${it.label} [${it.state}]" } ?: emptyList())
                WallboardCard(Modifier.weight(1f), "Tasks & Health (${bgTasksSummary?.activeCount ?: 0})", taskLines, morphIntent)
            }
        }
    }
}

@Composable
private fun QuickCommandPaletteSheet(
    modifier: Modifier,
    onSelect: (String) -> Unit,
) {
    var query by remember { mutableStateOf("") }
    val matches = dev.sharbh.app.net.QuickCommandPalette.filter(query)
    Column(
        modifier = modifier.padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            label = { Text("Filter commands") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(matches) { item ->
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .clickable { onSelect(item.destination) },
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(item.title, style = MaterialTheme.typography.titleSmall)
                        Text(item.subtitle, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun ShellToolsSheetScreen(
    modifier: Modifier,
    client: GatewayClient,
    onNavigate: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var tasksSummary by remember { mutableStateOf<dev.sharbh.app.net.BgTasksSummaryDto?>(null) }
    var workerHealth by remember { mutableStateOf<dev.sharbh.app.net.WorkerHealthDto?>(null) }
    var statusMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(client.baseUrl, client.token) {
        tasksSummary = runCatching { withContext(Dispatchers.IO) { client.fetchBgTasksSummary() } }.getOrNull()
        workerHealth = runCatching { withContext(Dispatchers.IO) { client.fetchWorkerHealth() } }.getOrNull()
    }

    val tools = listOf(
        Triple("Open File", "Read confined worktree files", "Files"),
        Triple("Review", "Unified diffs and inline comments", "Diff"),
        Triple("Terminal", "Predictive echo PTY sessions", "Terminal"),
        Triple("Browser", "Worktree preview snapshots", "Board"),
        Triple("Media", "Image and PDF metadata preview", "Files"),
        Triple("Plugins", "Slots, policy, and lifecycle", "ADE"),
    )
    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Internal Tools (7)", style = MaterialTheme.typography.titleMedium) }
        items(tools) { (title, subtitle, target) ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .minimumInteractiveComponentSize()
                    .clickable { onNavigate(target) },
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(title, style = MaterialTheme.typography.titleSmall)
                    Text(subtitle, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item {
            Text(
                "Background Tasks (${tasksSummary?.activeCount ?: 0})",
                style = MaterialTheme.typography.titleMedium,
            )
        }
        val entries = tasksSummary?.entries ?: emptyList()
        if (entries.isEmpty()) {
            item { Text("No active background tasks.", style = MaterialTheme.typography.bodySmall) }
        } else {
            items(entries) { entry ->
                Text("${entry.label} · ${entry.kind} [${entry.state}]", style = MaterialTheme.typography.bodySmall)
            }
        }
        item {
            Text(
                "Webview Worker: ${workerHealth?.state ?: "Dormant"} · trips ${workerHealth?.crashTrips ?: 0}",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        if (!client.tvKiosk) {
            item {
                Button(
                    modifier = Modifier.minimumInteractiveComponentSize(),
                    onClick = {
                        scope.launch {
                            val res = runCatching { withContext(Dispatchers.IO) { client.restartWorker() } }
                            statusMessage = res.fold(
                                onSuccess = { "Restart: ${it.state}" },
                                onFailure = { "Error: ${it.message}" },
                            )
                            workerHealth = runCatching { withContext(Dispatchers.IO) { client.fetchWorkerHealth() } }.getOrNull()
                        }
                    },
                ) { Text("Restart Worker") }
            }
        } else {
            item { Text("TV kiosk mode is read-only", style = MaterialTheme.typography.bodySmall) }
        }
        statusMessage?.let { msg ->
            item { Text(msg, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@Composable
private fun WallboardCard(
    modifier: Modifier,
    title: String,
    lines: List<String>,
    morphIntent: SrxMorphEffectIntent,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(morphIntent.cardCornerRadiusDp.dp),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    ) {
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
    val coroutineScope = rememberCoroutineScope()
    var newSlug by remember { mutableStateOf("") }
    var boardError by remember { mutableStateOf<String?>(null) }
    var mcpStatus by remember { mutableStateOf<McpStatusResp?>(null) }
    var mcpGrants by remember { mutableStateOf<List<McpGrantDto>>(emptyList()) }
    var lastMcpCall by remember { mutableStateOf<McpCallResp?>(null) }
    var mcpError by remember { mutableStateOf<String?>(null) }

    fun refreshMcp() {
        coroutineScope.launch(Dispatchers.IO) {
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
        }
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
                                    coroutineScope.launch(Dispatchers.IO) {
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
                                    }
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
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.updateWorktreeCard(wt.id, next) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    boardError = null
                                                    onRefresh()
                                                }
                                                .onFailure { boardError = it.message ?: "Update card failed" }
                                        }
                                    }
                                },
                            ) { Text("Next State") }
                            OutlinedButton(
                                onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.removeWorktree(wt.id, force = false) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    boardError = null
                                                    onRefresh()
                                                }
                                                .onFailure { boardError = it.message ?: "Remove worktree failed" }
                                        }
                                    }
                                },
                            ) { Text("Remove") }
                        }
                    }
                }
            }
        }
        item { Text("Runs (${runs.size})", style = MaterialTheme.typography.titleLarge) }
        if (!client.tvKiosk) {
            item {
                var newRunName by remember { mutableStateOf("") }
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = newRunName,
                            onValueChange = { newRunName = it },
                            label = { Text("New Run Name") },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = {
                                val trimmed = newRunName.trim()
                                if (trimmed.isNotEmpty()) {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.createRun(trimmed) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    newRunName = ""
                                                    boardError = null
                                                    onRefresh()
                                                }
                                                .onFailure { boardError = it.message ?: "Create run failed" }
                                        }
                                    }
                                }
                            },
                        ) { Text("Start Run") }
                    }
                }
            }
        }
        items(runs) { run ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(run.name, style = MaterialTheme.typography.titleMedium)
                    Text("Status: ${run.status}", style = MaterialTheme.typography.bodySmall)
                    if (!client.tvKiosk && run.status != "completed") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (run.status == "stopped") {
                                Button(
                                    onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.updateRun(run.id, "active") }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        boardError = null
                                                        onRefresh()
                                                    }
                                                    .onFailure { boardError = it.message ?: "Resume run failed" }
                                            }
                                        }
                                    },
                                ) { Text("Resume") }
                            }
                            if (run.status == "active") {
                                OutlinedButton(
                                    onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.updateRun(run.id, "stopped") }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        boardError = null
                                                        onRefresh()
                                                    }
                                                    .onFailure { boardError = it.message ?: "Stop run failed" }
                                            }
                                        }
                                    },
                                ) { Text("Stop") }
                            }
                            if (run.status != "completed") {
                                Button(
                                    onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.updateRun(run.id, "completed") }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        boardError = null
                                                        onRefresh()
                                                    }
                                                    .onFailure { boardError = it.message ?: "Complete run failed" }
                                            }
                                        }
                                    },
                                ) { Text("Complete") }
                            }
                        }
                    }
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
                                        coroutineScope.launch(Dispatchers.IO) {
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
                                        }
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
                                            coroutineScope.launch(Dispatchers.IO) {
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
                                            }
                                        }) { Text("Call") }
                                        OutlinedButton(onClick = {
                                            coroutineScope.launch(Dispatchers.IO) {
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
                                            }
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
                            coroutineScope.launch(Dispatchers.IO) {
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
                            }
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
    morphIntent: SrxMorphEffectIntent,
    onRefresh: () -> Unit,
    lifecyclePhase: LifecyclePhase = LifecyclePhase.FOREGROUND,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val coroutineScope = rememberCoroutineScope()
    var selectedId by remember { mutableStateOf<String?>(sessions.firstOrNull()?.sessionId) }
    var commandInput by remember { mutableStateOf("") }
    var outputBuffer by remember { mutableStateOf("") }
    var wsStatus by remember { mutableStateOf("Idle") }
    var terminalError by remember { mutableStateOf<String?>(null) }
    var activeSocket by remember { mutableStateOf<WebSocket?>(null) }

    DisposableEffect(selectedId, client.baseUrl, client.token, lifecyclePhase) {
        val targetId = selectedId
        val isPaused = lifecyclePhase == LifecyclePhase.BACKGROUND_GRACE ||
            lifecyclePhase == LifecyclePhase.SUSPEND_NOW
        val socket = if (targetId != null && !isPaused) {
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
            Text(
                dev.sharbh.app.net.TerminalExtraKeys.hostConnectionLabel(
                    baseUrl = client.baseUrl,
                    connected = wsStatus == "Connected",
                ),
                style = MaterialTheme.typography.bodySmall,
                color = if (wsStatus == "Connected") MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
            )
            if (wsStatus != "Connected") {
                TextButton(
                    modifier = Modifier.minimumInteractiveComponentSize(),
                    onClick = onRefresh,
                ) { Text("Retry") }
            }
        }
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
                        coroutineScope.launch(Dispatchers.IO) {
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
                        }
                    },
                ) { Text("Spawn") }
                OutlinedButton(
                    enabled = selectedId != null,
                    onClick = {
                        val id = selectedId ?: return@OutlinedButton
                        coroutineScope.launch(Dispatchers.IO) {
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
                        }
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
                    shape = RoundedCornerShape(morphIntent.cardCornerRadiusDp.dp),
                    elevation = CardDefaults.cardElevation(defaultElevation = morphIntent.cardElevationDp.dp),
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
        Card(
            modifier = Modifier.weight(0.65f).fillMaxWidth(),
            shape = RoundedCornerShape(morphIntent.cardCornerRadiusDp.dp),
            elevation = CardDefaults.cardElevation(defaultElevation = morphIntent.cardElevationDp.dp),
        ) {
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
            LazyRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(dev.sharbh.app.net.TerminalExtraKeys.all) { key ->
                    OutlinedButton(
                        modifier = Modifier.minimumInteractiveComponentSize(),
                        enabled = selectedId != null,
                        onClick = {
                            val id = selectedId ?: return@OutlinedButton
                            val socket = activeSocket
                            if (socket != null) {
                                socket.send(key.sequence)
                            } else {
                                coroutineScope.launch(Dispatchers.IO) {
                                    runCatching { client.writeSession(id, key.sequence) }
                                        .onFailure { err ->
                                            mainHandler.post { terminalError = err.message ?: "Write failed" }
                                        }
                                }
                            }
                        },
                    ) { Text(key.label, fontFamily = FontFamily.Monospace) }
                }
            }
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
                            coroutineScope.launch(Dispatchers.IO) {
                                runCatching { client.writeSession(id, line) }
                                    .onFailure { err ->
                                        mainHandler.post { terminalError = err.message ?: "Write failed" }
                                    }
                            }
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
    morphIntent: SrxMorphEffectIntent,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val coroutineScope = rememberCoroutineScope()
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
        coroutineScope.launch(Dispatchers.IO) {
            val loaded = runCatching { client.listDiffComments() }.getOrDefault(emptyList())
            mainHandler.post { comments = loaded }
        }
    }

    fun loadDiff(id: String, cached: Boolean) {
        loading = true
        diffError = null
        coroutineScope.launch(Dispatchers.IO) {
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
        }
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
                    shape = RoundedCornerShape(morphIntent.cardCornerRadiusDp.dp),
                    elevation = CardDefaults.cardElevation(defaultElevation = morphIntent.cardElevationDp.dp),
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
        val activeWtId = selectedWorktreeId
        val patchBody = diffResp?.diffUtf8.orEmpty()
        if (!client.tvKiosk && activeWtId != null && patchBody.isNotEmpty()) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    modifier = Modifier.minimumInteractiveComponentSize(),
                    onClick = {
                        coroutineScope.launch(Dispatchers.IO) {
                            val res = runCatching {
                                client.applyWorktreePatch(activeWtId, patchBody, checkOnly = true)
                            }
                            mainHandler.post {
                                res
                                    .onSuccess { r ->
                                        diffError = if (r.ok) "Patch check passed." else "Patch check failed."
                                    }
                                    .onFailure { diffError = it.message ?: "Patch check failed" }
                            }
                        }
                    },
                ) { Text("Check Patch") }
                Button(
                    modifier = Modifier.minimumInteractiveComponentSize(),
                    onClick = {
                        coroutineScope.launch(Dispatchers.IO) {
                            val res = runCatching {
                                client.applyWorktreePatch(activeWtId, patchBody, checkOnly = false)
                            }
                            mainHandler.post {
                                res
                                    .onSuccess { r ->
                                        diffError = if (r.applied) "Patch applied." else "Patch not applied."
                                    }
                                    .onFailure { diffError = it.message ?: "Apply patch failed" }
                            }
                        }
                    },
                ) { Text("Apply Patch") }
            }
        }
        Card(
            modifier = Modifier.weight(0.72f).fillMaxWidth(),
            shape = RoundedCornerShape(morphIntent.cardCornerRadiusDp.dp),
            elevation = CardDefaults.cardElevation(defaultElevation = morphIntent.cardElevationDp.dp),
        ) {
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
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.resolveDiffComment(c.annotationId, !c.resolved) }
                                        mainHandler.post { res.onSuccess { loadComments() } }
                                    }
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
                    coroutineScope.launch(Dispatchers.IO) {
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
                    }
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
    val coroutineScope = rememberCoroutineScope()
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
        coroutineScope.launch(Dispatchers.IO) {
            val loadedItems = runCatching { client.listPlanItems().items }.getOrNull()
            val loadedCycles = runCatching { client.planGraph().parseDag().cycleEdges }.getOrNull()
            mainHandler.post {
                if (loadedItems != null) items = loadedItems
                if (loadedCycles != null) cycleEdges = loadedCycles
            }
        }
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
                        coroutineScope.launch(Dispatchers.IO) {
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
                        }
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
                                coroutineScope.launch(Dispatchers.IO) {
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
                                }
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
                        coroutineScope.launch(Dispatchers.IO) {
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
                        }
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
                            coroutineScope.launch(Dispatchers.IO) {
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
                            }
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

@OptIn(ExperimentalMaterial3Api::class)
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
    val coroutineScope = rememberCoroutineScope()
    var gates by remember { mutableStateOf<List<GateRecord>>(emptyList()) }
    var tasks by remember { mutableStateOf<List<TaskRecord>>(emptyList()) }
    var dispatches by remember { mutableStateOf<List<DispatchRecord>>(emptyList()) }
    var gateError by remember { mutableStateOf<String?>(null) }

    fun refreshGates() {
        coroutineScope.launch(Dispatchers.IO) {
            val loaded = runs.flatMap { run ->
                runCatching { client.listGates(run.id) }.getOrDefault(emptyList())
            }
            val loadedTasks = runs.flatMap { run ->
                runCatching { client.listTasks(run.id) }.getOrDefault(emptyList())
            }.take(128)
            val loadedDispatches = runs.flatMap { run ->
                runCatching { client.listWorkers(run.id) }.getOrDefault(emptyList())
            }.take(128)
            mainHandler.post {
                gates = loaded
                tasks = loadedTasks
                dispatches = loadedDispatches
            }
        }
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
                    Text(ap.bindingSummary, style = MaterialTheme.typography.bodySmall)
                    if (ap.isNonReversible) {
                        Text(
                            "NON-REVERSIBLE",
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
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
                                        coroutineScope.launch(Dispatchers.IO) {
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
                                        }
                                    },
                                ) { Text(opt) }
                            }
                        }
                    }
                }
            }
        }
        item {
            Text("Orca Tasks (${tasks.size})", style = MaterialTheme.typography.titleLarge)
        }
        if (tasks.isEmpty()) {
            item {
                Text("No orchestration tasks.", style = MaterialTheme.typography.bodySmall)
            }
        }
        items(tasks) { task ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(task.title, style = MaterialTheme.typography.titleMedium)
                    val noteLabel = task.note?.takeIf { it.isNotEmpty() }?.let { " · $it" }.orEmpty()
                    Text("ID: ${task.id} · Status: ${task.status}$noteLabel", style = MaterialTheme.typography.bodySmall)
                    if (!client.tvKiosk && task.status != "completed") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (task.status == "ready" || task.status == "blocked" || task.status == "failed") {
                                Button(
                                    onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.startWorker(task.runId, task.id, "claude") }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        gateError = null
                                                        refreshGates()
                                                        onRefresh()
                                                    }
                                                    .onFailure { gateError = it.message ?: "Start worker failed" }
                                            }
                                        }
                                    },
                                ) { Text("Run") }
                            }
                            Button(
                                onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.updateTask(task.id, "completed") }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    gateError = null
                                                    refreshGates()
                                                    onRefresh()
                                                }
                                                .onFailure { gateError = it.message ?: "Update task failed" }
                                        }
                                    }
                                },
                            ) { Text("Complete") }
                            if (task.status != "blocked") {
                                OutlinedButton(
                                    onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.updateTask(task.id, "blocked") }
                                            mainHandler.post {
                                                res
                                                    .onSuccess {
                                                        gateError = null
                                                        refreshGates()
                                                        onRefresh()
                                                    }
                                                    .onFailure { gateError = it.message ?: "Block task failed" }
                                            }
                                        }
                                    },
                                ) { Text("Block") }
                            }
                        }
                    }
                }
            }
        }
        item {
            Text("Orca Workers (${dispatches.size})", style = MaterialTheme.typography.titleLarge)
        }
        if (dispatches.isEmpty()) {
            item {
                Text("No worker dispatches.", style = MaterialTheme.typography.bodySmall)
            }
        }
        items(dispatches) { disp ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("${disp.agent} · ${disp.dispatchId}", style = MaterialTheme.typography.titleMedium)
                    val summaryLabel = disp.summary?.takeIf { it.isNotEmpty() }?.let { " · $it" }.orEmpty()
                    Text("Task: ${disp.taskId} · Status: ${disp.status}$summaryLabel", style = MaterialTheme.typography.bodySmall)
                    if (!client.tvKiosk && disp.status == "dispatched") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching {
                                            client.finishWorker(disp.taskId, disp.dispatchId, "completed", "settled")
                                        }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    gateError = null
                                                    refreshGates()
                                                    onRefresh()
                                                }
                                                .onFailure { gateError = it.message ?: "Complete worker failed" }
                                        }
                                    }
                                },
                            ) { Text("Complete") }
                            OutlinedButton(
                                onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching {
                                            client.finishWorker(disp.taskId, disp.dispatchId, "failed", "failed")
                                        }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    gateError = null
                                                    refreshGates()
                                                    onRefresh()
                                                }
                                                .onFailure { gateError = it.message ?: "Fail worker failed" }
                                        }
                                    }
                                },
                            ) { Text("Fail") }
                        }
                    }
                }
            }
        }
        item {
            var readerRunId by remember { mutableStateOf(runs.firstOrNull()?.id.orEmpty()) }
            var readerRecipient by remember { mutableStateOf("@all") }
            var readerPreview by remember { mutableStateOf("") }
            var readerStatus by remember { mutableStateOf<String?>(null) }
            LaunchedEffect(runs) {
                if (readerRunId.isBlank()) {
                    runs.firstOrNull()?.id?.let { readerRunId = it }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Orca Mailbox Reader (Read-Only)", style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(value = readerRunId, onValueChange = { readerRunId = it }, label = { Text("Run ID") }, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = readerRecipient, onValueChange = { readerRecipient = it }, label = { Text("Recipient (@all, @idle, @worktree:id)") }, modifier = Modifier.fillMaxWidth())
                    OutlinedButton(
                        onClick = {
                            val effectiveRun = readerRunId.trim().ifEmpty { runs.firstOrNull()?.id.orEmpty() }
                            val recipient = readerRecipient.trim()
                            if (effectiveRun.isEmpty()) {
                                readerStatus = "Run ID is required"
                                return@OutlinedButton
                            }
                            if (recipient.isEmpty()) {
                                readerStatus = "Recipient is required"
                                return@OutlinedButton
                            }
                            coroutineScope.launch(Dispatchers.IO) {
                                val res = runCatching {
                                    client.checkInbox(effectiveRun, recipient, markRead = false)
                                }
                                mainHandler.post {
                                    res
                                        .onSuccess { arr ->
                                            val lines = (0 until minOf(arr.length(), 5)).map { idx ->
                                                val obj = arr.getJSONObject(idx)
                                                "${obj.optString("sender", "?")}: ${obj.optString("body", "")}"
                                            }
                                            readerPreview = lines.joinToString(" | ")
                                            readerStatus = "Checked ${arr.length()} message(s)"
                                        }
                                        .onFailure { readerStatus = it.message ?: "Check failed" }
                                }
                            }
                        },
                    ) { Text("Check Inbox (Read-Only)") }
                    if (readerStatus != null) {
                        Text(readerStatus.orEmpty(), style = MaterialTheme.typography.bodySmall)
                    }
                    if (readerPreview.isNotEmpty()) {
                        Text(readerPreview, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        if (!client.tvKiosk) {
            item {
                var orcaRunId by remember { mutableStateOf(runs.firstOrNull()?.id.orEmpty()) }
                var orcaTaskId by remember { mutableStateOf("") }
                var orcaTaskTitle by remember { mutableStateOf("") }
                var orcaGateQuestion by remember { mutableStateOf("") }
                var orcaAgent by remember { mutableStateOf("claude") }
                var orcaTargetServer by remember { mutableStateOf("") }
                var orcaInjectPrompt by remember { mutableStateOf("") }
                var orcaRecipient by remember { mutableStateOf("@all") }
                var orcaMessage by remember { mutableStateOf("") }
                var orcaCowSlug by remember { mutableStateOf("") }
                var orcaDispatchId by remember { mutableStateOf("") }
                var orcaOutcome by remember { mutableStateOf("completed") }
                var orcaSummary by remember { mutableStateOf("") }
                var orcaStatus by remember { mutableStateOf<String?>(null) }
                var orcaInboxPreview by remember { mutableStateOf("") }
                LaunchedEffect(runs) {
                    if (orcaRunId.isBlank()) {
                        runs.firstOrNull()?.id?.let { orcaRunId = it }
                    }
                }

                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Orca Orchestration", style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(value = orcaCowSlug, onValueChange = { orcaCowSlug = it }, label = { Text("CoW Worktree Slug") }, modifier = Modifier.fillMaxWidth())
                        OutlinedButton(
                            onClick = {
                                val slug = orcaCowSlug.trim()
                                if (slug.isEmpty()) {
                                    orcaStatus = "Worktree slug is required"
                                    return@OutlinedButton
                                }
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching {
                                        client.createWorktree(slug, cowSeed = true)
                                    }
                                    mainHandler.post {
                                        res
                                            .onSuccess {
                                                orcaStatus = "Created CoW worktree ${it.slug}"
                                                onRefresh()
                                            }
                                            .onFailure { orcaStatus = it.message ?: "CoW worktree failed" }
                                    }
                                }
                            },
                        ) { Text("Create CoW Worktree") }
                        OutlinedTextField(value = orcaRunId, onValueChange = { orcaRunId = it }, label = { Text("Run ID") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = orcaTaskTitle, onValueChange = { orcaTaskTitle = it }, label = { Text("Task title") }, modifier = Modifier.fillMaxWidth())
                        OutlinedButton(
                            onClick = {
                                val runId = orcaRunId.trim()
                                val title = orcaTaskTitle.trim()
                                if (runId.isEmpty()) {
                                    orcaStatus = "Run ID is required"
                                    return@OutlinedButton
                                }
                                if (title.isEmpty()) {
                                    orcaStatus = "Task title is required"
                                    return@OutlinedButton
                                }
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching {
                                        client.createTask(runId, title)
                                    }
                                    mainHandler.post {
                                        res
                                            .onSuccess {
                                                orcaTaskTitle = ""
                                                orcaStatus = "Created task ${it.id}"
                                                refreshGates()
                                                onRefresh()
                                            }
                                            .onFailure { orcaStatus = it.message ?: "Create task failed" }
                                    }
                                }
                            },
                        ) { Text("Create Task") }
                        OutlinedTextField(value = orcaGateQuestion, onValueChange = { orcaGateQuestion = it }, label = { Text("Decision gate question") }, modifier = Modifier.fillMaxWidth())
                        OutlinedButton(
                            onClick = {
                                val runId = orcaRunId.trim()
                                val question = orcaGateQuestion.trim()
                                if (runId.isEmpty()) {
                                    orcaStatus = "Run ID is required"
                                    return@OutlinedButton
                                }
                                if (question.isEmpty()) {
                                    orcaStatus = "Decision gate question is required"
                                    return@OutlinedButton
                                }
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching {
                                        client.createGate(runId, question, listOf("approve", "reject"))
                                    }
                                    mainHandler.post {
                                        res
                                            .onSuccess {
                                                orcaGateQuestion = ""
                                                orcaStatus = "Created gate ${it.id}"
                                                refreshGates()
                                                onRefresh()
                                            }
                                            .onFailure { orcaStatus = it.message ?: "Create gate failed" }
                                    }
                                }
                            },
                        ) { Text("Create Gate") }
                        OutlinedTextField(value = orcaTaskId, onValueChange = { orcaTaskId = it }, label = { Text("Task ID") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = orcaAgent, onValueChange = { orcaAgent = it }, label = { Text("Agent") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = orcaTargetServer, onValueChange = { orcaTargetServer = it }, label = { Text("Target Server (--on, optional)") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = orcaInjectPrompt, onValueChange = { orcaInjectPrompt = it }, label = { Text("Inject Prompt (--inject, optional)") }, modifier = Modifier.fillMaxWidth())
                        Button(
                            onClick = {
                                val runId = orcaRunId.trim()
                                val taskId = orcaTaskId.trim()
                                val agent = orcaAgent.trim()
                                if (runId.isEmpty()) {
                                    orcaStatus = "Run ID is required"
                                    return@Button
                                }
                                if (taskId.isEmpty()) {
                                    orcaStatus = "Task ID is required"
                                    return@Button
                                }
                                if (agent.isEmpty()) {
                                    orcaStatus = "Agent is required"
                                    return@Button
                                }
                                val srv = orcaTargetServer.trim().ifEmpty { null }
                                val prompt = orcaInjectPrompt.trim().ifEmpty { null }
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching {
                                        client.startWorker(runId, taskId, agent, srv, prompt)
                                    }
                                    mainHandler.post {
                                        res
                                            .onSuccess {
                                                orcaStatus = "Worker ${it.optString("dispatch_id", "started")} started"
                                                onRefresh()
                                            }
                                            .onFailure { orcaStatus = it.message ?: "Worker start failed" }
                                    }
                                }
                            },
                        ) { Text("Start Worker") }
                        OutlinedTextField(value = orcaDispatchId, onValueChange = { orcaDispatchId = it }, label = { Text("Dispatch ID") }, modifier = Modifier.fillMaxWidth())
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf("completed", "failed", "blocked").forEach { choice ->
                                FilterChip(
                                    selected = orcaOutcome == choice,
                                    onClick = { orcaOutcome = choice },
                                    label = { Text(choice) },
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                )
                            }
                        }
                        OutlinedTextField(value = orcaSummary, onValueChange = { orcaSummary = it }, label = { Text("Summary (optional)") }, modifier = Modifier.fillMaxWidth())
                        OutlinedButton(
                            onClick = {
                                val taskId = orcaTaskId.trim()
                                val dispatchId = orcaDispatchId.trim()
                                val outcome = orcaOutcome.trim().lowercase()
                                val summary = orcaSummary.trim()
                                if (taskId.isEmpty()) {
                                    orcaStatus = "Task ID is required"
                                    return@OutlinedButton
                                }
                                if (dispatchId.isEmpty()) {
                                    orcaStatus = "Dispatch ID is required"
                                    return@OutlinedButton
                                }
                                if (outcome !in setOf("completed", "failed", "blocked")) {
                                    orcaStatus = "Worker outcome must be completed, failed, or blocked"
                                    return@OutlinedButton
                                }
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching {
                                        client.finishWorker(
                                            taskId,
                                            dispatchId,
                                            outcome,
                                            summary,
                                        )
                                    }
                                    mainHandler.post {
                                        res
                                            .onSuccess {
                                                orcaStatus = "Worker ${it.optString("dispatch_id", dispatchId)} settled (${it.optString("status", outcome)})"
                                                onRefresh()
                                            }
                                            .onFailure { orcaStatus = it.message ?: "Worker settle failed" }
                                    }
                                }
                            },
                        ) { Text("Settle Worker") }
                        OutlinedTextField(value = orcaRecipient, onValueChange = { orcaRecipient = it }, label = { Text("Recipient (@all, @idle, @worktree:id)") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = orcaMessage, onValueChange = { orcaMessage = it }, label = { Text("Mailbox message") }, modifier = Modifier.fillMaxWidth())
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = {
                                    val runId = orcaRunId.trim()
                                    val recipient = orcaRecipient.trim()
                                    val body = orcaMessage.trim()
                                    if (runId.isEmpty()) {
                                        orcaStatus = "Run ID is required"
                                        return@OutlinedButton
                                    }
                                    if (recipient.isEmpty()) {
                                        orcaStatus = "Recipient is required"
                                        return@OutlinedButton
                                    }
                                    if (body.isEmpty()) {
                                        orcaStatus = "Mailbox message is required"
                                        return@OutlinedButton
                                    }
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching {
                                            client.sendInbox(runId, "android-operator", recipient, body)
                                        }
                                        mainHandler.post {
                                            res
                                                .onSuccess { orcaStatus = "Sent to $recipient" }
                                                .onFailure { orcaStatus = it.message ?: "Send failed" }
                                        }
                                    }
                                },
                            ) { Text("Send") }
                            OutlinedButton(
                                onClick = {
                                    val runId = orcaRunId.trim()
                                    val recipient = orcaRecipient.trim()
                                    if (runId.isEmpty()) {
                                        orcaStatus = "Run ID is required"
                                        return@OutlinedButton
                                    }
                                    if (recipient.isEmpty()) {
                                        orcaStatus = "Recipient is required"
                                        return@OutlinedButton
                                    }
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching {
                                            client.checkInbox(runId, recipient, markRead = false)
                                        }
                                        mainHandler.post {
                                            res
                                                .onSuccess { arr ->
                                                    val lines = (0 until minOf(arr.length(), 5)).map { idx ->
                                                        val obj = arr.getJSONObject(idx)
                                                        "${obj.optString("sender", "?")}: ${obj.optString("body", "")}"
                                                    }
                                                    orcaInboxPreview = lines.joinToString(" | ")
                                                    orcaStatus = "Checked ${arr.length()} message(s)"
                                                }
                                                .onFailure { orcaStatus = it.message ?: "Check failed" }
                                        }
                                    }
                                },
                            ) { Text("Check") }
                        }
                        if (orcaStatus != null) {
                            Text(orcaStatus.orEmpty(), style = MaterialTheme.typography.bodySmall)
                        }
                        if (orcaInboxPreview.isNotEmpty()) {
                            Text(orcaInboxPreview, style = MaterialTheme.typography.bodySmall)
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
    activeThemeSlug: String = themeId.slug,
    cardCornerRadiusDp: Int = 12,
    cvdSafe: Boolean,
    onThemeChange: (SrxThemeId) -> Unit,
    onCvdChange: (Boolean) -> Unit,
    onConnectionSaved: (String, String) -> Unit,
    onRefresh: () -> Unit,
    onDeviceRevoked: () -> Unit = {},
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val coroutineScope = rememberCoroutineScope()
    var url by remember(client.baseUrl) { mutableStateOf(client.baseUrl) }
    var token by remember(client.token) { mutableStateOf(client.token) }
    var localPairs by remember(pairs) { mutableStateOf(pairs) }
    var freshTicket by remember { mutableStateOf<String?>(null) }
    var pairStatus by remember { mutableStateOf<String?>(null) }
    var pairError by remember { mutableStateOf<String?>(null) }

    fun refreshPairs() {
        coroutineScope.launch(Dispatchers.IO) {
            val res = runCatching { client.listPairs() }
            mainHandler.post {
                res
                    .onSuccess {
                        localPairs = it
                        pairError = null
                    }
                    .onFailure { pairError = it.message ?: "Load pairs failed" }
            }
        }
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
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(cardCornerRadiusDp.dp),
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Appearance (64 Built-In Themes)", style = MaterialTheme.typography.titleMedium)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Theme: $activeThemeSlug")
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
                                coroutineScope.launch(Dispatchers.IO) {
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
                                }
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
                                        coroutineScope.launch(Dispatchers.IO) {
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
                                        }
                                    },
                                ) { Text("Approve") }
                            }
                            OutlinedButton(
                                onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.revokePair(pair.id) }
                                        mainHandler.post {
                                            res
                                                .onSuccess {
                                                    pairError = null
                                                    if (pair.surface != "tv") {
                                                        onDeviceRevoked()
                                                    } else {
                                                        refreshPairs()
                                                        onRefresh()
                                                    }
                                                }
                                                .onFailure { pairError = it.message ?: "Revoke failed" }
                                        }
                                    }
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
    onOpenDrawer: () -> Unit = {},
    onOpenPair: () -> Unit = {},
    onOpenTool: (String) -> Unit = {},
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val coroutineScope = rememberCoroutineScope()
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
        coroutineScope.launch(Dispatchers.IO) {
            val detail = runCatching { client.getChatSession(sid) }.getOrNull()
            mainHandler.post { if (detail != null) activeDetail = detail }
        }
    }

    fun refreshChat(overrideThreadId: String? = null) {
        coroutineScope.launch(Dispatchers.IO) {
            val s = runCatching { client.listChatSessions(includeArchived = showArchived) }.getOrDefault(emptyList())
            val p = runCatching { client.getPins().pinnedIds }.getOrDefault(emptyList())
            val t = runCatching { client.listThreads() }.getOrDefault(emptyList())
            val tid = overrideThreadId ?: activeThreadId ?: t.firstOrNull()?.id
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
        }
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
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                item { OutlinedButton(onClick = onOpenDrawer) { Text("Sessions") } }
                item { OutlinedButton(onClick = onOpenPair) { Text("Pair") } }
                item { OutlinedButton(onClick = { onOpenTool("Browser") }) { Text("Browser") } }
                item { OutlinedButton(onClick = { onOpenTool("Review") }) { Text("Review") } }
                item { OutlinedButton(onClick = { onOpenTool("Terminal") }) { Text("Terminal") } }
                item { OutlinedButton(onClick = { onOpenTool("Media") }) { Text("Media") } }
                item { OutlinedButton(onClick = { onOpenTool("Files") }) { Text("Files") } }
            }
        }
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
                                coroutineScope.launch(Dispatchers.IO) {
                                    runCatching { client.updateChatSession(sid, agentMode = selectedAgentMode) }
                                    mainHandler.post { refreshChat() }
                                }
                            }
                        }) { Text(selectedAgentMode) }
                        OutlinedButton(onClick = {
                            showArchived = !showArchived
                            refreshChat()
                        }) { Text(if (showArchived) "Hide Archived" else "Show Archived") }
                        Button(onClick = {
                            coroutineScope.launch(Dispatchers.IO) {
                                val res = runCatching { client.createChatSession(selectedAgentMode) }
                                mainHandler.post {
                                    res.onSuccess {
                                        activeSessionId = it.sessionId
                                        status = "Created ${it.sessionId} ($selectedAgentMode)"
                                        refreshChat()
                                    }.onFailure { status = it.message ?: "Create failed" }
                                }
                            }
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
                                    coroutineScope.launch(Dispatchers.IO) { runCatching { client.syncPins(1, next) } }
                                }) { Text("Up") }
                                TextButton(onClick = {
                                    val next = movePinDown(pinnedIds, pinId)
                                    pinnedIds = next
                                    coroutineScope.launch(Dispatchers.IO) { runCatching { client.syncPins(1, next) } }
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
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.updateChatSession(chat.sessionId, archived = false) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            activeSessionId = it.sessionId
                                            status = "Restored ${it.sessionId}"
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Restore failed" }
                                    }
                                }
                            }) { Text("Restore") }
                        } else {
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.syncPins(2, listOf(chat.sessionId)) }
                                    mainHandler.post { res.onSuccess { pinnedIds = it.pinnedIds } }
                                }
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
                        coroutineScope.launch(Dispatchers.IO) {
                            val res = runCatching { client.updateChatSession(sid, title = next) }
                            mainHandler.post {
                                res.onSuccess {
                                    status = "Renamed ${it.sessionId} -> ${it.title}"
                                    refreshChat()
                                }.onFailure { status = it.message ?: "Rename failed" }
                            }
                        }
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
                                coroutineScope.launch(Dispatchers.IO) {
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
                                }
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
                            modifier = Modifier.fillMaxWidth().clickable {
                                activeThreadId = thr.id
                                refreshChat(thr.id)
                            },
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
                                coroutineScope.launch(Dispatchers.IO) {
                                    runCatching { client.switchThreadModel(curTid, nextProv, "default") }
                                    mainHandler.post { refreshChat() }
                                }
                            }) { Text("Swap") }
                            OutlinedButton(onClick = {
                                val text = promptText.trim().ifEmpty { "Continue" }
                                coroutineScope.launch(Dispatchers.IO) {
                                    runCatching { client.queueThreadPrompt(curTid, settings.defaultPromptDelivery, text) }
                                    mainHandler.post { refreshChat() }
                                }
                            }) { Text(if (settings.defaultPromptDelivery == "queue") "Queue" else "Steer") }
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    runCatching { client.handoffThread(curTid, nextProv) }
                                    mainHandler.post { refreshChat() }
                                }
                            }) { Text("Handoff") }
                            OutlinedButton(onClick = {
                                val turn = (threads.firstOrNull { it.id == curTid }?.turnCount ?: 0) + 1
                                coroutineScope.launch(Dispatchers.IO) {
                                    runCatching { client.createThreadCheckpoint(curTid, turn, "mobile") }
                                    mainHandler.post { refreshChat() }
                                }
                            }) { Text("Ckpt") }
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    runCatching { client.archiveThread(curTid) }
                                    mainHandler.post { refreshChat() }
                                }
                            }) { Text("Archive") }
                        }
                        val wtId = threads.firstOrNull { it.id == curTid }?.worktreeId?.trim()?.takeIf { it.isNotEmpty() }
                        if (wtId != null) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.commitWorktree(wtId, "feat: mobile commit") }
                                        mainHandler.post {
                                            res.onSuccess { status = "Committed ${it.commitOid}" }
                                                .onFailure { status = it.message ?: "Commit failed" }
                                        }
                                    }
                                }) { Text("Commit") }
                                OutlinedButton(onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.pushWorktree(wtId, "origin") }
                                        mainHandler.post {
                                            res.onSuccess { status = "Pushed ${it.branch} -> ${it.remote}" }
                                                .onFailure { status = it.message ?: "Push failed" }
                                        }
                                    }
                                }) { Text("Push") }
                                OutlinedButton(onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.draftWorktreePr(wtId, settings.defaultPrBaseBranch) }
                                        mainHandler.post {
                                            res.onSuccess { prDraft = it }
                                                .onFailure { status = it.message ?: "PR draft failed" }
                                        }
                                    }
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
                                    coroutineScope.launch(Dispatchers.IO) {
                                        runCatching { client.revertThreadCheckpoint(curTidForCp, cp.id, true, cp.treeOid) }
                                        mainHandler.post { refreshChat() }
                                    }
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
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.cancelChatInbox(sid, pending.inboxId) }
                                            mainHandler.post {
                                                res.onSuccess {
                                                    status = "Cancelled inbox #${pending.inboxId}"
                                                    loadDetail(sid)
                                                }.onFailure { status = it.message ?: "Cancel failed" }
                                            }
                                        }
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
                                coroutineScope.launch(Dispatchers.IO) {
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
                                }
                            }) { Text("Send") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                val txt = promptText.trim().ifEmpty { "status check" }
                                coroutineScope.launch(Dispatchers.IO) {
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
                                }
                            }) { Text("Voice Check") }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) { runCatching { client.revertChat(sid, 0) } }
                            }) { Text("Stage") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) { runCatching { client.revertChat(sid, 1) } }
                            }) { Text("Clear") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) { runCatching { client.revertChat(sid, 2) } }
                            }) { Text("Commit") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) { runCatching { client.revertChat(sid, 3) } }
                            }) { Text("Undo") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) { runCatching { client.revertChat(sid, 4) } }
                            }) { Text("Redo") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) { runCatching { client.compactChat(sid) } }
                            }) { Text("Compact") }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.moveChatSession(sid, "repo-alt") }
                                    mainHandler.post {
                                        res.onSuccess {
                                            status = "Moved $sid -> repo-alt"
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Move failed" }
                                    }
                                }
                            }) { Text("Move") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.createChatSession(parentSessionId = sid) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            activeSessionId = it.sessionId
                                            status = "Forked $sid -> ${it.sessionId}"
                                            loadDetail(it.sessionId)
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Fork failed" }
                                    }
                                }
                            }) { Text("Fork") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.interruptChat(sid) }
                                    mainHandler.post {
                                        res.onSuccess { status = "Interrupted $sid" }
                                            .onFailure { status = it.message ?: "Interrupt failed" }
                                    }
                                }
                            }) { Text("Interrupt") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.exportChatSession(sid) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            status = "sanitized=${it.sanitized} nodes=${it.nodeCount} sha256=${it.sha256Hex.take(12)}"
                                        }.onFailure { status = it.message ?: "Export failed" }
                                    }
                                }
                            }) { Text("Export") }
                            OutlinedButton(onClick = {
                                val sid = activeSessionId ?: return@OutlinedButton
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.deleteChatSession(sid) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            activeSessionId = null
                                            activeDetail = null
                                            status = "Archived $sid"
                                            refreshChat()
                                        }.onFailure { status = it.message ?: "Archive failed" }
                                    }
                                }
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
                                coroutineScope.launch(Dispatchers.IO) {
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
                                }
                            }) { Text("Import") }
                        }
                    }
                }
            }
        }
    }
}

enum class SrxThemePolarityMode(val label: String) {
    SYSTEM("System"),
    LIGHT("Light"),
    DARK("Dark"),
}

private fun resolvePolarityCounterpartSlug(
    currentSlug: String,
    wantDark: Boolean,
    catalog: List<MobileThemeEntry>,
): String {
    if (currentSlug.endsWith("-dark") && !wantDark) {
        val candidate = currentSlug.removeSuffix("-dark") + "-light"
        return if (catalog.isEmpty() || catalog.any { it.slug == candidate }) candidate else SrxThemeId.SHARBH_LIGHT.slug
    }
    if (currentSlug.endsWith("-light") && wantDark) {
        val candidate = currentSlug.removeSuffix("-light") + "-dark"
        return if (catalog.isEmpty() || catalog.any { it.slug == candidate }) candidate else SrxThemeId.SHARBH_DARK.slug
    }
    return if (wantDark) SrxThemeId.SHARBH_DARK.slug else SrxThemeId.SHARBH_LIGHT.slug
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsScreen(
    modifier: Modifier,
    client: GatewayClient,
    themeId: SrxThemeId,
    themePolarity: SrxThemePolarityMode,
    cvdSafe: Boolean,
    density: SrxUiDensity,
    appearance: MobileAppearanceDto?,
    themeCatalog: List<MobileThemeEntry>,
    settings: MobileSettingsState,
    morphMode: SrxMorphSliderMode,
    morphIntent: SrxMorphEffectIntent,
    onThemePolarityChange: (SrxThemePolarityMode) -> Unit,
    onThemeSlugChange: (String) -> Unit,
    onCvdChange: (Boolean) -> Unit,
    onDensityChange: (SrxUiDensity) -> Unit,
    onSettingsChange: (MobileSettingsState) -> Unit,
    onMorphModeChange: (SrxMorphSliderMode) -> Unit,
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val coroutineScope = rememberCoroutineScope()
    var showThemePicker by remember { mutableStateOf(false) }
    var themeQuery by remember { mutableStateOf("") }
    var groupFilter by remember { mutableStateOf(SrxThemeGroupFilter.ALL) }
    var polarityFilter by remember { mutableStateOf(SrxThemePolarityFilter.ALL) }
    val minTouchDp = (appearance?.touchTargetAndroidDp ?: 48).coerceAtLeast(48)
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
            coroutineScope.launch(Dispatchers.IO) {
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
            }
        }
    }

    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Settings (14 Categories Parity)", style = MaterialTheme.typography.titleLarge) }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Appearance", style = MaterialTheme.typography.titleMedium)
                    Text("Color Mode", style = MaterialTheme.typography.labelLarge)
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        SrxThemePolarityMode.entries.forEachIndexed { idx, mode ->
                            SegmentedButton(
                                selected = themePolarity == mode,
                                enabled = !client.tvKiosk,
                                modifier = Modifier
                                    .heightIn(min = minTouchDp.dp)
                                    .minimumInteractiveComponentSize(),
                                onClick = { onThemePolarityChange(mode) },
                                shape = SegmentedButtonDefaults.itemShape(
                                    index = idx,
                                    count = SrxThemePolarityMode.entries.size,
                                ),
                                label = { Text(mode.label) },
                            )
                        }
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = minTouchDp.dp)
                            .minimumInteractiveComponentSize(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Theme: ${appearance?.themeSlug ?: themeId.slug}")
                        Button(
                            enabled = !client.tvKiosk,
                            modifier = Modifier.minimumInteractiveComponentSize(),
                            onClick = { showThemePicker = true },
                        ) { Text("Choose") }
                    }
                    Text("Density", style = MaterialTheme.typography.labelLarge)
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        SrxUiDensity.entries.forEachIndexed { idx, preset ->
                            SegmentedButton(
                                selected = density == preset,
                                enabled = !client.tvKiosk,
                                modifier = Modifier
                                    .heightIn(min = minTouchDp.dp)
                                    .minimumInteractiveComponentSize(),
                                onClick = { onDensityChange(preset) },
                                shape = SegmentedButtonDefaults.itemShape(
                                    index = idx,
                                    count = SrxUiDensity.entries.size,
                                ),
                                label = { Text(preset.label) },
                            )
                        }
                    }
                    appearance?.clampReason?.let { reason ->
                        Text("Clamped: $reason", style = MaterialTheme.typography.bodySmall)
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = minTouchDp.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("CVD-Safe Mode")
                        Switch(
                            checked = cvdSafe,
                            enabled = !client.tvKiosk,
                            onCheckedChange = onCvdChange,
                        )
                    }
                    OutlinedButton(
                        modifier = Modifier.minimumInteractiveComponentSize(),
                        onClick = {
                            onSettingsChange(settings.copy(diffStyle = if (settings.diffStyle == "unified") "split" else "unified"))
                        },
                    ) { Text("Diff Style: ${settings.diffStyle}") }
                }
            }
            if (showThemePicker) {
                val filtered = themeCatalog.filter {
                    it.matches(themeQuery, groupFilter, polarityFilter)
                }
                val trinity = filtered.filter { it.group.equals("trinity", ignoreCase = true) }
                val community = filtered.filter { it.group.equals("community", ignoreCase = true) }
                ModalBottomSheet(onDismissRequest = { showThemePicker = false }) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Themes", style = MaterialTheme.typography.titleMedium)
                            TextButton(
                                modifier = Modifier.minimumInteractiveComponentSize(),
                                onClick = { showThemePicker = false },
                            ) { Text("Done") }
                        }
                        OutlinedTextField(
                            value = themeQuery,
                            onValueChange = { themeQuery = it },
                            label = { Text("Search themes") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            items(SrxThemeGroupFilter.entries) { chip ->
                                FilterChip(
                                    selected = groupFilter == chip,
                                    onClick = { groupFilter = chip },
                                    label = { Text(chip.label) },
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                )
                            }
                        }
                        LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            items(SrxThemePolarityFilter.entries) { chip ->
                                FilterChip(
                                    selected = polarityFilter == chip,
                                    onClick = { polarityFilter = chip },
                                    label = { Text(chip.label) },
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                )
                            }
                        }
                        val cardCornerRadiusDp = appearance?.cardRadiusPx?.toInt() ?: morphIntent.cardCornerRadiusDp
                        val badgeCornerRadiusDp = appearance?.badgeRadiusPx?.toInt() ?: morphIntent.badgeCornerRadiusDp
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth().heightIn(max = 380.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            if (trinity.isNotEmpty()) {
                                item { Text("Trinity", style = MaterialTheme.typography.labelLarge) }
                                items(trinity) { entry ->
                                    ThemePickerRow(
                                        entry = entry,
                                        selected = entry.slug == (appearance?.themeSlug ?: themeId.slug),
                                        minTouchDp = minTouchDp,
                                        cardCornerRadiusDp = cardCornerRadiusDp,
                                        badgeCornerRadiusDp = badgeCornerRadiusDp,
                                    ) {
                                        onThemeSlugChange(entry.slug)
                                        showThemePicker = false
                                    }
                                }
                            }
                            if (community.isNotEmpty()) {
                                item { Text("Community", style = MaterialTheme.typography.labelLarge) }
                                items(community) { entry ->
                                    ThemePickerRow(
                                        entry = entry,
                                        selected = entry.slug == (appearance?.themeSlug ?: themeId.slug),
                                        minTouchDp = minTouchDp,
                                        cardCornerRadiusDp = cardCornerRadiusDp,
                                        badgeCornerRadiusDp = badgeCornerRadiusDp,
                                    ) {
                                        onThemeSlugChange(entry.slug)
                                        showThemePicker = false
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        item {
            val morphBorder = when (morphIntent.profile) {
                SrxMorphProfile.F5 -> BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary)
                SrxMorphProfile.F4 -> BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.65f))
                SrxMorphProfile.F0 -> BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                else -> null
            }
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(morphIntent.cardCornerRadiusDp.dp),
                elevation = CardDefaults.cardElevation(defaultElevation = morphIntent.cardElevationDp.dp),
                border = morphBorder,
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Adaptive Fidelity (Morph Level)", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Active: ${morphIntent.profile.displayName} · ${morphIntent.targetRefreshHz} Hz",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        "Glass=${morphIntent.glassBlurEnabled} · Glow=${morphIntent.specularGlowEnabled} · Anim=${morphIntent.animationsEnabled} · Zone-0=OPAQUE LOCKED",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (client.tvKiosk) {
                        Text(
                            "FX: ${morphIntent.profile.shortLabel} (Read-only kiosk)",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            FilterChip(
                                selected = morphMode == SrxMorphSliderMode.Auto,
                                onClick = { onMorphModeChange(SrxMorphSliderMode.Auto) },
                                modifier = Modifier
                                    .heightIn(min = minTouchDp.dp)
                                    .minimumInteractiveComponentSize(),
                                label = { Text("Auto") },
                            )
                            Text(
                                morphIntent.profile.displayName,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            SrxMorphSliderMode.fixedSteps.forEach { profile ->
                                val step = SrxMorphSliderMode.Fixed(profile)
                                FilterChip(
                                    selected = morphMode == step,
                                    onClick = { onMorphModeChange(step) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = minTouchDp.dp)
                                        .minimumInteractiveComponentSize(),
                                    label = { Text(profile.shortLabel) },
                                )
                            }
                        }
                    }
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
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.switchAuthProvider(a.provider, a.handleLabel) }
                                            mainHandler.post { res.onSuccess { authAccounts = it.accounts } }
                                        }
                                    }) { Text("Switch") }
                                    OutlinedButton(onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.logoutAuthProvider(a.provider, a.handleLabel) }
                                            mainHandler.post { res.onSuccess { authAccounts = it.accounts } }
                                        }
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
                            coroutineScope.launch(Dispatchers.IO) {
                                val res = runCatching { client.registerAuthProvider(p, l, r) }
                                mainHandler.post { res.onSuccess { authAccounts = it.accounts } }
                            }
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
                            coroutineScope.launch(Dispatchers.IO) {
                                val res = runCatching { client.manageMachine("add", lbl, "ssh", hst) }
                                mainHandler.post { res.onSuccess { machines = it } }
                            }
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
                        Text("Base Port: ${settings.controlPlanePort}")
                        OutlinedButton(onClick = {
                            val next = when (settings.controlPlanePort) {
                                3773 -> 3873
                                3873 -> 4773
                                else -> 3773
                            }
                            onSettingsChange(settings.copy(controlPlanePort = next))
                        }) { Text("Cycle") }
                    }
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
                                        coroutineScope.launch(Dispatchers.IO) {
                                            runCatching { client.approvePairDevice(dev.id) }
                                            val refreshed = runCatching { client.listPairs() }.getOrDefault(pairedDevices)
                                            mainHandler.post { pairedDevices = refreshed }
                                        }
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
                                voiceSafetyGate = settings.voiceSafetyGate,
                            )
                            coroutineScope.launch(Dispatchers.IO) {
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
                            }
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
            var ocAgentMode by remember { mutableStateOf("Build") }
            var ocBufferPct by remember { mutableStateOf(20) }
            var ocThemeSlug by remember { mutableStateOf("sharbh-dark") }
            var ocDiffMode by remember { mutableStateOf("unified") }
            var ocShowThinking by remember { mutableStateOf(false) }
            var ocKeymapMode by remember { mutableStateOf("cua") }
            var ocTwoPhaseRevert by remember { mutableStateOf(true) }
            var ocVoiceGate by remember { mutableStateOf(true) }
            var adeStatus by remember { mutableStateOf("Workflows: ${antigravityMobileWorkflows.joinToString(" ")}") }
            LaunchedEffect(client.baseUrl, client.token) {
                if (client.token.isNotEmpty()) {
                    coroutineScope.launch(Dispatchers.IO) {
                        val loaded = runCatching { client.getAntigravitySettings() }.getOrNull()
                        if (loaded != null) {
                            mainHandler.post {
                                adeModel = loaded.activeModel
                                adePreset = loaded.preset
                                adeThinking = loaded.thinkingLevel
                                adeSandbox = loaded.sandboxEnabled
                                adeFiles = loaded.nonWorkspaceFileAccess
                                adeInternet = loaded.internetAccess
                                adeNotif = loaded.notificationsEnabled
                                adeKeepAwake = loaded.keepAwake
                            }
                        }
                    }
                }
            }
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
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(onClick = {
                            ocAgentMode = when (ocAgentMode) {
                                "Build" -> "Plan"
                                "Plan" -> "General"
                                "General" -> "Explore"
                                else -> "Build"
                            }
                        }) { Text("Mode: $ocAgentMode") }
                        OutlinedButton(onClick = {
                            ocDiffMode = if (ocDiffMode == "unified") "split" else "unified"
                        }) { Text("Diff: $ocDiffMode") }
                        OutlinedButton(onClick = {
                            ocKeymapMode = when (ocKeymapMode) {
                                "cua" -> "vim"
                                "vim" -> "helix"
                                "helix" -> "sublime"
                                "sublime" -> "vscode"
                                else -> "cua"
                            }
                        }) { Text("Key: $ocKeymapMode") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Thinking")
                        Switch(checked = ocShowThinking, onCheckedChange = { ocShowThinking = it })
                        Text("2-Phase Revert")
                        Switch(checked = ocTwoPhaseRevert, onCheckedChange = { ocTwoPhaseRevert = it })
                        Text("Voice Gate")
                        Switch(checked = ocVoiceGate, onCheckedChange = { ocVoiceGate = it })
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedButton(onClick = { ocBufferPct = (ocBufferPct - 5).coerceIn(5, 50) }) { Text("-5%") }
                        Text("Buffer: ${ocBufferPct}%")
                        OutlinedButton(onClick = { ocBufferPct = (ocBufferPct + 5).coerceIn(5, 50) }) { Text("+5%") }
                    }
                    OutlinedTextField(
                        value = ocThemeSlug,
                        onValueChange = { ocThemeSlug = it },
                        label = { Text("Theme Slug") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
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
                                defaultAgentMode = ocAgentMode,
                                compactionBufferPct = ocBufferPct,
                                themeSlug = ocThemeSlug,
                                diffMode = ocDiffMode,
                                showThinking = ocShowThinking,
                                keymapMode = ocKeymapMode,
                                twoPhaseRevert = ocTwoPhaseRevert,
                                voiceSafetyGate = ocVoiceGate,
                            )
                            coroutineScope.launch(Dispatchers.IO) {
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
                            }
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
    val coroutineScope = rememberCoroutineScope()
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
    var meshStatus by remember { mutableStateOf<MeshStatusResponse?>(null) }
    var meshPeers by remember { mutableStateOf(emptyList<MeshPeerDto>()) }
    var identityStatus by remember { mutableStateOf<IdentityStatusResponse?>(null) }
    var identityDevices by remember { mutableStateOf(emptyList<IdentityDeviceDto>()) }
    var identityRecoverySummary by remember { mutableStateOf<IdentityRecoveryExportResponse?>(null) }
    var identityFederationBindings by remember { mutableStateOf(emptyList<FederatedAttestationRecordDto>()) }
    var identityProfiles by remember { mutableStateOf(emptyList<IdentityProfileSummaryDto>()) }
    var identityRotationChecklist by remember { mutableStateOf(emptyList<String>()) }
    var rotatePkRecHex by remember { mutableStateOf("") }
    var rotateProvidersCsv by remember { mutableStateOf("") }
    var rotateRequireXWing by remember { mutableStateOf(true) }
    var tvPairingCode by remember { mutableStateOf("") }
    var tvDeviceLabel by remember { mutableStateOf("Living Room TV") }
    var ideState by remember { mutableStateOf<IdeStateSummary?>(null) }
    var lastIdeImport by remember { mutableStateOf<IdeImportResult?>(null) }
    fun refreshMesh() {
        runCatching { client.meshStatus() }.onSuccess { meshStatus = it }
        runCatching { client.meshPeers().peers }.onSuccess { meshPeers = it }
    }
    fun refreshIdentity() {
        runCatching { client.identityStatus() }.onSuccess { identityStatus = it }
        if (!client.tvKiosk) {
            runCatching { client.identityDevices().devices }.onSuccess { identityDevices = it }
            runCatching { client.listIdentityFederation().bindings }.onSuccess { identityFederationBindings = it }
            runCatching { client.listIdentityProfiles().profiles }.onSuccess { identityProfiles = it }
        } else {
            identityDevices = emptyList()
            identityRecoverySummary = null
            identityFederationBindings = emptyList()
            identityProfiles = emptyList()
            identityRotationChecklist = emptyList()
        }
    }
    fun refreshPlugins() {
        val pl = client.listPlugins()
        pluginsSafeMode = pl.safeMode
        plugins = pl.plugins
        pluginSlots = client.listPluginSlots().slots
    }
    fun refreshAde() {
        coroutineScope.launch(Dispatchers.IO) {
            val res = runCatching {
                val sa = client.listSubagents()
                val sc = client.listSchedules()
                val cu = runCatching { client.listCustomizations() }.getOrDefault(CustomizationList())
                val us = runCatching { client.fetchUsageSummary() }.getOrNull()
                val pl = client.listPlugins()
                val slots = client.listPluginSlots().slots
                refreshMesh()
                refreshIdentity()
                val ide = runCatching { client.getIdeState() }.getOrNull()
                Pair(Triple(Triple(sa, sc, cu), Pair(pl, slots), us), ide)
            }
            mainHandler.post {
                res.onSuccess { (outer, ide) ->
                    val (triple, plPair, us) = outer
                    subagents = triple.first
                    schedules = triple.second
                    customizations = triple.third
                    pluginsSafeMode = plPair.first.safeMode
                    plugins = plPair.first.plugins
                    pluginSlots = plPair.second
                    usage = us
                    ideState = ide
                    status = "Loaded ${subagents.size} subagent(s), ${schedules.size} schedule(s), ${plugins.size} plugin(s)."
                }.onFailure { status = it.message ?: "sync failed" }
            }
        }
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
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching {
                                        client.spawnSubagent("research", "Code Researcher", "Inspect workspace context")
                                    }
                                    mainHandler.post {
                                        res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "spawn failed" }
                                    }
                                }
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
                                            coroutineScope.launch(Dispatchers.IO) {
                                                val res = runCatching { client.messageSubagent(sa.conversationId, msg) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "message failed" }
                                                }
                                            }
                                        }) { Text("Send") }
                                        OutlinedButton(onClick = {
                                            coroutineScope.launch(Dispatchers.IO) {
                                                val res = runCatching { client.killSubagent(sa.conversationId) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "kill failed" }
                                                }
                                            }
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
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.createSchedule(scheduleCron, schedulePrompt) }
                                    mainHandler.post {
                                        res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "create failed" }
                                    }
                                }
                            }) { Text("Create Schedule") }
                        }
                        schedules.forEach { sc ->
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("${sc.cronExpr} · enabled=${sc.enabled}: ${sc.promptText}", style = MaterialTheme.typography.bodySmall)
                                if (!client.tvKiosk) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        OutlinedButton(onClick = {
                                            coroutineScope.launch(Dispatchers.IO) {
                                                val res = runCatching { client.toggleSchedule(sc.automationId, !sc.enabled) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "toggle failed" }
                                                }
                                            }
                                        }) { Text(if (sc.enabled) "Pause" else "Resume") }
                                        OutlinedButton(onClick = {
                                            coroutineScope.launch(Dispatchers.IO) {
                                                val res = runCatching { client.runScheduleNow(sc.automationId) }
                                                mainHandler.post {
                                                    res.onSuccess { status = "Triggered ${sc.automationId}" }.onFailure { status = it.message ?: "run failed" }
                                                }
                                            }
                                        }) { Text("Run Now") }
                                        OutlinedButton(onClick = {
                                            coroutineScope.launch(Dispatchers.IO) {
                                                val res = runCatching { client.deleteSchedule(sc.automationId) }
                                                mainHandler.post {
                                                    res.onSuccess { refreshAde() }.onFailure { status = it.message ?: "delete failed" }
                                                }
                                            }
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
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.browserNavigate(urlInput) }
                                        mainHandler.post {
                                            res.onSuccess { status = "Browser navigated." }.onFailure { status = it.message ?: "navigation blocked" }
                                        }
                                    }
                                }) { Text("Navigate (Vault-Blocked)") }
                                OutlinedButton(onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.browserSnapshot() }
                                        mainHandler.post {
                                            res.onSuccess {
                                                browserSnap = it
                                                status = "Captured ${it.elements.size} @eN ref(s)."
                                            }.onFailure { status = it.message ?: "snapshot failed" }
                                        }
                                    }
                                }) { Text("Snapshot @eN") }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.browserOpen() }
                                        mainHandler.post {
                                            res.onSuccess { status = "Opened isolated profile." }
                                                .onFailure { status = it.message ?: "open failed" }
                                        }
                                    }
                                }) { Text("Open Profile") }
                                OutlinedButton(onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching { client.browserLogs() }
                                        mainHandler.post {
                                            res.onSuccess { status = "Loaded browser logs." }
                                                .onFailure { status = it.message ?: "logs failed" }
                                        }
                                    }
                                }) { Text("Logs") }
                            }
                        }
                        browserSnap?.elements?.forEach { el ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("${el.handle} [${el.role}] ${el.accessibleName}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                if (!client.tvKiosk) {
                                    OutlinedButton(onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.browserAddToChat(handle = el.handle) }
                                            mainHandler.post {
                                                res.onSuccess { status = "Attached ${el.handle} to chat." }
                                                    .onFailure { status = it.message ?: "attach failed" }
                                            }
                                        }
                                    }) { Text("Add to Chat") }
                                }
                            }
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
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.draftLearn("rule", learnSlug, learnBody) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            lastDraft = it
                                            status = "Drafted ${it.targetRelPath}"
                                        }.onFailure { status = it.message ?: "draft failed" }
                                    }
                                }
                            }) { Text("Draft Rule") }
                            lastDraft?.let { draft ->
                                Text("SHA-256: ${draft.contentSha256Hex.take(16)}…", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Button(onClick = {
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val res = runCatching {
                                            client.applyLearn(draft.kind, draft.slug, draft.markdown, draft.contentSha256Hex)
                                        }
                                        mainHandler.post {
                                            res.onSuccess {
                                                status = "Applied ${draft.targetRelPath}"
                                                refreshAde()
                                            }.onFailure { status = it.message ?: "apply failed" }
                                        }
                                    }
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
                    Text("Compute Mesh", style = MaterialTheme.typography.titleSmall)
                    val meshLabel = when {
                        meshStatus?.enabled != true -> "Off"
                        meshStatus?.pausedUntilNs != null -> "Paused"
                        else -> "Active"
                    }
                    Text(
                        "Status: $meshLabel · Peers: ${meshPeers.size}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    meshPeers.forEach { peer ->
                        val onlineLbl = if (peer.online) "online" else "offline"
                        Text(
                            "${peer.peerShortId} · ${peer.trustTier} · $onlineLbl",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (!client.tvKiosk) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.enableMesh() }
                                    mainHandler.post {
                                        res.onSuccess {
                                            meshStatus = it
                                            coroutineScope.launch(Dispatchers.IO) { refreshMesh() }
                                        }.onFailure { status = it.message ?: "mesh enable failed" }
                                    }
                                }
                            }) { Text("Enable") }
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.pauseMesh(900L) }
                                    mainHandler.post {
                                        res.onSuccess {
                                            meshStatus = it
                                            coroutineScope.launch(Dispatchers.IO) { refreshMesh() }
                                        }.onFailure { status = it.message ?: "mesh pause failed" }
                                    }
                                }
                            }) { Text("Pause 15m") }
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.disableMesh() }
                                    mainHandler.post {
                                        res.onSuccess {
                                            meshStatus = it
                                            coroutineScope.launch(Dispatchers.IO) { refreshMesh() }
                                        }.onFailure { status = it.message ?: "mesh disable failed" }
                                    }
                                }
                            }) { Text("Disable") }
                        }
                    } else {
                        Text("TV kiosk mode is read-only.", style = MaterialTheme.typography.bodySmall)
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                    Text("Sovereign Identity", style = MaterialTheme.typography.titleSmall)
                    val idActive = identityStatus?.active == true
                    val egressLabel = identityStatus?.egressDisplayName ?: "AirgapLocal"
                    Text(
                        "Status: ${if (idActive) "Active" else "Unlinked"} · Egress: $egressLabel · Devices: ${identityStatus?.deviceCount ?: 0} · Revoked: ${identityStatus?.revokedCount ?: 0}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    identityStatus?.srxId?.let { srxId ->
                        Text(srxId, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    val visibleVaults = identityStatus?.vaultEpochs.orEmpty().let { epochs ->
                        if (client.tvKiosk) epochs.filter { it.vaultId == IdentityVaultId.APPEARANCE_WALLBOARD } else epochs
                    }
                    visibleVaults.forEach { v ->
                        Text(
                            "Vault ${v.vaultId.wire} (${v.vaultId.displayName}) · ep ${v.currentEpoch} · v${v.envelopeVer}${if (v.envelopeVer >= 2) " X-Wing" else ""}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (!client.tvKiosk) {
                        identityDevices.forEach { dev ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(
                                    "${dev.deviceLabel} · ${dev.surfaceDisplayName} · ${dev.roleDisplayName}${if (dev.revoked) " · revoked" else ""}",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (!dev.revoked) {
                                    OutlinedButton(onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.revokeIdentityDevice(dev.nodeIdHex) }
                                            mainHandler.post {
                                                res.onSuccess { coroutineScope.launch(Dispatchers.IO) { refreshIdentity() } }
                                                    .onFailure { status = it.message ?: "device revoke failed" }
                                            }
                                        }
                                    }) { Text("Revoke") }
                                }
                            }
                        }
                        identityRecoverySummary?.let { rec ->
                            Text(
                                "Recovery prefix: ${rec.keyPrefix} (min v${rec.minEnvelopeVer})",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.initIdentity("Android Mobile") }
                                    mainHandler.post {
                                        res.onSuccess { coroutineScope.launch(Dispatchers.IO) { refreshIdentity() } }
                                            .onFailure { status = it.message ?: "identity init failed" }
                                    }
                                }
                            }) { Text("Init Identity") }
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.syncIdentityVaults() }
                                    mainHandler.post {
                                        res.onSuccess { coroutineScope.launch(Dispatchers.IO) { refreshIdentity() } }
                                            .onFailure { status = it.message ?: "vault sync failed" }
                                    }
                                }
                            }) { Text("Sync Vaults") }
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.exportIdentityRecovery() }
                                    mainHandler.post {
                                        res.onSuccess { identityRecoverySummary = it }
                                            .onFailure { status = it.message ?: "recovery export failed" }
                                    }
                                }
                            }) { Text("Export Recovery") }
                            OutlinedButton(onClick = {
                                coroutineScope.launch(Dispatchers.IO) {
                                    val res = runCatching { client.unlinkIdentity() }
                                    mainHandler.post {
                                        res.onSuccess {
                                            identityRecoverySummary = null
                                            identityFederationBindings = emptyList()
                                            identityProfiles = emptyList()
                                            identityRotationChecklist = emptyList()
                                            coroutineScope.launch(Dispatchers.IO) { refreshIdentity() }
                                        }.onFailure { status = it.message ?: "identity unlink failed" }
                                    }
                                }
                            }) { Text("Unlink") }
                        }
                        OutlinedTextField(value = tvPairingCode, onValueChange = { tvPairingCode = it }, label = { Text("TV Pairing Code") })
                        OutlinedTextField(value = tvDeviceLabel, onValueChange = { tvDeviceLabel = it }, label = { Text("TV Label") })
                        OutlinedButton(onClick = {
                            coroutineScope.launch(Dispatchers.IO) {
                                val res = runCatching { client.linkTvDevice(tvPairingCode, tvDeviceLabel) }
                                mainHandler.post {
                                    res.onSuccess { coroutineScope.launch(Dispatchers.IO) { refreshIdentity() } }
                                        .onFailure { status = it.message ?: "link TV failed" }
                                }
                            }
                        }) { Text("Link TV") }
                        OutlinedTextField(value = rotatePkRecHex, onValueChange = { rotatePkRecHex = it }, label = { Text("New Recovery X25519 Hex") })
                        OutlinedTextField(value = rotateProvidersCsv, onValueChange = { rotateProvidersCsv = it }, label = { Text("BYOK Providers (comma-separated)") })
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("Require X-Wing (v2)", style = MaterialTheme.typography.bodySmall)
                            Switch(checked = rotateRequireXWing, onCheckedChange = { rotateRequireXWing = it })
                        }
                        OutlinedButton(onClick = {
                            val providers = rotateProvidersCsv.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                            coroutineScope.launch(Dispatchers.IO) {
                                val res = runCatching {
                                    client.rotateIdentityRecovery(
                                        rotatePkRecHex,
                                        if (rotateRequireXWing) 2 else 1,
                                        providers,
                                    )
                                }
                                mainHandler.post {
                                    res.onSuccess {
                                        identityRotationChecklist = it.rotationChecklist
                                        status = "Recovery key rotated (min v${it.minEnvelopeVer})"
                                        coroutineScope.launch(Dispatchers.IO) { refreshIdentity() }
                                    }.onFailure { status = it.message ?: "recovery rotate failed" }
                                }
                            }
                        }) { Text("Rotate Recovery Key") }
                        identityRotationChecklist.forEach { item ->
                            Text("• $item", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                        Text("Federation Bindings", style = MaterialTheme.typography.labelLarge)
                        identityFederationBindings.forEach { binding ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(
                                    "${binding.kind.displayName} · ${binding.issuer} · ${binding.subject}${if (binding.revoked) " · revoked" else ""}",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (!binding.revoked) {
                                    OutlinedButton(onClick = {
                                        coroutineScope.launch(Dispatchers.IO) {
                                            val res = runCatching { client.revokeIdentityFederation(binding.attestationIdHex) }
                                            mainHandler.post {
                                                res.onSuccess { coroutineScope.launch(Dispatchers.IO) { refreshIdentity() } }
                                                    .onFailure { status = it.message ?: "federation revoke failed" }
                                            }
                                        }
                                    }) { Text("Revoke") }
                                }
                            }
                        }
                        Text("Isolated Profiles", style = MaterialTheme.typography.labelLarge)
                        identityProfiles.forEach { profile ->
                            Text(
                                "${profile.slug}${if (profile.isDefault) " (default)" else ""}${if (profile.active) " · active" else ""}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    } else {
                        Text("TV kiosk mode is read-only.", style = MaterialTheme.typography.bodySmall)
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                    Text("Multiplayer Thread Provenance & Worktrees", style = MaterialTheme.typography.titleSmall)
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
                        Text("Refresh to load live Multiplayer Thread provenance.", style = MaterialTheme.typography.bodySmall)
                    }
                    if (!client.tvKiosk) {
                        OutlinedButton(onClick = {
                            runCatching {
                                deltaSnapshot = client.fetchDeltaSnapshot()
                            }.onFailure { status = it.message ?: "delta refresh failed" }
                        }) { Text("Refresh Thread") }
                    } else {
                        Text("TV kiosk mode is read-only.", style = MaterialTheme.typography.bodySmall)
                    }
                }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("IDE Workbench & Workspace Trust", style = MaterialTheme.typography.titleMedium)
                    val ide = ideState
                    if (ide != null) {
                        Text(
                            "Trust: ${ide.trustDefault} · Locale: ${ide.activeLocale} (${ide.locales.size})",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            "Schemas: ${ide.settingsSchemaCount} · Keybindings: ${ide.keybindingCount} (conflicts: ${ide.keybindingConflictCount})",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            ".srx/tasks.toml: ${if (ide.srxTasksToml) "present" else "absent"} · .vscode settings/keys/tasks: ${if (ide.vscodeSettings) "Y" else "N"}/${if (ide.vscodeKeybindings) "Y" else "N"}/${if (ide.vscodeTasks) "Y" else "N"}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    } else {
                        Text("Tap Refresh ADE to load IDE state.", style = MaterialTheme.typography.bodySmall)
                    }
                    if (!client.tvKiosk) {
                        OutlinedButton(onClick = {
                            coroutineScope.launch(Dispatchers.IO) {
                                val res = runCatching { client.importVsCodeConfig() }
                                mainHandler.post {
                                    res.onSuccess {
                                        lastIdeImport = it
                                        status = "Previewed .vscode/* import (dry-run)."
                                    }.onFailure { status = it.message ?: "import failed" }
                                }
                            }
                        }) { Text("Preview .vscode/* Import") }
                        val imp = lastIdeImport
                        if (imp != null) {
                            Text(
                                "Dry-run applied=${imp.applied} auto_run_denied=${imp.autoRunDenied} · settings +${imp.settingsImported.size}/~${imp.settingsSkipped.size}/blocked ${imp.blockedSecurityKeys.size} · keys ${imp.keybindingsImported}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    } else {
                        Text("TV kiosk mode is read-only.", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun ThemePickerRow(
    entry: MobileThemeEntry,
    selected: Boolean,
    minTouchDp: Int,
    cardCornerRadiusDp: Int = 12,
    badgeCornerRadiusDp: Int = 6,
    onClick: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = minTouchDp.dp)
            .minimumInteractiveComponentSize()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(cardCornerRadiusDp.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .background(rgbaToComposeColor(entry.swatchBgRgba), RoundedCornerShape(badgeCornerRadiusDp.dp))
                    .border(1.dp, rgbaToComposeColor(entry.swatchFgRgba).copy(alpha = 0.35f), RoundedCornerShape(badgeCornerRadiusDp.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .background(rgbaToComposeColor(entry.swatchAccentRgba), CircleShape),
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(entry.displayName, style = MaterialTheme.typography.bodyLarge)
                val hcSuffix = if (entry.isHighContrast) " · HC" else ""
                val mode = if (entry.isDark) "Dark" else "Light"
                Text("${entry.slug} · $mode$hcSuffix", style = MaterialTheme.typography.bodySmall)
            }
            if (selected) {
                Text("Active", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

private fun sha256LowerHex(input: String): String =
    MessageDigest.getInstance("SHA-256")
        .digest(input.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }

@Composable
private fun FilesScreen(
    modifier: Modifier,
    client: GatewayClient,
    mediaTempStore: MediaTempFileManager? = null,
    onMediaLoaded: (MediaBlobHandle) -> Unit = {},
    onError: (String) -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    var entries by remember { mutableStateOf<List<WorkspaceFileListItemDto>>(emptyList()) }
    var openFile by remember { mutableStateOf<WorkspaceFileReadResponse?>(null) }
    val mediaExts = remember {
        setOf("png", "jpg", "jpeg", "webp", "gif", "pdf", "mp3", "wav", "m4a", "mp4", "mov", "webm")
    }
    LaunchedEffect(Unit) {
        entries = withContext(Dispatchers.IO) {
            runCatching {
                if (client.tvKiosk) client.listWorkspaceFiles() else client.listWorkspaceFilesPost()
            }.getOrElse {
                runCatching { client.listWorkspaceFiles() }.getOrDefault(emptyList())
            }
        }
    }
    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text("Files", style = MaterialTheme.typography.titleLarge) }
        val opened = openFile
        if (opened != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("${opened.relPath} (${opened.totalBytes} B)", style = MaterialTheme.typography.labelLarge)
                        Text(opened.contentUtf8, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = { openFile = null }) { Text("Close File") }
                    }
                }
            }
        }
        if (entries.isEmpty()) {
            item { Text("No files loaded.", style = MaterialTheme.typography.bodySmall) }
        } else {
            items(entries) { entry ->
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clickable(enabled = !entry.isDir) {
                            val ext = entry.name.substringAfterLast('.', "").lowercase()
                            scope.launch {
                                if (ext in mediaExts && mediaTempStore != null) {
                                    runCatching {
                                        withContext(Dispatchers.IO) {
                                            client.fetchMediaBlob(entry.name, tempStore = mediaTempStore)
                                        }
                                    }.onSuccess(onMediaLoaded)
                                        .onFailure { onError(it.message ?: "Media preview failed") }
                                } else {
                                    runCatching {
                                        withContext(Dispatchers.IO) { client.readWorkspaceFile(entry.name) }
                                    }.onSuccess { openFile = it }
                                        .onFailure { onError(it.message ?: "Open file failed") }
                                }
                            }
                        },
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(if (entry.isDir) "[D] ${entry.name}" else entry.name, fontFamily = FontFamily.Monospace)
                        if (!entry.isDir) Text("${entry.sizeBytes} B", fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }
    }
}

@Composable
private fun PreviewBrowserSheet(
    modifier: Modifier,
    client: GatewayClient,
    onError: (String) -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    var urlInput by remember { mutableStateOf("http://127.0.0.1:3000") }
    var snapshot by remember { mutableStateOf<BrowserSnapshot?>(null) }
    LaunchedEffect(Unit) {
        snapshot = withContext(Dispatchers.IO) {
            runCatching { client.browserSnapshot() }.getOrNull()
        }
    }
    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text("Preview Browser (Fail-Closed AirgapLocal)", style = MaterialTheme.typography.titleMedium) }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    label = { Text("URL") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Button(onClick = {
                    scope.launch {
                        runCatching {
                            withContext(Dispatchers.IO) {
                                client.browserOpen()
                                client.browserNavigate(urlInput)
                                client.browserSnapshot()
                            }
                        }.onSuccess { snapshot = it }
                            .onFailure { onError(it.message ?: "Browser navigation blocked") }
                    }
                }) { Text("Open") }
            }
        }
        val snap = snapshot
        if (snap != null) {
            item { Text("${snap.url} (${snap.elements.size} @eN refs)", style = MaterialTheme.typography.bodySmall) }
            items(snap.elements) { el ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("${el.handle} · ${el.role} ${el.accessibleName}", fontFamily = FontFamily.Monospace)
                        if (!client.tvKiosk) {
                            OutlinedButton(onClick = {
                                scope.launch {
                                    runCatching {
                                        withContext(Dispatchers.IO) {
                                            client.browserAct(handle = el.handle, frameEpoch = snap.frameEpoch)
                                            client.browserSnapshot()
                                        }
                                    }.onSuccess { snapshot = it }
                                        .onFailure { onError(it.message ?: "Browser action failed") }
                                }
                            }) { Text("Click") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MediaPreviewSheet(
    modifier: Modifier,
    client: GatewayClient,
    mediaTempStore: MediaTempFileManager,
    activeBlob: MediaBlobHandle?,
    onBlobLoaded: (MediaBlobHandle) -> Unit,
    onWiped: () -> Unit,
    onError: (String) -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var relPathInput by remember { mutableStateOf("") }
    var pdfBitmap by remember(activeBlob) { mutableStateOf<Bitmap?>(null) }

    LaunchedEffect(activeBlob) {
        if (activeBlob?.contentType == "application/pdf") {
            pdfBitmap = withContext(Dispatchers.IO) {
                runCatching {
                    val pfd = ParcelFileDescriptor.open(activeBlob.localFile, ParcelFileDescriptor.MODE_READ_ONLY)
                    pfd.use {
                        PdfRenderer(it).use { renderer ->
                            if (renderer.pageCount == 0) return@runCatching null
                            val page = renderer.openPage(0)
                            page.use { p ->
                                val bmp = Bitmap.createBitmap(p.width, p.height, Bitmap.Config.ARGB_8888)
                                p.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                                bmp
                            }
                        }
                    }
                }.getOrNull()
            }
        } else {
            pdfBitmap = null
        }
    }

    Column(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = relPathInput,
                onValueChange = { relPathInput = it },
                label = { Text("path/to/file.png or .pdf or .mp4") },
                singleLine = true,
                modifier = Modifier.weight(1f),
            )
            Button(onClick = {
                val target = relPathInput.trim()
                if (target.isEmpty()) return@Button
                scope.launch {
                    runCatching {
                        withContext(Dispatchers.IO) { client.fetchMediaBlob(target, tempStore = mediaTempStore) }
                    }.onSuccess(onBlobLoaded)
                        .onFailure { onError(it.message ?: "Media preview failed") }
                }
            }) { Text("Load") }
        }
        if (activeBlob == null) {
            Text("Select a media file from Files or enter a confined path (<= 10 MiB).")
        } else {
            Text(
                "${activeBlob.relPath} · ${activeBlob.contentType} · ${activeBlob.byteCount} B (0600 temp)",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
            )
            when {
                activeBlob.contentType.startsWith("image/") -> {
                    AsyncImage(
                        model = activeBlob.localFile,
                        contentDescription = activeBlob.relPath,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 240.dp),
                    )
                }
                activeBlob.contentType == "application/pdf" -> {
                    val bmp = pdfBitmap
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = activeBlob.relPath,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 240.dp),
                        )
                    } else {
                        Text("Rendering PDF page 1...")
                    }
                }
                activeBlob.contentType.startsWith("audio/") || activeBlob.contentType.startsWith("video/") -> {
                    val exoPlayer = remember(activeBlob.localFile) {
                        ExoPlayer.Builder(context).build().apply {
                            setMediaItem(MediaItem.fromUri(Uri.fromFile(activeBlob.localFile)))
                            prepare()
                        }
                    }
                    DisposableEffect(exoPlayer) {
                        onDispose { exoPlayer.release() }
                    }
                    AndroidView(
                        factory = { ctx -> PlayerView(ctx).apply { player = exoPlayer } },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 220.dp),
                    )
                }
                else -> Text("Preview not supported for ${activeBlob.contentType}.")
            }
            OutlinedButton(onClick = onWiped) { Text("Wipe Temp Files") }
        }
    }
}

@Composable
private fun QuotaScreen(
    modifier: Modifier,
    client: GatewayClient,
    quotaRefreshSeq: Int = 0,
) {
    val scope = rememberCoroutineScope()
    var quotaSummary by remember { mutableStateOf<QuotaSummaryDto?>(null) }
    var poolStatus by remember { mutableStateOf<PoolStatusDto?>(null) }
    var hostDiscovery by remember { mutableStateOf<HostDiscoveryStatusDto?>(null) }
    var hostUsageRollup by remember { mutableStateOf<HostUsageRollupRespDto?>(null) }
    var lastActiveAccount by remember { mutableStateOf<dev.sharbh.app.net.QuotaFormatting.QuotaActiveRef?>(null) }
    var rotationNotice by remember { mutableStateOf<dev.sharbh.app.net.QuotaFormatting.QuotaRotationNotice?>(null) }
    var actionError by remember { mutableStateOf<String?>(null) }
    var reloadTick by remember { mutableIntStateOf(0) }
    var switchScope by remember { mutableStateOf("default") }
    var activeSessionId by remember { mutableStateOf<String?>(null) }
    fun dispatchPoolAction(
        action: String,
        provider: String,
        accountFp: String,
        clearNotice: Boolean = false,
        trustRing: String? = null,
        overrideScope: String? = null,
        sessionId: String? = null,
    ) {
        scope.launch {
            val res = runCatching {
                withContext(Dispatchers.IO) {
                    client.runPoolAction(action, provider, accountFp, trustRing, overrideScope, sessionId)
                }
            }
            res.fold(
                onSuccess = { resp ->
                    if (resp.ok) {
                        actionError = null
                        if (clearNotice) rotationNotice = null
                    } else {
                        actionError = resp.detail.ifBlank { "Pool action rejected" }
                    }
                    reloadTick += 1
                },
                onFailure = { err ->
                    actionError = err.message ?: "Pool action failed"
                },
            )
        }
    }
    LaunchedEffect(reloadTick, quotaRefreshSeq) {
        val (nextQuota, nextPool) = withContext(Dispatchers.IO) {
            runCatching { client.fetchQuotaSummary() }.getOrNull() to
                runCatching { client.fetchPoolStatus() }.getOrNull()
        }
        activeSessionId = withContext(Dispatchers.IO) {
            runCatching { client.listChatSessions().firstOrNull()?.sessionId }.getOrNull()
        }
        quotaSummary = nextQuota
        poolStatus = nextPool
        hostDiscovery = if (client.tvKiosk) {
            null
        } else {
            withContext(Dispatchers.IO) {
                runCatching { client.fetchHostDiscoveryStatus() }.getOrNull()
            }
        }
        hostUsageRollup = if (client.tvKiosk) {
            null
        } else {
            withContext(Dispatchers.IO) {
                runCatching { client.fetchHostUsageRollup() }.getOrNull()
            }
        }
        if (nextQuota != null) {
            val (notice, nextRef) = dev.sharbh.app.net.QuotaFormatting.detectRotation(
                previous = lastActiveAccount,
                summary = nextQuota,
                pool = nextPool,
            )
            lastActiveAccount = nextRef
            if (notice != null) {
                rotationNotice = notice
            }
        }
    }
    val nowNs = dev.sharbh.app.net.QuotaFormatting.currentNowNs(poolStatus, quotaSummary)
    LazyColumn(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Subscription Quota", style = MaterialTheme.typography.titleLarge) }
        actionError?.let { err ->
            item {
                Text(
                    "Pool action error: $err",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        val q = quotaSummary
        if (q == null) {
            item {
                Text(
                    "Quota telemetry unavailable on this daemon (N-4 fallback).",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        } else {
            item {
                Text(
                    "rev ${q.quotaRevision} · draining ${q.drainingAccounts} · quarantined ${q.quarantinedAccounts}",
                    fontFamily = FontFamily.Monospace,
                )
            }
            items(q.windows) { w ->
                val src = when (w.source) {
                    "official_header" -> "Measured"
                    "reconciled" -> "Reconciled"
                    else -> "Estimated"
                }
                val expired = dev.sharbh.app.net.QuotaFormatting.isWindowExpired(w, nowNs)
                val pctTxt = when {
                    expired -> "reset (awaiting sync)"
                    w.remainingRequests != null && w.limitRequests != null && w.limitRequests > 0L ->
                        "${(w.remainingRequests * 100L) / w.limitRequests}% (${w.remainingRequests}/${w.limitRequests})"
                    w.remainingTokens != null && w.limitTokens != null && w.limitTokens > 0L ->
                        "${(w.remainingTokens * 100L) / w.limitTokens}% tok"
                    else -> "tracking"
                }
                val resetSuffix = if (expired) {
                    " · reset"
                } else {
                    w.resetAtNs
                        ?.let { dev.sharbh.app.net.QuotaFormatting.formatDurationRemaining(it, nowNs) }
                        ?.let { " · resets in $it" }
                        ?: ""
                }
                Card(modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text("${w.provider} · ${w.handleLabel} (${w.accountFp}) · $pctTxt")
                        Text(
                            "${w.windowKind} · $src · ${w.stalenessMs}ms · ring ${w.trustRing}$resetSuffix",
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }
        item { Text("Account Pool", style = MaterialTheme.typography.titleMedium) }
        val notice = rotationNotice
        if (notice != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            "Rotated ${notice.fromLabel} -> ${notice.toLabel} (${notice.trigger})",
                            color = MaterialTheme.colorScheme.tertiary,
                            fontFamily = FontFamily.Monospace,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (!client.tvKiosk) {
                                Button(
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                    onClick = {
                                        dispatchPoolAction("switch", notice.provider, notice.fromAccountFp, clearNotice = true)
                                    },
                                ) { Text("Pin Back") }
                                OutlinedButton(
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                    onClick = {
                                        dispatchPoolAction("drain", notice.toProvider, notice.toAccountFp, clearNotice = true)
                                    },
                                ) { Text("Pause") }
                            }
                            OutlinedButton(
                                modifier = Modifier.minimumInteractiveComponentSize(),
                                onClick = { rotationNotice = null },
                            ) { Text("Dismiss") }
                        }
                    }
                }
            }
        }
        val pool = poolStatus
        if (pool == null) {
            item { Text("No pool accounts synced.", style = MaterialTheme.typography.bodySmall) }
        } else {
            val exhausted = dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(pool, q, nowNs)
            if (exhausted != null) {
                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text(
                                exhausted,
                                color = MaterialTheme.colorScheme.error,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                }
            }
            if (!client.tvKiosk && activeSessionId != null) {
                item {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("default" to "Default", "pin_thread" to "This thread", "next_turn" to "Next turn").forEach { (value, label) ->
                            if (switchScope == value) {
                                Button(
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                    onClick = { switchScope = value },
                                ) { Text(label) }
                            } else {
                                OutlinedButton(
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                    onClick = { switchScope = value },
                                ) { Text(label) }
                            }
                        }
                    }
                }
            }
            items(pool.accounts) { acct ->
                val effStatus = dev.sharbh.app.net.QuotaFormatting.effectiveAccountStatus(acct, nowNs)
                val activeOverride = activeSessionId?.let { sid ->
                    pool.sessionOverrides.firstOrNull { ov ->
                        ov.sessionId == sid &&
                            ov.provider.equals(acct.provider, ignoreCase = true) &&
                            ov.accountFp == acct.accountFp
                    }
                }
                val drainLabel = if (acct.draining) "Undrain" else "Drain"
                val drainAction = if (acct.draining) "undrain" else "drain"
                val resetLabel = if ((effStatus != "active" && effStatus != "healthy") || acct.consecutiveFaults > 0) "Test & Restore" else "Reset"
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("${acct.provider} · ${acct.handleLabel} (${acct.accountFp})")
                        Text(
                            "$effStatus · ${dev.sharbh.app.net.QuotaFormatting.accountFaultSummary(acct, nowNs)}",
                            fontFamily = FontFamily.Monospace,
                        )
                        if (activeOverride != null) {
                            Text(
                                if (activeOverride.scope == "next_turn") "Queued: Next turn" else "Pinned: This thread",
                                color = MaterialTheme.colorScheme.tertiary,
                            )
                        }
                        if (!client.tvKiosk) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                    onClick = {
                                        dispatchPoolAction(drainAction, acct.provider, acct.accountFp)
                                    },
                                ) { Text(drainLabel) }
                                OutlinedButton(
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                    onClick = {
                                        dispatchPoolAction("reset", acct.provider, acct.accountFp)
                                    },
                                ) { Text(resetLabel) }
                                Button(
                                    modifier = Modifier.minimumInteractiveComponentSize(),
                                    onClick = {
                                        val resolvedScope = if (activeSessionId != null) switchScope else "default"
                                        val resolvedSid = if (resolvedScope == "default") null else activeSessionId
                                        dispatchPoolAction(
                                            "switch",
                                            acct.provider,
                                            acct.accountFp,
                                            overrideScope = resolvedScope,
                                            sessionId = resolvedSid,
                                        )
                                    },
                                ) { Text("Switch") }
                                if (activeOverride != null && activeSessionId != null) {
                                    OutlinedButton(
                                        modifier = Modifier.minimumInteractiveComponentSize(),
                                        onClick = {
                                            dispatchPoolAction(
                                                "unpin",
                                                acct.provider,
                                                acct.accountFp,
                                                sessionId = activeSessionId,
                                            )
                                        },
                                    ) { Text("Unpin") }
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf("local", "org_zdr", "personal", "mesh").forEach { ring ->
                                    if (acct.trustRing == ring) {
                                        Button(
                                            modifier = Modifier.minimumInteractiveComponentSize(),
                                            onClick = {
                                                dispatchPoolAction(
                                                    "set_ring",
                                                    acct.provider,
                                                    acct.accountFp,
                                                    trustRing = ring,
                                                )
                                            },
                                        ) { Text(ring) }
                                    } else {
                                        OutlinedButton(
                                            modifier = Modifier.minimumInteractiveComponentSize(),
                                            onClick = {
                                                dispatchPoolAction(
                                                    "set_ring",
                                                    acct.provider,
                                                    acct.accountFp,
                                                    trustRing = ring,
                                                )
                                            },
                                        ) { Text(ring) }
                                    }
                                }
                            }
                        } else {
                            Text("TV kiosk mode is read-only", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        val hd = if (client.tvKiosk) null else hostDiscovery
        if (hd != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Host Discovery", style = MaterialTheme.typography.titleMedium)
                        val gitState = if (hd.defaults.gitUserName != null || hd.defaults.gitUserEmail != null) "present" else "none"
                        Text(
                            "Shadow Defaults (HostDetected): stage ${hd.probeStage} · epoch ${hd.discoveryEpoch} · PATH ${hd.defaults.pathEntries.size} · SSH ${hd.defaults.sshPubKeys.size} · git $gitState · proxies ${hd.defaults.proxyHints.size}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Button(
                            modifier = Modifier.minimumInteractiveComponentSize(),
                            onClick = {
                                scope.launch {
                                    val next = withContext(Dispatchers.IO) {
                                        runCatching { client.rescanHostDiscovery() }.getOrNull()
                                    }
                                    if (next != null) {
                                        val cur = hostDiscovery
                                        if (cur == null || next.discoveryEpoch >= cur.discoveryEpoch) {
                                            hostDiscovery = next
                                        }
                                    }
                                }
                            },
                        ) { Text("Rescan host accounts") }
                        Text("Detected Accounts (Live Inventory): ${hd.accounts.size}", style = MaterialTheme.typography.labelMedium)
                        val hasActive = hd.accounts.any { acct ->
                            (acct.observed == "ActiveLocal" || acct.observed == "Promoted") && acct.verdict == "Allowed"
                        }
                        hd.accounts.forEach { acct ->
                            Text(
                                "${acct.provider} · ${acct.accountFp} · ${acct.observed} · ${acct.verdict} · usage ${acct.usageSource}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (!hasActive) {
                            Text(
                                "No active accounts detected. Run srx auth activate or srx wrap.",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }
        val ur = if (client.tvKiosk) null else hostUsageRollup
        if (ur != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Offline Usage Rollups (Estimated)", style = MaterialTheme.typography.titleMedium)
                        if (!ur.enabled) {
                            Text(
                                "Disabled (opt in via [host_discovery].allow_session_usage_scan = true)",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        } else {
                            Button(
                                modifier = Modifier.minimumInteractiveComponentSize(),
                                onClick = {
                                    scope.launch {
                                        val next = withContext(Dispatchers.IO) {
                                            runCatching { client.rescanHostUsageRollup() }.getOrNull()
                                        }
                                        if (next != null) {
                                            val cur = hostUsageRollup
                                            if (cur == null || cur.enabled != next.enabled || next.rollupEpoch >= cur.rollupEpoch) {
                                                hostUsageRollup = next
                                            }
                                        }
                                    }
                                },
                            ) { Text("Rescan usage rollups") }
                            if (ur.providers.isEmpty()) {
                                Text(
                                    "No local Claude Code or Codex CLI JSONL usage found.",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            } else {
                                ur.providers.forEach { p ->
                                    Text(
                                        "${p.provider} (${p.sourceKind}) · reqs ${p.requestCount} · today ${p.todayInputTokens}/${p.todayOutputTokens} · 7d ${p.last7dInputTokens}/${p.last7dOutputTokens} · 30d ${p.last30dInputTokens}/${p.last30dOutputTokens}",
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun RoamParitySheetScreen(client: GatewayClient) {
    val scope = rememberCoroutineScope()
    var selectedChip by remember { mutableStateOf("Chat") }
    var selectedPlaceId by remember { mutableStateOf("global") }
    var showArchivedPlaces by remember { mutableStateOf(false) }
    var agSettings by remember { mutableStateOf(AntigravitySettings()) }
    var notice by remember { mutableStateOf<String?>(null) }
    var places by remember { mutableStateOf<List<RoamPlaceDto>>(emptyList()) }
    var things by remember { mutableStateOf<List<RoamThingDto>>(emptyList()) }
    var inbox by remember { mutableStateOf<List<RoamInboxItemDto>>(emptyList()) }
    var invites by remember { mutableStateOf<List<RoamInviteDto>>(emptyList()) }
    var plugins by remember { mutableStateOf<List<RoamPluginRowDto>>(emptyList()) }
    var stepsInfo by remember { mutableStateOf<RoamStepsInfoDto?>(null) }
    var onboarding by remember { mutableStateOf<RoamOnboardingDto?>(null) }
    var canvasOps by remember { mutableStateOf<List<RoamCanvasOpDto>>(emptyList()) }
    var canvasNote by remember { mutableStateOf("") }
    var searchQuery by remember { mutableStateOf("") }
    var searchCurrentPlaceOnly by remember { mutableStateOf(false) }
    var searchHits by remember { mutableStateOf<List<RoamMessageHitDto>>(emptyList()) }
    var presence by remember { mutableStateOf<List<RoamPresenceDto>>(emptyList()) }
    var docPreview by remember { mutableStateOf<RoamDocsRespDto?>(null) }
    var docTitle by remember { mutableStateOf<String?>(null) }
    var docOutline by remember { mutableStateOf(false) }
    var newPlaceTitle by remember { mutableStateOf("") }
    var newThingTitle by remember { mutableStateOf("") }
    var newThingKind by remember { mutableStateOf("document") }
    var newWidgetTitle by remember { mutableStateOf("") }
    var principalId by remember { mutableStateOf("") }
    var inboxTitle by remember { mutableStateOf("") }
    var handoffSummary by remember { mutableStateOf("") }
    var refreshTick by remember { mutableStateOf(0) }

    LaunchedEffect(refreshTick, selectedPlaceId, showArchivedPlaces) {
        withContext(Dispatchers.IO) {
            runCatching { agSettings = client.getAntigravitySettings() }
            runCatching {
                val pObj = JSONObject(client.fetchRoamPlaces(showArchivedPlaces, agSettings.roamShowAllThings))
                val pArr = pObj.optJSONArray("places") ?: JSONArray()
                places = (0 until pArr.length()).mapNotNull { pArr.optJSONObject(it)?.let(RoamPlaceDto::fromJson) }
                val tArr = pObj.optJSONArray("things") ?: JSONArray()
                things = (0 until tArr.length()).mapNotNull { tArr.optJSONObject(it)?.let(RoamThingDto::fromJson) }
            }
            runCatching {
                val iArr = JSONArray(client.fetchRoamInbox())
                inbox = (0 until iArr.length()).mapNotNull { iArr.optJSONObject(it)?.let(RoamInboxItemDto::fromJson) }
            }
            if (!client.tvKiosk) {
                runCatching {
                    val invObj = JSONObject(client.fetchRoamInvites())
                    val invArr = invObj.optJSONArray("invites") ?: JSONArray()
                    invites = (0 until invArr.length()).mapNotNull { invArr.optJSONObject(it)?.let(RoamInviteDto::fromJson) }
                }
            } else {
                invites = emptyList()
            }
            runCatching {
                val plObj = JSONObject(client.fetchRoamPlugins())
                val plArr = plObj.optJSONArray("plugins") ?: JSONArray()
                plugins = (0 until plArr.length()).mapNotNull { plArr.optJSONObject(it)?.let(RoamPluginRowDto::fromJson) }
            }
            runCatching { stepsInfo = client.fetchRoamStepsInfo() }
            runCatching {
                val prObj = JSONObject(client.fetchRoamPresence())
                val prArr = prObj.optJSONArray("members") ?: JSONArray()
                presence = (0 until prArr.length()).mapNotNull { prArr.optJSONObject(it)?.let(RoamPresenceDto::fromJson) }
            }
            runCatching {
                val cArr = JSONArray(client.listRoamCanvasOps(selectedPlaceId))
                canvasOps = (0 until cArr.length()).mapNotNull { cArr.optJSONObject(it)?.let(RoamCanvasOpDto::fromJson) }
            }
            if (!client.tvKiosk) {
                runCatching { onboarding = client.syncRoamOnboarding(0, 0, false) }
            } else {
                onboarding = null
            }
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text("Sharbh Roam", style = MaterialTheme.typography.titleLarge)
        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            ROAM_MOBILE_CHIP_STRIP.forEach { chip ->
                OutlinedButton(onClick = { selectedChip = chip }) { Text(chip) }
            }
        }
        Text("Active view: $selectedChip · Place: $selectedPlaceId · Places: ${places.size} · Presence: ${presence.size} · Inbox: ${inbox.size} · Invites: ${invites.size} · Plugins: ${plugins.size}")
        if (!client.tvKiosk) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Mode:", style = MaterialTheme.typography.bodySmall)
                listOf("auto", "people", "agent").forEach { mode ->
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamChatModeDefault = mode)) }
                                .onSuccess { notice = "Chat mode: $mode" }
                                .onFailure { notice = it.message }
                        }
                    }) {
                        Text(mode.replaceFirstChar { it.uppercase() } + if (agSettings.roamChatModeDefault == mode) " *" else "")
                    }
                }
            }
        }
        if (selectedChip == "Steps" && stepsInfo != null) {
            Text("Steps (${stepsInfo!!.steps.size})", style = MaterialTheme.typography.titleMedium)
            stepsInfo!!.steps.forEach { s ->
                Text("#${s.stepIndex} ${s.label} (${s.status})", style = MaterialTheme.typography.bodySmall)
            }
        }
        if (selectedChip == "Info" && stepsInfo != null) {
            val info = stepsInfo!!
            Text("Session Info", style = MaterialTheme.typography.titleMedium)
            Text(info.overview, style = MaterialTheme.typography.bodySmall)
            Text(info.traceSummary, style = MaterialTheme.typography.bodySmall)
            Text(info.promptSummary, style = MaterialTheme.typography.bodySmall)
            Text(info.contextSummary, style = MaterialTheme.typography.bodySmall)
            Text(info.dataSummary, style = MaterialTheme.typography.bodySmall)
            Text(info.tasksSummary, style = MaterialTheme.typography.bodySmall)
        }
        if (selectedChip == "Canvas") {
            Text("Canvas (${canvasOps.size})", style = MaterialTheme.typography.titleMedium)
            canvasOps.forEach { op ->
                Text("${op.authorId}: ${op.payloadJson}", style = MaterialTheme.typography.bodySmall)
            }
            if (!client.tvKiosk) {
                OutlinedTextField(
                    value = canvasNote,
                    onValueChange = { canvasNote = it },
                    label = { Text("Canvas note") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        val note = canvasNote
                        canvasNote = ""
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.canvasOp(selectedPlaceId, "append", note) }
                                .onSuccess { refreshTick++ }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("Add Note") }
                    OutlinedButton(onClick = {
                        val note = canvasNote.ifBlank { "Mobile box" }
                        canvasNote = ""
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.canvasOp(selectedPlaceId, "append", note, 1) }
                                .onSuccess { refreshTick++ }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("+ Box") }
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.canvasOp(selectedPlaceId, "undo", "") }
                                .onSuccess { refreshTick++ }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("Undo") }
                }
            }
        }
        if (selectedChip == "Search" || searchHits.isNotEmpty()) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    label = { Text("Search messages") },
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(onClick = { searchCurrentPlaceOnly = !searchCurrentPlaceOnly }) {
                    Text(if (searchCurrentPlaceOnly) "This Place" else "All Places")
                }
                OutlinedButton(onClick = {
                    val q = searchQuery
                    val scopePlace = if (searchCurrentPlaceOnly) selectedPlaceId else null
                    scope.launch(Dispatchers.IO) {
                        runCatching {
                            val sObj = JSONObject(client.searchRoamMessages(q, scopePlace))
                            val sArr = sObj.optJSONArray("hits") ?: JSONArray()
                            searchHits = (0 until sArr.length()).mapNotNull { sArr.optJSONObject(it)?.let(RoamMessageHitDto::fromJson) }
                        }.onFailure { notice = it.message }
                    }
                }) { Text("Search") }
            }
            searchHits.forEach { h ->
                Text("[${h.senderLabel}] ${h.snippet}", style = MaterialTheme.typography.bodySmall)
            }
        }
        if (!client.tvKiosk) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.createRoamInvite() }
                                .onSuccess {
                                    notice = "Invite /r/${it.slug}"
                                    refreshTick++
                                }
                                .onFailure { notice = it.message }
                        }
                    },
                ) { Text("Create Participant Invite") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { client.applyRoamPlugins() }
                            .onSuccess {
                                notice = "Applied plugins"
                                refreshTick++
                            }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Apply Plugins") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { client.joinRoamPresence("Android") }
                            .onSuccess {
                                notice = "Checked in"
                                refreshTick++
                            }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Check In") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { client.leaveRoamPresence() }
                            .onSuccess {
                                notice = "Checked out"
                                refreshTick++
                            }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Check Out") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { client.markRoamRead() }
                            .onSuccess { notice = "Marked read" }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Mark Read") }
                OutlinedButton(onClick = { refreshTick++ }) { Text("Refresh") }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = newThingTitle,
                    onValueChange = { newThingTitle = it },
                    label = { Text("Thing title") },
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(onClick = { newThingKind = "document" }) {
                    Text(if (newThingKind == "document") "Note *" else "Note")
                }
                OutlinedButton(onClick = { newThingKind = "instructions" }) {
                    Text(if (newThingKind == "instructions") "Rule *" else "Rule")
                }
                OutlinedButton(
                    enabled = newThingTitle.trim().isNotEmpty(),
                    onClick = {
                        val title = newThingTitle.trim()
                        if (title.isEmpty()) return@OutlinedButton
                        val kind = newThingKind
                        newThingTitle = ""
                        scope.launch(Dispatchers.IO) {
                            val tid = "thing-and-${java.util.UUID.randomUUID().toString().take(8)}"
                            runCatching { client.upsertRoamThing(tid, selectedPlaceId, title, kind) }
                                .onSuccess {
                                    notice = "Created thing $title"
                                    refreshTick++
                                }
                                .onFailure { notice = it.message }
                        }
                    },
                ) { Text("+ Thing") }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = newPlaceTitle,
                    onValueChange = { newPlaceTitle = it },
                    label = { Text("New place title") },
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(onClick = {
                    val title = newPlaceTitle.trim()
                    if (title.isEmpty()) return@OutlinedButton
                    newPlaceTitle = ""
                    val pid = "place-and-${java.util.UUID.randomUUID().toString().take(8)}"
                    scope.launch(Dispatchers.IO) {
                        runCatching { client.createRoamPlace(pid, title) }
                            .onSuccess {
                                notice = "Created place $title"
                                refreshTick++
                            }
                            .onFailure { notice = it.message }
                    }
                }) { Text("+ Place") }
            }
        } else {
            Text("TV kiosk mode is read-only", style = MaterialTheme.typography.bodySmall)
        }
        if (selectedChip == "Widgets") {
            val widgets = things.filter { it.kind == 2 }
            Text("Widgets (${widgets.size})", style = MaterialTheme.typography.titleMedium)
            widgets.forEach { w ->
                Text("${w.title} (${w.placeId})", style = MaterialTheme.typography.bodySmall)
            }
            if (!client.tvKiosk) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = newWidgetTitle,
                        onValueChange = { newWidgetTitle = it },
                        label = { Text("Widget title") },
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(
                        enabled = newWidgetTitle.trim().isNotEmpty(),
                        onClick = {
                            val title = newWidgetTitle.trim()
                            if (title.isEmpty()) return@OutlinedButton
                            newWidgetTitle = ""
                            scope.launch(Dispatchers.IO) {
                                val wid = "widget-and-${java.util.UUID.randomUUID().toString().take(8)}"
                                runCatching { client.upsertRoamThing(wid, selectedPlaceId, title, "widget") }
                                    .onSuccess {
                                        notice = "Created widget $title"
                                        refreshTick++
                                    }
                                    .onFailure { notice = it.message }
                            }
                        },
                    ) { Text("+ Widget") }
                }
            }
        }
        if (places.isNotEmpty()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text("Places (${places.size}) · Things: ${things.size}", style = MaterialTheme.typography.titleMedium)
                OutlinedButton(onClick = { showArchivedPlaces = !showArchivedPlaces }) {
                    Text(if (showArchivedPlaces) "Hide Archived" else "Show Archived")
                }
            }
            places.forEach { p ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    OutlinedButton(onClick = { selectedPlaceId = p.placeId }) {
                        Text("${p.title} (${p.placeId})" + (if (p.archived) " [archived]" else "") + (if (selectedPlaceId == p.placeId) " *" else ""))
                    }
                    if (!client.tvKiosk && p.placeId != "global") {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (!p.archived) {
                                OutlinedButton(onClick = {
                                    scope.launch(Dispatchers.IO) {
                                        runCatching { client.moveRoamPlace(p.placeId, "global", false) }
                                            .onSuccess {
                                                notice = "Moved ${p.placeId}"
                                                refreshTick++
                                            }
                                            .onFailure { notice = it.message }
                                    }
                                }) { Text("Move") }
                            }
                            OutlinedButton(onClick = {
                                scope.launch(Dispatchers.IO) {
                                    runCatching { client.archiveRoamPlace(p.placeId, p.archived) }
                                        .onSuccess {
                                            notice = if (p.archived) "Restored ${p.placeId}" else "Archived ${p.placeId}"
                                            refreshTick++
                                        }
                                        .onFailure { notice = it.message }
                                }
                            }) { Text(if (p.archived) "Restore" else "Archive") }
                        }
                    }
                }
            }
        }
        if (!client.tvKiosk) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = principalId,
                    onValueChange = { principalId = it },
                    label = { Text("Principal ID") },
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    enabled = principalId.trim().isNotEmpty(),
                    onClick = {
                        val principal = principalId.trim()
                        if (principal.isEmpty()) return@OutlinedButton
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.setRoamRole(selectedPlaceId, principal, 3) }
                                .onSuccess {
                                    notice = "Set editor role for $principal"
                                    refreshTick++
                                }
                                .onFailure { notice = it.message }
                        }
                    },
                ) { Text("Set Editor") }
            }
        }
        if (invites.isNotEmpty()) {
            Text("Invites (${invites.size})", style = MaterialTheme.typography.titleMedium)
            invites.forEach { inv ->
                val nowNs = System.currentTimeMillis() * 1_000_000L
                val badge = inv.statusBadge(nowNs)?.let { " $it" } ?: ""
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("/r/${inv.slug} (${inv.usedCount}/${inv.maxUses})$badge")
                    if (!client.tvKiosk) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (inv.isRedeemable(nowNs)) {
                                OutlinedButton(
                                    enabled = principalId.trim().isNotEmpty(),
                                    onClick = {
                                        val principal = principalId.trim()
                                        if (principal.isEmpty()) return@OutlinedButton
                                        scope.launch(Dispatchers.IO) {
                                            runCatching { client.redeemRoamInvite(inv.slug, principal) }
                                                .onSuccess {
                                                    notice = "Redeemed /r/${inv.slug} for $principal"
                                                    refreshTick++
                                                }
                                                .onFailure { notice = it.message }
                                        }
                                    },
                                ) { Text("Redeem") }
                            }
                            if (inv.revokedNs == null) {
                                OutlinedButton(onClick = {
                                    scope.launch(Dispatchers.IO) {
                                        runCatching { client.revokeRoamInvite(inv.inviteId) }
                                            .onSuccess { refreshTick++ }
                                            .onFailure { notice = it.message }
                                    }
                                }) { Text("Revoke") }
                            }
                        }
                    }
                }
            }
        }
        if (inbox.isNotEmpty()) {
            Text("Inbox", style = MaterialTheme.typography.titleMedium)
            inbox.forEach { item ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("${item.title} (${item.status})")
                    if (!client.tvKiosk && item.status == "pending") {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                scope.launch(Dispatchers.IO) {
                                    runCatching { client.respondRoamInbox(item.requestId, "submitted") }
                                        .onSuccess { refreshTick++ }
                                        .onFailure { notice = it.message }
                                }
                            }) { Text("Approve") }
                            OutlinedButton(onClick = {
                                scope.launch(Dispatchers.IO) {
                                    runCatching { client.respondRoamInbox(item.requestId, "declined") }
                                        .onSuccess { refreshTick++ }
                                        .onFailure { notice = it.message }
                                }
                            }) { Text("Decline") }
                        }
                    }
                }
            }
        }
        if (!client.tvKiosk) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = inboxTitle,
                    onValueChange = { inboxTitle = it },
                    label = { Text("New inbox request") },
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(onClick = {
                    val t = inboxTitle.trim()
                    if (t.isEmpty()) return@OutlinedButton
                    inboxTitle = ""
                    scope.launch(Dispatchers.IO) {
                        runCatching { client.createRoamInboxRequest(t) }
                            .onSuccess {
                                notice = "Created inbox request"
                                refreshTick++
                            }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Create") }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = handoffSummary,
                    onValueChange = { handoffSummary = it },
                    label = { Text("Handoff summary") },
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(onClick = {
                    val s = handoffSummary.trim()
                    if (s.isEmpty()) return@OutlinedButton
                    handoffSummary = ""
                    scope.launch(Dispatchers.IO) {
                        runCatching { client.handoffRoamSession(summary = s) }
                            .onSuccess { notice = "Saved handoff" }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Handoff") }
            }
        }
        if (plugins.isNotEmpty()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text("Plugins (${plugins.size})", style = MaterialTheme.typography.titleMedium)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.fetchRoamDocs(null, false) }
                                .onSuccess {
                                    docTitle = "index"
                                    docOutline = false
                                    docPreview = it
                                }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("All Docs") }
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.fetchRoamDocs("roam.plugins", false) }
                                .onSuccess {
                                    docTitle = "roam.plugins"
                                    docOutline = false
                                    docPreview = it
                                }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("Plugins Guide") }
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.fetchRoamDocs("roam.apps", false) }
                                .onSuccess {
                                    docTitle = "roam.apps"
                                    docOutline = false
                                    docPreview = it
                                }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("Apps Guide") }
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.fetchRoamDocs("roam.places", false) }
                                .onSuccess {
                                    docTitle = "roam.places"
                                    docOutline = false
                                    docPreview = it
                                }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("Places Guide") }
                }
            }
            plugins.forEach { plugin ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column {
                        Text("${plugin.title} (${plugin.name})")
                        plugin.reason?.takeIf { it.isNotEmpty() }?.let { r ->
                            Text(r, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(onClick = {
                            scope.launch(Dispatchers.IO) {
                                runCatching { client.fetchRoamDocs(plugin.name, false) }
                                    .onSuccess {
                                        docTitle = plugin.name
                                        docOutline = false
                                        docPreview = it
                                    }
                                    .onFailure { notice = it.message }
                            }
                        }) { Text("Docs") }
                        if (plugin.required) {
                            Text("Required", style = MaterialTheme.typography.bodySmall)
                        } else if (!client.tvKiosk && plugin.verdict !in setOf(2, 3, 4)) {
                            OutlinedButton(onClick = {
                                scope.launch(Dispatchers.IO) {
                                    runCatching { client.toggleRoamPlugin(plugin.name, !plugin.enabled) }
                                        .onSuccess { refreshTick++ }
                                        .onFailure { notice = it.message }
                                }
                            }) { Text(if (plugin.enabled) "Disable" else "Enable") }
                        }
                    }
                }
            }
            docPreview?.let { doc ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(docTitle ?: "Docs", style = MaterialTheme.typography.titleSmall)
                    if (docTitle != null && docTitle != "index") {
                        OutlinedButton(onClick = {
                            val title = docTitle ?: return@OutlinedButton
                            val next = !docOutline
                            scope.launch(Dispatchers.IO) {
                                runCatching { client.fetchRoamDocs(title, next) }
                                    .onSuccess {
                                        docOutline = next
                                        docPreview = it
                                    }
                                    .onFailure { notice = it.message }
                            }
                        }) { Text(if (docOutline) "Full" else "Outline") }
                    }
                }
                doc.docs.take(12).forEach { entry ->
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.fetchRoamDocs(entry.id, false) }
                                .onSuccess {
                                    docTitle = entry.id
                                    docOutline = false
                                    docPreview = it
                                }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("${entry.id} (${entry.state}) — ${entry.title}") }
                }
                doc.headings.take(6).forEach { heading ->
                    OutlinedButton(onClick = {
                        val title = docTitle ?: return@OutlinedButton
                        val sec = heading.trimStart('#').trim()
                        scope.launch(Dispatchers.IO) {
                            runCatching { client.fetchRoamDocs(title, false, sec) }
                                .onSuccess {
                                    docOutline = false
                                    docPreview = it
                                }
                                .onFailure { notice = it.message }
                        }
                    }) { Text(heading) }
                }
                Text(doc.body.take(400), style = MaterialTheme.typography.bodySmall)
            }
        }
        if (!client.tvKiosk) {
            Text("Roam Settings", style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Start:", style = MaterialTheme.typography.bodySmall)
                listOf("home", "coding").forEach { target ->
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamStartApp = target)) }
                                .onSuccess { notice = "Start app: $target" }
                                .onFailure { notice = it.message }
                        }
                    }) { Text(target.replaceFirstChar { it.uppercase() } + if (agSettings.roamStartApp == target) " *" else "") }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamShowAllThings = !agSettings.roamShowAllThings)) }
                            .onSuccess {
                                notice = "Show all things: ${agSettings.roamShowAllThings}"
                                refreshTick++
                            }
                            .onFailure { notice = it.message }
                    }
                }) { Text(if (agSettings.roamShowAllThings) "All Things *" else "Content First") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamPlaceInheritDefault = !agSettings.roamPlaceInheritDefault)) }
                            .onSuccess { notice = "Place inherit: ${agSettings.roamPlaceInheritDefault}" }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Inherit: ${if (agSettings.roamPlaceInheritDefault) "On" else "Off"}") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamCanvasFollowEnabled = !agSettings.roamCanvasFollowEnabled)) }
                            .onSuccess { notice = "Canvas follow: ${agSettings.roamCanvasFollowEnabled}" }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Follow: ${if (agSettings.roamCanvasFollowEnabled) "On" else "Off"}") }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Detail:", style = MaterialTheme.typography.bodySmall)
                (1..4).forEach { lvl ->
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamTranscriptDetailLevel = lvl)) }
                                .onSuccess { notice = "Detail level: $lvl" }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("$lvl" + if (agSettings.roamTranscriptDetailLevel == lvl) "*" else "") }
                }
            }
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("Zoom:", style = MaterialTheme.typography.bodySmall)
                listOf(75, 100, 125, 150, 175).forEach { pct ->
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamTextZoomPct = pct)) }
                                .onSuccess { notice = "Zoom: $pct%" }
                                .onFailure { notice = it.message }
                        }
                    }) { Text("$pct%" + if (agSettings.roamTextZoomPct == pct) "*" else "") }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamA2aEnabled = !agSettings.roamA2aEnabled)) }
                            .onSuccess { notice = "A2A enabled: ${agSettings.roamA2aEnabled}" }
                            .onFailure { notice = it.message }
                    }
                }) { Text("A2A: ${if (agSettings.roamA2aEnabled) "On" else "Off"}") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamWidgetsSandboxOnly = !agSettings.roamWidgetsSandboxOnly)) }
                            .onSuccess { notice = "Widgets sandbox: ${agSettings.roamWidgetsSandboxOnly}" }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Sandbox: ${if (agSettings.roamWidgetsSandboxOnly) "On" else "Off"}") }
            }
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("Backup:", style = MaterialTheme.typography.bodySmall)
                listOf("disabled", "local_dir", "relay_encrypted").forEach { target ->
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { agSettings = client.updateAntigravitySettings(agSettings.copy(roamBackupTarget = target)) }
                                .onSuccess { notice = "Backup target: $target" }
                                .onFailure { notice = it.message }
                        }
                    }) { Text(target + if (agSettings.roamBackupTarget == target) " *" else "") }
                }
            }
        }
        val stepNum = ((onboarding?.currentStep ?: 0) + 1).coerceAtMost(12)
        Text("Craft Your Sharbh: Step $stepNum/12", style = MaterialTheme.typography.titleMedium)
        if (!client.tvKiosk) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    val curMask = onboarding?.completedMask ?: 0
                    val s = (onboarding?.currentStep ?: 0).coerceAtMost(11)
                    scope.launch(Dispatchers.IO) {
                        runCatching {
                            onboarding = client.syncRoamOnboarding(curMask or (1 shl s), (s + 1).coerceAtMost(11), false)
                        }.onFailure { notice = it.message }
                    }
                }) { Text("Complete Step") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { onboarding = client.syncRoamOnboarding(0, 0, true) }
                            .onFailure { notice = it.message }
                    }
                }) { Text("Reset") }
            }
        }
        notice?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
    }
}
