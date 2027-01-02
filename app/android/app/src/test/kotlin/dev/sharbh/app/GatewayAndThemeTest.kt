package dev.sharbh.app

import dev.sharbh.app.net.GateRecord
import dev.sharbh.app.net.GatewayClient
import dev.sharbh.app.net.AntigravitySettings
import dev.sharbh.app.net.AuthProviderResp
import dev.sharbh.app.net.BrowserSnapshot
import dev.sharbh.app.net.ChatNodeRecord
import dev.sharbh.app.net.ChatSessionDetailResp
import dev.sharbh.app.net.ChatSessionExportResp
import dev.sharbh.app.net.ChatSessionRecord
import dev.sharbh.app.net.CustomizationList
import dev.sharbh.app.net.DeltaSnapshotResponse
import dev.sharbh.app.net.DiffCommentRecord
import dev.sharbh.app.net.GatewaySettingsResp
import dev.sharbh.app.net.HostProfile
import dev.sharbh.app.net.IdeImportResult
import dev.sharbh.app.net.IdeStateSummary
import dev.sharbh.app.net.LearnDraft
import dev.sharbh.app.net.MobileSettingsState
import dev.sharbh.app.net.PendingApprovalRecord
import dev.sharbh.app.net.ThreadCheckpointRecord
import dev.sharbh.app.net.ThreadQueueItem
import dev.sharbh.app.net.ThreadRecord
import dev.sharbh.app.net.UsageSummary
import dev.sharbh.app.net.VoiceSessionResp
import dev.sharbh.app.net.WorktreePrDraftResp
import dev.sharbh.app.net.WorktreePushResp
import dev.sharbh.app.net.antigravityMobileWorkflows
import dev.sharbh.app.net.movePinDown
import dev.sharbh.app.net.movePinUp
import dev.sharbh.app.net.DispatchRecord
import dev.sharbh.app.net.RoamInboxItemDto
import dev.sharbh.app.net.RoamInviteDto
import dev.sharbh.app.net.RoamPlaceDto
import dev.sharbh.app.net.GatewaySnapshot
import dev.sharbh.app.net.LiveSessionInfo
import dev.sharbh.app.net.McpCallResp
import dev.sharbh.app.net.McpGrantsListResp
import dev.sharbh.app.net.McpProbeResp
import dev.sharbh.app.net.McpRevokeResp
import dev.sharbh.app.net.McpStatusResp
import dev.sharbh.app.net.PairedDeviceRecord
import dev.sharbh.app.net.PlanDetailResp
import dev.sharbh.app.net.PlanGraphResp
import dev.sharbh.app.net.PlanMutationResp
import dev.sharbh.app.net.WorktreeDiffResp
import dev.sharbh.app.theme.SrxThemeId
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class GatewayAndThemeTest {
    @Test
    fun all24ThemesAndLegacyAliasesResolve() {
        assertEquals(24, SrxThemeId.entries.size)
        assertEquals(SrxThemeId.PATRA_LIGHT, SrxThemeId.fromSlug("parchment"))
        assertEquals(SrxThemeId.SHUNYA_DARK, SrxThemeId.fromSlug("oled"))
        assertEquals(SrxThemeId.SANDHYA_DARK, SrxThemeId.fromSlug("twilight"))
        assertEquals(SrxThemeId.SHARBH_LIGHT, SrxThemeId.fromSlug("light"))
        assertEquals(SrxThemeId.MANDRH_DARK, SrxThemeId.fromSlug("mandrh"))
        assertEquals(SrxThemeId.SHARBH_DARK, SrxThemeId.fromSlug("unknown"))
    }

    @Test
    fun tvKioskRejectsMutations() {
        val client = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) { client.createWorktree("blocked") }
        assertThrows(IllegalStateException::class.java) { client.decideApproval("a1", true) }
        assertThrows(IllegalStateException::class.java) { client.createPlanTask("T-1", "Blocked") }
        assertThrows(IllegalStateException::class.java) { client.updatePlanTask("T-1", title = "Blocked Edit") }
        assertThrows(IllegalStateException::class.java) { client.deletePlanTask("T-1") }
        assertThrows(IllegalStateException::class.java) { client.probeMcp() }
        assertThrows(IllegalStateException::class.java) {
            client.grantMcpTool("android-session", "demo-mcp", "echo_tool")
        }
        assertThrows(IllegalStateException::class.java) {
            client.revokeMcpTool("android-session", "demo-mcp", "echo_tool")
        }
        assertThrows(IllegalStateException::class.java) {
            client.callMcpTool("android-session", "demo-mcp", "echo_tool")
        }
        assertThrows(IllegalStateException::class.java) { client.updateWorktreeCard("w1", "done") }
        assertThrows(IllegalStateException::class.java) { client.removeWorktree("w1") }
        assertThrows(IllegalStateException::class.java) { client.spawnSession() }
        assertThrows(IllegalStateException::class.java) { client.writeSession("s1", "ls\n") }
        assertThrows(IllegalStateException::class.java) { client.killSession("s1") }
        assertThrows(IllegalStateException::class.java) { client.resolveGate("g1", "approve") }
        assertThrows(IllegalStateException::class.java) { client.createPair("tv") }
        assertThrows(IllegalStateException::class.java) { client.revokePair("p1") }
    }

    @Test
    fun worktreeDiffSessionGateAndPairDecoding() {
        val diff = WorktreeDiffResp.fromJson(
            JSONObject("""{"worktree_id":"wt-1","diff_utf8":"@@ -1 +1 @@\n-a\n+b","truncated":true}"""),
        )
        assertEquals("wt-1", diff.worktreeId)
        assertTrue(diff.diffUtf8.contains("+b"))
        assertTrue(diff.truncated)

        val session = LiveSessionInfo.fromJson(
            JSONObject("""{"session_id":"s-1","program":"/bin/sh","cwd":"/tmp","pid":42,"cols":120,"rows":40,"alive":true,"exit_code":null}"""),
        )
        assertEquals("s-1", session.sessionId)
        assertEquals(42, session.pid)
        assertTrue(session.alive)
        assertNull(session.exitCode)

        val gate = GateRecord.fromJson(
            JSONObject("""{"id":"g-1","run_id":"r-1","question":"Ship?","options":["approve","reject"],"status":"open","decision":null}"""),
        )
        assertEquals("g-1", gate.id)
        assertEquals(listOf("approve", "reject"), gate.options)
        assertNull(gate.decision)

        val pair = PairedDeviceRecord.fromJson(
            JSONObject("""{"id":"p-1","surface":"tv","ticket_code":"tok-1","revoked":false}"""),
        )
        assertEquals("p-1", pair.id)
        assertEquals("tv", pair.surface)
        assertFalse(pair.revoked)
    }

    @Test
    fun opencodePinReorderAndModelsDecoding() {
        val pins = listOf("s1", "s2", "s3")
        assertEquals(listOf("s1", "s3", "s2"), dev.sharbh.app.net.movePinUp(pins, "s3"))
        assertEquals(listOf("s2", "s1", "s3"), dev.sharbh.app.net.movePinDown(pins, "s1"))
        val session = dev.sharbh.app.net.ChatSessionRecord.fromJson(
            JSONObject("""{"session_id":"c1","repo_id":"repo-alpha","parent_session_id":"p123456789abcdef","agent_mode":"Plan","egress_tier":"AirgapLocal","archived":false}"""),
        )
        assertEquals("c1", session.sessionId)
        assertEquals("repo-alpha", session.repoId)
        assertEquals("p123456789abcdef", session.parentSessionId)
        assertEquals("Plan", session.agentMode)
        val settings = dev.sharbh.app.net.MobileSettingsState()
        assertEquals(20, settings.compactionBufferPct)
        assertTrue(settings.requireBiometricTier3)
        assertTrue(settings.voiceSafetyGate)

        val voice = dev.sharbh.app.net.VoiceSessionResp.fromJson(
            JSONObject("""{"status":"gated","requires_confirmation":true,"sanitized_transcript":"run check","blocked_reason":null}"""),
        )
        assertEquals("gated", voice.status)
        assertTrue(voice.requiresConfirmation)
        assertEquals("run check", voice.sanitizedTranscript)
        assertNull(voice.blockedReason)

        val gwSettings = dev.sharbh.app.net.GatewaySettingsResp.fromJson(
            JSONObject(
                """{"categories":["General","Appearance"],"category_count":14,"slash_commands":["/new","/compact"],"slash_command_count":16,"compaction_buffer_pct":20,"secret_storage":"os_keyring_only","ct_log_leaks":false}""",
            ),
        )
        assertEquals(14, gwSettings.categoryCount)
        assertEquals(16, gwSettings.slashCommandCount)
        assertEquals(20, gwSettings.compactionBufferPct)
        assertEquals("os_keyring_only", gwSettings.secretStorage)
        assertFalse(gwSettings.ctLogLeaks)

        val detail = dev.sharbh.app.net.ChatSessionDetailResp.fromJson(
            JSONObject(
                """{"session":{"session_id":"c1","repo_id":"repo-alpha","parent_session_id":null,"agent_mode":"Build","egress_tier":"AirgapLocal","archived":false},"nodes":[{"node_id":"n1","role":"user","content":"hello"}],"inbox":[{"inbox_id":7,"session_id":"c1","mode":"queue","payload_json":"{\"prompt\":\"queued\"}","consumed":false}]}""",
            ),
        )
        assertEquals("c1", detail.session.sessionId)
        assertEquals("repo-alpha", detail.session.repoId)
        assertNull(detail.session.parentSessionId)
        assertEquals(1, detail.nodes.size)
        assertEquals("hello", detail.nodes[0].content)
        assertFalse(detail.nodes[0].tainted)
        val taintedNode = dev.sharbh.app.net.ChatNodeRecord.fromJson(
            JSONObject("""{"node_id":"n2","role":"user","content":"imported","tainted":true}"""),
        )
        assertTrue(taintedNode.tainted)
        assertEquals(1, detail.inbox.size)
        assertEquals(7L, detail.inbox[0].inboxId)
        assertEquals("queue", detail.inbox[0].mode)
        assertFalse(detail.inbox[0].consumed)
    }

    @Test
    fun mcpStatusAndProbeDecoding() {
        val status = McpStatusResp.fromJson(
            JSONObject(
                """
                {
                  "protocol_version": "2025-03-26",
                  "server_count": 1,
                  "healthy_count": 1,
                  "total_tools": 1,
                  "servers": [
                    {
                      "server_id": "demo-mcp",
                      "pinned": true,
                      "binary_present": true,
                      "lifecycle": "ok",
                      "tool_count": 1,
                      "last_probe_ok": true,
                      "last_elapsed_ms": 8,
                      "stderr_tail": "boot ok"
                    }
                  ],
                  "tools": [
                    {"server_id": "demo-mcp", "name": "echo_tool", "description": "Echo helper"}
                  ],
                  "last_diagnostic": "probed 1/1 healthy"
                }
                """.trimIndent(),
            ),
        )
        assertEquals("2025-03-26", status.protocolVersion)
        assertEquals(1, status.healthyCount)
        assertEquals("echo_tool", status.tools[0].name)

        val probe = McpProbeResp.fromJson(
            JSONObject(
                """
                {
                  "ok": true,
                  "protocol_version": "2025-03-26",
                  "probed_count": 1,
                  "healthy_count": 1,
                  "total_tools": 1,
                  "elapsed_ms": 9,
                  "summary": "probed 1/1 healthy (1 tools, 9 ms)",
                  "servers": [],
                  "tools": []
                }
                """.trimIndent(),
            ),
        )
        assertTrue(probe.ok)
        assertEquals(1, probe.probedCount)
    }

    @Test
    fun mcpGrantsRevokeAndCallDecoding() {
        val list = McpGrantsListResp.fromJson(
            JSONObject(
                """
                {
                  "grants": [
                    {
                      "session_id": "android-session",
                      "server_id": "demo-mcp",
                      "tool_name": "echo_tool",
                      "schema_digest_hex": "${"a".repeat(64)}",
                      "tool_fingerprint_hex": "${"b".repeat(64)}",
                      "max_risk": 2,
                      "granted_ns": 1000,
                      "expires_ns": 2000
                    }
                  ]
                }
                """.trimIndent(),
            ),
        )
        assertEquals(1, list.grants.size)
        assertEquals("local-state-write", list.grants[0].riskLabel())

        val revoked = McpRevokeResp.fromJson(JSONObject("""{"revoked_count":1,"remaining_grants":0}"""))
        assertEquals(1, revoked.revokedCount)
        assertEquals(0, revoked.remainingGrants)

        val call = McpCallResp.fromJson(
            JSONObject(
                """
                {
                  "ok": true,
                  "server_id": "demo-mcp",
                  "tool_name": "echo_tool",
                  "session_id": "android-session",
                  "schema_digest_hex": "${"a".repeat(64)}",
                  "tool_fingerprint_hex": "${"b".repeat(64)}",
                  "trust_rank": 2,
                  "policy_verdict": "Permit",
                  "result_json": "{\"msg\":\"ok\"}",
                  "truncated": false,
                  "redacted_secrets": 1,
                  "elapsed_ms": 12,
                  "stderr_tail": "boot ok"
                }
                """.trimIndent(),
            ),
        )
        assertTrue(call.ok)
        assertEquals("Permit", call.policyVerdict)
        assertEquals(1, call.redactedSecrets)
    }

    @Test
    fun planDetailAndMutationDeletedDecoding() {
        val detailJson = JSONObject(
            """
            {
              "item": {
                "key": "t-alpha",
                "kind": "task",
                "title": "Alpha task",
                "status": "todo",
                "priority": "p1",
                "depends_on": [],
                "labels": ["plan"],
                "content_blake3_hex": "deadbeef"
              },
              "body_markdown": "# Alpha\nBody text.",
              "truncated": true
            }
            """.trimIndent(),
        )
        val detail = PlanDetailResp.fromJson(detailJson)
        assertEquals("t-alpha", detail.item.key)
        assertEquals("# Alpha\nBody text.", detail.bodyMarkdown)
        assertTrue(detail.truncated)

        val deleted = PlanMutationResp.fromJson(
            JSONObject(
                """
                {
                  "item": {"key": "t-alpha", "title": "Alpha task"},
                  "readme_synced": true,
                  "deleted": true
                }
                """.trimIndent(),
            ),
        )
        assertTrue(deleted.readmeSynced)
        assertTrue(deleted.deleted)

        val updated = PlanMutationResp.fromJson(
            JSONObject(
                """
                {
                  "item": {"key": "t-alpha", "title": "Alpha task"},
                  "readme_synced": false
                }
                """.trimIndent(),
            ),
        )
        assertFalse(updated.readmeSynced)
        assertFalse(updated.deleted)
    }

    @Test
    fun sseSnapshotParsingHandlesSnapshotAndIgnoresHeartbeat() {
        val block = """
            event: snapshot
            data: {"worktrees":[],"runs":[],"sessions":[],"approvals":[{"id":"ap1","title":"Push","scope":"git","status":"pending"}]}
        """.trimIndent()
        val snap = GatewayClient.parseSseSnapshotBlock(block)
        assertNotNull(snap)
        assertEquals(1, snap?.pendingApprovalCount)
        assertNull(GatewayClient.parseSseSnapshotBlock("event: heartbeat\ndata: {}"))
    }

    @Test
    fun gatewaySnapshotPlanAndSwarmEventDecoding() {
        val block = """
            event: snapshot
            data: {"worktrees":[],"runs":[],"sessions":[],"approvals":[],"plan_items":[{"key":"t-live","kind":"task","title":"Live","status":"todo","priority":"p1","depends_on":[],"labels":[],"content_blake3_hex":"abc"}],"plan_mermaid":"flowchart TD\nA --> B","swarm_events":[{"kind":"plan_task_created"},{"kind":"work_task_done"}]}
        """.trimIndent()
        val snap = GatewayClient.parseSseSnapshotBlock(block)
        assertNotNull(snap)
        assertEquals(1, snap?.planItems?.size)
        assertEquals("t-live", snap?.planItems?.firstOrNull()?.key)
        assertTrue(snap?.planMermaid?.contains("A --> B") == true)
        assertEquals(2, snap?.swarmEvents?.size)
        assertTrue(snap?.swarmEvents?.get(0)?.isPlanEvent == true)
        assertFalse(snap?.swarmEvents?.get(1)?.isPlanEvent == true)
    }

    @Test
    fun mermaidDagStripsUnsafeDirectives() {
        val resp = PlanGraphResp(
            mermaid = """
                ```mermaid
                flowchart TD
                  click A "javascript:alert(1)"
                  A["[done] Foundation"] --> B["[in_progress] Mobile"]
                  B --> C["[todo] Release"]
                ```
            """.trimIndent(),
        )
        val dag = resp.parseDag()
        assertEquals(3, dag.nodes.size)
        assertEquals(2, dag.edges.size)
        assertEquals(0, dag.cycleEdges)
        assertFalse(dag.sanitizedMermaid.lowercase().contains("javascript:"))
    }

    @Test
    fun liveGatewayRestSseAndTvKioskE2e() {
        val gatewayUrl = System.getenv("SRX_LIVE_GATEWAY_URL").orEmpty()
        val gatewayToken = System.getenv("SRX_LIVE_GATEWAY_TOKEN").orEmpty()
        assumeTrue(
            "Set SRX_LIVE_GATEWAY_URL and SRX_LIVE_GATEWAY_TOKEN to run live E2E",
            gatewayUrl.isNotEmpty() && gatewayToken.isNotEmpty(),
        )

        val client = GatewayClient(baseUrl = gatewayUrl, token = gatewayToken)
        val kiosk = GatewayClient(baseUrl = gatewayUrl, token = gatewayToken, tvKiosk = true)
        val sseQueue = LinkedBlockingQueue<GatewaySnapshot>()
        // `event: snapshot` frames exist on the legacy stream only. SSE v2 sends incremental deltas.
        val sseCall = client.openSseCall(protocolV2 = false)
        val sseThread = Thread {
            runCatching {
                client.readSse(sseCall) { snap -> sseQueue.offer(snap) }
            }
        }.apply {
            isDaemon = true
            start()
        }

        fun awaitSnapshot(predicate: (GatewaySnapshot) -> Boolean): GatewaySnapshot {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (System.nanoTime() < deadline) {
                val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()).coerceAtLeast(1)
                val snap = sseQueue.poll(remainingMs, TimeUnit.MILLISECONDS) ?: break
                if (predicate(snap)) return snap
            }
            throw AssertionError("Timed out waiting for matching SSE GatewaySnapshot")
        }

        try {
            assertTrue(client.health().optBoolean("daemon_connected", false))

            val initialKeys = client.listPlanItems().items.map { it.key }
            assertTrue(initialKeys.containsAll(listOf("t-alpha", "t-beta")))

            val initialDag = client.planGraph().parseDag()
            assertTrue(initialDag.edges.any { it.from == "n_t_alpha" && it.to == "n_t_beta" })

            val firstSnap = awaitSnapshot { snap ->
                snap.planItems.any { it.key == "t-alpha" } &&
                    snap.planMermaid.contains("n_t_alpha --> n_t_beta")
            }
            assertTrue(firstSnap.planItems.size >= 2)

            val created = client.createPlanTask("t-ci-live", "CI live task", priority = "p1")
            assertEquals("t-ci-live", created.item.key)

            val updated = client.setPlanTaskStatus("t-ci-live", "in_progress")
            assertEquals("in_progress", updated.item.status)

            val withDep = client.addPlanDependency("t-ci-live", "t-alpha")
            assertTrue(withDep.item.dependsOn.contains("t-alpha"))

            val noDep = client.removePlanDependency("t-ci-live", "t-alpha")
            assertTrue(noDep.item.dependsOn.isEmpty())

            val liveSnap = awaitSnapshot { snap ->
                snap.planItems.any { it.key == "t-ci-live" } &&
                    snap.planMermaid.contains("n_t_ci_live") &&
                    snap.swarmEvents.any { it.isPlanEvent }
            }
            assertTrue(liveSnap.swarmEvents.any { it.isPlanEvent })

            assertTrue(kiosk.planGraph().parseDag().nodes.isNotEmpty())
            assertTrue(kiosk.listPlanItems().items.isNotEmpty())
            assertNotNull(client.listWorktrees())
            assertNotNull(client.listSessions())
            assertNotNull(client.listPairs())
            assertNotNull(kiosk.listPairs())
            assertThrows(IllegalStateException::class.java) {
                kiosk.createPlanTask("t-kiosk-denied", "Denied")
            }

            // Worktree lifecycle + kiosk read-only diff.
            val wt = client.createWorktree("android-e2e")
            assertTrue(wt.id.isNotEmpty())
            assertEquals("android-e2e", wt.slug)
            val wtMoved = client.updateWorktreeCard(wt.id, "in-progress")
            assertEquals("in-progress", wtMoved.cardState)
            val wtDiff = kiosk.worktreeDiff(wt.id)
            assertEquals(wt.id, wtDiff.worktreeId)
            client.removeWorktree(wt.id, force = true)

            // Run + Gate lifecycle.
            val run = client.createRun("android-ci-run")
            assertTrue(run.id.isNotEmpty())
            val gate = client.createGate(run.id, "Ship mobile build?", listOf("approve", "reject"))
            assertEquals("open", gate.status)
            val openGates = client.listGates(run.id)
            assertTrue(openGates.any { it.id == gate.id })
            client.resolveGate(gate.id, "approve")
            val stoppedRun = client.updateRun(run.id, "stopped")
            assertEquals("stopped", stoppedRun.status)

            // PTY session lifecycle.
            val ses = client.spawnSession(program = "/bin/sh")
            assertTrue(ses.sessionId.isNotEmpty())
            client.writeSession(ses.sessionId, "echo android-pty-ok\n")
            client.killSession(ses.sessionId)

            // Pair lifecycle.
            val pair = client.createPair("tv", ttlSecs = 120)
            assertTrue(pair.id.isNotEmpty() && !pair.revoked)
            assertTrue(client.listPairs().any { it.id == pair.id })
            client.revokePair(pair.id)

            // MCP lifecycle when seeded by CI.
            val mcpServerId = System.getenv("SRX_LIVE_MCP_SERVER_ID").orEmpty()
            if (mcpServerId.isNotEmpty()) {
                val probe = client.probeMcp(mcpServerId)
                assertTrue(probe.ok && probe.healthyCount >= 1)
                val status = kiosk.mcpStatus()
                assertTrue(status.healthyCount >= 1)
                val grant = client.grantMcpTool("android-e2e", mcpServerId, "echo_tool", maxRisk = 0, ttlSecs = 120)
                assertEquals("echo_tool", grant.toolName)
                val grants = kiosk.listMcpGrants(sessionId = "android-e2e")
                assertEquals(1, grants.grants.size)
                val call = client.callMcpTool("android-e2e", mcpServerId, "echo_tool", """{"msg":"ping"}""")
                assertTrue(call.ok)
                assertTrue(call.redactedSecrets >= 1)
                assertFalse(call.resultJson.contains("sk-1234567890abcdefghijklmnop"))
                val revoked = client.revokeMcpTool("android-e2e", mcpServerId, "echo_tool")
                assertEquals(1, revoked.revokedCount)
                assertEquals(0, revoked.remainingGrants)
                assertThrows(IllegalStateException::class.java) { kiosk.probeMcp() }
            }
        } finally {
            sseCall.cancel()
            sseThread.join(2_000)
            client.close()
            kiosk.close()
        }
    }

    @Test
    fun openCodeMobileKioskGuardsRejectMutations() {
        val client = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) { client.createChatSession() }
        assertThrows(IllegalStateException::class.java) { client.sendChatPrompt("s1", "hello") }
        assertThrows(IllegalStateException::class.java) { client.syncPins(2, listOf("s1")) }
        assertThrows(IllegalStateException::class.java) {
            client.addDiffComment("src/lib.rs", "abc", 1, 2, body = "Check")
        }
        assertThrows(IllegalStateException::class.java) {
            client.resolveDiffComment("dc-1", true)
        }
        val dcOpen = dev.sharbh.app.net.DiffCommentRecord.fromJson(
            JSONObject("""{"annotation_id":"dc-1","file_path":"a.rs","line_start":1,"line_end":2,"author":"u","body":"hi"}"""),
        )
        assertFalse(dcOpen.resolved)
        val dcResolved = dev.sharbh.app.net.DiffCommentRecord.fromJson(
            JSONObject("""{"annotation_id":"dc-1","file_path":"a.rs","line_start":1,"line_end":2,"author":"u","body":"hi","resolved":true}"""),
        )
        assertTrue(dcResolved.resolved)
        assertThrows(IllegalStateException::class.java) {
            client.manageMachine("add", label = "devbox", host = "dev.local")
        }
        assertThrows(IllegalStateException::class.java) {
            client.voiceSession(action = "dictate", transcriptUtf8 = "status")
        }
        assertThrows(IllegalStateException::class.java) { client.interruptChat("s1") }
        assertThrows(IllegalStateException::class.java) { client.exportChatSession("s1") }
        assertThrows(IllegalStateException::class.java) { client.deleteChatSession("s1") }
        assertThrows(IllegalStateException::class.java) { client.moveChatSession("s1", "repo-alt") }
        assertThrows(IllegalStateException::class.java) { client.importChatSession("{}") }
        assertThrows(IllegalStateException::class.java) { client.cancelChatInbox("s1", 1L) }
        assertThrows(IllegalStateException::class.java) {
            client.registerAuthProvider("openai", "work", "keychain://openai/work")
        }
        assertThrows(IllegalStateException::class.java) {
            client.switchAuthProvider("openai", "work")
        }
        assertThrows(IllegalStateException::class.java) {
            client.logoutAuthProvider("openai", "work")
        }
        val liveClient = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = false)
        assertThrows(IllegalArgumentException::class.java) {
            liveClient.registerAuthProvider("openai", "bad", "sk-1234567890abcdefghijklmnop")
        }

        val host = dev.sharbh.app.net.HostProfile(
            id = "h1",
            label = "Buildbox",
            baseUrl = "https://buildbox.internal:7840",
            deviceId = "dev-1",
        )
        assertEquals("Buildbox", host.label)
        assertEquals("https://buildbox.internal:7840", host.baseUrl)

        val exp = dev.sharbh.app.net.ChatSessionExportResp.fromJson(
            JSONObject("""{"schema_version":1,"sanitized":true,"sha256_hex":"abcd1234","nodes":[{"node_id":"n1"}]}"""),
        )
        assertTrue(exp.sanitized)
        assertEquals(1, exp.nodeCount)
        assertEquals("abcd1234", exp.sha256Hex)

        val auth = dev.sharbh.app.net.AuthProviderResp.fromJson(
            JSONObject("""{"status":"ok","accounts":[{"provider":"openai","handle_label":"work","auth_kind":"keychain","status":"configured"}]}"""),
        )
        assertEquals("ok", auth.status)
        assertEquals(1, auth.accounts.size)
        assertEquals("openai", auth.accounts[0].provider)
    }

    @Test
    fun t3CodeModelsDecodeAndKioskGuardsRejectMutations() {
        val pair = PairedDeviceRecord.fromJson(
            JSONObject("""{"id":"d1","surface":"mobile","ticket_code":"123456","revoked":false,"approved":false}"""),
        )
        assertFalse(pair.approved)
        val approved = PairedDeviceRecord.fromJson(
            JSONObject("""{"id":"d2","surface":"web","ticket_code":"654321","revoked":false,"approved":true}"""),
        )
        assertTrue(approved.approved)

        val thr = ThreadRecord.fromJson(
            JSONObject("""{"id":"thr-1","title":"Auth","provider":"claude","model":"default","env_mode":"worktree","turn_count":2,"queued_count":1}"""),
        )
        assertEquals("claude", thr.provider)
        assertEquals(2, thr.turnCount)
        assertEquals(1, thr.queuedCount)

        val pr = WorktreePrDraftResp.fromJson(
            JSONObject("""{"worktree_id":"wt-1","head_branch":"feat/x","base_branch":"main","title":"Draft X","body_markdown":"body","files_changed":3,"insertions":12,"deletions":4}"""),
        )
        assertEquals("feat/x", pr.headBranch)
        assertEquals(3, pr.filesChanged)

        val push = WorktreePushResp.fromJson(
            JSONObject("""{"worktree_id":"wt-1","remote":"origin","branch":"feat/x","pushed":true,"message":"ok"}"""),
        )
        assertEquals("origin", push.remote)
        assertTrue(push.pushed)

        val cp = ThreadCheckpointRecord.fromJson(
            JSONObject("""{"id":"cp-1","thread_id":"thr-1","turn_index":2,"label":"pre-edit","tree_oid":"abc123","diff_summary":"1 file","created_ns":1,"reverted":false}"""),
        )
        assertEquals("pre-edit", cp.label)
        assertEquals("abc123", cp.treeOid)

        val qItem = ThreadQueueItem.fromJson(
            JSONObject("""{"id":"q-1","thread_id":"thr-1","mode":"steer","prompt":"Keep APIs","delivered":false,"created_ns":2}"""),
        )
        assertEquals("steer", qItem.mode)
        assertEquals("Keep APIs", qItem.prompt)

        val kiosk = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) { kiosk.createThread("Blocked") }
        assertThrows(IllegalStateException::class.java) { kiosk.approvePairDevice("d1") }
        assertThrows(IllegalStateException::class.java) { kiosk.commitWorktree("wt-1", "msg") }
        assertThrows(IllegalStateException::class.java) { kiosk.pushWorktree("wt-1", "origin") }
        assertThrows(IllegalStateException::class.java) { kiosk.browserNavigate("https://example.com") }

        assertEquals(12, antigravityMobileWorkflows.size)
        val base = AntigravitySettings()
        val loosened = base.applyClamped(
            base.copy(preset = "auto", sandboxEnabled = false, nonWorkspaceFileAccess = "allow"),
            trustedWorkspace = false,
        )
        assertEquals("request_review", loosened.preset)
        assertTrue(loosened.sandboxEnabled)
        assertEquals("ask", loosened.nonWorkspaceFileAccess)

        val decodedT3 = AntigravitySettings.fromJson(
            JSONObject("""{"default_thread_provider":"codex","default_thread_env_mode":"local","default_prompt_delivery":"queue","auto_checkpoint_per_turn":false,"default_pr_base_branch":"develop","control_plane_port":4773,"t3_untrusted_hooks_blocked":true,"require_approval_for_new_devices":true}"""),
        )
        assertEquals("codex", decodedT3.defaultThreadProvider)
        assertEquals("local", decodedT3.defaultThreadEnvMode)
        assertEquals("queue", decodedT3.defaultPromptDelivery)
        assertEquals(false, decodedT3.autoCheckpointPerTurn)
        assertEquals("develop", decodedT3.defaultPrBaseBranch)
        assertEquals(4773, decodedT3.controlPlanePort)
        val t3Clamped = base.applyClamped(
            base.copy(
                defaultThreadProvider = "opencode",
                t3UntrustedHooksBlocked = false,
                requireApprovalForNewDevices = false,
                controlPlanePort = 9999,
            ),
            trustedWorkspace = false,
        )
        assertEquals("opencode", t3Clamped.defaultThreadProvider)
        assertTrue(t3Clamped.t3UntrustedHooksBlocked)
        assertTrue(t3Clamped.requireApprovalForNewDevices)
        assertEquals(3773, t3Clamped.controlPlanePort)
        assertThrows(IllegalStateException::class.java) {
            kiosk.updateAntigravitySettings(decodedT3)
        }
        val decodedOc = AntigravitySettings.fromJson(
            JSONObject("""{"default_agent_mode":"Plan","compaction_buffer_pct":35,"theme_slug":"nord-frost","diff_mode":"split","show_thinking":true,"keymap_mode":"vim","two_phase_revert":true,"voice_safety_gate":true}"""),
        )
        assertEquals("Plan", decodedOc.defaultAgentMode)
        assertEquals(35, decodedOc.compactionBufferPct)
        assertEquals("nord-frost", decodedOc.themeSlug)
        assertEquals("split", decodedOc.diffMode)
        assertTrue(decodedOc.showThinking)
        assertEquals("vim", decodedOc.keymapMode)
        assertTrue(decodedOc.twoPhaseRevert)
        assertTrue(decodedOc.voiceSafetyGate)
        val ocClamped = base.applyClamped(
            base.copy(
                defaultAgentMode = "Explore",
                compactionBufferPct = 90,
                twoPhaseRevert = false,
                voiceSafetyGate = false,
            ),
            trustedWorkspace = false,
        )
        assertEquals("Explore", ocClamped.defaultAgentMode)
        assertEquals(50, ocClamped.compactionBufferPct)
        assertTrue(ocClamped.twoPhaseRevert)
        assertTrue(ocClamped.voiceSafetyGate)
        assertThrows(IllegalStateException::class.java) {
            kiosk.spawnSubagent("research", "Researcher", "Check docs")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.messageSubagent("sa-1", "Status")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.killSubagent("sa-1")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.createSchedule("0 * * * *", "Audit")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.toggleSchedule("auto-1", false)
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.runScheduleNow("auto-1")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.deleteSchedule("auto-1")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.draftLearn("rule", "team-note", "Keep checks green.")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.applyLearn("rule", "team-note", "# note", "0".repeat(64))
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.browserOpen()
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.browserAct(handle = "@e1")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.browserAddToChat(handle = "@e1")
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.browserLogs()
        }
        assertThrows(IllegalStateException::class.java) {
            kiosk.updateChatSession("s1", title = "Denied")
        }

        val withTitle = dev.sharbh.app.net.ChatSessionRecord.fromJson(
            JSONObject("""{"session_id":"s1","title":"Fix Auth","agent_mode":"Plan","egress_tier":"AirgapLocal","archived":true}"""),
        )
        assertEquals("Fix Auth", withTitle.title)
        assertTrue(withTitle.archived)
        val withoutTitle = dev.sharbh.app.net.ChatSessionRecord.fromJson(
            JSONObject("""{"session_id":"s2","agent_mode":"Build","egress_tier":"AirgapLocal"}"""),
        )
        assertEquals("", withoutTitle.title)
        assertFalse(withoutTitle.archived)

        val customs = dev.sharbh.app.net.CustomizationList.fromJson(
            JSONObject("""{"rules":[{"name":"r1","path":".agents/rules/r1.md","scope":"project","trigger":"always_on","enabled":true}],"skills":[],"plugins":[],"hooks":[],"sidecars":[],"mcp_servers":[]}"""),
        )
        assertEquals(1, customs.rules.size)
        assertEquals("always_on", customs.rules[0].trigger)

        val draft = dev.sharbh.app.net.LearnDraft.fromJson(
            JSONObject("""{"kind":"rule","slug":"s1","target_rel_path":".agents/rules/s1.md","markdown":"# s1","content_sha256_hex":"abcd"}"""),
        )
        assertEquals("abcd", draft.contentSha256Hex)

        val snap = dev.sharbh.app.net.BrowserSnapshot.fromJson(
            JSONObject("""{"elements":[{"handle":"@e1","role":"button","accessible_name":"Submit"}]}"""),
        )
        assertEquals(1, snap.elements.size)
        assertEquals("@e1", snap.elements[0].handle)

        val usage = dev.sharbh.app.net.UsageSummary.fromJson(
            JSONObject("""{"active_model":"local-default","prompt_tokens":120,"completion_tokens":45,"active_sessions":2,"active_schedules":1,"circuit_breaker_state":"closed"}"""),
        )
        assertEquals(120L, usage.promptTokens)
        assertEquals("closed", usage.circuitBreakerState)

        val ideState = IdeStateSummary.fromJson(
            JSONObject("""{"trust_default":"Restricted","settings_schema_count":5,"keybinding_count":6,"keybinding_conflict_count":0,"active_locale":"en","locales":["en","de-DE"],"srx_tasks_toml":true,"vscode_settings":true,"vscode_keybindings":true,"vscode_tasks":false}"""),
        )
        assertEquals("Restricted", ideState.trustDefault)
        assertEquals(5, ideState.settingsSchemaCount)
        assertEquals(6, ideState.keybindingCount)
        assertEquals(0, ideState.keybindingConflictCount)
        assertEquals("en", ideState.activeLocale)
        assertEquals(listOf("en", "de-DE"), ideState.locales)
        assertTrue(ideState.srxTasksToml)
        assertTrue(ideState.vscodeSettings)
        assertTrue(ideState.vscodeKeybindings)
        assertEquals(false, ideState.vscodeTasks)

        val ideImport = IdeImportResult.fromJson(
            JSONObject("""{"applied":false,"auto_run_denied":true,"settings_imported":["editor.minimap.enabled"],"settings_skipped":["unknown.key"],"blocked_security_keys":["telemetry.enableTelemetry"],"keybindings_imported":2}"""),
        )
        assertEquals(false, ideImport.applied)
        assertTrue(ideImport.autoRunDenied)
        assertEquals(listOf("editor.minimap.enabled"), ideImport.settingsImported)
        assertEquals(listOf("unknown.key"), ideImport.settingsSkipped)
        assertEquals(listOf("telemetry.enableTelemetry"), ideImport.blockedSecurityKeys)
        assertEquals(2, ideImport.keybindingsImported)
        assertThrows(IllegalStateException::class.java) { kiosk.importVsCodeConfig() }
    }

    @Test
    fun zedDeltaDecodingKioskAndCloudRefusal() {
        val snap = dev.sharbh.app.net.DeltaSnapshotResponse.fromJson(
            JSONObject(
                """{"active_worktree_id":"vwt-main","ops":[{"op_id":1,"parent_op_ids":[],"thread_id":"thread-main","turn_id":1,"worktree_id":"vwt-main","author_kind":"agent","author_label":"local","acp_source":"srx","change_id_hex":"00","patch_hash_hex":"aa","prompt_digest_hex":"bb","file_path":"src/lib.rs","line_start":1,"line_end":5,"line_delta":2,"summary":"Guard","timestamp_ns":42}],"worktrees":[{"id":"vwt-main","name":"main","base_op_id":0,"head_op_id":1,"parent_worktree_id":null,"thread_id":"thread-main","active_files":["src/lib.rs"],"materialized_git_branch":null}],"comments":[{"id":7,"thread_id":"thread-main","file_path":"src/lib.rs","line_1based":3,"op_id":1,"author":"rev","body":"Clean","resolved":false}]}""",
            ),
        )
        assertEquals("vwt-main", snap.activeWorktreeId)
        assertEquals(1, snap.ops.size)
        assertEquals(1, snap.worktrees.size)
        assertEquals(7L, snap.comments.first().id)

        val kiosk = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) { kiosk.forkDeltaWorktree("blocked") }
        assertThrows(IllegalStateException::class.java) { kiosk.switchDeltaWorktree("vwt-main") }
        assertThrows(IllegalStateException::class.java) { kiosk.rewindDelta("vwt-main", 0L) }
        assertThrows(IllegalStateException::class.java) {
            kiosk.addDeltaComment("thread-main", "src/lib.rs", 1, 1L, "tv", "nope")
        }
        assertThrows(IllegalStateException::class.java) { kiosk.resolveDeltaComment(7L) }
        assertThrows(IllegalStateException::class.java) {
            kiosk.shareDeltaThread("thread-main", "https://relay.example.org")
        }

        val writable = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = false)
        for (
            bad in listOf(
                "https://delta.dev/r",
                "https://delta.dev../r",
                "https://api.zed.dev/r",
                "https://zed.dev../r",
                "https://zed.industries/r",
                "http://evil.example.org/r",
                "http://127.0.0.1/r",
                "http://[::1]:8080/r",
                "https://169.254.169.254/latest",
                "https://10.0.0.1/r",
                "https://user@relay.example.org/r",
                "https://user:pass@relay.example.org/r",
                "https://@relay.example.org/r",
                "https://relay.example.org/r?token=secret",
                "https://relay.example.org/r#frag",
                "https://relay.example.org\\evil",
            )
        ) {
            assertThrows(IllegalArgumentException::class.java) {
                writable.shareDeltaThread("thread-main", bad)
            }
        }
        assertEquals(
            "https://relay.example.org",
            GatewayClient.validateSelfHostedDeltaRelay("https://relay.example.org"),
        )
        val cursorsResp = dev.sharbh.app.net.CollabPeerCursorsResponse.fromJson(
            JSONObject(
                """{"cursors":[{"node_id":[1,2,3],"device_label":"laptop","doc_id":"src/lib.rs","line":12,"col":4,"updated_lamport":9}]}""",
            ),
        )
        assertEquals(1, cursorsResp.cursors.size)
        assertEquals("laptop", cursorsResp.cursors.first().deviceLabel)
        assertEquals("src/lib.rs", cursorsResp.cursors.first().docId)
        assertEquals(12, cursorsResp.cursors.first().line)
        assertEquals(4, cursorsResp.cursors.first().col)
        assertEquals(9L, cursorsResp.cursors.first().updatedLamport)
    }

    @Test
    fun sovereignIdentityWireDecodingEncodingAndTvKioskGuard() {
        val status = dev.sharbh.app.net.IdentityStatusResponse.fromJson(
            JSONObject(
                """{"active":true,"srx_id":"srx-id-01","egress_tier":0,"device_count":2,"revoked_count":1,"vault_epochs":[{"vault_id":0,"current_epoch":3,"envelope_ver":1},{"vault_id":1,"current_epoch":5,"envelope_ver":1}]}""",
            ),
        )
        assertTrue(status.active)
        assertEquals("srx-id-01", status.srxId)
        assertEquals(dev.sharbh.app.net.IdentityEgressTier.AIRGAP_LOCAL, status.egressTier)
        assertEquals("AirgapLocal", status.egressDisplayName)
        assertEquals(2, status.vaultEpochs.size)
        assertEquals(dev.sharbh.app.net.IdentityVaultId.APPEARANCE_WALLBOARD, status.vaultEpochs[0].vaultId)
        assertEquals("AppearanceWallboard", status.vaultEpochs[0].vaultDisplayName)
        assertEquals(dev.sharbh.app.net.IdentityVaultId.WORKSPACE, status.vaultEpochs[1].vaultId)
        assertEquals("Workspace", status.vaultEpochs[1].vaultDisplayName)

        val devices = dev.sharbh.app.net.IdentityDeviceListResponse.fromJson(
            JSONObject(
                """{"srx_id":"srx-id-01","devices":[{"node_id_hex":"aa","device_label":"Mac Studio","surface_kind":3,"vault_mask":3,"role":1,"revoked":false},{"node_id_hex":"bb","device_label":"Living Room TV","surface_kind":7,"vault_mask":1,"role":2,"revoked":false}]}""",
            ),
        )
        assertEquals(2, devices.devices.size)
        assertEquals(dev.sharbh.app.net.IdentitySurfaceKind.DESKTOP_GUI, devices.devices[0].surfaceKind)
        assertEquals("DesktopGui", devices.devices[0].surfaceDisplayName)
        assertEquals(dev.sharbh.app.net.IdentitySignerRole.DEVICE_ADMIN, devices.devices[0].role)
        assertEquals("DeviceAdmin", devices.devices[0].roleDisplayName)
        assertEquals(dev.sharbh.app.net.IdentitySurfaceKind.TV_KIOSK, devices.devices[1].surfaceKind)
        assertEquals("TvKiosk", devices.devices[1].surfaceDisplayName)
        assertEquals(dev.sharbh.app.net.IdentitySignerRole.OPERATIONAL, devices.devices[1].role)
        assertEquals("Operational", devices.devices[1].roleDisplayName)

        val syncResp = dev.sharbh.app.net.IdentityVaultSyncResponse.fromJson(
            JSONObject("""{"ok":false,"synced_vaults":[],"failure_code":5}"""),
        )
        assertFalse(syncResp.ok)
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.AIRGAP_BLOCKED, syncResp.failureCode)
        assertEquals("ID_AIRGAP_BLOCKED", syncResp.failureCodeDisplayName)

        val addBody = GatewayClient.buildAddIdentityDeviceBody(
            nodeIdHex = "aa",
            deviceLabel = "Pixel",
            surfaceKind = dev.sharbh.app.net.IdentitySurfaceKind.MOBILE,
            vaultMask = 3,
        )
        assertTrue(addBody.get("surface_kind") is Int)
        assertEquals(5, addBody.getInt("surface_kind"))
        assertEquals(3, addBody.getInt("vault_mask"))

        val syncBody = GatewayClient.buildSyncIdentityVaultsBody(
            vaultId = dev.sharbh.app.net.IdentityVaultId.WORKSPACE,
            actorSurface = dev.sharbh.app.net.IdentitySurfaceKind.MOBILE,
            writeIntent = true,
        )
        assertTrue(syncBody.get("vault_id") is Int)
        assertEquals(1, syncBody.getInt("vault_id"))
        assertTrue(syncBody.get("actor_surface") is Int)
        assertEquals(5, syncBody.getInt("actor_surface"))
        assertTrue(syncBody.getBoolean("write_intent"))

        val kiosk = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) { kiosk.initIdentity("TV") }
        assertThrows(IllegalStateException::class.java) { kiosk.unlinkIdentity() }
        assertThrows(IllegalStateException::class.java) { kiosk.addIdentityDevice("aa", "TV") }
        assertThrows(IllegalStateException::class.java) { kiosk.revokeIdentityDevice("aa") }
        assertThrows(IllegalStateException::class.java) { kiosk.linkTvDevice("123456", "TV") }
        assertThrows(IllegalStateException::class.java) { kiosk.syncIdentityVaults() }
        assertThrows(IllegalStateException::class.java) { kiosk.rotateIdentityRecovery("aa", 2) }
        assertThrows(IllegalStateException::class.java) { kiosk.purgeIdentityVaultChunk(1L, "bb") }
        assertThrows(IllegalStateException::class.java) { kiosk.applyIdentityPolicyVault(1L, "cc") }

        // ADR-0027 v0.3.0 Vault 2..=4 and FailureCode 6..=9 wire decoding and response DTOs.
        assertEquals(dev.sharbh.app.net.IdentityVaultId.SECURITY_POLICY, dev.sharbh.app.net.IdentityVaultId.fromJsonValue(2))
        assertEquals(dev.sharbh.app.net.IdentityVaultId.SECRETS, dev.sharbh.app.net.IdentityVaultId.fromJsonValue(3))
        assertEquals(dev.sharbh.app.net.IdentityVaultId.HISTORY_MEMORY, dev.sharbh.app.net.IdentityVaultId.fromJsonValue(4))
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.APPROVAL_RECEIPT_REQUIRED, dev.sharbh.app.net.IdentityFailureCode.fromJsonValueOrNull(6))
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.ATTESTATION_REQUIRED, dev.sharbh.app.net.IdentityFailureCode.fromJsonValueOrNull(7))
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.SECRET_LEAK_BLOCKED, dev.sharbh.app.net.IdentityFailureCode.fromJsonValueOrNull(8))
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.PURGED_CHUNK_REJECTED, dev.sharbh.app.net.IdentityFailureCode.fromJsonValueOrNull(9))

        val rotResp = dev.sharbh.app.net.IdentityRecoveryRotateResponse.fromJson(
            JSONObject("""{"entry_hash_hex":"aa","new_pk_rec_x25519_hex":"bb","min_envelope_ver":2,"rotation_checklist":["Rotate openai"]}"""),
        )
        assertEquals(2, rotResp.minEnvelopeVer)
        assertEquals(listOf("Rotate openai"), rotResp.rotationChecklist)

        val purgeResp = dev.sharbh.app.net.IdentityVaultPurgeChunkResponse.fromJson(
            JSONObject("""{"purged":true,"chunk_hash_hex":"cc","vault_epoch":1,"purged_ns":42}"""),
        )
        assertTrue(purgeResp.purged)
        assertEquals(42L, purgeResp.purgedNs)

        val policyResp = dev.sharbh.app.net.IdentityPolicyApplyResponse.fromJson(
            JSONObject("""{"applied":false,"vault_epoch":1,"failure_code":6}"""),
        )
        assertFalse(policyResp.applied)
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.APPROVAL_RECEIPT_REQUIRED, policyResp.failureCode)
        assertEquals("ID_APPROVAL_RECEIPT_REQUIRED", policyResp.failureCodeDisplayName)

        val rotBody = GatewayClient.buildRotateIdentityRecoveryBody("bb", 2, listOf("openai"))
        assertEquals(2, rotBody.getInt("min_envelope_ver"))
        val purgeBody = GatewayClient.buildPurgeIdentityVaultChunkBody(1L, "cc")
        assertEquals(1L, purgeBody.getLong("vault_epoch"))
        val policyBody = GatewayClient.buildApplyIdentityPolicyVaultBody(1L, "dd", null)
        assertEquals("dd", policyBody.getString("policy_digest_hex"))

        // ADR-0031 v0.4.0 failure codes 10..=12, federation kind, DTOs, and TvKiosk guards.
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.ENVELOPE_DOWNGRADE_REJECTED, dev.sharbh.app.net.IdentityFailureCode.fromJsonValueOrNull(10))
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.FEDERATION_TOKEN_INVALID, dev.sharbh.app.net.IdentityFailureCode.fromJsonValueOrNull(11))
        assertEquals(dev.sharbh.app.net.IdentityFailureCode.PROFILE_ISOLATION_VIOLATION, dev.sharbh.app.net.IdentityFailureCode.fromJsonValueOrNull(12))
        assertEquals(dev.sharbh.app.net.IdentityFederationKind.DID_WEB, dev.sharbh.app.net.IdentityFederationKind.fromJsonValue(2))

        val fedList = dev.sharbh.app.net.IdentityFederationListResponse.fromJson(
            JSONObject("""{"bindings":[{"attestation_id_hex":"aa","kind":1,"issuer":"https://idp.example.com","subject":"alice","audience":"sharbh-cli","jwks_kid":"k1","did_web":null,"issued_ns":10,"expires_ns":20,"revoked":false}]}"""),
        )
        assertEquals(1, fedList.bindings.size)
        assertEquals(dev.sharbh.app.net.IdentityFederationKind.OIDC_JWKS, fedList.bindings[0].kind)

        val profList = dev.sharbh.app.net.IdentityProfileListResponse.fromJson(
            JSONObject("""{"profiles":[{"slug":"default","active":true,"is_default":true}]}"""),
        )
        assertEquals("default", profList.profiles[0].slug)
        assertThrows(IllegalStateException::class.java) {
            kiosk.bindIdentityFederation("a.b.c", "{}", "https://idp.example.com", "sharbh-cli")
        }
        assertThrows(IllegalStateException::class.java) { kiosk.revokeIdentityFederation("aa") }
        assertThrows(IllegalStateException::class.java) { kiosk.identityDevices() }
        assertThrows(IllegalStateException::class.java) { kiosk.exportIdentityRecovery() }
        assertThrows(IllegalStateException::class.java) { kiosk.listIdentityFederation() }
        assertThrows(IllegalStateException::class.java) { kiosk.listIdentityProfiles() }
    }

    @Test
    fun appearanceDensityFiltersAndRgbaUnpack() {
        assertEquals(dev.sharbh.app.ffi.SrxUiDensity.COMPACT, dev.sharbh.app.ffi.SrxUiDensity.fromWire(0))
        assertEquals(dev.sharbh.app.ffi.SrxUiDensity.NORMAL, dev.sharbh.app.ffi.SrxUiDensity.fromWire(1))
        assertEquals(dev.sharbh.app.ffi.SrxUiDensity.COMFORTABLE, dev.sharbh.app.ffi.SrxUiDensity.fromWire(2))
        assertEquals(dev.sharbh.app.ffi.SrxUiDensity.NORMAL, dev.sharbh.app.ffi.SrxUiDensity.fromWire(99))

        val entry = dev.sharbh.app.ffi.MobileThemeEntry(
            slug = "hc-dark",
            displayName = "High Contrast Dark",
            family = "accessibility",
            group = "trinity",
            isDark = true,
            isHighContrast = true,
            swatchBgRgba = 0x000000FFu,
            swatchAccentRgba = 0xFF9248FFu,
            swatchFgRgba = 0xFFFFFFFFu,
        )
        assertTrue(
            entry.matches(
                query = "contrast",
                groupFilter = dev.sharbh.app.ffi.SrxThemeGroupFilter.TRINITY,
                polarityFilter = dev.sharbh.app.ffi.SrxThemePolarityFilter.HC,
            ),
        )
        assertFalse(
            entry.matches(
                query = "",
                groupFilter = dev.sharbh.app.ffi.SrxThemeGroupFilter.COMMUNITY,
                polarityFilter = dev.sharbh.app.ffi.SrxThemePolarityFilter.ALL,
            ),
        )
        assertFalse(
            entry.matches(
                query = "",
                groupFilter = dev.sharbh.app.ffi.SrxThemeGroupFilter.ALL,
                polarityFilter = dev.sharbh.app.ffi.SrxThemePolarityFilter.LIGHT,
            ),
        )
    }

    @Test
    fun quickCommandPaletteFilterAndApplyPatchKioskGuard() {
        assertEquals(7, dev.sharbh.app.net.QuickCommandPalette.filter("").size)
        assertEquals(listOf("roam"), dev.sharbh.app.net.QuickCommandPalette.filter("roam").map { it.id })
        assertEquals(listOf("quota"), dev.sharbh.app.net.QuickCommandPalette.filter("quota").map { it.id })
        assertEquals(listOf("diff"), dev.sharbh.app.net.QuickCommandPalette.filter("diff").map { it.id })

        val resp = dev.sharbh.app.net.ApplyPatchResp.fromJson(
            JSONObject("""{"ok":true,"applied":true,"worktree_id":"wt-1"}"""),
        )
        assertEquals(true, resp.ok)
        assertEquals(true, resp.applied)
        assertEquals("wt-1", resp.worktreeId)

        val kiosk = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) {
            kiosk.applyWorktreePatch("wt-1", "--- a/x\n+++ b/x\n", checkOnly = false)
        }
    }

    @Test
    fun terminalExtraKeysAndHostConnectionLabel() {
        val keys = dev.sharbh.app.net.TerminalExtraKeys.all
        assertEquals(8, keys.size)
        assertEquals("Esc", keys.first().label)
        assertEquals("\u001B", keys.first().sequence)
        assertEquals("→", keys.last().label)
        assertEquals("\u001B[C", keys.last().sequence)

        val connected = dev.sharbh.app.net.TerminalExtraKeys.hostConnectionLabel(
            baseUrl = "https://relay.example.com:8443",
            connected = true,
            rttMs = 18,
        )
        assertEquals("Connected · 18ms · Proxied via relay.example.com", connected)

        val offline = dev.sharbh.app.net.TerminalExtraKeys.hostConnectionLabel(
            baseUrl = "https://relay.example.com:8443",
            connected = false,
        )
        assertEquals("Host offline — Retry · relay.example.com", offline)
    }

    @Test
    fun quotaPoolWireDecodingAndTvKioskGuard() {
        val q = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            JSONObject(
                """{"quota_revision":4,"active_provider":"openai","active_account_fp":"a1b2c3d4e5f6","quarantined_accounts":0,"draining_accounts":1,"windows":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":true,"limit_requests":100,"remaining_requests":25,"limit_tokens":1000,"remaining_tokens":250,"reset_at_ns":null,"staleness_ms":10,"updated_ns":100}]}""",
            ),
        )
        assertEquals(4L, q.quotaRevision)
        assertEquals("official_header", q.windows.first().source)

        val nowNs = 1_000_000_000L
        assertEquals(null, dev.sharbh.app.net.QuotaFormatting.formatDurationRemaining(nowNs, nowNs))
        assertEquals(
            "14m 0s",
            dev.sharbh.app.net.QuotaFormatting.formatDurationRemaining(nowNs + 840_000_000_000L, nowNs),
        )
        val pool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            JSONObject(
                """{"quota_revision":4,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":true,"reason_code":"429_rate_limit","consecutive_faults":2,"weight":100,"token_epoch":1,"cooldown_until_ns":841000000000,"updated_ns":1000000000}]}""",
            ),
        )
        val fault = dev.sharbh.app.net.QuotaFormatting.accountFaultSummary(pool.accounts.first(), nowNs)
        assertTrue(fault.contains("faults 2/3"))
        assertTrue(fault.contains("429_rate_limit"))
        assertTrue(fault.contains("cooldown 14m 0s"))
        val exhausted = dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(pool, q, nowNs)
        assertTrue(exhausted?.contains("All 1 accounts unavailable") == true)
        assertTrue(exhausted?.contains("1 cooldown") == true)

        val expiredCdPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            JSONObject(
                """{"quota_revision":4,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":false,"reason_code":"429_rate_limit","consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":1000000000,"updated_ns":1000000000}]}""",
            ),
        )
        assertEquals("healthy", dev.sharbh.app.net.QuotaFormatting.effectiveAccountStatus(expiredCdPool.accounts.first(), nowNs))
        assertEquals(null, dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(expiredCdPool, q, nowNs))

        val healthyPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            JSONObject(
                """{"quota_revision":5,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"healthy","draining":false,"reason_code":null,"consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}""",
            ),
        )
        assertEquals(null, dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(healthyPool, q, nowNs))

        val mixedSummary = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            JSONObject(
                """{"quota_revision":6,"active_provider":"openai","active_account_fp":"a1b2c3d4e5f6","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":0,"limit_tokens":1000,"remaining_tokens":0,"reset_at_ns":3601000000000,"staleness_ms":10,"updated_ns":1000000000},{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_7d","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":50,"limit_tokens":1000,"remaining_tokens":500,"reset_at_ns":null,"staleness_ms":10,"updated_ns":1000000000}]}""",
            ),
        )
        val mixedExhausted = dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(healthyPool, mixedSummary, nowNs)
        assertTrue(mixedExhausted?.contains("All 1 accounts unavailable") == true)
        assertTrue(mixedExhausted?.contains("earliest reset in") == true)

        val reauthPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            JSONObject(
                """{"quota_revision":7,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"auth_expired","draining":false,"reason_code":"401_expired","consecutive_faults":1,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}""",
            ),
        )
        val reauthExhausted = dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(reauthPool, null, nowNs)
        assertTrue(reauthExhausted?.contains("1 re-auth") == true)

        val expiredSummary = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            JSONObject(
                """{"quota_revision":7,"active_provider":"openai","active_account_fp":"a1b2c3d4e5f6","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":0,"limit_tokens":1000,"remaining_tokens":0,"reset_at_ns":1000000000,"staleness_ms":10,"updated_ns":1000000000}]}""",
            ),
        )
        assertEquals(null, dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(healthyPool, expiredSummary, nowNs))

        val quarantinedPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            JSONObject(
                """{"quota_revision":7,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"quarantined","draining":false,"reason_code":"policy","consecutive_faults":3,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}""",
            ),
        )
        val quarantinedExhausted = dev.sharbh.app.net.QuotaFormatting.poolExhaustionSummary(quarantinedPool, mixedSummary, nowNs)
        assertTrue(quarantinedExhausted?.contains("1 quarantined") == true)
        assertTrue(quarantinedExhausted?.contains("earliest reset") == false)

        val rotPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            JSONObject(
                """{"quota_revision":8,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"auth_expired","draining":false,"reason_code":null,"consecutive_faults":1,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000},{"account_fp":"bbbbbbbbbbbb","provider":"openai","handle_label":"backup","auth_kind":"oauth","trust_ring":"org_zdr","status":"healthy","draining":false,"reason_code":null,"consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}""",
            ),
        )
        val rotSummary = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            JSONObject(
                """{"quota_revision":8,"active_provider":"openai","active_account_fp":"bbbbbbbbbbbb","quarantined_accounts":0,"draining_accounts":0,"windows":[]}""",
            ),
        )
        val (seedNotice, seedRef) = dev.sharbh.app.net.QuotaFormatting.detectRotation(null, q, rotPool)
        assertEquals(null, seedNotice)
        val (rotNotice, rotRef) = dev.sharbh.app.net.QuotaFormatting.detectRotation(seedRef, rotSummary, rotPool)
        assertEquals("a1b2c3d4e5f6", rotNotice?.fromAccountFp)
        assertEquals("bbbbbbbbbbbb", rotNotice?.toAccountFp)
        assertEquals("401 re-auth required", rotNotice?.trigger)

        val crossSummary = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            JSONObject(
                """{"quota_revision":9,"active_provider":"anthropic","active_account_fp":"cccccccccccc","quarantined_accounts":0,"draining_accounts":0,"windows":[]}""",
            ),
        )
        val (crossNotice, _) = dev.sharbh.app.net.QuotaFormatting.detectRotation(rotRef, crossSummary, rotPool)
        assertEquals("openai", crossNotice?.provider)
        assertEquals("anthropic", crossNotice?.toProvider)
        assertEquals("cccccccccccc", crossNotice?.toAccountFp)

        val kiosk = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) {
            kiosk.runPoolAction("drain", "openai", "a1b2c3d4e5f6")
        }
    }

    @Test
    fun tvWallboardQuotaLineRespectsToggleAndExhaustion() {
        val nowNs = 1_000_000_000L
        val summary = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            JSONObject(
                """{"quota_revision":4,"active_provider":"openai","active_account_fp":"fp1","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"fp1","provider":"openai","handle_label":"work","window_kind":"burst","billing_class":"quota_pack","trust_ring":"org_zdr","source":"local_ledger","draining":false,"limit_requests":null,"remaining_requests":null,"limit_tokens":null,"remaining_tokens":null,"reset_at_ns":null,"staleness_ms":0,"updated_ns":9999999999},{"account_fp":"fp1","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":40,"remaining_requests":30,"limit_tokens":null,"remaining_tokens":null,"reset_at_ns":null,"staleness_ms":10,"updated_ns":1000000000}]}""",
            ),
        )

        val offline = dev.sharbh.app.net.QuotaFormatting.tvWallboardQuotaLine(
            summary = summary,
            pool = null,
            connected = false,
            showTelemetry = true,
            nowNs = nowNs,
        )
        assertEquals(null, offline.alertBadge)
        assertEquals(null, offline.line)

        val healthy = dev.sharbh.app.net.QuotaFormatting.tvWallboardQuotaLine(
            summary = summary,
            pool = null,
            connected = true,
            showTelemetry = true,
            nowNs = nowNs,
        )
        assertEquals(null, healthy.alertBadge)
        assertEquals("Quota: openai/work 75% left", healthy.line)

        val exhaustedPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            JSONObject(
                """{"quota_revision":4,"accounts":[{"account_fp":"fp1","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":false,"reason_code":"429_rate_limit","consecutive_faults":2,"weight":100,"token_epoch":1,"cooldown_until_ns":601000000000,"updated_ns":1000000000}]}""",
            ),
        )
        val exhausted = dev.sharbh.app.net.QuotaFormatting.tvWallboardQuotaLine(
            summary = summary,
            pool = exhaustedPool,
            connected = true,
            showTelemetry = true,
            nowNs = nowNs,
        )
        assertTrue(exhaustedPool.sessionOverrides.isEmpty())
        val overridesPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            org.json.JSONObject(
                """{"quota_revision":6,"accounts":[],"session_overrides":[{"session_id":"sess-a","provider":"openai","account_fp":"fp1","scope":"pin_thread"},{"session_id":"sess-b","provider":"anthropic","account_fp":"fp2","scope":"next_turn"}]}""",
            ),
        )
        assertEquals(2, overridesPool.sessionOverrides.size)
        assertEquals("pin_thread", overridesPool.sessionOverrides[0].scope)
        assertEquals("next_turn", overridesPool.sessionOverrides[1].scope)
        assertEquals("QUOTA ALERT", exhausted.alertBadge)
        assertTrue(exhausted.line?.contains("Quota Exhausted: All 1 accounts unavailable") == true)

        val hidden = dev.sharbh.app.net.QuotaFormatting.tvWallboardQuotaLine(
            summary = summary,
            pool = exhaustedPool,
            connected = true,
            showTelemetry = false,
            nowNs = nowNs,
        )
        assertEquals(null, hidden.alertBadge)
        assertEquals(null, hidden.line)

        val expiredSummary = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            org.json.JSONObject(
                """{"quota_revision":4,"active_provider":"openai","active_account_fp":"fp1","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"fp1","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":0,"limit_tokens":null,"remaining_tokens":null,"reset_at_ns":100,"staleness_ms":0,"updated_ns":100}]}""",
            ),
        )
        assertTrue(dev.sharbh.app.net.QuotaFormatting.isWindowExpired(expiredSummary.windows[0], nowNs))
        val elapsedCdPool = dev.sharbh.app.net.PoolStatusDto.fromJson(
            org.json.JSONObject(
                """{"quota_revision":5,"accounts":[{"account_fp":"fp1","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":false,"reason_code":null,"consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":500,"updated_ns":100}]}""",
            ),
        )
        val rotSummary = dev.sharbh.app.net.QuotaSummaryDto.fromJson(
            org.json.JSONObject(
                """{"quota_revision":5,"active_provider":"openai","active_account_fp":"fp2","quarantined_accounts":0,"draining_accounts":0,"windows":[]}""",
            ),
        )
        val (elapsedNotice, _) = dev.sharbh.app.net.QuotaFormatting.detectRotation(
            previous = dev.sharbh.app.net.QuotaFormatting.QuotaActiveRef("openai", "fp1", "work"),
            summary = rotSummary,
            pool = elapsedCdPool,
            nowNs = 1_000L,
        )
        assertEquals("pool rotation", elapsedNotice?.trigger)
        val (activeCdNotice, _) = dev.sharbh.app.net.QuotaFormatting.detectRotation(
            previous = dev.sharbh.app.net.QuotaFormatting.QuotaActiveRef("openai", "fp1", "work"),
            summary = rotSummary,
            pool = elapsedCdPool,
            nowNs = 400L,
        )
        assertEquals("rate-limit cooldown", activeCdNotice?.trigger)
        val resetLine = dev.sharbh.app.net.QuotaFormatting.tvWallboardQuotaLine(
            summary = expiredSummary,
            pool = null,
            connected = true,
            showTelemetry = true,
            nowNs = nowNs,
        )
        assertEquals(null, resetLine.alertBadge)
        assertEquals("Quota: openai/work reset", resetLine.line)
    }

    @Test
    fun tailPostcardSseChunkAndTerminalGridPatchWireCodec() {
        val chunk = "id: 7\nevent: approval\ndata: {}\n\n".toByteArray(Charsets.UTF_8)
        val encodedReq = dev.sharbh.app.ffi.SrxTailPostcardCodec.encodeIngestSseChunk(chunk)
        assertEquals(25, encodedReq[0].toInt() and 0xFF)
        assertEquals(chunk.size, encodedReq[1].toInt() and 0xFF)

        val sid = ByteArray(16) { 9 }
        val encodedTerm = dev.sharbh.app.ffi.SrxTailPostcardCodec.encodeApplyTerminalGridPatch(
            sessionId = sid,
            rows = listOf(dev.sharbh.app.ffi.TerminalGridRow(row = 2, text = "ok")),
        )
        assertEquals(26, encodedTerm[0].toInt() and 0xFF)
        // [u8; 16] has no length prefix in postcard.
        assertEquals(9, encodedTerm[1].toInt() and 0xFF)
        assertEquals(9, encodedTerm[16].toInt() and 0xFF)
        assertEquals(1, encodedTerm[17].toInt() and 0xFF)

        val respBytes = byteArrayOf(21, 7, 1)
        val resp = dev.sharbh.app.ffi.SrxTailPostcardCodec.decodeSseChunkApplied(respBytes)
        assertEquals(7L, resp.lastSeq)
        assertTrue(resp.resyncRequired)

        val approvalBytes = byteArrayOf(1) + ByteArray(16) { 0x11 }
        val evApproval = dev.sharbh.app.ffi.SrxTailPostcardCodec.decodeMobileEvent(approvalBytes)
        assertTrue(evApproval is dev.sharbh.app.ffi.MobileEvent.ApprovalReady)

        val deltaBytes = byteArrayOf(6) + sid + byteArrayOf(42, 2, '{'.code.toByte(), '}'.code.toByte())
        val evDelta = dev.sharbh.app.ffi.SrxTailPostcardCodec.decodeMobileEvent(deltaBytes)
            as dev.sharbh.app.ffi.MobileEvent.SessionDeltaBatch
        assertEquals(42L, evDelta.seq)
        assertEquals("{}", String(evDelta.opsJson, Charsets.UTF_8))

        val termBytes = byteArrayOf(7) + sid + byteArrayOf(1, 0, 2, 'h'.code.toByte(), 'i'.code.toByte())
        val evTerm = dev.sharbh.app.ffi.SrxTailPostcardCodec.decodeMobileEvent(termBytes)
            as dev.sharbh.app.ffi.MobileEvent.TerminalGridPatch
        assertEquals(1, evTerm.rows.size)
        assertEquals("hi", evTerm.rows[0].text)
    }

    @Test
    fun sseV2AndTerminalWsUseBearerAuthWithoutQueryToken() {
        val client = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "secret-tok")
        val sseReq = client.openSseCall(lastEventId = "42", protocolV2 = true).request()
        assertEquals("Bearer secret-tok", sseReq.header("Authorization"))
        assertEquals("42", sseReq.header("Last-Event-ID"))
        assertEquals("text/event-stream", sseReq.header("Accept"))
        assertEquals("v2", sseReq.url.queryParameter("protocol"))
        assertNull(sseReq.url.queryParameter("token"))

        val wsReq = client.buildTerminalWsRequest("sess-1")
        assertEquals("Bearer secret-tok", wsReq.header("Authorization"))
        assertEquals("sess-1", wsReq.url.queryParameter("id"))
        assertNull(wsReq.url.queryParameter("token"))
    }

    @Test
    fun mediaTempFileManagerWipesFilesOnSuspendAndRevoke() {
        val tmpRoot = java.nio.file.Files.createTempDirectory("srx-media-kt-").toFile()
        try {
            val mgr = dev.sharbh.app.net.MediaTempFileManager(tmpRoot)
            val f = mgr.writeTempFile("shots/demo.png", byteArrayOf(1, 2, 3, 4))
            assertTrue(f.exists())
            mgr.wipeAll()
            assertFalse(f.exists())
        } finally {
            tmpRoot.deleteRecursively()
        }
    }

    @Test
    fun pendingApprovalRecordBindingDecodeAndNonReversibleSummary() {
        val boundJson = JSONObject(
            """{"id":"ap-1","title":"Force push","scope":"git:force_push","status":"pending","session_id":"sess-1","thread_id":"thr-9","action_digest":"0123456789abcdef","action_risk":"Non-Reversible"}"""
        )
        val bound = PendingApprovalRecord.fromJson(boundJson)
        assertTrue(bound.isNonReversible)
        assertEquals(
            "id=ap-1 · thread=thr-9 · digest=0123456789abcdef · risk=Non-Reversible",
            bound.bindingSummary,
        )

        val legacyJson = JSONObject(
            """{"id":"ap-2","title":"Read status","scope":"fs:read","status":"pending","session_id":"sess-2"}"""
        )
        val legacy = PendingApprovalRecord.fromJson(legacyJson)
        assertNull(legacy.threadId)
        assertNull(legacy.actionDigest)
        assertNull(legacy.actionRisk)
        assertFalse(legacy.isNonReversible)
        assertEquals(
            "id=ap-2 · thread=sess-2 · digest=none · risk=unspecified",
            legacy.bindingSummary,
        )
    }

    @Test
    fun roamPlaceInviteAndInboxDecodeCleanly() {
        val place = RoamPlaceDto.fromJson(
            JSONObject("""{"place_id":"global","title":"Global","private_flag":false,"inherit_things":true,"pinned":true,"archived":false}""")
        )
        assertEquals("global", place.placeId)
        assertTrue(place.inheritThings)
        val inv = RoamInviteDto.fromJson(
            JSONObject("""{"invite_id":"inv-1","slug":"r-abc","scope_place_id":"global","max_uses":2,"used_count":0}""")
        )
        assertEquals("r-abc", inv.slug)
        val inbox = RoamInboxItemDto.fromJson(
            JSONObject("""{"request_id":"req-1","place_id":"global","session_id":"s-1","title":"Approve","detail_json":"{}","status":"pending","created_ns":1}""")
        )
        assertEquals("pending", inbox.status)
        assertNull(inbox.resolvedNs)
    }

    @Test
    fun orcaDispatchRecordDecodingAndKioskGuards() {
        val active = DispatchRecord.fromJson(
            JSONObject(
                """{"dispatch_id":"disp-1","run_id":"run-1","task_id":"task-1","worktree_id":"wt-1","session_id":"sess-1","agent":"claude","depth":1,"status":"dispatched","summary":"running","created_ns":100,"settled_ns":null}""",
            ),
        )
        assertEquals("disp-1", active.dispatchId)
        assertEquals("run-1", active.runId)
        assertEquals("task-1", active.taskId)
        assertEquals("wt-1", active.worktreeId)
        assertEquals("sess-1", active.sessionId)
        assertEquals("claude", active.agent)
        assertEquals(1, active.depth)
        assertEquals("dispatched", active.status)
        assertEquals("running", active.summary)
        assertEquals(100L, active.createdNs)
        assertNull(active.settledNs)

        val settled = DispatchRecord.fromJson(
            JSONObject(
                """{"dispatch_id":"disp-2","run_id":"run-1","task_id":"task-2","agent":"codex","status":"settled","created_ns":200,"settled_ns":300}""",
            ),
        )
        assertNull(settled.worktreeId)
        assertNull(settled.sessionId)
        assertNull(settled.summary)
        assertEquals(300L, settled.settledNs)

        val kiosk = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) { kiosk.createRun("r1") }
        assertThrows(IllegalStateException::class.java) { kiosk.updateRun("r1", "stopped") }
        assertThrows(IllegalStateException::class.java) { kiosk.createTask("r1", "t1") }
        assertThrows(IllegalStateException::class.java) { kiosk.updateTask("t1", "blocked") }
        assertThrows(IllegalStateException::class.java) { kiosk.startWorker("r1", "t1", "claude") }
        assertThrows(IllegalStateException::class.java) { kiosk.finishWorker("t1", "d1", "completed", "ok") }
        assertThrows(IllegalStateException::class.java) { kiosk.sendInbox("r1", "android", "@all", "hi") }
        assertThrows(IllegalStateException::class.java) { kiosk.createGate("r1", "ship?", listOf("approve")) }
    }

    @Test
    fun hostDiscoveryDtosPostcardTagsAndKioskGuards() {
        val status = dev.sharbh.app.net.HostDiscoveryStatusDto.fromJson(
            JSONObject(
                """
                {
                  "discovery_epoch": 7,
                  "probe_stage": "FullReady",
                  "debounced": false,
                  "retry_after_ms": 0,
                  "defaults": {
                    "path_entries": ["/usr/bin", "/opt/homebrew/bin"],
                    "git_user_name": "Alice",
                    "git_user_email": "alice@example.com",
                    "ssh_pub_keys": ["id_ed25519.pub"],
                    "proxy_hints": [
                      {
                        "env_key": "HTTPS_PROXY",
                        "redacted_url": "http://proxy.internal:8080",
                        "credentials_stripped": true,
                        "verdict": "Allowed"
                      }
                    ]
                  },
                  "accounts": [
                    {
                      "account_fp": "fp-claude",
                      "provider": "anthropic",
                      "handle_label": "work",
                      "default_billing_class": "api",
                      "trust_ring_hint": "personal",
                      "observed": "ActiveLocal",
                      "verdict": "Allowed",
                      "source_kind": "env",
                      "usage_source": "none"
                    }
                  ]
                }
                """.trimIndent(),
            ),
        )
        assertEquals(7L, status.discoveryEpoch)
        assertEquals(2, status.defaults.pathEntries.size)
        assertTrue(status.defaults.proxyHints[0].credentialsStripped)
        assertEquals("anthropic", status.accounts[0].provider)

        val explain = dev.sharbh.app.net.ConfigExplainRespDto.fromJson(
            JSONObject("""{"entries":[{"key":"path","value_redacted":"/usr/bin","source":1}]}"""),
        )
        assertEquals("host-detected", explain.entries[0].sourceLabel())

        val snap = dev.sharbh.app.ffi.MobileHostDiscoverySnapshot(
            discoveryEpoch = 7L,
            probeStage = "FullReady",
            pathEntryCount = 2,
            sshKeyCount = 1,
            proxyHintCount = 1,
            gitIdentityPresent = true,
            accounts = listOf(
                dev.sharbh.app.ffi.MobileHostDiscoveryAccount(
                    accountFp = "fp-claude",
                    provider = "anthropic",
                    handleLabel = "work",
                    observed = "ActiveLocal",
                    verdict = "Allowed",
                    usageSource = "none",
                ),
            ),
        )
        val syncBytes = dev.sharbh.app.ffi.SrxTailPostcardCodec.encodeSyncHostDiscovery(snap)
        assertEquals(39.toByte(), syncBytes[0])
        val getBytes = dev.sharbh.app.ffi.SrxTailPostcardCodec.encodeGetHostDiscovery()
        assertEquals(listOf(40.toByte()), getBytes.toList())

        val updatedPayload = byteArrayOf(29, 7, 1)
        val updated = dev.sharbh.app.ffi.SrxTailPostcardCodec.decodeHostDiscoveryUpdated(updatedPayload)
        assertEquals(7L, updated.discoveryEpoch)
        assertEquals(1L, updated.accountCount)

        val statePayload = byteArrayOf(30) + syncBytes.copyOfRange(1, syncBytes.size)
        assertEquals(snap, dev.sharbh.app.ffi.SrxTailPostcardCodec.decodeHostDiscoveryState(statePayload))

        val ev = dev.sharbh.app.ffi.SrxTailPostcardCodec.decodeMobileEvent(byteArrayOf(14, 7, 1))
        assertEquals(
            dev.sharbh.app.ffi.MobileEvent.HostDiscoveryEpochChanged(discoveryEpoch = 7L, accountCount = 1),
            ev,
        )

        val kiosk = GatewayClient(baseUrl = "http://127.0.0.1:7840", token = "tok", tvKiosk = true)
        assertThrows(IllegalStateException::class.java) { kiosk.fetchHostDiscoveryStatus() }
        assertThrows(IllegalStateException::class.java) { kiosk.rescanHostDiscovery() }
        assertThrows(IllegalStateException::class.java) { kiosk.explainConfig(listOf("path")) }
        assertThrows(IllegalStateException::class.java) { kiosk.fetchHostUsageRollup() }
        assertThrows(IllegalStateException::class.java) { kiosk.rescanHostUsageRollup() }

        val rollup = dev.sharbh.app.net.HostUsageRollupRespDto.fromJson(
            JSONObject(
                """
                {
                  "enabled": true,
                  "rollup_epoch": 3,
                  "scan_ms": 12,
                  "files_tracked": 2,
                  "bytes_read_total": 4096,
                  "symlink_skips": 1,
                  "truncated_files": 0,
                  "providers": [
                    {
                      "provider": "claude",
                      "source_kind": "host-cli:claude",
                      "accuracy": "estimated",
                      "files_scanned": 2,
                      "lines_parsed": 10,
                      "lines_skipped": 1,
                      "input_tokens": 100,
                      "output_tokens": 40,
                      "cache_read_tokens": 12,
                      "cache_write_tokens": 4,
                      "reasoning_tokens": 0,
                      "request_count": 3,
                      "today_input_tokens": 100,
                      "today_output_tokens": 40,
                      "last_7d_input_tokens": 100,
                      "last_7d_output_tokens": 40,
                      "last_30d_input_tokens": 100,
                      "last_30d_output_tokens": 40,
                      "last_event_epoch_ms": 1735689600000
                    }
                  ],
                  "models": [
                    {
                      "provider": "claude",
                      "model": "claude-sonnet-4",
                      "input_tokens": 100,
                      "output_tokens": 40,
                      "cache_read_tokens": 12,
                      "cache_write_tokens": 4,
                      "reasoning_tokens": 0,
                      "request_count": 3,
                      "last_event_epoch_ms": 1735689600000
                    }
                  ]
                }
                """.trimIndent(),
            ),
        )
        assertTrue(rollup.enabled)
        assertEquals(3L, rollup.rollupEpoch)
        assertEquals(1, rollup.symlinkSkips)
        assertEquals("host-cli:claude", rollup.providers[0].sourceKind)
        assertEquals(100L, rollup.providers[0].todayInputTokens)
        assertEquals("claude-sonnet-4", rollup.models[0].model)
        assertEquals(1735689600000L, rollup.models[0].lastEventEpochMs)
        assertTrue(GatewayClient.shouldRefreshUsageRollupForSseEvent("host_usage_rollup.updated", false))
        assertFalse(GatewayClient.shouldRefreshUsageRollupForSseEvent("host_usage_rollup.updated", true))
        assertFalse(GatewayClient.shouldRefreshUsageRollupForSseEvent("quota.updated", false))
        assertFalse(GatewayClient.shouldRefreshUsageRollupForSseEvent(null, false))
    }
}
