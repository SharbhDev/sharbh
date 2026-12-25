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
import dev.sharbh.app.net.LearnDraft
import dev.sharbh.app.net.MobileSettingsState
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
    fun all22ThemesAndLegacyAliasesResolve() {
        assertEquals(22, SrxThemeId.entries.size)
        assertEquals(SrxThemeId.PATRA_LIGHT, SrxThemeId.fromSlug("parchment"))
        assertEquals(SrxThemeId.SHUNYA_DARK, SrxThemeId.fromSlug("oled"))
        assertEquals(SrxThemeId.SANDHYA_DARK, SrxThemeId.fromSlug("twilight"))
        assertEquals(SrxThemeId.SHARBH_LIGHT, SrxThemeId.fromSlug("light"))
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
        val sseCall = client.openSseCall()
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
    }
}
