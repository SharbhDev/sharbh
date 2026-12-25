import XCTest
@testable import SrxMobileKit
@testable import SrxNotificationService

final class SrxMobileKitTests: XCTestCase {
    func testLiveCAbiLifecycleAndVersion() throws {
        XCTAssertEqual(SrxMobileBridge.abiVersion(), 1)
        let bridge = SrxMobileBridge()
        XCTAssertTrue(bridge.isOpen)

        for phase in SrxLifecyclePhase.allCases {
            try bridge.setLifecycle(phase)
            let event = try bridge.pollEvent()
            XCTAssertNotNil(event, "Expected lifecycle event for \(phase)")
        }

        bridge.close()
        XCTAssertFalse(bridge.isOpen)
        XCTAssertThrowsError(try bridge.setLifecycle(.foreground))
    }

    func testAll22ThemesAndLegacyAliases() {
        XCTAssertEqual(SrxThemeId.allCases.count, 22)
        XCTAssertEqual(SrxThemeId.fromSlug("parchment"), .patraLight)
        XCTAssertEqual(SrxThemeId.fromSlug("oled"), .shunyaDark)
        XCTAssertEqual(SrxThemeId.fromSlug("twilight"), .sandhyaDark)
        XCTAssertEqual(SrxThemeId.fromSlug("light"), .sharbhLight)
        XCTAssertEqual(SrxThemeId.fromSlug("unknown-value"), .sharbhDark)
    }

    func testTvKioskRejectsMutations() async {
        let client = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: true)
        do {
            _ = try await client.createWorktree(slug: "blocked")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.decideApproval(approvalId: "a1", allow: true)
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.createPlanTask(key: "T-1", title: "Blocked")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.updatePlanTask(key: "T-1", title: "Blocked Edit")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.deletePlanTask(key: "T-1")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.probeMcp()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.grantMcpTool(sessionId: "apple-session", serverId: "demo-mcp", toolName: "echo_tool")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.revokeMcpTool(sessionId: "apple-session", serverId: "demo-mcp", toolName: "echo_tool")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.callMcpTool(sessionId: "apple-session", serverId: "demo-mcp", toolName: "echo_tool")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.updateWorktreeCard(id: "w1", cardState: "completed")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            try await client.removeWorktree(id: "w1", force: true)
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.createRun(name: "blocked")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.updateRun(runId: "r1", status: "stopped")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.spawnSession()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            try await client.writeSession(sessionId: "s1", dataUtf8: "ls\n")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            try await client.killSession(sessionId: "s1")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.resolveGate(gateId: "g1", decision: "approve")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            _ = try await client.createPair(surface: "tv")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        do {
            try await client.revokePair(deviceId: "p1")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
    }

    func testNextWorktreeCardStateAndModelDecoding() throws {
        XCTAssertEqual(SharbhStore.nextWorktreeCardState("todo"), "in-progress")
        XCTAssertEqual(SharbhStore.nextWorktreeCardState("in-progress"), "in-review")
        XCTAssertEqual(SharbhStore.nextWorktreeCardState("in-review"), "completed")
        XCTAssertEqual(SharbhStore.nextWorktreeCardState("completed"), "todo")

        let decoder = JSONDecoder()
        let wt = try decoder.decode(
            WorktreeRecord.self,
            from: Data(#"{"id":"w1","slug":"feat","branch":"srx/feat","path":"/tmp/w1","base_ref":"main","card_state":"in-progress"}"#.utf8)
        )
        XCTAssertEqual(wt.cardState, "in-progress")

        let run = try decoder.decode(
            RunRecord.self,
            from: Data(#"{"id":"r1","name":"demo","max_depth":3,"status":"active"}"#.utf8)
        )
        XCTAssertEqual(run.maxDepth, 3)

        let ses = try decoder.decode(
            LiveSessionInfo.self,
            from: Data(#"{"session_id":"s1","program":"/bin/sh","cwd":"/tmp","pid":99,"cols":120,"rows":36,"alive":true,"exit_code":null}"#.utf8)
        )
        XCTAssertEqual(ses.sessionId, "s1")
        XCTAssertTrue(ses.alive)

        let gate = try decoder.decode(
            GateRecord.self,
            from: Data(#"{"id":"g1","run_id":"r1","question":"Ship?","options":["approve","reject"],"status":"open","decision":null}"#.utf8)
        )
        XCTAssertEqual(gate.options, ["approve", "reject"])

        let pair = try decoder.decode(
            PairedDeviceRecord.self,
            from: Data(#"{"id":"p1","surface":"tv","ticket_code":"tok","revoked":false}"#.utf8)
        )
        XCTAssertEqual(pair.surface, "tv")
        XCTAssertFalse(pair.revoked)
    }

    func testMcpStatusAndProbeDecoding() throws {
        let decoder = JSONDecoder()
        let statusJson = Data("""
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
              "last_error": null,
              "stderr_tail": "boot ok"
            }
          ],
          "tools": [
            {
              "server_id": "demo-mcp",
              "name": "echo_tool",
              "description": "Echo helper"
            }
          ],
          "last_diagnostic": "probed 1/1 healthy"
        }
        """.utf8)
        let status = try decoder.decode(McpStatusResp.self, from: statusJson)
        XCTAssertEqual(status.protocolVersion, "2025-03-26")
        XCTAssertEqual(status.healthyCount, 1)
        XCTAssertEqual(status.tools.first?.name, "echo_tool")

        let probeJson = Data("""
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
        """.utf8)
        let probe = try decoder.decode(McpProbeResp.self, from: probeJson)
        XCTAssertTrue(probe.ok)
        XCTAssertEqual(probe.probedCount, 1)
    }

    func testMcpGrantsRevokeAndCallDecoding() throws {
        let decoder = JSONDecoder()
        let grantsJson = Data("""
        {
          "grants": [
            {
              "session_id": "apple-session",
              "server_id": "demo-mcp",
              "tool_name": "echo_tool",
              "schema_digest_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "tool_fingerprint_hex": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              "max_risk": 2,
              "granted_ns": 1000,
              "expires_ns": 2000
            }
          ]
        }
        """.utf8)
        let list = try decoder.decode(McpGrantsListResp.self, from: grantsJson)
        XCTAssertEqual(list.grants.count, 1)
        XCTAssertEqual(list.grants[0].riskLabel, "local-state-write")

        let revokeJson = Data("""
        {"revoked_count": 1, "remaining_grants": 0}
        """.utf8)
        let revoked = try decoder.decode(McpRevokeResp.self, from: revokeJson)
        XCTAssertEqual(revoked.revokedCount, 1)
        XCTAssertEqual(revoked.remainingGrants, 0)

        let callJson = Data("""
        {
          "ok": true,
          "server_id": "demo-mcp",
          "tool_name": "echo_tool",
          "session_id": "apple-session",
          "schema_digest_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "tool_fingerprint_hex": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "trust_rank": 2,
          "policy_verdict": "Permit",
          "result_json": "{\\"msg\\":\\"ok\\"}",
          "truncated": false,
          "redacted_secrets": 1,
          "elapsed_ms": 12,
          "error": null,
          "stderr_tail": "boot ok"
        }
        """.utf8)
        let call = try decoder.decode(McpCallResp.self, from: callJson)
        XCTAssertTrue(call.ok)
        XCTAssertEqual(call.policyVerdict, "Permit")
        XCTAssertEqual(call.redactedSecrets, 1)
    }

    func testPlanDetailAndDeleteResponseDecoding() throws {
        let decoder = JSONDecoder()
        let detailJson = Data("""
        {
          "item": {
            "key": "t-alpha",
            "kind": "task",
            "title": "Alpha task",
            "status": "todo",
            "priority": "p1",
            "epic": null,
            "depends_on": [],
            "labels": ["plan"],
            "content_blake3_hex": "deadbeef"
          },
          "body_markdown": "# Alpha\\nBody text.",
          "truncated": true
        }
        """.utf8)
        let detail = try decoder.decode(PlanDetailResp.self, from: detailJson)
        XCTAssertEqual(detail.item.key, "t-alpha")
        XCTAssertEqual(detail.bodyMarkdown, "# Alpha\nBody text.")
        XCTAssertTrue(detail.truncated)

        let deletedJson = Data("""
        {
          "item": {
            "key": "t-alpha",
            "kind": "task",
            "title": "Alpha task",
            "status": "todo",
            "priority": "p1",
            "epic": null,
            "depends_on": [],
            "labels": [],
            "content_blake3_hex": "deadbeef"
          },
          "readme_synced": true,
          "deleted": true
        }
        """.utf8)
        let deleted = try decoder.decode(PlanMutationResp.self, from: deletedJson)
        XCTAssertTrue(deleted.readmeSynced)
        XCTAssertTrue(deleted.deleted)

        let updatedJson = Data("""
        {
          "item": {
            "key": "t-alpha",
            "kind": "task",
            "title": "Alpha task",
            "status": "todo",
            "priority": "p0",
            "epic": null,
            "depends_on": [],
            "labels": [],
            "content_blake3_hex": "cafebabe"
          },
          "readme_synced": false
        }
        """.utf8)
        let updated = try decoder.decode(PlanMutationResp.self, from: updatedJson)
        XCTAssertFalse(updated.readmeSynced)
        XCTAssertFalse(updated.deleted)
    }

    func testSseSnapshotParsing() {
        let block = """
        event: snapshot
        data: {"worktrees":[],"runs":[],"sessions":[],"approvals":[{"id":"ap1","title":"Push","scope":"git","status":"pending"}]}
        """
        let snap = GatewayClient.parseSseSnapshotBlock(block)
        XCTAssertNotNil(snap)
        XCTAssertEqual(snap?.pendingApprovalCount, 1)
        XCTAssertNil(GatewayClient.parseSseSnapshotBlock("event: heartbeat\ndata: {}"))
    }

    func testGatewaySnapshotPlanAndSwarmEventDecoding() {
        let block = """
        event: snapshot
        data: {"worktrees":[],"runs":[],"sessions":[],"approvals":[],"plan_items":[{"key":"t-live","kind":"task","title":"Live","status":"todo","priority":"p1","depends_on":[],"labels":[],"content_blake3_hex":"abc"}],"plan_mermaid":"flowchart TD\\nA --> B","swarm_events":[{"kind":"plan_task_created"},{"kind":"work_task_done"}]}
        """
        let snap = GatewayClient.parseSseSnapshotBlock(block)
        XCTAssertNotNil(snap)
        XCTAssertEqual(snap?.planItems.count, 1)
        XCTAssertEqual(snap?.planItems.first?.key, "t-live")
        XCTAssertTrue(snap?.planMermaid.contains("A --> B") == true)
        XCTAssertEqual(snap?.swarmEvents.count, 2)
        XCTAssertEqual(snap?.swarmEvents[0].isPlanEvent, true)
        XCTAssertEqual(snap?.swarmEvents[1].isPlanEvent, false)
    }

    func testPlanMermaidDagParsingAndSanitization() {
        let resp = PlanGraphResp(mermaid: """
        ```mermaid
        flowchart TD
          click A "javascript:alert(1)"
          A["[done] Foundation"] --> B["[in_progress] Mobile"]
          B --> C["[todo] Release"]
        ```
        """)
        let dag = resp.parseDag()
        XCTAssertEqual(dag.nodes.count, 3)
        XCTAssertEqual(dag.edges.count, 2)
        XCTAssertEqual(dag.cycleEdges, 0)
        XCTAssertFalse(dag.sanitizedMermaid.lowercased().contains("javascript:"))
    }

    func testPushNotificationProcessorRespectsCeiling() {
        let valid = Data(repeating: 0xAA, count: 128)
        XCTAssertEqual(
            SrxPushNotificationProcessor.prepareWakeSummary(sealedPayload: valid),
            "Protected Sharbh action awaiting review"
        )
        let oversized = Data(repeating: 0xBB, count: SrxPushNotificationProcessor.maxPushBoxBytes + 1)
        XCTAssertEqual(
            SrxPushNotificationProcessor.prepareWakeSummary(sealedPayload: oversized),
            "Sharbh update available"
        )
    }

    func testLiveGatewayRestSseAndTvKioskE2e() async throws {
        let env = ProcessInfo.processInfo.environment
        let gatewayUrl = env["SRX_LIVE_GATEWAY_URL"] ?? ""
        let gatewayToken = env["SRX_LIVE_GATEWAY_TOKEN"] ?? ""
        try XCTSkipUnless(
            !gatewayUrl.isEmpty && !gatewayToken.isEmpty,
            "Set SRX_LIVE_GATEWAY_URL and SRX_LIVE_GATEWAY_TOKEN to run live E2E"
        )

        let client = GatewayClient(baseUrl: gatewayUrl, token: gatewayToken)
        let kiosk = GatewayClient(baseUrl: gatewayUrl, token: gatewayToken, tvKiosk: true)

        let health = try await client.health()
        XCTAssertEqual(health["daemon_connected"] as? Bool, true)

        let initialItems = try await client.listPlanItems()
        let initialKeys = initialItems.items.map(\.key)
        XCTAssertTrue(initialKeys.contains("t-alpha"))
        XCTAssertTrue(initialKeys.contains("t-beta"))

        let initialDag = try await client.planGraph().parseDag()
        XCTAssertTrue(initialDag.edges.contains(where: { $0.from == "n_t_alpha" && $0.to == "n_t_beta" }))

        let created = try await client.createPlanTask(key: "t-ci-live", title: "CI live task", priority: "p1")
        XCTAssertEqual(created.item.key, "t-ci-live")

        let updated = try await client.setPlanTaskStatus(key: "t-ci-live", status: "in_progress")
        XCTAssertEqual(updated.item.status, "in_progress")

        let withDep = try await client.addPlanDependency(key: "t-ci-live", blockerKey: "t-alpha")
        XCTAssertTrue(withDep.item.dependsOn.contains("t-alpha"))

        let noDep = try await client.removePlanDependency(key: "t-ci-live", blockerKey: "t-alpha")
        XCTAssertTrue(noDep.item.dependsOn.isEmpty)

        let kioskGraph = try await kiosk.planGraph()
        XCTAssertFalse(kioskGraph.parseDag().nodes.isEmpty)
        let kioskItems = try await kiosk.listPlanItems()
        XCTAssertFalse(kioskItems.items.isEmpty)
        do {
            _ = try await kiosk.createPlanTask(key: "t-kiosk-denied", title: "Denied")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        // Worktree lifecycle + kiosk read-only diff.
        let wt = try await client.createWorktree(slug: "apple-e2e")
        XCTAssertFalse(wt.id.isEmpty)
        XCTAssertEqual(wt.slug, "apple-e2e")
        let wtMoved = try await client.updateWorktreeCard(id: wt.id, cardState: "in-progress")
        XCTAssertEqual(wtMoved.cardState, "in-progress")
        let wtDiff = try await kiosk.worktreeDiff(id: wt.id)
        XCTAssertEqual(wtDiff.worktreeId, wt.id)
        try await client.removeWorktree(id: wt.id, force: true)

        // Run + Gate lifecycle.
        let run = try await client.createRun(name: "apple-ci-run")
        XCTAssertFalse(run.id.isEmpty)
        let gate = try await client.createGate(runId: run.id, question: "Ship Apple build?", options: ["approve", "reject"])
        XCTAssertEqual(gate.status, "open")
        let openGates = try await client.listGates(runId: run.id)
        XCTAssertTrue(openGates.contains(where: { $0.id == gate.id }))
        _ = try await client.resolveGate(gateId: gate.id, decision: "approve")
        let stoppedRun = try await client.updateRun(runId: run.id, status: "stopped")
        XCTAssertEqual(stoppedRun.status, "stopped")

        // PTY session lifecycle.
        let ses = try await client.spawnSession(program: "/bin/sh")
        XCTAssertFalse(ses.sessionId.isEmpty)
        try await client.writeSession(sessionId: ses.sessionId, dataUtf8: "echo apple-pty-ok\n")
        try await client.killSession(sessionId: ses.sessionId)

        // Pair lifecycle.
        let pair = try await client.createPair(surface: "tv", ttlSecs: 120)
        XCTAssertFalse(pair.id.isEmpty)
        XCTAssertFalse(pair.revoked)
        let pairs = try await client.listPairs()
        XCTAssertTrue(pairs.contains(where: { $0.id == pair.id }))
        try await client.revokePair(deviceId: pair.id)

        // MCP lifecycle when seeded by CI.
        let mcpServerId = env["SRX_LIVE_MCP_SERVER_ID"] ?? ""
        if !mcpServerId.isEmpty {
            let probe = try await client.probeMcp(serverId: mcpServerId)
            XCTAssertTrue(probe.ok)
            XCTAssertGreaterThanOrEqual(probe.healthyCount, 1)
            let status = try await kiosk.mcpStatus()
            XCTAssertGreaterThanOrEqual(status.healthyCount, 1)
            let grant = try await client.grantMcpTool(
                sessionId: "apple-e2e",
                serverId: mcpServerId,
                toolName: "echo_tool",
                maxRisk: 0,
                ttlSecs: 120
            )
            XCTAssertEqual(grant.toolName, "echo_tool")
            let grants = try await kiosk.listMcpGrants(sessionId: "apple-e2e")
            XCTAssertEqual(grants.grants.count, 1)
            let call = try await client.callMcpTool(
                sessionId: "apple-e2e",
                serverId: mcpServerId,
                toolName: "echo_tool",
                argumentsJson: #"{"msg":"ping"}"#
            )
            XCTAssertTrue(call.ok)
            XCTAssertGreaterThanOrEqual(call.redactedSecrets, 1)
            XCTAssertFalse(call.resultJson.contains("sk-1234567890abcdefghijklmnop"))
            let revoked = try await client.revokeMcpTool(
                sessionId: "apple-e2e",
                serverId: mcpServerId,
                toolName: "echo_tool"
            )
            XCTAssertEqual(revoked.revokedCount, 1)
            XCTAssertEqual(revoked.remainingGrants, 0)
            do {
                _ = try await kiosk.probeMcp()
                XCTFail("Expected readOnlyTvKiosk error")
            } catch {
                XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
            }
        }
    }

    func testOpenCodeMobileModelsKioskGuardsSseEventIdAndPushHelper() async throws {
        let client = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: true)
        do {
            _ = try await client.createChatSession()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.sendChatPrompt(sessionId: "s1", prompt: "hi")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.syncPins(action: 2, sessionIds: ["s1"])
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.addDiffComment(
                filePath: "src/lib.rs",
                contentHash: "abc",
                lineStart: 1,
                lineEnd: 2,
                body: "Check"
            )
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.manageMachine(action: "add", label: "box", host: "box.local")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        XCTAssertEqual(GatewayClient.parseSseEventId("id: 42\nevent: swarm\ndata: {}"), "42")
        XCTAssertNil(GatewayClient.parseSseEventId("event: heartbeat\ndata: {}"))

        let chatJson = """
        {"session_id":"c1","parent_session_id":null,"repo_id":"r1","agent_mode":"Build","autonomy_mode":"PairXp","sandbox_tier":"Tier0","egress_tier":"AirgapLocal","tainted":false,"archived":false,"created_ns":1,"updated_ns":2}
        """
        let chat = try JSONDecoder().decode(ChatSessionRecord.self, from: Data(chatJson.utf8))
        XCTAssertEqual(chat.sessionId, "c1")
        XCTAssertEqual(chat.agentMode, "Build")

        let pinJson = #"{"pinned_ids":["c1"],"revision":3}"#
        let pins = try JSONDecoder().decode(PinSyncResp.self, from: Data(pinJson.utf8))
        XCTAssertEqual(pins.pinnedIds, ["c1"])
        XCTAssertEqual(pins.revision, 3)

        let voiceJson = #"{"status":"blocked","requires_confirmation":true,"sanitized_transcript":"force push","blocked_reason":"destructive"}"#
        let voice = try JSONDecoder().decode(VoiceSessionResp.self, from: Data(voiceJson.utf8))
        XCTAssertEqual(voice.status, "blocked")
        XCTAssertTrue(voice.requiresConfirmation)

        XCTAssertEqual(
            SrxPushNotificationProcessor.prepareWakeSummary(sealedPayload: Data([1, 2, 3])),
            "Protected Sharbh action awaiting review"
        )
        XCTAssertEqual(
            SrxPushNotificationProcessor.prepareWakeSummary(sealedPayload: Data()),
            "Sharbh update available"
        )

        XCTAssertEqual(antigravityMobileWorkflows.count, 12)
        let agJson = """
        {"active_model":"gemini-4-neon","thinking_level":"xhigh","preset":"strict","sandbox_enabled":true,"non_workspace_file_access":"deny","internet_access":"ask","notifications_enabled":true,"keep_awake":false,"browser_allowlist":["example.com"]}
        """
        let agSettings = try JSONDecoder().decode(AntigravitySettings.self, from: Data(agJson.utf8))
        XCTAssertEqual(agSettings.activeModel, "gemini-4-neon")
        XCTAssertEqual(agSettings.thinkingLevel, "xhigh")
        XCTAssertEqual(agSettings.preset, "strict")
        XCTAssertEqual(agSettings.browserAllowlist, ["example.com"])

        let saJson = #"{"conversation_id":"sa-1","type_name":"research","role":"Scout","state":"running"}"#
        let sa = try JSONDecoder().decode(SubagentItem.self, from: Data(saJson.utf8))
        XCTAssertEqual(sa.conversationId, "sa-1")
    }

    func testZedDeltaDecodingKioskAndCloudRefusal() async throws {
        let json = """
        {
          "active_worktree_id": "vwt-main",
          "ops": [{
            "op_id": 1,
            "parent_op_ids": [],
            "thread_id": "thread-main",
            "turn_id": 1,
            "worktree_id": "vwt-main",
            "author_kind": "agent",
            "author_label": "local-default",
            "acp_source": "srx",
            "change_id_hex": "00000000000000000000000000000000",
            "patch_hash_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "prompt_digest_hex": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "file_path": "src/lib.rs",
            "line_start": 1,
            "line_end": 5,
            "line_delta": 2,
            "summary": "Added guard",
            "timestamp_ns": 42
          }],
          "worktrees": [{
            "id": "vwt-main",
            "name": "main",
            "base_op_id": 0,
            "head_op_id": 1,
            "parent_worktree_id": null,
            "thread_id": "thread-main",
            "active_files": ["src/lib.rs"],
            "materialized_git_branch": null
          }],
          "comments": [{
            "id": 7,
            "thread_id": "thread-main",
            "file_path": "src/lib.rs",
            "line_1based": 3,
            "op_id": 1,
            "author": "reviewer",
            "body": "Looks clean",
            "resolved": false
          }]
        }
        """
        let snap = try JSONDecoder().decode(DeltaSnapshotResponse.self, from: Data(json.utf8))
        XCTAssertEqual(snap.activeWorktreeId, "vwt-main")
        XCTAssertEqual(snap.ops.count, 1)
        XCTAssertEqual(snap.worktrees.count, 1)
        XCTAssertEqual(snap.comments.first?.id, 7)

        let kiosk = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: true)
        do {
            _ = try await kiosk.forkDeltaWorktree(name: "blocked")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.switchDeltaWorktree(worktreeId: "vwt-main")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.rewindDelta(worktreeId: "vwt-main", targetOpId: 0)
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.addDeltaComment(
                threadId: "thread-main",
                filePath: "src/lib.rs",
                line1Based: 1,
                opId: 1,
                author: "tv",
                body: "nope"
            )
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.resolveDeltaComment(id: 7)
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.shareDeltaThread(threadId: "thread-main", relayUrl: "https://relay.example.org")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        let writable = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: false)
        for forbidden in [
            "https://delta.dev/relay",
            "https://delta.dev../relay",
            "https://api.zed.dev/relay",
            "https://zed.dev../relay",
            "https://zed.industries/sync",
            "http://evil.example.org/relay",
            "https://user:pass@relay.example.org/relay",
            "https://@relay.example.org/relay",
            "https://relay.example.org/relay?token=secret",
            "https://relay.example.org/relay#frag",
        ] {
            do {
                _ = try await writable.shareDeltaThread(threadId: "thread-main", relayUrl: forbidden)
                XCTFail("Expected proprietary cloud refusal for \(forbidden)")
            } catch let GatewayError.invalidUrl(_) {
                // expected
            }
        }
    }

    @MainActor
    func testMorphPolicyAutoDetectionVrrThermalAndTvKioskLock() {
        let highRefresh = SrxMorphTelemetry(refreshHz: 240, thermal: .nominal)
        let autoHigh = SrxMorphPolicy.evaluate(mode: .auto, telemetry: highRefresh)
        XCTAssertEqual(autoHigh.profile, .f4)
        XCTAssertEqual(autoHigh.targetRefreshHz, 240)
        XCTAssertTrue(autoHigh.glassBlurEnabled)
        XCTAssertTrue(autoHigh.specularGlowEnabled)
        XCTAssertTrue(autoHigh.zone0OpaqueLocked)

        let auto60 = SrxMorphPolicy.evaluate(mode: .auto, telemetry: SrxMorphTelemetry(refreshHz: 60))
        XCTAssertEqual(auto60.profile, .f3)
        XCTAssertEqual(auto60.targetRefreshHz, 60)

        let lowPower = SrxMorphTelemetry(refreshHz: 144, lowPowerMode: true)
        let clampedLowPower = SrxMorphPolicy.evaluate(mode: .fixed(.f4), telemetry: lowPower)
        XCTAssertEqual(clampedLowPower.profile, .f2)
        XCTAssertFalse(clampedLowPower.glassBlurEnabled)
        XCTAssertLessThanOrEqual(clampedLowPower.targetRefreshHz, 60)

        let serious = SrxMorphTelemetry(refreshHz: 240, thermal: .serious)
        let clampedSerious = SrxMorphPolicy.evaluate(mode: .fixed(.f4), telemetry: serious)
        XCTAssertEqual(clampedSerious.profile, .f2)

        let critical = SrxMorphTelemetry(refreshHz: 240, thermal: .critical)
        let clampedCritical = SrxMorphPolicy.evaluate(mode: .fixed(.f4), telemetry: critical)
        XCTAssertLessThanOrEqual(clampedCritical.targetRefreshHz, 30)

        let reduced = SrxMorphTelemetry(refreshHz: 240, reduceMotion: true)
        let reducedIntent = SrxMorphPolicy.evaluate(mode: .auto, telemetry: reduced)
        XCTAssertFalse(reducedIntent.animationsEnabled)
        XCTAssertFalse(reducedIntent.specularGlowEnabled)
        XCTAssertTrue(reducedIntent.zone0OpaqueLocked)

        let kioskStore = SharbhStore(tvKiosk: true)
        XCTAssertEqual(kioskStore.activeMorphIntent.profile, .f2)
        kioskStore.setMorphMode(.fixed(.f4))
        XCTAssertEqual(kioskStore.morphMode, .auto)
        XCTAssertEqual(kioskStore.activeMorphIntent.profile, .f2)

        let store = SharbhStore(tvKiosk: false)
        store.morphTelemetry = SrxMorphTelemetry(refreshHz: 240)
        store.setMorphMode(.fixed(.f0))
        XCTAssertEqual(store.morphMode, .fixed(.f0))
        XCTAssertEqual(store.activeMorphIntent.profile, .f0)
    }
}
