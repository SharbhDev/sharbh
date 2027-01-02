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

    func testAll24ThemesAndLegacyAliases() {
        XCTAssertEqual(SrxThemeId.allCases.count, 24)
        XCTAssertEqual(SrxThemeId.fromSlug("parchment"), .patraLight)
        XCTAssertEqual(SrxThemeId.fromSlug("oled"), .shunyaDark)
        XCTAssertEqual(SrxThemeId.fromSlug("twilight"), .sandhyaDark)
        XCTAssertEqual(SrxThemeId.fromSlug("light"), .sharbhLight)
        XCTAssertEqual(SrxThemeId.fromSlug("mandrh"), .mandrhDark)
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

        let ideStateJson = """
        {"trust_default":"Restricted","settings_schema_count":5,"keybinding_count":6,"keybinding_conflict_count":0,"active_locale":"en","locales":["en","de-DE"],"srx_tasks_toml":true,"vscode_settings":true,"vscode_keybindings":true,"vscode_tasks":false}
        """
        let ideState = try JSONDecoder().decode(IdeStateSummary.self, from: Data(ideStateJson.utf8))
        XCTAssertEqual(ideState.trustDefault, "Restricted")
        XCTAssertEqual(ideState.settingsSchemaCount, 5)
        XCTAssertEqual(ideState.keybindingCount, 6)
        XCTAssertEqual(ideState.keybindingConflictCount, 0)
        XCTAssertEqual(ideState.activeLocale, "en")
        XCTAssertEqual(ideState.locales, ["en", "de-DE"])
        XCTAssertTrue(ideState.srxTasksToml)
        XCTAssertTrue(ideState.vscodeSettings)
        XCTAssertTrue(ideState.vscodeKeybindings)
        XCTAssertFalse(ideState.vscodeTasks)

        let ideImportJson = """
        {"applied":false,"auto_run_denied":true,"settings_imported":["editor.minimap.enabled"],"settings_skipped":["unknown.key"],"blocked_security_keys":["telemetry.enableTelemetry"],"keybindings_imported":2}
        """
        let ideImport = try JSONDecoder().decode(IdeImportResult.self, from: Data(ideImportJson.utf8))
        XCTAssertFalse(ideImport.applied)
        XCTAssertTrue(ideImport.autoRunDenied)
        XCTAssertEqual(ideImport.settingsImported, ["editor.minimap.enabled"])
        XCTAssertEqual(ideImport.settingsSkipped, ["unknown.key"])
        XCTAssertEqual(ideImport.blockedSecurityKeys, ["telemetry.enableTelemetry"])
        XCTAssertEqual(ideImport.keybindingsImported, 2)

        do {
            _ = try await client.importVsCodeConfig()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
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
            "https://api.zed.dev/relay",
            "https://zed.industries/sync",
            "http://evil.example.org/relay",
            "http://127.0.0.1/r",
            "http://[::1]:8080/r",
            "https://169.254.169.254/latest",
            "https://10.0.0.1/r",
            "https://user@relay.example.org/r",
        ] {
            do {
                _ = try await writable.shareDeltaThread(threadId: "thread-main", relayUrl: forbidden)
                XCTFail("Expected proprietary cloud or SSRF refusal for \(forbidden)")
            } catch GatewayError.invalidUrl(_) {
                // expected
            }
        }
        let cursorsJson = """
        {"cursors":[{"node_id":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32],"device_label":"laptop","doc_id":"src/lib.rs","line":12,"col":4,"updated_lamport":9}]}
        """
        let cursorsResp = try JSONDecoder().decode(CollabPeerCursorsResponse.self, from: Data(cursorsJson.utf8))
        XCTAssertEqual(cursorsResp.cursors.count, 1)
        XCTAssertEqual(cursorsResp.cursors[0].deviceLabel, "laptop")
        XCTAssertEqual(cursorsResp.cursors[0].docId, "src/lib.rs")
        XCTAssertEqual(cursorsResp.cursors[0].line, 12)
        XCTAssertEqual(cursorsResp.cursors[0].col, 4)
        XCTAssertEqual(cursorsResp.cursors[0].updatedLamport, 9)
    }

    @MainActor
    func testMorphPolicyAutoDetectionVrrThermalAndTvKioskLock() throws {
        let highRefresh = SrxMorphTelemetry(refreshHz: 240, thermal: .nominal)
        let autoHigh = SrxMorphPolicy.evaluate(mode: .auto, telemetry: highRefresh)
        XCTAssertEqual(autoHigh.profile, .f4)
        XCTAssertEqual(autoHigh.targetRefreshHz, 240)
        XCTAssertTrue(autoHigh.glassBlurEnabled)
        XCTAssertFalse(autoHigh.specularGlowEnabled)
        XCTAssertTrue(autoHigh.zone0OpaqueLocked)

        for hz in [120, 144, 240, 360, 480, 540] {
            let autoVrr = SrxMorphPolicy.evaluate(mode: .auto, telemetry: SrxMorphTelemetry(refreshHz: hz))
            XCTAssertEqual(autoVrr.profile, .f4)
            XCTAssertEqual(autoVrr.targetRefreshHz, hz)
        }

        let opticalIntent = SrxMorphPolicy.evaluate(mode: .fixed(.f5), telemetry: highRefresh)
        XCTAssertEqual(opticalIntent.profile, .f5)
        XCTAssertEqual(opticalIntent.targetRefreshHz, 240)
        XCTAssertTrue(opticalIntent.glassBlurEnabled)
        XCTAssertTrue(opticalIntent.specularGlowEnabled)
        XCTAssertTrue(opticalIntent.zone0OpaqueLocked)

        let auto60 = SrxMorphPolicy.evaluate(mode: .auto, telemetry: SrxMorphTelemetry(refreshHz: 60))
        XCTAssertEqual(auto60.profile, .f3)
        XCTAssertEqual(auto60.targetRefreshHz, 60)

        let lowPower = SrxMorphTelemetry(refreshHz: 144, lowPowerMode: true)
        let clampedLowPower = SrxMorphPolicy.evaluate(mode: .fixed(.f5), telemetry: lowPower)
        XCTAssertEqual(clampedLowPower.profile, .f2)
        XCTAssertFalse(clampedLowPower.glassBlurEnabled)
        XCTAssertFalse(clampedLowPower.specularGlowEnabled)
        XCTAssertLessThanOrEqual(clampedLowPower.targetRefreshHz, 60)

        let serious = SrxMorphTelemetry(refreshHz: 240, thermal: .serious)
        let clampedSerious = SrxMorphPolicy.evaluate(mode: .fixed(.f5), telemetry: serious)
        XCTAssertEqual(clampedSerious.profile, .f2)

        let critical = SrxMorphTelemetry(refreshHz: 240, thermal: .critical)
        let clampedCritical = SrxMorphPolicy.evaluate(mode: .fixed(.f5), telemetry: critical)
        XCTAssertLessThanOrEqual(clampedCritical.targetRefreshHz, 30)

        let fair = SrxMorphTelemetry(refreshHz: 240, thermal: .fair)
        let clampedFair = SrxMorphPolicy.evaluate(mode: .fixed(.f5), telemetry: fair)
        XCTAssertEqual(clampedFair.profile, .f3)

        let reduced = SrxMorphTelemetry(refreshHz: 240, reduceMotion: true)
        let reducedIntent = SrxMorphPolicy.evaluate(mode: .fixed(.f5), telemetry: reduced)
        XCTAssertEqual(reducedIntent.profile, .f5)
        XCTAssertFalse(reducedIntent.animationsEnabled)
        XCTAssertFalse(reducedIntent.glassBlurEnabled)
        XCTAssertFalse(reducedIntent.specularGlowEnabled)
        XCTAssertEqual(reducedIntent.cardShadowRadius, 6)
        XCTAssertTrue(reducedIntent.zone0OpaqueLocked)

        let kioskStore = SharbhStore(tvKiosk: true)
        XCTAssertEqual(kioskStore.activeMorphIntent.profile, .f2)
        kioskStore.setMorphMode(.fixed(.f5))
        XCTAssertEqual(kioskStore.morphMode, .auto)
        XCTAssertEqual(kioskStore.activeMorphIntent.profile, .f2)

        let suiteName = "dev.sharbh.tests.morph.\(UUID().uuidString)"
        let isolatedDefaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { isolatedDefaults.removePersistentDomain(forName: suiteName) }

        let store = SharbhStore(tvKiosk: false, defaults: isolatedDefaults)
        store.morphTelemetry = SrxMorphTelemetry(refreshHz: 240)
        store.setMorphMode(.fixed(.f0))
        XCTAssertEqual(store.morphMode, .fixed(.f0))
        XCTAssertEqual(store.activeMorphIntent.profile, .f0)

        let second = SharbhStore(tvKiosk: false, defaults: isolatedDefaults)
        XCTAssertEqual(second.morphMode, .fixed(.f0))
        second.setMorphMode(.fixed(.f5))
        let third = SharbhStore(tvKiosk: false, defaults: isolatedDefaults)
        XCTAssertEqual(third.morphMode, .fixed(.f5))
        let kioskPersisted = SharbhStore(tvKiosk: true, defaults: isolatedDefaults)
        XCTAssertEqual(kioskPersisted.morphMode, .auto)
        XCTAssertEqual(kioskPersisted.activeMorphIntent.profile, .f2)
    }

    func testMorphVisualTokensScaleAcrossAllSixProfilesAndWireHelpers() {
        XCTAssertEqual(SrxMorphSliderMode.allSteps.count, 7)
        XCTAssertEqual(SrxMorphSliderMode.fixedSteps.count, 6)
        XCTAssertEqual(SrxMorphSliderMode.fixed(.f0).levelPct, 0)
        XCTAssertEqual(SrxMorphSliderMode.fixed(.f1).levelPct, 20)
        XCTAssertEqual(SrxMorphSliderMode.fixed(.f2).levelPct, 40)
        XCTAssertEqual(SrxMorphSliderMode.fixed(.f3).levelPct, 60)
        XCTAssertEqual(SrxMorphSliderMode.fixed(.f4).levelPct, 80)
        XCTAssertEqual(SrxMorphSliderMode.fixed(.f5).levelPct, 100)

        for byte: UInt8 in 0...5 {
            XCTAssertEqual(SrxMorphProfile.fromWireByte(byte)?.rank, Int(byte))
        }
        XCTAssertNil(SrxMorphProfile.fromWireByte(6))
        XCTAssertEqual(SrxMorphProfile.fromWireName("plain"), .f0)
        XCTAssertEqual(SrxMorphProfile.fromWireName("terminal"), .f0)
        XCTAssertEqual(SrxMorphProfile.fromWireName("solid"), .f1)
        XCTAssertEqual(SrxMorphProfile.fromWireName("embedded"), .f1)
        XCTAssertEqual(SrxMorphProfile.fromWireName("flat"), .f2)
        XCTAssertEqual(SrxMorphProfile.fromWireName("balanced"), .f3)
        XCTAssertEqual(SrxMorphProfile.fromWireName("layered"), .f4)
        XCTAssertEqual(SrxMorphProfile.fromWireName("full"), .f4)
        XCTAssertEqual(SrxMorphProfile.fromWireName("OPTICAL"), .f5)
        XCTAssertNil(SrxMorphProfile.fromWireName("ultra"))

        let telemetry = SrxMorphTelemetry(refreshHz: 240, thermal: .nominal)
        let expected: [(SrxMorphProfile, Double, Double, Bool, Bool, Bool)] = [
            (.f0, 0, 0, false, false, false),
            (.f1, 3, 0, false, false, false),
            (.f2, 8, 0, false, false, true),
            (.f3, 12, 6, false, false, true),
            (.f4, 14, 12, true, false, true),
            (.f5, 14, 18, true, true, true),
        ]
        for (profile, radius, shadow, glass, glow, anim) in expected {
            let intent = SrxMorphPolicy.evaluate(mode: .fixed(profile), telemetry: telemetry)
            XCTAssertEqual(intent.profile, profile)
            XCTAssertEqual(intent.cardCornerRadius, radius)
            XCTAssertEqual(intent.cardShadowRadius, shadow)
            if profile == .f3 {
                XCTAssertEqual(intent.controlCornerRadius, 10)
                XCTAssertEqual(intent.innerCornerRadius, 7)
                XCTAssertEqual(intent.badgeCornerRadius, 6)
            }
            XCTAssertEqual(intent.glassBlurEnabled, glass)
            XCTAssertEqual(intent.specularGlowEnabled, glow)
            XCTAssertEqual(intent.animationsEnabled, anim)
            XCTAssertTrue(intent.zone0OpaqueLocked)
        }
    }

    func testSovereignIdentityWireDecodingEncodingAndTvKioskGuard() async throws {
        let decoder = JSONDecoder()
        let encoder = JSONEncoder()

        let statusJson = Data(
            """
            {"active":true,"srx_id":"srx-id-01","egress_tier":0,"device_count":2,"revoked_count":1,"vault_epochs":[{"vault_id":0,"current_epoch":3,"envelope_ver":1},{"vault_id":1,"current_epoch":5,"envelope_ver":1}]}
            """.utf8
        )
        let status = try decoder.decode(IdentityStatusResponse.self, from: statusJson)
        XCTAssertTrue(status.active)
        XCTAssertEqual(status.srxId, "srx-id-01")
        XCTAssertEqual(status.egressTier, .airgapLocal)
        XCTAssertEqual(status.egressDisplayName, "AirgapLocal")
        XCTAssertEqual(status.vaultEpochs.count, 2)
        XCTAssertEqual(status.vaultEpochs[0].vaultId, .appearanceWallboard)
        XCTAssertEqual(status.vaultEpochs[0].vaultDisplayName, "AppearanceWallboard")
        XCTAssertEqual(status.vaultEpochs[1].vaultId, .workspace)
        XCTAssertEqual(status.vaultEpochs[1].vaultDisplayName, "Workspace")

        let reencodedStatus = try JSONSerialization.jsonObject(with: encoder.encode(status)) as? [String: Any]
        XCTAssertEqual((reencodedStatus?["egress_tier"] as? NSNumber)?.intValue, 0)
        let reencodedEpochs = reencodedStatus?["vault_epochs"] as? [[String: Any]]
        XCTAssertEqual((reencodedEpochs?[0]["vault_id"] as? NSNumber)?.intValue, 0)
        XCTAssertEqual((reencodedEpochs?[1]["vault_id"] as? NSNumber)?.intValue, 1)

        let devicesJson = Data(
            """
            {"srx_id":"srx-id-01","devices":[{"node_id_hex":"aa","device_label":"Mac Studio","surface_kind":3,"vault_mask":3,"role":1,"revoked":false},{"node_id_hex":"bb","device_label":"Living Room TV","surface_kind":7,"vault_mask":1,"role":2,"revoked":false}]}
            """.utf8
        )
        let deviceList = try decoder.decode(IdentityDeviceListResponse.self, from: devicesJson)
        XCTAssertEqual(deviceList.devices.count, 2)
        XCTAssertEqual(deviceList.devices[0].surfaceKind, .desktopGui)
        XCTAssertEqual(deviceList.devices[0].surfaceDisplayName, "DesktopGui")
        XCTAssertEqual(deviceList.devices[0].role, .deviceAdmin)
        XCTAssertEqual(deviceList.devices[0].roleDisplayName, "DeviceAdmin")
        XCTAssertEqual(deviceList.devices[1].surfaceKind, .tvKiosk)
        XCTAssertEqual(deviceList.devices[1].surfaceDisplayName, "TvKiosk")
        XCTAssertEqual(deviceList.devices[1].role, .operational)
        XCTAssertEqual(deviceList.devices[1].roleDisplayName, "Operational")

        let syncJson = Data(
            """
            {"ok":false,"synced_vaults":[],"failure_code":5}
            """.utf8
        )
        let syncResp = try decoder.decode(IdentityVaultSyncResponse.self, from: syncJson)
        XCTAssertFalse(syncResp.ok)
        XCTAssertEqual(syncResp.failureCode, .airgapBlocked)
        XCTAssertEqual(syncResp.failureCodeDisplayName, "ID_AIRGAP_BLOCKED")
        let reencodedSync = try JSONSerialization.jsonObject(with: encoder.encode(syncResp)) as? [String: Any]
        XCTAssertEqual((reencodedSync?["failure_code"] as? NSNumber)?.intValue, 5)

        let initJson = Data(
            """
            {"srx_id":"srx-id-01","node_id_hex":"aa","genesis_entry_hash_hex":"cc","recovery_kit":null,"created_ns":123}
            """.utf8
        )
        let initResp = try decoder.decode(IdentityInitResponse.self, from: initJson)
        XCTAssertNil(initResp.recoveryKit)
        XCTAssertEqual(initResp.createdNs, 123)

        let revokeJson = Data(
            """
            {"entry_hash_hex":"dd","revoked_node_id_hex":"bb","rotated_vaults":[{"vault_id":0,"current_epoch":4,"envelope_ver":1}]}
            """.utf8
        )
        let revokeResp = try decoder.decode(IdentityDeviceRevokeResponse.self, from: revokeJson)
        XCTAssertEqual(revokeResp.rotatedVaults.first?.vaultId, .appearanceWallboard)

        let linkTvJson = Data(
            """
            {"entry_hash_hex":"ee","tv_node_id_hex":"bb","vault_mask":1,"read_only":true}
            """.utf8
        )
        let linkTvResp = try decoder.decode(IdentityLinkTvResponse.self, from: linkTvJson)
        XCTAssertTrue(linkTvResp.readOnly)

        let recJson = Data(
            """
            {"srx_id":"srx-id-01","key_prefix":"SRX-RK1-ABCD","pk_rec_x25519_hex":"ff","min_envelope_ver":1,"warning":"keep offline"}
            """.utf8
        )
        let recResp = try decoder.decode(IdentityRecoveryExportResponse.self, from: recJson)
        XCTAssertEqual(recResp.keyPrefix, "SRX-RK1-ABCD")
        XCTAssertEqual(recResp.minEnvelopeVer, 1)

        // Legacy string fallback decodes cleanly while encoding stays integer u8.
        let fallbackStatusJson = Data(
            """
            {"active":true,"srx_id":"srx-id-01","egress_tier":"LanVpnMesh","device_count":1,"revoked_count":0,"vault_epochs":[{"vault_id":"Workspace","current_epoch":1,"envelope_ver":1}]}
            """.utf8
        )
        let fallbackStatus = try decoder.decode(IdentityStatusResponse.self, from: fallbackStatusJson)
        XCTAssertEqual(fallbackStatus.egressTier, .lanVpnMesh)
        XCTAssertEqual(fallbackStatus.vaultEpochs[0].vaultId, .workspace)

        // Outbound JSON payload builders emit exact serde_repr integer numbers (not strings).
        let addBody = GatewayClient.identityDeviceAddBody(
            nodeIdHex: "aa",
            deviceLabel: "iPhone",
            surfaceKind: .mobile,
            vaultMask: 3
        )
        let addData = try JSONSerialization.data(withJSONObject: addBody)
        let addObj = try JSONSerialization.jsonObject(with: addData) as? [String: Any]
        XCTAssertTrue(addObj?["surface_kind"] is NSNumber)
        XCTAssertFalse(addObj?["surface_kind"] is String)
        XCTAssertEqual((addObj?["surface_kind"] as? NSNumber)?.intValue, 5)
        XCTAssertEqual((addObj?["vault_mask"] as? NSNumber)?.intValue, 3)

        let syncBody = GatewayClient.identityVaultSyncBody(
            vaultId: .workspace,
            actorSurface: .mobile,
            writeIntent: true
        )
        let syncData = try JSONSerialization.data(withJSONObject: syncBody)
        let syncObj = try JSONSerialization.jsonObject(with: syncData) as? [String: Any]
        XCTAssertTrue(syncObj?["vault_id"] is NSNumber)
        XCTAssertEqual((syncObj?["vault_id"] as? NSNumber)?.intValue, 1)
        XCTAssertTrue(syncObj?["actor_surface"] is NSNumber)
        XCTAssertEqual((syncObj?["actor_surface"] as? NSNumber)?.intValue, 5)
        XCTAssertEqual(syncObj?["write_intent"] as? Bool, true)

        // TV kiosk mode rejects all 6 mutating identity RPCs before network I/O.
        let kiosk = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: true)
        do {
            _ = try await kiosk.initIdentity(deviceLabel: "TV")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.unlinkIdentity()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.addIdentityDevice(nodeIdHex: "aa", deviceLabel: "TV")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.revokeIdentityDevice(nodeIdHex: "aa")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.linkTvDevice(pairingCode: "123456", deviceLabel: "TV")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.syncIdentityVaults()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.rotateIdentityRecovery(newPkRecX25519Hex: "aa", minEnvelopeVer: 2)
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.purgeIdentityVaultChunk(vaultEpoch: 1, chunkHashHex: "bb")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.applyIdentityPolicyVault(vaultEpoch: 1, policyDigestHex: "cc")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }

        // ADR-0027 v0.3.0 Vault 2..=4 and FailureCode 6..=9 wire decoding and response DTOs.
        XCTAssertEqual(try decoder.decode(IdentityVaultId.self, from: Data("2".utf8)), .securityPolicy)
        XCTAssertEqual(try decoder.decode(IdentityVaultId.self, from: Data("3".utf8)), .secrets)
        XCTAssertEqual(try decoder.decode(IdentityVaultId.self, from: Data("4".utf8)), .historyMemory)
        XCTAssertEqual(try decoder.decode(IdentityFailureCode.self, from: Data("6".utf8)), .approvalReceiptRequired)
        XCTAssertEqual(try decoder.decode(IdentityFailureCode.self, from: Data("7".utf8)), .attestationRequired)
        XCTAssertEqual(try decoder.decode(IdentityFailureCode.self, from: Data("8".utf8)), .secretLeakBlocked)
        XCTAssertEqual(try decoder.decode(IdentityFailureCode.self, from: Data("9".utf8)), .purgedChunkRejected)

        let rotResp = try decoder.decode(
            IdentityRecoveryRotateResponse.self,
            from: Data(#"{"entry_hash_hex":"aa","new_pk_rec_x25519_hex":"bb","min_envelope_ver":2,"rotation_checklist":["Rotate openai"]}"#.utf8)
        )
        XCTAssertEqual(rotResp.minEnvelopeVer, 2)
        XCTAssertEqual(rotResp.rotationChecklist, ["Rotate openai"])

        let purgeResp = try decoder.decode(
            IdentityVaultPurgeChunkResponse.self,
            from: Data(#"{"purged":true,"chunk_hash_hex":"cc","vault_epoch":1,"purged_ns":42}"#.utf8)
        )
        XCTAssertTrue(purgeResp.purged)
        XCTAssertEqual(purgeResp.purgedNs, 42)

        let policyResp = try decoder.decode(
            IdentityPolicyApplyResponse.self,
            from: Data(#"{"applied":false,"vault_epoch":1,"failure_code":6}"#.utf8)
        )
        XCTAssertFalse(policyResp.applied)
        XCTAssertEqual(policyResp.failureCode, .approvalReceiptRequired)
        XCTAssertEqual(policyResp.failureCodeDisplayName, "ID_APPROVAL_RECEIPT_REQUIRED")

        let policyBody = try GatewayClient.identityPolicyApplyBody(
            vaultEpoch: 1,
            policyDigestHex: "dd",
            approvalReceiptJson: nil
        )
        XCTAssertEqual((policyBody["vault_epoch"] as? NSNumber)?.uint64Value, 1)

        // ADR-0031 v0.4.0 failure codes 10..=12, federation kind, DTOs, and TvKiosk guards.
        XCTAssertEqual(try decoder.decode(IdentityFailureCode.self, from: Data("10".utf8)), .envelopeDowngradeRejected)
        XCTAssertEqual(try decoder.decode(IdentityFailureCode.self, from: Data("11".utf8)), .federationTokenInvalid)
        XCTAssertEqual(try decoder.decode(IdentityFailureCode.self, from: Data("12".utf8)), .profileIsolationViolation)
        XCTAssertEqual(try decoder.decode(IdentityFederationKind.self, from: Data("2".utf8)), .didWeb)

        let fedList = try decoder.decode(
            IdentityFederationListResponse.self,
            from: Data(#"{"bindings":[{"attestation_id_hex":"aa","kind":1,"issuer":"https://idp.example.com","subject":"alice","audience":"sharbh-cli","jwks_kid":"k1","did_web":null,"issued_ns":10,"expires_ns":20,"revoked":false}]}"#.utf8)
        )
        XCTAssertEqual(fedList.bindings.count, 1)
        XCTAssertEqual(fedList.bindings[0].kind, .oidcJwks)

        let profList = try decoder.decode(
            IdentityProfileListResponse.self,
            from: Data(#"{"profiles":[{"slug":"default","active":true,"is_default":true}]}"#.utf8)
        )
        XCTAssertEqual(profList.profiles.first?.slug, "default")

        do {
            _ = try await kiosk.bindIdentityFederation(
                jwt: "a.b.c",
                jwksJson: "{}",
                expectedIssuer: "https://idp.example.com",
                expectedAudience: "sharbh-cli"
            )
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.revokeIdentityFederation(attestationIdHex: "aa")
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.identityDevices()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.exportIdentityRecovery()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.listIdentityFederation()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await kiosk.listIdentityProfiles()
            XCTFail("Expected readOnlyTvKiosk error")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
    }

    func testAppearanceBridgeRoundTripDensityTvLockAndThemeCatalog() throws {
        let bridge = SrxMobileBridge()
        let initial = try bridge.getAppearance()
        XCTAssertEqual(initial.themeSlug, "sharbh-dark")
        XCTAssertTrue(initial.isDark)
        XCTAssertFalse(initial.cvdSafe)
        XCTAssertEqual(initial.density, .normal)
        XCTAssertEqual(initial.fidelityU8, 3)
        XCTAssertEqual(initial.cardRadiusPx, 12)
        XCTAssertEqual(initial.controlRadiusPx, 10)
        XCTAssertEqual(initial.innerRadiusPx, 7)
        XCTAssertEqual(initial.badgeRadiusPx, 6)
        XCTAssertGreaterThanOrEqual(initial.touchTargetIosPt, 44)
        XCTAssertGreaterThanOrEqual(initial.touchTargetAndroidDp, 48)
        XCTAssertGreaterThanOrEqual(initial.tvTouchTargetPt, 64)

        let compact = try bridge.setAppearance(
            themeSlug: "patra-light",
            cvdSafe: true,
            density: .compact,
            fidelityU8: nil
        )
        XCTAssertEqual(compact.themeSlug, "patra-light")
        XCTAssertFalse(compact.isDark)
        XCTAssertTrue(compact.cvdSafe)
        XCTAssertEqual(compact.density, .compact)
        XCTAssertEqual(compact.fidelityU8, 3)
        XCTAssertLessThan(compact.densityCardPadPx, initial.densityCardPadPx)
        XCTAssertGreaterThanOrEqual(compact.touchTargetIosPt, 44)

        let colors = SrxThemeColors.fromAppearance(compact)
        XCTAssertFalse(colors.isDark)
        XCTAssertEqual(colors.backgroundHex, compact.bgCanvasRgba >> 8)
        XCTAssertEqual(colors.capsuleCedarBgRgba, compact.capsuleCedarBgRgba)

        let themes = try bridge.listThemes()
        XCTAssertEqual(themes.count, 64)
        let hcMatches = themes.filter {
            $0.matches(query: "", groupFilter: .trinity, polarityFilter: .highContrast)
        }
        XCTAssertEqual(hcMatches.count, 2)
        let communityMatches = themes.filter {
            $0.matches(query: "", groupFilter: .community, polarityFilter: .all)
        }
        XCTAssertEqual(communityMatches.count, 40)

        // TV kiosk locks Comfortable density and rejects mutation.
        let tvBridge = SrxMobileBridge()
        try tvBridge.setSurface(tvKiosk: true)
        let tvInitial = try tvBridge.getAppearance()
        XCTAssertEqual(tvInitial.density, .comfortable)
        XCTAssertEqual(tvInitial.fidelityU8, 2)
        XCTAssertEqual(tvInitial.cardRadiusPx, 8)
        XCTAssertEqual(tvInitial.controlRadiusPx, 8)
        XCTAssertEqual(tvInitial.innerRadiusPx, 5)
        XCTAssertEqual(tvInitial.badgeRadiusPx, 4)
        XCTAssertEqual(tvInitial.tvTouchTargetPt, 64)
        XCTAssertThrowsError(
            try tvBridge.setAppearance(
                themeSlug: "patra-light",
                cvdSafe: true,
                density: .compact,
                fidelityU8: 4
            )
        )
    }

    func testQuickCommandPaletteFilterAndApplyPatchKioskGuard() async throws {
        XCTAssertEqual(QuickCommandPalette.filter("").count, 7)
        XCTAssertEqual(QuickCommandPalette.filter("roam").map(\.id), ["roam"])
        XCTAssertEqual(QuickCommandPalette.filter("quota").map(\.id), ["quota"])
        XCTAssertEqual(QuickCommandPalette.filter("diff").map(\.id), ["diff"])

        let data = #"{"ok":true,"applied":true,"worktree_id":"wt-1"}"#.data(using: .utf8)!
        let resp = try JSONDecoder().decode(ApplyPatchResp.self, from: data)
        XCTAssertEqual(resp, ApplyPatchResp(ok: true, applied: true, worktreeId: "wt-1"))

        let kiosk = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: true)
        do {
            _ = try await kiosk.applyWorktreePatch(worktreeId: "wt-1", patch: "--- a/x\n+++ b/x\n", checkOnly: false)
            XCTFail("TV kiosk must reject apply-patch")
        } catch {
            XCTAssertTrue(true)
        }
    }

    func testTerminalExtraKeysAndHostConnectionLabel() {
        XCTAssertEqual(TerminalExtraKeys.all.count, 8)
        XCTAssertEqual(TerminalExtraKeys.all.first?.label, "Esc")
        XCTAssertEqual(TerminalExtraKeys.all.first?.sequence, "\u{1B}")
        XCTAssertEqual(TerminalExtraKeys.all.last?.label, "→")
        XCTAssertEqual(TerminalExtraKeys.all.last?.sequence, "\u{1B}[C")

        let connected = TerminalExtraKeys.hostConnectionLabel(
            baseUrl: "https://relay.example.com:8443",
            connected: true,
            rttMs: 18
        )
        XCTAssertEqual(connected, "Connected · 18ms · Proxied via relay.example.com")

        let offline = TerminalExtraKeys.hostConnectionLabel(
            baseUrl: "https://relay.example.com:8443",
            connected: false
        )
        XCTAssertEqual(offline, "Host offline — Retry · relay.example.com")
    }

    func testQuotaPoolWireDecodingAndTvKioskGuard() async throws {
        let json = """
        {"quota_revision":4,"active_provider":"openai","active_account_fp":"a1b2c3d4e5f6","quarantined_accounts":0,"draining_accounts":1,"windows":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":true,"limit_requests":100,"remaining_requests":25,"limit_tokens":1000,"remaining_tokens":250,"reset_at_ns":null,"staleness_ms":10,"updated_ns":100}]}
        """.data(using: .utf8)!
        let q = try JSONDecoder().decode(QuotaSummaryDto.self, from: json)
        XCTAssertEqual(q.quotaRevision, 4)
        XCTAssertEqual(q.windows.first?.source, "official_header")

        let nowNs: Int64 = 1_000_000_000
        XCTAssertNil(QuotaFormatting.formatDurationRemaining(targetNs: nowNs, nowNs: nowNs))
        XCTAssertEqual(QuotaFormatting.formatDurationRemaining(targetNs: nowNs + 840_000_000_000, nowNs: nowNs), "14m 0s")
        let poolJson = """
        {"quota_revision":4,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":true,"reason_code":"429_rate_limit","consecutive_faults":2,"weight":100,"token_epoch":1,"cooldown_until_ns":841000000000,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let pool = try JSONDecoder().decode(PoolStatusDto.self, from: poolJson)
        let fault = QuotaFormatting.accountFaultSummary(pool.accounts[0], nowNs: nowNs)
        XCTAssertTrue(fault.contains("faults 2/3"))
        XCTAssertTrue(fault.contains("429_rate_limit"))
        XCTAssertTrue(fault.contains("cooldown 14m 0s"))
        let exhausted = QuotaFormatting.poolExhaustionSummary(pool: pool, summary: q, nowNs: nowNs)
        XCTAssertTrue(exhausted?.contains("All 1 accounts unavailable") == true)
        XCTAssertTrue(exhausted?.contains("1 cooldown") == true)

        let expiredCdJson = """
        {"quota_revision":4,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":false,"reason_code":"429_rate_limit","consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":1000000000,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let expiredCdPool = try JSONDecoder().decode(PoolStatusDto.self, from: expiredCdJson)
        XCTAssertEqual(QuotaFormatting.effectiveAccountStatus(expiredCdPool.accounts[0], nowNs: nowNs), "healthy")
        XCTAssertNil(QuotaFormatting.poolExhaustionSummary(pool: expiredCdPool, summary: q, nowNs: nowNs))

        let healthyPoolJson = """
        {"quota_revision":5,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"healthy","draining":false,"reason_code":null,"consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let healthyPool = try JSONDecoder().decode(PoolStatusDto.self, from: healthyPoolJson)
        XCTAssertNil(QuotaFormatting.poolExhaustionSummary(pool: healthyPool, summary: q, nowNs: nowNs))

        let mixedSummaryJson = """
        {"quota_revision":6,"active_provider":"openai","active_account_fp":"a1b2c3d4e5f6","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":0,"limit_tokens":1000,"remaining_tokens":0,"reset_at_ns":3601000000000,"staleness_ms":10,"updated_ns":1000000000},{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_7d","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":50,"limit_tokens":1000,"remaining_tokens":500,"reset_at_ns":null,"staleness_ms":10,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let mixedSummary = try JSONDecoder().decode(QuotaSummaryDto.self, from: mixedSummaryJson)
        let mixedExhausted = QuotaFormatting.poolExhaustionSummary(pool: healthyPool, summary: mixedSummary, nowNs: nowNs)
        XCTAssertTrue(mixedExhausted?.contains("All 1 accounts unavailable") == true)
        XCTAssertTrue(mixedExhausted?.contains("earliest reset in") == true)

        let reauthPoolJson = """
        {"quota_revision":7,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"auth_expired","draining":false,"reason_code":"401_expired","consecutive_faults":1,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let reauthPool = try JSONDecoder().decode(PoolStatusDto.self, from: reauthPoolJson)
        let reauthExhausted = QuotaFormatting.poolExhaustionSummary(pool: reauthPool, summary: nil, nowNs: nowNs)
        XCTAssertTrue(reauthExhausted?.contains("1 re-auth") == true)

        let expiredSummaryJson = """
        {"quota_revision":7,"active_provider":"openai","active_account_fp":"a1b2c3d4e5f6","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":0,"limit_tokens":1000,"remaining_tokens":0,"reset_at_ns":1000000000,"staleness_ms":10,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let expiredSummary = try JSONDecoder().decode(QuotaSummaryDto.self, from: expiredSummaryJson)
        XCTAssertNil(QuotaFormatting.poolExhaustionSummary(pool: healthyPool, summary: expiredSummary, nowNs: nowNs))

        let quarantinedPoolJson = """
        {"quota_revision":7,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"quarantined","draining":false,"reason_code":"policy","consecutive_faults":3,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let quarantinedPool = try JSONDecoder().decode(PoolStatusDto.self, from: quarantinedPoolJson)
        let quarantinedExhausted = QuotaFormatting.poolExhaustionSummary(pool: quarantinedPool, summary: mixedSummary, nowNs: nowNs)
        XCTAssertTrue(quarantinedExhausted?.contains("1 quarantined") == true)
        XCTAssertFalse(quarantinedExhausted?.contains("earliest reset") == true)

        let rotPoolJson = """
        {"quota_revision":8,"accounts":[{"account_fp":"a1b2c3d4e5f6","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"auth_expired","draining":false,"reason_code":null,"consecutive_faults":1,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000},{"account_fp":"bbbbbbbbbbbb","provider":"openai","handle_label":"backup","auth_kind":"oauth","trust_ring":"org_zdr","status":"healthy","draining":false,"reason_code":null,"consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":null,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let rotPool = try JSONDecoder().decode(PoolStatusDto.self, from: rotPoolJson)
        let rotSummaryJson = """
        {"quota_revision":8,"active_provider":"openai","active_account_fp":"bbbbbbbbbbbb","quarantined_accounts":0,"draining_accounts":0,"windows":[]}
        """.data(using: .utf8)!
        let rotSummary = try JSONDecoder().decode(QuotaSummaryDto.self, from: rotSummaryJson)
        let seed = QuotaFormatting.detectRotation(previous: nil, summary: q, pool: rotPool)
        XCTAssertNil(seed.notice)
        let rotated = QuotaFormatting.detectRotation(previous: seed.nextActive, summary: rotSummary, pool: rotPool)
        XCTAssertEqual(rotated.notice?.fromAccountFp, "a1b2c3d4e5f6")
        XCTAssertEqual(rotated.notice?.toAccountFp, "bbbbbbbbbbbb")
        XCTAssertEqual(rotated.notice?.trigger, "401 re-auth required")

        let crossSummaryJson = """
        {"quota_revision":9,"active_provider":"anthropic","active_account_fp":"cccccccccccc","quarantined_accounts":0,"draining_accounts":0,"windows":[]}
        """.data(using: .utf8)!
        let crossSummary = try JSONDecoder().decode(QuotaSummaryDto.self, from: crossSummaryJson)
        let crossRotated = QuotaFormatting.detectRotation(previous: rotated.nextActive, summary: crossSummary, pool: rotPool)
        XCTAssertEqual(crossRotated.notice?.provider, "openai")
        XCTAssertEqual(crossRotated.notice?.toProvider, "anthropic")
        XCTAssertEqual(crossRotated.notice?.toAccountFp, "cccccccccccc")

        let kiosk = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: true)
        do {
            _ = try await kiosk.runPoolAction(action: "drain", provider: "openai", accountFp: "a1b2c3d4e5f6")
            XCTFail("TV kiosk must reject pool action")
        } catch {
            XCTAssertTrue(true)
        }
    }

    func testTvWallboardQuotaLineRespectsToggleAndExhaustion() throws {
        let nowNs: Int64 = 1_000_000_000
        let summaryJson = """
        {"quota_revision":4,"active_provider":"openai","active_account_fp":"fp1","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"fp1","provider":"openai","handle_label":"work","window_kind":"burst","billing_class":"quota_pack","trust_ring":"org_zdr","source":"local_ledger","draining":false,"limit_requests":null,"remaining_requests":null,"limit_tokens":null,"remaining_tokens":null,"reset_at_ns":null,"staleness_ms":0,"updated_ns":9999999999},{"account_fp":"fp1","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":40,"remaining_requests":30,"limit_tokens":null,"remaining_tokens":null,"reset_at_ns":null,"staleness_ms":10,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let summary = try JSONDecoder().decode(QuotaSummaryDto.self, from: summaryJson)

        let offline = QuotaFormatting.tvWallboardQuotaLine(
            summary: summary,
            pool: nil,
            connected: false,
            showTelemetry: true,
            nowNs: nowNs
        )
        XCTAssertNil(offline.alertBadge)
        XCTAssertNil(offline.line)

        let healthy = QuotaFormatting.tvWallboardQuotaLine(
            summary: summary,
            pool: nil,
            connected: true,
            showTelemetry: true,
            nowNs: nowNs
        )
        XCTAssertNil(healthy.alertBadge)
        XCTAssertEqual(healthy.line, "Quota: openai/work 75% left")

        let exhaustedPoolJson = """
        {"quota_revision":4,"accounts":[{"account_fp":"fp1","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":false,"reason_code":"429_rate_limit","consecutive_faults":2,"weight":100,"token_epoch":1,"cooldown_until_ns":601000000000,"updated_ns":1000000000}]}
        """.data(using: .utf8)!
        let exhaustedPool = try JSONDecoder().decode(PoolStatusDto.self, from: exhaustedPoolJson)
        XCTAssertTrue(exhaustedPool.sessionOverrides.isEmpty)
        let overridesPoolJson = Data(#"""
        {"quota_revision":6,"accounts":[],"session_overrides":[{"session_id":"sess-a","provider":"openai","account_fp":"fp1","scope":"pin_thread"},{"session_id":"sess-b","provider":"anthropic","account_fp":"fp2","scope":"next_turn"}]}
        """#.utf8)
        let overridesPool = try JSONDecoder().decode(PoolStatusDto.self, from: overridesPoolJson)
        XCTAssertEqual(overridesPool.sessionOverrides.count, 2)
        XCTAssertEqual(overridesPool.sessionOverrides[0].scope, "pin_thread")
        XCTAssertEqual(overridesPool.sessionOverrides[1].scope, "next_turn")
        let exhausted = QuotaFormatting.tvWallboardQuotaLine(
            summary: summary,
            pool: exhaustedPool,
            connected: true,
            showTelemetry: true,
            nowNs: nowNs
        )
        XCTAssertEqual(exhausted.alertBadge, "QUOTA ALERT")
        XCTAssertTrue(exhausted.line?.contains("Quota Exhausted: All 1 accounts unavailable") == true)

        let hidden = QuotaFormatting.tvWallboardQuotaLine(
            summary: summary,
            pool: exhaustedPool,
            connected: true,
            showTelemetry: false,
            nowNs: nowNs
        )
        XCTAssertNil(hidden.alertBadge)
        XCTAssertNil(hidden.line)

        let expiredJson = Data(#"""
        {"quota_revision":4,"active_provider":"openai","active_account_fp":"fp1","quarantined_accounts":0,"draining_accounts":0,"windows":[{"account_fp":"fp1","provider":"openai","handle_label":"work","window_kind":"rolling_5h","billing_class":"quota_pack","trust_ring":"org_zdr","source":"official_header","draining":false,"limit_requests":100,"remaining_requests":0,"limit_tokens":null,"remaining_tokens":null,"reset_at_ns":100,"staleness_ms":0,"updated_ns":100}]}
        """#.utf8)
        let expiredSummary = try JSONDecoder().decode(QuotaSummaryDto.self, from: expiredJson)
        XCTAssertTrue(QuotaFormatting.isWindowExpired(expiredSummary.windows[0], nowNs: nowNs))
        let elapsedCdPoolJson = Data(#"""
        {"quota_revision":5,"accounts":[{"account_fp":"fp1","provider":"openai","handle_label":"work","auth_kind":"oauth","trust_ring":"org_zdr","status":"cooldown","draining":false,"reason_code":null,"consecutive_faults":0,"weight":100,"token_epoch":1,"cooldown_until_ns":500,"updated_ns":100}]}
        """#.utf8)
        let elapsedCdPool = try JSONDecoder().decode(PoolStatusDto.self, from: elapsedCdPoolJson)
        let rotSummaryJson = Data(#"""
        {"quota_revision":5,"active_provider":"openai","active_account_fp":"fp2","quarantined_accounts":0,"draining_accounts":0,"windows":[]}
        """#.utf8)
        let rotSummary = try JSONDecoder().decode(QuotaSummaryDto.self, from: rotSummaryJson)
        let (elapsedNotice, _) = QuotaFormatting.detectRotation(
            previous: (provider: "openai", fp: "fp1", label: "work"),
            summary: rotSummary,
            pool: elapsedCdPool,
            nowNs: 1_000
        )
        XCTAssertEqual(elapsedNotice?.trigger, "pool rotation")
        let (activeCdNotice, _) = QuotaFormatting.detectRotation(
            previous: (provider: "openai", fp: "fp1", label: "work"),
            summary: rotSummary,
            pool: elapsedCdPool,
            nowNs: 400
        )
        XCTAssertEqual(activeCdNotice?.trigger, "rate-limit cooldown")
        let resetLine = QuotaFormatting.tvWallboardQuotaLine(
            summary: expiredSummary,
            pool: nil,
            connected: true,
            showTelemetry: true,
            nowNs: nowNs
        )
        XCTAssertNil(resetLine.alertBadge)
        XCTAssertEqual(resetLine.line, "Quota: openai/work reset")
    }

    func testTailPostcardSseChunkAndTerminalGridPatchRoundTrip() throws {
        let bridge = SrxMobileBridge()
        let chunk = Data("id: 7\nevent: approval\ndata: {\"req\":\"ok\"}\n\n".utf8)
        let applied = try bridge.ingestSseChunk(chunk)
        XCTAssertEqual(applied, SrxSseChunkApplied(lastSeq: 7, resyncRequired: false))

        for i in 0..<200 {
            let delta = Data("id: \(8 + i)\nevent: chat.node\ndata: {\"s\":\(i % 10),\"i\":\(i)}\n\n".utf8)
            _ = try bridge.ingestSseChunk(delta)
        }

        let resync = try bridge.ingestSseChunk(
            Data("event: resync_required\ndata: {\"reason\":\"ring_overflow\"}\n\n".utf8)
        )
        XCTAssertTrue(resync.resyncRequired)

        let termApplied = try bridge.applyTerminalGridPatch(
            sessionId: Array(repeating: 9, count: 16),
            rows: [
                SrxTerminalGridRow(row: 0, text: "ok\u{001B}]52;c;ZXZpbA==\u{0007}after"),
                SrxTerminalGridRow(row: 1, text: "a\u{001B}]52;c;ZXZpbDI=\u{001B}\\b"),
            ]
        )
        XCTAssertGreaterThanOrEqual(termApplied.lastSeq, 7)

        let first = try bridge.pollDecodedEvent()
        if case .approvalReady = first {
            // Expected high-priority lane.
        } else {
            XCTFail("Expected approvalReady first, got \(String(describing: first))")
        }

        var sawCleanTerm = false
        var deltaCount = 0
        while let ev = try bridge.pollDecodedEvent() {
            deltaCount += 1
            if case .terminalGridPatch(_, let rows) = ev {
                XCTAssertEqual(rows.count, 2)
                XCTAssertEqual(rows[0].text, "okafter")
                XCTAssertEqual(rows[1].text, "ab")
                sawCleanTerm = true
            }
        }
        XCTAssertTrue(sawCleanTerm)
        XCTAssertLessThanOrEqual(deltaCount, 64)
    }

    func testSseV2AndTerminalWsUseBearerAuthWithoutQueryToken() throws {
        let client = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "secret-tok")
        let sseReq = try client.makeSseV2Request(lastEventId: "42")
        XCTAssertEqual(sseReq.value(forHTTPHeaderField: "Authorization"), "Bearer secret-tok")
        XCTAssertEqual(sseReq.value(forHTTPHeaderField: "Last-Event-ID"), "42")
        XCTAssertEqual(sseReq.value(forHTTPHeaderField: "Accept"), "text/event-stream")
        let sseQuery = URLComponents(url: sseReq.url!, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(sseQuery.first(where: { $0.name == "protocol" })?.value, "v2")
        XCTAssertNil(sseQuery.first(where: { $0.name == "token" }))

        let wsReq = try client.makeTerminalWsRequest(sessionId: "sess-1")
        XCTAssertEqual(wsReq.value(forHTTPHeaderField: "Authorization"), "Bearer secret-tok")
        let wsQuery = URLComponents(url: wsReq.url!, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(wsQuery.first(where: { $0.name == "id" })?.value, "sess-1")
        XCTAssertNil(wsQuery.first(where: { $0.name == "token" }))
    }

    @MainActor
    func testMediaTempFilesWipedOnSuspendNowAndDeviceRevoked() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("srx-media-test-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: dir) }

        let fileA = dir.appendingPathComponent("preview-a.png")
        try Data([0x89, 0x50, 0x4E, 0x47]).write(to: fileA)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileA.path)

        let store = SharbhStore(baseUrl: "http://127.0.0.1:7840", token: "tok")
        store.registerMediaTempFile(fileA)
        store.handleLifecycle(.suspendNow)
        XCTAssertFalse(fm.fileExists(atPath: fileA.path))

        let fileB = dir.appendingPathComponent("preview-b.pdf")
        try Data("%PDF-1.7".utf8).write(to: fileB)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileB.path)
        store.registerMediaTempFile(fileB)
        store.handleDeviceRevoked()
        XCTAssertFalse(fm.fileExists(atPath: fileB.path))
        XCTAssertEqual(store.client.token, "")
    }

    func testPendingApprovalRecordBindingDecodeAndNonReversibleSummary() throws {
        let boundJson = """
        {"id":"ap-1","title":"Force push","scope":"git:force_push","status":"pending","session_id":"sess-1","thread_id":"thr-9","action_digest":"0123456789abcdef","action_risk":"Non-Reversible"}
        """.data(using: .utf8)!
        let bound = try JSONDecoder().decode(PendingApprovalRecord.self, from: boundJson)
        XCTAssertTrue(bound.isNonReversible)
        XCTAssertEqual(
            bound.bindingSummary,
            "id=ap-1 · thread=thr-9 · digest=0123456789abcdef · risk=Non-Reversible"
        )

        let legacyJson = """
        {"id":"ap-2","title":"Read status","scope":"fs:read","status":"pending","session_id":"sess-2"}
        """.data(using: .utf8)!
        let legacy = try JSONDecoder().decode(PendingApprovalRecord.self, from: legacyJson)
        XCTAssertNil(legacy.threadId)
        XCTAssertNil(legacy.actionDigest)
        XCTAssertNil(legacy.actionRisk)
        XCTAssertFalse(legacy.isNonReversible)
        XCTAssertEqual(
            legacy.bindingSummary,
            "id=ap-2 · thread=sess-2 · digest=none · risk=unspecified"
        )
    }

    func testOrcaGatewayMethodsEnforceTvKioskReadOnly() async {
        let client = GatewayClient(baseUrl: "http://127.0.0.1:1", token: "tok", tvKiosk: true)
        do {
            _ = try await client.checkInbox(runId: "r1", recipient: "@all", markRead: true)
            XCTFail("Expected readOnlyTvKiosk for checkInbox(markRead: true)")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.createWorktree(slug: "feat", cowSeed: true)
            XCTFail("Expected readOnlyTvKiosk for createWorktree")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.createTask(runId: "r1", title: "t")
            XCTFail("Expected readOnlyTvKiosk for createTask")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.updateTask(taskId: "t1", status: "blocked", note: "wait")
            XCTFail("Expected readOnlyTvKiosk for updateTask")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.startWorker(
                runId: "r1",
                taskId: "t1",
                agent: "claude",
                targetServer: "local",
                injectPrompt: "go"
            )
            XCTFail("Expected readOnlyTvKiosk for startWorker")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.finishWorker(
                taskId: "t1",
                dispatchId: "d1",
                outcome: "completed",
                summary: "ok"
            )
            XCTFail("Expected readOnlyTvKiosk for finishWorker")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            try await client.sendInbox(runId: "r1", sender: "ios", recipient: "@all", body: "hi")
            XCTFail("Expected readOnlyTvKiosk for sendInbox")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
        do {
            _ = try await client.createGate(runId: "r1", question: "ship?", options: ["approve"])
            XCTFail("Expected readOnlyTvKiosk for createGate")
        } catch {
            XCTAssertEqual(error as? GatewayError, .readOnlyTvKiosk)
        }
    }

    func testDispatchRecordDecodesWireShape() throws {
        let json = """
        {
          "dispatch_id": "disp-1",
          "run_id": "run-1",
          "task_id": "task-1",
          "worktree_id": "wt-1",
          "session_id": "sess-1",
          "agent": "claude",
          "depth": 1,
          "status": "dispatched",
          "summary": "running checks",
          "created_ns": 100,
          "settled_ns": null
        }
        """.data(using: .utf8)!
        let record = try JSONDecoder().decode(DispatchRecord.self, from: json)
        XCTAssertEqual(record.id, "disp-1")
        XCTAssertEqual(record.dispatchId, "disp-1")
        XCTAssertEqual(record.runId, "run-1")
        XCTAssertEqual(record.taskId, "task-1")
        XCTAssertEqual(record.worktreeId, "wt-1")
        XCTAssertEqual(record.sessionId, "sess-1")
        XCTAssertEqual(record.agent, "claude")
        XCTAssertEqual(record.depth, 1)
        XCTAssertEqual(record.status, "dispatched")
        XCTAssertEqual(record.summary, "running checks")
        XCTAssertEqual(record.createdNs, 100)
        XCTAssertNil(record.settledNs)
    }

    func testTvKioskMorphPolicyRespectsCriticalThermal30HzCap() {
        let critical = SrxMorphPolicy.evaluate(
            mode: .auto,
            telemetry: SrxMorphTelemetry(
                refreshHz: 120,
                lowPowerMode: false,
                thermal: .critical,
                reduceMotion: false,
                tvKiosk: true
            )
        )
        XCTAssertEqual(critical.targetRefreshHz, 30)

        let nominal = SrxMorphPolicy.evaluate(
            mode: .auto,
            telemetry: SrxMorphTelemetry(
                refreshHz: 120,
                lowPowerMode: false,
                thermal: .nominal,
                reduceMotion: false,
                tvKiosk: true
            )
        )
        XCTAssertEqual(nominal.targetRefreshHz, 60)
    }

    func testPlanGraphRespUtf8PreservationDangerousLinesAndEdgeCap() {
        let dangerous = """
        flowchart TD
        A["शरभ — 日本語 🦀"] --> B["OK"]
        click\tA "https://evil.example"
        style\tA fill:#fff
        %%{init: {'securityLevel':'loose'}}%%
        C["x"] --> D["h r e f = x"]
        E["java script:alert(1)"]
        F["vbscript:x"]
        G["data:text/html,x"]
        H["onclick=1"]
        I["onerror=1"]
        J --> K > evil
        """
        let dag = PlanGraphResp(mermaid: dangerous).parseDag()
        XCTAssertEqual(dag.nodes.first(where: { $0.id == "A" })?.label, "शरभ — 日本語 🦀")
        XCTAssertFalse(dag.sanitizedMermaid.contains("click\t"))
        XCTAssertFalse(dag.sanitizedMermaid.contains("style\t"))
        XCTAssertFalse(dag.sanitizedMermaid.contains("%%{"))
        XCTAssertFalse(dag.sanitizedMermaid.contains("h r e f"))
        XCTAssertFalse(dag.sanitizedMermaid.contains("java script:"))
        XCTAssertFalse(dag.sanitizedMermaid.contains("vbscript:"))
        XCTAssertFalse(dag.sanitizedMermaid.contains("data:text/html"))
        XCTAssertFalse(dag.sanitizedMermaid.contains("onclick="))
        XCTAssertFalse(dag.sanitizedMermaid.contains("onerror="))
        XCTAssertFalse(dag.sanitizedMermaid.contains(" > evil"))

        let manyEdges = (["flowchart TD"] + (0..<1_200).map { _ in "A --> B" }).joined(separator: "\n")
        let capped = PlanGraphResp(mermaid: manyEdges).parseDag()
        XCTAssertEqual(capped.edges.count, PlanGraphResp.maxEdges)
    }

    @MainActor
    func testStoreReorderPinsOutOfBoundsAndDecideApprovalDelimiterGuard() async {
        let store = SharbhStore(baseUrl: "http://127.0.0.1:1", token: "tok", tvKiosk: false)
        store.pinnedIds = ["only-pin"]

        await store.reorderPins(fromOffsets: IndexSet([99]), toOffset: 0)
        XCTAssertEqual(store.pinnedIds, ["only-pin"])

        await store.reorderPins(fromOffsets: IndexSet([0, 99]), toOffset: 50)
        XCTAssertEqual(store.pinnedIds, ["only-pin"])

        for badId in ["bad|id", "bad\nid", ""] {
            store.lastErrorMessage = nil
            await store.decideApproval(id: badId, allow: false, requireBiometric: false)
            XCTAssertEqual(store.lastErrorMessage, "Invalid approval ID")
        }
    }

    func testKeychainRejectsEmptyAccount() {
        let store = SrxKeychainStore(service: "dev.sharbh.app.test", keyTag: "dev.sharbh.app.test.p256")
        XCTAssertThrowsError(try store.storeToken(account: "", token: "tok")) { err in
            guard case SrxSecurityError.keychainStatus(errSecParam) = err else {
                return XCTFail("Expected errSecParam, got \(err)")
            }
        }
        XCTAssertThrowsError(try store.readToken(account: "")) { err in
            guard case SrxSecurityError.keychainStatus(errSecParam) = err else {
                return XCTFail("Expected errSecParam, got \(err)")
            }
        }
        XCTAssertThrowsError(try store.deleteToken(account: "")) { err in
            guard case SrxSecurityError.keychainStatus(errSecParam) = err else {
                return XCTFail("Expected errSecParam, got \(err)")
            }
        }
    }

    func testNotificationServiceVarintRejectsOverflow() {
        var cursor = 0
        let maxBytes = Data([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01])
        XCTAssertEqual(SrxPushNotificationProcessor.readVarint(from: maxBytes, cursor: &cursor), UInt64.max)
        XCTAssertEqual(cursor, 10)

        cursor = 0
        let overflowBytes = Data([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02])
        XCTAssertNil(SrxPushNotificationProcessor.readVarint(from: overflowBytes, cursor: &cursor))

        cursor = 0
        let continuationBytes = Data([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x81, 0x00])
        XCTAssertNil(SrxPushNotificationProcessor.readVarint(from: continuationBytes, cursor: &cursor))

        cursor = 0
        let truncatedBytes = Data([0x80])
        XCTAssertNil(SrxPushNotificationProcessor.readVarint(from: truncatedBytes, cursor: &cursor))
    }

    func testValidateSelfHostedDeltaRelayAndCleanBaseHardening() {
        let gw = GatewayClient(baseUrl: "https://gw.example.com///", token: "")
        XCTAssertEqual(gw.cleanBase, "https://gw.example.com")

        XCTAssertEqual(
            try? GatewayClient.validateSelfHostedDeltaRelay("https://relay.example.com"),
            "https://relay.example.com"
        )
        let badUrls = [
            "https://relay..example.com",
            "https://relay.example.com/\u{3164}",
            "https://relay.example.com/\u{00AD}",
            "https://relay.example.com/\u{034F}",
            "https://relay.example.com/\u{2028}",
            "https://relay.example.com/\u{E0001}",
        ]
        for bad in badUrls {
            XCTAssertThrowsError(try GatewayClient.validateSelfHostedDeltaRelay(bad), "Expected rejection for \(bad)")
        }
    }

    func testMobileChromeScrollCollapseLeftEdgeExclusionAndZone0Lock() {
        XCTAssertEqual(srxMobileLeftEdgeOsExclusionPt, 24)
        XCTAssertEqual(srxMobileIosMinTouchTargetPt, 44)
        XCTAssertEqual(srxMobileAndroidMinTouchTargetDp, 48)
        XCTAssertFalse(SrxMobileChromeScrollState.acceptsRevealDrag(startXPt: 0))
        XCTAssertFalse(SrxMobileChromeScrollState.acceptsRevealDrag(startXPt: 23.5))
        XCTAssertTrue(SrxMobileChromeScrollState.acceptsRevealDrag(startXPt: 24))

        XCTAssertEqual(SrxChromePosture.parse("QUIET"), .quiet)
        XCTAssertNil(SrxChromePosture.parse("pinned\u{202E}"))
        XCTAssertNil(SrxChromePosture.parse("canvas\u{0007}"))
        XCTAssertNil(SrxChromePosture.parse("bogus"))

        var state = SrxMobileChromeScrollState()
        XCTAssertEqual(state.posture, .canvas)
        XCTAssertTrue(state.barsCollapsed)

        // INV-SURF-02: repo-level override rejected fail-closed.
        XCTAssertFalse(state.setPosture(.pinned, fromRepoConfig: true))
        XCTAssertTrue(state.repoOverrideRejected)
        XCTAssertEqual(state.posture, .canvas)

        // Pull up reveals, scroll down collapses.
        XCTAssertFalse(state.onScrollDelta(-24))
        XCTAssertTrue(state.onScrollDelta(32))

        // VER-SURF-27: active Zone-0 SafetyCapsule prevents collapse unconditionally.
        state.setZone0Active(true)
        XCTAssertFalse(state.barsCollapsed)
        XCTAssertFalse(state.onScrollDelta(120))

        state.setZone0Active(false)
        XCTAssertTrue(state.onScrollDelta(16))

        XCTAssertTrue(state.setPosture(.pinned))
        XCTAssertFalse(state.repoOverrideRejected)
        XCTAssertFalse(state.onScrollDelta(80))
    }

    func testHostDiscoveryDtosPostcardTagsAndKioskGuards() async throws {
        let statusJson = Data("""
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
        """.utf8)
        let status = try JSONDecoder().decode(HostDiscoveryStatusDto.self, from: statusJson)
        XCTAssertEqual(status.discoveryEpoch, 7)
        XCTAssertEqual(status.defaults.pathEntries.count, 2)
        XCTAssertEqual(status.defaults.proxyHints.first?.credentialsStripped, true)
        XCTAssertEqual(status.accounts.first?.provider, "anthropic")

        let explainJson = Data("""
        {
          "entries": [
            {"key": "path", "value_redacted": "/usr/bin", "source": 1}
          ]
        }
        """.utf8)
        let explain = try JSONDecoder().decode(ConfigExplainRespDto.self, from: explainJson)
        XCTAssertEqual(explain.entries.first?.sourceLabel, "host-detected")

        let snap = SrxHostDiscoverySnapshot(
            discoveryEpoch: 7,
            probeStage: "FullReady",
            pathEntryCount: 2,
            sshKeyCount: 1,
            proxyHintCount: 1,
            gitIdentityPresent: true,
            accounts: [
                SrxHostDiscoveryAccount(
                    accountFp: "fp-claude",
                    provider: "anthropic",
                    handleLabel: "work",
                    observed: "ActiveLocal",
                    verdict: "Allowed",
                    usageSource: "none"
                )
            ]
        )
        let syncBytes = SrxTailPostcardCodec.encodeSyncHostDiscovery(snap)
        XCTAssertEqual(syncBytes.first, 39)
        let getBytes = SrxTailPostcardCodec.encodeGetHostDiscovery()
        XCTAssertEqual(getBytes, Data([40]))

        let bridge = SrxMobileBridge()
        let updated = try bridge.syncHostDiscovery(snap)
        XCTAssertEqual(updated, SrxHostDiscoveryUpdated(discoveryEpoch: 7, accountCount: 1))
        let ev = try bridge.pollDecodedEvent()
        XCTAssertEqual(ev, .hostDiscoveryEpochChanged(discoveryEpoch: 7, accountCount: 1))
        let loaded = try bridge.getHostDiscovery()
        XCTAssertEqual(loaded, snap)

        let kiosk = GatewayClient(baseUrl: "http://127.0.0.1:7840", token: "tok", tvKiosk: true)
        do {
            _ = try await kiosk.fetchHostDiscoveryStatus()
            XCTFail("expected tvKiosk rejection for fetchHostDiscoveryStatus")
        } catch {}
        do {
            _ = try await kiosk.rescanHostDiscovery()
            XCTFail("expected tvKiosk rejection for rescanHostDiscovery")
        } catch {}
        do {
            _ = try await kiosk.explainConfig(keys: ["path"])
            XCTFail("expected tvKiosk rejection for explainConfig")
        } catch {}
        do {
            _ = try await kiosk.fetchHostUsageRollup()
            XCTFail("expected tvKiosk rejection for fetchHostUsageRollup")
        } catch {}
        do {
            _ = try await kiosk.rescanHostUsageRollup()
            XCTFail("expected tvKiosk rejection for rescanHostUsageRollup")
        } catch {}

        let urJson = Data(#"""
        {"enabled":true,"rollup_epoch":2,"scan_ms":1,"files_tracked":1,"bytes_read_total":128,"symlink_skips":0,"truncated_files":0,"providers":[{"provider":"anthropic","source_kind":"claude_jsonl","accuracy":"estimated","files_scanned":1,"lines_parsed":2,"lines_skipped":0,"input_tokens":100,"output_tokens":20,"cache_read_tokens":5,"cache_write_tokens":0,"reasoning_tokens":0,"request_count":1,"today_input_tokens":100,"today_output_tokens":20,"last_7d_input_tokens":100,"last_7d_output_tokens":20,"last_30d_input_tokens":100,"last_30d_output_tokens":20}],"models":[]}
        """#.utf8)
        let urDecoded = try JSONDecoder().decode(HostUsageRollupRespDto.self, from: urJson)
        XCTAssertTrue(urDecoded.enabled)
        XCTAssertEqual(urDecoded.providers.first?.provider, "anthropic")
        XCTAssertEqual(urDecoded.providers.first?.todayInputTokens, 100)
        XCTAssertTrue(SharbhStore.shouldRefreshUsageRollupForSseEvent(eventName: "host_usage_rollup.updated", tvKiosk: false))
        XCTAssertFalse(SharbhStore.shouldRefreshUsageRollupForSseEvent(eventName: "host_usage_rollup.updated", tvKiosk: true))
        XCTAssertFalse(SharbhStore.shouldRefreshUsageRollupForSseEvent(eventName: "quota.updated", tvKiosk: false))
        XCTAssertFalse(SharbhStore.shouldRefreshUsageRollupForSseEvent(eventName: nil, tvKiosk: false))
    }
}
