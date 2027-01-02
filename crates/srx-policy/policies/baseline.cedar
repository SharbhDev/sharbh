// Baseline Sharbh kernel invariants (specs/sandbox.md Section 3.2).

// Invariant 1: Hard-deny ForcePush for all non-human principals.
@id("inv-1-force-push-non-human")
forbid (
    principal,
    action == Srx::Action::"ForcePush",
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    principal is Srx::Peer
};

// Invariant: Block WorktreePush for all principals under AirgapLocal egress tier.
@id("inv-worktree-push-airgap-forbid")
forbid (
    principal,
    action == Srx::Action::"WorktreePush",
    resource
) when {
    context.axes.egressTier == "AirgapLocal"
};

// Invariant: WorktreePush requires a human User principal with explicit human approval.
@id("inv-worktree-push-human-approval")
forbid (
    principal,
    action == Srx::Action::"WorktreePush",
    resource
) when {
    !(principal is Srx::User) || !context.humanApproved
};

// Invariant 2: Hard-block DarkFactory paired with SandboxTier 3 without verified override.
@id("inv-2-dark-factory-tier3")
forbid (
    principal,
    action,
    resource
) when {
    context.axes.autonomyMode == "DarkFactory" &&
    context.axes.sandboxTier == "Tier3WorktreeOnly" &&
    !context.hasVerifiedTier3Override
};

// Invariant 3: Block tainted high-risk egress and tool actions without receipt or approval.
@id("inv-3-tainted-egress-and-tools")
forbid (
    principal,
    action in [
        Srx::Action::"EgressHttp",
        Srx::Action::"WorktreePush",
        Srx::Action::"CallMcp",
        Srx::Action::"CallA2a",
        Srx::Action::"InvokeTool",
        Srx::Action::"InjectSecret",
        Srx::Action::"FetchBlob",
        Srx::Action::"SeedBlob",
        Srx::Action::"BundleExport",
        Srx::Action::"ProximitySync",
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"AcceptMeshJob",
        Srx::Action::"OffloadInference",
        Srx::Action::"PairMeshPeer",
        Srx::Action::"ServeInferenceShard"
    ],
    resource
) when {
    context.actionConsumesTaintedInput &&
    !(context.targetIsPinnedLlmProvider && context.actionRisk == 3) &&
    !context.humanApproved &&
    !context.declassified
};

// Invariant 3a: Forbid secret injection outside pinned allowlist endpoints.
@id("inv-3a-unpinned-secret-inject")
forbid (
    principal,
    action == Srx::Action::"InjectSecret",
    resource
) when {
    !context.pinnedAllowlistMatch
};

// Invariant 3b: Block tainted ExecCommand and InstallPlugin in all egress tiers.
@id("inv-3b-tainted-exec-or-install")
forbid (
    principal,
    action in [
        Srx::Action::"ExecCommand",
        Srx::Action::"StartTaskEnvironment",
        Srx::Action::"InstallPlugin"
    ],
    resource
) when {
    context.actionConsumesTaintedInput &&
    !context.humanApproved &&
    !context.declassified
};

// Invariant 3c: Protect instruction, build, and plan paths from tainted writes and plan mutations.
@id("inv-3c-protected-path-write")
forbid (
    principal,
    action in [Srx::Action::"WriteFile", Srx::Action::"MutatePlan", Srx::Action::"InlineEdit"],
    resource
) when {
    context.actionConsumesTaintedInput &&
    context.protectedPath &&
    !context.humanApproved &&
    !context.declassified
};

// Invariant 3d: Block Peer raw prompt reads unless RoomShared and ScrubStatus::Clean.
@id("inv-3d-peer-provenance-read")
forbid (
    principal is Srx::Peer,
    action == Srx::Action::"ReadProvenance",
    resource
) when {
    !context.roomShared || !context.scrubbedClean
};

// Invariant 3e: Only User or verified non-TvKiosk Peer may dispatch plan tasks, pinned to a DeclassificationReceipt.
@id("inv-3e-plan-dispatch-non-human")
forbid (
    principal,
    action == Srx::Action::"DispatchPlanTask",
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin
};

@id("inv-3e-plan-dispatch-receipt")
forbid (
    principal,
    action == Srx::Action::"DispatchPlanTask",
    resource
) when {
    !context.declassified
};

// Invariant 4: Forbid voice-only confirmation for ExternalMutation or higher risk actions.
@id("inv-4-voice-only-mutation")
forbid (
    principal,
    action in [
        Srx::Action::"ExecCommand",
        Srx::Action::"StartTaskEnvironment",
        Srx::Action::"InstallPlugin",
        Srx::Action::"EgressHttp",
        Srx::Action::"InjectSecret",
        Srx::Action::"ForcePush",
        Srx::Action::"PromoteTier",
        Srx::Action::"ConfirmDestructive",
        Srx::Action::"MutatePlan",
        Srx::Action::"DispatchPlanTask",
        Srx::Action::"FetchBlob",
        Srx::Action::"SeedBlob",
        Srx::Action::"BundleExport",
        Srx::Action::"BundleImport",
        Srx::Action::"BundlePromote",
        Srx::Action::"ProximitySync",
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"AcceptMeshJob",
        Srx::Action::"OffloadInference",
        Srx::Action::"PairMeshPeer",
        Srx::Action::"ServeInferenceShard",
        Srx::Action::"InvokeDeepLink",
        Srx::Action::"MintScheduledGrant",
        Srx::Action::"RevokeScheduledGrant"
    ],
    resource
) when {
    context.voiceConfirmed && !context.humanApproved
};

// Invariant 5a: Forbid non-human outbound egress, MCP calls, secret injection, and plugin install in AirgapLocal.
// Normative caller rule: future srx-mcp / AgentPolicyGate callers block stdio MCP under EgressTier::AirgapLocal.
// Native Sharbh tools stay enabled. Worker IPC skips EgressHttp.
@id("inv-5a-airgap-forbid-egress")
forbid (
    principal,
    action in [
        Srx::Action::"EgressHttp",
        Srx::Action::"CallA2a",
        Srx::Action::"CallMcp",
        Srx::Action::"InjectSecret",
        Srx::Action::"InstallPlugin",
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"OffloadInference",
        Srx::Action::"ServeInferenceShard"
    ],
    resource
) when {
    (principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin) &&
    context.axes.egressTier == "AirgapLocal"
};

// Invariant 5: Require approval advice for outbound egress, secret injection, and plugins.
@id("inv-5-egress-require-approval")
@advice("require_approval")
permit (
    principal,
    action in [
        Srx::Action::"EgressHttp",
        Srx::Action::"CallA2a",
        Srx::Action::"InjectSecret",
        Srx::Action::"InstallPlugin",
        Srx::Action::"FetchBlob",
        Srx::Action::"SeedBlob"
    ],
    resource
) when {
    (principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin) &&
    context.axes.egressTier != "AirgapLocal"
};

// Invariant 6: Restrict TvKiosk peers strictly to ReadWallboard and Vault 0 SyncVaultRead.
@id("inv-6-tv-kiosk-wallboard-only")
forbid (
    principal is Srx::Peer,
    action,
    resource
) when {
    principal.surfaceKind == "TvKiosk" &&
    action != Srx::Action::"ReadWallboard" &&
    !(action == Srx::Action::"SyncVaultRead" &&
      resource is Srx::SyncVault &&
      resource.vaultKind == "AppearanceWallboard")
};

// Invariant 7: Universal deny for revoked peers.
@id("inv-7-revoked-peer")
forbid (
    principal is Srx::Peer,
    action,
    resource
) when {
    principal.revoked
};

// Invariant 7a: Universal deny for unverified peers.
@id("inv-7a-unverified-peer")
forbid (
    principal is Srx::Peer,
    action,
    resource
) when {
    !principal.verified
};

// Invariant 8: Remote destructive and plan-dispatch actions require hardware-backed biometric verification.
@id("inv-8-peer-biometric-required")
forbid (
    principal is Srx::Peer,
    action in [
        Srx::Action::"ConfirmDestructive",
        Srx::Action::"PromoteTier",
        Srx::Action::"ForcePush",
        Srx::Action::"MutatePlan",
        Srx::Action::"DispatchPlanTask",
        Srx::Action::"BundleExport",
        Srx::Action::"BundleImport",
        Srx::Action::"BundlePromote",
        Srx::Action::"ProximitySync",
        Srx::Action::"UnfreezeAutoclear",
        Srx::Action::"StartTaskEnvironment",
        Srx::Action::"MintScheduledGrant"
    ],
    resource
) when {
    !context.hardwareBiometricVerified
};

// Invariant 9: Plan and Explore agent modes block all write, exec, and mutation actions.
@id("inv-9-plan-explore-readonly")
forbid (
    principal is Srx::Agent,
    action in [
        Srx::Action::"WriteFile",
        Srx::Action::"InlineEdit",
        Srx::Action::"ExecCommand",
        Srx::Action::"StartTaskEnvironment",
        Srx::Action::"ForcePush",
        Srx::Action::"InstallPlugin",
        Srx::Action::"ConfirmDestructive",
        Srx::Action::"MutatePlan",
        Srx::Action::"DispatchPlanTask",
        Srx::Action::"FetchBlob",
        Srx::Action::"SeedBlob",
        Srx::Action::"BundleExport",
        Srx::Action::"BundleImport",
        Srx::Action::"BundlePromote",
        Srx::Action::"ProximitySync",
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"OffloadInference",
        Srx::Action::"ServeInferenceShard",
        Srx::Action::"ReportHavoSample",
        Srx::Action::"BackfillHavoEscape",
        Srx::Action::"RecordTasteEvent",
        Srx::Action::"MutateTastePrior",
        Srx::Action::"MintScheduledGrant",
        Srx::Action::"RevokeScheduledGrant"
    ],
    resource
) when {
    context.agentMode == "Plan" || context.agentMode == "Explore"
};

// Invariant 9b-tools (`FF-133`): Plan and Explore block MCP, tool, and A2A calls unless
// read-only (`actionRisk == 0`) and pinned in `McpScopePolicy::plan_readonly_allowlist`.
@id("inv-9b-plan-explore-write-tools")
forbid (
    principal is Srx::Agent,
    action in [
        Srx::Action::"CallMcp",
        Srx::Action::"InvokeTool",
        Srx::Action::"CallA2a"
    ],
    resource
) when {
    (context.agentMode == "Plan" || context.agentMode == "Explore") &&
    (context.actionRisk > 0 || !context.pinnedAllowlistMatch)
};

// Invariant 9b-egress (`FF-133`): Plan and Explore permit EgressHttp only for pinned LLM
// providers (`targetIsPinnedLlmProvider && actionRisk == 3`) or upfront human-approved
// Lane-C reads (`pinnedAllowlistMatch && humanApproved && actionRisk == 3`, zero secrets).
@id("inv-9b-plan-explore-egress")
forbid (
    principal is Srx::Agent,
    action == Srx::Action::"EgressHttp",
    resource
) when {
    (context.agentMode == "Plan" || context.agentMode == "Explore") &&
    !(context.targetIsPinnedLlmProvider && context.actionRisk == 3) &&
    !(context.pinnedAllowlistMatch && context.humanApproved && context.actionRisk == 3)
};

// Invariant 9b-secret (`FF-133`): Plan and Explore forbid non-LLM secret injection.
@id("inv-9b-plan-explore-secret")
forbid (
    principal is Srx::Agent,
    action == Srx::Action::"InjectSecret",
    resource
) when {
    (context.agentMode == "Plan" || context.agentMode == "Explore") &&
    !(context.targetIsPinnedLlmProvider && context.actionRisk == 3)
};

// Invariant 10 (`ADR-0010`): Block tainted PqcKem and PqcSign without approval or declassification.
@id("inv-10-pqc-tainted-sign-or-kem")
forbid (
    principal,
    action in [
        Srx::Action::"PqcKem",
        Srx::Action::"PqcSign"
    ],
    resource
) when {
    context.actionConsumesTaintedInput &&
    !context.humanApproved &&
    !context.declassified
};

// Invariant 10a (`ADR-0010`): Forbid voice-only confirmation for PqcSign.
@id("inv-10a-pqc-voice-only-sign")
forbid (
    principal,
    action == Srx::Action::"PqcSign",
    resource
) when {
    context.voiceConfirmed && !context.humanApproved
};

// Invariant 11a (`ADR-0015`): Hard-deny revoked or quarantined plugins as principal or resource.
@id("inv-11a-plugin-revoked-or-quarantined-forbid")
forbid (
    principal,
    action,
    resource
) when {
    (principal is Srx::Plugin && (principal.revoked || principal.quarantined)) ||
    (resource is Srx::Plugin && (resource.revoked || resource.quarantined))
};

// Invariant 11b (`ADR-0015`): Only human User or non-TvKiosk Peer may approve repo plugins.
@id("inv-11b-plugin-approve-human-only")
forbid (
    principal,
    action == Srx::Action::"ApproveRepoPlugin",
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && principal.surfaceKind == "TvKiosk")
};

// Invariant 11c (`ADR-0015`): Forbid voice-only confirmation for ApproveRepoPlugin.
@id("inv-11c-plugin-voice-approve-forbid")
forbid (
    principal,
    action == Srx::Action::"ApproveRepoPlugin",
    resource
) when {
    context.voiceConfirmed && !context.humanApproved
};

// Invariant 11d (`ADR-0015`): Tighten privileged plugin calls when bound Tap CRL is Stale.
@id("inv-11d-plugin-stale-crl-privileged-forbid")
forbid (
    principal is Srx::Plugin,
    action,
    resource
) when {
    context.crlState == "Stale" &&
    context.actionRisk >= 2 &&
    !context.humanApproved
};

// Invariant 12a (`ADR-0016`): Forbid FetchBlob and SeedBlob for ALL principals under AirgapLocal.
@id("inv-12a-blob-airgap-forbid")
forbid (
    principal,
    action in [Srx::Action::"FetchBlob", Srx::Action::"SeedBlob"],
    resource
) when {
    context.axes.egressTier == "AirgapLocal"
};

// Invariant 12b (`ADR-0016`): Restrict non-human FetchBlob to trusted HEAD+SSHSIG or human approval,
// and forbid SeedBlob unconditionally for Agent, Worker, and Plugin principals.
@id("inv-12b-blob-nonhuman-trust")
forbid (
    principal,
    action in [Srx::Action::"FetchBlob", Srx::Action::"SeedBlob"],
    resource
) when {
    (principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin) &&
    (action == Srx::Action::"SeedBlob" ||
     !(context.pinnedAllowlistMatch || context.humanApproved))
};

// Invariant 12c (`ADR-0016`): Gate public blobs strictly to InternetRelay with approval or allowlist.
@id("inv-12c-blob-public-gate")
forbid (
    principal,
    action in [Srx::Action::"FetchBlob", Srx::Action::"SeedBlob"],
    resource
) when {
    context.blobIsPublic &&
    (context.axes.egressTier != "InternetRelay" ||
     !(context.humanApproved || context.pinnedAllowlistMatch))
};

// Invariant 12d (`ADR-0016`): Protect .srx/blobs/** from non-human writes regardless of taint state.
@id("inv-12d-blob-protected-pointer")
forbid (
    principal,
    action in [Srx::Action::"WriteFile", Srx::Action::"InlineEdit"],
    resource
) when {
    context.blobPointerPath &&
    (principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin) &&
    !context.humanApproved
};

// Invariant 13a (`ADR-0017`): Across all egress tiers, forbid BundleExport when a secret matched
// or when tainted input lacks a verified declassification/export receipt.
@id("inv-13a-bundle-export-scrub-and-receipt")
forbid (
    principal,
    action == Srx::Action::"BundleExport",
    resource
) when {
    context.exportScanClass == "MatchedSecret" ||
    (context.actionConsumesTaintedInput && !context.declassified)
};

// Invariant 13b (`ADR-0017`): Across all egress tiers, forbid opaque unscannable BundleExport
// unless OrgMdm authorization and a verified receipt are both present.
@id("inv-13b-bundle-export-opaque-block")
forbid (
    principal,
    action == Srx::Action::"BundleExport",
    resource
) when {
    context.exportScanClass == "OpaqueUnscannable" &&
    !(context.orgMdmOverride && context.declassified)
};

// Invariant 13c (`ADR-0017`): Forbid non-human BundlePromote unless Lane A local pin matches.
@id("inv-13c-bundle-promote-quarantine")
forbid (
    principal,
    action == Srx::Action::"BundlePromote",
    resource
) when {
    (principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin) &&
    !context.laneAPinnedMatch
};

// Invariant 13d (`ADR-0017`, `ADR-0018`): Forbid ProximitySync strictly under AirgapLocal.
@id("inv-13d-airgap-excludes-proximity")
forbid (
    principal,
    action == Srx::Action::"ProximitySync",
    resource
) when {
    context.axes.egressTier == "AirgapLocal"
};

// Invariant 14a (`ADR-0018`): Require explicit session-scoped PairedTeamDtn posture for ProximitySync.
@id("inv-14a-proximity-requires-session-optin")
forbid (
    principal,
    action == Srx::Action::"ProximitySync",
    resource
) when {
    context.proximityPosture != "PairedTeamDtn"
};

// Invariant 15a (design/mesh.md): Forbid all mesh actions under AirgapLocal for every principal.
@id("inv-15a-mesh-airgap-forbid")
forbid (
    principal,
    action in [
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"AcceptMeshJob",
        Srx::Action::"OffloadInference",
        Srx::Action::"PairMeshPeer",
        Srx::Action::"ServeInferenceShard"
    ],
    resource
) when {
    context.axes.egressTier == "AirgapLocal"
};

// Invariant 15b (design/mesh.md): Block TeamPeer compute dispatch/accept until Tier1MicroVm ships.
@id("inv-15b-mesh-team-compute-microvm")
forbid (
    principal,
    action in [
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"AcceptMeshJob"
    ],
    resource
) when {
    ((principal is Srx::Peer && principal.trustTier == "TeamPeer") ||
     (resource is Srx::Peer && resource.trustTier == "TeamPeer") ||
     (resource is Srx::MeshJob && resource.trustTier == "TeamPeer")) &&
    context.donorSandboxTier != "Tier1MicroVm"
};

// Invariant 15c (design/mesh.md): Require explicit opt-in and PersonalMeshSupervised for LocalPrivate offload.
@id("inv-15c-mesh-local-private-optin")
forbid (
    principal,
    action == Srx::Action::"OffloadInference",
    resource
) when {
    context.meshIsLocalPrivate &&
    !(resource is Srx::Peer &&
      resource.trustTier == "PersonalFleet" &&
      context.meshPrivateScope == "personal-fleet" &&
      context.meshRuntimeClass == "PersonalMeshSupervised")
};

// Invariant 15d (design/mesh.md): Block Observer/KioskViewer/TvKiosk peers and disabled capability flags.
@id("inv-15d-mesh-role-and-cap-gate")
forbid (
    principal,
    action in [
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"AcceptMeshJob",
        Srx::Action::"OffloadInference",
        Srx::Action::"ServeInferenceShard"
    ],
    resource
) when {
    (principal is Srx::Peer && (principal.role == "Observer" || principal.role == "KioskViewer")) ||
    (resource is Srx::Peer && (resource.role == "Observer" || resource.role == "KioskViewer" || resource.surfaceKind == "TvKiosk")) ||
    ((action == Srx::Action::"AcceptMeshJob" || action == Srx::Action::"DispatchMeshJob") && !context.meshAllowCompute) ||
    ((action == Srx::Action::"OffloadInference" || action == Srx::Action::"ServeInferenceShard") && !context.meshAllowInfer)
};

// Invariant 15f (ADR-0022 Phase 2): Gate ServeInferenceShard to wired Dedicated PersonalFleet links.
@id("inv-15f-mesh-pipeline-shard-wired-dedicated")
forbid (
    principal,
    action == Srx::Action::"ServeInferenceShard",
    resource
) when {
    !(resource is Srx::InferenceShard &&
      resource.trustTier == "PersonalFleet" &&
      resource.donorProfile == "Dedicated" &&
      resource.linkWired &&
      resource.rttUs <= 2000 &&
      resource.bandwidthMbps >= 5000) ||
    (principal is Srx::Peer && principal.trustTier != "PersonalFleet")
};

// Invariant 15e (design/mesh.md): Block mesh actions targeting revoked or unverified peers.
@id("inv-15e-mesh-target-peer-verified")
forbid (
    principal,
    action in [
        Srx::Action::"DispatchMeshJob",
        Srx::Action::"AcceptMeshJob",
        Srx::Action::"OffloadInference",
        Srx::Action::"PairMeshPeer"
    ],
    resource
) when {
    resource is Srx::Peer && (resource.revoked || !resource.verified)
};

// Invariant 16a (design/identity.md): Restrict TvKiosk vault access to AppearanceWallboard only.
@id("inv-16a-identity-tv-vault0-only")
forbid (
    principal is Srx::Peer,
    action in [
        Srx::Action::"SyncVaultRead",
        Srx::Action::"SyncVaultWrite"
    ],
    resource
) when {
    principal.surfaceKind == "TvKiosk" &&
    !(resource is Srx::SyncVault && resource.vaultKind == "AppearanceWallboard")
};

// Invariant 16b (design/identity.md): Deny all SyncVaultWrite calls from TvKiosk peers.
@id("inv-16b-identity-tv-readonly")
forbid (
    principal is Srx::Peer,
    action == Srx::Action::"SyncVaultWrite",
    resource
) when {
    principal.surfaceKind == "TvKiosk"
};

// Invariant 16c (design/identity.md): Block vault sync actions under AirgapLocal.
@id("inv-16c-identity-airgap-block")
forbid (
    principal,
    action in [
        Srx::Action::"SyncVaultRead",
        Srx::Action::"SyncVaultWrite"
    ],
    resource
) when {
    context.axes.egressTier == "AirgapLocal"
};

// Invariant 16d (design/identity.md): Block BindIdentity from untrusted repository contexts.
@id("inv-16d-identity-bind-trust-rank")
forbid (
    principal,
    action == Srx::Action::"BindIdentity",
    resource
) when {
    context.sourceTrustRank < 4
};

// Invariant 16e (ADR-0027): Require ApprovalReceipt for Vault 2 SecurityPolicy writes.
@id("inv-16e-identity-policy-vault-approval")
forbid (
    principal,
    action == Srx::Action::"SyncVaultWrite",
    resource
) when {
    resource is Srx::SyncVault &&
    resource.vaultKind == "SecurityPolicy" &&
    !resource.hasApprovalReceipt
};

// Invariant 16f (ADR-0027): Require device attestation >= 1 for Vault 3 Secrets access.
@id("inv-16f-identity-secrets-vault-attestation")
forbid (
    principal,
    action in [
        Srx::Action::"SyncVaultRead",
        Srx::Action::"SyncVaultWrite"
    ],
    resource
) when {
    resource is Srx::SyncVault &&
    resource.vaultKind == "Secrets" &&
    resource.attestationTier < 1
};

// Invariant 16g (ADR-0031): Guard BindFederation against untrusted rank, AirgapLocal, and TvKiosk.
@id("inv-16g-identity-federation-guard")
forbid (
    principal,
    action == Srx::Action::"BindFederation",
    resource
) when {
    context.sourceTrustRank < 4 ||
    context.axes.egressTier == "AirgapLocal" ||
    (principal is Srx::Peer && principal.surfaceKind == "TvKiosk")
};

// Invariant 17a (design/bots.md): Forbid cross-profile bot access without an explicit transfer receipt.
@id("inv-17a-profile-isolation")
forbid (
    principal,
    action,
    resource
) when {
    context.botProfileSlug != "" &&
    context.targetBotProfileSlug != "" &&
    context.botProfileSlug != context.targetBotProfileSlug &&
    !context.botCrossProfileReceipt
};

// Invariant 17b (design/bots.md): Forbid cross-profile bot transfers that failed secret scrubbing.
@id("inv-17b-profile-transfer-scrub")
forbid (
    principal,
    action,
    resource
) when {
    context.botCrossProfileReceipt &&
    !context.scrubbedClean
};

// Invariant 18a (ADR-0036): Restrict Space mutations to Operator and Collaborator roles.
@id("inv-18a-space-role-guard")
forbid (
    principal,
    action,
    resource
) when {
    context.spaceId != "" &&
    context.spaceMutation &&
    context.spaceMemberRole != "Operator" &&
    context.spaceMemberRole != "Collaborator"
};

// Invariant 18b (ADR-0036): Deny KioskViewer and TvKiosk access to Space mutations and reads.
@id("inv-18b-space-kiosk-deny")
forbid (
    principal,
    action,
    resource
) when {
    context.spaceId != "" &&
    ((principal is Srx::Peer && principal.surfaceKind == "TvKiosk") ||
     context.spaceMemberRole == "KioskViewer")
};

// Invariant 19a (ADR-0037): Restrict Tier A Chromium Interop to allowlisted origins.
@id("inv-19a-browser-tier-a-allowlist")
forbid (
    principal,
    action,
    resource
) when {
    context.browserTier == "TierA" &&
    !context.browserOriginAllowlisted
};

// Invariant 19b (ADR-0037): Deny TvKiosk and KioskViewer peers from interactive browser takeover.
@id("inv-19b-browser-kiosk-deny")
forbid (
    principal is Srx::Peer,
    action,
    resource
) when {
    context.browserTier != "" &&
    (principal.surfaceKind == "TvKiosk" || principal.role == "KioskViewer")
};

// Invariant 19c (ADR-0057): Restrict Html class to signed origin allowlists.
@id("inv-19c-browser-html-allowlist")
forbid (
    principal,
    action,
    resource
) when {
    context.browserTier == "Html" &&
    !context.browserOriginAllowlisted
};

// Invariant 20a (RFC-A Phase A2): Forbid AutoMergeReview unless opt-in and all 5 soundness guards hold.
// Note: `context.sourceTrustRank == 4` matches `TrustRank::OperatorSigned` (`Long` in schema).
@id("inv-review-1-automerge-optin-allowlist")
forbid (
    principal,
    action == Srx::Action::"AutoMergeReview",
    resource
) when {
    !(context.reviewAutomergeOptIn &&
      !context.reviewFrozen &&
      context.reviewSoakPassed &&
      context.reviewEvidenceBucket == "Deterministic" &&
      context.reviewGraphCompleteness == "Exact" &&
      context.sourceTrustRank == 4)
};

// Invariant 20b (RFC-A Phase A1/A2): Forbid non-human principals from mutating review state or freeze.
@id("inv-review-2-forbid-nonhuman-mutations")
forbid (
    principal,
    action in [
        Srx::Action::"DecideReview",
        Srx::Action::"BreakGlassReview",
        Srx::Action::"FreezeAutoclear",
        Srx::Action::"UnfreezeAutoclear"
    ],
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin
};

// Invariant 20c (RFC-A Phase A1/A2): Forbid read-only or kiosk peers from mutating review state or freeze.
@id("inv-review-3-forbid-readonly-peer-mutations")
forbid (
    principal is Srx::Peer,
    action in [
        Srx::Action::"DecideReview",
        Srx::Action::"BreakGlassReview",
        Srx::Action::"FreezeAutoclear",
        Srx::Action::"UnfreezeAutoclear"
    ],
    resource
) when {
    principal.surfaceKind == "TvKiosk" ||
    principal.role == "KioskViewer" ||
    principal.role == "Observer"
};

// Invariant 17a: External deep-link dispatch requires a human User principal.
@id("inv-17a-deeplink-user-only")
forbid (
    principal,
    action == Srx::Action::"InvokeDeepLink",
    resource
) when {
    !(principal is Srx::User)
};

// Invariant 17b: Deep-link mode must stay inside the closed allowlist.
@id("inv-17b-deeplink-known-mode")
forbid (
    principal,
    action == Srx::Action::"InvokeDeepLink",
    resource is Srx::DeepLink
) when {
    resource.mode != "open" && resource.mode != "stage" && resource.mode != "confirm"
};

// Invariant 17c: Terminal OSC 8 hyperlinks permit only read-only open mode.
@id("inv-17c-deeplink-osc8-open-only")
forbid (
    principal,
    action == Srx::Action::"InvokeDeepLink",
    resource is Srx::DeepLink
) when {
    resource.source == "TerminalOsc8" && resource.mode != "open"
};

// Invariant 17d: Confirm deep links require a verified human approval receipt.
@id("inv-17d-deeplink-confirm-receipt")
forbid (
    principal,
    action == Srx::Action::"InvokeDeepLink",
    resource is Srx::DeepLink
) when {
    resource.mode == "confirm" && !resource.hasApprovalReceipt
};

// Invariant 17e: Thread join deep links are blocked under AirgapLocal.
@id("inv-17e-deeplink-thread-airgap")
forbid (
    principal,
    action == Srx::Action::"InvokeDeepLink",
    resource is Srx::DeepLink
) when {
    resource.verb == "thread" && context.axes.egressTier == "AirgapLocal"
};

// RFC-B Invariant 1: Forbid non-human principals from mutating cross-repo contract rollout state.
@id("inv-contract-1-forbid-nonhuman-mutations")
forbid (
    principal,
    action in [
        Srx::Action::"AdvanceContractBatch",
        Srx::Action::"RevertContractBatch",
        Srx::Action::"NarrowContractPrecondition"
    ],
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin
};

// RFC-B Invariant 2: Forbid read-only or kiosk peers from all contract mutation actions.
@id("inv-contract-2-forbid-readonly-peers")
forbid (
    principal is Srx::Peer,
    action in [
        Srx::Action::"CreateContractBatch",
        Srx::Action::"AdvanceContractBatch",
        Srx::Action::"RevertContractBatch",
        Srx::Action::"NarrowContractPrecondition"
    ],
    resource
) when {
    principal.surfaceKind == "TvKiosk" ||
    principal.role == "KioskViewer" ||
    principal.role == "Observer"
};

// RFC-B Invariant 3: Require passing skew matrix, verified revert DAG, and human confirmation to advance.
@id("inv-contract-3-require-skew-and-revert-proof")
forbid (
    principal,
    action == Srx::Action::"AdvanceContractBatch",
    resource
) when {
    !context.contractSkewOk ||
    !context.contractRevertVerified ||
    !context.contractHumanConfirmed
};

// RFC-B Invariant 4: Forbid remote Migrate or Contract stage advance under AirgapLocal.
@id("inv-contract-4-forbid-airgap-remote-advance")
forbid (
    principal,
    action == Srx::Action::"AdvanceContractBatch",
    resource
) when {
    (context.contractStage == "Migrate" || context.contractStage == "Contract") &&
    context.axes.egressTier == "AirgapLocal"
};

// ADR-0043 Invariant 1: Only human User principals may apply OS release updates.
@id("inv-update-1-user-only")
forbid (
    principal,
    action == Srx::Action::"UpdateRelease",
    resource
) when {
    !(principal is Srx::User)
};

// ADR-0043 Invariant 2: Reject release updates below the active minimum SemVer floor.
@id("inv-update-2-forbid-below-min-semver")
forbid (
    principal,
    action == Srx::Action::"UpdateRelease",
    resource
) when {
    context.belowMinSemver
};

// ADR-0043 Invariant 3: Under AirgapLocal, release updates require offline --from-dir bundles.
@id("inv-update-3-airgap-requires-from-dir")
forbid (
    principal,
    action == Srx::Action::"UpdateRelease",
    resource
) when {
    context.axes.egressTier == "AirgapLocal" && !context.updateFromDir
};

// ADR-0043 Invariant 4: Forbid release updates held back by staged fleet rollout cohort rules.
@id("inv-update-4-forbid-rollout-held")
forbid (
    principal,
    action == Srx::Action::"UpdateRelease",
    resource
) when {
    context.updateRolloutHeld
};

// ADR-0043 Invariant 5: Forbid release updates when PQC verification is required but unverified.
@id("inv-update-5-forbid-unverified-pqc")
forbid (
    principal,
    action == Srx::Action::"UpdateRelease",
    resource
) when {
    context.updatePqcRequired && !context.updatePqcVerified
};

// RFC-C1 Invariant 1: Forbid raw heap, core, or DB dump ingestion onto developer laptops.
@id("inv-repro-forbid-raw-dump")
forbid (
    principal,
    action == Srx::Action::"IngestReproBundle",
    resource
) when {
    context.reproHasHeapDump
};

// RFC-C1 Invariant 2: Forbid offline reproduction unless airgap_only is enforced.
@id("inv-repro-forbid-non-airgap")
forbid (
    principal,
    action == Srx::Action::"RunReproOffline",
    resource
) when {
    !context.reproAirgapOnly
};

// RFC-C1 Invariant 3: Gate literal-secret declassification on a signed human-held receipt.
@id("inv-repro-declass-receipt")
forbid (
    principal,
    action == Srx::Action::"DeclassifyRepro",
    resource
) when {
    !context.reproHasDeclassReceipt ||
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin
};

// RFC-C1 Invariant 4: Keep untrusted reproducer telemetry quarantined from side-effect actions.
@id("inv-repro-tainted-exec")
forbid (
    principal,
    action in [
        Srx::Action::"ExecCommand",
        Srx::Action::"WriteFile",
        Srx::Action::"EgressHttp"
    ],
    resource
) when {
    context.reproTrustRank == 0 &&
    !context.humanApproved &&
    !context.declassified
};

// RFC-C1 Invariant 5: Deny reproducer mutations for TvKiosk, Observer, and KioskViewer roles.
@id("inv-repro-kiosk-deny")
forbid (
    principal is Srx::Peer,
    action in [
        Srx::Action::"IngestReproBundle",
        Srx::Action::"RunReproOffline",
        Srx::Action::"RunShadowReplay",
        Srx::Action::"DeclassifyRepro"
    ],
    resource
) when {
    principal.surfaceKind == "TvKiosk" ||
    principal.role == "KioskViewer" ||
    principal.role == "Observer"
};

// ADR-0044 Invariant: Under AirgapLocal, StartTaskEnvironment requires a verified loopback host.
@id("inv-env-1-airgap-loopback")
forbid (
    principal,
    action == Srx::Action::"StartTaskEnvironment",
    resource
) when {
    context.axes.egressTier == "AirgapLocal" &&
    !context.envHostIsLoopback
};

// RFC-H1 Invariant 1: Deny taste writes and escape backfill from non-human or untrusted principals.
@id("inv-havo-1")
forbid (
    principal,
    action in [
        Srx::Action::"RecordTasteEvent",
        Srx::Action::"MutateTastePrior",
        Srx::Action::"BackfillHavoEscape"
    ],
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && (!principal.verified || principal.revoked))
};

// RFC-H1 Invariant 2: Deny HAVO and taste mutations from read-only or kiosk peers.
@id("inv-havo-2")
forbid (
    principal is Srx::Peer,
    action in [
        Srx::Action::"ReportHavoSample",
        Srx::Action::"RecordTasteEvent",
        Srx::Action::"MutateTastePrior",
        Srx::Action::"BackfillHavoEscape"
    ],
    resource
) when {
    principal.surfaceKind == "TvKiosk" ||
    principal.role == "KioskViewer" ||
    principal.role == "Observer" ||
    context.isReadonlyPeer
};

// RFC-H1 Invariant 3: Scope P0/P1 escape backfill strictly to the Admin socket plane.
@id("inv-havo-3")
forbid (
    principal,
    action == Srx::Action::"BackfillHavoEscape",
    resource
) when {
    context.actorPlane != "Admin"
};

// Edge Ingress RFC (ADR-0046): ScheduledGrantV1 and MCP reverse-RPC invariants.
@id("permit-scheduled-grant-worker")
permit (
    principal is Srx::Worker,
    action == Srx::Action::"ExecuteScheduledAutomation",
    resource
) when {
    principal.workerKind == "ScheduledGrantRunner" &&
    context.scheduledGrantValid &&
    !context.scheduledGrantRevoked &&
    context.scheduledGrantBudgetOk &&
    (context.axes.egressTier != "AirgapLocal" || context.scheduledGrantAirgapSafe)
};

@id("inv-sched-1-deny-non-worker-exec")
forbid (principal, action == Srx::Action::"ExecuteScheduledAutomation", resource)
when { !(principal is Srx::Worker) || principal.workerKind != "ScheduledGrantRunner" };

@id("inv-sched-2-mint-human-only")
forbid (principal, action == Srx::Action::"MintScheduledGrant", resource)
when {
    principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin ||
    (principal is Srx::Peer && (principal.surfaceKind == "TvKiosk" || principal.role == "KioskViewer" || principal.role == "Observer"))
};

@id("inv-sched-3-revoke-no-agent")
forbid (principal, action == Srx::Action::"RevokeScheduledGrant", resource)
when {
    principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin ||
    (principal is Srx::Peer && (principal.surfaceKind == "TvKiosk" || principal.role == "KioskViewer" || principal.role == "Observer"))
};

@id("inv-sched-4-airgap-egress")
forbid (principal, action == Srx::Action::"ExecuteScheduledAutomation", resource)
when { context.axes.egressTier == "AirgapLocal" && !context.scheduledGrantAirgapSafe };

@id("inv-sched-5-grant-state-valid")
forbid (principal, action == Srx::Action::"ExecuteScheduledAutomation", resource)
when {
    !context.scheduledGrantValid ||
    context.scheduledGrantRevoked ||
    !context.scheduledGrantBudgetOk
};

@id("inv-mcp-reverse-default-deny")
forbid (principal, action in [Srx::Action::"McpSampling", Srx::Action::"McpElicitation"], resource)
when { !context.humanApproved || context.axes.egressTier == "AirgapLocal" };

// RFC-C2 Invariant 1: Forbid spawning or stepping a runtime twin outside AirgapLocal.
@id("inv-twin-airgap")
forbid (
    principal,
    action in [
        Srx::Action::"SpawnRuntimeTwin",
        Srx::Action::"StepRuntimeTwin"
    ],
    resource
) when {
    context.axes.egressTier != "AirgapLocal" ||
    context.twinEgressPolicy != "AirgapLocal"
};

// RFC-C2 Invariant 2: Forbid silent downgrade from Mandrh or Tier1MicroVm.
@id("inv-twin-no-downgrade")
forbid (
    principal,
    action in [
        Srx::Action::"SpawnRuntimeTwin",
        Srx::Action::"StepRuntimeTwin"
    ],
    resource
) when {
    context.twinDowngradeAttempted ||
    (context.twinBackend != "Mandrh" && context.twinBackend != "Tier1MicroVm")
};

// RFC-C2 Invariant 3: Deny Worker plane and read-only/kiosk/observer peers.
@id("inv-twin-worker-deny")
forbid (
    principal,
    action in [
        Srx::Action::"SpawnRuntimeTwin",
        Srx::Action::"StepRuntimeTwin",
        Srx::Action::"TeardownRuntimeTwin"
    ],
    resource
) when {
    principal is Srx::Worker ||
    context.twinIsWorkerPlane ||
    context.twinIsReadonlyPeer ||
    (principal is Srx::Peer && (
        principal.surfaceKind == "TvKiosk" ||
        principal.role == "KioskViewer" ||
        principal.role == "Observer" ||
        !principal.verified ||
        principal.revoked
    ))
};

// RFC-C2 Invariant 4: Cap 16 GiB laptop profiles to at most 1 active VM twin <= 1536 MiB.
@id("inv-twin-single-vm")
forbid (
    principal,
    action == Srx::Action::"SpawnRuntimeTwin",
    resource
) when {
    context.twinActiveCount >= 1 ||
    context.twinMemoryMib > 1536
};

// RFC-H1B Invariant 1: Require explicit opt-in, AC power admission, and unfrozen scope.
@id("inv-speculate-1-require-optin-power-unfrozen")
forbid (
    principal,
    action == Srx::Action::"SpeculatePlanItem",
    resource
) when {
    !context.speculateOptIn ||
    !context.speculatePowerAdmitted ||
    context.speculateScopeFrozen
};

// RFC-H1B Invariant 2: Require a signed plan digest and AirgapLocal before speculative pre-builds run.
@id("inv-speculate-2-require-signed-plan-digest")
forbid (
    principal,
    action == Srx::Action::"SpeculatePlanItem",
    resource
) when {
    !context.speculatePlanDigestSigned ||
    context.axes.egressTier != "AirgapLocal"
};

// RFC-H1B Invariant 3: Enforce non-negative projected cloud spend within explicit cap (default 0).
@id("inv-speculate-3-zero-cloud-spend-default")
forbid (
    principal,
    action == Srx::Action::"SpeculatePlanItem",
    resource
) when {
    context.speculateProjectedCloudSpendMicroUsd < 0 ||
    context.speculateCapCloudSpendMicroUsd < 0 ||
    context.speculateProjectedCloudSpendMicroUsd > context.speculateCapCloudSpendMicroUsd
};

// RFC-H1B Invariant 4: Restrict draft open, discard, and freeze mutations to human operators.
@id("inv-speculate-4-human-only-open-discard-freeze")
forbid (
    principal,
    action in [
        Srx::Action::"SpeculateDraftOpen",
        Srx::Action::"SpeculateDraftDiscard",
        Srx::Action::"SpeculateFreeze"
    ],
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && (
        principal.surfaceKind == "TvKiosk" ||
        principal.role == "KioskViewer" ||
        principal.role == "Observer" ||
        !principal.verified ||
        principal.revoked
    ))
};

// RFC-H1C Invariant 1: Restrict checker library mutations to human operators.
@id("inv-checker-1-human-only-mutate")
forbid (
    principal,
    action == Srx::Action::"CheckerMutate",
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && (
        principal.surfaceKind == "TvKiosk" ||
        principal.role == "KioskViewer" ||
        principal.role == "Observer" ||
        !principal.verified ||
        principal.revoked
    ))
};

// RFC-H1C Invariant 2: Require an ApprovalReceipt to retire any checker.
@id("inv-checker-2-retire-requires-approval")
forbid (
    principal,
    action == Srx::Action::"CheckerMutate",
    resource
) when {
    context.checkerOp == "Retire" &&
    !context.checkerHasApprovalReceipt
};

// RFC-H1C Invariant 3: Require untainted VerifiedArtifact+ source and TwoHalvesLivenessReceipt on Promote.
@id("inv-checker-3-promote-requires-trusted-liveness")
forbid (
    principal,
    action == Srx::Action::"CheckerMutate",
    resource
) when {
    context.checkerOp == "Promote" && (
        context.checkerSessionTainted ||
        context.checkerSourceTrustRank < 3 ||
        !context.checkerHasLivenessReceipt
    )
};

// RFC-H2 Invariant 1 (P-03 ceiling): Forbid standing delegation of NonReversible or protected acts.
@id("inv-envelope-1-p03-ceiling")
forbid (
    principal,
    action in [
        Srx::Action::"MintDelegatedEnvelope",
        Srx::Action::"RatifyProposal",
        Srx::Action::"StepA2aNegotiation"
    ],
    resource
) when {
    context.actionRisk >= 3 ||
    context.envelopeTargetAction == "ForcePush" ||
    context.envelopeTargetAction == "DeclassificationReceipt" ||
    context.envelopeTargetAction == "OrgMdmRotate"
};

// RFC-H2 Invariant 2: Block delegated execution when revoked, expired, exhausted, or frozen.
@id("inv-envelope-2-bounds")
forbid (
    principal,
    action in [
        Srx::Action::"MintDelegatedEnvelope",
        Srx::Action::"RatifyProposal",
        Srx::Action::"StepA2aNegotiation"
    ],
    resource
) when {
    context.envelopeRevoked ||
    context.envelopeExpired ||
    context.envelopeBudgetExhausted ||
    context.envelopeScopeFrozen
};

// RFC-H2 Invariant 3: Restrict mint, revoke, and ratify actions to verified human operators.
@id("inv-envelope-3-human-only-control")
forbid (
    principal,
    action in [
        Srx::Action::"MintDelegatedEnvelope",
        Srx::Action::"RevokeDelegatedEnvelope",
        Srx::Action::"RatifyProposal"
    ],
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && (
        principal.surfaceKind == "TvKiosk" ||
        principal.role == "KioskViewer" ||
        principal.role == "Observer" ||
        !principal.verified ||
        principal.revoked
    ))
};

// RFC-H2 Invariant 4: Custom envelope overlays require verified tighten-only proof.
@id("inv-envelope-4-tighten-only-proof")
forbid (
    principal,
    action == Srx::Action::"MintDelegatedEnvelope",
    resource
) when {
    context.envelopeCustomOverlay &&
    !context.envelopeOverlayTightenOnly
};

// RFC-H2 Invariant 5: Remote A2A contracts require a human ratify receipt outside AirgapLocal.
@id("inv-envelope-5-a2a-ratification-gate")
forbid (
    principal,
    action == Srx::Action::"StepA2aNegotiation",
    resource
) when {
    context.envelopeA2aNextState == "Ratified" &&
    (!context.envelopeHasRatifyReceipt || context.axes.egressTier == "AirgapLocal")
};

// RFC-H3 Invariant 1: Forbid LoRA training/export under AirgapLocal or below VerifiedArtifact (3).
@id("inv-evolution-1-no-airgap-or-low-trust-lora")
forbid (
    principal,
    action == Srx::Action::"LoraJobSubmit",
    resource
) when {
    context.axes.egressTier == "AirgapLocal" ||
    context.evolutionSourceMinTrustRank < 3 ||
    context.evolutionScopeFrozen
};

// RFC-H3 Invariant 2: Require canary pass, +5 pp pass^3 delta, DeclassificationReceipt, and unfrozen scope.
@id("inv-evolution-2-lora-promote-gates")
forbid (
    principal,
    action == Srx::Action::"PromoteLoraAdapter",
    resource
) when {
    !context.evolutionCanaryPass ||
    context.evolutionEvalPass3DeltaBp < 500 ||
    !context.evolutionHasDeclassReceipt ||
    context.evolutionScopeFrozen
};

// RFC-H3 Invariant 3: ChangeValueRanker may never emit Verified or read LocalOracleBarrier holdouts.
@id("inv-evolution-3-ranker-heuristic-only")
forbid (
    principal,
    action == Srx::Action::"RankChangeValue",
    resource
) when {
    context.evolutionRankerEmitsVerified ||
    context.evolutionRankerReadsHoldout
};

// RFC-H3 Invariant 4: Evolved candidates require verified cedar_smt proof and matching Zone 0/1 hash.
@id("inv-evolution-4-candidate-proof-and-zone01")
forbid (
    principal,
    action == Srx::Action::"PromoteEvolutionCandidate",
    resource
) when {
    !context.evolutionHasCedarSmtProof ||
    !context.evolutionZone01HashMatch ||
    context.evolutionSourceMinTrustRank < 3 ||
    context.evolutionScopeFrozen
};

// RFC-H3 Invariant 5: Restrict evolution submits, promotes, and freeze to verified human operators.
@id("inv-evolution-5-human-only-control")
forbid (
    principal,
    action in [
        Srx::Action::"LoraJobSubmit",
        Srx::Action::"PromoteLoraAdapter",
        Srx::Action::"PromoteEvolutionCandidate",
        Srx::Action::"EvolutionFreeze"
    ],
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && (
        principal.surfaceKind == "TvKiosk" ||
        principal.role == "KioskViewer" ||
        principal.role == "Observer" ||
        !principal.verified ||
        principal.revoked
    ))
};

// Grounding Invariant 1: Restrict InspectAgent to same workspace and block plugins and unverified/revoked peers.
@id("inv-grounding-1-inspect-workspace-scope")
forbid (
    principal,
    action == Srx::Action::"InspectAgent",
    resource
) when {
    !context.groundingSameWorkspace ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && (!principal.verified || principal.revoked))
};

// Grounding Invariant 2: Restrict TurnRestartInvoke to verified human operators and block TvKiosk/KioskViewer/Observer.
@id("inv-grounding-2-restart-human-only-and-no-tv")
forbid (
    principal,
    action == Srx::Action::"TurnRestartInvoke",
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    (principal is Srx::Peer && (
        principal.surfaceKind == "TvKiosk" ||
        principal.role == "KioskViewer" ||
        principal.role == "Observer" ||
        !principal.verified ||
        principal.revoked
    ))
};

// Grounding Invariant 3: Prevent PolicyBlocked turn conditions from selecting bypass restart options.
@id("inv-grounding-3-policy-blocked-no-bypass")
forbid (
    principal,
    action == Srx::Action::"TurnRestartInvoke",
    resource
) when {
    context.groundingConditionKind == "PolicyBlocked" &&
    (context.groundingRestartOption == "RetryWithBackoff" ||
     context.groundingRestartOption == "SubstituteValue" ||
     context.groundingRestartOption == "SkipToolCall")
};

// Baseline permit allowing safe operations unless a forbid invariant fires.
@id("base-permit-safe-defaults")
permit (
    principal,
    action,
    resource
);
