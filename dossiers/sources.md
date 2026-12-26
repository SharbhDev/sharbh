# Curated List Coverage Ledger (`dossiers/sources.md`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-20
* **Version:** `0.0.1`
* **Status:** Active Coverage Ledger
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Cross-References:** [Design Directory Index](./README.md) | [Landscape Matrix](../design/landscape.md) | [Sharbh Concept Brief](../design/sharbh.md) | [Master Architecture](../design/architecture.md) | [Release Roadmap](../design/roadmap.md) | [Workspace Rules](../AGENTS.md)

This ledger tracks Sharbh's two-pass, index-first harvest across **22 live primary sources** (15 awesome lists and 7 GitHub topic APIs) collected on 2026-12-20. Every repository from Tier-1 sources resolves to one mutually exclusive state: `Standalone`, `Cluster`, `Alias`, or `Out-of-Scope` (`Deferred = 0`).

---

## 1. Source Coverage Matrix (22 Harvested Sources)

| # | Source | Tier | Type | Total Repos | Standalone / Covered / Alias | Cluster / Deferred Note | Status |
| ---: | :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| 1 | `kyrolabs/awesome-ade` | **Tier 1** | Awesome List | `110` | `55` standalone/prior + `12` alias + `5` slug | `38` routed to verdict-homogeneous clusters (`Deferred = 0`) | **100.0%** |
| 2 | `andyrewlee/awesome-agent-orchestrators` | **Tier 1** | Awesome List | `451` | `60` standalone/prior + `2` alias + `2` slug | `381` in verdict-homogeneous clusters + `6` `GONE` exclusions (`Deferred = 0`) | **100.0%** |
| 3 | `topic:agentic-development-environment` | **Tier 1** | GitHub Topic | `61` | `1` standalone/prior + `3` alias | `57` routed to verdict-homogeneous clusters (`Deferred = 0`) | **100.0%** |
| 4 | `bradAGI/awesome-cli-coding-agents` | Tier 2 | Awesome List | `505` | Multi-list consensus + Rust/Zig peers | High-signal entries promoted; tail indexed in clusters | **Triaged** |
| 5 | `hesreallyhim/awesome-claude-code` | Tier 2 | Awesome List | `245` | `crit`, `plannotator`, `orcareplay`, `ccusage`, `agent-guardrails` | `skill-catalogs`, `planning-harnesses` | **Triaged** |
| 6 | `awesome-opencode/awesome-opencode` | Tier 2 | Awesome List | `200` | `codenomad`, `openchamber`, `crit`, `plannotator`, `deja-vu` | `worktree-ades`, `tmux-mux`, `copyleft-audit-tools` | **Triaged** |
| 7 | `kagnlp/Awesome-Agentic-Security` | Tier 2 | Awesome List | `128` | `swe-agent` alias + Track 6 overlap | `security-benchmarks` (`20` eval/pentest entries) | **Triaged** |
| 8 | `punkpeye/awesome-mcp-clients` | Tier 2 | Awesome List | `79` | Existing MCP/ADE clients | `rust-cli-agents`, `worktree-ades` | **Triaged** |
| 9 | `EthicalML/awesome-production-agentic-systems` | Tier 2 | Awesome List | `78` | `acp`, `agentapi`, `manifest`, SDK aliases | `web-agent-sdks`, `cloud-sandboxes` | **Triaged** |
| 10 | `jangtrinh/awesome-ai-design` | Tier 2 | Awesome List | `59` | `opendesign`, `design-md`, `onlook`, `impeccable` | `ai-design-tools`, `design-bridges`, `copyleft-audit-tools` | **Triaged** |
| 11 | `phamquiluan/awesome-cli-agents` | Tier 2 | Awesome List | `52` | `jcode`, `codewhale`, `abtop`, `rust-cli-agents` | `tmux-mux`, `ai-design-tools` | **Triaged** |
| 12 | `filipecalegario/awesome-vibe-coding` | Tier 2 | Awesome List | `48` | `taskmaster` alias, `web-agent-sdks` | `planning-harnesses`, `rust-cli-agents` | **Triaged** |
| 13 | `collabnix/awesome-ai-coding-agents` | Tier 2 | Awesome List | `36` | Existing IDE/SDK overlap | `ci-agent-runners`, `web-agent-sdks` | **Triaged** |
| 14 | `ahmadyan/awesome-agentic-ides` | Tier 2 | Awesome List | `33` | `herdr`, `codenomad`, `parallel-code`, `nimbalyst`, `emdash`, `paseo`, `happy`, `sculptor` | `worktree-ades`, `copyleft-ades` | **Triaged** |
| 15 | `BNLNPPS/awesome-terminals-ai` | Tier 2 | Awesome List | `22` | Existing Track 1 terminals | `tmux-mux`, `gpui-rust-ades` | **Triaged** |
| 16 | `sorrycc/awesome-code-agents` | Tier 2 | Awesome List | `10` | `opencode`, `codex-cli`, `github-copilot-cli`, `open-swe` | `fleet-swarms` | **Triaged** |
| 17 | `topic:ai-coding-agent` | Tier 2 | GitHub Topic | `100` | `jcode`, `abtop`, `codewhale` | `rust-cli-agents`, `gpui-rust-ades`, `worktree-ades` | **Triaged** |
| 18 | `topic:coding-agent` | Tier 2 | GitHub Topic | `99` | `freehand`, `tokeneconomizer`, `tty7`, `codewhale`, `jcode` | `rust-cli-agents`, `copyleft-ades`, `agent-guardrails` | **Triaged** |
| 19 | `topic:git-worktree` (`+agent`) | Tier 2 | GitHub Topic | `98` | `worktrunk`, `claude-bulkhead`, `hadron` | `worktree-ades`, `worktree-plumbing`, `gpui-rust-ades` | **Triaged** |
| 20 | `topic:agentic-coding` | Tier 2 | GitHub Topic | `97` | `nvx`, `lean-ctx`, `crit`, `foremerge` | `copyleft-audit-tools`, `planning-harnesses` | **Triaged** |
| 21 | `topic:agent-orchestrator` | Tier 2 | GitHub Topic | `92` | `dsh-super-agent` | `fleet-swarms`, `worktree-ades`, `cloud-sandboxes` | **Triaged** |
| 22 | `topic:ai-design` (`DESIGN.md` query) | Tier 2 | GitHub Topic | `47` | `opendesign`, `design-md`, `impeccable`, `onlook` | `ai-design-tools`, `copyleft-audit-tools`, `SPAM` dropped | **Triaged** |

**Grand union:** `2,114` unique product repositories across `22` sources (`~105` matched prior dossiers). This rerun triaged `~2,009` remaining repos via `66` standalone dossiers (`50 + 16`), `19` verdict-homogeneous clusters, `23` alias rows, and `22` hygiene exclusions. All three Tier-1 sources stand at `100.0%` verified accounting.

---

## 2. Promotion Rubric and Verdict-Homogeneity Rule

A repository receives a standalone `dossiers/<slug>/README.md` dossier only when it passes three gatekeepers and at least one novelty trigger:

1. **Gatekeeper 1 (Non-Duplicate):** Not already audited or aliased inside `dossiers/README.md`.
2. **Gatekeeper 2 (Active In-Domain Software):** Not archived, not a book/course/guide, and not an unrelated vertical app.
3. **Gatekeeper 3 (Non-Isomorphic Architecture):** Not another identical Electron, Tauri, or `tmux` wrapper around external CLIs.
4. **Novelty Triggers:** (A) Novel technical mechanism. (B) Official vendor or open-spec boundary (`ADR-0008`, `DESIGN.md`, `gh-aw`, `sandbox-runtime`). (C) Credible native Rust, Zig, `GPUI`, or `libghostty` benchmark peer.

**Verdict-Homogeneity Rule:** Every grouped cluster dossier holds **exactly one canonical verdict** (`Supersede`, `Foundation`, `Interop`, or `Disqualified`) so `srx-docgen` counts stay exact. Copyleft, source-available, and archived repositories live inside dedicated `Disqualified` clusters (`copyleft-ades`, `copyleft-audit-tools`).

---

## 3. Repository Alias and Lineage Map

Map alternate, renamed, sub-repo, and grouped entries to canonical Sharbh dossiers to prevent duplicate files:

| Harvested Repository | Canonical Dossier | Note |
| :--- | :--- | :--- |
| `swe-agent/swe-agent` | [mini-swe-agent](./mini-swe-agent/README.md) | Track 2 legacy monolith + minimal sibling |
| `langchain-ai/langgraph` | [langgraph-deepagents-dbos](./langgraph-deepagents-dbos/README.md) | Track 8B grouped SDK dossier |
| `openai/openai-agents-python`, `openai/openai-agents-js` | [cross-lang-agent-sdks](./cross-lang-agent-sdks/README.md) | Track 8B cross-language SDKs |
| `huggingface/smolagents`, `pydantic/pydantic-ai`, `strands-agents/harness-sdk` | [cross-lang-agent-sdks](./cross-lang-agent-sdks/README.md) | Track 8B cross-language SDKs |
| `eyaltoledano/claude-task-master` | [taskmaster](./taskmaster/README.md) | Track 7 (`Disqualified`, Commons Clause) |
| `agentsmd/agents.md` | [agents-md](./agents-md/README.md) | Track 7 open convention |
| `github/copilot-cli` | [github-copilot-cli](./github-copilot-cli/README.md) | Track 4 vendor CLI (`Interop`) |
| `agentclientprotocol/agent-client-protocol` | [acp](./acp/README.md) | Track 16A open protocol |
| `modelcontextprotocol/modelcontextprotocol`, `modelcontextprotocol/servers` | [mcp](./mcp/README.md) | Track 16A open protocol |
| `ruvnet/ruflo` | [claude-flow](./claude-flow/README.md) | Renamed from `ruvnet/claude-flow` |
| `njbrake/agent-of-empires` | [tmux-mux](./tmux-mux/README.md) | Org transfer to `agent-of-empires/agent-of-empires` |
| `api-evangelist/emdash` | [emdash](./emdash/README.md) | Third-party API profile of `generalaction/emdash` |
| `alisharjeell/termotebackend` | [gpui-rust-ades](./gpui-rust-ades/README.md) | Backend sibling of `alisharjeell/termote` |
| `anthropics/skills` | [agent-skills](./agent-skills/README.md) | Track 7 open standard (also linked in `skill-catalogs`) |
| `stravu/crystal` | [crystal-nimbalyst](./crystal-nimbalyst/README.md) | Deprecated Crystal; active Nimbalyst moved to [nimbalyst](./nimbalyst/README.md) |
| `aeonfun/aeon` | [ci-agent-runners](./ci-agent-runners/README.md) | Renamed to `aeonfun/diel-cloud` (routed to `ci-agent-runners`) |
| `ai4kanban/ai4kanban` | [worktree-ades](./worktree-ades/README.md) | Renamed to `wildcrane-ai/wildcrane` (routed to `worktree-ades`) |
| `amirfish1/claude-command-center` | [copyleft-ades](./copyleft-ades/README.md) | Renamed to `amirfish1/ccc` (routed to `copyleft-ades`) |
| `anton-abyzov/specwithcode` | [worktree-ades](./worktree-ades/README.md) | Renamed to `anton-abyzov/persi` (routed to `worktree-ades`) |
| `layernorm/overlay-web` | [copyleft-ades](./copyleft-ades/README.md) | Renamed to `LayerNorm/overlay` (routed to `copyleft-ades`) |
| `mertkayacs/reevesagents` | [tmux-mux](./tmux-mux/README.md) | Renamed to `EschatiaLabs/reevesagents` (routed to `tmux-mux`) |
| `taskdeskdev/taskdesk` | [worktree-ades](./worktree-ades/README.md) | Renamed to `dreamshiftdev/dreamshift` (routed to `worktree-ades`) |
| `the-anthropocene/ade` | [fleet-swarms](./fleet-swarms/README.md) | Renamed to `The-Anthropocene/atlas-ade` (already audited in `fleet-swarms`) |
| `e2b-dev/E2B` | [e2b](./e2b/README.md) | Canonical Track 5 microVM sandbox alias |
| `mnfst/manifest` | [manifest](./manifest/README.md) | Canonical Track 9 LLM router alias |
| `MoonshotAI/kimi-code` | [kimi-code-cli](./kimi-code-cli/README.md) | Alternate Kimi Code CLI slug (`MoonshotAI/kimi-cli` archived) |
| `anthropics/claude-agent-sdk-typescript` | [claude-agent-sdk](./claude-agent-sdk/README.md) | TypeScript SDK sibling of Claude Agent SDK |
| `anthropic-experimental/sandbox-runtime` | [sandbox-runtime](./sandbox-runtime/README.md) | Canonical Track 5 sandbox-runtime dossier |
| `badlogic/pi-mono` | [pi](./pi/README.md) | Monorepo housing `pi` coding agent |
| `OpenHands/OpenHands-CLI` | [openhands](./openhands/README.md) | CLI sibling of OpenHands |
| `langchain-ai/deepagents` | [langgraph-deepagents-dbos](./langgraph-deepagents-dbos/README.md) | Grouped Track 8B SDK dossier |
| `herdrdev/herdr-app`, `herdrdev/herdr-core` | [herdr](./herdr/README.md) | Split app/core repos of Herdr |
| `Hmbown/CodeWhale` | [codewhale](./codewhale/README.md) | Canonical CodeWhale dossier |
| `hotovo/aider-desk` | [aider-desk](./aider-desk/README.md) | Renamed to `magiksoft/aider-desk` (verified 2026-12-21) |
| `errata-ai/vale` | [asd-ste100-linters](./asd-ste100-linters/README.md) | Renamed to `vale-cli/vale` (verified 2026-12-21) |
| `CodebuffAI/codebuff` | [codebuff](./codebuff/README.md) | Renamed to `CodebuffAI/freebuff` (verified 2026-12-21) |
| `yetone/avante.nvim` | [neovim-ai](./neovim-ai/README.md) | Renamed to `avante-corp/avante.nvim` (verified 2026-12-21) |
| `prisma/prisma` | [prisma](./prisma/README.md) | Renamed to `prisma/orm` (verified 2026-12-21) |
| `OpenInterpreter/open-interpreter` | [rust-cli-agents](./rust-cli-agents/README.md) | Renamed to `openinterpreter/openinterpreter` (already audited in `rust-cli-agents`) |
| `antinomyhq/forge` | [forgecode](./forgecode/README.md) | Renamed to `tailcallhq/forgecode` (verified 2026-12-21) |
| `letta-ai/letta-code` | [letta](./letta/README.md) | Official coding CLI sibling covered in `letta` dossier |
| `gavrielc/nanoclaw` | [nanoclaw](./nanoclaw/README.md) | Transferred to `nanocoai/nanoclaw` (verified 2026-12-21) |
| `anthropics/claude-code` | [claude-code](./claude-code/README.md) | Official Claude Code repo (dossier header tracks Apache-2.0 ACP wrapper) |
| `GCWing/BitFun` | [openbitfun](./openbitfun/README.md) | Renamed to `openBitFun/OpenBitFun` (verified 2026-12-21) |
| `anomalyco/opencode-sdk-js`, `anomalyco/opencode-sdk-go`, `anomalyco/opencode-sdk-python` | [opencode](./opencode/README.md) | Official OpenCode language SDK repositories |
| `open-gitagent/gitclaw` | [gitagent](./gitagent/README.md) | Renamed to `open-gitagent/gitagent` (verified 2026-12-21) |
| `opensquilla/opensquilla` | [opensquilla](./opensquilla/README.md) | Renamed to `TokenRhythm/opensquilla` (verified 2026-12-21) |
| `paoloanzn/free-code` | [free-code](./free-code/README.md) | Renamed to `freecodexyz/free-code` (verified 2026-12-21) |
| `getcursor/cursor` | [cursor](./cursor/README.md) | Cursor public issue/metadata repository alias |
| `sst/opencode`, `opencode-ai/opencode` | [opencode](./opencode/README.md) | Legacy org slugs prior to `anomalyco/opencode` |
| `All-Hands-AI/OpenHands` | [openhands](./openhands/README.md) | Legacy org slug prior to `OpenHands/OpenHands` |
| `JetBrains/Junie` | [jetbrains-junie](./jetbrains-junie/README.md) | Canonical JetBrains Junie dossier alias |
| `microsandbox/microsandbox` | [microsandbox](./microsandbox/README.md) | Renamed to `superradcompany/microsandbox` (verified 2026-12-21) |
| `github/copilot-sdk` | [copilot-sdk](./copilot-sdk/README.md) | Redirected to `microsoft/copilot-sdk` (verified 2026-12-21) |
| `1ay1/agentty` | [xibe](./xibe/README.md) | Renamed to `xibe-ai/xibe` (verified 2026-12-21) |
| `ErikBjare/gptme` | [gptme](./gptme/README.md) | Transferred to `gptme/gptme` (verified 2026-12-21) |
| `mozilla-ai/tinyagent` | [any-agent](./any-agent/README.md) | Graduated minimal successor package referenced in `any-agent` dossier |
| `mediar-ai/screenpipe` | [screenpipe](./screenpipe/README.md) | Transferred to `screenpipe/screenpipe` (verified 2026-12-21) |
| `jlowin/fastmcp` | [fastmcp](./fastmcp/README.md) | Transferred to `PrefectHQ/fastmcp` (verified 2026-12-21) |
| `cyclotruc/gitingest` | [gitingest](./gitingest/README.md) | Transferred to `coderamp-labs/gitingest` (verified 2026-12-21) |
| `princeton-nlp/SWE-bench` | [swe-bench](./swe-bench/README.md) | Transferred to `SWE-bench/SWE-bench` (verified 2026-12-21) |
| `danny-avila/LibreChat` | [librechat](./librechat/README.md) | Transferred to `LibreChat-AI/LibreChat` (verified 2026-12-21) |
| `mendableai/firecrawl` | [firecrawl](./firecrawl/README.md) | Transferred to `firecrawl/firecrawl` (verified 2026-12-21) |
| `lobehub/lobe-chat` | [lobehub](./lobehub/README.md) | Renamed to `lobehub/lobehub` (verified 2026-12-21) |
| `explodinggradients/ragas` | [ragas](./ragas/README.md) | Transferred to `vibrantlabsai/ragas` (verified 2026-12-21) |
| `jxnl/instructor` | [instructor](./instructor/README.md) | Transferred to `567-labs/instructor` (verified 2026-12-21) |
| `jerryjliu/llama_index` | [llama-index](./llama-index/README.md) | Transferred to `run-llama/llama_index` (verified 2026-12-21) |
| `microsoft/guidance` | [guidance](./guidance/README.md) | Transferred to `guidance-ai/guidance` (verified 2026-12-21) |
| `get-convex/chef` | [convex-chef](./convex-chef/README.md) | Transferred to `convex/chef` (verified 2026-12-21) |
| `Torantulino/Auto-GPT` | [autogpt](./autogpt/README.md) | Transferred and renamed to `Significant-Gravitas/AutoGPT` (verified 2026-12-21) |
| `Significant-Gravitas/Auto-GPT` | [autogpt](./autogpt/README.md) | Renamed to `Significant-Gravitas/AutoGPT` (verified 2026-12-21) |
| `logspace-ai/langflow` | [langflow](./langflow/README.md) | Transferred to `langflow-ai/langflow` (verified 2026-12-21) |
| `hiyouga/LLaMA-Factory` | [llama-factory](./llama-factory/README.md) | Renamed to `hiyouga/LlamaFactory` (verified 2026-12-21) |
| `DS4SD/docling` | [docling](./docling/README.md) | Transferred to `docling-project/docling` (verified 2026-12-21) |
| `containers/podman` | [podman](./podman/README.md) | Transferred to `podman-container-tools/podman` (verified 2026-12-21) |
| `containers/libpod` | [podman](./podman/README.md) | Renamed and transferred to `podman-container-tools/podman` (verified 2026-12-21) |
| `jdx/rtx` | [mise](./mise/README.md) | Renamed to `jdx/mise` (verified 2026-12-21) |
| `jdxcode/rtx` | [mise](./mise/README.md) | Transferred and renamed to `jdx/mise` (verified 2026-12-21) |
| `VikParuchuri/marker` | [marker](./marker/README.md) | Transferred to `datalab-to/marker` (verified 2026-12-21) |
| `debanjum/khoj` | [khoj](./khoj/README.md) | Transferred to `khoj-ai/khoj` (verified 2026-12-21) |
| `charliermarsh/ruff` | [ruff](./ruff/README.md) | Transferred to `astral-sh/ruff` (verified 2026-12-21) |
| `Boshen/oxc` | [oxc](./oxc/README.md) | Transferred to `oxc-project/oxc` (verified 2026-12-21) |
| `tursodatabase/limbo` | [turso](./turso/README.md) | Renamed/transferred to `tursodatabase/turso` (verified 2026-12-22) |
| `semi-technologies/weaviate` | [weaviate](./weaviate/README.md) | Transferred to `weaviate/weaviate` (verified 2026-12-22) |
| `get-convex/convex-backend` | [convex-backend](./convex-backend/README.md) | Transferred to `convex/convex-backend` (verified 2026-12-22) |
| `libsql/libsql` | [libsql](./libsql/README.md) | Transferred to `tursodatabase/libsql` (verified 2026-12-22) |
| `tantivy-search/tantivy` | [tantivy](./tantivy/README.md) | Transferred to `quickwit-oss/tantivy` (verified 2026-12-23) |
| `mholt/caddy` | [caddy](./caddy/README.md) | Transferred to `caddyserver/caddy` (verified 2026-12-23) |
| `containous/traefik` | [traefik](./traefik/README.md) | Transferred to `traefik/traefik` (verified 2026-12-23) |
| `tui-rs-revival/ratatui` | [ratatui](./ratatui/README.md) | Transferred to `ratatui/ratatui` (verified 2026-12-23) |
| `extrawurst/gitui` | [gitui](./gitui/README.md) | Transferred to `gitui-org/gitui` (verified 2026-12-23) |
| `coreos/etcd` | [etcd](./etcd/README.md) | Transferred to `etcd-io/etcd` (verified 2026-12-23) |
| `mozilla/sops` | [sops](./sops/README.md) | Transferred to `getsops/sops` (verified 2026-12-23) |
| `stedolan/jq` | [jq](./jq/README.md) | Transferred to `jqlang/jq` (verified 2026-12-23) |
| `yandex/ClickHouse` | [clickhouse](./clickhouse/README.md) | Transferred to `ClickHouse/ClickHouse` (verified 2026-12-23) |
| `timberio/vector` | [vector](./vector/README.md) | Transferred to `vectordotdev/vector` (verified 2026-12-23) |
| `kubernetes/helm` | [helm](./helm/README.md) | Transferred to `helm/helm` (verified 2026-12-23) |
| `windmilleng/tilt` | [tilt](./tilt/README.md) | Transferred to `tilt-dev/tilt` (verified 2026-12-23) |
| `rancher/k3s` | [k3s](./k3s/README.md) | Transferred to `k3s-io/k3s` (verified 2026-12-23) |
| `jetstack/cert-manager` | [cert-manager](./cert-manager/README.md) | Transferred to `cert-manager/cert-manager` (verified 2026-12-23) |
| `crossplaneio/crossplane` | [crossplane](./crossplane/README.md) | Transferred to `crossplane/crossplane` (verified 2026-12-23) |
| `runconduit/conduit` | [linkerd2](./linkerd2/README.md) | Transferred to `linkerd/linkerd2` (verified 2026-12-23) |
| `vmware-tanzu/velero` | [velero](./velero/README.md) | Transferred to `velero-io/velero` (verified 2026-12-23) |
| `heptio/velero` | [velero](./velero/README.md) | Transferred to `velero-io/velero` (verified 2026-12-23) |
| `containers/podman-desktop` | [podman-desktop](./podman-desktop/README.md) | Transferred to `podman-desktop/podman-desktop` (verified 2026-12-24) |
| `vmware/harbor` | [harbor](./harbor/README.md) | Transferred to `goharbor/harbor` (verified 2026-12-24) |
| `kinvolk/headlamp` | [headlamp](./headlamp/README.md) | Transferred to `kubernetes-sigs/headlamp` (verified 2026-12-24) |
| `headlamp-k8s/headlamp` | [headlamp](./headlamp/README.md) | Transferred to `kubernetes-sigs/headlamp` (verified 2026-12-24) |
| `argoproj/argo` | [argo-workflows](./argo-workflows/README.md) | Renamed to `argoproj/argo-workflows` (verified 2026-12-24) |
| `aws/karpenter-core` | [karpenter](./karpenter/README.md) | Transferred to `kubernetes-sigs/karpenter` (verified 2026-12-24) |
| `bitnami-labs/sealed-secrets` | [sealed-secrets](./sealed-secrets/README.md) | Transferred to `bitnami/sealed-secrets` (verified 2026-12-24) |
| `armosec/kubescape` | [kubescape](./kubescape/README.md) | Transferred to `kubescape/kubescape` (verified 2026-12-24) |
| `coreos/dex` | [dex](./dex/README.md) | Transferred to `dexidp/dex` (verified 2026-12-24) |
| `up9inc/mizu` | [kubeshark](./kubeshark/README.md) | Renamed to `kubeshark/kubeshark` (verified 2026-12-24) |
| `youtube/vitess` | [vitess](./vitess/README.md) | Transferred to `vitessio/vitess` (verified 2026-12-24) |
| `improbable-eng/thanos` | [thanos](./thanos/README.md) | Transferred to `thanos-io/thanos` (verified 2026-12-24) |
| `pusher/oauth2_proxy` | [oauth2-proxy](./oauth2-proxy/README.md) | Transferred to `oauth2-proxy/oauth2-proxy` (verified 2026-12-24) |
| `mashape/kong` | [kong](./kong/README.md) | Transferred to `Kong/kong` (verified 2026-12-24) |
| `miekg/coredns` | [coredns](./coredns/README.md) | Transferred to `coredns/coredns` (verified 2026-12-24) |
| `kubernetes-incubator/external-dns` | [external-dns](./external-dns/README.md) | Transferred to `kubernetes-sigs/external-dns` (verified 2026-12-24) |
| `google/metallb` | [metallb](./metallb/README.md) | Transferred to `metallb/metallb` (verified 2026-12-24) |
| `iresty/apisix` | [apisix](./apisix/README.md) | Transferred to `apache/apisix` (verified 2026-12-24) |
| `apache/incubator-apisix` | [apisix](./apisix/README.md) | Graduated to `apache/apisix` (verified 2026-12-24) |
| `weaveworks/cortex` | [cortex](./cortex/README.md) | Transferred to `cortexproject/cortex` (verified 2026-12-24) |
| `clems4ever/authelia` | [authelia](./authelia/README.md) | Transferred to `authelia/authelia` (verified 2026-12-24) |
| `pyroscope-io/pyroscope` | [pyroscope](./pyroscope/README.md) | Transferred to `grafana/pyroscope` (verified 2026-12-24) |
| `vectorizedio/redpanda` | [redpanda](./redpanda/README.md) | Renamed to `redpanda-data/redpanda` (verified 2026-12-24) |
| `BeryJu/authentik` | [authentik](./authentik/README.md) | Transferred to `goauthentik/authentik` (verified 2026-12-24) |
| `elasticsearch/elasticsearch` | [elasticsearch](./elasticsearch/README.md) | Renamed to `elastic/elasticsearch` (verified 2026-12-25) |
| `elasticsearch/kibana` | [kibana](./kibana/README.md) | Renamed to `elastic/kibana` (verified 2026-12-25) |
| `influxdb/influxdb` | [influxdb](./influxdb/README.md) | Renamed to `influxdata/influxdb` (verified 2026-12-25) |
| `talos-systems/talos` | [talos](./talos/README.md) | Renamed to `siderolabs/talos` (verified 2026-12-25) |
| `kubernetes-sigs/cri-o` | [cri-o](./cri-o/README.md) | Transferred to `cri-o/cri-o` (verified 2026-12-25) |
| `kubernetes-incubator/cri-o` | [cri-o](./cri-o/README.md) | Transferred to `cri-o/cri-o` (verified 2026-12-25) |
| `intel/cloud-hypervisor` | [cloud-hypervisor](./cloud-hypervisor/README.md) | Transferred to `cloud-hypervisor/cloud-hypervisor` (verified 2026-12-25) |
| `apache/incubator-airflow` | [airflow](./airflow/README.md) | Graduated to `apache/airflow` (verified 2026-12-25) |
| `elasticsearch/logstash` | [logstash](./logstash/README.md) | Renamed to `elastic/logstash` (verified 2026-12-25) |
| `docker/distribution` | [distribution](./distribution/README.md) | Transferred to `distribution/distribution` (verified 2026-12-25) |
| `hypermodeinc/dgraph` | [dgraph](./dgraph/README.md) | Transferred to `dgraph-io/dgraph` (verified 2026-12-25) |
| `emqtt/emqttd` | [emqx](./emqx/README.md) | Renamed to `emqx/emqx` (verified 2026-12-25) |
| `emqx/emqttd` | [emqx](./emqx/README.md) | Renamed to `emqx/emqx` (verified 2026-12-25) |
| `rancher/harvester` | [harvester](./harvester/README.md) | Transferred to `harvester/harvester` (verified 2026-12-25) |
| `spotify/backstage` | [backstage](./backstage/README.md) | Transferred to `backstage/backstage` (verified 2026-12-25) |
| `prestosql/presto` | [trino](./trino/README.md) | Renamed to `trinodb/trino` (verified 2026-12-25) |
| `apache/incubator-doris` | [doris](./doris/README.md) | Graduated to `apache/doris` (verified 2026-12-25) |
| `apache/incubator-flink` | [flink](./flink/README.md) | Graduated to `apache/flink` (verified 2026-12-25) |
| `apache/arrow-datafusion` | [datafusion](./datafusion/README.md) | Renamed to `apache/datafusion` (verified 2026-12-25) |
| `ritchie46/polars` | [polars](./polars/README.md) | Transferred to `pola-rs/polars` (verified 2026-12-25) |
| `apache/incubator-iceberg` | [iceberg](./iceberg/README.md) | Graduated to `apache/iceberg` (verified 2026-12-25) |
| `twitter/zipkin` | [zipkin](./zipkin/README.md) | Transferred to `openzipkin/zipkin` (verified 2026-12-25) |
| `apache/incubator-superset` | [superset](./superset/README.md) | Graduated to `apache/superset` (verified 2026-12-25) |
| `airbnb/superset` | [superset](./superset/README.md) | Donated to `apache/superset` (verified 2026-12-25) |
| `airbnb/caravel` | [superset](./superset/README.md) | Renamed and donated to `apache/superset` (verified 2026-12-25) |
| `uber/hudi` | [hudi](./hudi/README.md) | Donated to `apache/hudi` (verified 2026-12-25) |
| `apache/incubator-hudi` | [hudi](./hudi/README.md) | Graduated to `apache/hudi` (verified 2026-12-25) |
| `linkedin/datahub` | [datahub](./datahub/README.md) | Transferred to `datahub-project/datahub` (verified 2026-12-25) |
| `gojek/feast` | [feast](./feast/README.md) | Transferred to `feast-dev/feast` (verified 2026-12-25) |
| `great-expectations/great_expectations` | [great-expectations](./great-expectations/README.md) | Transferred to `fivetran/great_expectations` (verified 2026-12-26) |
| `iterative/dvc` | [dvc](./dvc/README.md) | Transferred to `treeverse/dvc` (verified 2026-12-26) |
| `apache/incubator-pinot` | [pinot](./pinot/README.md) | Graduated to `apache/pinot` (verified 2026-12-26) |
| `druid-io/druid` | [druid](./druid/README.md) | Donated to `apache/druid` (verified 2026-12-26) |
| `apache/incubator-druid` | [druid](./druid/README.md) | Graduated to `apache/druid` (verified 2026-12-26) |
| `apache/incubator-beam` | [beam](./beam/README.md) | Graduated to `apache/beam` (verified 2026-12-26) |
| `EverythingMe/redash` | [redash](./redash/README.md) | Transferred to `getredash/redash` (verified 2026-12-26) |
| `kubeflow/kfserving` | [kserve](./kserve/README.md) | Renamed and transferred to `kserve/kserve` (verified 2026-12-26) |
| `NVIDIA/triton-inference-server` | [triton](./triton/README.md) | Transferred to `triton-inference-server/server` (verified 2026-12-26) |
| `NVIDIA/tensorrt-inference-server` | [triton](./triton/README.md) | Renamed and transferred to `triton-inference-server/server` (verified 2026-12-26) |
| `lyft/flyte` | [flyte](./flyte/README.md) | Transferred to `flyteorg/flyte` (verified 2026-12-26) |
| `apache/incubator-nifi` | [nifi](./nifi/README.md) | Graduated to `apache/nifi` (verified 2026-12-26) |
| `cube-js/cube.js` | [cube](./cube/README.md) | Renamed to `cube-js/cube` (verified 2026-12-26) |
| `allegroai/clearml` | [clearml](./clearml/README.md) | Transferred to `clearml/clearml` (verified 2026-12-26) |
| `allegroai/trains` | [clearml](./clearml/README.md) | Renamed and transferred to `clearml/clearml` (verified 2026-12-26) |
| `pingcap/tikv` | [tikv](./tikv/README.md) | Transferred to `tikv/tikv` (verified 2026-12-26) |
| `singularity-data/risingwave` | [risingwave](./risingwave/README.md) | Transferred to `risingwavelabs/risingwave` (verified 2026-12-26) |
| `zinclabs/openobserve` | [openobserve](./openobserve/README.md) | Transferred to `openobserve/openobserve` (verified 2026-12-26) |
| `hyperdxio/hyperdx` | [hyperdx](./hyperdx/README.md) | Acquired and transferred to `ClickHouse/ClickStack` (verified 2026-12-26) |
| `eclipse/mosquitto` | [mosquitto](./mosquitto/README.md) | Transferred to `eclipse-mosquitto/mosquitto` (verified 2026-12-26) |
| `casbin/casbin` | [casbin](./casbin/README.md) | Transferred to `apache/casbin` under ASF Incubator (verified 2026-12-26) |
| `caos/zitadel` | [zitadel](./zitadel/README.md) | Transferred to `zitadel/zitadel` (verified 2026-12-26) |
| `wiretrustee/wiretrustee` | [netbird](./netbird/README.md) | Renamed and transferred to `netbirdio/netbird` (verified 2026-12-26) |
| `markphelps/flipt` | [flipt](./flipt/README.md) | Transferred to `flipt-io/flipt` (verified 2026-12-26) |
| `google/ko` | [ko](./ko/README.md) | Transferred to `ko-build/ko` (verified 2026-12-26) |
| `jetpack-io/devbox` | [devbox](./devbox/README.md) | Transferred to `jetify-com/devbox` (verified 2026-12-26) |
| `affaan-m/everything-claude-code` | [ecc](./ecc/README.md) | Renamed to `affaan-m/ECC` (verified 2026-12-26) |
| `google/gvisor` | [gvisor](./gvisor/README.md) | Transferred to `gvisor/gvisor` (verified 2026-12-26) |
| `rancher/k3d` | [k3d](./k3d/README.md) | Transferred to `k3d-io/k3d` (verified 2026-12-26) |
| `pingcap/chaos-mesh` | [chaos-mesh](./chaos-mesh/README.md) | Transferred to `chaos-mesh/chaos-mesh` (verified 2026-12-26) |
| `oam-dev/kubevela` | [kubevela](./kubevela/README.md) | Transferred to `kubevela/kubevela` (verified 2026-12-26) |
| `containers/skopeo` | [skopeo](./skopeo/README.md) | Transferred to `podman-container-tools/skopeo` (verified 2026-12-26) |
| `projectatomic/skopeo` | [skopeo](./skopeo/README.md) | Transferred to `podman-container-tools/skopeo` (verified 2026-12-26) |
| `containers/buildah` | [buildah](./buildah/README.md) | Transferred to `podman-container-tools/buildah` (verified 2026-12-26) |
| `projectatomic/buildah` | [buildah](./buildah/README.md) | Transferred to `podman-container-tools/buildah` (verified 2026-12-26) |
| `ubuntu/microk8s` | [microk8s](./microk8s/README.md) | Transferred to `canonical/microk8s` (verified 2026-12-26) |
| `flant/werf` | [werf](./werf/README.md) | Transferred to `werf/werf` (verified 2026-12-26) |
| `vmware-tanzu/carvel-kapp` | [kapp](./kapp/README.md) | Transferred to `carvel-dev/kapp` (verified 2026-12-26) |
| `k14s/kapp` | [kapp](./kapp/README.md) | Transferred to `carvel-dev/kapp` (verified 2026-12-26) |
| `vmware-tanzu/carvel-ytt` | [ytt](./ytt/README.md) | Transferred to `carvel-dev/ytt` (verified 2026-12-26) |
| `k14s/ytt` | [ytt](./ytt/README.md) | Transferred to `carvel-dev/ytt` (verified 2026-12-26) |
| `clastix/capsule` | [capsule](./capsule/README.md) | Transferred to `projectcapsule/capsule` (verified 2026-12-26) |
| `containers/youki` | [youki](./youki/README.md) | Transferred to `youki-dev/youki` (verified 2026-12-26) |
| `dragonflyoss/image-service` | [nydus](./nydus/README.md) | Transferred to `dragonflyoss/nydus` (verified 2026-12-26) |
| `XenitAB/spegel` | [spegel](./spegel/README.md) | Transferred to `spegel-org/spegel` (verified 2026-12-26) |
| `plunder-app/kube-vip` | [kube-vip](./kube-vip/README.md) | Transferred to `kube-vip/kube-vip` (verified 2026-12-26) |
| `kinvolk/inspektor-gadget` | [inspektor-gadget](./inspektor-gadget/README.md) | Transferred to `inspektor-gadget/inspektor-gadget` (verified 2026-12-26) |
| `kubecost/opencost` | [opencost](./opencost/README.md) | Transferred to `opencost/opencost` (verified 2026-12-26) |
| `intel/multus-cni` | [multus](./multus/README.md) | Transferred to `k8snetworkplumbingwg/multus-cni` (verified 2026-12-26) |
| `digitalocean/netbox` | [netbox](./netbox/README.md) | Transferred to `netbox-community/netbox` (verified 2026-12-26) |
| `jptosso/coraza-waf` | [coraza](./coraza/README.md) | Transferred to `corazawaf/coraza` (verified 2026-12-26) |
| `vmware-tanzu/pinniped` | [pinniped](./pinniped/README.md) | Transferred to `vmware/pinniped` (verified 2026-12-26) |
| `datawire/ambassador` | [emissary](./emissary/README.md) | Transferred to `emissary-ingress/emissary` (verified 2026-12-26) |
| `facebook/osquery` | [osquery](./osquery/README.md) | Transferred to `osquery/osquery` (verified 2026-12-26) |

---

## 4. Hygiene Exclusion Ledger

Excluded noise repositories receive zero dossier prose and do not alter catalog verdict counts:

| Repository | Code | Reason |
| :--- | :--- | :--- |
| `bojieli/ai-agent-book` | `BOOK` | Educational book repository, not an ADE runtime |
| `shanraisshan/claude-code-best-practice` | `GUIDE` | Static HTML best-practice guide |
| `ykdojo/claude-code-tips` | `GUIDE` | Tip collection and scripts (`NOASSERTION`) |
| `datatalksclub/ai-dev-tools-zoomcamp` | `COURSE` | Cohort curriculum repository |
| `panaversity/learn-agentic-ai` | `COURSE` | Learning notebooks and Dapr course |
| `liyupi/code-nav` | `GUIDE` | Community learning roadmap index |
| `trycompai/crm` | `NON_ADE` | Business CRM application |
| `dingtalk-real-ai/dingtalk-workspace-cli` | `NON_ADE` | Enterprise chat suite CLI |
| `mixelpixx/kicad-mcp-server` | `NON_ADE` | PCB CAD MCP server |
| `nocobase/nocobase` | `NON_ADE` | Low-code business platform (`NOASSERTION`) |
| `deepnote/deepnote` | `NON_ADE` | Data notebook IDE |
| `marionettejs/marionette` | `NON_ADE` | JS frontend UI framework |
| `dromara/liteflow` | `NON_ADE` | Java rule engine |
| `simplexai-labs/linger` | `NON_ADE` | Consumer PC assistant (`NOASSERTION`) |
| `cirosantilli/china-dictatorship` | `SPAM` | Off-topic content inside `topic:ai-design` |
| `kyrolabs/awesome-agents`, `kyrolabs/awesome-langchain`, `awesome-*` | `LIST` | Meta index repositories |
| `andyrewlee/awesome-agent-orchestrators` | `LIST` | Tier-1 awesome-list index repository |
| `bradAGI/awesome-cli-coding-agents` | `LIST` | Tier-2 awesome-list index repository |
| `hesreallyhim/awesome-claude-code` | `LIST` | Tier-2 awesome-list index repository |
| `xiaohei-info/awesome-personal-agent` | `LIST` | Curated awesome-list index repository |
| `agentsmesh/agentsmesh` | `GONE` | Repository returned HTTP 404 or became private (live check 2026-12-20) |
| `caffeinatedsoftwarellc/agora` | `GONE` | Repository returned HTTP 404 or became private (live check 2026-12-20) |
| `francescoalemanno/dex` | `GONE` | Repository returned HTTP 404 or became private (live check 2026-12-20) |
| `michaelshimeles/ralphy` | `GONE` | Repository returned HTTP 404 or became private (live check 2026-12-20) |
| `proliferate-ai/proliferate` | `GONE` | Repository returned HTTP 404 or became private (live check 2026-12-20) |
| `thefrederiksen/devthrottle` | `GONE` | Repository returned HTTP 404 or became private (live check 2026-12-20) |
| `arcadeai-labs/smithery-cli` | `GONE` | Repository returned HTTP 404 or was removed (live check 2026-12-21) |
| `user-attachments/assets` | `NOISE` | GitHub attachment URL artifact parsed from awesome-list Markdown |
| `sindresorhus/awesome` | `LIST` | Meta awesome-list manifesto badge link |
| `zebbern/claude-code-guide` | `GUIDE` | Static guide repository, not an ADE runtime |
| `wesammustafa/Claude-Code-Everything-You-Need-to-Know` | `GUIDE` | Reference guide repository, not an ADE runtime |
| `luongnv89/claude-howto` | `GUIDE` | Tutorial guide repository, not an ADE runtime |
| `LukeRenton/explore-claude-code` | `GUIDE` | Reference notes repository, not an ADE runtime |
| `shareAI-lab/learn-claude-code` | `COURSE` | Educational walkthrough repository, not an ADE runtime |
| `danielrosehill/Claude-Code-Repos-Index` | `LIST` | Curated repository index |
| `shareAI-lab/claw0` | `COURSE` | Educational scratch-build course repository, not an ADE runtime |
| `costiash/claude-code-docs` | `GUIDE` | Documentation mirror repository, not an ADE runtime |
| `VILA-Lab/Dive-into-Claude-Code` | `GUIDE` | Educational walkthrough guide repository, not an ADE runtime |
| `EthicalML/awesome-artificial-intelligence-regulation` | `LIST` | Curated awesome-list index repository |
| `EthicalML/awesome-artificial-intelligence-guidelines` | `LIST` | Curated awesome-list index repository |
| `ahmadyan/awesome-coding-agents` | `LIST` | Curated awesome-list index repository |
| `ahmadyan/awesome-personal-agents` | `LIST` | Curated awesome-list index repository |
| `ahmadyan/awesome-software-factory` | `LIST` | Curated awesome-list index repository |
| `ajeetraina/awesome-ai-coding-agents` | `LIST` | Curated awesome-list index repository |
| `ajeetraina/awesome-docker-sbx` | `LIST` | Curated awesome-list index repository |

---

## 5. Rerun Protocol

1. Fetch raw Markdown from all awesome lists and JSON from GitHub topic APIs.
2. Deduplicate repository slugs against Section 3 (`Alias`) and Section 4 (`Hygiene Exclusion Ledger`).
3. Verify root `LICENSE` files directly before assigning any verdict or promoting `-` entries.
4. Classify each novel repository using Section 2 into a standalone dossier or verdict-homogeneous cluster.
5. Run `cargo xtask docs sync` and `cargo xtask docs check` to confirm zero drift and zero broken links.
