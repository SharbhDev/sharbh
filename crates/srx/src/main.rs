#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Unified Sharbh terminal binary (`srx`): interactive TUI on a TTY, scriptable CLI otherwise.

mod acp;
mod airgap;
mod antigravity_cli;
mod audit;
mod blob;
mod bots;
mod client;
mod diag;
mod drill;
mod drill_card;
mod gateway;
mod hub;
mod icons;
mod ide_cli;
mod mcp;
mod mesh;
mod open_cli;
mod opencode_cli;
mod orca_cli;
mod plugin;
mod proximity;
mod report;
mod scan;
mod t3_cli;
mod update;
mod workers;
mod wrap;
mod zed_dx;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use sha2::{Digest, Sha256};
use srx_icons::theme::{
    AnsiTokens, OutputCapability, ResolveInput, ResolvedTheme, TOKENS_SCHEMA_SHA256, ThemeFamily,
    ThemeId, ThemeResolver, detect_output_capability, format_ansi_fg, format_safety_capsule_line,
    spec_for,
};
use srx_icons::{DefaultIconRegistry, IconMode, IconRegistry};
use srx_kernel::{
    ConfigResolver, DefaultConfigResolver, DefaultPlanEngine, KernelError, MAX_PLAN_DOC_BYTES,
    PlanEngine, build_plan_edges, parse_style_config_layers, sync_readme_guarded_blocks,
};
use srx_kit::fonts::{
    FontFallbackReason, ResolvedFontProfile, SHARBH_NF_EXPECTED_FILES, audit_ttf_cleanroom,
    default_sidecar_font_dirs, parse_manifest_hashes, resolve_desktop_font_profile,
    sha256_hex as kit_sha256_hex, user_font_install_dir,
};
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyEngine, PolicyRequest};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, PlanDiagnostic, PlanItemSummary, PlanKind,
    SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_sandbox::{LocalSandboxProvider, run_doctor_probes};
use srx_sys::{AdvisoryFileLock, ConfinedDir, FileLock, NativeFs, OsFs, SysError};
use std::collections::BTreeSet;
use std::io::{ErrorKind, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "srx",
    version,
    about = "Unified Sharbh terminal UI (TTY) and scriptable CLI (subcommands or piped output).",
    subcommand_precedence_over_arg = true
)]
struct Cli {
    /// Override active built-in theme slug (e.g. sharbh-dark, patra-light, shulni, prangri, hc-dark).
    #[arg(long, global = true)]
    theme: Option<String>,
    /// Explicitly enable or disable CVD-safe signal colors.
    #[arg(long, global = true)]
    cvd_safe: Option<bool>,
    /// Force ASCII-only status icons.
    #[arg(long, global = true)]
    ascii_icons: bool,
    /// Opt into Sharbh Nerd Font PUA status glyphs.
    #[arg(long, global = true)]
    nerd_font: bool,
    /// Override active font profile (system-native, sharbh-nf, sharbh-nf-mono, sharbh-go).
    #[arg(long, global = true)]
    font_profile: Option<String>,
    /// Override adaptive fidelity profile (auto, terminal, embedded, flat, balanced, full).
    #[arg(long, global = true)]
    fidelity_profile: Option<String>,
    /// Override window backdrop mode (auto, vibrancy, opaque).
    #[arg(long, global = true)]
    backdrop_mode: Option<String>,
    /// Start interactive TUI in compact single-pane mode for 80x24 SSH sessions.
    #[arg(long)]
    mini: bool,
    /// Run a headless TUI smoke render and exit.
    #[arg(long)]
    smoke_render: bool,
    /// Connect interactive TUI to a live srxd daemon state directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Force OS terminal sandbox for the session.
    #[arg(long)]
    sandbox: bool,
    /// Boot with zero third-party plugins active (ConfigLayer::Cli).
    #[arg(long, global = true)]
    safe_mode: bool,
    /// Disable all third-party plugins for this invocation (ConfigLayer::Cli).
    #[arg(long, global = true)]
    no_plugins: bool,
    /// Structured non-interactive output format (text, json, stream-json).
    #[arg(long, global = true, default_value = "text")]
    output_format: String,
    /// Attach an extra workspace directory (repeatable).
    #[arg(long = "add-dir", global = true)]
    add_dirs: Vec<PathBuf>,
    /// Override interaction mode (plan, fast, agent) for headless prompts.
    #[arg(long, global = true)]
    mode: Option<String>,
    /// Run a non-interactive one-shot prompt and exit.
    #[arg(short = 'p', long = "prompt")]
    prompt: Option<String>,
    /// Wait for opened files to close before exiting (Zed parity).
    #[arg(short = 'w', long = "wait")]
    wait: bool,
    /// Add paths to the currently open window (Zed parity).
    #[arg(short = 'a', long = "add")]
    add: bool,
    /// Open paths in a new window (Zed parity).
    #[arg(short = 'n', long = "new")]
    new_window: bool,
    /// Diff two file paths side by side (repeatable, Zed parity).
    #[arg(
        long = "diff",
        num_args = 2,
        value_names = ["LEFT", "RIGHT"],
        action = clap::ArgAction::Append
    )]
    diff: Vec<String>,
    /// Files, `path[:line[:col]]`, `-` (stdin), or `ssh://...` remote URIs to open.
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,
    /// Continue the most recent durable chat session.
    #[arg(short = 'c', long = "continue")]
    continue_last: bool,
    /// Resume a specific durable chat session ID.
    #[arg(short = 's', long = "session")]
    session_id: Option<String>,
    /// Default model ID for chat turns.
    #[arg(short = 'm', long = "model")]
    model: Option<String>,
    /// Default agent mode (`Build`, `Plan`, `General`, `Explore`).
    #[arg(long = "agent", default_value = "Build")]
    agent_mode: String,
    #[command(subcommand)]
    command: Option<Box<Commands>>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    #[command(flatten)]
    Core(CoreCommands),
    #[command(flatten)]
    Orch(OrchCommands),
    #[command(flatten)]
    Platform(PlatformCommands),
    #[command(flatten)]
    Ops(OpsCommands),
    #[command(flatten)]
    Agent(AgentCommands),
    #[command(flatten)]
    Host(HostCommands),
}

#[derive(Debug, Subcommand)]
enum CoreCommands {
    /// Run non-destructive host sandbox and policy diagnostics.
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        sarif: bool,
        #[arg(long)]
        verify_local: bool,
        #[arg(long)]
        airgap: bool,
        #[arg(long)]
        advisory: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Manage the local resident srxd daemon.
    Daemon {
        #[command(subcommand)]
        action: Box<DaemonAction>,
    },
    /// Show resolved fail-closed configuration layers.
    Config {
        #[command(subcommand)]
        action: Box<ConfigAction>,
    },
    /// Evaluate Cedar policy rules and show remediation cards.
    Policy {
        #[command(subcommand)]
        action: Box<PolicyAction>,
    },
    /// Read Git-native Markdown plans under plan/.
    Plan {
        #[command(subcommand)]
        action: Box<PlanAction>,
    },
    /// Print zero-edit shell integration script for OSC 133 marks.
    ShellInit {
        #[arg(value_enum)]
        shell: ShellArg,
    },
    /// Resolve automatic surface selection across CLI, TUI, GUI, Web, and TV.
    Surface {
        #[arg(long)]
        tui: bool,
        #[arg(long)]
        ui: bool,
        #[arg(long)]
        web: bool,
        #[arg(long)]
        kiosk_tv: bool,
        #[arg(long)]
        json: bool,
    },
    /// Draft, validate, redact, and file bug or feature reports.
    Report {
        #[command(subcommand)]
        action: Box<report::ReportAction>,
    },
    /// Manage isolated Git worktree cards.
    Worktree {
        #[command(subcommand)]
        action: Box<orca_cli::WorktreeAction>,
    },
    /// Manage multi-agent orchestration runs.
    Run {
        #[command(subcommand)]
        action: Box<orca_cli::RunAction>,
    },
    /// Manage DAG tasks inside an orchestration run.
    Task {
        #[command(subcommand)]
        action: Box<orca_cli::TaskAction>,
    },
    /// Start or settle worker dispatches.
    Worker {
        #[command(subcommand)]
        action: Box<orca_cli::WorkerAction>,
    },
}

#[derive(Debug, Subcommand)]
enum OrchCommands {
    /// Exchange FIFO messages across workers.
    Inbox {
        #[command(subcommand)]
        action: Box<orca_cli::InboxAction>,
    },
    /// Create and resolve first-wins decision gates.
    Gate {
        #[command(subcommand)]
        action: Box<orca_cli::GateAction>,
    },
    /// Spawn and control live OS PTY sessions.
    Session {
        #[command(subcommand)]
        action: Box<orca_cli::SessionAction>,
    },
    /// Review and decide pending approvals.
    Approval {
        #[command(subcommand)]
        action: Box<orca_cli::ApprovalAction>,
    },
    /// Manage paired mobile, tablet, web, and TV devices.
    Pair {
        #[command(subcommand)]
        action: Box<orca_cli::PairAction>,
    },
    /// Manage self-hosted bots, imports, webhooks, upkeep, and offline bot-eval.
    Bots {
        #[command(subcommand)]
        action: Box<bots::BotsAction>,
    },
    /// List, inspect, or preview built-in Sharbh Trinity themes.
    Theme {
        #[command(subcommand)]
        action: Box<ThemeAction>,
    },
    /// Inspect, verify, preview, or install Sharbh Apache-2.0 Nerd Fonts.
    Font {
        #[command(subcommand)]
        action: Box<FontAction>,
    },
    /// Inspect, verify, resolve, or export Sharbh Apache-2.0 vector icons.
    Icons {
        #[command(subcommand)]
        action: Box<icons::IconsAction>,
    },
    /// Passively import Zed Editor configs, keymaps, debug targets, snippets, and themes.
    Zed {
        #[command(subcommand)]
        action: Box<zed_dx::ZedCommand>,
    },
    /// Clean-room Zed Delta thread sharing and `.zed/` security audit commands.
    Delta {
        #[command(subcommand)]
        action: Box<zed_dx::DeltaCommand>,
    },
    /// Run a read-only two-stage blind hyperplan over IPC (zero srx-agent linkage).
    Hyperplan {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_rounds: Option<u32>,
        #[arg(long)]
        council: bool,
        #[arg(long)]
        preset: Option<String>,
        topic: Vec<String>,
    },
    /// Dispatch a multi-task /work DAG manifest over IPC (0x0138, zero srx-agent linkage).
    Work {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        verify_cmd: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_concurrency: Option<u8>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        topic: Vec<String>,
    },
    /// Start a unified persistent /loop run over IPC (0x0139, alias: goal).
    #[command(visible_alias = "goal")]
    Loop {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        task_key: Option<String>,
        #[arg(long)]
        verify: Option<String>,
        #[arg(long)]
        max_generations: Option<u32>,
        #[arg(long)]
        max_attempts: Option<u32>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        topic: Vec<String>,
    },
    Brainstorm {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_rounds: Option<u32>,
        topic: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum PlatformCommands {
    /// Query the offline code map over IPC (0x0800..=0x08FF).
    Map {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_rounds: Option<u32>,
        topic: Vec<String>,
    },
    /// Serve the origin-isolated web workspace or mint a PairingTicket.
    Web {
        #[command(subcommand)]
        action: Box<WebAction>,
    },
    /// Import or inspect local GGUF model weights via srxd.
    Model {
        #[command(subcommand)]
        action: Box<ModelAction>,
    },
    /// Verify static signed Sharbh Hub snapshots and UserPinned model specs offline.
    Hub {
        #[command(subcommand)]
        action: Box<hub::HubAction>,
    },
    /// Manage local plugins, approvals, revocations, and declarative imports.
    Plugin {
        #[command(subcommand)]
        action: Box<plugin::PluginAction>,
    },
    /// Import, export, fetch, seed, inspect, or explain content-verified blobs via srxd.
    Blob {
        #[command(subcommand)]
        cmd: Box<blob::BlobCommand>,
    },
    /// Export, inspect, import, promote, or discard offline `.srx-depot/` bundles.
    Bundle {
        #[command(subcommand)]
        cmd: Box<airgap::BundleCommand>,
    },
    /// Synchronize offline `.srx-depot/` directories with Lane A pin auto-promotion.
    Depot {
        #[command(subcommand)]
        cmd: Box<airgap::DepotCommand>,
    },
    /// Manage default-off foreground BLE 5 proximity mesh sessions.
    Proximity {
        #[command(subcommand)]
        cmd: Box<proximity::ProximityCommand>,
    },
    /// Manage the opt-in compute and inference mesh over authenticated iroh QUIC.
    Mesh {
        #[command(subcommand)]
        cmd: Box<mesh::MeshCommand>,
    },
    /// Verify Sharbh Gateway attestations, headers, and pack admission offline.
    Gateway {
        #[command(subcommand)]
        action: Box<gateway::GatewayAction>,
    },
    /// Inspect local-first routing decisions via srxd.
    Route {
        #[command(subcommand)]
        action: Box<RouteAction>,
    },
    /// Inspect and control the local LLM inference supervisor.
    Llm {
        #[command(subcommand)]
        action: Box<LlmAction>,
    },
    /// Inspect the out-of-process srx-index worker via srxd.
    Index {
        #[command(subcommand)]
        action: Box<workers::IndexAction>,
    },
}

#[derive(Debug, Subcommand)]
enum OpsCommands {
    /// Inspect and self-test the out-of-process srx-verify worker via srxd.
    Verify {
        #[command(subcommand)]
        action: Box<workers::VerifyAction>,
    },
    /// Run the offline 4-layer containment proof (alias for srx verify drill).
    Demo(Box<drill::VerifyDrillArgs>),
    /// Audit local AI agent key, MCP, dotenv, and sandbox exposure offline.
    Scan(Box<scan::ScanArgs>),
    /// Run any command or coding agent inside a fail-closed sandbox with ambient secrets stripped.
    Wrap(Box<wrap::WrapArgs>),
    /// Inspect and probe the out-of-process srx-relay worker via srxd.
    Relay {
        #[command(subcommand)]
        action: Box<workers::RelayAction>,
    },
    /// Register, pin, inspect, and probe stdio MCP servers via srxd.
    Mcp {
        #[command(subcommand)]
        action: Box<mcp::McpAction>,
    },
    /// Verify and inspect the tamper-evident srx-audit.db ledger.
    Audit {
        #[command(subcommand)]
        action: Box<audit::AuditAction>,
    },
    /// Emit strict-allowlist diagnostic bundles for air-gap inspection.
    Diag {
        #[command(subcommand)]
        action: Box<diag::DiagAction>,
    },
    /// Run local 16 GiB inference verification benchmark inside the repository.
    Bench {
        #[arg(long)]
        verify_16gb: bool,
        #[arg(long, default_value = "llama-server")]
        engine: String,
        #[arg(long)]
        model: Option<PathBuf>,
        #[arg(long)]
        worker_bin: Option<PathBuf>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long, default_value_t = 1800)]
        duration_secs: u64,
        #[arg(long)]
        corpus: Option<PathBuf>,
        #[arg(long)]
        kv_quant: Option<String>,
        #[arg(long, default_value_t = true)]
        with_cargo_check: bool,
    },
    /// Run Sharbh academic research sweeps, catalog checks, and citation audits inside the repository.
    Research {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Discover ADEs, audit dossiers, and run strict product-depth checks inside the repository.
    Scout {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the Agent Client Protocol (ACP v2) JSON-RPC server over stdin/stdout.
    Acp {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        sandbox: bool,
    },
    /// Show model usage, token spend, caps, active sessions, and circuit breaker state.
    Usage {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Manage cron and one-shot scheduled tasks.
    Schedule {
        #[command(subcommand)]
        action: Box<antigravity_cli::ScheduleAction>,
    },
    /// Control isolated out-of-process browser profiles (blocks password-manager vault domains).
    Browser {
        #[command(subcommand)]
        action: Box<antigravity_cli::BrowserAction>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommands {
    /// Fork an active or completed session into the same folder or an isolated worktree.
    Fork {
        session_id: String,
        #[arg(long)]
        turn: Option<u32>,
        #[arg(long)]
        worktree: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Spawn, inspect, message, or stop bounded subagents via srxd.
    Agents {
        #[command(subcommand)]
        action: Box<antigravity_cli::AgentsAction>,
    },
    /// Draft or digest-confirm `/learn` rules and skills under `.agents/`.
    Learn {
        #[command(subcommand)]
        action: Box<antigravity_cli::LearnAction>,
    },
    /// Inspect or update persisted Antigravity ADE settings via srxd.
    Settings {
        #[command(subcommand)]
        action: Box<antigravity_cli::SettingsAction>,
    },
    /// Import Antigravity CLI settings and inspect workspace customizations (dry-run by default).
    ImportAntigravity(Box<antigravity_cli::ImportAntigravityArgs>),
    /// List or invoke built-in Antigravity workflows.
    Workflows {
        #[command(subcommand)]
        action: Box<antigravity_cli::WorkflowsAction>,
    },
    /// Check for or apply SSHSIG-verified Sharbh updates (origin-aware, explicit-only).
    Update(update::UpdateArgs),
    /// Send a prompt to a durable OpenCode-compatible chat session (`srx chat` / `ask`).
    #[command(visible_alias = "ask")]
    Chat {
        prompt: Vec<String>,
        #[arg(short = 's', long)]
        session: Option<String>,
        #[arg(short = 'c', long = "continue")]
        continue_last: bool,
        #[arg(short = 'm', long)]
        model: Option<String>,
        #[arg(long, default_value = "Build")]
        agent: String,
        #[arg(long, default_value = "steer")]
        delivery: String,
        #[arg(long)]
        btw: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Manage durable chat sessions (list, show, delete, move, export, import, revert, compact).
    Sessions {
        #[command(subcommand)]
        action: Box<opencode_cli::SessionsAction>,
    },
    /// Show token and spend usage statistics.
    Stats {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List offline curated models across all 42 providers.
    Models {
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Manage OS-keychain-backed provider account references (never plaintext secrets).
    Auth {
        #[command(subcommand)]
        action: Box<opencode_cli::AuthAction>,
    },
    /// Manage remote SSH, WSL, or relay machines.
    Machine {
        #[command(subcommand)]
        action: Box<opencode_cli::MachineAction>,
    },
    /// List or verify local SKILL.md entries.
    Skill {
        #[command(subcommand)]
        action: Box<opencode_cli::SkillAction>,
    },
    /// Manage cross-surface pinned chat sessions.
    Pins {
        #[command(subcommand)]
        action: Box<opencode_cli::PinsAction>,
    },
    /// List or add hash-anchored inline diff comments.
    DiffComments {
        #[command(subcommand)]
        action: Box<opencode_cli::DiffCommentsAction>,
    },
    /// Import OpenCode JSONC configs and custom agents (dry-run by default).
    ImportOpencode(Box<opencode_cli::ImportOpencodeArgs>),
    /// Check local voice transcripts through `srxd`'s voice safety gate.
    Voice {
        #[command(subcommand)]
        action: Box<opencode_cli::VoiceAction>,
    },
}

#[derive(Debug, Subcommand)]
enum HostCommands {
    /// Create a pairing ticket and render an ASCII/UTF-8 QR pairing block.
    PairQr {
        #[arg(long, default_value = "ios")]
        surface: String,
        #[arg(long, default_value_t = 120)]
        ttl_secs: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Guided uninstall with daemon ownership check (`FF-074`).
    Uninstall {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Check an opt-in Ed25519-signed `ocpatch-v1` update manifest (`FF-078`).
    Upgrade {
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// Start the local daemon check, optional pairing ticket, and web control plane (default port 3773).
    Up(Box<t3_cli::UpArgs>),
    /// Serve the single-host pure-Rust control plane (loopback default port 3773).
    Serve(Box<t3_cli::ServeArgs>),
    /// Show live daemon, thread, worktree, session, device, and usage status.
    Status(Box<t3_cli::StatusArgs>),
    /// Create a short-lived pairing ticket pending explicit device approval.
    Connect(Box<t3_cli::ConnectArgs>),
    /// Manage Multi-Agent Thread Hub threads, queues, handoffs, and checkpoints.
    Thread {
        #[command(subcommand)]
        action: Box<t3_cli::ThreadAction>,
    },
    /// Import a repository t3.json project config (fail-closed, one-way).
    ImportT3(Box<t3_cli::ImportT3Args>),
    /// Native IDE DX commands (`status`, `import-vscode`, `tasks`, `settings`, `keybindings`, `profiles`, `trust`, `i18n`).
    Ide {
        #[command(subcommand)]
        action: Box<ide_cli::IdeCommand>,
    },
    /// Open files, diffs, stdin, or remote URIs in the Sharbh editor.
    Edit(Box<EditArgs>),
    /// Import passive configuration files from other editors.
    Import {
        #[command(subcommand)]
        action: Box<ImportAction>,
    },
    /// Hidden pure-Rust loopback/fixture probe for `srx verify drill`.
    #[command(hide = true, name = "__drill-probe")]
    DrillProbe(Box<drill::DrillProbeArgs>),
}

#[derive(Debug, clap::Args)]
struct EditArgs {
    /// Wait for opened files to close before exiting.
    #[arg(short = 'w', long = "wait")]
    wait: bool,
    /// Add paths to the open window.
    #[arg(short = 'a', long = "add")]
    add: bool,
    /// Open paths in a new window.
    #[arg(short = 'n', long = "new")]
    new_window: bool,
    /// Diff two local file paths side by side (repeatable).
    #[arg(
        long = "diff",
        num_args = 2,
        value_names = ["LEFT", "RIGHT"],
        action = clap::ArgAction::Append
    )]
    diff: Vec<String>,
    /// Override daemon state directory for live wait-handle dispatch.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Files, `path[:line[:col]]`, `-` (stdin), or `ssh://...` remote URIs.
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum ImportAction {
    /// Passively import a `.sublime-keymap`, `.sublime-project`, or `.sublime-macro` file.
    Sublime {
        path: PathBuf,
        /// Write rendered `sublime.toml` into `config_dir`.
        #[arg(long)]
        write: bool,
        /// Target configuration directory for `--write` (defaults to `.srx`).
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Allow project folders outside the project root directory.
        #[arg(long)]
        allow_external_roots: bool,
        /// Print structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ModelAction {
    /// Import a local .gguf file into the CAS weight directory.
    Import {
        path: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RouteAction {
    /// Explain how srxd routes one intent and egress tier.
    Explain {
        #[arg(long)]
        intent: String,
        #[arg(long)]
        egress: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum LlmAction {
    /// Query current LLM supervisor status.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Switch the LLM engine mode between Interop and LocalInfer via admin.sock.
    Rollback {
        #[arg(long)]
        to_interop: bool,
        #[arg(long, conflicts_with = "to_interop")]
        to_local_infer: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Clear quarantine or local crash-breaker state via admin.sock.
    ResetQuarantine {
        #[arg(long)]
        worker: Option<String>,
        #[arg(long)]
        account: Option<String>,
        #[arg(long, conflicts_with = "worker")]
        local_breaker: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Predict memory fit from a local GGUF model header (`srx-llm fit`).
    Fit {
        path: PathBuf,
        #[arg(long, default_value_t = 8_192)]
        ctx: u32,
        #[arg(long)]
        budget_mib: Option<u32>,
        #[arg(long)]
        bandwidth_gbs: Option<f64>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        calibration_file: Option<PathBuf>,
        #[arg(long)]
        kv_quant: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Rank permissive local models for detected host hardware (`srx-llm recommend`).
    Recommend {
        #[arg(long, default_value = "coding")]
        use_case: String,
        #[arg(long)]
        ctx: Option<u32>,
        #[arg(long)]
        budget_mib: Option<u32>,
        #[arg(long)]
        bandwidth_gbs: Option<f64>,
        #[arg(long)]
        idle: bool,
        #[arg(long, default_value_t = 5)]
        limit: usize,
        #[arg(long)]
        kv_quant: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show or update `[llm] kv_quant` (`f16`, `q8_0`, or `q4_0`) in user `config.toml`.
    KvQuant {
        /// Optional target KV quantization mode (`f16`, `q8_0`, or `q4_0`).
        mode: Option<String>,
        /// Override path to user `config.toml`.
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum WebAction {
    /// Start the origin-isolated loopback HTTP/1.1 workspace server (`srx-web`).
    Serve {
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long = "relay-url")]
        relay_urls: Vec<String>,
        #[arg(long, default_value = "AirgapLocal")]
        egress: String,
        #[arg(long)]
        allow_remote: bool,
    },
    /// Mint a short-lived Ed25519-signed PairingTicket (`<= 120 s` TTL).
    PairTicket {
        #[arg(long, default_value_t = 60)]
        ttl_secs: u64,
        #[arg(long)]
        relay_hint: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ThemeAction {
    /// List all 10 symmetric families and 2 high-contrast baselines.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show the currently resolved theme, source, and telemetry.
    Current {
        #[arg(long)]
        json: bool,
    },
    /// Preview one theme with a Shulni (.sn) code specimen and ANSI swatches.
    Preview { slug: String },
}

#[derive(Debug, Subcommand)]
enum FontAction {
    /// Show resolved font profile, sidecar status, and PUA glyph audit.
    Status {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Verify clean-room Apache-2.0 license, checksums, and SHA-256 parity.
    Check {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Render a terminal specimen with icons, ligatures, and scripts.
    Preview {
        #[arg(long)]
        all_modes: bool,
    },
    /// Verify and install all 14 Sharbh Apache-2.0 Nerd Fonts locally.
    Install {
        #[arg(long)]
        from: Option<PathBuf>,
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Locate or generate the offline HTML font specimen page.
    Specimen {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum DaemonAction {
    /// Start the local resident srxd daemon.
    Start {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect live status of the local srxd daemon.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Stop the local srxd daemon over the Admin socket.
    Stop {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Print effective configuration layers.
    Show {
        #[arg(long)]
        defaults: bool,
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyAction {
    /// Test one Cedar policy evaluation request.
    Test {
        action: String,
        #[arg(long, default_value = "Agent")]
        principal: String,
        #[arg(long)]
        tainted: bool,
        #[arg(long)]
        protected_path: bool,
        #[arg(long, default_value = "PairXp")]
        autonomy: String,
        #[arg(long, default_value = "Tier2OsSandbox")]
        sandbox: String,
        #[arg(long, default_value = "AirgapLocal")]
        egress: String,
        #[arg(long)]
        json: bool,
    },
    /// Emit a three-line BlockExplainCard for one action.
    Explain {
        action: String,
        #[arg(long)]
        json: bool,
    },
    /// Validate a custom Cedar policy file or OrgMdm JSON policy offline.
    Validate {
        /// Path to a custom Cedar policy file checked against the Sharbh schema.
        #[arg(long)]
        cedar: Option<PathBuf>,
        /// Path to an OrgMdm JSON policy file checked for tighten-only validity.
        #[arg(long)]
        org_mdm: Option<PathBuf>,
        /// Optional detached Ed25519 signature file for --org-mdm (64 raw bytes or 128 hex chars).
        #[arg(long)]
        org_mdm_sig: Option<PathBuf>,
        /// Optional pinned 64-hex Ed25519 verifying key paired with --org-mdm-sig.
        #[arg(long)]
        verifying_key_hex: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Sign a validated OrgMdm JSON policy with a local Ed25519 key (sharbh-org-mdm-v1).
    Sign {
        /// Path to the OrgMdm JSON policy file to validate and sign.
        #[arg(long)]
        org_mdm: PathBuf,
        /// Path to a 32-byte raw or 64-hex Ed25519 signing seed (mode 0600 on Unix).
        #[arg(long)]
        signing_key: PathBuf,
        /// Output path for the detached 128-hex Ed25519 signature file.
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Generate a new offline Ed25519 signing seed (mode 0600) and print its verifying key hex.
    Keygen {
        /// Output path for the 64-hex Ed25519 signing seed file (mode 0600 on Unix).
        #[arg(long)]
        out: PathBuf,
        /// Optional output path for the 64-hex public Ed25519 verifying key.
        #[arg(long)]
        verifying_key_out: Option<PathBuf>,
        /// Overwrite existing output files if they already exist.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PlanDepAction {
    /// Add a dependency edge (`blocker_key -> key`).
    Add {
        key: String,
        blocker_key: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a dependency edge (`blocker_key -> key`).
    Remove {
        key: String,
        blocker_key: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PlanAction {
    /// List plan items under the repository root or live srxd.
    List {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a new plan task via live srxd.
    Create {
        key: String,
        title: Vec<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long = "depends-on")]
        depends_on: Vec<String>,
        #[arg(long = "label")]
        labels: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Update a plan task status via live srxd.
    Status {
        key: String,
        status: String,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add or remove a plan task dependency via live srxd.
    Dep {
        #[command(subcommand)]
        action: PlanDepAction,
    },
    /// Show one plan task metadata and redacted Markdown body via live srxd.
    Show {
        key: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Edit one plan task title, priority, or Markdown body via live srxd.
    Edit {
        key: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete one unblocked plan task via live srxd.
    Delete {
        key: String,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Validate plan items and dependency graph under plan/.
    Check {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Print guarded Markdown blocks and Mermaid graph for plan/.
    Graph {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Update guarded blocks in plan/README.md safely inside the repository root.
    Sync {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, conflicts_with = "check")]
        dry_run: bool,
        #[arg(long, conflicts_with = "dry_run")]
        check: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellArg {
    Zsh,
    Bash,
    Fish,
    Nushell,
    Sh,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

struct CliThemeContext {
    resolved: ResolvedTheme,
    output_cap: OutputCapability,
    icon_mode: IconMode,
    font_resolution: ResolvedFontProfile,
    legacy_icons_theme_warning: bool,
    rejected_repo_style_keys: Vec<String>,
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0x10000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn open_regular_nofollow_main(path: &Path) -> Result<std::fs::File, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed stating {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Path '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Path '{}' changed between stat and open",
                path.display()
            ));
        }
    }
    Ok(file)
}

fn read_capped_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = open_regular_nofollow_main(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File '{}' exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_capped_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let buf = read_capped_bytes(path, max_bytes).ok()?;
    String::from_utf8(buf).ok()
}

fn read_confined_repo_utf8(repo_root: &Path, rel_path: &str, max_bytes: u64) -> Option<String> {
    let dir = ConfinedDir::open(repo_root).ok()?;
    let bytes = NativeFs.read_capped_under(&dir, rel_path, max_bytes).ok()?;
    String::from_utf8(bytes).ok()
}

fn user_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("srx/config.toml"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".config/srx/config.toml"));
    }
    None
}

fn icon_mode_slug(mode: IconMode) -> &'static str {
    match mode {
        IconMode::AsciiOnly => "ascii",
        IconMode::BmpUnicode => "bmp",
        IconMode::NerdFontOptIn => "nerd-font",
    }
}

fn resolve_cli_theme(
    cli_theme: Option<&str>,
    cli_cvd_safe: Option<bool>,
    ascii_icons: bool,
    cli_nerd_font: bool,
    cli_font_profile: Option<&str>,
    repo_dir: Option<&Path>,
) -> CliThemeContext {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let term = std::env::var("TERM").ok();
    let colorterm = std::env::var("COLORTERM").ok();
    let env_srx_theme = std::env::var("SRX_THEME").ok().filter(|s| !s.is_empty());

    let user_raw = user_config_path().and_then(|p| read_capped_utf8(&p, 256 * 1024));
    let repo_root = repo_dir
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok());
    let repo_raw = repo_root
        .as_deref()
        .and_then(|r| read_confined_repo_utf8(r, ".srx/config.toml", 64 * 1024));
    let style_cfg = parse_style_config_layers(None, user_raw.as_deref(), repo_raw.as_deref());

    let explicit_cvd_safe = cli_cvd_safe.or(style_cfg.user_cvd_safe);
    let resolved = ThemeResolver::resolve(ResolveInput {
        org_mdm_locked: style_cfg.org_mdm_locked.as_deref(),
        org_mdm_locked_cvd_safe: style_cfg.org_mdm_locked_cvd_safe,
        org_mdm_locked_auto_hc: style_cfg.org_mdm_locked_auto_hc,
        auto_hc: style_cfg.auto_hc,
        cli_theme,
        env_srx_theme: env_srx_theme.as_deref(),
        user_global: style_cfg.user_global_theme.as_deref(),
        org_mdm_default: style_cfg.org_mdm_default.as_deref(),
        os_prefers_dark: Some(true),
        explicit_cvd_safe,
        ..ResolveInput::default()
    });
    let output_cap = detect_output_capability(no_color, term.as_deref(), colorterm.as_deref());
    let icon_mode = IconMode::resolve(
        ascii_icons,
        term.as_deref(),
        no_color,
        cli_nerd_font || style_cfg.nerd_font_opt_in,
    );
    let requested_font = cli_font_profile.unwrap_or(style_cfg.font_profile.as_str());
    let exe_path = std::env::current_exe().ok();
    let search_dirs = default_sidecar_font_dirs(exe_path.as_deref());
    let font_resolution = resolve_desktop_font_profile(requested_font, &search_dirs);

    CliThemeContext {
        resolved,
        output_cap,
        icon_mode,
        font_resolution,
        legacy_icons_theme_warning: style_cfg.legacy_icons_theme_warning,
        rejected_repo_style_keys: style_cfg.rejected_repo_style_keys,
    }
}

fn theme_telemetry_json(ctx: &CliThemeContext) -> serde_json::Value {
    serde_json::json!({
        "theme_id": ctx.resolved.selection.id.slug(),
        "theme_family": ctx.resolved.family.map(ThemeFamily::slug),
        "theme_source": ctx.resolved.source.as_str(),
        "polarity": ctx.resolved.polarity.as_str(),
        "auto_polarity": ctx.resolved.auto_polarity,
        "capsule_variant": ctx.resolved.capsule_variant.as_str(),
        "alias_resolved_from": ctx.resolved.alias_resolved_from,
        "cvd_safe": ctx.resolved.selection.cvd_safe,
        "output_capability": format!("{:?}", ctx.output_cap),
        "tokens_schema_sha256": TOKENS_SCHEMA_SHA256,
        "font_profile": ctx.font_resolution.requested.as_str(),
        "effective_font_profile": ctx.font_resolution.effective.as_str(),
        "font_fallback_reason": ctx.font_resolution.fallback_reason.map(FontFallbackReason::as_str),
        "verified_sidecar_count": ctx.font_resolution.sidecar_fonts.len(),
        "icon_mode": icon_mode_slug(ctx.icon_mode),
        "icon_catalog": icons::catalog_health_json(),
        "deprecated_alias": ctx.resolved.deprecated_alias,
        "legacy_icons_theme_warning": ctx.legacy_icons_theme_warning,
        "fallback_reason": ctx.resolved.fallback_reason,
        "safety_capsule_lock_enforced": true,
        "rejected_repo_style_keys": ctx.rejected_repo_style_keys,
    })
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let Some(command) = cli.command else {
        if cli.wait || cli.add || cli.new_window || !cli.diff.is_empty() || !cli.targets.is_empty()
        {
            let plan = match open_cli::build_open_dispatch_plan(
                &cli.targets,
                cli.wait,
                cli.add,
                cli.new_window,
                &cli.diff,
            ) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("ERROR: {msg}");
                    return Ok(ExitCode::from(2));
                }
            };
            let opts = open_cli::UiLaunchOptions {
                state_dir: cli.state_dir.clone(),
                theme: cli.theme.clone(),
                font_profile: cli.font_profile.clone(),
                cvd_safe: cli.cvd_safe,
                add_dirs: cli.add_dirs.clone(),
            };
            return open_cli::execute_open_plan(&plan, &opts, &cli.output_format, true);
        }
        if let Some(prompt_text) = cli.prompt {
            let trimmed = prompt_text.trim();
            if trimmed == "/usage" {
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_usage(cli.state_dir, use_json)?;
                return Ok(ExitCode::SUCCESS);
            }
            if trimmed == "/schedule list" {
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_schedule(antigravity_cli::ScheduleAction::List {
                    state_dir: cli.state_dir,
                    json: use_json,
                })?;
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(rest) = trimmed.strip_prefix("/fork") {
                let sid = rest.trim().to_owned();
                let target_sid = if sid.is_empty() {
                    "active".to_owned()
                } else {
                    sid
                };
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_fork(target_sid, None, None, cli.state_dir, use_json)?;
                return Ok(ExitCode::SUCCESS);
            }
            if trimmed == "/settings" {
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_settings(antigravity_cli::SettingsAction::Show {
                    state_dir: cli.state_dir,
                    json: use_json,
                })?;
                return Ok(ExitCode::SUCCESS);
            }
            if trimmed == "/agents" || trimmed == "/agents list" {
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_agents(antigravity_cli::AgentsAction::List {
                    state_dir: cli.state_dir,
                    json: use_json,
                })?;
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(rest) = trimmed.strip_prefix("/learn ") {
                let mut parts = rest.trim().splitn(3, ' ');
                if let (Some(kind), Some(slug), Some(body)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    let use_json = cli.output_format.eq_ignore_ascii_case("json");
                    antigravity_cli::cmd_learn(antigravity_cli::LearnAction::Draft {
                        kind: kind.to_owned(),
                        slug: slug.to_owned(),
                        title: slug.replace('-', " "),
                        body: body.to_owned(),
                        state_dir: cli.state_dir,
                        json: use_json,
                    })?;
                    return Ok(ExitCode::SUCCESS);
                }
            }
            let mode = if let Some(ref explicit) = cli.mode {
                match explicit.trim().to_ascii_lowercase().as_str() {
                    "plan" => "Plan",
                    "fast" => "Fast",
                    _ => "Agent",
                }
            } else if trimmed.starts_with("/plan") {
                "Plan"
            } else if trimmed.starts_with("/fast") {
                "Fast"
            } else if trimmed.starts_with("/btw") {
                "BtwReadOnly"
            } else if trimmed.starts_with("/goal") {
                "Goal"
            } else if trimmed.starts_with("/compact") {
                "Compact"
            } else if trimmed.starts_with("/grill-me") {
                "GrillMe"
            } else if trimmed.starts_with("/teamwork") {
                "Teamwork"
            } else if trimmed.starts_with("/boost") {
                "Boost"
            } else if trimmed.starts_with("/schedule") {
                "Schedule"
            } else if trimmed.starts_with("/browser") {
                "Browser"
            } else {
                "Build"
            };
            let model = cli.model.as_deref().unwrap_or("local-default");
            let fmt = cli.output_format.to_ascii_lowercase();
            match fmt.as_str() {
                "json" => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "prompt": prompt_text,
                            "mode": mode,
                            "model": model,
                            "sandbox": cli.sandbox,
                            "add_dirs": cli.add_dirs,
                            "status": "accepted"
                        })
                    );
                }
                "stream-json" => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "prompt_accepted",
                            "mode": mode,
                            "model": model,
                            "sandbox": cli.sandbox,
                            "chars": prompt_text.len()
                        })
                    );
                }
                _ => {
                    println!(
                        "Accepted prompt (mode={mode}, model={model}, chars={}, sandbox={}, extra_dirs={}).",
                        prompt_text.len(),
                        cli.sandbox,
                        cli.add_dirs.len()
                    );
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        if cli.smoke_render {
            let line = if cli.mini {
                srx_tui::smoke_render_mini_summary()
            } else {
                srx_tui::smoke_render_summary()
            }
            .map_err(|e| e.to_string())?;
            println!("{line}");
            return Ok(ExitCode::SUCCESS);
        }
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            srx_tui::run_interactive(&srx_tui::TuiRunOptions {
                mini: cli.mini,
                theme: cli.theme,
                cvd_safe: cli.cvd_safe,
                ascii_icons: cli.ascii_icons,
                nerd_font: cli.nerd_font,
                font_profile: cli.font_profile,
                state_dir: cli.state_dir,
                esc_timeout_ms: srx_tui::DEFAULT_ESC_TIMEOUT_MS,
                enable_kkp: true,
            })
            .map_err(|e| e.to_string())?;
            return Ok(ExitCode::SUCCESS);
        }
        let _ = Cli::command().print_help();
        println!();
        return Ok(ExitCode::SUCCESS);
    };

    if cli.wait || cli.add || cli.new_window || !cli.diff.is_empty() || !cli.targets.is_empty() {
        eprintln!(
            "ERROR: open flags (--wait, --diff, --add, --new) and targets cannot combine with a subcommand"
        );
        return Ok(ExitCode::from(2));
    }

    let repo_hint = match command.as_ref() {
        Commands::Core(CoreCommands::Config { action }) => match action.as_ref() {
            ConfigAction::Show { repo, .. } => repo.as_deref(),
        },
        _ => None,
    };
    let theme_ctx = resolve_cli_theme(
        cli.theme.as_deref(),
        cli.cvd_safe,
        cli.ascii_icons,
        cli.nerd_font,
        cli.font_profile.as_deref(),
        repo_hint,
    );
    let (fidelity_req, backdrop_mode) = resolve_requested_fidelity(
        cli.fidelity_profile.as_deref(),
        cli.backdrop_mode.as_deref(),
    )?;
    match *command {
        Commands::Core(core) => match core {
            CoreCommands::Doctor {
                json,
                sarif,
                verify_local,
                airgap,
                advisory,
                state_dir,
            } => {
                if airgap {
                    Ok(airgap::cmd_doctor_airgap(json, sarif, advisory))
                } else if verify_local {
                    Ok(cmd_doctor_verify_local(state_dir, json))
                } else {
                    let plugin_summary = plugin::doctor_plugin_summary(
                        &state_dir.unwrap_or_else(default_state_dir),
                        cli.safe_mode || cli.no_plugins,
                    );
                    cmd_doctor(
                        json,
                        sarif,
                        &theme_ctx,
                        &plugin_summary,
                        fidelity_req,
                        backdrop_mode,
                    )?;
                    Ok(ExitCode::SUCCESS)
                }
            }
            CoreCommands::Daemon { action } => {
                cmd_daemon(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Config { action } => {
                cmd_config(*action, &theme_ctx)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Policy { action } => {
                cmd_policy(*action, &theme_ctx)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Plan { action } => cmd_plan(*action),
            CoreCommands::ShellInit { shell } => {
                print!("{}", shell_init_script(shell));
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Surface {
                tui,
                ui,
                web,
                kiosk_tv,
                json,
            } => {
                cmd_surface(tui, ui, web, kiosk_tv, json)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Report { action } => {
                report::cmd_report(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Worktree { action } => {
                orca_cli::cmd_worktree(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Run { action } => {
                orca_cli::cmd_run(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Task { action } => {
                orca_cli::cmd_task(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            CoreCommands::Worker { action } => {
                orca_cli::cmd_worker(*action)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Orch(orch) => match orch {
            OrchCommands::Inbox { action } => {
                orca_cli::cmd_inbox(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OrchCommands::Gate { action } => {
                orca_cli::cmd_gate(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OrchCommands::Session { action } => {
                orca_cli::cmd_session(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OrchCommands::Approval { action } => {
                orca_cli::cmd_approval(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OrchCommands::Pair { action } => {
                orca_cli::cmd_pair(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OrchCommands::Bots { action } => Ok(bots::handle_bots_command(*action)),
            OrchCommands::Theme { action } => cmd_theme(*action, &theme_ctx),
            OrchCommands::Font { action } => cmd_font(*action, &theme_ctx),
            OrchCommands::Icons { action } => icons::cmd_icons(*action, theme_ctx.icon_mode),
            OrchCommands::Zed { action } => {
                let code = zed_dx::run_zed(*action);
                if code == 0 {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
                }
            }
            OrchCommands::Delta { action } => {
                let code = zed_dx::run_delta(*action);
                if code == 0 {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
                }
            }
            OrchCommands::Hyperplan {
                state_dir,
                apply,
                dry_run,
                json,
                epic,
                budget,
                max_rounds,
                council,
                preset,
                topic,
            } => cmd_swarm_slash(
                "/hyperplan",
                state_dir,
                apply,
                dry_run,
                json,
                epic,
                budget,
                max_rounds,
                council,
                preset,
                &topic,
            ),
            OrchCommands::Work {
                state_dir,
                epic,
                verify_cmd,
                budget,
                max_concurrency,
                preset,
                dry_run,
                json,
                topic,
            } => cmd_swarm_work(
                state_dir,
                epic,
                verify_cmd,
                budget,
                max_concurrency,
                preset,
                dry_run,
                json,
                &topic,
            ),
            OrchCommands::Loop {
                state_dir,
                task_key,
                verify,
                max_generations,
                max_attempts,
                budget,
                preset,
                dry_run,
                json,
                topic,
            } => cmd_swarm_loop(
                state_dir,
                task_key,
                verify,
                max_generations,
                max_attempts,
                budget,
                preset,
                dry_run,
                json,
                &topic,
            ),
            OrchCommands::Brainstorm {
                state_dir,
                dry_run,
                json,
                epic,
                budget,
                max_rounds,
                topic,
            } => cmd_swarm_slash(
                "/brainstorm",
                state_dir,
                false,
                dry_run,
                json,
                epic,
                budget,
                max_rounds,
                false,
                None,
                &topic,
            ),
        },
        Commands::Platform(platform) => match platform {
            PlatformCommands::Map {
                state_dir,
                dry_run,
                json,
                epic,
                budget,
                max_rounds,
                topic,
            } => cmd_swarm_slash(
                "/map", state_dir, false, dry_run, json, epic, budget, max_rounds, false, None,
                &topic,
            ),
            PlatformCommands::Web { action } => cmd_web(*action).map(|()| ExitCode::SUCCESS),
            PlatformCommands::Model { action } => Ok(cmd_model(*action)),
            PlatformCommands::Hub { action } => Ok(hub::cmd_hub(*action)),
            PlatformCommands::Plugin { action } => {
                Ok(plugin::cmd_plugin(*action, cli.safe_mode || cli.no_plugins))
            }
            PlatformCommands::Blob { cmd } => Ok(blob::cmd_blob(*cmd)),
            PlatformCommands::Bundle { cmd } => Ok(airgap::cmd_bundle(*cmd)),
            PlatformCommands::Depot { cmd } => Ok(airgap::cmd_depot(*cmd)),
            PlatformCommands::Proximity { cmd } => Ok(proximity::cmd_proximity(*cmd)),
            PlatformCommands::Mesh { cmd } => mesh::cmd_mesh(*cmd).map(|()| ExitCode::SUCCESS),
            PlatformCommands::Gateway { action } => Ok(gateway::cmd_gateway(*action)),
            PlatformCommands::Route { action } => Ok(cmd_route(*action)),
            PlatformCommands::Llm { action } => Ok(cmd_llm(*action)),
            PlatformCommands::Index { action } => workers::cmd_index(*action),
        },
        Commands::Ops(ops) => match ops {
            OpsCommands::Verify { action } => workers::cmd_verify(*action),
            OpsCommands::Demo(args) => drill::run_verify_drill(*args),
            OpsCommands::Scan(args) => Ok(scan::cmd_scan(*args)),
            OpsCommands::Wrap(args) => Ok(wrap::cmd_wrap(*args)),
            OpsCommands::Relay { action } => workers::cmd_relay(*action),
            OpsCommands::Mcp { action } => mcp::cmd_mcp(*action),
            OpsCommands::Audit { action } => {
                audit::cmd_audit(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OpsCommands::Diag { action } => {
                diag::cmd_diag(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OpsCommands::Bench {
                verify_16gb,
                engine,
                model,
                worker_bin,
                endpoint,
                duration_secs,
                corpus,
                kv_quant,
                with_cargo_check,
            } => Ok(cmd_bench(
                verify_16gb,
                &engine,
                model,
                worker_bin,
                endpoint,
                duration_secs,
                corpus,
                kv_quant,
                with_cargo_check,
            )),
            OpsCommands::Research { args } => Ok(cmd_xtask_passthrough("research", &args)),
            OpsCommands::Scout { args } => Ok(cmd_xtask_passthrough("scout", &args)),
            OpsCommands::Acp { state_dir, sandbox } => {
                acp::run_acp_stdio(acp::AcpServerConfig {
                    state_dir,
                    sandbox: sandbox || cli.sandbox,
                    add_dirs: cli.add_dirs,
                })
                .map_err(|e| format!("ACP server failed: {e}"))?;
                Ok(ExitCode::SUCCESS)
            }
            OpsCommands::Usage { state_dir, json } => {
                let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_usage(state_dir, use_json)?;
                Ok(ExitCode::SUCCESS)
            }
            OpsCommands::Schedule { action } => {
                antigravity_cli::cmd_schedule(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            OpsCommands::Browser { action } => {
                antigravity_cli::cmd_browser(*action)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Agent(agent_cmd) => match agent_cmd {
            AgentCommands::Fork {
                session_id,
                turn,
                worktree,
                state_dir,
                json,
            } => {
                let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_fork(session_id, turn, worktree, state_dir, use_json)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Agents { action } => {
                antigravity_cli::cmd_agents(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Learn { action } => {
                antigravity_cli::cmd_learn(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Settings { action } => {
                antigravity_cli::cmd_settings(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::ImportAntigravity(args) => {
                antigravity_cli::cmd_import_antigravity(*args)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Workflows { action } => {
                antigravity_cli::cmd_workflows(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Update(args) => update::cmd_update(args),
            AgentCommands::Chat {
                prompt,
                session,
                continue_last,
                model,
                agent,
                delivery,
                btw,
                state_dir,
                json,
            } => {
                let text = prompt.join(" ");
                let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
                opencode_cli::run_chat_prompt(
                    text,
                    session.or(cli.session_id),
                    continue_last || cli.continue_last,
                    model.or(cli.model),
                    agent,
                    &delivery,
                    btw,
                    use_json,
                    state_dir.or(cli.state_dir),
                )?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Sessions { action } => {
                opencode_cli::run_sessions(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Stats { state_dir, json } => {
                let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
                opencode_cli::run_stats(state_dir.or(cli.state_dir), use_json)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Models { provider, json } => {
                let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
                opencode_cli::run_models(provider, use_json)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Auth { action } => {
                opencode_cli::run_auth(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Machine { action } => {
                opencode_cli::run_machine(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Skill { action } => {
                opencode_cli::run_skill(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Pins { action } => {
                opencode_cli::run_pins(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::DiffComments { action } => {
                opencode_cli::run_diff_comments(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::ImportOpencode(args) => {
                opencode_cli::run_import_opencode(*args)?;
                Ok(ExitCode::SUCCESS)
            }
            AgentCommands::Voice { action } => {
                opencode_cli::run_voice(*action)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Host(host) => match host {
            HostCommands::PairQr {
                surface,
                ttl_secs,
                state_dir,
            } => {
                opencode_cli::run_pair_qr(surface, ttl_secs, state_dir.or(cli.state_dir))?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Uninstall { dry_run, state_dir } => {
                opencode_cli::run_uninstall(dry_run, state_dir.or(cli.state_dir))?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Upgrade { manifest } => {
                opencode_cli::run_upgrade_check(manifest)?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Up(args) => {
                let use_json = args.json || cli.output_format.eq_ignore_ascii_case("json");
                t3_cli::cmd_up(
                    args.connect,
                    args.lan,
                    args.port,
                    args.host,
                    args.no_browser,
                    args.yes,
                    args.state_dir,
                    args.dry_run,
                    use_json,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Serve(args) => {
                t3_cli::cmd_serve(
                    args.port,
                    args.host,
                    args.no_browser,
                    args.lan,
                    args.state_dir,
                    args.workspace,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Status(args) => {
                let use_json = args.json || cli.output_format.eq_ignore_ascii_case("json");
                t3_cli::cmd_status(args.state_dir, use_json)?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Connect(args) => {
                let use_json = args.json || cli.output_format.eq_ignore_ascii_case("json");
                t3_cli::cmd_connect(
                    args.target_label,
                    args.ttl_secs,
                    args.lan,
                    args.qr,
                    args.relay_hint,
                    args.state_dir,
                    use_json,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Thread { action } => {
                t3_cli::cmd_thread(*action)?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::ImportT3(args) => {
                let use_json = args.json || cli.output_format.eq_ignore_ascii_case("json");
                t3_cli::cmd_import_t3(
                    &args.path,
                    args.trust,
                    args.write_tasks.as_deref(),
                    use_json,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Ide { action } => {
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                ide_cli::run_ide_command(*action, use_json)?;
                Ok(ExitCode::SUCCESS)
            }
            HostCommands::Edit(args) => {
                let plan = match open_cli::build_open_dispatch_plan(
                    &args.targets,
                    args.wait,
                    args.add,
                    args.new_window,
                    &args.diff,
                ) {
                    Ok(p) => p,
                    Err(msg) => {
                        eprintln!("ERROR: {msg}");
                        return Ok(ExitCode::from(2));
                    }
                };
                let opts = open_cli::UiLaunchOptions {
                    state_dir: args.state_dir.or(cli.state_dir),
                    theme: cli.theme,
                    font_profile: cli.font_profile,
                    cvd_safe: cli.cvd_safe,
                    add_dirs: cli.add_dirs,
                };
                open_cli::execute_open_plan(&plan, &opts, &cli.output_format, true)
            }
            HostCommands::Import { action } => match *action {
                ImportAction::Sublime {
                    path,
                    write,
                    config_dir,
                    allow_external_roots,
                    json,
                } => {
                    let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
                    cmd_import_sublime(&path, write, config_dir, allow_external_roots, use_json)?;
                    Ok(ExitCode::SUCCESS)
                }
            },
            HostCommands::DrillProbe(args) => drill::run_drill_probe(*args),
        },
    }
}

fn cmd_import_sublime(
    path: &Path,
    write: bool,
    config_dir: Option<PathBuf>,
    allow_external_roots: bool,
    use_json: bool,
) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid Sublime import file path: `{}`", path.display()))?;
    let confined = ConfinedDir::open(parent)
        .map_err(|e| format!("cannot open import directory `{}`: {e}", parent.display()))?;
    let raw_bytes = NativeFs
        .read_capped_under(
            &confined,
            file_name,
            (srx_kit::MAX_SUBLIME_IMPORT_BYTES as u64).saturating_add(1),
        )
        .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    if raw_bytes.len() > srx_kit::MAX_SUBLIME_IMPORT_BYTES {
        return Err(format!(
            "Sublime file exceeds {} byte limit",
            srx_kit::MAX_SUBLIME_IMPORT_BYTES
        ));
    }
    let raw = String::from_utf8(raw_bytes)
        .map_err(|_| "Sublime import file must be valid UTF-8".to_owned())?;

    let mut rules = Vec::new();
    let mut settings = std::collections::BTreeMap::new();
    let mut macro_steps = 0usize;
    let report = if file_name.ends_with(".sublime-keymap") {
        let (r, rep) = srx_kit::import_sublime_keymap_jsonc(&raw)
            .map_err(|e| format!("keymap import failed: {e}"))?;
        rules = r;
        rep
    } else if file_name.ends_with(".sublime-project") {
        let root_str = parent.to_string_lossy();
        let (_folders, s, rep) =
            srx_kit::import_sublime_project_jsonc(&raw, &root_str, allow_external_roots)
                .map_err(|e| format!("project import failed: {e}"))?;
        settings = s;
        rep
    } else if file_name.ends_with(".sublime-macro") {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("imported");
        let (m, rep) = srx_kit::import_sublime_macro_jsonc(&raw, stem)
            .map_err(|e| format!("macro import failed: {e}"))?;
        macro_steps = m.steps.len();
        rep
    } else {
        return Err(
            "unsupported Sublime file extension; use .sublime-keymap, .sublime-project, or .sublime-macro"
                .to_owned(),
        );
    };

    let rendered_toml = srx_kit::render_imported_sublime_toml(&rules, &settings);
    let mut wrote_path = None;
    if write {
        let target_dir = config_dir.unwrap_or_else(|| PathBuf::from(".srx"));
        std::fs::create_dir_all(&target_dir)
            .map_err(|e| format!("create config dir `{}`: {e}", target_dir.display()))?;
        let out_root = ConfinedDir::open(&target_dir)
            .map_err(|e| format!("open config dir `{}`: {e}", target_dir.display()))?;
        NativeFs
            .write_atomic_under(&out_root, "sublime.toml", rendered_toml.as_bytes())
            .map_err(|e| format!("write sublime.toml: {e}"))?;
        wrote_path = Some(target_dir.join("sublime.toml").display().to_string());
    }

    if use_json {
        let payload = serde_json::json!({
            "source": path.display().to_string(),
            "imported_count": report.imported_count,
            "skipped_commands": report.skipped_commands,
            "rejected_paths": report.rejected_paths,
            "blocked_safety_chords": report.blocked_safety_chords,
            "macro_steps": macro_steps,
            "wrote_path": wrote_path,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("JSON encode error: {e}"))?
        );
    } else {
        println!(
            "sublime import: imported={} skipped={} rejected_paths={} blocked_chords={} macro_steps={}{}",
            report.imported_count,
            report.skipped_commands.len(),
            report.rejected_paths.len(),
            report.blocked_safety_chords.len(),
            macro_steps,
            wrote_path
                .map(|p| format!(" wrote={p}"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

fn cmd_web(action: WebAction) -> Result<(), String> {
    match action {
        WebAction::Serve {
            bind,
            root,
            workspace,
            state_dir,
            relay_urls,
            egress,
            allow_remote,
        } => {
            let egress_tier = parse_egress(&egress)?;
            let workspace_dir = workspace.or_else(|| std::env::current_dir().ok());
            let ws_label = workspace_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_owned());
            let daemon_label = state_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "standalone".to_owned());
            let cfg = srx_web::WebSecurityConfig {
                bind: bind.clone(),
                root_dir: root,
                workspace_dir,
                state_dir,
                relay_urls,
                egress: egress_tier,
                allow_remote,
            };
            srx_web::validate_config(&cfg).map_err(|e| e.to_string())?;
            let server = srx_web::WebServer::bind(cfg).map_err(|e| e.to_string())?;
            let addr = server.local_addr();
            println!(
                "srx-web listening on http://{addr}/ (COOP/COEP, Document CSP connect-src 'self', egress={egress_tier:?}, workspace={ws_label}, daemon={daemon_label})"
            );
            server.serve_forever().map_err(|e| e.to_string())
        }
        WebAction::PairTicket {
            ttl_secs,
            relay_hint,
            json,
        } => {
            let mut auth = srx_web::WebAuthState::new();
            let now = srx_web::system_now_ns();
            let ticket = auth
                .mint_ticket(ttl_secs, relay_hint, now)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&ticket).map_err(|e| e.to_string())?
                );
            } else {
                println!("host_node_id: {}", auth.host_node_id_hex());
                println!("expires_ns:   {}", ticket.expires_ns);
                println!("surface:      {:?}", ticket.intended_surface);
                println!("max_role:     {:?}", ticket.max_role);
                println!(
                    "ticket_json:  {}",
                    serde_json::to_string(&ticket).map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_swarm_slash(
    slash: &str,
    state_dir: Option<PathBuf>,
    apply: bool,
    dry_run: bool,
    json: bool,
    epic: Option<String>,
    budget: Option<u64>,
    max_rounds: Option<u32>,
    council: bool,
    preset: Option<String>,
    topic: &[String],
) -> Result<ExitCode, String> {
    let mut parts = vec![slash.to_owned()];
    if dry_run {
        parts.push("--dry-run".to_owned());
    }
    if json {
        parts.push("--json".to_owned());
    }
    if council {
        parts.push("--council".to_owned());
    }
    if let Some(ref p) = preset {
        parts.push(format!("--preset={p}"));
    }
    if let Some(ref ep) = epic {
        parts.push(format!("--epic={ep}"));
    }
    if let Some(b) = budget {
        parts.push(format!("--budget={b}"));
    }
    if let Some(r) = max_rounds {
        parts.push(format!("--max-rounds={r}"));
    }
    parts.extend(topic.iter().cloned());
    let line = parts.join(" ");
    let env = srx_kit::parse_swarm_slash_command(&line, None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unsupported swarm command `{slash}`"))?;

    if let Some(dir) = state_dir {
        if slash == "/map" {
            let req = srx_proto::MapRpcRequest {
                query: env.args.topic.clone(),
                max_depth: 4,
            };
            let resp: srx_proto::MapRpcResponse = client::rpc_call(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::INDEX_RANGE_START,
                &req,
            )?;
            if json {
                let out = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "Map ({}, offline_capable={}, scanned={}): {} node(s)",
                    resp.completeness,
                    resp.offline_capable,
                    resp.total_scanned,
                    resp.nodes.len()
                );
                for node in &resp.nodes {
                    println!("  - {} ({})", node.file_path, node.kind);
                }
            }
            return Ok(ExitCode::SUCCESS);
        }

        let propose_req = srx_proto::PlanProposeRequest {
            topic: env.args.topic.clone(),
            epic: env.args.epic.clone(),
            budget_micro_usd: env.args.budget_micro_usd,
            max_rounds: env.args.max_rounds,
            dry_run: env.args.dry_run,
            council: env.args.council,
            batch: None,
        };
        let propose_resp: srx_proto::PlanProposeResponse = client::rpc_call(
            &dir,
            srx_proto::SocketPlane::Client,
            srx_proto::rpc_kind::PLAN_PROPOSE,
            &propose_req,
        )?;
        if apply && !dry_run {
            if !propose_resp.valid {
                return Err(format!(
                    "proposal failed validation with {} conflict(s)",
                    propose_resp.conflicts.len()
                ));
            }
            let apply_req = srx_proto::PlanProposalApplyRequest {
                batch: propose_resp.batch.clone(),
                declassification: None,
            };
            let apply_resp: srx_proto::PlanProposalApplyResponse = client::rpc_call(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_PROPOSE_APPLY,
                &apply_req,
            )?;
            if json {
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "proposal": propose_resp,
                    "apply": apply_resp,
                }))
                .map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!("Applied proposal: {apply_resp:?}");
            }
            return Ok(ExitCode::SUCCESS);
        }
        if json {
            let out = serde_json::to_string_pretty(&propose_resp).map_err(|e| e.to_string())?;
            println!("{out}");
        } else {
            println!(
                "Proposal valid={} dry_run={} availability_hold={} entries={}",
                propose_resp.valid,
                propose_resp.dry_run,
                propose_resp.availability_hold,
                propose_resp.batch.entries.len()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if json {
        let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "Dispatched {} (rpc_kind=0x{:04x}, dry_run={}): {}",
            slash, env.rpc_kind, env.args.dry_run, env.args.topic
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn closest_theme_slug(query: &str) -> &'static str {
    let q = query.to_ascii_lowercase();
    ThemeId::ALL
        .iter()
        .map(|id| id.slug())
        .min_by_key(|cand| edit_distance(&q, cand))
        .unwrap_or("sharbh-dark")
}

fn edit_distance(a: &str, b: &str) -> usize {
    let ab: Vec<char> = a.chars().collect();
    let bb: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for (i, ca) in ab.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in bb.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev.clone_from_slice(&curr);
    }
    prev[bb.len()]
}

#[allow(clippy::too_many_arguments)]
fn cmd_swarm_work(
    state_dir: Option<PathBuf>,
    epic: Option<String>,
    verify_cmd: Option<String>,
    budget: Option<u64>,
    max_concurrency: Option<u8>,
    preset: Option<String>,
    dry_run: bool,
    json: bool,
    topic: &[String],
) -> Result<ExitCode, String> {
    let mut parts = vec!["/work".to_owned()];
    if dry_run {
        parts.push("--dry-run".to_owned());
    }
    if json {
        parts.push("--json".to_owned());
    }
    if let Some(ref ep) = epic {
        parts.push(format!("--epic={ep}"));
    }
    if let Some(ref vc) = verify_cmd {
        parts.push(format!("--verify=\"{vc}\""));
    }
    if let Some(b) = budget {
        parts.push(format!("--budget={b}"));
    }
    if let Some(ref p) = preset {
        parts.push(format!("--preset={p}"));
    }
    parts.extend(topic.iter().cloned());
    let env = srx_kit::parse_swarm_slash_command(&parts.join(" "), None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "unsupported /work command".to_owned())?;

    if let Some(dir) = state_dir {
        let epic_key = env
            .args
            .epic
            .clone()
            .unwrap_or_else(|| "e-default".to_owned());
        let req = srx_proto::WorkDispatchRequest {
            manifest: srx_proto::WorkDispatchManifest {
                epic_key,
                tasks: vec![srx_proto::WorkTaskSpec {
                    key: "t-work".to_owned(),
                    depends_on: Vec::new(),
                    owned_globs: Vec::new(),
                    verify_cmd: env
                        .args
                        .verify_cmd
                        .clone()
                        .unwrap_or_else(|| "cargo test".to_owned()),
                }],
                max_concurrency: max_concurrency.unwrap_or(1),
                budget_micro_usd: env.args.budget_micro_usd.unwrap_or(500_000),
            },
            dry_run: env.args.dry_run,
            preset: env.args.preset.clone(),
        };
        let resp: srx_proto::WorkDispatchResponse = client::rpc_call(
            &dir,
            srx_proto::SocketPlane::Client,
            srx_proto::rpc_kind::SWARM_WORK_DISPATCH,
            &req,
        )?;
        if json {
            let out = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
            println!("{out}");
        } else {
            println!(
                "Work valid={} dry_run={} cap={} waves={} tasks={}/{}",
                resp.valid,
                resp.dry_run,
                resp.concurrency_cap,
                resp.waves.len(),
                resp.task_results.iter().filter(|r| r.passed).count(),
                resp.task_results.len()
            );
        }
        return Ok(if resp.valid {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if json {
        let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "Dispatch envelope: cmd={:?} rpc={:#06x} epic={:?} preset={:?}",
            env.command, env.rpc_kind, env.args.epic, env.args.preset
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_swarm_loop(
    state_dir: Option<PathBuf>,
    task_key: Option<String>,
    verify: Option<String>,
    max_generations: Option<u32>,
    max_attempts: Option<u32>,
    budget: Option<u64>,
    preset: Option<String>,
    dry_run: bool,
    json: bool,
    topic: &[String],
) -> Result<ExitCode, String> {
    let mut parts = vec!["/loop".to_owned()];
    if dry_run {
        parts.push("--dry-run".to_owned());
    }
    if json {
        parts.push("--json".to_owned());
    }
    if let Some(ref vc) = verify {
        parts.push(format!("--verify=\"{vc}\""));
    }
    if let Some(b) = budget {
        parts.push(format!("--budget={b}"));
    }
    if let Some(ref p) = preset {
        parts.push(format!("--preset={p}"));
    }
    parts.extend(topic.iter().cloned());
    let env = srx_kit::parse_swarm_slash_command(&parts.join(" "), None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "unsupported /loop command".to_owned())?;

    if let Some(dir) = state_dir {
        let req = srx_proto::LoopStartRequest {
            task_key: task_key.unwrap_or_else(|| "t-loop".to_owned()),
            config: srx_proto::LoopConfigDto {
                verify_cmd: env.args.verify_cmd.clone().unwrap_or_default(),
                max_generations: max_generations.unwrap_or(10),
                max_attempts_per_generation: max_attempts.unwrap_or(3),
                max_stalls: 3,
                task_usd_cap_micros: env.args.budget_micro_usd.unwrap_or(500_000),
            },
            dry_run: env.args.dry_run,
            preset: env.args.preset.clone(),
        };
        let resp: srx_proto::LoopStartResponse = client::rpc_call(
            &dir,
            srx_proto::SocketPlane::Client,
            srx_proto::rpc_kind::SWARM_LOOP_START,
            &req,
        )?;
        if json {
            let out = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
            println!("{out}");
        } else {
            println!(
                "Loop accepted={} status={} converged={} ticks={} gen={} max_gen={} attempts={}",
                resp.accepted,
                resp.status,
                resp.converged,
                resp.ticks_executed,
                resp.generation,
                resp.max_generations,
                resp.max_attempts_per_generation
            );
        }
        return Ok(if resp.accepted {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if json {
        let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "Dispatch envelope: cmd={:?} rpc={:#06x} verify={:?} preset={:?}",
            env.command, env.rpc_kind, env.args.verify_cmd, env.args.preset
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_theme(action: ThemeAction, ctx: &CliThemeContext) -> Result<ExitCode, String> {
    match action {
        ThemeAction::List { json } => {
            if json {
                let families: Vec<_> = ThemeFamily::ALL
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "family": f.slug(),
                            "dark": f.dark_theme().slug(),
                            "light": f.light_theme().slug(),
                        })
                    })
                    .collect();
                let doc = serde_json::json!({
                    "families": families,
                    "hc_baselines": ["hc-dark", "hc-light"],
                    "theme_count": ThemeId::ALL.len(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else {
                println!("Sharbh Trinity Theme Families (10 symmetric + 2 HC baselines = 22):");
                for fam in ThemeFamily::ALL {
                    println!(
                        "  {:8}  dark={:<14}  light={}",
                        fam.slug(),
                        fam.dark_theme().slug(),
                        fam.light_theme().slug()
                    );
                }
                println!("  hc        dark=hc-dark         light=hc-light");
            }
            Ok(ExitCode::SUCCESS)
        }
        ThemeAction::Current { json } => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&theme_telemetry_json(ctx))
                        .map_err(|e| e.to_string())?
                );
            } else {
                println!("Active theme: {}", ctx.resolved.selection.id.slug());
                println!("  source:      {}", ctx.resolved.source.as_str());
                println!("  polarity:    {}", ctx.resolved.polarity.as_str());
                println!("  cvd_safe:    {}", ctx.resolved.selection.cvd_safe);
                println!("  capsule:     {}", ctx.resolved.capsule_variant.as_str());
                println!("  capability:  {:?}", ctx.output_cap);
            }
            Ok(ExitCode::SUCCESS)
        }
        ThemeAction::Preview { slug } => {
            let (id_opt, is_dep, _is_cvd, _is_auto, alias) =
                ThemeResolver::parse_slug_detailed(&slug, true);
            let Some(id) = id_opt else {
                let suggestion = closest_theme_slug(&slug);
                return Err(format!(
                    "Unknown theme slug '{slug}'. Did you mean '{suggestion}'?"
                ));
            };
            let spec = spec_for(id, ctx.resolved.selection.cvd_safe);
            let cap = ctx.output_cap;
            println!(
                "Theme Preview: {} (polarity={}, capsule={})",
                id.slug(),
                id.polarity().as_str(),
                id.capsule_variant().as_str()
            );
            if is_dep {
                println!("Note: '{slug}' is a deprecated alias for '{}'.", id.slug());
            } else if let Some(target) = alias {
                println!("Alias: '{slug}' -> '{target}'.");
            }
            println!("Output fidelity: {cap:?}");
            let reset = if cap == OutputCapability::NoColor {
                ""
            } else {
                "\x1b[0m"
            };
            let swatches = [
                ("pass", spec.ansi().role_pass, spec.chrome().status_pass),
                ("warn", spec.ansi().role_warn, spec.chrome().status_warn),
                ("fail", spec.ansi().role_fail, spec.chrome().status_fail),
                ("info", spec.ansi().role_info, spec.chrome().status_info),
            ];
            print!("Swatches:");
            for (name, role, rgb) in swatches {
                let idx256 = spec.ansi().palette256_indices[role.max(0) as usize];
                let seq = if cap == OutputCapability::NoColor {
                    String::new()
                } else {
                    format_ansi_fg(AnsiTokens::project_role(role, rgb, idx256, cap))
                };
                print!(" {seq}[{name}]{reset}");
            }
            println!();
            let kw = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_accent,
                    spec.syntax().keyword,
                    spec.ansi().palette256_indices[spec.ansi().role_accent.max(0) as usize],
                    cap,
                ))
            };
            let ty = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_warn,
                    spec.syntax().type_name,
                    spec.ansi().palette256_indices[spec.ansi().role_warn.max(0) as usize],
                    cap,
                ))
            };
            let fn_c = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_info,
                    spec.syntax().function,
                    spec.ansi().palette256_indices[spec.ansi().role_info.max(0) as usize],
                    cap,
                ))
            };
            let st = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_pass,
                    spec.syntax().string,
                    spec.ansi().palette256_indices[spec.ansi().role_pass.max(0) as usize],
                    cap,
                ))
            };
            println!("Shulni (.sn) specimen:");
            println!(
                "  {kw}fn{reset} {fn_c}seal_wing{reset}(wing: {ty}WingId{reset}) -> {ty}Receipt{reset} {{"
            );
            println!("    {kw}let{reset} label = {st}\"sharbh-trinity\"{reset};");
            println!("    {fn_c}verify_capsule{reset}(wing, label)");
            println!("  }}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_font(action: FontAction, theme_ctx: &CliThemeContext) -> Result<ExitCode, String> {
    let exe_path = std::env::current_exe().ok();
    let default_dirs = default_sidecar_font_dirs(exe_path.as_deref());
    let install_dir = user_font_install_dir();

    match action {
        FontAction::Status { json, profile, dir } => {
            let requested = profile
                .as_deref()
                .unwrap_or(theme_ctx.font_resolution.requested.as_str());
            let effective_slug =
                if profile.is_none() && dir.is_none() && requested == "system-native" {
                    "sharbh-nf"
                } else {
                    requested
                };
            let dirs = dir.map_or(default_dirs, |d| vec![d]);
            let resolved = resolve_desktop_font_profile(effective_slug, &dirs);
            let glyph_audit = srx_tui::verify_nerd_font_glyph_palette();

            if json {
                let doc = serde_json::json!({
                    "requested_profile": resolved.requested.as_str(),
                    "effective_profile": resolved.effective.as_str(),
                    "ui_family": resolved.ui_family,
                    "mono_family": resolved.mono_family,
                    "verified_sidecar_count": resolved.sidecar_fonts.len(),
                    "fallback_reason": resolved.fallback_reason.map(FontFallbackReason::as_str),
                    "icon_mode": icon_mode_slug(theme_ctx.icon_mode),
                    "install_dir": install_dir.as_ref().map(|p| p.display().to_string()),
                    "glyph_audit": {
                        "ok": glyph_audit.is_ok(),
                        "total_specs": glyph_audit.total_specs,
                        "unique_pua_count": glyph_audit.unique_pua_count,
                        "pua_range": format!("U+{:04X}..=U+{:04X}", glyph_audit.pua_start, glyph_audit.pua_end),
                        "issues": glyph_audit.issues,
                    },
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else {
                println!("Sharbh Font Status (VER-SURF-64, 0 B embedded):");
                println!("  requested_profile:  {}", resolved.requested.as_str());
                println!("  effective_profile:  {}", resolved.effective.as_str());
                println!("  ui_family:          {}", resolved.ui_family);
                println!("  mono_family:        {}", resolved.mono_family);
                println!("  verified_sidecars:  {}", resolved.sidecar_fonts.len());
                if let Some(reason) = resolved.fallback_reason {
                    println!("  fallback_reason:    {}", reason.as_str());
                }
                println!(
                    "  icon_mode:          {}",
                    icon_mode_slug(theme_ctx.icon_mode)
                );
                println!(
                    "  tui_pua_palette:    {}/{} unique (U+{:04X}..=U+{:04X})",
                    glyph_audit.unique_pua_count,
                    glyph_audit.total_specs,
                    glyph_audit.pua_start,
                    glyph_audit.pua_end
                );
                if let Some(p) = &install_dir {
                    println!("  install_dir:        {}", p.display());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        FontAction::Check { profile, dir, json } => {
            let slug = profile.as_deref().unwrap_or("sharbh-nf");
            let dirs = dir.map_or(default_dirs, |d| vec![d]);
            let resolved = resolve_desktop_font_profile(slug, &dirs);
            let ok = resolved.fallback_reason.is_none()
                && (resolved.effective == srx_kit::DesktopFontProfile::SystemNative
                    || !resolved.sidecar_fonts.is_empty());

            if json {
                let doc = serde_json::json!({
                    "ok": ok,
                    "requested_profile": resolved.requested.as_str(),
                    "effective_profile": resolved.effective.as_str(),
                    "verified_sidecar_count": resolved.sidecar_fonts.len(),
                    "fallback_reason": resolved.fallback_reason.map(FontFallbackReason::as_str),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else if ok {
                println!(
                    "OK: profile={} verified={} sidecar font(s) (VER-SURF-64).",
                    resolved.effective.as_str(),
                    resolved.sidecar_fonts.len()
                );
            } else {
                let reason = resolved
                    .fallback_reason
                    .map_or("unknown", FontFallbackReason::as_str);
                eprintln!(
                    "FAIL: profile={} verification failed (reason={reason}).",
                    resolved.requested.as_str()
                );
            }
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        FontAction::Preview { all_modes } => {
            let reg = DefaultIconRegistry::new();
            let sample_ids = [
                "sharbh-mark",
                "status-pass",
                "status-warn",
                "status-fail",
                "git-branch",
            ];
            println!(
                "Sharbh Font Specimen (profile={}, effective={}, icon_mode={}):",
                theme_ctx.font_resolution.requested.as_str(),
                theme_ctx.font_resolution.effective.as_str(),
                icon_mode_slug(theme_ctx.icon_mode)
            );
            println!(
                "  Normal UI Sans:  Sharbh Nerd Font (Regular / Bold / Italic / BoldItalic, 49 kern pairs)"
            );
            println!(
                "  Mono Ligatures:  => -> <- <-> === != == <= >= :: |> <| && || ..= .. // /* */"
            );
            println!("  Greek & Math:    ΑΒΓΔΩ αβγδλψ · ∀∂∃∅∇∈∉∑∏√∞≈≠≡≤≥⊂⊆⊕⊢⊥⊨");
            println!("  Devanagari:      शरभ · शूलिनी · प्रत्यङ्गिरा · ॐ · ०१२३४५६७८९ । ॥");
            println!("  Sanskrit IAST:   Śarabheśvara · Śūlinī · Pratyaṅgirā · Ṛgveda");
            if all_modes {
                for (label, mode) in [
                    ("ASCII", IconMode::AsciiOnly),
                    ("BMP", IconMode::BmpUnicode),
                    ("NerdFont", IconMode::NerdFontOptIn),
                ] {
                    let row: Vec<String> = sample_ids
                        .iter()
                        .map(|id| format!("{} {id}", reg.text_symbol(id, mode)))
                        .collect();
                    println!("  {label:<10} {}", row.join("  |  "));
                }
            } else {
                let row: Vec<String> = sample_ids
                    .iter()
                    .map(|id| format!("{} {id}", reg.text_symbol(id, theme_ctx.icon_mode)))
                    .collect();
                println!("  Icons:           {}", row.join("  |  "));
            }
            Ok(ExitCode::SUCCESS)
        }
        FontAction::Install { from, to } => cmd_font_install(from, to),
        FontAction::Specimen { out } => cmd_font_specimen(out),
    }
}

fn verify_install_source_dir(src: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    const MAX_FONT_MANIFEST_BYTES: u64 = 64 * 1024;
    const MAX_FONT_FILE_BYTES: u64 = 16 * 1024 * 1024;
    let src_meta = std::fs::symlink_metadata(src)
        .map_err(|e| format!("Font source directory unavailable ({}): {e}", src.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(format!(
            "Font source directory '{}' must be a regular non-symlink directory",
            src.display()
        ));
    }
    let manifest_path = src.join("MANIFEST.toml");
    let manifest_hashes = match std::fs::symlink_metadata(&manifest_path) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
            let txt = read_capped_utf8(&manifest_path, MAX_FONT_MANIFEST_BYTES)
                .ok_or_else(|| "MANIFEST.toml exceeds cap or is not valid UTF-8".to_owned())?;
            Some(parse_manifest_hashes(&txt))
        }
        Ok(_) => {
            return Err(format!(
                "MANIFEST.toml '{}' must be a regular non-symlink file",
                manifest_path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Failed stating MANIFEST.toml: {e}")),
    };
    let mut verified = Vec::with_capacity(SHARBH_NF_EXPECTED_FILES.len());
    for &file in SHARBH_NF_EXPECTED_FILES {
        let path = src.join(file);
        let bytes = read_capped_bytes(&path, MAX_FONT_FILE_BYTES)?;
        audit_ttf_cleanroom(&bytes)
            .map_err(|e| format!("VER-SURF-64 audit failed for {file}: {e}"))?;
        if let Some(ref hashes) = manifest_hashes
            && let Some(expected_sha) = hashes.get(file)
        {
            let actual = kit_sha256_hex(&bytes);
            if &actual != expected_sha {
                return Err(format!(
                    "SHA-256 digest mismatch for {file} (expected {expected_sha}, got {actual})"
                ));
            }
        }
        verified.push((file.to_owned(), path));
    }
    Ok(verified)
}

fn cmd_font_install(from: Option<PathBuf>, to: Option<PathBuf>) -> Result<ExitCode, String> {
    let local_dist = PathBuf::from("dist/fonts");
    let has_local_dist = SHARBH_NF_EXPECTED_FILES
        .iter()
        .all(|f| local_dist.join(f).is_file());

    let src_opt = from.or_else(|| has_local_dist.then_some(local_dist));
    if let Some(src) = src_opt {
        let verified = verify_install_source_dir(&src)?;
        let dst = to.or_else(user_font_install_dir).ok_or_else(|| {
            "Could not determine user font install directory; pass --to <dir>.".to_owned()
        })?;
        match std::fs::symlink_metadata(&dst) {
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                return Err(format!(
                    "Font install directory '{}' must be a regular non-symlink directory",
                    dst.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Failed stating font install directory '{}': {e}",
                    dst.display()
                ));
            }
        }
        std::fs::create_dir_all(&dst)
            .map_err(|e| format!("Failed creating {}: {e}", dst.display()))?;
        for (file, src_path) in &verified {
            let dest_path = dst.join(file);
            if let Ok(m) = std::fs::symlink_metadata(&dest_path)
                && (m.file_type().is_symlink() || !m.file_type().is_file())
            {
                return Err(format!(
                    "Refusing to overwrite symlink or non-regular file '{}'",
                    dest_path.display()
                ));
            }
            std::fs::copy(src_path, dest_path)
                .map_err(|e| format!("Failed copying {file}: {e}"))?;
        }
        let manifest_src = src.join("MANIFEST.toml");
        if manifest_src.is_file() {
            let manifest_dst = dst.join("MANIFEST.toml");
            if let Ok(m) = std::fs::symlink_metadata(&manifest_dst)
                && (m.file_type().is_symlink() || !m.file_type().is_file())
            {
                return Err(format!(
                    "Refusing to overwrite symlink or non-regular file '{}'",
                    manifest_dst.display()
                ));
            }
            let _ = std::fs::copy(&manifest_src, manifest_dst);
        }
        println!(
            "Installed {} verified Apache-2.0 fonts to {}.",
            verified.len(),
            dst.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    if Path::new("crates/srx-font/Cargo.toml").is_file() {
        let mut cmd = std::process::Command::new("cargo");
        cmd.env("SRX_NO_PREBUILT", "1").args(["xtask", "font"]);
        if let Some(dst) = &to {
            cmd.arg("build");
            let status = cmd
                .status()
                .map_err(|e| format!("Failed invoking cargo xtask font build: {e}"))?;
            if !status.success() {
                return Ok(ExitCode::FAILURE);
            }
            return cmd_font_install(Some(PathBuf::from("dist/fonts")), Some(dst.clone()));
        }
        cmd.arg("install");
        let status = cmd
            .status()
            .map_err(|e| format!("Failed invoking cargo xtask font install: {e}"))?;
        return Ok(if status.success() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    Err(
        "No verified Sharbh font directory found. Pass --from <dir> or run inside the Sharbh repo."
            .to_owned(),
    )
}

fn cmd_font_specimen(out: Option<PathBuf>) -> Result<ExitCode, String> {
    if Path::new("crates/srx-font/Cargo.toml").is_file() {
        let mut cmd = std::process::Command::new("cargo");
        cmd.env("SRX_NO_PREBUILT", "1")
            .args(["xtask", "font", "specimen"]);
        if let Some(target) = &out {
            cmd.arg("--out").arg(target);
        }
        let status = cmd
            .status()
            .map_err(|e| format!("Failed invoking cargo xtask font specimen: {e}"))?;
        return Ok(if status.success() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let local = PathBuf::from("dist/fonts/specimen.html");
    if local.is_file() {
        println!("{}", local.display());
        return Ok(ExitCode::SUCCESS);
    }
    Err(
        "No specimen.html found. Run inside the Sharbh repo to generate dist/fonts/specimen.html."
            .to_owned(),
    )
}

fn resolve_requested_fidelity(
    cli_flag: Option<&str>,
    cli_backdrop: Option<&str>,
) -> Result<(&'static str, srx_kit::BackdropMode), String> {
    let user_cfg = srx_kit::read_user_global_surface_config();
    let env_profile = std::env::var("SRX_RENDER_PROFILE").ok();
    let raw_profile = cli_flag
        .or(env_profile.as_deref())
        .or_else(|| user_cfg.profile.map(srx_kit::SurfaceProfilePref::as_str))
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase();
    let profile = match raw_profile.as_str() {
        "" | "auto" => "auto",
        "terminal" | "f0" => "terminal",
        "embedded" | "f1" => "embedded",
        "flat" | "f2" => "flat",
        "balanced" | "f3" => "balanced",
        "full" | "f4" => "full",
        other => {
            return Err(format!(
                "invalid fidelity profile '{other}' (expected auto, terminal, embedded, flat, balanced, full)"
            ));
        }
    };
    let backdrop = if let Some(raw) = cli_backdrop {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => srx_kit::BackdropMode::Auto,
            "vibrancy" => srx_kit::BackdropMode::Vibrancy,
            "opaque" => srx_kit::BackdropMode::Opaque,
            other => {
                return Err(format!(
                    "invalid backdrop mode '{other}' (expected auto, vibrancy, opaque)"
                ));
            }
        }
    } else {
        user_cfg
            .backdrop_mode
            .unwrap_or(srx_kit::BackdropMode::Auto)
    };
    Ok((profile, backdrop))
}

fn raw_probe_status_str(status: srx_sys::RawProbeStatus) -> &'static str {
    match status {
        srx_sys::RawProbeStatus::Live => "live",
        srx_sys::RawProbeStatus::Degraded => "degraded",
        srx_sys::RawProbeStatus::Unsupported => "unsupported",
    }
}

fn raw_remote_state_str(state: srx_sys::RawRemoteState) -> &'static str {
    match state {
        srx_sys::RawRemoteState::Local => "local",
        srx_sys::RawRemoteState::Ssh => "ssh",
        srx_sys::RawRemoteState::Rdp => "rdp",
        srx_sys::RawRemoteState::VirtualDisplay => "virtual_display",
        srx_sys::RawRemoteState::Unknown => "unknown",
    }
}

fn raw_power_state_str(state: srx_sys::RawPowerState) -> &'static str {
    match state {
        srx_sys::RawPowerState::Ac => "ac",
        srx_sys::RawPowerState::Battery => "battery",
        srx_sys::RawPowerState::LowPower => "low_power",
        srx_sys::RawPowerState::Unknown => "unknown",
    }
}

fn raw_thermal_state_str(state: srx_sys::RawThermalState) -> &'static str {
    match state {
        srx_sys::RawThermalState::Nominal => "nominal",
        srx_sys::RawThermalState::Fair => "fair",
        srx_sys::RawThermalState::Serious => "serious",
        srx_sys::RawThermalState::Critical => "critical",
        srx_sys::RawThermalState::Unknown => "unknown",
    }
}

fn cmd_doctor(
    json: bool,
    sarif: bool,
    theme_ctx: &CliThemeContext,
    plugin_summary: &plugin::DoctorPluginSummary,
    fidelity_req: &str,
    backdrop_mode: srx_kit::BackdropMode,
) -> Result<(), String> {
    let report = run_doctor_probes();
    let hw_probes = srx_sys::detect_host_probes();
    if sarif {
        let mut results = Vec::new();
        if !report.can_enforce_airgap_alone {
            results.push(serde_json::json!({
                "ruleId": "SRX-DOCTOR-AIRGAP",
                "level": "note",
                "message": { "text": "Host backend uses BestEffort egress enforcement without a microVM." }
            }));
        }
        if !report.cedar_schema_valid {
            results.push(serde_json::json!({
                "ruleId": "SRX-DOCTOR-CEDAR",
                "level": "error",
                "message": { "text": "Embedded Cedar schema failed validation." }
            }));
        }
        let doc = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "srx", "version": env!("CARGO_PKG_VERSION") } },
                "results": results
            }]
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if json {
        let mut doc = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("theme".to_owned(), theme_telemetry_json(theme_ctx));
            obj.insert(
                "plugins".to_owned(),
                serde_json::to_value(plugin_summary).map_err(|e| e.to_string())?,
            );
            obj.insert(
                "adaptive_fidelity".to_owned(),
                serde_json::json!({
                    "requested_profile": fidelity_req,
                    "backdrop_mode": backdrop_mode.as_str(),
                    "cpu_cores": hw_probes.cpu_cores,
                    "total_ram_bytes": hw_probes.total_ram_bytes,
                    "available_ram_bytes": hw_probes.available_ram_bytes,
                    "power_state": raw_power_state_str(hw_probes.power_state),
                    "thermal_state": raw_thermal_state_str(hw_probes.thermal_state),
                    "term_dumb": hw_probes.term_dumb,
                    "no_color": hw_probes.no_color,
                    "has_display": hw_probes.has_display,
                    "remote_session": raw_remote_state_str(hw_probes.remote_state),
                    "probe_health": {
                        "memory": raw_probe_status_str(hw_probes.memory_status),
                        "power": raw_probe_status_str(hw_probes.power_status),
                        "thermal": raw_probe_status_str(hw_probes.thermal_status),
                        "remote": raw_probe_status_str(hw_probes.remote_status),
                    }
                }),
            );
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "Sharbh Doctor v{} ({}-{})",
        env!("CARGO_PKG_VERSION"),
        report.os,
        report.arch
    );
    println!("  backend:            {}", report.backend_id);
    println!("  recommended_tier:   {:?}", report.recommended_tier);
    println!("  egress_enforcement: {:?}", report.egress_enforcement);
    println!("  airgap_alone:       {}", report.can_enforce_airgap_alone);
    println!("  cedar_schema_valid: {}", report.cedar_schema_valid);
    println!(
        "  plugins:            installed={} active={} quarantined={} revoked={} stale_crl={} safe_mode={}",
        plugin_summary.installed,
        plugin_summary.active,
        plugin_summary.quarantined,
        plugin_summary.revoked,
        plugin_summary.stale_crl,
        plugin_summary.safe_mode
    );
    println!(
        "  theme:              {}",
        theme_ctx.resolved.selection.id.slug()
    );
    println!(
        "  cvd_safe:           {}",
        theme_ctx.resolved.selection.cvd_safe
    );
    println!("  output_capability:  {:?}", theme_ctx.output_cap);
    println!("  tokens_sha256:      {}", TOKENS_SCHEMA_SHA256);
    println!(
        "  font_profile:       {}",
        theme_ctx.font_resolution.requested.as_str()
    );
    println!(
        "  effective_font:     {}",
        theme_ctx.font_resolution.effective.as_str()
    );
    match theme_ctx.font_resolution.fallback_reason {
        None => println!(
            "  font_sidecars:      {} verified",
            theme_ctx.font_resolution.sidecar_fonts.len()
        ),
        Some(reason) => println!(
            "  font_sidecars:      {} verified (fallback: {})",
            theme_ctx.font_resolution.sidecar_fonts.len(),
            reason.as_str()
        ),
    }
    println!(
        "  icon_mode:          {}",
        icon_mode_slug(theme_ctx.icon_mode)
    );
    println!("  fidelity_profile:   {fidelity_req}");
    println!("  backdrop_mode:      {}", backdrop_mode.as_str());
    println!("  cpu_cores:          {}", hw_probes.cpu_cores);
    println!("  term_dumb:          {}", hw_probes.term_dumb);
    println!(
        "  remote_session:     {}",
        raw_remote_state_str(hw_probes.remote_state)
    );
    println!("  safety_lock:        true");
    if theme_ctx.resolved.deprecated_alias {
        println!(
            "  warn:               deprecated theme alias used (prefer {})",
            theme_ctx.resolved.selection.id.slug()
        );
    }
    if theme_ctx.legacy_icons_theme_warning {
        println!("  warn:               legacy [icons].theme used (move to [theme].theme)");
    }
    if let Some(reason) = theme_ctx.resolved.fallback_reason {
        println!("  fallback_reason:    {reason}");
    }
    if !theme_ctx.rejected_repo_style_keys.is_empty() {
        println!(
            "  rejected_repo_keys: {}",
            theme_ctx.rejected_repo_style_keys.join(", ")
        );
    }
    for note in &report.notes {
        println!("  note: {note}");
    }
    Ok(())
}

fn cmd_daemon(action: DaemonAction) -> Result<(), String> {
    match action {
        DaemonAction::Start {
            state_dir,
            workspace,
            dry_run,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let ws = workspace
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            if dry_run {
                let out = serde_json::json!({
                    "action": "start",
                    "state_dir": dir.display().to_string(),
                    "command": format!("srxd --state-dir {}", dir.display()),
                });
                return print_or_json(
                    &out,
                    json,
                    &format!("Start daemon: srxd --state-dir {}", dir.display()),
                );
            }
            let sock = client::ensure_daemon_running(&dir, &ws)?;
            let out = serde_json::json!({
                "action": "start",
                "running": true,
                "state_dir": dir.display().to_string(),
                "client_sock": sock.display().to_string(),
            });
            print_or_json(&out, json, &format!("srxd running at {}", sock.display()))
        }
        DaemonAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let live: Result<serde_json::Value, String> =
                client::rpc_call_empty(&dir, srx_proto::SocketPlane::Client, srx_proto::CMD_PING);
            match live {
                Ok(status) => {
                    let out = serde_json::json!({
                        "action": "status",
                        "running": true,
                        "state_dir": dir.display().to_string(),
                        "status": status,
                    });
                    print_or_json(
                        &out,
                        json,
                        &format!("srxd running (state_dir={})", dir.display()),
                    )
                }
                Err(_) => {
                    let exists = dir.join("srxd.lock").exists();
                    let out = serde_json::json!({
                        "action": "status",
                        "running": false,
                        "state_dir": dir.display().to_string(),
                        "lock_present": exists,
                    });
                    print_or_json(
                        &out,
                        json,
                        &format!(
                            "srxd stopped (state_dir={}, lock_present={exists})",
                            dir.display()
                        ),
                    )
                }
            }
        }
        DaemonAction::Stop { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: serde_json::Value = client::rpc_call_empty(
                &dir,
                srx_proto::SocketPlane::Admin,
                srx_proto::CMD_SHUTDOWN,
            )?;
            print_or_json(
                &resp,
                json,
                &format!("srxd shutdown sent to {}", dir.join("admin.sock").display()),
            )
        }
    }
}

fn cmd_config(action: ConfigAction, theme_ctx: &CliThemeContext) -> Result<(), String> {
    match action {
        ConfigAction::Show {
            defaults: _,
            repo: _,
            json,
        } => {
            let resolved = DefaultConfigResolver
                .resolve(None, None, None, None, false)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resolved).map_err(|e| e.to_string())?
                );
            } else {
                println!("autonomy: {:?}", resolved.autonomy);
                println!("sandbox:  {:?}", resolved.sandbox);
                println!("egress:   {:?}", resolved.egress);
                println!("theme:    {}", theme_ctx.resolved.selection.id.slug());
                println!("cvd_safe: {}", theme_ctx.resolved.selection.cvd_safe);
                println!("output:   {:?}", theme_ctx.output_cap);
                println!("tokens:   {TOKENS_SCHEMA_SHA256}");
                if !theme_ctx.rejected_repo_style_keys.is_empty() {
                    println!(
                        "rejected_repo_keys: {}",
                        theme_ctx.rejected_repo_style_keys.join(", ")
                    );
                }
            }
            Ok(())
        }
    }
}

fn cmd_policy(action: PolicyAction, theme_ctx: &CliThemeContext) -> Result<(), String> {
    let engine = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
    let icons = DefaultIconRegistry::new();
    match action {
        PolicyAction::Test {
            action,
            principal,
            tainted,
            protected_path,
            autonomy,
            sandbox,
            egress,
            json,
        } => {
            let req = PolicyRequest {
                principal_type: principal,
                principal_id: "cli-probe".to_owned(),
                action,
                resource_type: if protected_path {
                    "File".to_owned()
                } else {
                    "Repo".to_owned()
                },
                resource_id: if protected_path {
                    ".git/config".to_owned()
                } else {
                    "workspace".to_owned()
                },
                context: PolicyContext {
                    session_id: SessionId([0u8; 16]),
                    agent_mode: AgentMode::Build,
                    autonomy_mode: parse_autonomy(&autonomy)?,
                    sandbox_tier: parse_sandbox(&sandbox)?,
                    egress_tier: parse_egress(&egress)?,
                    tainted_by_untrusted_read: tainted,
                    action_consumes_tainted_input: tainted,
                    target_is_pinned_llm_provider: false,
                    source_trust_rank: if tainted {
                        TrustRank::UntrustedExternal
                    } else {
                        TrustRank::ToolOutput
                    },
                    action_risk: ActionRisk::LocalStateWrite,
                    human_approved: false,
                    hardware_biometric_verified: false,
                    voice_confirmed: false,
                    has_verified_tier3_override: false,
                    pinned_allowlist_match: false,
                    room_shared: false,
                    scrubbed_clean: true,
                    surface_kind: SurfaceKind::Cli,
                    peer_role: "Operator".to_owned(),
                    peer_verified: true,
                    peer_revoked: false,
                    target_url_scheme: None,
                    target_url_host: None,
                    target_url_path: None,
                    expected_source_digest: None,
                    declassification: None,
                },
            };
            let decision = engine.evaluate(&req, 0).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&decision).map_err(|e| e.to_string())?
                );
            } else {
                let spec = theme_ctx.resolved.spec;
                let fail_color = AnsiTokens::project_role(
                    spec.ansi().role_fail,
                    spec.chrome().status_fail,
                    spec.ansi().palette256_indices[spec.ansi().role_fail.max(0) as usize],
                    theme_ctx.output_cap,
                );
                let pass_color = AnsiTokens::project_role(
                    spec.ansi().role_pass,
                    spec.chrome().status_pass,
                    spec.ansi().palette256_indices[spec.ansi().role_pass.max(0) as usize],
                    theme_ctx.output_cap,
                );
                let (marker, glyph, color) =
                    if matches!(decision.verdict, srx_policy::PolicyVerdict::Forbid { .. }) {
                        (
                            "BLOCKED",
                            icons.text_symbol("verify-fail", theme_ctx.icon_mode),
                            fail_color,
                        )
                    } else if tainted {
                        (
                            "TAINTED",
                            icons.text_symbol("context-tainted", theme_ctx.icon_mode),
                            fail_color,
                        )
                    } else {
                        (
                            "PERMIT",
                            icons.text_symbol("verify-pass", theme_ctx.icon_mode),
                            pass_color,
                        )
                    };
                println!(
                    "{}",
                    format_safety_capsule_line(
                        marker,
                        glyph,
                        &format!("verdict: {:?}", decision.verdict),
                        color,
                        theme_ctx.output_cap,
                    )
                );
                println!(
                    "determining_policy_ids: {:?}",
                    decision.determining_policy_ids
                );
            }
            Ok(())
        }
        PolicyAction::Explain { action, json } => {
            let card = LocalSandboxProvider::explain_block(
                &format!("Action '{action}' is gated by Cedar policy."),
                "Baseline invariants deny unsafe operations without explicit receipts.",
                "Run 'srx policy test <action> --json' or request a scoped operator receipt.",
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&card).map_err(|e| e.to_string())?
                );
            } else {
                let spec = theme_ctx.resolved.spec;
                let fail_color = AnsiTokens::project_role(
                    spec.ansi().role_fail,
                    spec.chrome().status_fail,
                    spec.ansi().palette256_indices[spec.ansi().role_fail.max(0) as usize],
                    theme_ctx.output_cap,
                );
                let glyph = icons.text_symbol("verify-fail", theme_ctx.icon_mode);
                println!(
                    "{}\n{}\n{}",
                    format_safety_capsule_line(
                        "BLOCKED",
                        glyph,
                        &card.summary,
                        fail_color,
                        theme_ctx.output_cap,
                    ),
                    card.reason,
                    card.remediation
                );
            }
            Ok(())
        }
        PolicyAction::Validate {
            cedar,
            org_mdm,
            org_mdm_sig,
            verifying_key_hex,
            json,
        } => cmd_policy_validate(cedar, org_mdm, org_mdm_sig, verifying_key_hex, json),
        PolicyAction::Sign {
            org_mdm,
            signing_key,
            out,
            json,
        } => cmd_policy_sign(org_mdm, signing_key, out, json),
        PolicyAction::Keygen {
            out,
            verifying_key_out,
            force,
            json,
        } => cmd_policy_keygen(out, verifying_key_out, force, json),
    }
}

fn paths_collide(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let Some(name_a) = a.file_name() else {
        return false;
    };
    let Some(name_b) = b.file_name() else {
        return false;
    };
    if name_a != name_b {
        return false;
    }
    let parent_a = a
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_b = b
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match (parent_a.canonicalize(), parent_b.canonicalize()) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn cmd_policy_keygen(
    out: PathBuf,
    verifying_key_out: Option<PathBuf>,
    force: bool,
    json: bool,
) -> Result<(), String> {
    use ed25519_dalek::SigningKey;

    diag::preflight_out_path(&out, force, "output key file")?;
    if let Some(vk_path) = verifying_key_out.as_deref() {
        if paths_collide(&out, vk_path) {
            return Err("--verifying-key-out must not point to the same file as --out".to_owned());
        }
        diag::preflight_out_path(vk_path, force, "output verifying key file")?;
    }

    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("failed to read OS CSPRNG entropy: {e}"))?;
    if seed.iter().all(|&b| b == 0) {
        return Err("OS CSPRNG returned an all-zero Ed25519 seed".to_owned());
    }

    let sk = SigningKey::from_bytes(&seed);
    let vk_hex = encode_hex_lower_bytes(&sk.verifying_key().to_bytes());
    let mut seed_payload = format!("{}\n", encode_hex_lower_bytes(&seed)).into_bytes();
    seed.fill(0);
    std::hint::black_box(&seed);

    let write_res = diag::write_secret_nofollow(&out, &seed_payload, force);
    seed_payload.fill(0);
    std::hint::black_box(&seed_payload);
    write_res?;

    if let Some(vk_path) = verifying_key_out.as_deref() {
        let vk_payload = format!("{vk_hex}\n");
        diag::write_public_nofollow(vk_path, vk_payload.as_bytes(), force)?;
    }

    if json {
        let vk_path_json = verifying_key_out
            .as_deref()
            .map(|p| p.display().to_string());
        let doc = serde_json::json!({
            "ok": true,
            "signing_key_path": out.display().to_string(),
            "verifying_key_hex": vk_hex,
            "verifying_key_path": vk_path_json,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
    } else {
        println!("OK: generated Ed25519 signing key ({})", out.display());
        println!("  verifying_key_hex:  {vk_hex}");
        if let Some(vk_path) = verifying_key_out.as_deref() {
            println!("  verifying_key_path: {}", vk_path.display());
        }
        println!(
            "  Sign: srx policy sign --org-mdm org-mdm.json --signing-key {} --out org-mdm.sig --json",
            out.display()
        );
    }
    Ok(())
}

fn encode_hex_lower_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn cmd_policy_sign(
    org_mdm: PathBuf,
    signing_key: PathBuf,
    out: PathBuf,
    json: bool,
) -> Result<(), String> {
    use ed25519_dalek::SigningKey;

    let raw_mdm = audit::read_bounded_nofollow(
        &org_mdm,
        srx_kernel::MAX_ORG_MDM_POLICY_BYTES as u64,
        false,
        "--org-mdm",
    )?;
    let src = std::str::from_utf8(&raw_mdm)
        .map_err(|e| format!("OrgMdm policy {} is not UTF-8: {e}", org_mdm.display()))?;
    let axes = DefaultConfigResolver
        .resolve(Some(src), None, None, None, false)
        .map_err(|e| format!("OrgMdm validation failed before signing: {e}"))?;

    let mut key_bytes = audit::read_bounded_nofollow(
        &signing_key,
        audit::MAX_SIGNING_KEY_BYTES,
        true,
        "--signing-key",
    )?;
    let mut seed = audit::decode_signing_seed(&key_bytes)?;
    key_bytes.fill(0);
    let sk = SigningKey::from_bytes(&seed);
    seed.fill(0);

    let sig = srx_kernel::sign_mdm_policy_payload(&raw_mdm, &sk);
    let sig_hex = encode_hex_lower_bytes(&sig);
    let vk_hex = encode_hex_lower_bytes(&sk.verifying_key().to_bytes());
    let policy_sha256 = srx_policy::sha256_hex_lower(&raw_mdm);

    let sig_payload = format!("{sig_hex}\n");
    diag::write_bundle_nofollow(&out, sig_payload.as_bytes())?;

    if json {
        let doc = serde_json::json!({
            "ok": true,
            "policy_path": org_mdm.display().to_string(),
            "policy_sha256": policy_sha256,
            "signature_path": out.display().to_string(),
            "verifying_key_hex": vk_hex,
            "autonomy": format!("{:?}", axes.autonomy),
            "sandbox": format!("{:?}", axes.sandbox),
            "egress": format!("{:?}", axes.egress),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
    } else {
        println!("OK: signed OrgMdm policy ({})", org_mdm.display());
        println!("  policy_sha256:     {policy_sha256}");
        println!("  signature_path:    {}", out.display());
        println!("  verifying_key_hex: {vk_hex}");
        println!(
            "  Verify: srx policy validate --org-mdm {} --org-mdm-sig {} --verifying-key-hex {vk_hex} --json",
            org_mdm.display(),
            out.display()
        );
    }
    Ok(())
}

fn decode_hex_bytes(hex: &str, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(format!("{label} must be an even-length hex string"));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label} contains non-hex character"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label} contains non-hex character"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn cmd_policy_validate(
    cedar: Option<PathBuf>,
    org_mdm: Option<PathBuf>,
    org_mdm_sig: Option<PathBuf>,
    verifying_key_hex: Option<String>,
    json: bool,
) -> Result<(), String> {
    use ed25519_dalek::{Signature, VerifyingKey};

    if cedar.is_none() && org_mdm.is_none() {
        return Err("Specify at least one of --cedar <path> or --org-mdm <path>.".to_owned());
    }
    if org_mdm_sig.is_some() != verifying_key_hex.is_some() {
        return Err("Pass both --org-mdm-sig and --verifying-key-hex together.".to_owned());
    }
    if org_mdm_sig.is_some() && org_mdm.is_none() {
        return Err("--org-mdm-sig requires --org-mdm <path>.".to_owned());
    }

    let cedar_result = if let Some(ref path) = cedar {
        let raw = audit::read_bounded_nofollow(
            path,
            srx_policy::MAX_CEDAR_POLICY_SOURCE_BYTES as u64,
            false,
            "--cedar",
        )?;
        let src = std::str::from_utf8(&raw)
            .map_err(|e| format!("Cedar policy {} is not UTF-8: {e}", path.display()))?;
        let sha256 = srx_policy::sha256_hex_lower(&raw);
        let metas = srx_policy::inspect_cedar_policies(src)
            .map_err(|e| format!("Cedar validation failed: {e}"))?;
        let forbid_count = metas.iter().filter(|m| m.is_forbid).count();
        let mut policy_ids: Vec<String> = metas.into_iter().map(|m| m.id).collect();
        policy_ids.sort();
        Some(serde_json::json!({
            "path": path.display().to_string(),
            "sha256": sha256,
            "policy_count": policy_ids.len(),
            "forbid_count": forbid_count,
            "policy_ids": policy_ids,
        }))
    } else {
        None
    };

    let org_mdm_result = if let Some(ref path) = org_mdm {
        let raw = audit::read_bounded_nofollow(
            path,
            srx_kernel::MAX_ORG_MDM_POLICY_BYTES as u64,
            false,
            "--org-mdm",
        )?;
        let src = std::str::from_utf8(&raw)
            .map_err(|e| format!("OrgMdm policy {} is not UTF-8: {e}", path.display()))?;
        let sha256 = srx_policy::sha256_hex_lower(&raw);
        let axes = DefaultConfigResolver
            .resolve(Some(src), None, None, None, false)
            .map_err(|e| format!("OrgMdm validation failed: {e}"))?;

        let signature_verified = if let (Some(sig_path), Some(vk_hex)) =
            (org_mdm_sig.as_deref(), verifying_key_hex.as_deref())
        {
            let sig_raw = audit::read_bounded_nofollow(sig_path, 256, false, "--org-mdm-sig")?;
            let sig_bytes: [u8; 64] = if sig_raw.len() == 64 {
                sig_raw
                    .try_into()
                    .map_err(|_| "invalid 64-byte signature buffer".to_owned())?
            } else {
                let sig_text = std::str::from_utf8(&sig_raw)
                    .map_err(|_| "--org-mdm-sig must be 64 raw bytes or hex text".to_owned())?;
                let decoded = decode_hex_bytes(sig_text, "--org-mdm-sig")?;
                if decoded.len() != 64 {
                    return Err(format!(
                        "--org-mdm-sig decoded length {} != 64 bytes",
                        decoded.len()
                    ));
                }
                decoded
                    .try_into()
                    .map_err(|_| "invalid decoded signature length".to_owned())?
            };
            let vk_decoded = decode_hex_bytes(vk_hex, "--verifying-key-hex")?;
            if vk_decoded.len() != 32 {
                return Err(format!(
                    "--verifying-key-hex decoded length {} != 32 bytes",
                    vk_decoded.len()
                ));
            }
            let vk_bytes: [u8; 32] = vk_decoded
                .try_into()
                .map_err(|_| "invalid decoded verifying key length".to_owned())?;
            if vk_bytes.iter().all(|&b| b == 0) {
                return Err("--verifying-key-hex must not be all zeros".to_owned());
            }
            let vk = VerifyingKey::from_bytes(&vk_bytes)
                .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;
            let sig = Signature::from_bytes(&sig_bytes);
            let mut msg = Vec::with_capacity(srx_kernel::MDM_SIGNATURE_DOMAIN.len() + raw.len());
            msg.extend_from_slice(srx_kernel::MDM_SIGNATURE_DOMAIN);
            msg.extend_from_slice(&raw);
            vk.verify_strict(&msg, &sig)
                .map_err(|e| format!("OrgMdm Ed25519 signature verification failed: {e}"))?;
            true
        } else {
            false
        };

        Some(serde_json::json!({
            "path": path.display().to_string(),
            "sha256": sha256,
            "autonomy": format!("{:?}", axes.autonomy),
            "sandbox": format!("{:?}", axes.sandbox),
            "egress": format!("{:?}", axes.egress),
            "signature_verified": signature_verified,
        }))
    } else {
        None
    };

    if json {
        let out = serde_json::json!({
            "ok": true,
            "cedar": cedar_result,
            "org_mdm": org_mdm_result,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!("OK: offline policy validation passed");
        if let Some(ref c) = cedar_result {
            println!(
                "  Cedar:   {} policies ({} forbid) sha256={}",
                c["policy_count"],
                c["forbid_count"],
                c["sha256"].as_str().unwrap_or("")
            );
        }
        if let Some(ref m) = org_mdm_result {
            println!(
                "  OrgMdm:  autonomy={} sandbox={} egress={} sig_verified={} sha256={}",
                m["autonomy"].as_str().unwrap_or(""),
                m["sandbox"].as_str().unwrap_or(""),
                m["egress"].as_str().unwrap_or(""),
                m["signature_verified"],
                m["sha256"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

struct PlanLockGuard<'a> {
    locker: &'a AdvisoryFileLock,
    path: String,
}

impl Drop for PlanLockGuard<'_> {
    fn drop(&mut self) {
        let _ = self.locker.unlock(&self.path);
    }
}

fn cmd_plan(action: PlanAction) -> Result<ExitCode, String> {
    let json = matches!(
        action,
        PlanAction::List { json: true, .. }
            | PlanAction::Create { json: true, .. }
            | PlanAction::Status { json: true, .. }
            | PlanAction::Dep {
                action: PlanDepAction::Add { json: true, .. }
                    | PlanDepAction::Remove { json: true, .. }
            }
            | PlanAction::Check { json: true, .. }
            | PlanAction::Sync { json: true, .. }
    );
    match cmd_plan_inner(action) {
        Ok(code) => Ok(code),
        Err(msg) if json => {
            let out = serde_json::json!({
                "ok": false,
                "error": msg,
                "diagnostics": [],
            });
            print_or_json(&out, true, "")?;
            Ok(ExitCode::FAILURE)
        }
        Err(msg) => Err(msg),
    }
}

fn cmd_plan_inner(action: PlanAction) -> Result<ExitCode, String> {
    match action {
        PlanAction::List {
            repo,
            state_dir,
            json,
        } => {
            if let Some(dir) = state_dir {
                let resp: srx_proto::PlanListResponse = client::rpc_call_empty_structured(
                    &dir,
                    srx_proto::SocketPlane::Client,
                    srx_proto::rpc_kind::PLAN_LIST,
                )
                .map_err(|e| e.message)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    for item in &resp.items {
                        println!(
                            "{} [{}] {} ({})",
                            item.key, item.status, item.title, item.priority
                        );
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            let root = ConfinedDir::open(&repo).map_err(|e| e.to_string())?;
            let (items, diagnostics) = load_plan_workspace(&root)?;
            if !diagnostics.is_empty() {
                if json {
                    let out = serde_json::json!({
                        "ok": false,
                        "item_count": items.len(),
                        "diagnostics": diagnostics,
                    });
                    print_or_json(&out, true, "")?;
                } else {
                    print_plan_diagnostics(&diagnostics);
                }
                return Ok(ExitCode::FAILURE);
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                );
            } else {
                for item in &items {
                    println!("{} {:?} {}", item.key, item.git_status, item.title);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Create {
            key,
            title,
            kind,
            status,
            priority,
            epic,
            depends_on,
            labels,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::CreateTask {
                key,
                title: title.join(" "),
                kind,
                status,
                priority,
                epic,
                depends_on,
                labels,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "created {} [{}] {}",
                    resp.item.key, resp.item.status, resp.item.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Status {
            key,
            status,
            expected_blake3,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::SetStatus {
                key,
                status,
                expected_blake3_hex: expected_blake3,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("updated {} -> {}", resp.item.key, resp.item.status);
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Dep { action: dep_action } => {
            let (op, dir, json, verb) = match dep_action {
                PlanDepAction::Add {
                    key,
                    blocker_key,
                    state_dir,
                    expected_blake3,
                    json,
                } => (
                    srx_proto::PlanMutationOp::AddDep {
                        key,
                        blocker_key,
                        expected_blake3_hex: expected_blake3,
                    },
                    state_dir.unwrap_or_else(default_state_dir),
                    json,
                    "added",
                ),
                PlanDepAction::Remove {
                    key,
                    blocker_key,
                    state_dir,
                    expected_blake3,
                    json,
                } => (
                    srx_proto::PlanMutationOp::RemoveDep {
                        key,
                        blocker_key,
                        expected_blake3_hex: expected_blake3,
                    },
                    state_dir.unwrap_or_else(default_state_dir),
                    json,
                    "removed",
                ),
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{verb} dependency on {} (deps={})",
                    resp.item.key,
                    resp.item.depends_on.join(",")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Show {
            key,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: srx_proto::PlanGetResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_GET,
                &srx_proto::PlanGetRequest { key },
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{} [{}] ({}) {}",
                    resp.item.key, resp.item.status, resp.item.priority, resp.item.title
                );
                if !resp.body_markdown.is_empty() {
                    println!("{}", resp.body_markdown);
                }
                if resp.truncated {
                    println!("... [truncated]");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Edit {
            key,
            title,
            priority,
            body,
            expected_blake3,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::UpdateTask {
                key,
                title,
                priority,
                body_markdown: body,
                expected_blake3_hex: expected_blake3,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "edited {} [{}] ({}) {}",
                    resp.item.key, resp.item.status, resp.item.priority, resp.item.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Delete {
            key,
            expected_blake3,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::DeleteTask {
                key,
                expected_blake3_hex: expected_blake3,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("deleted {} (deleted={})", resp.item.key, resp.deleted);
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Check { repo, json } => {
            let root = ConfinedDir::open(&repo).map_err(|e| e.to_string())?;
            let (items, mut diagnostics) = load_plan_workspace(&root)?;
            let edges = build_plan_edges(&items);
            diagnostics.extend(DefaultPlanEngine.validate_graph(&items, &edges));
            sort_plan_diagnostics(&mut diagnostics);
            let ok = diagnostics.is_empty();
            let out = serde_json::json!({
                "ok": ok,
                "item_count": items.len(),
                "edge_count": edges.len(),
                "diagnostics": diagnostics,
            });
            if json {
                print_or_json(&out, true, "")?;
            } else if ok {
                println!("OK: {} plan item(s) checked.", items.len());
            } else {
                print_plan_diagnostics(&diagnostics);
                eprintln!(
                    "FAIL: {} diagnostic(s) across {} plan item(s).",
                    diagnostics.len(),
                    items.len()
                );
            }
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        PlanAction::Graph { repo } => {
            let root = ConfinedDir::open(&repo).map_err(|e| e.to_string())?;
            let (items, mut diagnostics) = load_plan_workspace(&root)?;
            let edges = build_plan_edges(&items);
            diagnostics.extend(DefaultPlanEngine.validate_graph(&items, &edges));
            sort_plan_diagnostics(&mut diagnostics);
            if !diagnostics.is_empty() {
                print_plan_diagnostics(&diagnostics);
                return Ok(ExitCode::FAILURE);
            }
            let rendered = DefaultPlanEngine
                .render_readme_blocks(&items, &edges)
                .map_err(|e| e.to_string())?;
            print!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Sync {
            repo,
            dry_run,
            check,
            json,
        } => cmd_plan_sync(&repo, dry_run, check, json),
    }
}

fn cmd_plan_sync(repo: &Path, dry_run: bool, check: bool, json: bool) -> Result<ExitCode, String> {
    let root = ConfinedDir::open(repo).map_err(|e| e.to_string())?;
    let plan_dir = root.as_path().join("plan");
    let plan_meta = std::fs::symlink_metadata(&plan_dir).map_err(|e| {
        format!("plan/ directory unavailable: {e}. Create plan/ or pass --repo <path>.")
    })?;
    if plan_meta.file_type().is_symlink() || !plan_meta.file_type().is_dir() {
        return Err("plan/ must be a non-symlink directory inside repository root.".to_owned());
    }

    let locker = AdvisoryFileLock::new();
    let _lock_guard = if !dry_run && !check {
        let lp = plan_lock_path(root.as_path());
        let acquired = locker
            .try_lock_exclusive(&lp)
            .map_err(|e| format!("Failed to acquire plan lock: {e}"))?;
        if !acquired {
            return Err(format!(
                "Another process holds the plan lock: {lp}. Retry after it finishes."
            ));
        }
        Some(PlanLockGuard {
            locker: &locker,
            path: lp,
        })
    } else {
        None
    };

    run_plan_sync_locked(&root, dry_run, check, json)
}

fn run_plan_sync_locked(
    root: &ConfinedDir,
    dry_run: bool,
    check: bool,
    json: bool,
) -> Result<ExitCode, String> {
    let (items, mut diagnostics) = load_plan_workspace(root)?;
    let edges = build_plan_edges(&items);
    diagnostics.extend(DefaultPlanEngine.validate_graph(&items, &edges));
    sort_plan_diagnostics(&mut diagnostics);
    if !diagnostics.is_empty() {
        if json {
            let out = serde_json::json!({
                "ok": false,
                "changed": false,
                "checked": check,
                "dry_run": dry_run,
                "path": "plan/README.md",
                "item_count": items.len(),
                "diagnostics": diagnostics,
            });
            print_or_json(&out, true, "")?;
        } else {
            print_plan_diagnostics(&diagnostics);
        }
        return Ok(ExitCode::FAILURE);
    }

    let fs = NativeFs;
    let readme_abs = root.as_path().join("plan/README.md");
    let existing = match std::fs::symlink_metadata(&readme_abs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(
                    "plan/README.md must be a regular non-symlink file. Replace it with a normal file."
                        .to_owned(),
                );
            }
            let bytes = fs
                .read_capped_under(root, "plan/README.md", MAX_PLAN_DOC_BYTES as u64 + 1)
                .map_err(|e| e.to_string())?;
            if bytes.len() > MAX_PLAN_DOC_BYTES {
                return Err(
                    "plan/README.md exceeds 256 KiB cap. Reduce document size to 256 KiB or less."
                        .to_owned(),
                );
            }
            let text = String::from_utf8(bytes).map_err(|e| {
                format!("plan/README.md is not valid UTF-8: {e}. Save it as UTF-8.")
            })?;
            Some(text)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Failed to read metadata for plan/README.md: {e}")),
    };

    let synced = sync_readme_guarded_blocks(existing.as_deref(), &items, &edges)
        .map_err(|e| e.to_string())?;
    let changed = existing.as_deref() != Some(synced.as_str());

    if check {
        let ok = !changed;
        let out = serde_json::json!({
            "ok": ok,
            "changed": changed,
            "checked": true,
            "path": "plan/README.md",
            "item_count": items.len(),
        });
        if json {
            print_or_json(&out, true, "")?;
        } else if ok {
            println!("OK: plan/README.md is up to date.");
        } else {
            eprintln!("FAIL: plan/README.md is out of date. Run `srx plan sync`.");
        }
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if dry_run {
        let out = serde_json::json!({
            "ok": true,
            "changed": changed,
            "dry_run": true,
            "path": "plan/README.md",
            "item_count": items.len(),
        });
        let human = if changed {
            "DRY RUN: plan/README.md requires an update."
        } else {
            "DRY RUN: plan/README.md is up to date."
        };
        print_or_json(&out, json, human)?;
        return Ok(ExitCode::SUCCESS);
    }

    if changed {
        fs.write_atomic_under(root, "plan/README.md", synced.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = serde_json::json!({
        "ok": true,
        "changed": changed,
        "path": "plan/README.md",
        "item_count": items.len(),
    });
    let human = if changed {
        "OK: updated plan/README.md."
    } else {
        "OK: plan/README.md is up to date."
    };
    print_or_json(&out, json, human)?;
    Ok(ExitCode::SUCCESS)
}

fn plan_lock_path(canonical_repo: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_repo.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let repo_hash: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let dir = if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("srx/default")
    } else if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("srx/default")
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(".local/state/srx/default")
    } else {
        canonical_repo.join(".git/srx-locks")
    };
    dir.join(format!("{repo_hash}.plan.lock"))
        .to_string_lossy()
        .into_owned()
}

fn sort_plan_diagnostics(diagnostics: &mut [PlanDiagnostic]) {
    diagnostics.sort_by(|a, b| {
        a.key_or_path
            .cmp(&b.key_or_path)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn print_plan_diagnostics(diagnostics: &[PlanDiagnostic]) {
    for d in diagnostics {
        eprintln!("[{}] {}: {}", d.code, d.key_or_path, d.message);
    }
}

fn load_plan_workspace(
    root: &ConfinedDir,
) -> Result<(Vec<PlanItemSummary>, Vec<PlanDiagnostic>), String> {
    let plan_dir = root.as_path().join("plan");
    match std::fs::symlink_metadata(&plan_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(
                    "plan/ must be a non-symlink directory inside repository root.".to_owned(),
                );
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(format!("Failed to read metadata for plan/: {e}")),
    }

    let fs = NativeFs;
    let engine = DefaultPlanEngine;
    let mut items = Vec::new();
    let mut diagnostics = Vec::new();

    for (subdir_rel, expect_epic) in [("plan/epics", true), ("plan/tasks", false)] {
        let subdir_path = root.as_path().join(subdir_rel);
        match std::fs::symlink_metadata(&subdir_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "{subdir_rel}/ must be a non-symlink directory inside repository root."
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Failed to read metadata for {subdir_rel}/: {e}")),
        }

        let mut names = BTreeSet::new();
        for entry in std::fs::read_dir(&subdir_path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let fname = entry.file_name().into_string().map_err(|_| {
                format!(
                    "Found non-UTF-8 filename in {subdir_rel}/. Rename it with UTF-8 characters."
                )
            })?;
            if fname.ends_with(".md") {
                names.insert(fname);
            }
        }

        for fname in names {
            let Some(key) = fname.strip_suffix(".md") else {
                continue;
            };
            let rel = format!("{subdir_rel}/{fname}");
            let entry_path = subdir_path.join(&fname);
            if let Ok(meta) = std::fs::symlink_metadata(&entry_path) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "path escaped allowed root: symlink rejected at {rel}"
                    ));
                }
                if !meta.file_type().is_file() {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_PARSE_ERROR".to_owned(),
                        line: 1,
                        col: 1,
                        message: "Plan entry must be a regular file.".to_owned(),
                    });
                    continue;
                }
            }
            let bytes = match fs.read_capped_under(root, &rel, MAX_PLAN_DOC_BYTES as u64 + 1) {
                Ok(b) => b,
                Err(SysError::PathTraversal(msg)) => {
                    return Err(format!("path escaped allowed root: {msg}"));
                }
                Err(e) => {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_PARSE_ERROR".to_owned(),
                        line: 1,
                        col: 1,
                        message: e.to_string(),
                    });
                    continue;
                }
            };
            if bytes.len() > MAX_PLAN_DOC_BYTES {
                diagnostics.push(PlanDiagnostic {
                    key_or_path: rel,
                    code: "PLAN_OVERSIZED".to_owned(),
                    line: 1,
                    col: 1,
                    message: "Plan document exceeds 256 KiB cap. Reduce size to 256 KiB or less."
                        .to_owned(),
                });
                continue;
            }
            match engine.parse_meta_slice(key, &bytes) {
                Ok(item) => {
                    if expect_epic && item.kind != PlanKind::Epic {
                        diagnostics.push(PlanDiagnostic {
                            key_or_path: rel,
                            code: "PLAN_KIND_MISMATCH".to_owned(),
                            line: 1,
                            col: 1,
                            message: "Files under plan/epics/ must use kind = \"epic\".".to_owned(),
                        });
                    } else if !expect_epic && item.kind == PlanKind::Epic {
                        diagnostics.push(PlanDiagnostic {
                            key_or_path: rel,
                            code: "PLAN_KIND_MISMATCH".to_owned(),
                            line: 1,
                            col: 1,
                            message: "Store epic files under plan/epics/, not plan/tasks/."
                                .to_owned(),
                        });
                    }
                    items.push(item);
                }
                Err(KernelError::ConfigWeakenDenied(msg)) => {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_CONFIG_WEAKEN_DENIED".to_owned(),
                        line: 1,
                        col: 1,
                        message: msg,
                    });
                }
                Err(e) => {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_PARSE_ERROR".to_owned(),
                        line: 1,
                        col: 1,
                        message: e.to_string(),
                    });
                }
            }
        }
    }

    items.sort_by(|a, b| a.key.cmp(&b.key));
    sort_plan_diagnostics(&mut diagnostics);
    Ok((items, diagnostics))
}

fn cmd_surface(tui: bool, ui: bool, web: bool, kiosk_tv: bool, json: bool) -> Result<(), String> {
    let explicit = if tui {
        Some(srx_kit::SurfaceChoice::Tui)
    } else if ui {
        Some(srx_kit::SurfaceChoice::Gui)
    } else if web {
        Some(srx_kit::SurfaceChoice::Web)
    } else if kiosk_tv {
        Some(srx_kit::SurfaceChoice::TvKiosk)
    } else {
        None
    };
    let probes = srx_sys::detect_host_probes();
    let is_tty = std::io::stdout().is_terminal();
    let has_ssh = matches!(
        probes.remote_state,
        srx_sys::RawRemoteState::Ssh | srx_sys::RawRemoteState::Rdp
    );
    let has_display = probes.has_display;
    let choice = srx_kit::SurfaceSelector::select_with_term_dumb(
        explicit,
        is_tty,
        has_ssh,
        has_display,
        false,
        probes.term_dumb,
    );
    let selected = match choice {
        srx_kit::SurfaceChoice::Cli => "Cli",
        srx_kit::SurfaceChoice::Tui => "Tui",
        srx_kit::SurfaceChoice::Gui => "Gui",
        srx_kit::SurfaceChoice::Web => "Web",
        srx_kit::SurfaceChoice::TvKiosk => "TvKiosk",
    };
    let out = serde_json::json!({
        "selected": selected,
        "is_tty": is_tty,
        "has_ssh": has_ssh,
        "has_display": has_display,
        "term_dumb": probes.term_dumb,
        "no_color": probes.no_color,
        "remote_session": raw_remote_state_str(probes.remote_state),
    });
    print_or_json(&out, json, selected)
}

fn shell_init_script(shell: ShellArg) -> &'static str {
    match shell {
        ShellArg::Zsh => {
            "# Sharbh zsh integration (OSC 133)\nif [ \"${SRX_SHELL_INTEGRATION:-1}\" != \"0\" ] && [ -z \"${TMUX:-}\" ] && [ -z \"${ZELLIJ:-}\" ]; then\n  _srx_precmd() { local rc=$?; printf '\\033]133;D;%s\\007\\033]133;A\\007' \"$rc\"; }\n  autoload -Uz add-zsh-hook; add-zsh-hook precmd _srx_precmd\nfi\n"
        }
        ShellArg::Bash => {
            "# Sharbh bash integration (Bash 3.2+, OSC 133)\nif [ \"${SRX_SHELL_INTEGRATION:-1}\" != \"0\" ] && [ -z \"${TMUX:-}\" ] && [ -z \"${ZELLIJ:-}\" ]; then\n  _srx_prompt_cmd() { local rc=$?; printf '\\033]133;D;%s\\007\\033]133;A\\007' \"$rc\"; }\n  PROMPT_COMMAND=\"_srx_prompt_cmd${PROMPT_COMMAND:+;$PROMPT_COMMAND}\"\nfi\n"
        }
        ShellArg::Fish => {
            "# Sharbh fish 4.0+ integration (native OSC 133 detected; zero duplicate hooks)\n"
        }
        ShellArg::Nushell => "# Sharbh nushell integration (respects shell_integration.osc133)\n",
        ShellArg::Sh => {
            "# Sharbh POSIX sh minimal integration\nif [ \"${SRX_SHELL_INTEGRATION:-1}\" != \"0\" ]; then printf '\\033]133;A\\007'; fi\n"
        }
    }
}

fn parse_autonomy(raw: &str) -> Result<AutonomyMode, String> {
    match raw {
        "Manual" => Ok(AutonomyMode::Manual),
        "PairXp" => Ok(AutonomyMode::PairXp),
        "SupervisedWave" => Ok(AutonomyMode::SupervisedWave),
        "DarkFactory" => Ok(AutonomyMode::DarkFactory),
        other => Err(format!("unknown autonomy mode: {other}")),
    }
}

fn parse_sandbox(raw: &str) -> Result<SandboxTier, String> {
    match raw {
        "Tier1MicroVm" => Ok(SandboxTier::Tier1MicroVm),
        "Tier2OsSandbox" => Ok(SandboxTier::Tier2OsSandbox),
        "Tier3WorktreeOnly" => Ok(SandboxTier::Tier3WorktreeOnly),
        other => Err(format!("unknown sandbox tier: {other}")),
    }
}

pub(crate) fn parse_egress(raw: &str) -> Result<EgressTier, String> {
    match raw {
        "AirgapLocal" | "airgap-local" | "airgap_local" | "airgap" => Ok(EgressTier::AirgapLocal),
        "LanVpnMesh" | "lan-vpn-mesh" | "lan_vpn_mesh" | "lan" => Ok(EgressTier::LanVpnMesh),
        "InternetRelay" | "internet-relay" | "internet_relay" | "internet" => {
            Ok(EgressTier::InternetRelay)
        }
        other => Err(format!("unknown egress tier: {other}")),
    }
}

pub(crate) fn parse_intent(raw: &str) -> Result<srx_proto::ModelIntent, String> {
    match raw.to_ascii_lowercase().as_str() {
        "quick" => Ok(srx_proto::ModelIntent::Quick),
        "standard" => Ok(srx_proto::ModelIntent::Standard),
        "deep" => Ok(srx_proto::ModelIntent::Deep),
        "verify" => Ok(srx_proto::ModelIntent::Verify),
        "local-private" | "local_private" => Ok(srx_proto::ModelIntent::LocalPrivate),
        "edit-predict" | "edit_predict" => Ok(srx_proto::ModelIntent::EditPredict),
        other => Err(format!("unknown intent: {other}")),
    }
}

pub(crate) fn exit_code_for_error_code(code: Option<&str>) -> ExitCode {
    match code {
        Some("airgap_blocked" | "policy_denied" | "unauthorized_plane") => ExitCode::from(2),
        Some("insufficient_memory" | "prompt_too_large" | "weight_digest_mismatch") => {
            ExitCode::from(3)
        }
        _ => ExitCode::from(1),
    }
}

fn emit_rpc_error(err: &client::RpcClientError) -> ExitCode {
    eprintln!("ERROR: {err}");
    exit_code_for_error_code(err.code.as_deref())
}

fn cmd_doctor_verify_local(state_dir: Option<PathBuf>, json: bool) -> ExitCode {
    let dir = state_dir.unwrap_or_else(default_state_dir);
    let resp: srx_proto::DoctorLocalResponse = match client::rpc_call_empty_structured(
        &dir,
        srx_proto::SocketPlane::Client,
        srx_proto::rpc_kind::CMD_LLM_DOCTOR_LOCAL,
    ) {
        Ok(r) => r,
        Err(err) => return emit_rpc_error(&err),
    };
    if json {
        match serde_json::to_string_pretty(&resp) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        println!(
            "local total_mib={} available_mib={} cas_models={} engines={}",
            resp.total_mib,
            resp.available_mib,
            resp.cas_model_count,
            if resp.discovered_engines.is_empty() {
                "none".to_owned()
            } else {
                resp.discovered_engines.join(",")
            }
        );
    }
    ExitCode::SUCCESS
}

fn cmd_model(action: ModelAction) -> ExitCode {
    match action {
        ModelAction::Import {
            path,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::ModelImportRequest {
                source_path: path.display().to_string(),
                move_from_staging: None,
            };
            let resp: srx_proto::ModelImportResponse = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::CMD_LLM_MODEL_IMPORT,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            if json {
                match serde_json::to_string_pretty(&resp) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "imported sha256={} bytes={} estimated_mib={}",
                    resp.sha256, resp.bytes, resp.estimated_mib
                );
            }
            ExitCode::SUCCESS
        }
    }
}

fn cmd_route(action: RouteAction) -> ExitCode {
    match action {
        RouteAction::Explain {
            intent,
            egress,
            state_dir,
            json,
        } => {
            let intent_val = match parse_intent(&intent) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            let egress_val = match parse_egress(&egress) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::RouteExplainRequest {
                intent: intent_val,
                egress_tier: egress_val,
            };
            let resp: srx_proto::RouteExplainResponse = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::CMD_LLM_ROUTE_EXPLAIN,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            if json {
                match serde_json::to_string_pretty(&resp) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!("decision={} reason={}", resp.decision, resp.reason);
            }
            ExitCode::SUCCESS
        }
    }
}

fn cmd_llm(action: LlmAction) -> ExitCode {
    match action {
        LlmAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: srx_proto::LlmStatusResponse = match client::rpc_call_empty_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::CMD_LLM_STATUS,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            if json {
                match serde_json::to_string_pretty(&resp) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "mode={} local_infer={} active_engine={} active_device={} kv_backend={} kv_quant={} kv_cache_bytes={} active_grants={}",
                    resp.mode,
                    resp.local_infer,
                    resp.active_engine.as_deref().unwrap_or("none"),
                    resp.active_device.as_deref().unwrap_or("none"),
                    resp.kv_backend.as_deref().unwrap_or("none"),
                    resp.kv_quant.as_deref().unwrap_or("none"),
                    resp.kv_cache_bytes.unwrap_or(0),
                    resp.active_grants
                );
            }
            ExitCode::SUCCESS
        }
        LlmAction::Rollback {
            to_interop,
            to_local_infer,
            state_dir,
            json,
        } => {
            if !to_interop && !to_local_infer {
                eprintln!("ERROR: pass --to-interop or --to-local-infer");
                return ExitCode::from(1);
            }
            let (target, human_msg) = if to_local_infer {
                (
                    srx_proto::LlmEngineMode::LocalInfer,
                    "switched to local_infer",
                )
            } else {
                (srx_proto::LlmEngineMode::Interop, "rolled back to interop")
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::RollbackRequest { target };
            let resp: serde_json::Value = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Admin,
                srx_proto::rpc_kind::CMD_LLM_ROLLBACK,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            let _ = print_or_json(&resp, json, human_msg);
            ExitCode::SUCCESS
        }
        LlmAction::ResetQuarantine {
            worker,
            account,
            local_breaker,
            state_dir,
            json,
        } => {
            if worker.is_none() && account.is_none() && !local_breaker {
                eprintln!("ERROR: specify --worker <uuid>, --account <uuid>, or --local-breaker");
                return ExitCode::from(1);
            }
            let worker_id = if local_breaker {
                Some(srx_proto::WORKER_ID_LLM_LOCAL_BYTES)
            } else {
                match worker {
                    Some(ref raw) => match uuid::Uuid::parse_str(raw) {
                        Ok(u) => Some(*u.as_bytes()),
                        Err(e) => {
                            eprintln!("ERROR: invalid --worker uuid '{raw}': {e}");
                            return ExitCode::from(1);
                        }
                    },
                    None => None,
                }
            };
            let account_id = match account {
                Some(ref raw) => match uuid::Uuid::parse_str(raw) {
                    Ok(u) => Some(*u.as_bytes()),
                    Err(e) => {
                        eprintln!("ERROR: invalid --account uuid '{raw}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => None,
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::ResetQuarantineRequest {
                worker_id,
                account_id,
            };
            let resp: serde_json::Value = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Admin,
                srx_proto::rpc_kind::CMD_LLM_RESET_QUARANTINE,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            let _ = print_or_json(&resp, json, "quarantine reset requested");
            ExitCode::SUCCESS
        }
        LlmAction::Fit {
            path,
            ctx,
            budget_mib,
            bandwidth_gbs,
            device,
            calibration_file,
            kv_quant,
            json,
        } => {
            let bin = srx_sys::resolve_helper_bin("srx-llm")
                .unwrap_or_else(|| PathBuf::from(srx_sys::platform_bin_name("srx-llm")));
            let mut cmd = std::process::Command::new(&bin);
            cmd.arg("fit").arg(&path).args(["--ctx", &ctx.to_string()]);
            if let Some(b) = budget_mib {
                cmd.args(["--budget-mib", &b.to_string()]);
            }
            if let Some(bw) = bandwidth_gbs {
                cmd.args(["--bandwidth-gbs", &bw.to_string()]);
            }
            if let Some(ref dev) = device {
                cmd.args(["--device", dev]);
            }
            if let Some(ref cal) = calibration_file {
                cmd.arg("--calibration-file").arg(cal);
            }
            if let Some(ref kvq) = kv_quant {
                cmd.args(["--kv-quant", kvq]);
            }
            if json {
                cmd.arg("--json");
            }
            match cmd.status() {
                Ok(status) => match status.code() {
                    Some(0) => ExitCode::SUCCESS,
                    Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
                    None => ExitCode::from(1),
                },
                Err(e) => {
                    eprintln!("ERROR: failed to launch '{}': {e}", bin.display());
                    ExitCode::from(1)
                }
            }
        }
        LlmAction::Recommend {
            use_case,
            ctx,
            budget_mib,
            bandwidth_gbs,
            idle,
            limit,
            kv_quant,
            json,
        } => {
            let bin = srx_sys::resolve_helper_bin("srx-llm")
                .unwrap_or_else(|| PathBuf::from(srx_sys::platform_bin_name("srx-llm")));
            let mut cmd = std::process::Command::new(&bin);
            cmd.arg("recommend")
                .args(["--use-case", &use_case])
                .args(["--limit", &limit.to_string()]);
            if let Some(c) = ctx {
                cmd.args(["--ctx", &c.to_string()]);
            }
            if let Some(b) = budget_mib {
                cmd.args(["--budget-mib", &b.to_string()]);
            }
            if let Some(bw) = bandwidth_gbs {
                cmd.args(["--bandwidth-gbs", &bw.to_string()]);
            }
            if idle {
                cmd.arg("--idle");
            }
            if let Some(ref kvq) = kv_quant {
                cmd.args(["--kv-quant", kvq]);
            }
            if json {
                cmd.arg("--json");
            }
            match cmd.status() {
                Ok(status) => match status.code() {
                    Some(0) => ExitCode::SUCCESS,
                    Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
                    None => ExitCode::from(1),
                },
                Err(e) => {
                    eprintln!("ERROR: failed to launch '{}': {e}", bin.display());
                    ExitCode::from(1)
                }
            }
        }
        LlmAction::KvQuant { mode, config, json } => {
            let Some(config_path) = config.or_else(user_config_path) else {
                eprintln!("ERROR: cannot resolve user config.toml path; pass --config");
                return ExitCode::from(1);
            };
            let (kv_quant, updated) = match run_llm_kv_quant(mode.as_deref(), &config_path) {
                Ok(res) => res,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            if json {
                let payload = serde_json::json!({
                    "kv_quant": kv_quant.as_str(),
                    "path": config_path.to_string_lossy(),
                    "updated": updated,
                });
                match serde_json::to_string(&payload) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "kv_quant={} path={} updated={}",
                    kv_quant.as_str(),
                    config_path.display(),
                    updated
                );
            }
            ExitCode::SUCCESS
        }
    }
}

fn parse_llm_kv_quant_arg(raw: &str) -> Result<srx_proto::LlmKvQuant, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "f16" | "fp16" => Ok(srx_proto::LlmKvQuant::F16),
        "q8_0" | "q8" => Ok(srx_proto::LlmKvQuant::Q8_0),
        "q4_0" | "q4" => Ok(srx_proto::LlmKvQuant::Q4_0),
        _ => Err(format!("invalid kv_quant '{raw}'; use f16, q8_0, or q4_0")),
    }
}

fn run_llm_kv_quant(
    mode: Option<&str>,
    config_path: &Path,
) -> Result<(srx_proto::LlmKvQuant, bool), String> {
    let raw = match std::fs::symlink_metadata(config_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "refusing symlink or non-regular config file: {}",
                config_path.display()
            ));
        }
        Ok(_) => read_capped_utf8(config_path, 256 * 1024)
            .ok_or_else(|| format!("failed to read {}", config_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "schema_version = 1\n".to_owned(),
        Err(e) => return Err(format!("stat {}: {e}", config_path.display())),
    };

    let Some(raw_mode) = mode else {
        let jcs = srx_kernel::toml_to_jcs(&raw).map_err(|e| e.to_string())?;
        let resolver = srx_kernel::DefaultConfigResolver;
        let cfg = resolver
            .resolve_llm(None, None, None, Some(&jcs), false)
            .map_err(|e| e.to_string())?;
        return Ok((cfg.kv_quant, false));
    };

    let parsed = parse_llm_kv_quant_arg(raw_mode)?;
    let updated_toml =
        srx_kernel::set_llm_kv_quant_in_toml(&raw, parsed).map_err(|e| e.to_string())?;
    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(format!(
                    "refusing symlink or non-directory config parent: {}",
                    parent.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)
                    .map_err(|err| format!("create dir {}: {err}", parent.display()))?;
            }
            Err(e) => return Err(format!("stat {}: {e}", parent.display())),
        }
    }
    static KV_QUANT_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = KV_QUANT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        config_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml"),
        std::process::id()
    );
    let tmp_path = config_path.with_file_name(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW).mode(0o600);
    }
    let mut tmp_file = opts
        .open(&tmp_path)
        .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;
    {
        use std::io::Write as _;
        if let Err(e) = tmp_file
            .write_all(updated_toml.as_bytes())
            .and_then(|()| tmp_file.sync_all())
        {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("write {}: {e}", tmp_path.display()));
        }
    }
    drop(tmp_file);
    std::fs::rename(&tmp_path, config_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("rename onto {}: {e}", config_path.display())
    })?;
    Ok((parsed, true))
}

fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    loop {
        if cur.join("Cargo.toml").is_file() && cur.join("crates/srx-xtask/Cargo.toml").is_file() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_bench(
    verify_16gb: bool,
    engine: &str,
    model: Option<PathBuf>,
    worker_bin: Option<PathBuf>,
    endpoint: Option<String>,
    duration_secs: u64,
    corpus: Option<PathBuf>,
    kv_quant: Option<String>,
    with_cargo_check: bool,
) -> ExitCode {
    if !verify_16gb {
        eprintln!("ERROR: pass --verify-16gb");
        return ExitCode::from(1);
    }
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: cannot resolve current directory: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(repo_root) = find_repo_root(&cwd) else {
        eprintln!(
            "ERROR: `srx bench --verify-16gb` must run inside the Sharbh repository (run `cargo xtask bench local-16gb` from the repo root)"
        );
        return ExitCode::from(1);
    };
    let mut cmd = std::process::Command::new("cargo");
    cmd.current_dir(&repo_root)
        .args(["xtask", "bench", "local-16gb"])
        .args(["--engine", engine])
        .args(["--duration-secs", &duration_secs.to_string()]);
    if let Some(m) = model {
        cmd.arg("--model").arg(m);
    }
    if let Some(w) = worker_bin {
        cmd.arg("--worker-bin").arg(w);
    }
    if let Some(ep) = endpoint {
        cmd.args(["--endpoint", &ep]);
    }
    if let Some(c) = corpus {
        cmd.arg("--corpus").arg(c);
    }
    if let Some(ref kvq) = kv_quant {
        cmd.args(["--kv-quant", kvq]);
    }
    if with_cargo_check {
        cmd.arg("--with-cargo-check");
    }
    match cmd.status() {
        Ok(status) => match status.code() {
            Some(0) => ExitCode::SUCCESS,
            Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
            None => ExitCode::from(1),
        },
        Err(e) => {
            eprintln!("ERROR: failed to launch `cargo xtask bench local-16gb`: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_xtask_passthrough(subcmd: &str, args: &[String]) -> ExitCode {
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: cannot resolve current directory: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(repo_root) = find_repo_root(&cwd) else {
        eprintln!(
            "ERROR: `srx {subcmd}` must run inside the Sharbh repository (run `cargo xtask {subcmd}` from the repo root)"
        );
        return ExitCode::from(1);
    };
    let mut cmd = std::process::Command::new("cargo");
    cmd.current_dir(&repo_root)
        .args(["xtask", subcmd])
        .args(args);
    match cmd.status() {
        Ok(status) => match status.code() {
            Some(0) => ExitCode::SUCCESS,
            Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
            None => ExitCode::from(1),
        },
        Err(e) => {
            eprintln!("ERROR: failed to launch `cargo xtask {subcmd}`: {e}");
            ExitCode::from(1)
        }
    }
}

pub(crate) fn default_state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("srx/daemon");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/state/srx/daemon");
    }
    std::env::temp_dir().join("srx-daemon")
}

pub(crate) fn print_or_json(
    val: &serde_json::Value,
    json: bool,
    human: &str,
) -> Result<(), String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
        );
    } else {
        println!("{human}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // T-INF-21: Structured exit code mapping and kebab-case egress parsing.
    #[test]
    fn cli_exit_codes() {
        assert_eq!(
            exit_code_for_error_code(Some("airgap_blocked")),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code_for_error_code(Some("policy_denied")),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code_for_error_code(Some("unauthorized_plane")),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code_for_error_code(Some("insufficient_memory")),
            ExitCode::from(3)
        );
        assert_eq!(
            exit_code_for_error_code(Some("prompt_too_large")),
            ExitCode::from(3)
        );
        assert_eq!(
            exit_code_for_error_code(Some("weight_digest_mismatch")),
            ExitCode::from(3)
        );
        assert_eq!(
            exit_code_for_error_code(Some("bad_request")),
            ExitCode::from(1)
        );
        assert_eq!(
            exit_code_for_error_code(Some("llm_unavailable")),
            ExitCode::from(1)
        );
        assert_eq!(exit_code_for_error_code(None), ExitCode::from(1));

        assert_eq!(
            parse_egress("airgap-local").ok(),
            Some(EgressTier::AirgapLocal)
        );
        assert_eq!(
            parse_egress("lan-vpn-mesh").ok(),
            Some(EgressTier::LanVpnMesh)
        );
        assert_eq!(
            parse_egress("internet-relay").ok(),
            Some(EgressTier::InternetRelay)
        );
        assert_eq!(
            parse_egress("AirgapLocal").ok(),
            Some(EgressTier::AirgapLocal)
        );
    }

    #[test]
    fn cli_and_commands_stay_small_on_stack() {
        let cli_size = std::mem::size_of::<Cli>();
        let cmd_size = std::mem::size_of::<Commands>();
        assert!(
            cli_size <= 512,
            "Cli grew too large for debug test stack: {cli_size} B (limit 512 B)"
        );
        assert!(
            cmd_size <= 512,
            "Commands grew too large for debug test stack: {cmd_size} B (limit 512 B)"
        );
        assert!(
            Cli::try_parse_from(["srx", "audit", "report", "--via-daemon", "--json"]).is_ok(),
            "audit report --via-daemon --json must parse on default thread stack"
        );
        assert!(
            Cli::try_parse_from(["srx", "verify", "drill", "--json"]).is_ok(),
            "verify drill --json must parse on default thread stack"
        );
        assert!(
            Cli::try_parse_from(["srx", "edit", "--wait", "--diff", "a.rs", "b.rs"]).is_ok(),
            "edit --wait --diff must parse on default thread stack"
        );
        assert!(
            Cli::try_parse_from([
                "srx",
                "import",
                "sublime",
                "user.sublime-keymap",
                "--write",
                "--json"
            ])
            .is_ok(),
            "import sublime must parse on default thread stack"
        );
    }

    #[test]
    fn demo_alias_parses_identically_to_verify_drill() {
        let bare = Cli::try_parse_from(["srx", "demo"]);
        assert!(
            matches!(
                bare,
                Ok(Cli {
                    command: Some(cmd),
                    ..
                }) if matches!(*cmd, Commands::Ops(OpsCommands::Demo(_)))
            ),
            "srx demo must parse to OpsCommands::Demo"
        );
        assert!(Cli::try_parse_from(["srx", "demo", "--json"]).is_ok());

        let demo_cli = Cli::try_parse_from([
            "srx",
            "demo",
            "--bin-dir",
            "/tmp/bins",
            "--out",
            "/tmp/proof.json",
            "--keep-evidence",
            "/tmp/ev",
            "--card",
            "/tmp/card.png",
            "--json",
        ])
        .unwrap_or_else(|e| panic!("parse srx demo failed: {e}"));
        let drill_cli = Cli::try_parse_from([
            "srx",
            "verify",
            "drill",
            "--bin-dir",
            "/tmp/bins",
            "--out",
            "/tmp/proof.json",
            "--keep-evidence",
            "/tmp/ev",
            "--card",
            "/tmp/card.png",
            "--json",
        ])
        .unwrap_or_else(|e| panic!("parse srx verify drill failed: {e}"));

        let demo_args = match demo_cli.command.as_deref() {
            Some(Commands::Ops(OpsCommands::Demo(args))) => args.as_ref(),
            other => panic!("expected OpsCommands::Demo, got {other:?}"),
        };
        let drill_args = match drill_cli.command.as_deref() {
            Some(Commands::Ops(OpsCommands::Verify { action })) => match action.as_ref() {
                workers::VerifyAction::Drill(args) => args.as_ref(),
                other => panic!("expected VerifyAction::Drill, got {other:?}"),
            },
            other => panic!("expected OpsCommands::Verify, got {other:?}"),
        };

        assert_eq!(demo_args.bin_dir, drill_args.bin_dir);
        assert_eq!(demo_args.out, drill_args.out);
        assert_eq!(demo_args.keep_evidence, drill_args.keep_evidence);
        assert_eq!(demo_args.card, drill_args.card);
        assert_eq!(demo_args.json, drill_args.json);
    }

    #[test]
    fn llm_kv_quant_subcommand_roundtrips_config_and_parses_bench_flag() {
        assert!(Cli::try_parse_from(["srx", "llm", "kv-quant", "q4_0", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from(["srx", "bench", "--verify-16gb", "--kv-quant", "q8_0"]).is_ok()
        );

        let dir = std::env::temp_dir().join(format!("srx-kvq-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_path = dir.join("config.toml");

        let (def, updated) = run_llm_kv_quant(None, &cfg_path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(def, srx_proto::LlmKvQuant::F16);
        assert!(!updated);

        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(
            &cfg_path,
            "# keep comment\nschema_version = 1\n[llm]\nengine = \"local_infer\"\n",
        );
        let (set_q4, updated_q4) =
            run_llm_kv_quant(Some("q4_0"), &cfg_path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(set_q4, srx_proto::LlmKvQuant::Q4_0);
        assert!(updated_q4);

        let (read_q4, updated_read) =
            run_llm_kv_quant(None, &cfg_path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_q4, srx_proto::LlmKvQuant::Q4_0);
        assert!(!updated_read);

        let saved = std::fs::read_to_string(&cfg_path).unwrap_or_default();
        assert!(saved.contains("# keep comment"));
        assert!(saved.contains("engine = \"local_infer\""));
        assert!(saved.contains("kv_quant = \"q4_0\""));

        assert!(run_llm_kv_quant(Some("bogus"), &cfg_path).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600);

            let outside = dir.join("outside.toml");
            let _ = std::fs::write(&outside, "untouched\n");
            let link_cfg = dir.join("link.toml");
            let _ = std::os::unix::fs::symlink(&outside, &link_cfg);
            assert!(run_llm_kv_quant(Some("q8_0"), &link_cfg).is_err());
            assert_eq!(
                std::fs::read_to_string(&outside).ok().as_deref(),
                Some("untouched\n")
            );

            let link_dir = dir.join("link_dir");
            let _ = std::os::unix::fs::symlink(&dir, &link_dir);
            assert!(run_llm_kv_quant(Some("q8_0"), &link_dir.join("new.toml")).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn llm_rollback_and_reset_quarantine_parse_symmetric_and_local_breaker_flags() {
        assert!(Cli::try_parse_from(["srx", "llm", "rollback", "--to-interop"]).is_ok());
        assert!(
            Cli::try_parse_from(["srx", "llm", "rollback", "--to-local-infer", "--json"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["srx", "llm", "rollback", "--to-interop", "--to-local-infer"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "srx",
                "llm",
                "reset-quarantine",
                "--local-breaker",
                "--json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "srx",
                "llm",
                "reset-quarantine",
                "--local-breaker",
                "--account",
                "00000000-0000-0000-0000-000000000001",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "srx",
                "llm",
                "reset-quarantine",
                "--local-breaker",
                "--worker",
                "00000000-0000-0000-0000-000000000001",
            ])
            .is_err()
        );
    }
}
