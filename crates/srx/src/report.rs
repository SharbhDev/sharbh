//! Structured `srx report <prepare|validate|file>` CLI wired to `ReportEngine` and `AuditStore`.

use crate::{parse_egress, print_or_json};
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use sha2::{Digest, Sha256};
use srx_kernel::{
    AuditLedger, BreakerConfig, ConfigResolver, DefaultConfigResolver, OutboxRelay, OutboxSeq,
    PathRedactionContext, ReportEngine, parse_sha256_hex as kernel_parse_sha256_hex,
    sha256_lower_hex,
};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    EgressTier, ProtoVersion, REPORT_BODY_MAX_CHARS, ReportDraft, ReportKind, ReportSymptomKind,
    Sha256Digest, SurfaceKind,
};
use srx_sandbox::run_doctor_probes;
use srx_store::{AuditStore, KernelStore, SqliteOutboxRelay};
use srx_sys::{ConfinedDir, NativeFs, OsClock, OsFs, SystemClock, write_atomic_batch_under};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_DRAFT_JSON_BYTES: u64 = 131_072;
const MAX_ACTOR_CHARS: usize = 64;
const MAX_CRATE_SCOPE_CHARS: usize = 128;
const MAX_LABEL_CHARS: usize = 64;
const MAX_REPORT_LABELS: usize = 32;
const DEFAULT_CLI_ACTOR: &str = "srx:cli";

fn is_unsafe_report_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_report_dir_path(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("directory path cannot be empty".to_owned());
    }
    for comp in dir.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(format!(
                "directory path must not contain parent traversal ('..'): {}",
                dir.display()
            ));
        }
        if let Some(seg) = comp.as_os_str().to_str()
            && seg.chars().any(is_unsafe_report_char)
        {
            return Err(format!(
                "directory path contains disallowed control or invisible characters: {}",
                dir.display()
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReportAction {
    /// Scrub secrets, redact local paths, and preview a report draft.
    Prepare(PrepareArgs),
    /// Check report bounds, surface policy, and secret residue without redaction.
    Validate(ValidateArgs),
    /// Confirm digest, export offline bundle, and record metadata-only audit entry.
    File(FileArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReportKindArg {
    Bug,
    Feature,
}

impl From<ReportKindArg> for ReportKind {
    fn from(value: ReportKindArg) -> Self {
        match value {
            ReportKindArg::Bug => Self::Bug,
            ReportKindArg::Feature => Self::Feature,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReportSymptomArg {
    Crash,
    WrongResult,
    Regression,
    DocOrSpecDefect,
    SecurityPolicy,
}

impl From<ReportSymptomArg> for ReportSymptomKind {
    fn from(value: ReportSymptomArg) -> Self {
        match value {
            ReportSymptomArg::Crash => Self::Crash,
            ReportSymptomArg::WrongResult => Self::WrongResult,
            ReportSymptomArg::Regression => Self::Regression,
            ReportSymptomArg::DocOrSpecDefect => Self::DocOrSpecDefect,
            ReportSymptomArg::SecurityPolicy => Self::SecurityPolicy,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReportSurfaceArg {
    #[default]
    Cli,
    Tui,
    Gui,
    Web,
    Mobile,
    Tablet,
    TvKiosk,
}

impl From<ReportSurfaceArg> for SurfaceKind {
    fn from(value: ReportSurfaceArg) -> Self {
        match value {
            ReportSurfaceArg::Cli => Self::Cli,
            ReportSurfaceArg::Tui => Self::Tui,
            ReportSurfaceArg::Gui => Self::DesktopGui,
            ReportSurfaceArg::Web => Self::Web,
            ReportSurfaceArg::Mobile => Self::Mobile,
            ReportSurfaceArg::Tablet => Self::Tablet,
            ReportSurfaceArg::TvKiosk => Self::TvKiosk,
        }
    }
}

#[derive(Debug, Clone, Default, Args)]
pub(crate) struct ReportDraftArgs {
    /// Single-line report title (maximum 200 characters).
    #[arg(long)]
    title: Option<String>,
    /// Inline report body text.
    #[arg(long, conflicts_with = "body_file")]
    body: Option<String>,
    /// Read report body from a regular non-symlink file.
    #[arg(long, conflicts_with = "body")]
    body_file: Option<PathBuf>,
    /// Set report kind to bug.
    #[arg(long, conflicts_with_all = ["feature", "kind"])]
    bug: bool,
    /// Set report kind to feature.
    #[arg(long, conflicts_with_all = ["bug", "kind"])]
    feature: bool,
    /// Explicit report kind (bug or feature).
    #[arg(long, value_enum, conflicts_with_all = ["bug", "feature"])]
    kind: Option<ReportKindArg>,
    /// Bug symptom category.
    #[arg(long, value_enum)]
    symptom: Option<ReportSymptomArg>,
    /// Optional owning crate name.
    #[arg(long)]
    crate_scope: Option<String>,
    /// Repeatable label attached to the report.
    #[arg(long = "label")]
    labels: Vec<String>,
    /// Origin surface for policy checks.
    #[arg(long, value_enum, default_value_t = ReportSurfaceArg::Cli)]
    surface: ReportSurfaceArg,
    /// Repository root prefix redacted as <REPO>.
    #[arg(long)]
    repo: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct PrepareArgs {
    #[command(flatten)]
    draft: ReportDraftArgs,
    /// Append bounded doctor and default-config metadata.
    #[arg(long)]
    attach_diagnostics: bool,
    /// Write sanitized ReportDraft JSON atomically to this file.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Print structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ValidateArgs {
    /// Load ReportDraft JSON from a regular non-symlink file.
    #[arg(long)]
    draft: Option<PathBuf>,
    #[command(flatten)]
    inline: ReportDraftArgs,
    /// Print structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct FileArgs {
    /// Load ReportDraft JSON from a regular non-symlink file.
    #[arg(long)]
    draft: Option<PathBuf>,
    #[command(flatten)]
    inline: ReportDraftArgs,
    /// Confirmed 64-character ASCII hex SHA-256 digest of the redacted report body.
    #[arg(long)]
    confirm_sha256: Option<String>,
    /// Export directory for deterministic offline bundle files.
    #[arg(long)]
    offline_out: Option<PathBuf>,
    /// Active egress tier (AirgapLocal, LanVpnMesh, InternetRelay).
    #[arg(long, default_value = "AirgapLocal")]
    egress: String,
    /// Daemon state directory holding srx-kernel.db and srx-audit.db.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Operator actor name recorded in the audit ledger.
    #[arg(long)]
    actor: Option<String>,
    /// Explicit UUID for idempotent audit outbox retries.
    #[arg(long)]
    event_id: Option<String>,
    /// Validate and preview output with zero file or SQLite writes.
    #[arg(long)]
    dry_run: bool,
    /// Print structured JSON output.
    #[arg(long)]
    json: bool,
}

pub(crate) fn cmd_report(action: ReportAction) -> Result<(), String> {
    match action {
        ReportAction::Prepare(args) => cmd_prepare(args),
        ReportAction::Validate(args) => cmd_validate(args),
        ReportAction::File(args) => cmd_file(args),
    }
}

fn cmd_prepare(args: PrepareArgs) -> Result<(), String> {
    let ctx = resolve_redaction_context(args.draft.repo.as_deref());
    let matcher = LinearSecretMatcher::new();
    let raw = build_draft_from_args(&args.draft, true, args.attach_diagnostics)?;
    let (scrubbed, secret_hits) = scrub_draft_secrets(&raw, &matcher);
    let (sanitized, validated) =
        ReportEngine::validate_and_redact(&scrubbed, &ctx, &matcher).map_err(|e| e.to_string())?;
    let body_sha256 = sha256_lower_hex(&validated.body_sha256);
    let markdown_preview = format!("# {}\n\n{}", sanitized.title, sanitized.rendered_body);

    let out_path = if let Some(path) = &args.out {
        let bytes = serde_json::to_vec_pretty(&sanitized).map_err(|e| e.to_string())?;
        write_confined_file(path, &bytes)?;
        Some(path.display().to_string())
    } else {
        None
    };

    let out = serde_json::json!({
        "kind": kind_label(sanitized.kind),
        "surface": format!("{:?}", sanitized.surface),
        "title": sanitized.title,
        "body": sanitized.rendered_body,
        "markdown_preview": markdown_preview,
        "body_sha256": body_sha256,
        "path_redaction_count": validated.redaction_count,
        "secret_redaction_count": secret_hits,
        "warnings": validated.warnings,
        "egress_tier": "AirgapLocal",
        "draft": sanitized,
        "out_path": out_path,
    });

    let mut human = format!(
        "Report draft ready (body_sha256={body_sha256}, path_redactions={}, secret_redactions={})",
        validated.redaction_count, secret_hits
    );
    if let Some(p) = &out_path {
        human.push_str(&format!("\nSaved draft: {p}"));
    }
    for warn in &validated.warnings {
        human.push_str(&format!("\nWARN: {warn}"));
    }
    print_or_json(&out, args.json, &human)
}

fn cmd_validate(args: ValidateArgs) -> Result<(), String> {
    let ctx = resolve_redaction_context(args.inline.repo.as_deref());
    let matcher = LinearSecretMatcher::new();
    let draft = load_or_build_draft(args.draft.as_deref(), &args.inline, true)?;
    let (sanitized, validated) =
        ReportEngine::validate_and_redact(&draft, &ctx, &matcher).map_err(|e| e.to_string())?;
    let body_sha256 = sha256_lower_hex(&validated.body_sha256);

    let out = serde_json::json!({
        "scrub_status": "Clean",
        "kind": kind_label(sanitized.kind),
        "surface": format!("{:?}", sanitized.surface),
        "body_sha256": body_sha256,
        "redaction_count": validated.redaction_count,
        "warnings": validated.warnings,
    });

    let mut human = format!(
        "OK: report valid (body_sha256={body_sha256}, redactions={})",
        validated.redaction_count
    );
    for warn in &validated.warnings {
        human.push_str(&format!("\nWARN: {warn}"));
    }
    print_or_json(&out, args.json, &human)
}

fn cmd_file(args: FileArgs) -> Result<(), String> {
    let ctx = resolve_redaction_context(args.inline.repo.as_deref());
    let matcher = LinearSecretMatcher::new();
    let draft = load_or_build_draft(args.draft.as_deref(), &args.inline, true)?;
    let egress = parse_egress(&args.egress)?;
    let egress_label = format!("{egress:?}");

    if args.dry_run && args.confirm_sha256.is_none() {
        let (_, validated) =
            ReportEngine::validate_and_redact(&draft, &ctx, &matcher).map_err(|e| e.to_string())?;
        let body_sha256 = sha256_lower_hex(&validated.body_sha256);
        let out = serde_json::json!({
            "dry_run": true,
            "egress_tier": egress_label,
            "body_sha256": body_sha256,
            "warnings": validated.warnings,
            "requires_confirm_sha256": true,
        });
        let mut human = format!(
            "Dry run valid (body_sha256={body_sha256}, egress_tier={egress_label}, confirm required)"
        );
        for warn in &validated.warnings {
            human.push_str(&format!("\nWARN: {warn}"));
        }
        return print_or_json(&out, args.json, &human);
    }

    let raw_confirm = args.confirm_sha256.as_deref().ok_or_else(|| {
        "Missing --confirm-sha256. Run prepare or validate, then pass the printed body_sha256."
            .to_owned()
    })?;
    let confirmed_sha = parse_sha256_hex(raw_confirm)?;

    if egress != EgressTier::AirgapLocal && args.offline_out.is_none() {
        ReportEngine::authorize_online(&draft, &confirmed_sha, egress, &ctx, &matcher)
            .map_err(|e| e.to_string())?;
    }
    let (sanitized, validated) =
        ReportEngine::validate_and_redact(&draft, &ctx, &matcher).map_err(|e| e.to_string())?;
    let bundle = ReportEngine::build_offline_bundle(&draft, &confirmed_sha, &ctx, &matcher)
        .map_err(|e| e.to_string())?;
    let body_sha256 = sha256_lower_hex(&validated.body_sha256);
    let [f0, f1] = bundle.files();
    let files = [f0.0.clone(), f1.0.clone()];

    if args.dry_run {
        let out = serde_json::json!({
            "dry_run": true,
            "mode": "offline_bundle",
            "egress_tier": egress_label,
            "body_sha256": body_sha256,
            "filename_stem": bundle.filename_stem,
            "files": files,
            "warnings": validated.warnings,
        });
        let mut human = format!(
            "Dry run bundle ready ({}, {}, body_sha256={body_sha256})",
            files[0], files[1]
        );
        for warn in &validated.warnings {
            human.push_str(&format!("\nWARN: {warn}"));
        }
        return print_or_json(&out, args.json, &human);
    }

    // Validate event_id, build audit entry, and open/validate DB stores before writing bundle files.
    let event_id = match args.event_id.as_deref() {
        Some(raw) => Uuid::parse_str(raw).map_err(|e| {
            format!("Invalid --event-id UUID: {e}. Pass a valid UUID or omit --event-id.")
        })?,
        None => deterministic_event_id(
            "offline",
            sanitized.kind,
            sanitized.surface,
            &validated.body_sha256,
            bundle.receipt.offline_bundle_path.as_deref().unwrap_or(""),
        ),
    };
    let actor = resolve_actor(args.actor.as_deref());
    let now_ns = SystemClock.now_ns();
    let entry = ReportEngine::build_audit_entry(
        OutboxSeq(0),
        event_id,
        &actor,
        &sanitized,
        &validated,
        &bundle.receipt,
        now_ns,
    )
    .map_err(|e| e.to_string())?;

    let state_dir = resolve_report_state_dir(args.state_dir)?;
    ensure_non_symlink_dir(&state_dir, true)?;
    ensure_non_symlink_db_files(&state_dir)?;
    let kernel = KernelStore::open(&state_dir.join("srx-kernel.db")).map_err(|e| e.to_string())?;
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())
        .map_err(|e| e.to_string())?;
    tighten_db_permissions(&state_dir)?;

    let export_dir = args
        .offline_out
        .unwrap_or_else(|| state_dir.join("reports"));
    ensure_non_symlink_dir(&export_dir, false)?;
    let confined_export = ConfinedDir::open(&export_dir).map_err(|e| e.to_string())?;
    write_atomic_batch_under(
        &NativeFs,
        &confined_export,
        &[(f0.0.as_str(), f0.1), (f1.0.as_str(), f1.1)],
    )
    .map_err(|e| e.to_string())?;

    let outbox_seq = kernel
        .enqueue_audit_outbox(&entry)
        .map_err(|e| e.to_string())?;
    let relay = SqliteOutboxRelay::new(&kernel, &audit);
    let drained = relay.drain_batch(64, now_ns).map_err(|e| e.to_string())?;
    let pending = relay.pending_count().map_err(|e| e.to_string())?;
    let (audit_head_seq, _) = audit.head_hash().map_err(|e| e.to_string())?;

    let out = serde_json::json!({
        "mode": "offline_bundle",
        "egress_tier": egress_label,
        "body_sha256": body_sha256,
        "filename_stem": bundle.filename_stem,
        "bundle_dir": export_dir.display().to_string(),
        "files": files,
        "warnings": validated.warnings,
        "outbox_seq": outbox_seq.0,
        "audit_event_id": event_id.to_string(),
        "audit_drained": drained,
        "audit_pending": pending,
        "audit_head_seq": audit_head_seq,
    });

    let mut human = format!(
        "Report filed (bundle={}, outbox_seq={}, audit_drained={drained}, audit_pending={pending}, audit_head_seq={audit_head_seq})",
        export_dir.join(&files[0]).display(),
        outbox_seq.0
    );
    for warn in &validated.warnings {
        human.push_str(&format!("\nWARN: {warn}"));
    }
    print_or_json(&out, args.json, &human)
}

fn kind_label(kind: ReportKind) -> &'static str {
    match kind {
        ReportKind::Bug => "bug",
        ReportKind::Feature => "feature",
    }
}

fn resolve_redaction_context(repo: Option<&Path>) -> PathRedactionContext {
    let repo_root = repo
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .map(|p| p.to_string_lossy().trim_end_matches(['/', '\\']).to_owned())
        .filter(|s| s.len() > 1);
    let home_dir = std::env::var("HOME")
        .ok()
        .or_else(|| {
            if cfg!(windows) {
                std::env::var("USERPROFILE").ok()
            } else {
                None
            }
        })
        .map(|s| s.trim_end_matches(['/', '\\']).to_owned())
        .filter(|s| s.len() > 1);
    PathRedactionContext {
        repo_root,
        home_dir,
    }
}

fn resolve_report_state_dir(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err(
                "state directory cannot be empty. Pass a valid --state-dir path.".to_owned(),
            );
        }
        validate_report_dir_path(&dir)?;
        return Ok(dir);
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(xdg).join("srx/daemon");
        validate_report_dir_path(&dir)?;
        return Ok(dir);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(home).join(".local/state/srx/daemon");
        validate_report_dir_path(&dir)?;
        return Ok(dir);
    }
    Err(
        "state directory is not configured. Set XDG_STATE_HOME, set HOME, or pass --state-dir <path>."
            .to_owned(),
    )
}

fn deterministic_event_id(
    mode_tag: &str,
    kind: ReportKind,
    surface: SurfaceKind,
    body_sha256: &Sha256Digest,
    bundle_filename: &str,
) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"sharbh.report.audit.v1\0");
    hasher.update(mode_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update([kind as u8, surface as u8]);
    hasher.update(body_sha256.0);
    hasher.update(b"\0");
    hasher.update(bundle_filename.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn load_or_build_draft(
    draft_path: Option<&Path>,
    inline: &ReportDraftArgs,
    default_bug_symptom: bool,
) -> Result<ReportDraft, String> {
    let draft = if let Some(path) = draft_path {
        load_draft_json(path)?
    } else {
        build_draft_from_args(inline, default_bug_symptom, false)?
    };
    validate_draft_metadata_bounds(&draft)?;
    Ok(draft)
}

fn validate_draft_metadata_bounds(draft: &ReportDraft) -> Result<(), String> {
    if let Some(scope) = draft.crate_scope.as_deref()
        && (scope.trim().is_empty()
            || scope.chars().any(is_unsafe_report_char)
            || scope.chars().count() > MAX_CRATE_SCOPE_CHARS)
    {
        return Err(format!(
            "crate-scope must be a single non-empty line up to {MAX_CRATE_SCOPE_CHARS} characters"
        ));
    }
    if draft.labels.len() > MAX_REPORT_LABELS {
        return Err(format!(
            "report may include at most {MAX_REPORT_LABELS} labels"
        ));
    }
    for label in &draft.labels {
        if label.trim().is_empty()
            || label.chars().any(is_unsafe_report_char)
            || label.chars().count() > MAX_LABEL_CHARS
        {
            return Err(format!(
                "label must be a single non-empty line up to {MAX_LABEL_CHARS} characters"
            ));
        }
    }
    Ok(())
}

fn load_draft_json(path: &Path) -> Result<ReportDraft, String> {
    let bytes = read_confined_file(path, MAX_DRAFT_JSON_BYTES)?;
    serde_json::from_slice::<ReportDraft>(&bytes)
        .map_err(|e| format!("invalid report draft JSON: {e}"))
}

fn build_draft_from_args(
    args: &ReportDraftArgs,
    default_bug_symptom: bool,
    attach_diagnostics: bool,
) -> Result<ReportDraft, String> {
    let title = args
        .title
        .clone()
        .ok_or_else(|| "missing --title (or pass --draft <path>)".to_owned())?;
    let mut rendered_body = if let Some(body_file) = &args.body_file {
        let bytes = read_confined_file(body_file, REPORT_BODY_MAX_CHARS as u64 * 4)?;
        String::from_utf8(bytes).map_err(|e| format!("body file must be valid UTF-8: {e}"))?
    } else {
        args.body.clone().unwrap_or_default()
    };

    if attach_diagnostics {
        let diag = format_diagnostics_section();
        if !rendered_body.is_empty() && !rendered_body.ends_with('\n') {
            rendered_body.push('\n');
        }
        if !rendered_body.is_empty() {
            rendered_body.push('\n');
        }
        rendered_body.push_str(&diag);
    }

    let kind = if args.bug {
        ReportKind::Bug
    } else if args.feature {
        ReportKind::Feature
    } else if let Some(k) = args.kind {
        ReportKind::from(k)
    } else {
        ReportKind::Bug
    };

    let symptom_kind = match args.symptom {
        Some(s) => Some(ReportSymptomKind::from(s)),
        None if kind == ReportKind::Bug && default_bug_symptom => {
            Some(ReportSymptomKind::WrongResult)
        }
        None => None,
    };

    let draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind,
        surface: SurfaceKind::from(args.surface),
        symptom_kind,
        title,
        rendered_body,
        crate_scope: args.crate_scope.clone(),
        labels: args.labels.clone(),
    };
    validate_draft_metadata_bounds(&draft)?;
    Ok(draft)
}

fn format_diagnostics_section() -> String {
    let doctor = run_doctor_probes();
    let cfg_line = match DefaultConfigResolver.resolve(None, None, None, None, false) {
        Ok(axes) => format!(
            "autonomy={:?}, sandbox={:?}, egress={:?}",
            axes.autonomy, axes.sandbox, axes.egress
        ),
        Err(e) => format!("unavailable ({e})"),
    };
    format!(
        "## Diagnostics\n\n- os: {}-{}\n- backend: {}\n- recommended_tier: {:?}\n- egress_enforcement: {:?}\n- cedar_schema_valid: {}\n- defaults: {}\n",
        doctor.os,
        doctor.arch,
        doctor.backend_id,
        doctor.recommended_tier,
        doctor.egress_enforcement,
        doctor.cedar_schema_valid,
        cfg_line
    )
}

fn scrub_draft_secrets(draft: &ReportDraft, matcher: &dyn SecretMatcher) -> (ReportDraft, u32) {
    let mut total: u32 = 0;
    let (title, n1) = matcher.redact(&draft.title);
    total = total.saturating_add(n1);
    let (rendered_body, n2) = matcher.redact(&draft.rendered_body);
    total = total.saturating_add(n2);
    let crate_scope = draft.crate_scope.as_deref().map(|scope| {
        let (clean, n) = matcher.redact(scope);
        total = total.saturating_add(n);
        clean
    });
    let labels = draft
        .labels
        .iter()
        .map(|label| {
            let (clean, n) = matcher.redact(label);
            total = total.saturating_add(n);
            clean
        })
        .collect();

    (
        ReportDraft {
            schema_version: draft.schema_version,
            kind: draft.kind,
            surface: draft.surface,
            symptom_kind: draft.symptom_kind,
            title,
            rendered_body,
            crate_scope,
            labels,
        },
        total,
    )
}

fn split_parent_and_name(path: &Path) -> Result<(&Path, &str), String> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid file name in path: {}", path.display()))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, name))
}

fn ensure_non_symlink_dir(dir: &Path, private_mode: bool) -> Result<(), String> {
    validate_report_dir_path(dir)?;
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Path must be a directory, not a symlink or file: {}",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            if private_mode {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .map_err(|err| format!("Cannot create directory {}: {err}", dir.display()))?;
            let meta = std::fs::symlink_metadata(dir).map_err(|err| {
                format!(
                    "Cannot read metadata for directory {}: {err}",
                    dir.display()
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Path must be a directory, not a symlink or file: {}",
                    dir.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!(
                "Cannot read metadata for directory {}: {e}",
                dir.display()
            ));
        }
    }
    #[cfg(unix)]
    if private_mode {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot set directory permissions {}: {e}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    Ok(())
}

fn ensure_non_symlink_db_files(state_dir: &Path) -> Result<(), String> {
    for name in [
        "srx-kernel.db",
        "srx-kernel.db-wal",
        "srx-kernel.db-shm",
        "srx-kernel.db-journal",
        "srx-audit.db",
        "srx-audit.db-wal",
        "srx-audit.db-shm",
        "srx-audit.db-journal",
    ] {
        let candidate = state_dir.join(name);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(format!(
                        "Database file must be a regular non-symlink file: {}",
                        candidate.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Cannot read metadata for database file {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn tighten_db_permissions(state_dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    for name in [
        "srx-kernel.db",
        "srx-kernel.db-wal",
        "srx-kernel.db-shm",
        "srx-kernel.db-journal",
        "srx-audit.db",
        "srx-audit.db-wal",
        "srx-audit.db-shm",
        "srx-audit.db-journal",
    ] {
        let candidate = state_dir.join(name);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        format!(
                            "Cannot set database permissions {}: {e}",
                            candidate.display()
                        )
                    })?;
            }
            Ok(_) => {
                return Err(format!(
                    "Database file must be a regular non-symlink file: {}",
                    candidate.display()
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Cannot read metadata for database file {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_db_permissions(_state_dir: &Path) -> Result<(), String> {
    Ok(())
}

fn read_confined_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let (parent, name) = split_parent_and_name(path)?;
    let root = ConfinedDir::open(parent).map_err(|e| e.to_string())?;
    let bytes = NativeFs
        .read_capped_under(&root, name, max_bytes.saturating_add(1))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "file {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(bytes)
}

fn write_confined_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let (parent, name) = split_parent_and_name(path)?;
    ensure_non_symlink_dir(parent, false)?;
    let root = ConfinedDir::open(parent).map_err(|e| e.to_string())?;
    NativeFs
        .write_atomic_under(&root, name, bytes)
        .map_err(|e| e.to_string())
}

fn parse_sha256_hex(raw: &str) -> Result<Sha256Digest, String> {
    kernel_parse_sha256_hex(raw.trim()).ok_or_else(|| {
        "Invalid --confirm-sha256 value. Pass the 64-character ASCII hex body_sha256 from prepare or validate."
            .to_owned()
    })
}

fn resolve_actor(explicit: Option<&str>) -> String {
    let Some(candidate) = explicit.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_CLI_ACTOR.to_owned();
    };
    let (clean, _) = LinearSecretMatcher::new().redact(candidate);
    let sanitized: String = clean
        .chars()
        .filter(|c| c.is_ascii_graphic() && *c != '/' && *c != '\\')
        .take(MAX_ACTOR_CHARS)
        .collect();
    if sanitized.is_empty() {
        DEFAULT_CLI_ACTOR.to_owned()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sha256_hex_validates_length_and_digits() {
        let lower = "0123456789abcdef".repeat(4);
        let parsed = parse_sha256_hex(&lower).unwrap_or_else(|e| panic!("valid lower: {e}"));
        assert_eq!(sha256_lower_hex(&parsed), lower);

        let upper = "0123456789ABCDEF".repeat(4);
        let parsed_upper = parse_sha256_hex(&upper).unwrap_or_else(|e| panic!("valid upper: {e}"));
        assert_eq!(parsed_upper, parsed);

        assert!(parse_sha256_hex("deadbeef").is_err());
        assert!(parse_sha256_hex(&format!("z{}", &lower[1..])).is_err());
    }

    #[test]
    fn resolve_actor_scrubs_secrets_and_caps_length() {
        let actor = resolve_actor(Some("ghp_1234567890abcdefghij1234567890123456"));
        assert!(!actor.contains("ghp_1234567890"));
        assert!(actor.len() <= MAX_ACTOR_CHARS);

        let long = "a".repeat(200);
        assert_eq!(resolve_actor(Some(&long)).chars().count(), MAX_ACTOR_CHARS);
    }

    #[test]
    fn build_draft_preserves_feature_symptom_conflict() {
        let bug_args = ReportDraftArgs {
            title: Some("Broken build".to_owned()),
            body: Some("Steps to reproduce".to_owned()),
            bug: true,
            ..Default::default()
        };
        let bug = build_draft_from_args(&bug_args, true, false)
            .unwrap_or_else(|e| panic!("bug draft: {e}"));
        assert_eq!(bug.kind, ReportKind::Bug);
        assert_eq!(bug.symptom_kind, Some(ReportSymptomKind::WrongResult));
        assert!(bug.validate_bounds().is_ok());

        let invalid_feature_args = ReportDraftArgs {
            title: Some("Add flag".to_owned()),
            body: Some("Please add flag".to_owned()),
            feature: true,
            symptom: Some(ReportSymptomArg::Crash),
            ..Default::default()
        };
        let invalid = build_draft_from_args(&invalid_feature_args, true, false)
            .unwrap_or_else(|e| panic!("feature draft: {e}"));
        assert_eq!(invalid.kind, ReportKind::Feature);
        assert_eq!(invalid.symptom_kind, Some(ReportSymptomKind::Crash));
        assert!(invalid.validate_bounds().is_err());
    }

    #[test]
    fn read_confined_file_rejects_oversize_and_symlink() {
        let base = std::env::temp_dir().join(format!(
            "srx-report-unit-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let big = base.join("big.txt");
        std::fs::write(&big, vec![b'x'; 128]).unwrap_or_else(|e| panic!("write: {e}"));
        assert!(read_confined_file(&big, 64).is_err());
        assert_eq!(
            read_confined_file(&big, 128)
                .unwrap_or_else(|e| panic!("read exact: {e}"))
                .len(),
            128
        );

        #[cfg(unix)]
        {
            let link = base.join("link.txt");
            std::os::unix::fs::symlink(&big, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_confined_file(&link, 256).is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn deterministic_event_id_is_stable_and_v8() {
        let d1 = Sha256Digest([0xaa; 32]);
        let d2 = Sha256Digest([0xbb; 32]);
        let id_a = deterministic_event_id(
            "offline",
            ReportKind::Bug,
            SurfaceKind::Cli,
            &d1,
            "report-a.md",
        );
        let id_b = deterministic_event_id(
            "offline",
            ReportKind::Bug,
            SurfaceKind::Cli,
            &d1,
            "report-a.md",
        );
        assert_eq!(id_a, id_b);
        assert_eq!(id_a.get_version_num(), 8);
        assert_eq!(id_a.get_variant(), uuid::Variant::RFC4122);
        assert_ne!(
            id_a,
            deterministic_event_id(
                "offline",
                ReportKind::Feature,
                SurfaceKind::Cli,
                &d1,
                "report-a.md"
            )
        );
        assert_ne!(
            id_a,
            deterministic_event_id(
                "offline",
                ReportKind::Bug,
                SurfaceKind::Tui,
                &d1,
                "report-a.md"
            )
        );
        assert_ne!(
            id_a,
            deterministic_event_id(
                "offline",
                ReportKind::Bug,
                SurfaceKind::Cli,
                &d2,
                "report-a.md"
            )
        );
        assert_ne!(
            id_a,
            deterministic_event_id(
                "offline",
                ReportKind::Bug,
                SurfaceKind::Cli,
                &d1,
                "report-b.md"
            )
        );
    }

    #[test]
    fn resolve_actor_defaults_to_static_cli_actor() {
        assert_eq!(resolve_actor(None), DEFAULT_CLI_ACTOR);
        assert_eq!(resolve_actor(Some("   ")), DEFAULT_CLI_ACTOR);
        assert_eq!(resolve_actor(Some("a/b\\c")), "abc");
    }

    #[test]
    fn validate_draft_metadata_bounds_rejects_invisibles_and_excess_labels() {
        let base = ReportDraft {
            schema_version: ProtoVersion::CURRENT,
            kind: ReportKind::Bug,
            surface: SurfaceKind::Cli,
            symptom_kind: None,
            title: "Crash in parser".to_owned(),
            rendered_body: "details".to_owned(),
            crate_scope: Some("srx".to_owned()),
            labels: vec!["bug".to_owned()],
        };
        assert!(validate_draft_metadata_bounds(&base).is_ok());

        let mut bad_scope = base.clone();
        bad_scope.crate_scope = Some("srx\u{E0061}".to_owned());
        assert!(validate_draft_metadata_bounds(&bad_scope).is_err());

        let mut bad_label = base.clone();
        bad_label.labels = vec!["bug\x1b[31m".to_owned()];
        assert!(validate_draft_metadata_bounds(&bad_label).is_err());

        let mut too_many = base;
        too_many.labels = (0..=MAX_REPORT_LABELS)
            .map(|i| format!("lbl-{i}"))
            .collect();
        assert!(validate_draft_metadata_bounds(&too_many).is_err());
    }

    #[test]
    fn report_dir_path_validation_blocks_parent_traversal_and_unicode_tags() {
        assert!(resolve_report_state_dir(Some(PathBuf::from("/tmp/a/../b"))).is_err());
        assert!(resolve_report_state_dir(Some(PathBuf::from("/tmp/bad\u{E0061}"))).is_err());
        assert!(ensure_non_symlink_dir(Path::new("rel/../escape"), false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn tighten_db_permissions_fails_closed_on_symlink_sidecar() {
        let dir =
            std::env::temp_dir().join(format!("srx-report-sidecar-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let target = dir.join("decoy.txt");
        assert!(std::fs::write(&target, b"decoy").is_ok());
        let sidecar = dir.join("srx-audit.db-wal");
        assert!(std::os::unix::fs::symlink(&target, &sidecar).is_ok());

        assert!(tighten_db_permissions(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
