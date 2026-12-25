//! Typed schema, loader, and static graph/security/ratchet validator for `journeys/`.

use super::yaml::{Value, parse_json, parse_yaml_file, read_regular_utf8_capped};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const RATCHET_GIT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RATCHET_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_RATCHET_STDERR_BYTES: usize = 64 * 1024;
const RATCHET_POLL_INTERVAL: Duration = Duration::from_millis(10);

pub const SURFACES: [&str; 6] = ["desktop", "tui", "web", "mobile", "cli", "tv"];
const MAX_YAML_DIR_ENTRIES: usize = 512;
pub const EXPECTED_JOURNEY_IDS: [&str; 17] = [
    "J01", "J02", "J03", "J04", "J05", "J06", "J07", "J08", "J09", "J10", "J11", "J12", "J13",
    "J14", "J15", "J16", "J17",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Projection {
    Interactive,
    Observer,
    Command,
    PolicyDenied,
}

impl Projection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::Observer => "observer",
            Self::Command => "command",
            Self::PolicyDenied => "policy_denied",
        }
    }

    fn parse(s: &str, ctx: &str) -> Result<Self, String> {
        match s {
            "interactive" => Ok(Self::Interactive),
            "observer" => Ok(Self::Observer),
            "command" => Ok(Self::Command),
            "policy_denied" => Ok(Self::PolicyDenied),
            other => Err(format!(
                "{ctx}: invalid projection '{other}' (expected interactive, observer, command, or policy_denied)."
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationTier {
    RenderedBackend,
    LiveCliProcess,
    ViewModelAbiContract,
}

impl VerificationTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RenderedBackend => "rendered_backend",
            Self::LiveCliProcess => "live_cli_process",
            Self::ViewModelAbiContract => "view_model_abi_contract",
        }
    }

    fn parse(s: &str, ctx: &str) -> Result<Self, String> {
        match s {
            "rendered_backend" => Ok(Self::RenderedBackend),
            "live_cli_process" => Ok(Self::LiveCliProcess),
            "view_model_abi_contract" => Ok(Self::ViewModelAbiContract),
            other => Err(format!("{ctx}: invalid verification_tier '{other}'.")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Maturity {
    Wired,
    Planned,
}

impl Maturity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wired => "wired",
            Self::Planned => "planned",
        }
    }

    fn parse(s: &str, ctx: &str) -> Result<Self, String> {
        match s {
            "wired" => Ok(Self::Wired),
            "planned" => Ok(Self::Planned),
            other => Err(format!(
                "{ctx}: invalid maturity '{other}' (expected wired or planned)."
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateKind {
    Initial,
    Active,
    Terminal,
    Error,
}

impl StateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Active => "active",
            Self::Terminal => "terminal",
            Self::Error => "error",
        }
    }

    fn parse(s: &str, ctx: &str) -> Result<Self, String> {
        match s {
            "initial" => Ok(Self::Initial),
            "active" => Ok(Self::Active),
            "terminal" => Ok(Self::Terminal),
            "error" => Ok(Self::Error),
            other => Err(format!("{ctx}: invalid state kind '{other}'.")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rect {
    pub x: i64,
    pub y: i64,
    pub w: i64,
    pub h: i64,
}

impl Rect {
    fn overlaps(&self, other: &Rect) -> bool {
        let (Some(sx2), Some(ox2), Some(sy2), Some(oy2)) = (
            self.x.checked_add(self.w),
            other.x.checked_add(other.w),
            self.y.checked_add(self.h),
            other.y.checked_add(other.h),
        ) else {
            return true;
        };
        self.x < ox2 && sx2 > other.x && self.y < oy2 && sy2 > other.y
    }

    fn fits_in(&self, width: i64, height: i64) -> bool {
        let (Some(x2), Some(y2)) = (self.x.checked_add(self.w), self.y.checked_add(self.h)) else {
            return false;
        };
        self.x >= 0 && self.y >= 0 && self.w > 0 && self.h > 0 && x2 <= width && y2 <= height
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotSpec {
    pub id: String,
    pub label: String,
    pub role: String,
    pub parent: Option<String>,
    pub rect: Rect,
    pub z_layer: i64,
    pub anchor: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenSpec {
    pub id: String,
    pub title: String,
    pub mode: String,
    pub viewport_note: String,
    pub slots: Vec<SlotSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenFile {
    pub surface: String,
    pub canvas_width: i64,
    pub canvas_height: i64,
    pub screens: Vec<ScreenSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSpec {
    pub id: String,
    pub label: String,
    pub kind: StateKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionSpec {
    pub id: String,
    pub from: String,
    pub to: String,
    pub event: String,
    pub guard: Option<String>,
    pub mutating: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForbiddenTransition {
    pub id: String,
    pub from: String,
    pub event: String,
    pub expected_outcome: String,
    pub invariant_id: String,
    pub surfaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRef {
    pub krate: String,
    pub test_file: String,
    pub test_fn: String,
    pub receipt_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceBinding {
    pub projection: Projection,
    pub verification_tier: VerificationTier,
    pub maturity: Maturity,
    pub screens: Vec<String>,
    pub test_ref: Option<TestRef>,
    pub milestone: Option<String>,
    pub gap_ref: Option<String>,
    pub adr_waiver: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JourneyFlow {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub summary: String,
    pub initial_state: String,
    pub states: Vec<StateSpec>,
    pub transitions: Vec<TransitionSpec>,
    pub forbidden_transitions: Vec<ForbiddenTransition>,
    pub surfaces: BTreeMap<String, SurfaceBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JourneysRepo {
    pub screen_files: BTreeMap<String, ScreenFile>,
    pub flows: BTreeMap<String, JourneyFlow>,
}

fn check_allowed_keys(val: &Value, allowed: &[&str], ctx: &str) -> Result<(), String> {
    let entries = val
        .as_object()
        .ok_or_else(|| format!("{ctx}: expected YAML mapping."))?;
    for (k, _) in entries {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown key '{k}'."));
        }
    }
    Ok(())
}

fn req_str(val: &Value, key: &str, ctx: &str) -> Result<String, String> {
    val.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("{ctx}: missing or empty string key '{key}'."))
}

fn opt_str(val: &Value, key: &str, ctx: &str) -> Result<Option<String>, String> {
    match val.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| format!("{ctx}: key '{key}' must be a non-empty string or null.")),
    }
}

fn req_i64(val: &Value, key: &str, ctx: &str) -> Result<i64, String> {
    val.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("{ctx}: missing or invalid integer key '{key}'."))
}

fn req_bool(val: &Value, key: &str, ctx: &str) -> Result<bool, String> {
    val.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("{ctx}: missing or invalid boolean key '{key}'."))
}

fn req_str_list(val: &Value, key: &str, ctx: &str) -> Result<Vec<String>, String> {
    let arr = val
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{ctx}: missing or invalid list key '{key}'."))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{ctx}.{key}[{idx}]: expected non-empty string."))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn is_single_word_slug(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn is_safe_crate_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_safe_test_filename(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.ends_with(".rs")
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn require_real_dir(dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("Missing directory {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "Refusing symlink or non-directory: {}",
            dir.display()
        ));
    }
    Ok(())
}

pub fn load_repo(repo_root: &Path) -> Result<JourneysRepo, String> {
    let screens_dir = repo_root.join("journeys/screens");
    let flows_dir = repo_root.join("journeys/flows");
    require_real_dir(&screens_dir)?;
    require_real_dir(&flows_dir)?;

    let mut screen_files = BTreeMap::new();
    for entry in collect_yaml_files(&screens_dir)? {
        let sf = parse_screen_file(&entry)?;
        if screen_files.insert(sf.surface.clone(), sf).is_some() {
            return Err(format!("Duplicate screen file: {}", entry.display()));
        }
    }

    let mut flows = BTreeMap::new();
    for entry in collect_yaml_files(&flows_dir)? {
        let flow = parse_flow_file(&entry)?;
        if flows.insert(flow.id.clone(), flow).is_some() {
            return Err(format!("Duplicate journey flow ID in {}", entry.display()));
        }
    }

    Ok(JourneysRepo {
        screen_files,
        flows,
    })
}

fn collect_yaml_files(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut files = Vec::new();
    let mut scanned = 0usize;
    let entries = fs::read_dir(dir).map_err(|e| format!("Cannot read {}: {e}", dir.display()))?;
    for ent in entries {
        scanned += 1;
        if scanned > MAX_YAML_DIR_ENTRIES {
            return Err(format!(
                "Directory {} exceeds {MAX_YAML_DIR_ENTRIES} entry scan cap.",
                dir.display()
            ));
        }
        let ent = ent.map_err(|e| format!("Cannot read entry in {}: {e}", dir.display()))?;
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) == Some("yaml") {
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| format!("Cannot stat {}: {e}", p.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!("Refusing non-regular YAML file: {}", p.display()));
            }
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

fn parse_screen_file(path: &Path) -> Result<ScreenFile, String> {
    let ctx = path.display().to_string();
    let doc = parse_yaml_file(path)?;
    check_allowed_keys(
        &doc,
        &["schema_version", "surface", "canvas", "screens"],
        &ctx,
    )?;
    if req_i64(&doc, "schema_version", &ctx)? != 1 {
        return Err(format!("{ctx}: schema_version must equal 1."));
    }
    let surface = req_str(&doc, "surface", &ctx)?;
    if !SURFACES.contains(&surface.as_str()) {
        return Err(format!("{ctx}: unknown surface '{surface}'."));
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem != surface {
        return Err(format!(
            "{ctx}: filename stem '{stem}' must match surface '{surface}'."
        ));
    }
    let canvas = doc
        .get("canvas")
        .ok_or_else(|| format!("{ctx}: missing 'canvas' mapping."))?;
    check_allowed_keys(canvas, &["width", "height"], &format!("{ctx}.canvas"))?;
    let canvas_width = req_i64(canvas, "width", &format!("{ctx}.canvas"))?;
    let canvas_height = req_i64(canvas, "height", &format!("{ctx}.canvas"))?;
    if canvas_width <= 0 || canvas_height <= 0 || canvas_width % 4 != 0 || canvas_height % 4 != 0 {
        return Err(format!(
            "{ctx}.canvas: width and height must be positive multiples of 4."
        ));
    }

    let raw_screens = doc
        .get("screens")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{ctx}: missing 'screens' list."))?;
    if raw_screens.is_empty() {
        return Err(format!("{ctx}: 'screens' list cannot be empty."));
    }
    let mut screens = Vec::with_capacity(raw_screens.len());
    for (idx, rs) in raw_screens.iter().enumerate() {
        let sctx = format!("{ctx}.screens[{idx}]");
        check_allowed_keys(
            rs,
            &["id", "title", "mode", "viewport_note", "slots"],
            &sctx,
        )?;
        let id = req_str(rs, "id", &sctx)?;
        let title = req_str(rs, "title", &sctx)?;
        let mode = req_str(rs, "mode", &sctx)?;
        let viewport_note = req_str(rs, "viewport_note", &sctx)?;
        let raw_slots = rs
            .get("slots")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{sctx}: missing 'slots' list."))?;
        if raw_slots.is_empty() {
            return Err(format!("{sctx}: 'slots' cannot be empty."));
        }
        let mut slots = Vec::with_capacity(raw_slots.len());
        for (j, rslot) in raw_slots.iter().enumerate() {
            let slctx = format!("{sctx}.slots[{j}]");
            check_allowed_keys(
                rslot,
                &["id", "label", "role", "parent", "rect", "z_layer", "anchor"],
                &slctx,
            )?;
            let rect_v = rslot
                .get("rect")
                .ok_or_else(|| format!("{slctx}: missing 'rect'."))?;
            check_allowed_keys(rect_v, &["x", "y", "w", "h"], &format!("{slctx}.rect"))?;
            let rect = Rect {
                x: req_i64(rect_v, "x", &format!("{slctx}.rect"))?,
                y: req_i64(rect_v, "y", &format!("{slctx}.rect"))?,
                w: req_i64(rect_v, "w", &format!("{slctx}.rect"))?,
                h: req_i64(rect_v, "h", &format!("{slctx}.rect"))?,
            };
            slots.push(SlotSpec {
                id: req_str(rslot, "id", &slctx)?,
                label: req_str(rslot, "label", &slctx)?,
                role: req_str(rslot, "role", &slctx)?,
                parent: opt_str(rslot, "parent", &slctx)?,
                rect,
                z_layer: req_i64(rslot, "z_layer", &slctx)?,
                anchor: req_str(rslot, "anchor", &slctx)?,
            });
        }
        screens.push(ScreenSpec {
            id,
            title,
            mode,
            viewport_note,
            slots,
        });
    }

    Ok(ScreenFile {
        surface,
        canvas_width,
        canvas_height,
        screens,
    })
}

fn parse_flow_file(path: &Path) -> Result<JourneyFlow, String> {
    let ctx = path.display().to_string();
    let doc = parse_yaml_file(path)?;
    check_allowed_keys(
        &doc,
        &[
            "schema_version",
            "id",
            "slug",
            "title",
            "summary",
            "initial_state",
            "states",
            "transitions",
            "forbidden_transitions",
            "surfaces",
        ],
        &ctx,
    )?;
    if req_i64(&doc, "schema_version", &ctx)? != 1 {
        return Err(format!("{ctx}: schema_version must equal 1."));
    }
    let id = req_str(&doc, "id", &ctx)?;
    let slug = req_str(&doc, "slug", &ctx)?;
    if !is_single_word_slug(&slug) {
        return Err(format!(
            "{ctx}: slug '{slug}' must be a single lowercase ASCII word."
        ));
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem != slug {
        return Err(format!(
            "{ctx}: filename stem '{stem}' must match slug '{slug}'."
        ));
    }
    let title = req_str(&doc, "title", &ctx)?;
    let summary = req_str(&doc, "summary", &ctx)?;
    let initial_state = req_str(&doc, "initial_state", &ctx)?;

    let raw_states = doc
        .get("states")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{ctx}: missing 'states' list."))?;
    let mut states = Vec::with_capacity(raw_states.len());
    for (idx, rs) in raw_states.iter().enumerate() {
        let sctx = format!("{ctx}.states[{idx}]");
        check_allowed_keys(rs, &["id", "label", "kind"], &sctx)?;
        states.push(StateSpec {
            id: req_str(rs, "id", &sctx)?,
            label: req_str(rs, "label", &sctx)?,
            kind: StateKind::parse(&req_str(rs, "kind", &sctx)?, &sctx)?,
        });
    }

    let raw_tr = doc
        .get("transitions")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{ctx}: missing 'transitions' list."))?;
    let mut transitions = Vec::with_capacity(raw_tr.len());
    for (idx, rt) in raw_tr.iter().enumerate() {
        let tctx = format!("{ctx}.transitions[{idx}]");
        check_allowed_keys(
            rt,
            &["id", "from", "to", "event", "guard", "mutating"],
            &tctx,
        )?;
        transitions.push(TransitionSpec {
            id: req_str(rt, "id", &tctx)?,
            from: req_str(rt, "from", &tctx)?,
            to: req_str(rt, "to", &tctx)?,
            event: req_str(rt, "event", &tctx)?,
            guard: opt_str(rt, "guard", &tctx)?,
            mutating: req_bool(rt, "mutating", &tctx)?,
        });
    }

    let raw_forb = doc
        .get("forbidden_transitions")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{ctx}: missing 'forbidden_transitions' list."))?;
    let mut forbidden_transitions = Vec::with_capacity(raw_forb.len());
    for (idx, rf) in raw_forb.iter().enumerate() {
        let fctx = format!("{ctx}.forbidden_transitions[{idx}]");
        check_allowed_keys(
            rf,
            &[
                "id",
                "from",
                "event",
                "expected_outcome",
                "invariant_id",
                "surfaces",
            ],
            &fctx,
        )?;
        let f_surfaces = req_str_list(rf, "surfaces", &fctx)?;
        for s in &f_surfaces {
            if !SURFACES.contains(&s.as_str()) {
                return Err(format!("{fctx}: unknown surface '{s}'."));
            }
        }
        forbidden_transitions.push(ForbiddenTransition {
            id: req_str(rf, "id", &fctx)?,
            from: req_str(rf, "from", &fctx)?,
            event: req_str(rf, "event", &fctx)?,
            expected_outcome: req_str(rf, "expected_outcome", &fctx)?,
            invariant_id: req_str(rf, "invariant_id", &fctx)?,
            surfaces: f_surfaces,
        });
    }

    let raw_surfaces = doc
        .get("surfaces")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{ctx}: missing 'surfaces' map."))?;
    let mut surfaces = BTreeMap::new();
    for (sname, sval) in raw_surfaces {
        if !SURFACES.contains(&sname.as_str()) {
            return Err(format!("{ctx}.surfaces: unknown surface '{sname}'."));
        }
        let sctx = format!("{ctx}.surfaces.{sname}");
        check_allowed_keys(
            sval,
            &[
                "projection",
                "verification_tier",
                "maturity",
                "screens",
                "test_ref",
                "milestone",
                "gap_ref",
                "adr_waiver",
            ],
            &sctx,
        )?;
        let projection = Projection::parse(&req_str(sval, "projection", &sctx)?, &sctx)?;
        let verification_tier =
            VerificationTier::parse(&req_str(sval, "verification_tier", &sctx)?, &sctx)?;
        let maturity = Maturity::parse(&req_str(sval, "maturity", &sctx)?, &sctx)?;
        let screens = req_str_list(sval, "screens", &sctx)?;
        let test_ref = match sval.get("test_ref") {
            None | Some(Value::Null) => None,
            Some(tv) => {
                let rctx = format!("{sctx}.test_ref");
                check_allowed_keys(tv, &["crate", "test_file", "test_fn", "receipt_id"], &rctx)?;
                Some(TestRef {
                    krate: req_str(tv, "crate", &rctx)?,
                    test_file: req_str(tv, "test_file", &rctx)?,
                    test_fn: req_str(tv, "test_fn", &rctx)?,
                    receipt_id: req_str(tv, "receipt_id", &rctx)?,
                })
            }
        };
        let milestone = opt_str(sval, "milestone", &sctx)?;
        let gap_ref = opt_str(sval, "gap_ref", &sctx)?;
        let adr_waiver = opt_str(sval, "adr_waiver", &sctx)?;
        surfaces.insert(
            sname.clone(),
            SurfaceBinding {
                projection,
                verification_tier,
                maturity,
                screens,
                test_ref,
                milestone,
                gap_ref,
                adr_waiver,
            },
        );
    }

    Ok(JourneyFlow {
        id,
        slug,
        title,
        summary,
        initial_state,
        states,
        transitions,
        forbidden_transitions,
        surfaces,
    })
}

pub fn validate_repo(
    repo_root: &Path,
    repo: &JourneysRepo,
    base_ref: Option<&str>,
) -> Result<(), String> {
    let mut errors = Vec::new();

    // 1. All 6 surface screen files present + slot bounds/overlap/parent integrity.
    let mut screen_index: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for s in SURFACES {
        match repo.screen_files.get(s) {
            None => errors.push(format!("Missing journeys/screens/{s}.yaml.")),
            Some(sf) => {
                let mut ids = BTreeSet::new();
                for sc in &sf.screens {
                    if !ids.insert(sc.id.as_str()) {
                        errors.push(format!("[WF:screens:{s}:{}] duplicate screen id.", sc.id));
                    }
                    validate_screen_slots(sf, sc, &mut errors);
                }
                screen_index.insert(s, ids);
            }
        }
    }

    // 2. Exactly 17 journeys (J01..=J17).
    let expected: BTreeSet<&str> = EXPECTED_JOURNEY_IDS.into_iter().collect();
    let actual: BTreeSet<&str> = repo.flows.keys().map(String::as_str).collect();
    if actual != expected {
        errors.push(format!(
            "Journey ID set mismatch: expected {:?}, found {:?}.",
            expected, actual
        ));
    }

    // 3. Per-journey graph, surface projections, maturity, and test_ref checks.
    let mut seen_slugs = BTreeSet::new();
    let mut referenced_screens: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for flow in repo.flows.values() {
        if !seen_slugs.insert(flow.slug.as_str()) {
            errors.push(format!(
                "[WF:{}:flow:{}] duplicate slug.",
                flow.id, flow.slug
            ));
        }
        validate_flow_graph(flow, &mut errors);
        for s in SURFACES {
            let Some(binding) = flow.surfaces.get(s) else {
                errors.push(format!(
                    "[WF:{}:{s}:surface] missing surface binding.",
                    flow.id
                ));
                continue;
            };
            for sc_id in &binding.screens {
                referenced_screens
                    .entry(s)
                    .or_default()
                    .insert(sc_id.as_str());
            }
            validate_surface_binding(repo_root, flow, s, binding, &screen_index, &mut errors);
        }
    }

    // 3b. Global receipt uniqueness and zero orphan screens.
    check_duplicate_receipts(repo, &mut errors);
    check_orphan_screens(&screen_index, &referenced_screens, &mut errors);

    // 4. Optional monotonic downgrade ratchet against --base-ref.
    if let Some(git_ref) = base_ref {
        check_ratchet(repo_root, repo, git_ref, &mut errors);
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Journeys validation failed ({} error(s)):\n- {}",
            errors.len(),
            errors.join("\n- ")
        ))
    }
}

fn validate_screen_slots(sf: &ScreenFile, sc: &ScreenSpec, errors: &mut Vec<String>) {
    let mut slot_ids = BTreeSet::new();
    for sl in &sc.slots {
        if !slot_ids.insert(sl.id.as_str()) {
            errors.push(format!(
                "[WF:screens:{}:{}] duplicate slot id '{}'.",
                sf.surface, sc.id, sl.id
            ));
        }
        if !sl.rect.fits_in(sf.canvas_width, sf.canvas_height) {
            errors.push(format!(
                "[WF:screens:{}:{}] slot '{}' rect ({},{},{}x{}) exceeds canvas {}x{}.",
                sf.surface,
                sc.id,
                sl.id,
                sl.rect.x,
                sl.rect.y,
                sl.rect.w,
                sl.rect.h,
                sf.canvas_width,
                sf.canvas_height
            ));
        }
    }
    for sl in &sc.slots {
        if let Some(parent) = &sl.parent
            && !slot_ids.contains(parent.as_str())
        {
            errors.push(format!(
                "[WF:screens:{}:{}] slot '{}' references unknown parent '{parent}'.",
                sf.surface, sc.id, sl.id
            ));
        }
    }
    let slot_parents: BTreeMap<&str, Option<&str>> = sc
        .slots
        .iter()
        .map(|sl| (sl.id.as_str(), sl.parent.as_deref()))
        .collect();
    for slot in &sc.slots {
        let mut cursor = slot.parent.as_deref();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        visited.insert(slot.id.as_str());
        while let Some(pid) = cursor {
            if !visited.insert(pid) {
                errors.push(format!(
                    "[WF:{}:{}:{}] slot parent cycle detected involving '{pid}'.",
                    sf.surface, sc.id, slot.id
                ));
                break;
            }
            cursor = slot_parents.get(pid).copied().flatten();
        }
    }

    // Sibling slots sharing parent and z_layer must not overlap.
    for i in 0..sc.slots.len() {
        for j in (i + 1)..sc.slots.len() {
            let a = &sc.slots[i];
            let b = &sc.slots[j];
            if a.parent == b.parent && a.z_layer == b.z_layer && a.rect.overlaps(&b.rect) {
                errors.push(format!(
                    "[WF:screens:{}:{}] sibling slots '{}' and '{}' overlap on z_layer {}.",
                    sf.surface, sc.id, a.id, b.id, a.z_layer
                ));
            }
        }
    }
}

fn validate_flow_graph(flow: &JourneyFlow, errors: &mut Vec<String>) {
    let mut state_map = BTreeMap::new();
    let mut initial_count = 0usize;
    for st in &flow.states {
        if state_map.insert(st.id.as_str(), st.kind).is_some() {
            errors.push(format!(
                "[WF:{}:flow:{}] duplicate state id.",
                flow.id, st.id
            ));
        }
        if st.kind == StateKind::Initial {
            initial_count += 1;
        }
    }
    if initial_count != 1 {
        errors.push(format!(
            "[WF:{}:flow:states] expected exactly 1 initial state, found {initial_count}.",
            flow.id
        ));
    }
    match state_map.get(flow.initial_state.as_str()) {
        Some(StateKind::Initial) => {}
        _ => errors.push(format!(
            "[WF:{}:flow:initial_state] '{}' must exist with kind 'initial'.",
            flow.id, flow.initial_state
        )),
    }

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut edge_keys = BTreeSet::new();
    let mut tr_ids = BTreeSet::new();
    for tr in &flow.transitions {
        if !tr_ids.insert(tr.id.as_str()) {
            errors.push(format!(
                "[WF:{}:flow:{}] duplicate transition id.",
                flow.id, tr.id
            ));
        }
        if !state_map.contains_key(tr.from.as_str()) {
            errors.push(format!(
                "[WF:{}:flow:{}] unknown 'from' state '{}'.",
                flow.id, tr.id, tr.from
            ));
        }
        if !state_map.contains_key(tr.to.as_str()) {
            errors.push(format!(
                "[WF:{}:flow:{}] unknown 'to' state '{}'.",
                flow.id, tr.id, tr.to
            ));
        }
        let guard_key = tr.guard.as_deref().unwrap_or("");
        if !edge_keys.insert((tr.from.as_str(), tr.event.as_str(), guard_key)) {
            errors.push(format!(
                "[WF:{}:flow:{}] duplicate transition ({}, {}, {}).",
                flow.id, tr.id, tr.from, tr.event, guard_key
            ));
        }
        adj.entry(tr.from.as_str())
            .or_default()
            .push(tr.to.as_str());
    }

    // BFS reachability from initial_state.
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if state_map.contains_key(flow.initial_state.as_str()) {
        visited.insert(flow.initial_state.as_str());
        queue.push_back(flow.initial_state.as_str());
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = adj.get(cur) {
            for &nxt in nexts {
                if visited.insert(nxt) {
                    queue.push_back(nxt);
                }
            }
        }
    }
    for st in &flow.states {
        if !visited.contains(st.id.as_str()) {
            errors.push(format!(
                "[WF:{}:flow:{}] state is unreachable from '{}'.",
                flow.id, st.id, flow.initial_state
            ));
        }
        if matches!(st.kind, StateKind::Initial | StateKind::Active)
            && adj.get(st.id.as_str()).is_none_or(Vec::is_empty)
        {
            errors.push(format!(
                "[WF:{}:flow:{}] non-terminal state has no outgoing transition.",
                flow.id, st.id
            ));
        }
    }

    let mut forb_ids = BTreeSet::new();
    for ft in &flow.forbidden_transitions {
        if !forb_ids.insert(ft.id.as_str()) {
            errors.push(format!(
                "[WF:{}:flow:{}] duplicate forbidden_transition id.",
                flow.id, ft.id
            ));
        }
        if !state_map.contains_key(ft.from.as_str()) {
            errors.push(format!(
                "[WF:{}:flow:{}] forbidden_transition references unknown state '{}'.",
                flow.id, ft.id, ft.from
            ));
        }
        if ft.surfaces.is_empty() {
            errors.push(format!(
                "[WF:{}:flow:{}] forbidden_transition must list at least one surface.",
                flow.id, ft.id
            ));
        }
    }
}

fn check_duplicate_receipts(repo: &JourneysRepo, errors: &mut Vec<String>) {
    let mut seen_receipts: BTreeMap<String, String> = BTreeMap::new();
    for flow in repo.flows.values() {
        for s in SURFACES {
            let Some(binding) = flow.surfaces.get(s) else {
                continue;
            };
            if binding.maturity != Maturity::Wired {
                continue;
            }
            let Some(tr) = &binding.test_ref else {
                continue;
            };
            let owner = format!("{}:{s}", flow.id);
            if let Some(prev) = seen_receipts.insert(tr.receipt_id.clone(), owner) {
                errors.push(format!(
                    "[WF:{}:{s}:{}] duplicate receipt_id already claimed by {prev}.",
                    flow.id, tr.receipt_id
                ));
            }
        }
    }
}

fn check_orphan_screens(
    screen_index: &BTreeMap<&str, BTreeSet<&str>>,
    referenced_screens: &BTreeMap<&str, BTreeSet<&str>>,
    errors: &mut Vec<String>,
) {
    for (s, ids) in screen_index {
        let refs = referenced_screens.get(s);
        for sc_id in ids {
            if !refs.is_some_and(|set| set.contains(sc_id)) {
                errors.push(format!(
                    "[WF:screens:{s}:{sc_id}] orphan screen is not referenced by any journey flow."
                ));
            }
        }
    }
}

fn validate_surface_binding(
    repo_root: &Path,
    flow: &JourneyFlow,
    surface: &str,
    binding: &SurfaceBinding,
    screen_index: &BTreeMap<&str, BTreeSet<&str>>,
    errors: &mut Vec<String>,
) {
    if binding.screens.is_empty() {
        errors.push(format!(
            "[WF:{}:{surface}:screens] surface binding must reference at least one screen.",
            flow.id
        ));
    }
    let valid_screens = screen_index.get(surface);
    for sc_id in &binding.screens {
        if valid_screens.is_none_or(|set| !set.contains(sc_id.as_str())) {
            errors.push(format!(
                "[WF:{}:{surface}:{sc_id}] screen_id does not exist in journeys/screens/{surface}.yaml.",
                flow.id
            ));
        }
    }

    if binding.projection == Projection::PolicyDenied {
        let has_forb = flow
            .forbidden_transitions
            .iter()
            .any(|ft| ft.surfaces.iter().any(|s| s == surface));
        if !has_forb {
            errors.push(format!(
                "[WF:{}:{surface}:policy] policy_denied surface must declare at least one forbidden_transition.",
                flow.id
            ));
        }
    }

    match binding.maturity {
        Maturity::Wired => {
            let Some(tr) = &binding.test_ref else {
                errors.push(format!(
                    "[WF:{}:{surface}:test_ref] wired entry requires test_ref.",
                    flow.id
                ));
                return;
            };
            if !is_safe_crate_name(&tr.krate) {
                errors.push(format!(
                    "[WF:{}:{surface}:test_ref] invalid crate name '{}'.",
                    flow.id, tr.krate
                ));
                return;
            }
            if !is_safe_test_filename(&tr.test_file) {
                errors.push(format!(
                    "[WF:{}:{surface}:test_ref] invalid test_file '{}'.",
                    flow.id, tr.test_file
                ));
                return;
            }
            let test_path = repo_root
                .join("crates")
                .join(&tr.krate)
                .join("tests")
                .join(&tr.test_file);
            if !test_path.is_file() {
                errors.push(format!(
                    "[WF:{}:{surface}:test_ref] test file '{}' does not exist.",
                    flow.id,
                    test_path.display()
                ));
                return;
            }
            match read_regular_utf8_capped(&test_path, 2 * 1024 * 1024) {
                Err(e) => errors.push(format!("[WF:{}:{surface}:test_ref] {e}", flow.id)),
                Ok(src) => {
                    if src.contains("HeadlessDesktopBackend") {
                        errors.push(format!(
                            "[WF:{}:{surface}:test_ref] banned stub HeadlessDesktopBackend found in {}.",
                            flow.id, tr.test_file
                        ));
                    }
                    let needle = format!("fn {}", tr.test_fn);
                    let Some(pos) = src.find(&needle) else {
                        errors.push(format!(
                            "[WF:{}:{surface}:test_ref] function '{}' not found in {}.",
                            flow.id, tr.test_fn, tr.test_file
                        ));
                        return;
                    };
                    let before = &src[..pos];
                    let prefix_window = before.rfind('}').map_or(before, |idx| &before[idx + 1..]);
                    if prefix_window.contains("#[ignore") {
                        errors.push(format!(
                            "[WF:{}:{surface}:test_ref] wired test '{}' must not be #[ignore].",
                            flow.id, tr.test_fn
                        ));
                    }
                }
            }
        }
        Maturity::Planned => {
            if binding.test_ref.is_some() {
                errors.push(format!(
                    "[WF:{}:{surface}:test_ref] planned entry must not declare test_ref (zero stubs).",
                    flow.id
                ));
            }
            if binding.milestone.is_none() {
                errors.push(format!(
                    "[WF:{}:{surface}:milestone] planned entry requires milestone.",
                    flow.id
                ));
            }
            if binding.gap_ref.is_none() {
                errors.push(format!(
                    "[WF:{}:{surface}:gap_ref] planned entry requires gap_ref.",
                    flow.id
                ));
            }
        }
    }
}

fn validate_git_base_ref(base_ref: &str) -> Result<(), String> {
    if base_ref.is_empty() {
        return Err("base_ref must not be empty.".to_owned());
    }
    if base_ref.starts_with('-') {
        return Err(format!("base_ref '{base_ref}' must not start with '-'."));
    }
    if base_ref.contains("..") || base_ref.contains(':') {
        return Err(format!(
            "base_ref '{base_ref}' must not contain '..' or ':'."
        ));
    }
    for ch in base_ref.chars() {
        let is_bidi = matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        );
        if is_bidi
            || ch.is_whitespace()
            || ch.is_ascii_control()
            || !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '/' | '~' | '^' | '-'))
        {
            return Err(format!(
                "base_ref '{base_ref}' contains forbidden character {ch:?}."
            ));
        }
    }
    Ok(())
}

fn run_hardened_git_show_bounded(repo_root: &Path, spec: &str) -> Result<Option<Vec<u8>>, String> {
    #[cfg(windows)]
    const NULL_DEV: &str = "NUL";
    #[cfg(not(windows))]
    const NULL_DEV: &str = "/dev/null";

    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={NULL_DEV}"),
            "-c",
            "protocol.ext.allow=never",
            "show",
            spec,
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEV)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn git show '{spec}': {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "git stdout pipe missing.".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "git stderr pipe missing.".to_owned())?;

    let out_cap = (MAX_RATCHET_STDOUT_BYTES as u64).saturating_add(1);
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout_pipe.take(out_cap).read_to_end(&mut buf);
        res.map(|_| buf)
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe
            .take(MAX_RATCHET_STDERR_BYTES as u64)
            .read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + RATCHET_GIT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!(
                        "Command 'git show {spec}' timed out after {}s.",
                        RATCHET_GIT_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(RATCHET_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("Failed waiting on git show '{spec}': {e}"));
            }
        }
    };

    let stdout = out_handle
        .join()
        .map_err(|_| "git stdout reader thread panicked.".to_owned())?
        .map_err(|e| format!("Failed reading git stdout for '{spec}': {e}"))?;
    let _ = err_handle.join();

    if !status.success() {
        // Base commit predates journeys/generated/contracts.json; empty baseline passes cleanly.
        return Ok(None);
    }
    if stdout.len() > MAX_RATCHET_STDOUT_BYTES {
        return Err(format!(
            "Ratchet base '{spec}' exceeds {MAX_RATCHET_STDOUT_BYTES} byte limit."
        ));
    }
    Ok(Some(stdout))
}

fn check_ratchet(repo_root: &Path, repo: &JourneysRepo, base_ref: &str, errors: &mut Vec<String>) {
    if let Err(msg) = validate_git_base_ref(base_ref) {
        errors.push(format!("[WF:ratchet:base_ref] {msg}"));
        return;
    }
    let spec = format!("{base_ref}:journeys/generated/contracts.json");
    let bytes = match run_hardened_git_show_bounded(repo_root, &spec) {
        Ok(Some(b)) => b,
        Ok(None) => return,
        Err(msg) => {
            errors.push(format!("[WF:ratchet:git] {msg}"));
            return;
        }
    };
    let Ok(base_text) = String::from_utf8(bytes) else {
        errors.push(format!("Ratchet base '{spec}' is not valid UTF-8."));
        return;
    };
    let Ok(base_json) = parse_json(&base_text) else {
        errors.push(format!("Ratchet base '{spec}' is not valid JSON."));
        return;
    };
    let Some(base_journeys) = base_json.get("journeys").and_then(Value::as_array) else {
        return;
    };
    for bj in base_journeys {
        let Some(jid) = bj.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(bsurfaces) = bj.get("surfaces").and_then(Value::as_object) else {
            continue;
        };
        let cur_flow = repo.flows.get(jid);
        for (sname, bval) in bsurfaces {
            if bval.get("maturity").and_then(Value::as_str) != Some("wired") {
                continue;
            }
            let cur_binding = cur_flow.and_then(|f| f.surfaces.get(sname.as_str()));
            match cur_binding {
                Some(b) if b.maturity == Maturity::Wired => {}
                Some(b) if b.adr_waiver.is_some() => {}
                _ => errors.push(format!(
                    "[WF:{jid}:{sname}:ratchet] regression from 'wired' to non-wired relative to {base_ref} without adr_waiver."
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::yaml::parse_yaml;
    use super::*;

    #[test]
    fn yaml_rejects_tabs_duplicates_anchors_and_bidi() {
        assert!(parse_yaml("t.yaml", "a:\n\tb: 1\n").is_err());
        assert!(parse_yaml("t.yaml", "a: 1\na: 2\n").is_err());
        assert!(parse_yaml("t.yaml", "a: &ref foo\n").is_err());
        assert!(parse_yaml("t.yaml", "a: *ref\n").is_err());
        assert!(parse_yaml("t.yaml", "a: \"ok\u{202E}bad\"\n").is_err());
        let ok = parse_yaml("t.yaml", "schema_version: 1\nitems: [a, b]\n");
        assert!(ok.is_ok());
    }

    #[test]
    fn graph_validator_catches_unreachable_and_duplicate_edges() {
        let flow = JourneyFlow {
            id: "J01".to_owned(),
            slug: "onboard".to_owned(),
            title: "Onboard".to_owned(),
            summary: "Test".to_owned(),
            initial_state: "start".to_owned(),
            states: vec![
                StateSpec {
                    id: "start".to_owned(),
                    label: "Start".to_owned(),
                    kind: StateKind::Initial,
                },
                StateSpec {
                    id: "done".to_owned(),
                    label: "Done".to_owned(),
                    kind: StateKind::Terminal,
                },
                StateSpec {
                    id: "orphan".to_owned(),
                    label: "Orphan".to_owned(),
                    kind: StateKind::Terminal,
                },
            ],
            transitions: vec![
                TransitionSpec {
                    id: "t1".to_owned(),
                    from: "start".to_owned(),
                    to: "done".to_owned(),
                    event: "go".to_owned(),
                    guard: None,
                    mutating: false,
                },
                TransitionSpec {
                    id: "t2".to_owned(),
                    from: "start".to_owned(),
                    to: "done".to_owned(),
                    event: "go".to_owned(),
                    guard: None,
                    mutating: false,
                },
            ],
            forbidden_transitions: Vec::new(),
            surfaces: BTreeMap::new(),
        };
        let mut errs = Vec::new();
        validate_flow_graph(&flow, &mut errs);
        assert!(errs.iter().any(|e| e.contains("duplicate transition")));
        assert!(errs.iter().any(|e| e.contains("unreachable")));
    }

    #[test]
    fn validate_git_base_ref_allows_valid_refs_and_blocks_flag_injection() {
        for good in [
            "HEAD",
            "origin/main",
            "v0.0.1",
            "HEAD~1",
            "HEAD^2",
            "abcdef0123456789",
        ] {
            assert!(
                validate_git_base_ref(good).is_ok(),
                "expected valid base_ref '{good}' to pass"
            );
        }
        for bad in [
            "",
            "--format=raw",
            "-q",
            "HEAD:evil",
            "main..other",
            "origin/main\n",
            "main\u{202E}",
            "foo bar",
        ] {
            assert!(
                validate_git_base_ref(bad).is_err(),
                "expected invalid base_ref '{bad:?}' to fail"
            );
        }
    }

    #[test]
    fn check_ratchet_fails_closed_on_invalid_base_ref() {
        let empty_repo = JourneysRepo {
            screen_files: BTreeMap::new(),
            flows: BTreeMap::new(),
        };
        let mut errs = Vec::new();
        check_ratchet(Path::new("."), &empty_repo, "--format=raw", &mut errs);
        assert!(
            errs.iter().any(|e| e.contains("base_ref")),
            "expected base_ref error, got: {errs:?}"
        );
    }

    #[test]
    fn integrity_validators_catch_orphan_screen_duplicate_receipt_and_empty_screens() {
        // 1. Orphan screen check.
        let mut screen_index: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        screen_index.insert("desktop", BTreeSet::from(["used_screen", "orphan_screen"]));
        let mut referenced: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        referenced.insert("desktop", BTreeSet::from(["used_screen"]));
        let mut errs = Vec::new();
        check_orphan_screens(&screen_index, &referenced, &mut errs);
        assert!(
            errs.iter()
                .any(|e| e.contains("orphan_screen") && e.contains("orphan screen")),
            "expected orphan screen error, got: {errs:?}"
        );
        assert!(errs.iter().all(|e| !e.contains("used_screen")));

        // Clean orphan check passes.
        referenced
            .entry("desktop")
            .or_default()
            .insert("orphan_screen");
        let mut clean_errs = Vec::new();
        check_orphan_screens(&screen_index, &referenced, &mut clean_errs);
        assert!(clean_errs.is_empty(), "expected no errors: {clean_errs:?}");

        // 2. Duplicate receipt_id check.
        let make_binding = |receipt_id: &str, screens: Vec<&str>| SurfaceBinding {
            projection: Projection::Interactive,
            verification_tier: VerificationTier::RenderedBackend,
            maturity: Maturity::Wired,
            screens: screens.into_iter().map(str::to_owned).collect(),
            test_ref: Some(TestRef {
                krate: "srx-ui".to_owned(),
                test_file: "journeys_desktop.rs".to_owned(),
                test_fn: "dummy_fn".to_owned(),
                receipt_id: receipt_id.to_owned(),
            }),
            milestone: None,
            gap_ref: None,
            adr_waiver: None,
        };
        let make_flow = |id: &str, slug: &str, binding: SurfaceBinding| {
            let mut surfaces = BTreeMap::new();
            surfaces.insert("desktop".to_owned(), binding);
            JourneyFlow {
                id: id.to_owned(),
                slug: slug.to_owned(),
                title: "Test".to_owned(),
                summary: "Test".to_owned(),
                initial_state: "s0".to_owned(),
                states: Vec::new(),
                transitions: Vec::new(),
                forbidden_transitions: Vec::new(),
                surfaces,
            }
        };
        let mut flows = BTreeMap::new();
        flows.insert(
            "J01".to_owned(),
            make_flow(
                "J01",
                "onboard",
                make_binding("dup_rid", vec!["used_screen"]),
            ),
        );
        flows.insert(
            "J02".to_owned(),
            make_flow("J02", "edit", make_binding("dup_rid", vec!["used_screen"])),
        );
        let dup_repo = JourneysRepo {
            screen_files: BTreeMap::new(),
            flows,
        };
        let mut dup_errs = Vec::new();
        check_duplicate_receipts(&dup_repo, &mut dup_errs);
        assert!(
            dup_errs
                .iter()
                .any(|e| e.contains("duplicate receipt_id") && e.contains("J01:desktop")),
            "expected duplicate receipt error, got: {dup_errs:?}"
        );

        // Clean unique receipts pass.
        let mut uniq_flows = BTreeMap::new();
        uniq_flows.insert(
            "J01".to_owned(),
            make_flow(
                "J01",
                "onboard",
                make_binding("rid_one", vec!["used_screen"]),
            ),
        );
        uniq_flows.insert(
            "J02".to_owned(),
            make_flow("J02", "edit", make_binding("rid_two", vec!["used_screen"])),
        );
        let uniq_repo = JourneysRepo {
            screen_files: BTreeMap::new(),
            flows: uniq_flows,
        };
        let mut uniq_errs = Vec::new();
        check_duplicate_receipts(&uniq_repo, &mut uniq_errs);
        assert!(uniq_errs.is_empty(), "expected no errors: {uniq_errs:?}");

        // 3. Empty screens list check.
        let empty_binding = SurfaceBinding {
            projection: Projection::Observer,
            verification_tier: VerificationTier::RenderedBackend,
            maturity: Maturity::Planned,
            screens: Vec::new(),
            test_ref: None,
            milestone: Some("v0.2.0".to_owned()),
            gap_ref: Some("design/journeys.md".to_owned()),
            adr_waiver: None,
        };
        let flow = make_flow("J03", "plan", empty_binding.clone());
        let mut empty_errs = Vec::new();
        validate_surface_binding(
            Path::new("."),
            &flow,
            "desktop",
            &empty_binding,
            &screen_index,
            &mut empty_errs,
        );
        assert!(
            empty_errs.iter().any(|e| e.contains("at least one screen")),
            "expected empty screens error, got: {empty_errs:?}"
        );
    }

    #[test]
    fn schema_hardening_catches_rect_overflow_parent_cycles_and_traversal_refs() {
        let huge = Rect {
            x: i64::MAX,
            y: 0,
            w: 4,
            h: 4,
        };
        assert!(!huge.fits_in(1200, 800));
        assert!(huge.overlaps(&Rect {
            x: 0,
            y: 0,
            w: 4,
            h: 4,
        }));

        assert!(is_safe_crate_name("srx-ui"));
        assert!(!is_safe_crate_name("../srx"));
        assert!(!is_safe_crate_name("srx/ui"));
        assert!(is_safe_test_filename("journeys_cli.rs"));
        assert!(!is_safe_test_filename("../../etc/passwd"));
        assert!(!is_safe_test_filename("sub/test.rs"));

        let sf = ScreenFile {
            surface: "cli".to_owned(),
            canvas_width: 1200,
            canvas_height: 800,
            screens: Vec::new(),
        };
        let sc = ScreenSpec {
            id: "s1".to_owned(),
            title: "Screen".to_owned(),
            mode: "default".to_owned(),
            viewport_note: "1200x800".to_owned(),
            slots: vec![
                SlotSpec {
                    id: "a".to_owned(),
                    label: "A".to_owned(),
                    role: "primary".to_owned(),
                    parent: Some("b".to_owned()),
                    rect: Rect {
                        x: 0,
                        y: 0,
                        w: 40,
                        h: 40,
                    },
                    z_layer: 0,
                    anchor: "tl".to_owned(),
                },
                SlotSpec {
                    id: "b".to_owned(),
                    label: "B".to_owned(),
                    role: "primary".to_owned(),
                    parent: Some("a".to_owned()),
                    rect: Rect {
                        x: 80,
                        y: 0,
                        w: 40,
                        h: 40,
                    },
                    z_layer: 0,
                    anchor: "tl".to_owned(),
                },
            ],
        };
        let mut errs = Vec::new();
        validate_screen_slots(&sf, &sc, &mut errs);
        assert!(errs.iter().any(|e| e.contains("parent cycle")));
    }
}
