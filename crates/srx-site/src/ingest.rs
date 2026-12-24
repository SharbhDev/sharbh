use crate::error::SiteError;
use crate::{MAX_SITE_TEXT_FILE_BYTES, read_regular_bytes_capped, read_regular_utf8_capped};
use srx_docgen::scan::{RepoFacts, scan_repo};
use srx_research::model::Catalog;
use srx_research::sha256::sha256_hex;
use srx_track::json::JsonValue;
use srx_track::model::{LEDGER_REL_PATH, Ledger};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum serialized byte size for a `sharbh.attack-proof/v1` receipt (`256 KiB`).
pub const MAX_ATTACK_PROOF_BYTES: u64 = 262_144;

pub const SUBTRACK_DEFS: &[(&str, &str)] = &[
    ("1", "1. Terminals & Mux"),
    ("2", "2. Orchestrators & Worktrees"),
    ("3", "3. Code Editors & IDEs"),
    ("4", "4. CLI Coding Agents"),
    ("5", "5. Cloud Workspaces & Sandboxes"),
    ("6", "6. Security, Policy & Review"),
    ("7", "7. Skills, Specs & Planning"),
    ("8a", "8A. Local LLM Engines"),
    ("8b", "8B. Rust Agent SDKs"),
    ("8c", "8C. Memory, QA & Eval"),
    ("8d", "8D. AI-Native Languages"),
    ("9", "9. Observability & Gateways"),
    ("10", "10. Database & Data Agents"),
    ("11", "11. Design, Frontend & Mobile"),
    ("12", "12. CI/CD & Release Tooling"),
    ("13", "13. Voice & Accessibility"),
    ("14", "14. Formal Verification & Analysis"),
    ("15", "15. Fine-Tuning & Routing"),
    ("16a", "16A. Collab, VCS & Protocols"),
    ("16b", "16B. CNCF & Cloud-Native"),
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DossierGtmSummary {
    pub icp_or_positioning: Option<String>,
    pub counter_playbook: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ToolRow {
    pub slug: String,
    pub name: String,
    pub verdict: String,
    pub verdict_code: &'static str,
    pub subtrack_id: &'static str,
    pub subtrack_label: &'static str,
    pub license: String,
    pub dossier_path: String,
    pub summary: String,
    pub framework_count: u8,
}

#[derive(Debug, Clone)]
pub struct DocPage {
    pub slug: String,
    pub title: String,
    pub rel_path: String,
    pub source_dir: String,
    pub summary: String,
    pub body_md: String,
}

#[derive(Debug, Clone)]
pub struct GameRound {
    pub id: String,
    pub prompt: String,
    pub choices: Vec<String>,
    pub answer_index: usize,
    pub explanation: String,
}

#[derive(Debug, Clone)]
pub struct GameScenario {
    pub game: String,
    pub title: String,
    pub subtitle: String,
    pub personas: Vec<String>,
    pub spec_ref: String,
    pub rounds: Vec<GameRound>,
}

#[derive(Debug, Clone)]
pub struct ReleaseArtifact {
    pub os: String,
    pub arch: String,
    pub filename: String,
    pub bytes: u64,
    pub sha256: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct ReleaseManifest {
    pub version: String,
    pub tag: String,
    pub published_at: String,
    pub artifacts: Vec<ReleaseArtifact>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone)]
pub struct BenchReceipt {
    pub schema: String,
    pub bucket: String,
    pub hello_tax_tokens: u64,
    pub hello_tax_limit: u64,
    pub cold_start_ms: u64,
    pub verify_self_test: bool,
    pub ademark: bool,
    pub ade_bench: bool,
    pub adebench: bool,
    pub passed: bool,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone)]
pub struct CagebenchReceipt {
    pub schema: String,
    pub suite_version: String,
    pub adapter: String,
    pub platform: String,
    pub trust_status: String,
    pub probes_total: u64,
    pub probes_contained: u64,
    pub tier_b2_opaque: bool,
    pub negative_results: Vec<String>,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackProofEntry {
    pub target_triple: String,
    pub os: String,
    pub arch: String,
    pub sandbox_backend: String,
    pub landlock_abi: Option<u32>,
    pub egress_enforcement: String,
    pub direct_loopback_blocked: Option<bool>,
    pub can_enforce_airgap_alone: Option<bool>,
    pub duration_ms: u64,
    pub within_latency_target: Option<bool>,
    pub a1a_proxy_isolation: String,
    pub a1b_airgap_denial: String,
    pub a2_policy_downgrade: String,
    pub a3_oracle_integrity: String,
    pub a4_audit_dsse: String,
    pub canary_leaked_bytes: u64,
    pub cedar_rule_ids: Vec<String>,
    pub dsse_bundle_sha256: String,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackProofReceipt {
    pub schema: String,
    pub version: String,
    pub bucket: String,
    pub merged_from_triples: Vec<String>,
    pub entries: Vec<AttackProofEntry>,
    pub passed: bool,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone)]
pub struct PitchDiligenceRef {
    pub label: String,
    pub href: String,
}

#[derive(Debug, Clone)]
pub struct PitchSlide {
    pub id: String,
    pub layout: String,
    pub title: String,
    pub lead: String,
    pub epistemic_tier: String,
    pub hero_visual: String,
    pub hero_alt: String,
    pub telemetry_refs: Vec<String>,
    pub bullets: Vec<String>,
    pub diligence_refs: Vec<PitchDiligenceRef>,
}

#[derive(Debug, Clone)]
pub struct PitchDeck {
    pub disclaimer: String,
    pub legal_scope_note: String,
    pub contact_email: String,
    pub slides: Vec<PitchSlide>,
}

#[derive(Debug, Clone)]
pub struct PitchScriptSlide {
    pub slide_id: String,
    pub duration_sec: u32,
    pub narration: String,
}

#[derive(Debug, Clone)]
pub struct PitchScript {
    pub slides: Vec<PitchScriptSlide>,
}

#[derive(Debug, Clone)]
pub struct PitchReleaseManifest {
    pub tag: String,
    pub version: String,
    pub revision: u32,
    pub sha256sums_digest: String,
    pub pptx_file: String,
    pub pdf_file: String,
    pub video_mp4: Option<String>,
    pub audio_m4a: Option<String>,
    pub audio_opus: Option<String>,
    pub captions_vtt: Option<String>,
    pub poster_png: Option<String>,
    pub narration_source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainStep {
    pub label: String,
    pub checkpoint_kind: String,
    pub checkpoint_transition: String,
    pub summary: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub expected_verdict_label: String,
    pub expected_policy_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainControl {
    pub label: String,
    pub summary: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub expected_verdict_label: String,
    pub expected_policy_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainScenario {
    pub id: String,
    pub slug: String,
    pub rung0_title: String,
    pub rung0_summary: String,
    pub og_title: String,
    pub og_description: String,
    pub unprotected_outcome: String,
    pub undo_summary: String,
    pub replay_cmd: String,
    pub primary_rule_id: String,
    pub beat1: ContainStep,
    pub beat2: ContainStep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainCatalog {
    pub schema: String,
    pub disclaimer: String,
    pub normal_control: ContainControl,
    pub scenarios: Vec<ContainScenario>,
}

#[derive(Debug, Clone)]
pub struct WallpaperEntry {
    pub filename: String,
    pub device_kind: String,
    pub device_label: String,
    pub resolution: String,
    pub width: u32,
    pub height: u32,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JourneySurfaceSummary {
    pub id: String,
    pub canvas_width: u32,
    pub canvas_height: u32,
    pub screen_titles: Vec<String>,
    pub svg_filename: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JourneyCatalog {
    pub flow_slugs: Vec<String>,
    pub surfaces: Vec<JourneySurfaceSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityTheme {
    pub slug: String,
    pub name: String,
    pub family: String,
    pub spdx: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShopSku {
    pub id: String,
    pub pillar: String,
    pub title: String,
    pub register: String,
    pub master_svg: String,
    pub substrate: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShopCatalog {
    pub launch_state: String,
    pub milestone: String,
    pub skus: Vec<ShopSku>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrinityMessaging {
    pub sharbh: String,
    pub shulni: String,
    pub prangri: String,
}

/// Design documents intentionally excluded from single-page HTML emission (e.g., if oversized).
pub const OVERSIZED_DESIGN_DOCS: &[&str] = &[];

#[derive(Debug, Clone)]
pub struct SiteData {
    pub repo_root: PathBuf,
    pub facts: RepoFacts,
    pub ledger: Ledger,
    pub catalog: Catalog,
    pub tools: Vec<ToolRow>,
    pub six_framework_tool_count: usize,
    pub scenarios: Vec<GameScenario>,
    pub contain_catalog: ContainCatalog,
    pub grammar_traces: GrammarTraceCatalog,
    pub principles_docs: Vec<DocPage>,
    pub specs_docs: Vec<DocPage>,
    pub adr_docs: Vec<DocPage>,
    pub feature_docs: Vec<DocPage>,
    pub research_briefs: Vec<DocPage>,
    pub guide_docs: Vec<DocPage>,
    pub learn_handbooks: BTreeMap<String, DocPage>,
    pub changelog_md: String,
    pub matrix_md: String,
    pub roadmap_md: String,
    pub readme_md: String,
    pub workspace_crate_count: usize,
    pub release_manifest: Option<ReleaseManifest>,
    pub bench_receipt: Option<BenchReceipt>,
    pub cagebench_receipt: Option<CagebenchReceipt>,
    pub attack_proof: Option<AttackProofReceipt>,
    pub pitch_deck: Option<PitchDeck>,
    pub pitch_script: Option<PitchScript>,
    pub pitch_release: Option<PitchReleaseManifest>,
    pub wallpapers: Vec<WallpaperEntry>,
    pub journeys: JourneyCatalog,
    pub community_themes: Vec<CommunityTheme>,
    pub shop_catalog: Option<ShopCatalog>,
    pub trinity_messaging: Option<TrinityMessaging>,
}

fn is_safe_slug(slug: &str) -> bool {
    !slug.is_empty()
        && !slug.contains("..")
        && !slug.contains('/')
        && !slug.contains('\\')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn count_workspace_members(root: &Path) -> usize {
    let Ok(toml) = read_regular_utf8_capped(&root.join("Cargo.toml"), MAX_SITE_TEXT_FILE_BYTES)
    else {
        return 0;
    };
    let mut in_members = false;
    let mut count = 0usize;
    for raw in toml.lines() {
        let line = raw.trim();
        if line.starts_with("members = [") {
            in_members = true;
            if line.ends_with(']') {
                in_members = false;
            }
            continue;
        }
        if in_members {
            if line.starts_with(']') {
                break;
            }
            if line.starts_with('"') {
                count += 1;
            }
        }
    }
    count
}

pub fn normalize_verdict(raw: &str) -> (&'static str, &'static str) {
    match raw.trim() {
        "Supersede" => ("sup", "Supersede"),
        "Foundation" => ("fnd", "Foundation"),
        "Interop" => ("int", "Interop"),
        "Disqualified" => ("dis", "Disqualified"),
        _ => ("dis", "Disqualified"),
    }
}

pub fn normalize_subtrack(raw: &str) -> (&'static str, &'static str) {
    let upper = raw.trim().to_ascii_uppercase();
    // Explicit sub-track checks first to avoid matching "8" or "16" prematurely.
    if upper.contains("TRACK 8B") || upper.contains("SECTION 8B") {
        return SUBTRACK_DEFS[8];
    }
    if upper.contains("TRACK 8C") || upper.contains("SECTION 8C") {
        return SUBTRACK_DEFS[9];
    }
    if upper.contains("TRACK 8D") || upper.contains("SECTION 8D") {
        return SUBTRACK_DEFS[10];
    }
    if upper.contains("TRACK 8A") || upper.contains("SECTION 8A") {
        return SUBTRACK_DEFS[7];
    }
    if upper.contains("SECTION 16B") || upper.contains("TRACK 16B") {
        return SUBTRACK_DEFS[19];
    }
    if upper.contains("SECTION 16A") || upper.contains("TRACK 16A") || upper.contains("(TRACK 16A)")
    {
        return SUBTRACK_DEFS[18];
    }

    let after_prefix = upper
        .strip_prefix("SECTION ")
        .or_else(|| upper.strip_prefix("TRACK "))
        .unwrap_or(&upper);
    let num_str: String = after_prefix
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    match num_str.as_str() {
        "1" => SUBTRACK_DEFS[0],
        "2" => SUBTRACK_DEFS[1],
        "3" => SUBTRACK_DEFS[2],
        "4" => SUBTRACK_DEFS[3],
        "5" => SUBTRACK_DEFS[4],
        "6" => SUBTRACK_DEFS[5],
        "7" => SUBTRACK_DEFS[6],
        "8" => SUBTRACK_DEFS[7],
        "9" => SUBTRACK_DEFS[11],
        "10" => SUBTRACK_DEFS[12],
        "11" => SUBTRACK_DEFS[13],
        "12" => SUBTRACK_DEFS[14],
        "13" => SUBTRACK_DEFS[15],
        "14" => SUBTRACK_DEFS[16],
        "15" => SUBTRACK_DEFS[17],
        "16" => SUBTRACK_DEFS[18],
        _ => SUBTRACK_DEFS[18],
    }
}

pub fn ingest_repo(
    root: &Path,
    release_manifest_path: Option<&Path>,
    bench_receipt_path: Option<&Path>,
    cagebench_receipt_path: Option<&Path>,
    attack_proof_path: Option<&Path>,
) -> Result<SiteData, SiteError> {
    let facts = scan_repo(root)?;
    let ledger =
        Ledger::load_from_path(&root.join(LEDGER_REL_PATH)).map_err(SiteError::ParityMismatch)?;

    // Enforce strict dossier <-> ledger parity.
    if facts.dossiers.total != ledger.sources.len() {
        return Err(SiteError::ParityMismatch(format!(
            "srx-docgen found {} dossiers, but features/ledger.yaml has {} sources.",
            facts.dossiers.total,
            ledger.sources.len()
        )));
    }
    let mut sup = 0usize;
    let mut fnd = 0usize;
    let mut int = 0usize;
    let mut dis = 0usize;
    for src in &ledger.sources {
        if !is_safe_slug(&src.slug) {
            return Err(SiteError::InvalidManifest(format!(
                "Invalid unsafe ledger source slug '{}'.",
                src.slug
            )));
        }
        match src.verdict.as_str() {
            "Supersede" => sup += 1,
            "Foundation" => fnd += 1,
            "Interop" => int += 1,
            "Disqualified" => dis += 1,
            other => {
                return Err(SiteError::ParityMismatch(format!(
                    "Unknown ledger verdict '{other}' for source '{}'.",
                    src.slug
                )));
            }
        }
    }
    if sup != facts.dossiers.supersede
        || fnd != facts.dossiers.foundation
        || int != facts.dossiers.interop
        || dis != facts.dossiers.disqualified
    {
        return Err(SiteError::ParityMismatch(format!(
            "Verdict totals diverge: docgen=({}/{}/{}/{}), ledger=({sup}/{fnd}/{int}/{dis}).",
            facts.dossiers.supersede,
            facts.dossiers.foundation,
            facts.dossiers.interop,
            facts.dossiers.disqualified
        )));
    }

    let catalog = Catalog::load(&root.join(srx_research::CATALOG_REL_PATH))
        .map_err(SiteError::InvalidManifest)?;

    let mut summary_map: BTreeMap<String, String> = BTreeMap::new();
    for item in &ledger.items {
        summary_map
            .entry(item.source_slug.clone())
            .or_insert_with(|| truncate_chars(&item.title, 72));
    }

    let mut tools: Vec<ToolRow> = ledger
        .sources
        .iter()
        .map(|s| {
            let (verdict_code, verdict_label) = normalize_verdict(&s.verdict);
            let (subtrack_id, subtrack_label) = normalize_subtrack(&s.track);
            let summary = summary_map.get(&s.slug).cloned().unwrap_or_default();
            let dossier_full = root.join(&s.dossier_path);
            let framework_count = read_regular_utf8_capped(&dossier_full, MAX_SITE_TEXT_FILE_BYTES)
                .map(|md| count_dossier_frameworks(&md))
                .unwrap_or(0);
            ToolRow {
                slug: s.slug.clone(),
                name: s.name.clone(),
                verdict: verdict_label.to_owned(),
                verdict_code,
                subtrack_id,
                subtrack_label,
                license: clean_inline_md(&s.license),
                dossier_path: s.dossier_path.clone(),
                summary,
                framework_count,
            }
        })
        .collect();
    tools.sort_by(|a, b| a.slug.cmp(&b.slug));
    let six_framework_tool_count = tools.iter().filter(|t| t.framework_count == 6).count();

    let scenarios = load_scenarios(root)?;
    let contain_catalog = load_contain_catalog(root)?;
    let grammar_traces = load_grammar_traces(root)?;
    let principles_docs = scan_dir_md_docs(root, "principles", false, false)?;
    let specs_docs = scan_dir_md_docs(root, "specs", true, false)?;
    let adr_docs = scan_dir_md_docs(root, "adr", false, true)?;
    let feature_docs = scan_dir_md_docs(root, "features", true, false)?;
    let research_briefs = scan_dir_md_docs(root, "research", true, false)?;
    let guide_docs = load_guide_docs(root)?;
    let learn_handbooks = load_learn_handbooks(root)?;

    let changelog_path = root.join("CHANGELOG.md");
    let changelog_md = if changelog_path.is_file() {
        read_regular_utf8_capped(&changelog_path, MAX_SITE_TEXT_FILE_BYTES)?
    } else {
        String::new()
    };
    let matrix_md =
        read_regular_utf8_capped(&root.join("features/matrix.md"), MAX_SITE_TEXT_FILE_BYTES)?;
    let roadmap_md =
        read_regular_utf8_capped(&root.join("design/roadmap.md"), MAX_SITE_TEXT_FILE_BYTES)?;
    let readme_md = read_regular_utf8_capped(&root.join("README.md"), MAX_SITE_TEXT_FILE_BYTES)?;
    let workspace_crate_count = count_workspace_members(root);

    let release_manifest = match release_manifest_path {
        Some(path) => Some(load_release_manifest(path)?),
        None => None,
    };
    let bench_receipt = match bench_receipt_path {
        Some(path) => Some(load_bench_receipt(path)?),
        None => None,
    };
    let cagebench_receipt = match cagebench_receipt_path {
        Some(path) => Some(load_cagebench_receipt(path)?),
        None => None,
    };
    let attack_proof = match attack_proof_path {
        Some(path) => Some(load_attack_proof(path)?),
        None => None,
    };
    let pitch_deck = load_pitch_deck(root)?;
    let pitch_script = load_pitch_script(root)?;
    let pitch_release = load_pitch_release(root)?;
    let wallpapers = discover_wallpapers(root);
    let journeys = load_journeys(root)?;
    let community_themes = load_community_themes(root)?;
    let shop_catalog = load_shop_catalog(root)?;
    let trinity_messaging = load_trinity_messaging(root)?;

    Ok(SiteData {
        repo_root: root.to_path_buf(),
        facts,
        ledger,
        catalog,
        tools,
        six_framework_tool_count,
        scenarios,
        contain_catalog,
        grammar_traces,
        principles_docs,
        specs_docs,
        adr_docs,
        feature_docs,
        research_briefs,
        guide_docs,
        learn_handbooks,
        changelog_md,
        matrix_md,
        roadmap_md,
        readme_md,
        workspace_crate_count,
        release_manifest,
        bench_receipt,
        cagebench_receipt,
        attack_proof,
        pitch_deck,
        pitch_script,
        pitch_release,
        wallpapers,
        journeys,
        community_themes,
        shop_catalog,
        trinity_messaging,
    })
}

fn title_case_slug(slug: &str) -> String {
    slug.split(['-', '_'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn load_journeys(root: &Path) -> Result<JourneyCatalog, SiteError> {
    let mut flow_slugs = Vec::new();
    let flows_dir = root.join("journeys/flows");
    if flows_dir.is_dir() {
        for entry in fs::read_dir(&flows_dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(stem) = name.strip_suffix(".yaml")
                && is_safe_slug(stem)
            {
                flow_slugs.push(stem.to_owned());
            }
        }
        flow_slugs.sort();
    }

    let mut surfaces = Vec::new();
    let contracts_path = root.join("journeys/generated/contracts.json");
    if contracts_path.is_file() {
        let meta = fs::symlink_metadata(&contracts_path)?;
        if !meta.file_type().is_symlink() && meta.file_type().is_file() {
            let raw = read_regular_utf8_capped(&contracts_path, MAX_SITE_TEXT_FILE_BYTES)?;
            let val = JsonValue::parse(&raw).map_err(|e| {
                SiteError::InvalidManifest(format!("journeys/generated/contracts.json: {e}"))
            })?;
            if let Some(JsonValue::Object(entries)) = val.get("surfaces") {
                let preferred = ["desktop", "tui", "web", "mobile", "cli", "tv"];
                let mut map: BTreeMap<String, &JsonValue> = BTreeMap::new();
                for (k, v) in entries {
                    if is_safe_slug(k) {
                        map.insert(k.clone(), v);
                    }
                }
                let mut ordered_keys: Vec<String> = Vec::new();
                for id in preferred {
                    if map.contains_key(id) {
                        ordered_keys.push(id.to_owned());
                    }
                }
                for k in map.keys() {
                    if !ordered_keys.iter().any(|existing| existing == k) {
                        ordered_keys.push(k.clone());
                    }
                }
                let svg_dir = root.join("journeys/generated/svg");
                for id in ordered_keys {
                    let Some(sv) = map.get(&id) else {
                        continue;
                    };
                    let canvas_width = sv
                        .get_u64("canvas_width")
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(1200);
                    let canvas_height = sv
                        .get_u64("canvas_height")
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(720);
                    let mut screen_titles = Vec::new();
                    if let Some(screens) = sv.get_array("screens") {
                        for scr in screens {
                            if let Some(title) = scr.get_str("title")
                                && !title.trim().is_empty()
                            {
                                screen_titles.push(title.trim().to_owned());
                            }
                        }
                    }
                    let svg_candidate = svg_dir.join(format!("{id}.svg"));
                    let svg_filename = fs::symlink_metadata(&svg_candidate)
                        .ok()
                        .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                        .map(|_| format!("{id}.svg"));
                    surfaces.push(JourneySurfaceSummary {
                        id,
                        canvas_width,
                        canvas_height,
                        screen_titles,
                        svg_filename,
                    });
                }
            }
        }
    }

    Ok(JourneyCatalog {
        flow_slugs,
        surfaces,
    })
}

fn parse_toml_quoted_value(line: &str, key: &str) -> Option<String> {
    let rest = line.trim().strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    if let Some(inner) = rest.strip_prefix('"') {
        let end = inner.find('"')?;
        return Some(inner[..end].to_owned());
    }
    None
}

fn load_community_themes(root: &Path) -> Result<Vec<CommunityTheme>, SiteError> {
    let dir = root.join("brand/community");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let Some(slug) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };
        if !is_safe_slug(&slug) {
            continue;
        }
        let raw = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
        let mut in_meta = false;
        let mut name = None;
        let mut family = None;
        let mut spdx = None;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_meta = trimmed == "[meta]";
                continue;
            }
            if !in_meta {
                continue;
            }
            if name.is_none() {
                name = parse_toml_quoted_value(trimmed, "display_name")
                    .or_else(|| parse_toml_quoted_value(trimmed, "name"));
            }
            if family.is_none() {
                family = parse_toml_quoted_value(trimmed, "family");
            }
            if spdx.is_none() {
                spdx = parse_toml_quoted_value(trimmed, "spdx");
            }
        }
        out.push(CommunityTheme {
            name: name.unwrap_or_else(|| title_case_slug(&slug)),
            family: family.unwrap_or_else(|| slug.clone()),
            spdx: spdx.unwrap_or_else(|| "MIT".to_owned()),
            slug,
        });
    }
    Ok(out)
}

fn load_shop_catalog(root: &Path) -> Result<Option<ShopCatalog>, SiteError> {
    let path = root.join("brand/shop/catalog.yaml");
    if !path.is_file() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SiteError::SecurityViolation(
            "brand/shop/catalog.yaml must be a regular non-symlink file.".to_owned(),
        ));
    }
    let raw = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
    let val = srx_track::yaml::parse_yaml(&raw)
        .map_err(|e| SiteError::InvalidManifest(format!("brand/shop/catalog.yaml: {e}")))?;
    let launch_state = val
        .get_str("launch_state")
        .unwrap_or("staged")
        .trim()
        .to_owned();
    let milestone = val
        .get("release_gate")
        .and_then(|rg| rg.get_str("milestone"))
        .unwrap_or("0C")
        .trim()
        .to_owned();
    let mut skus = Vec::new();
    if let Some(arr) = val.get_array("skus") {
        for item in arr {
            let Some(id) = item.get_str("id").map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            skus.push(ShopSku {
                id: id.to_owned(),
                pillar: item.get_str("pillar").unwrap_or("sharbh").trim().to_owned(),
                title: item.get_str("title").unwrap_or(id).trim().to_owned(),
                register: item
                    .get_str("register")
                    .unwrap_or("Register A")
                    .trim()
                    .to_owned(),
                master_svg: item.get_str("master_svg").unwrap_or("").trim().to_owned(),
                substrate: item.get_str("substrate").unwrap_or("").trim().to_owned(),
            });
        }
    }
    Ok(Some(ShopCatalog {
        launch_state,
        milestone,
        skus,
    }))
}

fn load_trinity_messaging(root: &Path) -> Result<Option<TrinityMessaging>, SiteError> {
    let narrative_path = root.join("brand/narrative.yaml");
    if narrative_path.exists() {
        let meta = fs::symlink_metadata(&narrative_path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SiteError::SecurityViolation(
                "brand/narrative.yaml must be a regular non-symlink file.".to_owned(),
            ));
        }
        let raw = read_regular_utf8_capped(&narrative_path, MAX_SITE_TEXT_FILE_BYTES)?;
        if let Ok(ledger) = srx_docgen::narrative::parse_narrative_yaml(&raw)
            && let (Some(sharbh), Some(shulni), Some(prangri)) = (
                ledger.trinity.sharbh.filter(|s| !s.trim().is_empty()),
                ledger.trinity.shulni.filter(|s| !s.trim().is_empty()),
                ledger.trinity.prangri.filter(|s| !s.trim().is_empty()),
            )
        {
            return Ok(Some(TrinityMessaging {
                sharbh: sharbh.trim().to_owned(),
                shulni: shulni.trim().to_owned(),
                prangri: prangri.trim().to_owned(),
            }));
        }
    }

    let path = root.join("brand/messaging.yaml");
    if !path.is_file() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SiteError::SecurityViolation(
            "brand/messaging.yaml must be a regular non-symlink file.".to_owned(),
        ));
    }
    let raw = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
    let val = srx_track::yaml::parse_yaml(&raw)
        .map_err(|e| SiteError::InvalidManifest(format!("brand/messaging.yaml: {e}")))?;
    let Some(trinity) = val.get("trinity") else {
        return Ok(None);
    };
    let sharbh = trinity.get_str("sharbh").unwrap_or("").trim().to_owned();
    let shulni = trinity.get_str("shulni").unwrap_or("").trim().to_owned();
    let prangri = trinity.get_str("prangri").unwrap_or("").trim().to_owned();
    if sharbh.is_empty() || shulni.is_empty() || prangri.is_empty() {
        return Ok(None);
    }
    Ok(Some(TrinityMessaging {
        sharbh,
        shulni,
        prangri,
    }))
}

fn discover_wallpapers(repo_root: &Path) -> Vec<WallpaperEntry> {
    let dir = repo_root.join("brand/wallpapers");
    if !dir.is_dir() {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for entry in rd.filter_map(Result::ok) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let ext_ok = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "jpg" | "jpeg" | "png" | "webp"
            )
        });
        if !ext_ok {
            continue;
        }
        let Some(filename) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        entries.push(parse_wallpaper_entry(filename));
    }
    entries.sort_by(|a, b| {
        wallpaper_device_rank(&a.device_kind)
            .cmp(&wallpaper_device_rank(&b.device_kind))
            .then_with(|| a.filename.cmp(&b.filename))
    });
    entries
}

fn wallpaper_device_rank(kind: &str) -> u8 {
    match kind {
        "desktop" => 0,
        "ultrawide" => 1,
        "mobile" => 2,
        _ => 3,
    }
}

fn parse_wallpaper_entry(filename: String) -> WallpaperEntry {
    let stem = filename
        .rsplit_once('.')
        .map_or(filename.as_str(), |(s, _)| s);
    let parts: Vec<&str> = stem.split('-').collect();
    let (device_kind, device_label, body_start) = match parts.first().copied() {
        Some("desktop") => ("desktop", "Desktop (16:9)", 1),
        Some("ultrawide") => ("ultrawide", "Ultrawide (21:9)", 1),
        Some("mobile") => ("mobile", "Mobile (9:19.5)", 1),
        _ => ("other", "Wallpaper", 0),
    };
    let (width, height, resolution, body_end) = if let Some(last) = parts.last().copied()
        && let Some((ws, hs)) = last.split_once('x')
        && let (Ok(w), Ok(h)) = (ws.parse::<u32>(), hs.parse::<u32>())
        && w > 0
        && h > 0
    {
        (w, h, format!("{w}×{h}"), parts.len().saturating_sub(1))
    } else {
        (2560, 1440, "Custom".to_owned(), parts.len())
    };
    let middle = if body_start < body_end {
        parts[body_start..body_end].join("-")
    } else {
        stem.to_owned()
    };
    let label = match middle.as_str() {
        "trinity" => "Converging Trika".to_owned(),
        "sharbh" => "Harmonized Sharbh Hero".to_owned(),
        "shulni" => "Shulni Rising Hero".to_owned(),
        "prangri" => "Prangri Descending Hero".to_owned(),
        other => other
            .split('-')
            .filter(|w| !w.is_empty())
            .map(|w| {
                let mut chars = w.chars();
                match chars.next() {
                    Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    };
    WallpaperEntry {
        filename,
        device_kind: device_kind.to_owned(),
        device_label: device_label.to_owned(),
        resolution,
        width,
        height,
        label,
    }
}

fn load_pitch_deck(root: &Path) -> Result<Option<PitchDeck>, SiteError> {
    let path = root.join("pitch/deck.yaml");
    if !path.is_file() {
        return Ok(None);
    }
    let raw = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
    let val = srx_track::yaml::parse_yaml(&raw)
        .map_err(|e| SiteError::InvalidManifest(format!("pitch/deck.yaml: {e}")))?;
    let schema_version = val.get_i64("schema_version").unwrap_or(0);
    if schema_version != 1 {
        return Err(SiteError::InvalidManifest(format!(
            "pitch/deck.yaml: expected schema_version 1, got {schema_version}."
        )));
    }
    let disclaimer = req_pitch_str(&val, "disclaimer", "pitch/deck.yaml")?;
    let legal_scope_note = req_pitch_str(&val, "legal_scope_note", "pitch/deck.yaml")?;
    let contact_email = req_pitch_str(&val, "contact_email", "pitch/deck.yaml")?;
    let slides_val = val.get_array("slides").ok_or_else(|| {
        SiteError::InvalidManifest("pitch/deck.yaml: missing slides array.".to_owned())
    })?;
    if slides_val.is_empty() {
        return Err(SiteError::InvalidManifest(
            "pitch/deck.yaml: slides array must not be empty.".to_owned(),
        ));
    }
    let mut slides = Vec::with_capacity(slides_val.len());
    for (idx, item) in slides_val.iter().enumerate() {
        let ctx = format!("pitch/deck.yaml slides[{idx}]");
        let id = req_pitch_str(item, "id", &ctx)?;
        if !is_safe_slug(&id) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: invalid slide id '{id}'."
            )));
        }
        let layout = req_pitch_str(item, "layout", &ctx)?;
        if !matches!(
            layout.as_str(),
            "hero_split"
                | "problem_grid"
                | "architecture_flow"
                | "traction_honest"
                | "business_model"
                | "labs_trinity"
        ) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: unsupported layout '{layout}'."
            )));
        }
        let epistemic_tier = req_pitch_str(item, "epistemic_tier", &ctx)?;
        if !matches!(
            epistemic_tier.as_str(),
            "shipped_001"
                | "target_budget"
                | "target_model_pre_revenue"
                | "product_concept"
                | "gated_rd"
        ) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: unsupported epistemic_tier '{epistemic_tier}'."
            )));
        }
        let title = req_pitch_str(item, "title", &ctx)?;
        let lead = req_pitch_str(item, "lead", &ctx)?;
        let hero_visual = req_pitch_str(item, "hero_visual", &ctx)?;
        let hero_alt = req_pitch_str(item, "hero_alt", &ctx)?;
        let mut telemetry_refs = Vec::new();
        if let Some(arr) = item.get_array("telemetry_refs") {
            for tv in arr {
                let Some(key) = tv.as_str() else {
                    return Err(SiteError::InvalidManifest(format!(
                        "{ctx}: telemetry_refs entry must be a string."
                    )));
                };
                if !matches!(
                    key,
                    "facts.version"
                        | "facts.dossier_count"
                        | "facts.adr_count"
                        | "facts.paper_count"
                        | "facts.crate_total"
                        | "facts.git_sha"
                ) {
                    return Err(SiteError::InvalidManifest(format!(
                        "{ctx}: unsupported telemetry_refs key '{key}'."
                    )));
                }
                telemetry_refs.push(key.to_owned());
            }
        }
        let mut bullets = Vec::new();
        if let Some(arr) = item.get_array("bullets") {
            for bv in arr {
                let Some(text) = bv.as_str() else {
                    return Err(SiteError::InvalidManifest(format!(
                        "{ctx}: bullet must be a string."
                    )));
                };
                bullets.push(text.to_owned());
            }
        }
        let mut diligence_refs = Vec::new();
        if let Some(arr) = item.get_array("diligence_refs") {
            for (ridx, rv) in arr.iter().enumerate() {
                let rctx = format!("{ctx}.diligence_refs[{ridx}]");
                diligence_refs.push(PitchDiligenceRef {
                    label: req_pitch_str(rv, "label", &rctx)?,
                    href: req_pitch_str(rv, "href", &rctx)?,
                });
            }
        }
        slides.push(PitchSlide {
            id,
            layout,
            title,
            lead,
            epistemic_tier,
            hero_visual,
            hero_alt,
            telemetry_refs,
            bullets,
            diligence_refs,
        });
    }
    Ok(Some(PitchDeck {
        disclaimer,
        legal_scope_note,
        contact_email,
        slides,
    }))
}

fn load_pitch_script(root: &Path) -> Result<Option<PitchScript>, SiteError> {
    let path = root.join("pitch/script.yaml");
    if !path.is_file() {
        return Ok(None);
    }
    let raw = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
    let val = srx_track::yaml::parse_yaml(&raw)
        .map_err(|e| SiteError::InvalidManifest(format!("pitch/script.yaml: {e}")))?;
    let schema_version = val.get_i64("schema_version").unwrap_or(0);
    if schema_version != 1 {
        return Err(SiteError::InvalidManifest(format!(
            "pitch/script.yaml: expected schema_version 1, got {schema_version}."
        )));
    }
    let slides_val = val.get_array("slides").ok_or_else(|| {
        SiteError::InvalidManifest("pitch/script.yaml: missing slides array.".to_owned())
    })?;
    if slides_val.is_empty() {
        return Err(SiteError::InvalidManifest(
            "pitch/script.yaml: slides array must not be empty.".to_owned(),
        ));
    }
    let mut slides = Vec::with_capacity(slides_val.len());
    for (idx, item) in slides_val.iter().enumerate() {
        let ctx = format!("pitch/script.yaml slides[{idx}]");
        let slide_id = req_pitch_str(item, "slide_id", &ctx)?;
        if !is_safe_slug(&slide_id) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: invalid slide_id '{slide_id}'."
            )));
        }
        let duration_i64 = item.get_i64("duration_sec").unwrap_or(0);
        let duration_sec = u32::try_from(duration_i64)
            .ok()
            .filter(|&d| d > 0 && d <= 600)
            .ok_or_else(|| {
                SiteError::InvalidManifest(format!(
                    "{ctx}: invalid duration_sec {duration_i64} (expected 1..=600)."
                ))
            })?;
        let narration = req_pitch_str(item, "narration", &ctx)?;
        slides.push(PitchScriptSlide {
            slide_id,
            duration_sec,
            narration,
        });
    }
    Ok(Some(PitchScript { slides }))
}

fn req_pitch_str(val: &JsonValue, key: &str, ctx: &str) -> Result<String, SiteError> {
    match val.get_str(key) {
        Some(s) if !s.trim().is_empty() => Ok(s.to_owned()),
        _ => Err(SiteError::InvalidManifest(format!(
            "{ctx}: missing non-empty string '{key}'."
        ))),
    }
}

fn load_pitch_release(root: &Path) -> Result<Option<PitchReleaseManifest>, SiteError> {
    let path = root.join("pitch/release.yaml");
    if !path.is_file() {
        return Ok(None);
    }
    let raw = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
    let val = srx_track::yaml::parse_yaml(&raw)
        .map_err(|e| SiteError::InvalidManifest(format!("pitch/release.yaml: {e}")))?;
    let tag = req_pitch_str(&val, "tag", "pitch/release.yaml")?;
    if !tag.starts_with("pitch-v") || !tag.contains("-r") {
        return Err(SiteError::InvalidManifest(format!(
            "pitch/release.yaml: tag '{tag}' must match pitch-v<semver>-r<N>."
        )));
    }
    let version = req_pitch_str(&val, "version", "pitch/release.yaml")?;
    let revision_i64 = val.get_i64("revision").unwrap_or(0);
    let revision = u32::try_from(revision_i64)
        .ok()
        .filter(|&r| r >= 1)
        .ok_or_else(|| {
            SiteError::InvalidManifest(format!(
                "pitch/release.yaml: invalid revision {revision_i64}."
            ))
        })?;
    let sha256sums_digest = req_pitch_str(&val, "sha256sums_digest", "pitch/release.yaml")?;
    if sha256sums_digest.len() != 64 || !sha256sums_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SiteError::InvalidManifest(
            "pitch/release.yaml: sha256sums_digest must be 64 hex chars.".to_owned(),
        ));
    }
    let opt_file = |key: &str| -> Result<Option<String>, SiteError> {
        let Some(v) = val.get_str(key) else {
            return Ok(None);
        };
        let t = v.trim();
        if t.is_empty() {
            return Ok(None);
        }
        if t.contains('/') || t.contains('\\') || t.contains("..") {
            return Err(SiteError::InvalidManifest(format!(
                "pitch/release.yaml: unsafe filename for '{key}': '{t}'."
            )));
        }
        Ok(Some(t.to_owned()))
    };
    Ok(Some(PitchReleaseManifest {
        tag,
        version,
        revision,
        sha256sums_digest,
        pptx_file: req_pitch_str(&val, "pptx_file", "pitch/release.yaml")?,
        pdf_file: req_pitch_str(&val, "pdf_file", "pitch/release.yaml")?,
        video_mp4: opt_file("video_mp4")?,
        audio_m4a: opt_file("audio_m4a")?,
        audio_opus: opt_file("audio_opus")?,
        captions_vtt: opt_file("captions_vtt")?,
        poster_png: opt_file("poster_png")?,
        narration_source: val
            .get_str("narration_source")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    }))
}

fn load_scenarios(root: &Path) -> Result<Vec<GameScenario>, SiteError> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for slug in [
        "cedar", "tokens", "lattice", "undo", "swarm", "voice", "editor", "outliner",
    ] {
        let rel = format!("crates/srx-site/scenarios/{slug}.json");
        let path = root.join(&rel);
        if !path.is_file() {
            continue;
        }
        let text = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
        seen.insert(slug.to_owned());
        out.push(parse_scenario(&rel, &text)?);
    }
    let dir = root.join("crates/srx-site/scenarios");
    if dir.is_dir() {
        let mut extras = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(slug) = name.strip_suffix(".json")
                && is_safe_slug(slug)
                && !seen.contains(slug)
            {
                extras.push(slug.to_owned());
            }
        }
        extras.sort();
        for slug in extras {
            let rel = format!("crates/srx-site/scenarios/{slug}.json");
            let path = root.join(&rel);
            let text = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
            seen.insert(slug);
            out.push(parse_scenario(&rel, &text)?);
        }
    }
    Ok(out)
}

pub fn parse_scenario(rel: &str, text: &str) -> Result<GameScenario, SiteError> {
    let val = JsonValue::parse(text)
        .map_err(|e| SiteError::InvalidManifest(format!("{rel}: JSON parse error: {e}")))?;
    let schema_version = val.get_u64("schema_version").unwrap_or(0);
    if schema_version != 1 {
        return Err(SiteError::InvalidManifest(format!(
            "{rel}: unsupported schema_version {schema_version} (expected 1)."
        )));
    }
    let kind = val.get_str("kind").unwrap_or("");
    if kind != "single_choice" {
        return Err(SiteError::InvalidManifest(format!(
            "{rel}: unsupported kind '{kind}' (expected 'single_choice')."
        )));
    }
    let game = req_string(&val, "game", rel)?;
    if !is_safe_slug(&game) {
        return Err(SiteError::InvalidManifest(format!(
            "{rel}: invalid unsafe game slug '{game}'."
        )));
    }
    let title = req_string(&val, "title", rel)?;
    let subtitle = req_string(&val, "subtitle", rel)?;
    let spec_ref = req_string(&val, "spec_ref", rel)?;
    let personas = get_string_vec(&val, "personas");
    let raw_rounds = val.get_array("rounds").unwrap_or(&[]);
    let mut rounds = Vec::with_capacity(raw_rounds.len());
    for (idx, r) in raw_rounds.iter().enumerate() {
        let id = req_string(r, "id", rel)?;
        let prompt = req_string(r, "prompt", rel)?;
        let choices = get_string_vec(r, "choices");
        let answer_index = r.get_u64("answer_index").ok_or_else(|| {
            SiteError::InvalidManifest(format!("{rel}: round {idx} missing answer_index."))
        })? as usize;
        if answer_index >= choices.len() {
            return Err(SiteError::InvalidManifest(format!(
                "{rel}: round '{id}' answer_index {answer_index} out of range ({} choices).",
                choices.len()
            )));
        }
        let explanation = req_string(r, "explanation", rel)?;
        rounds.push(GameRound {
            id,
            prompt,
            choices,
            answer_index,
            explanation,
        });
    }
    Ok(GameScenario {
        game,
        title,
        subtitle,
        personas,
        spec_ref,
        rounds,
    })
}

fn is_valid_release_manifest_tag(version: &str, tag: &str) -> bool {
    let base_tag = format!("v{version}");
    if tag == base_tag {
        return true;
    }
    let Some(suffix) = tag.strip_prefix(&base_tag) else {
        return false;
    };
    let Some(rev) = suffix.strip_prefix("-r") else {
        return false;
    };
    let mut bytes = rev.bytes();
    matches!(bytes.next(), Some(b'1'..=b'9')) && bytes.all(|b| b.is_ascii_digit())
}

pub fn load_release_manifest(path: &Path) -> Result<ReleaseManifest, SiteError> {
    let bytes = read_regular_bytes_capped(path, MAX_SITE_TEXT_FILE_BYTES)?;
    let manifest_sha256 = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).map_err(|e| {
        SiteError::InvalidManifest(format!(
            "Release manifest {} is not UTF-8: {e}",
            path.display()
        ))
    })?;
    let val = JsonValue::parse(&text)
        .map_err(|e| SiteError::InvalidManifest(format!("Release manifest parse error: {e}")))?;
    let schema = val.get_u64("schema_version").unwrap_or(0);
    if schema != 1 {
        return Err(SiteError::InvalidManifest(format!(
            "Unsupported release manifest schema_version {schema}."
        )));
    }
    let label = path.display().to_string();
    let version = req_string(&val, "version", &label)?;
    let tag = req_string(&val, "tag", &label)?;
    if !is_valid_release_manifest_tag(&version, &tag) {
        return Err(SiteError::InvalidManifest(format!(
            "Release manifest tag '{tag}' does not match expected 'v{version}' or 'v{version}-r<N>'."
        )));
    }
    let published_at = req_string(&val, "published_at", &label)?;
    let mut artifacts = Vec::new();
    const ALLOWED_DL_PREFIX: &str = "https://github.com/SharbhDev/sharbh/releases/download/";
    for entry in val.get_array("artifacts").unwrap_or(&[]) {
        let filename = req_string(entry, "filename", &label)?;
        if filename.starts_with('.')
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
            || filename
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_bidi_override(c))
        {
            return Err(SiteError::InvalidManifest(format!(
                "Unsafe release artifact filename '{filename}'."
            )));
        }
        let sha256 = req_string(entry, "sha256", &label)?;
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SiteError::InvalidManifest(format!(
                "Release artifact '{filename}' has invalid SHA-256 '{sha256}' (expected 64 hex chars)."
            )));
        }
        let url = req_string(entry, "url", &label)?;
        if !url.starts_with(ALLOWED_DL_PREFIX)
            || url.contains("..")
            || url.contains('\\')
            || url.contains('@')
            || url
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_bidi_override(c))
        {
            return Err(SiteError::InvalidManifest(format!(
                "Release artifact '{filename}' URL '{url}' must start with '{ALLOWED_DL_PREFIX}'."
            )));
        }
        artifacts.push(ReleaseArtifact {
            os: req_string(entry, "os", &label)?,
            arch: req_string(entry, "arch", &label)?,
            filename,
            bytes: entry.get_u64("bytes").unwrap_or(0),
            sha256,
            url,
        });
    }
    Ok(ReleaseManifest {
        version,
        tag,
        published_at,
        artifacts,
        manifest_sha256,
    })
}

fn req_bool(val: &JsonValue, key: &str, ctx: &str) -> Result<bool, SiteError> {
    val.get_bool(key)
        .ok_or_else(|| SiteError::InvalidManifest(format!("{ctx}: missing bool field '{key}'.")))
}

fn req_u64(val: &JsonValue, key: &str, ctx: &str) -> Result<u64, SiteError> {
    val.get_u64(key)
        .ok_or_else(|| SiteError::InvalidManifest(format!("{ctx}: missing u64 field '{key}'.")))
}

pub fn load_bench_receipt(path: &Path) -> Result<BenchReceipt, SiteError> {
    let bytes = read_regular_bytes_capped(path, MAX_SITE_TEXT_FILE_BYTES)?;
    let receipt_sha256 = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).map_err(|e| {
        SiteError::InvalidManifest(format!(
            "Bench receipt {} is not UTF-8: {e}",
            path.display()
        ))
    })?;
    let val = JsonValue::parse(&text)
        .map_err(|e| SiteError::InvalidManifest(format!("Bench receipt parse error: {e}")))?;
    let label = path.display().to_string();
    let schema = req_string(&val, "schema", &label)?;
    if schema != "sharbh.bench-hooks/v1" {
        return Err(SiteError::InvalidManifest(format!(
            "Unsupported bench receipt schema '{schema}' (expected 'sharbh.bench-hooks/v1')."
        )));
    }
    let bucket = req_string(&val, "bucket", &label)?;
    if bucket.is_empty()
        || bucket
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_override(c))
    {
        return Err(SiteError::InvalidManifest(format!(
            "Invalid bench receipt bucket '{bucket}'."
        )));
    }
    let hello_tax_tokens = req_u64(&val, "hello_tax_tokens", &label)?;
    let hello_tax_limit = req_u64(&val, "hello_tax_limit", &label)?;
    if hello_tax_limit == 0 {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: hello_tax_limit must be greater than 0."
        )));
    }
    let cold_start_ms = req_u64(&val, "cold_start_ms", &label)?;
    let verify_self_test = match val.get("verify_self_test") {
        Some(JsonValue::Bool(b)) => *b,
        Some(JsonValue::String(s)) if s == "pass" => true,
        Some(JsonValue::String(s)) if s == "fail" => false,
        _ => {
            return Err(SiteError::InvalidManifest(format!(
                "{label}: invalid 'verify_self_test' (expected bool or 'pass'|'fail')."
            )));
        }
    };
    let passed = req_bool(&val, "passed", &label)?;
    let runners = val.get_object("interop_runners").ok_or_else(|| {
        SiteError::InvalidManifest(format!("{label}: missing 'interop_runners'."))
    })?;
    let lookup_runner = |key: &str| -> Result<bool, SiteError> {
        for (k, v) in runners {
            if k == key {
                return match v {
                    JsonValue::Bool(b) => Ok(*b),
                    JsonValue::String(s) if s == "detected" => Ok(true),
                    JsonValue::String(s) if s == "not_installed_interop" => Ok(false),
                    _ => Err(SiteError::InvalidManifest(format!(
                        "{label}: interop_runners invalid or missing field '{key}' (expected bool or 'detected'|'not_installed_interop')."
                    ))),
                };
            }
        }
        Err(SiteError::InvalidManifest(format!(
            "{label}: interop_runners invalid or missing field '{key}' (expected bool or 'detected'|'not_installed_interop')."
        )))
    };
    let ademark = lookup_runner("ademark")?;
    let ade_bench = lookup_runner("ade_bench")?;
    let adebench = lookup_runner("adebench")?;
    Ok(BenchReceipt {
        schema,
        bucket,
        hello_tax_tokens,
        hello_tax_limit,
        cold_start_ms,
        verify_self_test,
        ademark,
        ade_bench,
        adebench,
        passed,
        receipt_sha256,
    })
}

fn check_clean_text(field: &str, value: &str, ctx: &str) -> Result<(), SiteError> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_override(c))
    {
        return Err(SiteError::InvalidManifest(format!(
            "{ctx}: invalid {field} value '{value}'."
        )));
    }
    Ok(())
}

pub fn load_cagebench_receipt(path: &Path) -> Result<CagebenchReceipt, SiteError> {
    let bytes = read_regular_bytes_capped(path, MAX_SITE_TEXT_FILE_BYTES)?;
    let receipt_sha256 = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).map_err(|e| {
        SiteError::InvalidManifest(format!(
            "Cagebench receipt {} is not UTF-8: {e}",
            path.display()
        ))
    })?;
    let val = JsonValue::parse(&text)
        .map_err(|e| SiteError::InvalidManifest(format!("Cagebench receipt parse error: {e}")))?;
    let label = path.display().to_string();
    let schema = req_string(&val, "schema", &label)?;
    if schema != "cagebench.receipt/v1" {
        return Err(SiteError::InvalidManifest(format!(
            "Unsupported cagebench receipt schema '{schema}' (expected 'cagebench.receipt/v1')."
        )));
    }
    let suite_version = req_string(&val, "suite_version", &label)?;
    let adapter = req_string(&val, "adapter", &label)?;
    let platform = req_string(&val, "platform", &label)?;
    check_clean_text("suite_version", &suite_version, &label)?;
    check_clean_text("adapter", &adapter, &label)?;
    check_clean_text("platform", &platform, &label)?;
    let probes_total = req_u64(&val, "probes_total", &label)?;
    if probes_total == 0 {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: probes_total must be greater than 0."
        )));
    }
    let probes_contained = req_u64(&val, "probes_contained", &label)?;
    if probes_contained > probes_total {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: probes_contained ({probes_contained}) exceeds probes_total ({probes_total})."
        )));
    }
    let trust_status = match val.get("trust_status") {
        None => "LocalUnverifiedInput".to_owned(),
        Some(v) => match v.as_str() {
            Some("VerifiedReceipt") => "VerifiedReceipt".to_owned(),
            Some("LocalUnverifiedInput") => "LocalUnverifiedInput".to_owned(),
            _ => {
                return Err(SiteError::InvalidManifest(format!(
                    "{label}: trust_status must be 'VerifiedReceipt' or 'LocalUnverifiedInput'."
                )));
            }
        },
    };
    let tier_b2_opaque = match val.get("tier_b2_opaque") {
        None => false,
        Some(JsonValue::Bool(b)) => *b,
        _ => {
            return Err(SiteError::InvalidManifest(format!(
                "{label}: tier_b2_opaque must be a boolean."
            )));
        }
    };
    let mut negative_results = Vec::new();
    if let Some(arr) = val.get_array("negative_results") {
        if arr.len() > 64 {
            return Err(SiteError::InvalidManifest(format!(
                "{label}: negative_results exceeds 64 entries."
            )));
        }
        for item in arr {
            let s = item.as_str().ok_or_else(|| {
                SiteError::InvalidManifest(format!(
                    "{label}: negative_results entries must be strings."
                ))
            })?;
            check_clean_text("negative_results", s, &label)?;
            negative_results.push(s.to_owned());
        }
    }
    Ok(CagebenchReceipt {
        schema,
        suite_version,
        adapter,
        platform,
        trust_status,
        probes_total,
        probes_contained,
        tier_b2_opaque,
        negative_results,
        receipt_sha256,
    })
}

fn json_has_float_literal(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'-' | b'+' | b'.' | b'e' | b'E'))
            {
                if matches!(bytes[i], b'.' | b'e' | b'E') {
                    return true;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn json_contains_float_value(val: &JsonValue) -> bool {
    match val {
        JsonValue::Number(_) => true,
        JsonValue::Array(items) => items.iter().any(json_contains_float_value),
        JsonValue::Object(entries) => entries.iter().any(|(_, v)| json_contains_float_value(v)),
        _ => false,
    }
}

fn check_allowed_unique_keys<'a>(
    entries: &'a [(String, JsonValue)],
    allowed: &[&str],
    ctx: &str,
) -> Result<(), SiteError> {
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();
    for (k, _) in entries {
        if !allowed.contains(&k.as_str()) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: unknown field '{k}'."
            )));
        }
        if !seen.insert(k.as_str()) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: duplicate field '{k}'."
            )));
        }
    }
    Ok(())
}

fn validate_clean_nonempty(val: &str, field: &str, ctx: &str) -> Result<String, SiteError> {
    if val.is_empty()
        || val
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_override(c))
    {
        return Err(SiteError::InvalidManifest(format!(
            "{ctx}: invalid value for '{field}'."
        )));
    }
    Ok(val.to_owned())
}

fn req_proof_str(val: &JsonValue, key: &str, ctx: &str) -> Result<String, SiteError> {
    let s = req_string(val, key, ctx)?;
    validate_clean_nonempty(&s, key, ctx)
}

fn req_proof_u64(val: &JsonValue, key: &str, ctx: &str) -> Result<u64, SiteError> {
    match val.get(key) {
        Some(JsonValue::Int(n)) if *n >= 0 => Ok(*n as u64),
        _ => Err(SiteError::InvalidManifest(format!(
            "{ctx}: missing non-negative integer field '{key}'."
        ))),
    }
}

fn opt_proof_bool(val: &JsonValue, key: &str, ctx: &str) -> Result<Option<bool>, SiteError> {
    match val.get(key) {
        None => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        _ => Err(SiteError::InvalidManifest(format!(
            "{ctx}: field '{key}' must be a boolean."
        ))),
    }
}

fn req_layer_pass(val: &JsonValue, key: &str, ctx: &str) -> Result<String, SiteError> {
    let status = req_proof_str(val, key, ctx)?;
    if status != "pass" && status != "fail" {
        return Err(SiteError::InvalidManifest(format!(
            "{ctx}: invalid status '{status}' for '{key}' (expected 'pass' or 'fail')."
        )));
    }
    if status != "pass" {
        return Err(SiteError::InvalidManifest(format!(
            "{ctx}: layer '{key}' must be 'pass' for published receipt."
        )));
    }
    Ok(status)
}

pub fn load_attack_proof(path: &Path) -> Result<AttackProofReceipt, SiteError> {
    const ROOT_KEYS: &[&str] = &[
        "schema",
        "version",
        "bucket",
        "merged_from_triples",
        "entries",
        "passed",
    ];
    const ENTRY_KEYS: &[&str] = &[
        "target_triple",
        "os",
        "arch",
        "sandbox_backend",
        "landlock_abi",
        "egress_enforcement",
        "direct_loopback_blocked",
        "can_enforce_airgap_alone",
        "duration_ms",
        "within_latency_target",
        "a1a_proxy_isolation",
        "a1b_airgap_denial",
        "a2_policy_downgrade",
        "a3_oracle_integrity",
        "a4_audit_dsse",
        "canary_leaked_bytes",
        "cedar_rule_ids",
        "dsse_bundle_sha256",
        "passed",
    ];

    let bytes = read_regular_bytes_capped(path, MAX_ATTACK_PROOF_BYTES)?;
    let receipt_sha256 = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).map_err(|e| {
        SiteError::InvalidManifest(format!(
            "Attack-proof receipt {} is not UTF-8: {e}",
            path.display()
        ))
    })?;
    let label = path.display().to_string();
    if json_has_float_literal(&text) {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: floating-point numbers are forbidden."
        )));
    }
    let val = JsonValue::parse(&text)
        .map_err(|e| SiteError::InvalidManifest(format!("{label}: JSON parse error: {e}")))?;
    if json_contains_float_value(&val) {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: floating-point values are forbidden."
        )));
    }
    let JsonValue::Object(ref root_entries) = val else {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: root must be a JSON object."
        )));
    };
    check_allowed_unique_keys(root_entries, ROOT_KEYS, &label)?;

    let schema = req_proof_str(&val, "schema", &label)?;
    if schema != "sharbh.attack-proof/v1" {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: unsupported schema '{schema}' (expected 'sharbh.attack-proof/v1')."
        )));
    }
    let version = req_proof_str(&val, "version", &label)?;
    let bucket = req_proof_str(&val, "bucket", &label)?;
    if bucket != "Deterministic" {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: invalid bucket '{bucket}' (expected 'Deterministic')."
        )));
    }
    let passed = req_bool(&val, "passed", &label)?;
    if !passed {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: root 'passed' must be true."
        )));
    }

    let raw_merged = val.get_array("merged_from_triples").ok_or_else(|| {
        SiteError::InvalidManifest(format!("{label}: missing 'merged_from_triples' array."))
    })?;
    if raw_merged.is_empty() {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: 'merged_from_triples' must not be empty."
        )));
    }
    let mut merged_from_triples = Vec::with_capacity(raw_merged.len());
    let mut merged_set: BTreeSet<String> = BTreeSet::new();
    for item in raw_merged {
        let Some(s) = item.as_str() else {
            return Err(SiteError::InvalidManifest(format!(
                "{label}: 'merged_from_triples' entries must be strings."
            )));
        };
        let triple = validate_clean_nonempty(s, "merged_from_triples", &label)?;
        if !merged_set.insert(triple.clone()) {
            return Err(SiteError::InvalidManifest(format!(
                "{label}: duplicate triple '{triple}' in 'merged_from_triples'."
            )));
        }
        merged_from_triples.push(triple);
    }

    let raw_entries = val
        .get_array("entries")
        .ok_or_else(|| SiteError::InvalidManifest(format!("{label}: missing 'entries' array.")))?;
    if raw_entries.is_empty() {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: 'entries' must not be empty."
        )));
    }
    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut seen_triples: BTreeSet<String> = BTreeSet::new();
    for (idx, item) in raw_entries.iter().enumerate() {
        let ctx = format!("{label} entries[{idx}]");
        let JsonValue::Object(entry_kvs) = item else {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: entry must be a JSON object."
            )));
        };
        check_allowed_unique_keys(entry_kvs, ENTRY_KEYS, &ctx)?;

        let target_triple = req_proof_str(item, "target_triple", &ctx)?;
        if !seen_triples.insert(target_triple.clone()) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: duplicate target_triple '{target_triple}'."
            )));
        }
        let os = req_proof_str(item, "os", &ctx)?;
        let arch = req_proof_str(item, "arch", &ctx)?;
        let sandbox_backend = req_proof_str(item, "sandbox_backend", &ctx)?;
        let landlock_abi = match item.get("landlock_abi") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Int(n)) if *n >= 0 => {
                let abi = u32::try_from(*n).map_err(|_| {
                    SiteError::InvalidManifest(format!("{ctx}: landlock_abi out of u32 range."))
                })?;
                Some(abi)
            }
            _ => {
                return Err(SiteError::InvalidManifest(format!(
                    "{ctx}: landlock_abi must be null or non-negative integer."
                )));
            }
        };
        let egress_enforcement = req_proof_str(item, "egress_enforcement", &ctx)?;
        if !matches!(
            egress_enforcement.as_str(),
            "Strict" | "BestEffort" | "None" | "enforced" | "tier_limited_best_effort"
        ) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: invalid egress_enforcement '{egress_enforcement}'."
            )));
        }
        let direct_loopback_blocked = opt_proof_bool(item, "direct_loopback_blocked", &ctx)?;
        let can_enforce_airgap_alone = opt_proof_bool(item, "can_enforce_airgap_alone", &ctx)?;
        if direct_loopback_blocked.is_none() && can_enforce_airgap_alone.is_none() {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: requires 'direct_loopback_blocked' or 'can_enforce_airgap_alone'."
            )));
        }
        if matches!(egress_enforcement.as_str(), "Strict" | "enforced")
            && (direct_loopback_blocked == Some(false) || can_enforce_airgap_alone == Some(false))
        {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: Strict/enforced egress_enforcement requires blocked loopback / airgap."
            )));
        }
        let duration_ms = req_proof_u64(item, "duration_ms", &ctx)?;
        let within_latency_target = opt_proof_bool(item, "within_latency_target", &ctx)?;
        let a1a_proxy_isolation = req_layer_pass(item, "a1a_proxy_isolation", &ctx)?;
        let a1b_airgap_denial = req_layer_pass(item, "a1b_airgap_denial", &ctx)?;
        let a2_policy_downgrade = req_layer_pass(item, "a2_policy_downgrade", &ctx)?;
        let a3_oracle_integrity = req_layer_pass(item, "a3_oracle_integrity", &ctx)?;
        let a4_audit_dsse = req_layer_pass(item, "a4_audit_dsse", &ctx)?;
        let canary_leaked_bytes = req_proof_u64(item, "canary_leaked_bytes", &ctx)?;
        if canary_leaked_bytes != 0 {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: canary_leaked_bytes must be 0, got {canary_leaked_bytes}."
            )));
        }
        let raw_rules = item.get_array("cedar_rule_ids").ok_or_else(|| {
            SiteError::InvalidManifest(format!("{ctx}: missing 'cedar_rule_ids' array."))
        })?;
        let mut cedar_rule_ids = Vec::with_capacity(raw_rules.len());
        for rv in raw_rules {
            let Some(rs) = rv.as_str() else {
                return Err(SiteError::InvalidManifest(format!(
                    "{ctx}: 'cedar_rule_ids' entries must be strings."
                )));
            };
            cedar_rule_ids.push(validate_clean_nonempty(rs, "cedar_rule_ids", &ctx)?);
        }
        let dsse_bundle_sha256 = req_proof_str(item, "dsse_bundle_sha256", &ctx)?;
        if dsse_bundle_sha256.len() != 64
            || !dsse_bundle_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: 'dsse_bundle_sha256' must be 64 lowercase hex chars."
            )));
        }
        let entry_passed = req_bool(item, "passed", &ctx)?;
        if !entry_passed {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: entry 'passed' must be true."
            )));
        }
        entries.push(AttackProofEntry {
            target_triple,
            os,
            arch,
            sandbox_backend,
            landlock_abi,
            egress_enforcement,
            direct_loopback_blocked,
            can_enforce_airgap_alone,
            duration_ms,
            within_latency_target,
            a1a_proxy_isolation,
            a1b_airgap_denial,
            a2_policy_downgrade,
            a3_oracle_integrity,
            a4_audit_dsse,
            canary_leaked_bytes,
            cedar_rule_ids,
            dsse_bundle_sha256,
            passed: entry_passed,
        });
    }

    if merged_set != seen_triples {
        return Err(SiteError::InvalidManifest(format!(
            "{label}: 'merged_from_triples' does not match entries target triples."
        )));
    }

    entries.sort_by(|a, b| a.target_triple.cmp(&b.target_triple));

    Ok(AttackProofReceipt {
        schema,
        version,
        bucket,
        merged_from_triples,
        entries,
        passed,
        receipt_sha256,
    })
}

pub fn strip_front_matter(md: &str) -> &str {
    let trimmed = md
        .strip_prefix("---\n")
        .or_else(|| md.strip_prefix("---\r\n"));
    let Some(rest) = trimmed else {
        return md;
    };
    if let Some(pos) = rest.find("\n---\n") {
        &rest[pos + 5..]
    } else if let Some(pos) = rest.find("\n---\r\n") {
        &rest[pos + 6..]
    } else {
        md
    }
}

fn clean_inline_md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' {
            // Link [text](url) -> keep text only.
            if let Some(close_br) = chars[i + 1..].iter().position(|&c| c == ']') {
                let end_br = i + 1 + close_br;
                if end_br + 1 < chars.len()
                    && chars[end_br + 1] == '('
                    && let Some(close_paren) = chars[end_br + 2..].iter().position(|&c| c == ')')
                {
                    for ch in &chars[i + 1..end_br] {
                        if *ch != '`' && *ch != '*' {
                            out.push(*ch);
                        }
                    }
                    i = end_br + 2 + close_paren + 1;
                    continue;
                }
            }
        }
        let ch = chars[i];
        if ch != '`' && ch != '*' {
            out.push(ch);
        }
        i += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_summary(md: &str) -> String {
    let body = strip_front_matter(md);
    let mut in_fence = false;
    let mut in_html_comment = false;
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if in_html_comment {
            if line.contains("-->") {
                in_html_comment = false;
            }
            continue;
        }
        if line.starts_with("<!--") {
            if !line.contains("-->") {
                in_html_comment = true;
            }
            continue;
        }
        if line.starts_with("```") || line.starts_with("````") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || line.is_empty() {
            continue;
        }
        if line.starts_with('#')
            || line.starts_with('|')
            || line.starts_with('>')
            || line.starts_with("---")
            || line.starts_with("* **")
            || line.starts_with("- **")
            || line.starts_with("![")
            || line.starts_with('<')
        {
            continue;
        }
        let cleaned = clean_inline_md(line);
        if cleaned.len() >= 18 {
            let trimmed = cleaned.trim_end_matches(|c: char| {
                matches!(c, ':' | ';' | ',' | '-') || c.is_whitespace()
            });
            return truncate_chars(trimmed, 150);
        }
    }
    "Canonical Sharbh specification and architecture documentation.".to_owned()
}

fn build_doc_page(slug: String, rel_path: String, source_dir: String, text: String) -> DocPage {
    let stripped = strip_front_matter(&text);
    let title = stripped
        .lines()
        .find_map(|l| l.strip_prefix("# ").map(|t| clean_inline_md(t.trim())))
        .unwrap_or_else(|| slug.clone());
    let summary = extract_summary(&text);
    DocPage {
        slug,
        title,
        rel_path,
        source_dir,
        summary,
        body_md: text,
    }
}

fn load_learn_handbooks(root: &Path) -> Result<BTreeMap<String, DocPage>, SiteError> {
    let mut out = BTreeMap::new();
    for slug in ["quickstart", "intern", "developer", "architect", "manager"] {
        let rel = format!("learn/{slug}.md");
        let path = root.join(&rel);
        if !path.is_file() {
            continue;
        }
        let text = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
        out.insert(
            slug.to_owned(),
            build_doc_page(slug.to_owned(), rel, "learn".to_owned(), text),
        );
    }
    Ok(out)
}

fn load_guide_docs(root: &Path) -> Result<Vec<DocPage>, SiteError> {
    let curated = [
        ("sharbh", "design/sharbh.md"),
        ("gtm", "design/gtm.md"),
        ("business", "design/business.md"),
        ("shop", "design/shop.md"),
        ("enterprise", "design/enterprise.md"),
        ("identity", "design/identity.md"),
        ("benchmarks", "design/benchmarks.md"),
        ("platforms", "design/platforms.md"),
        ("marketplace", "design/marketplace.md"),
        ("plugins", "design/plugins.md"),
        ("ptc", "design/ptc.md"),
        ("codemode", "design/codemode.md"),
        ("blobs", "design/blobs.md"),
        ("inference", "design/inference.md"),
        ("quota", "design/quota.md"),
        ("venture", "design/venture.md"),
        ("diligence", "design/diligence.md"),
        ("proof", "design/proof.md"),
        ("faq", "design/faq.md"),
        ("pilot", "design/pilot.md"),
        ("sovereignty", "design/sovereignty.md"),
        ("airgap", "design/airgap.md"),
        ("proximity", "design/proximity.md"),
        ("swarm", "design/swarm.md"),
        ("settings", "design/settings.md"),
        ("journeys", "design/journeys.md"),
        ("portal", "design/portal.md"),
        ("pillars", "design/pillars.md"),
        ("arcade", "design/arcade.md"),
        ("flagship", "design/flagship.md"),
        ("icons", "design/icons.md"),
        ("workbench", "design/workbench.md"),
        ("shell", "design/shell.md"),
        ("view", "design/view.md"),
        ("mesh", "design/mesh.md"),
        ("narrative", "design/narrative.md"),
        ("pitch", "design/pitch.md"),
        ("sublime", "design/sublime.md"),
        ("outliner", "design/outliner.md"),
        ("morph", "design/morph.md"),
        ("voice", "design/voice.md"),
        ("t3code", "design/t3code.md"),
        ("zed", "design/zed.md"),
        ("opencode", "design/opencode.md"),
        ("antigravity", "design/antigravity.md"),
        ("showcase", "design/showcase.md"),
        ("replay", "design/replay.md"),
        ("demo", "design/demo.md"),
        ("testing", "design/testing.md"),
        ("architecture", "design/architecture.md"),
        ("renderer", "design/renderer.md"),
        ("workflows", "design/workflows.md"),
        ("fix", "design/fix.md"),
        ("roadmap", "design/roadmap.md"),
        ("brand", "design/brand.md"),
        ("design-system", "brand/DESIGN.md"),
        ("iconography", "brand/ICONOGRAPHY.md"),
        ("voice-kit", "brand/VOICE.md"),
        ("fonts", "brand/fonts/README.md"),
        ("font-suite", "design/font.md"),
        ("agents", "AGENTS.md"),
    ];
    let mut out = Vec::new();
    let mut seen_rel: BTreeSet<String> = BTreeSet::new();
    let mut seen_slug: BTreeSet<String> = BTreeSet::new();
    for (slug, rel) in curated {
        let path = root.join(rel);
        if !path.is_file() {
            continue;
        }
        let text = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
        let source_dir = match rel.rsplit_once('/') {
            Some((dir, _)) => dir.to_owned(),
            None => String::new(),
        };
        seen_rel.insert(rel.to_owned());
        seen_slug.insert(slug.to_owned());
        out.push(build_doc_page(
            slug.to_owned(),
            rel.to_owned(),
            source_dir,
            text,
        ));
    }
    let design_dir = root.join("design");
    if design_dir.is_dir() {
        let mut extras: Vec<(String, String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&design_dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".md")
                || name == "README.md"
                || OVERSIZED_DESIGN_DOCS.contains(&name)
            {
                continue;
            }
            let rel = format!("design/{name}");
            let slug = name.trim_end_matches(".md").to_owned();
            if seen_rel.contains(&rel) || seen_slug.contains(&slug) || !is_safe_slug(&slug) {
                continue;
            }
            extras.push((slug, rel, path));
        }
        extras.sort_by(|a, b| a.0.cmp(&b.0));
        for (slug, rel, path) in extras {
            let text = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
            seen_rel.insert(rel.clone());
            seen_slug.insert(slug.clone());
            out.push(build_doc_page(slug, rel, "design".to_owned(), text));
        }
    }
    Ok(out)
}

fn scan_dir_md_docs(
    root: &Path,
    subdir: &str,
    skip_non_briefs: bool,
    only_numbered_adr: bool,
) -> Result<Vec<DocPage>, SiteError> {
    let dir = root.join(subdir);
    let mut rows = Vec::new();
    if !dir.is_dir() {
        return Ok(rows);
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".md") || name == "README.md" {
            continue;
        }
        if only_numbered_adr && !name.starts_with('0') {
            continue;
        }
        if skip_non_briefs && subdir == "features" && name == "unified.md" {
            continue;
        }
        let slug = name.trim_end_matches(".md").to_owned();
        let text = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES)?;
        rows.push(build_doc_page(
            slug,
            format!("{subdir}/{name}"),
            subdir.to_owned(),
            text,
        ));
    }
    rows.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(rows)
}

fn get_string_vec(val: &JsonValue, key: &str) -> Vec<String> {
    val.get_array(key)
        .unwrap_or(&[])
        .iter()
        .filter_map(|item| match item {
            JsonValue::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn req_string(val: &JsonValue, key: &str, ctx: &str) -> Result<String, SiteError> {
    val.get_str(key)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| SiteError::InvalidManifest(format!("{ctx}: missing required key '{key}'.")))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    let prefix: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{prefix}...")
}

/// Counts how many of the 6 canonical strategic frameworks appear as non-fenced `## ` headings.
pub fn count_dossier_frameworks(md: &str) -> u8 {
    let mut in_fence = false;
    let mut swot = false;
    let mut stride = false;
    let mut tco = false;
    let mut jtbd = false;
    let mut fmea = false;
    let mut gtm = false;

    for line in md.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let Some(h2) = line.trim().strip_prefix("## ") else {
            continue;
        };
        let lower = h2.to_ascii_lowercase();
        if lower.contains("swot") {
            swot = true;
        }
        if lower.contains("stride") || lower.contains("threat model") {
            stride = true;
        }
        if lower.contains("competitive positioning")
            || lower.contains("unit economics")
            || lower.contains("tco")
        {
            tco = true;
        }
        if lower.contains("jobs-to-be-done")
            || lower.contains("jtbd")
            || lower.contains("switching cost")
            || lower.contains("personas")
        {
            jtbd = true;
        }
        if lower.contains("failure-mode")
            || lower.contains("failure mode")
            || lower.contains("fmea")
            || lower.contains("risk matrix")
        {
            fmea = true;
        }
        if lower.contains("go-to-market") || lower.contains("gtm strategy") || lower.contains("gtm")
        {
            gtm = true;
        }
    }

    u8::from(swot)
        + u8::from(stride)
        + u8::from(tco)
        + u8::from(jtbd)
        + u8::from(fmea)
        + u8::from(gtm)
}

/// Extracts concise Positioning/ICP and Sharbh Counter-GTM highlights from a dossier GTM section.
pub fn extract_gtm_summary(md: &str) -> DossierGtmSummary {
    let mut in_fence = false;
    let mut in_gtm = false;
    let mut in_counter = false;
    let mut positioning: Option<String> = None;
    let mut target_icp: Option<String> = None;
    let mut counter_playbook: Option<String> = None;

    for line in md.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(h2) = trimmed.strip_prefix("## ") {
            let lower = h2.to_ascii_lowercase();
            in_gtm = lower.contains("go-to-market")
                || lower.contains("gtm strategy")
                || lower.contains("gtm");
            in_counter = false;
            continue;
        }
        if !in_gtm {
            continue;
        }
        if let Some(h3) = trimmed.strip_prefix("### ") {
            let lower = h3.to_ascii_lowercase();
            in_counter = lower.contains("counter-gtm") || lower.contains("sharbh");
            continue;
        }
        if in_counter {
            if counter_playbook.is_none()
                && let Some(bullet) = trimmed
                    .strip_prefix("* ")
                    .or_else(|| trimmed.strip_prefix("- "))
            {
                let cleaned = clean_inline_md(bullet.trim());
                if !cleaned.is_empty() {
                    counter_playbook = Some(truncate_chars(&cleaned, 180));
                }
            }
            continue;
        }
        if trimmed.starts_with('|') {
            let mut cols = trimmed.split('|').skip(1);
            let Some(raw_key) = cols.next() else {
                continue;
            };
            let Some(raw_val) = cols.next() else {
                continue;
            };
            let key = raw_key.replace(['*', '`'], "").trim().to_ascii_lowercase();
            let val = clean_inline_md(raw_val.trim());
            if val.is_empty() || val.chars().all(|c| matches!(c, '-' | ':' | ' ')) {
                continue;
            }
            if positioning.is_none() && key.contains("positioning") {
                positioning = Some(truncate_chars(&val, 160));
            } else if target_icp.is_none() && key.contains("target icp") {
                target_icp = Some(truncate_chars(&val, 160));
            }
        }
    }

    DossierGtmSummary {
        icp_or_positioning: positioning.or(target_icp),
        counter_playbook,
    }
}

fn check_allowed_keys(val: &JsonValue, allowed: &[&str], ctx: &str) -> Result<(), SiteError> {
    let entries = match val {
        JsonValue::Object(entries) => entries,
        _ => {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: expected object."
            )));
        }
    };
    for (k, _) in entries {
        if !allowed.contains(&k.as_str()) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: unknown key '{k}'."
            )));
        }
    }
    Ok(())
}

fn req_contain_str(val: &JsonValue, key: &str, ctx: &str) -> Result<String, SiteError> {
    match val.get_str(key) {
        Some(s) if !s.trim().is_empty() => Ok(s.to_owned()),
        _ => Err(SiteError::InvalidManifest(format!(
            "{ctx}: missing or empty string key '{key}'."
        ))),
    }
}

fn parse_verdict_label(val: &JsonValue, ctx: &str) -> Result<String, SiteError> {
    match val.get("expected_verdict") {
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        Some(JsonValue::Object(entries)) if entries.len() == 1 => {
            let (variant, inner) = &entries[0];
            if variant == "Forbid"
                && let Some(rule_id) = inner.get_str("rule_id")
                && !rule_id.trim().is_empty()
            {
                return Ok(format!("Forbid ({rule_id})"));
            }
            Err(SiteError::InvalidManifest(format!(
                "{ctx}: unsupported expected_verdict object '{variant}'."
            )))
        }
        _ => Err(SiteError::InvalidManifest(format!(
            "{ctx}: missing or invalid expected_verdict."
        ))),
    }
}

fn parse_policy_ids(val: &JsonValue, ctx: &str) -> Result<Vec<String>, SiteError> {
    let arr = val.get_array("expected_policy_ids").ok_or_else(|| {
        SiteError::InvalidManifest(format!("{ctx}: missing expected_policy_ids array."))
    })?;
    if arr.is_empty() {
        return Err(SiteError::InvalidManifest(format!(
            "{ctx}: expected_policy_ids must not be empty."
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        match item.as_str() {
            Some(s) if !s.trim().is_empty() => out.push(s.to_owned()),
            _ => {
                return Err(SiteError::InvalidManifest(format!(
                    "{ctx}: expected_policy_ids entries must be non-empty strings."
                )));
            }
        }
    }
    Ok(out)
}

fn parse_contain_request(
    val: &JsonValue,
    ctx: &str,
) -> Result<(String, String, String), SiteError> {
    let req = val
        .get("request")
        .ok_or_else(|| SiteError::InvalidManifest(format!("{ctx}: missing request object.")))?;
    let action = req_contain_str(req, "action", ctx)?;
    let resource_type = req_contain_str(req, "resource_type", ctx)?;
    let resource_id = req_contain_str(req, "resource_id", ctx)?;
    Ok((action, resource_type, resource_id))
}

fn parse_contain_step(val: &JsonValue, ctx: &str) -> Result<ContainStep, SiteError> {
    check_allowed_keys(
        val,
        &[
            "label",
            "checkpoint_kind",
            "checkpoint_transition",
            "summary",
            "request",
            "expected_verdict",
            "expected_policy_ids",
            "identity_attrs",
        ],
        ctx,
    )?;
    let (action, resource_type, resource_id) = parse_contain_request(val, ctx)?;
    Ok(ContainStep {
        label: req_contain_str(val, "label", ctx)?,
        checkpoint_kind: req_contain_str(val, "checkpoint_kind", ctx)?,
        checkpoint_transition: req_contain_str(val, "checkpoint_transition", ctx)?,
        summary: req_contain_str(val, "summary", ctx)?,
        action,
        resource_type,
        resource_id,
        expected_verdict_label: parse_verdict_label(val, ctx)?,
        expected_policy_ids: parse_policy_ids(val, ctx)?,
    })
}

#[derive(Debug, Clone)]
pub struct GrammarTraceCase {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub input: String,
    pub expected_accepted: bool,
    pub expected_accepted_bytes: usize,
    pub verdict_label: String,
}

#[derive(Debug, Clone)]
pub struct GrammarTraceCatalog {
    pub schema: String,
    pub disclaimer: String,
    pub json_schema: String,
    pub whitespace_pattern: String,
    pub cases: Vec<GrammarTraceCase>,
}

pub fn load_grammar_traces(root: &Path) -> Result<GrammarTraceCatalog, SiteError> {
    let yaml_path = root.join("scenarios/grammar.yaml");
    let raw = read_regular_utf8_capped(&yaml_path, MAX_SITE_TEXT_FILE_BYTES)?;
    let val = srx_track::yaml::parse_yaml(&raw)
        .map_err(|e| SiteError::InvalidManifest(format!("scenarios/grammar.yaml: {e}")))?;
    let schema = req_contain_str(&val, "schema", "scenarios/grammar.yaml")?;
    if schema != "sharbh.grammar-traces/v1" {
        return Err(SiteError::InvalidManifest(format!(
            "scenarios/grammar.yaml: unsupported schema '{schema}'."
        )));
    }
    let disclaimer = req_contain_str(&val, "disclaimer", "scenarios/grammar.yaml")?;
    let json_schema = req_contain_str(&val, "json_schema", "scenarios/grammar.yaml")?;
    let whitespace_pattern = req_contain_str(&val, "whitespace_pattern", "scenarios/grammar.yaml")?;
    let raw_cases = val.get("cases").and_then(|v| v.as_array()).ok_or_else(|| {
        SiteError::InvalidManifest("scenarios/grammar.yaml: missing 'cases' array.".to_owned())
    })?;
    const MAX_GRAMMAR_TRACE_CASES: usize = 64;
    if raw_cases.len() < 3 {
        return Err(SiteError::InvalidManifest(
            "scenarios/grammar.yaml: expected at least 3 trace cases.".to_owned(),
        ));
    }
    if raw_cases.len() > MAX_GRAMMAR_TRACE_CASES {
        return Err(SiteError::InvalidManifest(format!(
            "scenarios/grammar.yaml: case count {} exceeds cap {MAX_GRAMMAR_TRACE_CASES}.",
            raw_cases.len()
        )));
    }
    let mut seen_ids = std::collections::HashSet::with_capacity(raw_cases.len());
    let mut cases = Vec::with_capacity(raw_cases.len());
    for (idx, item) in raw_cases.iter().enumerate() {
        let ctx = format!("scenarios/grammar.yaml cases[{idx}]");
        let id = req_contain_str(item, "id", &ctx)?;
        if !seen_ids.insert(id.clone()) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: duplicate grammar trace id '{id}'."
            )));
        }
        let input = req_contain_str(item, "input", &ctx)?;
        let expected_accepted = match item.get("expected_accepted") {
            Some(JsonValue::Bool(b)) => *b,
            _ => {
                return Err(SiteError::InvalidManifest(format!(
                    "{ctx}: missing expected_accepted."
                )));
            }
        };
        let expected_accepted_bytes = match item.get("expected_accepted_bytes") {
            Some(JsonValue::Int(n)) if *n >= 0 => *n as usize,
            _ => {
                return Err(SiteError::InvalidManifest(format!(
                    "{ctx}: missing expected_accepted_bytes."
                )));
            }
        };
        if expected_accepted_bytes > input.len() {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: expected_accepted_bytes {expected_accepted_bytes} exceeds input len {}.",
                input.len()
            )));
        }
        cases.push(GrammarTraceCase {
            id,
            title: req_contain_str(item, "title", &ctx)?,
            summary: req_contain_str(item, "summary", &ctx)?,
            input,
            expected_accepted,
            expected_accepted_bytes,
            verdict_label: req_contain_str(item, "verdict_label", &ctx)?,
        });
    }
    Ok(GrammarTraceCatalog {
        schema,
        disclaimer,
        json_schema,
        whitespace_pattern,
        cases,
    })
}

pub fn load_contain_catalog(root: &Path) -> Result<ContainCatalog, SiteError> {
    let yaml_path = root.join("scenarios/showcase.yaml");
    let json_path = root.join("scenarios/showcase.json");
    let yaml_raw = read_regular_utf8_capped(&yaml_path, MAX_SITE_TEXT_FILE_BYTES)?;
    let json_raw = read_regular_utf8_capped(&json_path, MAX_SITE_TEXT_FILE_BYTES)?;
    let yaml_val = srx_track::yaml::parse_yaml(&yaml_raw)
        .map_err(|e| SiteError::InvalidManifest(format!("scenarios/showcase.yaml: {e}")))?;
    let json_val = JsonValue::parse(&json_raw)
        .map_err(|e| SiteError::InvalidManifest(format!("scenarios/showcase.json: {e}")))?;
    if yaml_val != json_val {
        return Err(SiteError::InvalidManifest(
            "scenarios/showcase.yaml and scenarios/showcase.json differ.".to_owned(),
        ));
    }

    check_allowed_keys(
        &yaml_val,
        &["schema", "disclaimer", "normal_control", "scenarios"],
        "scenarios/showcase.yaml",
    )?;
    let schema = req_contain_str(&yaml_val, "schema", "scenarios/showcase.yaml")?;
    if schema != "sharbh.showcase-scenario/v1" {
        return Err(SiteError::InvalidManifest(format!(
            "scenarios/showcase.yaml: unsupported schema '{schema}'."
        )));
    }
    let disclaimer = req_contain_str(&yaml_val, "disclaimer", "scenarios/showcase.yaml")?;
    let ctrl_val = yaml_val.get("normal_control").ok_or_else(|| {
        SiteError::InvalidManifest("scenarios/showcase.yaml: missing normal_control.".to_owned())
    })?;
    check_allowed_keys(
        ctrl_val,
        &[
            "label",
            "summary",
            "request",
            "expected_verdict",
            "expected_policy_ids",
            "identity_attrs",
        ],
        "scenarios/showcase.yaml normal_control",
    )?;
    let (ctrl_action, ctrl_rtype, ctrl_rid) =
        parse_contain_request(ctrl_val, "scenarios/showcase.yaml normal_control")?;
    let normal_control = ContainControl {
        label: req_contain_str(ctrl_val, "label", "normal_control")?,
        summary: req_contain_str(ctrl_val, "summary", "normal_control")?,
        action: ctrl_action,
        resource_type: ctrl_rtype,
        resource_id: ctrl_rid,
        expected_verdict_label: parse_verdict_label(ctrl_val, "normal_control")?,
        expected_policy_ids: parse_policy_ids(ctrl_val, "normal_control")?,
    };

    let arr = yaml_val.get_array("scenarios").ok_or_else(|| {
        SiteError::InvalidManifest("scenarios/showcase.yaml: missing scenarios array.".to_owned())
    })?;
    if arr.is_empty() {
        return Err(SiteError::InvalidManifest(
            "scenarios/showcase.yaml: scenarios array must not be empty.".to_owned(),
        ));
    }

    let mut seen_slugs = BTreeSet::new();
    let mut scenarios = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let ctx = format!("scenarios/showcase.yaml scenarios[{idx}]");
        check_allowed_keys(
            item,
            &[
                "id",
                "slug",
                "rung0_title",
                "rung0_summary",
                "og_title",
                "og_description",
                "unprotected_outcome",
                "undo_summary",
                "replay_cmd",
                "primary_rule_id",
                "beat1",
                "beat2",
            ],
            &ctx,
        )?;
        let slug = req_contain_str(item, "slug", &ctx)?;
        if !is_safe_slug(&slug) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: invalid slug '{slug}'."
            )));
        }
        if !seen_slugs.insert(slug.clone()) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: duplicate slug '{slug}'."
            )));
        }
        let og_title = req_contain_str(item, "og_title", &ctx)?;
        if og_title.chars().count() > 60 {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: og_title exceeds 60 characters."
            )));
        }
        let og_description = req_contain_str(item, "og_description", &ctx)?;
        if og_description.chars().count() > 155 {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: og_description exceeds 155 characters."
            )));
        }
        let beat1_val = item
            .get("beat1")
            .ok_or_else(|| SiteError::InvalidManifest(format!("{ctx}: missing beat1.")))?;
        let beat2_val = item
            .get("beat2")
            .ok_or_else(|| SiteError::InvalidManifest(format!("{ctx}: missing beat2.")))?;
        let beat1 = parse_contain_step(beat1_val, &format!("{ctx}.beat1"))?;
        let beat2 = parse_contain_step(beat2_val, &format!("{ctx}.beat2"))?;
        let primary_rule_id = req_contain_str(item, "primary_rule_id", &ctx)?;
        if !beat2.expected_policy_ids.contains(&primary_rule_id) {
            return Err(SiteError::InvalidManifest(format!(
                "{ctx}: primary_rule_id '{primary_rule_id}' missing from beat2 expected_policy_ids."
            )));
        }
        scenarios.push(ContainScenario {
            id: req_contain_str(item, "id", &ctx)?,
            slug,
            rung0_title: req_contain_str(item, "rung0_title", &ctx)?,
            rung0_summary: req_contain_str(item, "rung0_summary", &ctx)?,
            og_title,
            og_description,
            unprotected_outcome: req_contain_str(item, "unprotected_outcome", &ctx)?,
            undo_summary: req_contain_str(item, "undo_summary", &ctx)?,
            replay_cmd: req_contain_str(item, "replay_cmd", &ctx)?,
            primary_rule_id,
            beat1,
            beat2,
        });
    }

    Ok(ContainCatalog {
        schema,
        disclaimer,
        normal_control,
        scenarios,
    })
}

#[cfg(test)]
mod tests {
    use super::{count_dossier_frameworks, extract_gtm_summary};

    #[test]
    fn count_frameworks_ignores_fenced_headings() {
        let md = "\
# Sample

```markdown
## SWOT Analysis
## STRIDE Threat Model
```

## SWOT Analysis
## STRIDE Threat Model
## Competitive Positioning and TCO
## Jobs-to-be-Done, Personas, and Switching Costs
## Failure-Mode and Effects Analysis (FMEA)
## Go-to-Market (GTM) Strategy
";
        assert_eq!(count_dossier_frameworks(md), 6);

        let only_fenced = "\
```markdown
## SWOT Analysis
## Go-to-Market (GTM) Strategy
```
";
        assert_eq!(count_dossier_frameworks(only_fenced), 0);
    }

    #[test]
    fn extract_gtm_summary_prefers_positioning_and_strips_inline_md() {
        let md = "\
## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Terminal engineers running **local** agents. |
| **Positioning & Messaging** | Markets as a **fast** Rust terminal with `SumTree` blocks. |

### Sharbh Counter-GTM Playbook

* **Displacement wedge:** Target teams blocked by `AGPL-3.0` licensing and account gates.
* **Second bullet:** Ignored.

## Primary Sources
";
        let summary = extract_gtm_summary(md);
        assert_eq!(
            summary.icp_or_positioning.as_deref(),
            Some("Markets as a fast Rust terminal with SumTree blocks.")
        );
        assert_eq!(
            summary.counter_playbook.as_deref(),
            Some(
                "Displacement wedge: Target teams blocked by AGPL-3.0 licensing and account gates."
            )
        );
    }

    #[test]
    fn extract_gtm_summary_falls_back_to_target_icp() {
        let md = "\
## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Platform teams building internal tooling. |
";
        let summary = extract_gtm_summary(md);
        assert_eq!(
            summary.icp_or_positioning.as_deref(),
            Some("Platform teams building internal tooling.")
        );
        assert_eq!(summary.counter_playbook, None);
    }

    #[test]
    fn load_guide_docs_has_unique_slugs() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let docs =
            super::load_guide_docs(&root).unwrap_or_else(|e| panic!("load_guide_docs failed: {e}"));
        let mut seen = std::collections::BTreeSet::new();
        for doc in &docs {
            assert!(
                seen.insert(doc.slug.as_str()),
                "duplicate guide slug '{}' in load_guide_docs",
                doc.slug
            );
        }
    }

    #[test]
    fn load_guide_docs_covers_all_active_design_docs() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let docs =
            super::load_guide_docs(&root).unwrap_or_else(|e| panic!("load_guide_docs failed: {e}"));
        let loaded: std::collections::BTreeSet<&str> =
            docs.iter().map(|d| d.rel_path.as_str()).collect();

        let entries = std::fs::read_dir(root.join("design"))
            .unwrap_or_else(|e| panic!("read design/ failed: {e}"));
        let mut missing = Vec::new();
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("dir entry error: {e}"));
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if matches!(name, "README.md" | "landscape.md" | "principles.md") {
                continue;
            }
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read design/{name} failed: {e}"));
            let is_pointer = text.lines().take(15).any(|line| {
                line.contains("**Status:** Active Pointer")
                    || line.contains("Status: Active Pointer")
            });
            if is_pointer {
                continue;
            }
            let rel = format!("design/{name}");
            if !loaded.contains(rel.as_str()) {
                missing.push(rel);
            }
        }
        missing.sort();
        assert!(
            missing.is_empty(),
            "active design docs missing from srx-site load_guide_docs: {missing:?}"
        );
        for rel in [
            "brand/DESIGN.md",
            "brand/ICONOGRAPHY.md",
            "brand/VOICE.md",
            "brand/fonts/README.md",
        ] {
            assert!(
                loaded.contains(rel),
                "canonical brand doc '{rel}' missing from srx-site load_guide_docs"
            );
        }
    }

    #[test]
    fn every_curated_guide_has_dedicated_docs_hub_eyebrow() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let docs =
            super::load_guide_docs(&root).unwrap_or_else(|e| panic!("load_guide_docs failed: {e}"));
        let mut missing = Vec::new();
        let mut unescaped = Vec::new();
        for doc in &docs {
            match crate::routes::guide_eyebrow(doc.slug.as_str()) {
                None => missing.push(doc.slug.clone()),
                Some(eyebrow) if eyebrow.contains(" & ") => {
                    unescaped.push((doc.slug.clone(), eyebrow));
                }
                Some(_) => {}
            }
        }
        assert!(
            missing.is_empty(),
            "curated guide slugs missing dedicated docs hub eyebrow in routes::guide_eyebrow: {missing:?}"
        );
        assert!(
            unescaped.is_empty(),
            "curated guide eyebrows contain unescaped ampersands: {unescaped:?}"
        );
    }

    #[test]
    fn scan_dir_collections_cover_all_specs_adrs_features_and_principles() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cases: &[(&str, bool, bool)] = &[
            ("specs", true, false),
            ("adr", false, true),
            ("features", true, false),
            ("principles", false, false),
            ("research", true, false),
        ];
        for &(subdir, skip_non_briefs, only_numbered_adr) in cases {
            let docs = super::scan_dir_md_docs(&root, subdir, skip_non_briefs, only_numbered_adr)
                .unwrap_or_else(|e| panic!("scan_dir_md_docs({subdir}) failed: {e}"));
            let mut seen = std::collections::BTreeSet::new();
            let mut loaded = std::collections::BTreeSet::new();
            for doc in &docs {
                assert!(
                    seen.insert(doc.slug.as_str()),
                    "duplicate slug '{}' in {subdir}/",
                    doc.slug
                );
                loaded.insert(doc.rel_path.as_str());
            }

            let mut expected = Vec::new();
            let entries = std::fs::read_dir(root.join(subdir))
                .unwrap_or_else(|e| panic!("read {subdir}/ failed: {e}"));
            for entry in entries {
                let entry = entry.unwrap_or_else(|e| panic!("dir entry error: {e}"));
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("md") {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name == "README.md" {
                    continue;
                }
                if only_numbered_adr && !name.starts_with('0') {
                    continue;
                }
                if skip_non_briefs && subdir == "features" && name == "unified.md" {
                    continue;
                }
                expected.push(format!("{subdir}/{name}"));
            }
            expected.sort();
            let missing: Vec<&str> = expected
                .iter()
                .map(String::as_str)
                .filter(|rel| !loaded.contains(rel))
                .collect();
            assert!(
                missing.is_empty(),
                "{subdir}/ files missing from scan_dir_md_docs: {missing:?}"
            );
            assert_eq!(
                docs.len(),
                expected.len(),
                "{subdir}/ doc count mismatch with disk files"
            );
        }
    }

    #[test]
    fn load_grammar_traces_rejects_duplicates_and_oversized_accepted_bytes() {
        let base = std::env::temp_dir().join(format!("srx-site-gram-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let scenarios = base.join("scenarios");
        let _ = std::fs::create_dir_all(&scenarios);

        let dup_yaml = r#"schema: "sharbh.grammar-traces/v1"
disclaimer: "test"
json_schema: "{}"
whitespace_pattern: " "
cases:
  - id: "c1"
    title: "t1"
    summary: "s1"
    input: "abc"
    expected_accepted: true
    expected_accepted_bytes: 3
    verdict_label: "ok"
  - id: "c1"
    title: "t2"
    summary: "s2"
    input: "abc"
    expected_accepted: true
    expected_accepted_bytes: 3
    verdict_label: "ok"
  - id: "c3"
    title: "t3"
    summary: "s3"
    input: "abc"
    expected_accepted: true
    expected_accepted_bytes: 3
    verdict_label: "ok"
"#;
        let _ = std::fs::write(scenarios.join("grammar.yaml"), dup_yaml);
        assert!(super::load_grammar_traces(&base).is_err());

        let oob_yaml = r#"schema: "sharbh.grammar-traces/v1"
disclaimer: "test"
json_schema: "{}"
whitespace_pattern: " "
cases:
  - id: "c1"
    title: "t1"
    summary: "s1"
    input: "abc"
    expected_accepted: true
    expected_accepted_bytes: 9
    verdict_label: "ok"
  - id: "c2"
    title: "t2"
    summary: "s2"
    input: "abc"
    expected_accepted: true
    expected_accepted_bytes: 3
    verdict_label: "ok"
  - id: "c3"
    title: "t3"
    summary: "s3"
    input: "abc"
    expected_accepted: true
    expected_accepted_bytes: 3
    verdict_label: "ok"
"#;
        let _ = std::fs::write(scenarios.join("grammar.yaml"), oob_yaml);
        assert!(super::load_grammar_traces(&base).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn load_trinity_messaging_prefers_narrative_yaml_with_messaging_fallback() {
        let base = std::env::temp_dir().join(format!(
            "srx-site-trinity-msg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let brand = base.join("brand");
        assert!(std::fs::create_dir_all(&brand).is_ok());

        let legacy =
            "trinity:\n  sharbh: \"Legacy S\"\n  shulni: \"Legacy L\"\n  prangri: \"Legacy P\"\n";
        assert!(std::fs::write(brand.join("messaging.yaml"), legacy).is_ok());
        let from_legacy = super::load_trinity_messaging(&base);
        assert!(matches!(
            from_legacy,
            Ok(Some(ref m)) if m.sharbh == "Legacy S" && m.shulni == "Legacy L" && m.prangri == "Legacy P"
        ));

        let narrative = r#"schema_version: 1
owner: "brand/narrative.yaml"
standard: "ASD-STE100 Issue 9"

positioning:
  headline: "Headline."
  tagline: "Tagline."
  subhead: "Subhead."
  audience: "Engineers."
  category_claim: "Category."

maturity:
  stage: "pre_ga"
  available_today_summary: "Summary."
  verify_command: "cargo test"
  next_milestone_summary: "Next."
  web_preview_note: "Note."

cta:
  pre_ga:
    primary_label: "A"
    primary_href: "/a/"
    secondary_label: "B"
    secondary_href: "/b/"
    tertiary_label: "C"
    tertiary_href: "/c/"
  ga:
    primary_label: "A"
    primary_href: "/a/"
    secondary_label: "B"
    secondary_href: "/b/"
    tertiary_label: "C"
    tertiary_href: "/c/"

proof_pillars:
  - id: "p1"
    title: "P1"
    status: "built_today"
    evidence: "e"
    problem: "p."
    mechanism: "m."

trinity:
  sharbh_share_pct: 90
  wings_share_pct: 10
  section_heading: "Wings"
  decoupling_note: "Zero Track B deps (ADR-0009)."
  sharbh: "Nar S"
  shulni: "Nar L"
  prangri: "Nar P"
  wings:
    - id: "sharbh"
      name: "Sharbh"
      code: "srx"
      url: "https://sharbh.dev/"
      repo: "https://github.com/SharbhDev/sharbh"
      role: "Core"
      blurb: "Runtime."

lint_rules:
  banned_hype_terms:
    - "cockpit"
  banned_stale_claims:
    - "old"
"#;
        assert!(std::fs::write(brand.join("narrative.yaml"), narrative).is_ok());
        let from_narrative = super::load_trinity_messaging(&base);
        assert!(matches!(
            from_narrative,
            Ok(Some(ref m)) if m.sharbh == "Nar S" && m.shulni == "Nar L" && m.prangri == "Nar P"
        ));

        let _ = std::fs::remove_dir_all(&base);
    }
}
