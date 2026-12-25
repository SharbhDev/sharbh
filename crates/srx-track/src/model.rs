use crate::json::JsonValue;
use crate::safety::{
    MAX_CACHE_BYTES, MAX_LEDGER_BYTES, atomic_write_nofollow, contains_unsafe_control,
    is_safe_http_header_value, is_safe_rel_subpath, is_valid_owner_repo, is_valid_slug,
    read_file_bounded_nofollow,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const LEDGER_SCHEMA_VERSION: u32 = 1;

fn is_forbidden_ledger_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn validate_ledger_field(field: &str, value: &str) -> Result<(), String> {
    if contains_unsafe_control(value) || value.chars().any(is_forbidden_ledger_char) {
        return Err(format!(
            "invalid {field}: contains forbidden control or invisible characters"
        ));
    }
    Ok(())
}
pub const LEDGER_REL_PATH: &str = "features/ledger.yaml";
pub const UNIFIED_REL_PATH: &str = "features/unified.md";
pub const CACHE_REL_PATH: &str = ".srx/track-cache.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemKind {
    Feature,
    PainPoint,
    FeatureRequest,
    AntiFeature,
}

impl ItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Feature => "feature",
            Self::PainPoint => "pain-point",
            Self::FeatureRequest => "feature-request",
            Self::AntiFeature => "anti-feature",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "feature" | "feat" => Ok(Self::Feature),
            "pain-point" | "pain" | "painpoint" => Ok(Self::PainPoint),
            "feature-request" | "request" | "req" => Ok(Self::FeatureRequest),
            "anti-feature" | "anti" | "antifeature" => Ok(Self::AntiFeature),
            other => Err(format!("unknown item kind: {other}")),
        }
    }

    pub fn id_prefix(self) -> &'static str {
        match self {
            Self::Feature => "FEAT",
            Self::PainPoint => "PAIN",
            Self::FeatureRequest => "REQ",
            Self::AntiFeature => "ANTI",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Feature => 0,
            Self::PainPoint => 1,
            Self::FeatureRequest => 2,
            Self::AntiFeature => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemStatus {
    PendingApproval,
    Approved,
    InProgress,
    Implemented,
    Deferred,
    Rejected,
}

impl ItemStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending-approval",
            Self::Approved => "approved",
            Self::InProgress => "in-progress",
            Self::Implemented => "implemented",
            Self::Deferred => "deferred",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending-approval" | "pending" => Ok(Self::PendingApproval),
            "approved" => Ok(Self::Approved),
            "in-progress" | "inprogress" => Ok(Self::InProgress),
            "implemented" | "done" => Ok(Self::Implemented),
            "deferred" => Ok(Self::Deferred),
            "rejected" => Ok(Self::Rejected),
            other => Err(format!("unknown item status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PollTier {
    Tier1Submodule,
    Tier2Supersede,
    Tier3Foundation,
    Tier4Interop,
    None,
}

impl PollTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tier1Submodule => "tier1-submodule",
            Self::Tier2Supersede => "tier2-supersede",
            Self::Tier3Foundation => "tier3-foundation",
            Self::Tier4Interop => "tier4-interop",
            Self::None => "none",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tier1-submodule" | "tier1" => Ok(Self::Tier1Submodule),
            "tier2-supersede" | "tier2" => Ok(Self::Tier2Supersede),
            "tier3-foundation" | "tier3" => Ok(Self::Tier3Foundation),
            "tier4-interop" | "tier4" => Ok(Self::Tier4Interop),
            "none" | "" => Ok(Self::None),
            other => Err(format!("unknown poll tier: {other}")),
        }
    }

    pub fn priority_rank(self) -> u8 {
        match self {
            Self::Tier1Submodule => 0,
            Self::Tier2Supersede => 1,
            Self::Tier3Foundation => 2,
            Self::Tier4Interop => 3,
            Self::None => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemOrigin {
    Dossier,
    Wishlist,
    Matrix,
    SubmoduleCommit,
    UpstreamRelease,
    UpstreamIssue,
    Manual,
}

impl ItemOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dossier => "dossier",
            Self::Wishlist => "wishlist",
            Self::Matrix => "matrix",
            Self::SubmoduleCommit => "submodule-commit",
            Self::UpstreamRelease => "upstream-release",
            Self::UpstreamIssue => "upstream-issue",
            Self::Manual => "manual",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dossier" => Ok(Self::Dossier),
            "wishlist" => Ok(Self::Wishlist),
            "matrix" => Ok(Self::Matrix),
            "submodule-commit" => Ok(Self::SubmoduleCommit),
            "upstream-release" => Ok(Self::UpstreamRelease),
            "upstream-issue" => Ok(Self::UpstreamIssue),
            "manual" => Ok(Self::Manual),
            other => Err(format!("unknown item origin: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    pub slug: String,
    pub name: String,
    pub track: String,
    pub verdict: String,
    pub license: String,
    pub dossier_path: String,
    pub local_checkout: Option<String>,
    pub upstream_repo: Option<String>,
    pub poll_tier: PollTier,
    pub last_checked_ref: Option<String>,
    pub last_release_tag: Option<String>,
    pub last_polled_at: Option<String>,
}

impl SourceEntry {
    fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("slug", JsonValue::String(self.slug.clone()));
        obj.set("name", JsonValue::String(self.name.clone()));
        obj.set("track", JsonValue::String(self.track.clone()));
        obj.set("verdict", JsonValue::String(self.verdict.clone()));
        obj.set("license", JsonValue::String(self.license.clone()));
        obj.set("dossier_path", JsonValue::String(self.dossier_path.clone()));
        obj.set(
            "local_checkout",
            JsonValue::opt_string(self.local_checkout.as_deref()),
        );
        obj.set(
            "upstream_repo",
            JsonValue::opt_string(self.upstream_repo.as_deref()),
        );
        obj.set(
            "poll_tier",
            JsonValue::String(self.poll_tier.as_str().to_owned()),
        );
        obj.set(
            "last_checked_ref",
            JsonValue::opt_string(self.last_checked_ref.as_deref()),
        );
        obj.set(
            "last_release_tag",
            JsonValue::opt_string(self.last_release_tag.as_deref()),
        );
        obj.set(
            "last_polled_at",
            JsonValue::opt_string(self.last_polled_at.as_deref()),
        );
        obj
    }

    fn from_json(v: &JsonValue) -> Result<Self, String> {
        let slug = v
            .get_str("slug")
            .ok_or_else(|| "source missing 'slug'".to_owned())?
            .to_owned();
        if !is_valid_slug(&slug) {
            return Err(format!("invalid source slug: {slug}"));
        }
        let name = v.get_str("name").unwrap_or(&slug).to_owned();
        let track = v.get_str("track").unwrap_or("Uncategorized").to_owned();
        let verdict = v.get_str("verdict").unwrap_or("Unknown").to_owned();
        let license = v.get_str("license").unwrap_or("Unknown").to_owned();
        let dossier_path = v.get_str("dossier_path").unwrap_or("").to_owned();
        if !dossier_path.is_empty() && !is_safe_rel_subpath(&dossier_path) {
            return Err(format!(
                "invalid dossier_path for source {slug}: {dossier_path}"
            ));
        }
        for (field, val) in [
            ("name", name.as_str()),
            ("track", track.as_str()),
            ("verdict", verdict.as_str()),
            ("license", license.as_str()),
        ] {
            validate_ledger_field(field, val)?;
        }
        let local_checkout = v.get_opt_str("local_checkout");
        if let Some(ref rel) = local_checkout
            && !is_safe_rel_subpath(rel)
        {
            return Err(format!("invalid local_checkout for source {slug}: {rel}"));
        }
        let upstream_repo = v.get_opt_str("upstream_repo");
        if let Some(ref repo) = upstream_repo
            && !is_valid_owner_repo(repo)
        {
            return Err(format!("invalid upstream_repo for source {slug}: {repo}"));
        }
        let poll_tier = PollTier::parse(v.get_str("poll_tier").unwrap_or("none"))?;
        let last_checked_ref = v.get_opt_str("last_checked_ref");
        let last_release_tag = v.get_opt_str("last_release_tag");
        let last_polled_at = v.get_opt_str("last_polled_at");
        for (field, opt) in [
            ("last_checked_ref", last_checked_ref.as_deref()),
            ("last_release_tag", last_release_tag.as_deref()),
            ("last_polled_at", last_polled_at.as_deref()),
        ] {
            if let Some(val) = opt {
                validate_ledger_field(field, val)?;
            }
        }
        Ok(Self {
            slug,
            name,
            track,
            verdict,
            license,
            dossier_path,
            local_checkout,
            upstream_repo,
            poll_tier,
            last_checked_ref,
            last_release_tag,
            last_polled_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedItem {
    pub id: String,
    pub kind: ItemKind,
    pub source_slug: String,
    pub source_name: String,
    pub verdict: String,
    pub domain: String,
    pub title: String,
    pub summary: String,
    pub origin: ItemOrigin,
    pub origin_ref: String,
    pub sharbh_owner: String,
    pub sharbh_spec: String,
    pub status: ItemStatus,
    pub priority: String,
    pub first_seen: String,
    pub last_seen: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub decision_note: Option<String>,
    pub fingerprint: String,
}

impl TrackedItem {
    fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("id", JsonValue::String(self.id.clone()));
        obj.set("kind", JsonValue::String(self.kind.as_str().to_owned()));
        obj.set("source_slug", JsonValue::String(self.source_slug.clone()));
        obj.set("source_name", JsonValue::String(self.source_name.clone()));
        obj.set("verdict", JsonValue::String(self.verdict.clone()));
        obj.set("domain", JsonValue::String(self.domain.clone()));
        obj.set("title", JsonValue::String(self.title.clone()));
        obj.set("summary", JsonValue::String(self.summary.clone()));
        obj.set("origin", JsonValue::String(self.origin.as_str().to_owned()));
        obj.set("origin_ref", JsonValue::String(self.origin_ref.clone()));
        obj.set("sharbh_owner", JsonValue::String(self.sharbh_owner.clone()));
        obj.set("sharbh_spec", JsonValue::String(self.sharbh_spec.clone()));
        obj.set("status", JsonValue::String(self.status.as_str().to_owned()));
        obj.set("priority", JsonValue::String(self.priority.clone()));
        obj.set("first_seen", JsonValue::String(self.first_seen.clone()));
        obj.set("last_seen", JsonValue::String(self.last_seen.clone()));
        obj.set(
            "approved_by",
            JsonValue::opt_string(self.approved_by.as_deref()),
        );
        obj.set(
            "approved_at",
            JsonValue::opt_string(self.approved_at.as_deref()),
        );
        obj.set(
            "decision_note",
            JsonValue::opt_string(self.decision_note.as_deref()),
        );
        obj.set("fingerprint", JsonValue::String(self.fingerprint.clone()));
        obj
    }

    fn from_json(v: &JsonValue) -> Result<Self, String> {
        let id = v
            .get_str("id")
            .ok_or_else(|| "item missing 'id'".to_owned())?
            .to_owned();
        if id.trim().is_empty()
            || id != id.trim()
            || contains_unsafe_control(&id)
            || id.chars().any(is_forbidden_ledger_char)
        {
            return Err(format!("invalid item id: {id}"));
        }
        let kind = ItemKind::parse(
            v.get_str("kind")
                .ok_or_else(|| format!("item {id} missing 'kind'"))?,
        )?;
        let origin = ItemOrigin::parse(v.get_str("origin").unwrap_or("dossier"))?;
        let status = ItemStatus::parse(v.get_str("status").unwrap_or("pending-approval"))?;
        let source_slug = v.get_str("source_slug").unwrap_or("unknown").to_owned();
        if !is_valid_slug(&source_slug) {
            return Err(format!("invalid source_slug for item {id}: {source_slug}"));
        }
        let title = v.get_str("title").unwrap_or("").to_owned();
        validate_ledger_field("title", &title)?;
        let fingerprint = v
            .get_str("fingerprint")
            .map(str::to_owned)
            .unwrap_or_else(|| compute_fingerprint(kind, &source_slug, &title));
        validate_ledger_field("fingerprint", &fingerprint)?;
        Ok(Self {
            id,
            kind,
            source_slug,
            source_name: v.get_str("source_name").unwrap_or("").to_owned(),
            verdict: v.get_str("verdict").unwrap_or("Unknown").to_owned(),
            domain: v
                .get_str("domain")
                .unwrap_or("Ecosystem and Interop")
                .to_owned(),
            title,
            summary: v.get_str("summary").unwrap_or("").to_owned(),
            origin,
            origin_ref: v.get_str("origin_ref").unwrap_or("").to_owned(),
            sharbh_owner: v.get_str("sharbh_owner").unwrap_or("unassigned").to_owned(),
            sharbh_spec: v.get_str("sharbh_spec").unwrap_or("").to_owned(),
            status,
            priority: v.get_str("priority").unwrap_or("medium").to_owned(),
            first_seen: v.get_str("first_seen").unwrap_or("").to_owned(),
            last_seen: v.get_str("last_seen").unwrap_or("").to_owned(),
            approved_by: v.get_opt_str("approved_by"),
            approved_at: v.get_opt_str("approved_at"),
            decision_note: v.get_opt_str("decision_note"),
            fingerprint,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateItem {
    pub kind: ItemKind,
    pub source_slug: String,
    pub source_name: String,
    pub verdict: String,
    pub domain: String,
    pub title: String,
    pub summary: String,
    pub origin: ItemOrigin,
    pub origin_ref: String,
    pub sharbh_owner: String,
    pub sharbh_spec: String,
    pub initial_status: ItemStatus,
    pub priority: String,
    pub approved_by: Option<String>,
    pub decision_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub schema_version: u32,
    pub sources: Vec<SourceEntry>,
    pub items: Vec<TrackedItem>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

impl Ledger {
    pub fn new() -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            sources: Vec::new(),
            items: Vec::new(),
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let text = read_file_bounded_nofollow(path, MAX_LEDGER_BYTES)?;
        let root = crate::yaml::parse_yaml(&text)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
        if !matches!(root, JsonValue::Object(_)) {
            return Err(format!(
                "invalid ledger root in {}: expected mapping object",
                path.display()
            ));
        }
        let schema_raw = root
            .get_u64("schema_version")
            .ok_or_else(|| format!("missing or invalid schema_version in {}", path.display()))?;
        if schema_raw != u64::from(LEDGER_SCHEMA_VERSION) {
            return Err(format!(
                "unsupported ledger schema_version {schema_raw} (expected {LEDGER_SCHEMA_VERSION})"
            ));
        }
        let schema_version = LEDGER_SCHEMA_VERSION;
        let mut sources = Vec::new();
        if let Some(val) = root.get("sources") {
            let Some(arr) = val.as_array() else {
                return Err(format!(
                    "invalid 'sources' in {}: expected array",
                    path.display()
                ));
            };
            let mut seen_slugs = std::collections::BTreeSet::new();
            for entry in arr {
                let src = SourceEntry::from_json(entry)?;
                if !seen_slugs.insert(src.slug.clone()) {
                    return Err(format!("duplicate source slug in ledger: {}", src.slug));
                }
                sources.push(src);
            }
        }
        let mut items = Vec::new();
        if let Some(val) = root.get("items") {
            let Some(arr) = val.as_array() else {
                return Err(format!(
                    "invalid 'items' in {}: expected array",
                    path.display()
                ));
            };
            let mut seen_ids = std::collections::BTreeSet::new();
            for entry in arr {
                let item = TrackedItem::from_json(entry)?;
                if !seen_ids.insert(item.id.clone()) {
                    return Err(format!("duplicate item id in ledger: {}", item.id));
                }
                items.push(item);
            }
        }
        Ok(Self {
            schema_version,
            sources,
            items,
        })
    }

    pub fn save_to_path(&mut self, path: &Path) -> Result<(), String> {
        self.sort_canonical();
        let mut root = JsonValue::empty_object();
        root.set(
            "schema_version",
            JsonValue::Int(i64::from(self.schema_version)),
        );
        root.set(
            "sources",
            JsonValue::Array(self.sources.iter().map(SourceEntry::to_json).collect()),
        );
        root.set(
            "items",
            JsonValue::Array(self.items.iter().map(TrackedItem::to_json).collect()),
        );
        atomic_write_nofollow(path, crate::yaml::to_yaml_pretty(&root).as_bytes(), false)
    }

    pub fn sort_canonical(&mut self) {
        self.sources.sort_by(|a, b| a.slug.cmp(&b.slug));
        self.items.sort_by(|a, b| {
            a.kind
                .rank()
                .cmp(&b.kind.rank())
                .then_with(|| a.source_slug.cmp(&b.source_slug))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    /// Upsert source metadata while preserving poll checkpoints.
    pub fn upsert_source(&mut self, incoming: SourceEntry) {
        if let Some(existing) = self.sources.iter_mut().find(|s| s.slug == incoming.slug) {
            existing.name = incoming.name;
            existing.track = incoming.track;
            existing.verdict = incoming.verdict;
            existing.license = incoming.license;
            existing.dossier_path = incoming.dossier_path;
            existing.local_checkout = incoming.local_checkout;
            if incoming.upstream_repo.is_some() {
                existing.upstream_repo = incoming.upstream_repo;
            }
            existing.poll_tier = incoming.poll_tier;
        } else {
            self.sources.push(incoming);
        }
    }

    /// Upsert item by fingerprint without overwriting maintainer decisions or status.
    /// Returns `Some(id)` when a new item was inserted, or `None` when updated in place.
    pub fn upsert_item(&mut self, candidate: CandidateItem, today: &str) -> Option<String> {
        let fp = compute_fingerprint(candidate.kind, &candidate.source_slug, &candidate.title);
        if let Some(existing) = self.items.iter_mut().find(|it| it.fingerprint == fp) {
            existing.last_seen = today.to_owned();
            if !candidate.origin_ref.is_empty() {
                existing.origin_ref = candidate.origin_ref;
            }
            if !candidate.summary.is_empty() {
                existing.summary = candidate.summary;
            }
            existing.source_name = candidate.source_name;
            existing.verdict = candidate.verdict;
            return None;
        }

        let id = self.next_id(candidate.kind, &candidate.source_slug);
        let approved_at = candidate.approved_by.as_ref().map(|_| today.to_owned());
        self.items.push(TrackedItem {
            id: id.clone(),
            kind: candidate.kind,
            source_slug: candidate.source_slug,
            source_name: candidate.source_name,
            verdict: candidate.verdict,
            domain: candidate.domain,
            title: candidate.title,
            summary: candidate.summary,
            origin: candidate.origin,
            origin_ref: candidate.origin_ref,
            sharbh_owner: candidate.sharbh_owner,
            sharbh_spec: candidate.sharbh_spec,
            status: candidate.initial_status,
            priority: candidate.priority,
            first_seen: today.to_owned(),
            last_seen: today.to_owned(),
            approved_by: candidate.approved_by,
            approved_at,
            decision_note: candidate.decision_note,
            fingerprint: fp,
        });
        Some(id)
    }

    fn next_id(&self, kind: ItemKind, slug: &str) -> String {
        let slug_key = sanitize_id_slug(slug);
        let prefix = format!("{}-{slug_key}-", kind.id_prefix());
        let mut max_num = 0u32;
        for item in &self.items {
            if let Some(rest) = item.id.strip_prefix(&prefix)
                && let Ok(n) = rest.parse::<u32>()
                && n > max_num
            {
                max_num = n;
            }
        }
        format!("{prefix}{:03}", max_num.saturating_add(1))
    }
}

pub fn sanitize_id_slug(slug: &str) -> String {
    let mut out = String::with_capacity(slug.len());
    for ch in slug.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

pub fn normalize_for_fingerprint(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_space = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    out.trim().to_owned()
}

/// 64-bit FNV-1a hex fingerprint for stable deduplication.
pub fn compute_fingerprint(kind: ItemKind, source_slug: &str, title: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0100_0000_01b3;
    let normalized = normalize_for_fingerprint(title);
    for segment in [kind.as_str(), "|", source_slug, "|", normalized.as_str()] {
        for b in segment.as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(prime);
        }
    }
    format!("{hash:016x}")
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoCacheEntry {
    pub etag_releases: Option<String>,
    pub etag_issues_req: Option<String>,
    pub etag_issues_pain: Option<String>,
    pub last_polled_epoch: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PollCache {
    pub repos: BTreeMap<String, RepoCacheEntry>,
}

impl PollCache {
    pub fn load_from_path(path: &Path) -> Self {
        let Ok(text) = read_file_bounded_nofollow(path, MAX_CACHE_BYTES) else {
            return Self::default();
        };
        let Ok(root) = JsonValue::parse(&text) else {
            return Self::default();
        };
        let mut repos = BTreeMap::new();
        if let Some(entries) = root.get_object("repos") {
            for (repo, val) in entries {
                if !is_valid_owner_repo(repo) {
                    continue;
                }
                let etag_releases = val
                    .get_opt_str("etag_releases")
                    .filter(|t| is_safe_http_header_value(t, 256));
                let etag_issues_req = val
                    .get_opt_str("etag_issues_req")
                    .filter(|t| is_safe_http_header_value(t, 256));
                let etag_issues_pain = val
                    .get_opt_str("etag_issues_pain")
                    .filter(|t| is_safe_http_header_value(t, 256));
                repos.insert(
                    repo.clone(),
                    RepoCacheEntry {
                        etag_releases,
                        etag_issues_req,
                        etag_issues_pain,
                        last_polled_epoch: val.get_u64("last_polled_epoch").unwrap_or(0),
                    },
                );
            }
        }
        Self { repos }
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        let mut repos_obj = JsonValue::empty_object();
        for (repo, entry) in &self.repos {
            let mut item = JsonValue::empty_object();
            item.set(
                "etag_releases",
                JsonValue::opt_string(entry.etag_releases.as_deref()),
            );
            item.set(
                "etag_issues_req",
                JsonValue::opt_string(entry.etag_issues_req.as_deref()),
            );
            item.set(
                "etag_issues_pain",
                JsonValue::opt_string(entry.etag_issues_pain.as_deref()),
            );
            item.set(
                "last_polled_epoch",
                JsonValue::Int(i64::try_from(entry.last_polled_epoch).unwrap_or(i64::MAX)),
            );
            repos_obj.set(repo, item);
        }
        let mut root = JsonValue::empty_object();
        root.set("repos", repos_obj);
        atomic_write_nofollow(path, root.to_pretty_string().as_bytes(), true)
    }
}

/// Return current UTC unix epoch seconds.
pub fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Return current UTC date as `YYYY-MM-DD` without external crates.
pub fn today_utc() -> String {
    let secs = current_epoch_secs() as i64;
    let days = secs.div_euclid(86_400);
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_and_item_from_json_reject_dossier_traversal_invisibles_and_padded_ids() {
        let mut bad_src = JsonValue::empty_object();
        bad_src.set("slug", JsonValue::String("demo".to_owned()));
        bad_src.set(
            "dossier_path",
            JsonValue::String("../etc/passwd".to_owned()),
        );
        assert!(SourceEntry::from_json(&bad_src).is_err());

        let mut tag_src = JsonValue::empty_object();
        tag_src.set("slug", JsonValue::String("demo".to_owned()));
        tag_src.set("name", JsonValue::String("Demo\u{E0041}".to_owned()));
        assert!(SourceEntry::from_json(&tag_src).is_err());

        let mut padded_item = JsonValue::empty_object();
        padded_item.set("id", JsonValue::String(" FEAT-DEMO-001 ".to_owned()));
        padded_item.set("kind", JsonValue::String("feature".to_owned()));
        padded_item.set("source_slug", JsonValue::String("demo".to_owned()));
        assert!(TrackedItem::from_json(&padded_item).is_err());

        let mut tag_item = JsonValue::empty_object();
        tag_item.set("id", JsonValue::String("FEAT-DEMO-001".to_owned()));
        tag_item.set("kind", JsonValue::String("feature".to_owned()));
        tag_item.set("source_slug", JsonValue::String("demo".to_owned()));
        tag_item.set("title", JsonValue::String("Clean\u{202E}title".to_owned()));
        assert!(TrackedItem::from_json(&tag_item).is_err());
    }
}
