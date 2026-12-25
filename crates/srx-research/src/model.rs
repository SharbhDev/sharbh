use crate::json::JsonValue;
use crate::policy::{find_shallow_prose_issue, find_ste_violation, validate_grade};
use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CATALOG_SCHEMA: &str = "sharbh.research-catalog/v1";
pub const RECEIPT_SCHEMA: &str = "sharbh.research-receipt/v1";
pub const CATALOG_REL_PATH: &str = "research/catalog.yaml";
pub const RECEIPTS_REL_PATH: &str = "research/receipts.jsonl";
pub const PAPERS_YAML_REL_PATH: &str = "research/papers.yaml";
pub const BIBTEX_REL_PATH: &str = "research/references.bib";
pub const README_REL_PATH: &str = "research/README.md";
pub const PROTOCOL_REL_PATH: &str = "research/protocol.md";
pub const CACHE_DIR_REL_PATH: &str = ".srx/research-cache";
pub const CACHE_INDEX_REL_PATH: &str = ".srx/research-cache/index.json";
pub const LEDGER_REL_PATH: &str = ".srx/research-ledger.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustTier {
    T1,
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,
    T0,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
            Self::T4 => "T4",
            Self::T5 => "T5",
            Self::T6 => "T6",
            Self::T7 => "T7",
            Self::T0 => "T0",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "T1" => Ok(Self::T1),
            "T2" => Ok(Self::T2),
            "T3" => Ok(Self::T3),
            "T4" => Ok(Self::T4),
            "T5" => Ok(Self::T5),
            "T6" => Ok(Self::T6),
            "T7" => Ok(Self::T7),
            "T0" => Ok(Self::T0),
            other => Err(format!("invalid trust_tier: {other}")),
        }
    }

    pub fn default_grade(self) -> Option<GradeConfidence> {
        match self {
            Self::T1 => Some(GradeConfidence::High),
            Self::T2 => Some(GradeConfidence::Moderate),
            Self::T3 | Self::T4 | Self::T5 => Some(GradeConfidence::Low),
            Self::T6 => Some(GradeConfidence::VeryLow),
            Self::T7 | Self::T0 => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adjudication {
    PeerReviewed,
    Preprint,
    StandardsRfc,
    MaintainerAdjudicated,
    ReproducedThirdParty,
    OpenWithReproduction,
    Disputed,
    Withdrawn,
}

impl Adjudication {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PeerReviewed => "peer-reviewed",
            Self::Preprint => "preprint",
            Self::StandardsRfc => "standards-rfc",
            Self::MaintainerAdjudicated => "maintainer-adjudicated",
            Self::ReproducedThirdParty => "reproduced-third-party",
            Self::OpenWithReproduction => "open-with-reproduction",
            Self::Disputed => "disputed",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "peer-reviewed" => Ok(Self::PeerReviewed),
            "preprint" => Ok(Self::Preprint),
            "standards-rfc" => Ok(Self::StandardsRfc),
            "maintainer-adjudicated" => Ok(Self::MaintainerAdjudicated),
            "reproduced-third-party" => Ok(Self::ReproducedThirdParty),
            "open-with-reproduction" => Ok(Self::OpenWithReproduction),
            "disputed" => Ok(Self::Disputed),
            "withdrawn" => Ok(Self::Withdrawn),
            other => Err(format!("invalid adjudication: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Active,
    Superseded,
    Frozen,
    Retired,
    Retracted,
}

impl Liveness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::Frozen => "frozen",
            Self::Retired => "retired",
            Self::Retracted => "retracted",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "active" => Ok(Self::Active),
            "superseded" => Ok(Self::Superseded),
            "frozen" => Ok(Self::Frozen),
            "retired" => Ok(Self::Retired),
            "retracted" => Ok(Self::Retracted),
            other => Err(format!("invalid liveness: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GradeConfidence {
    VeryLow,
    Low,
    Moderate,
    High,
}

impl GradeConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Moderate => "moderate",
            Self::Low => "low",
            Self::VeryLow => "very-low",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "high" => Ok(Self::High),
            "moderate" => Ok(Self::Moderate),
            "low" => Ok(Self::Low),
            "very-low" => Ok(Self::VeryLow),
            other => Err(format!("invalid grade_confidence: {other}")),
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::VeryLow => 0,
            Self::Low => 1,
            Self::Moderate => 2,
            Self::High => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharbhRelation {
    Adopt,
    Validate,
    Threat,
    Counterpoint,
    Baseline,
}

impl SharbhRelation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Adopt => "adopt",
            Self::Validate => "validate",
            Self::Threat => "threat",
            Self::Counterpoint => "counterpoint",
            Self::Baseline => "baseline",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "adopt" => Ok(Self::Adopt),
            "validate" => Ok(Self::Validate),
            "threat" => Ok(Self::Threat),
            "counterpoint" => Ok(Self::Counterpoint),
            "baseline" => Ok(Self::Baseline),
            other => Err(format!("invalid relation: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceChannel {
    Arxiv,
    Doi,
    OpenReview,
    IetfRfc,
    Proceedings,
    TechReport,
}

impl SourceChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arxiv => "arxiv",
            Self::Doi => "doi",
            Self::OpenReview => "openreview",
            Self::IetfRfc => "ietf-rfc",
            Self::Proceedings => "proceedings",
            Self::TechReport => "techreport",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "arxiv" => Ok(Self::Arxiv),
            "doi" => Ok(Self::Doi),
            "openreview" => Ok(Self::OpenReview),
            "ietf-rfc" => Ok(Self::IetfRfc),
            "proceedings" => Ok(Self::Proceedings),
            "techreport" => Ok(Self::TechReport),
            other => Err(format!("invalid channel: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    pub slug: String,
    pub title: String,
    pub specs: Vec<String>,
    pub adrs: Vec<String>,
    pub components: Vec<String>,
    pub scope: String,
    pub axes: Vec<String>,
}

impl DomainSpec {
    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let slug = req_str(val, "slug", "domain")?;
        crate::fetch::validate_domain_slug(&slug)?;
        Ok(Self {
            slug,
            title: req_str(val, "title", "domain")?,
            specs: val.get_string_vec("specs"),
            adrs: val.get_string_vec("adrs"),
            components: val.get_string_vec("components"),
            scope: req_str(val, "scope", "domain")?,
            axes: val.get_string_vec("axes"),
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("slug", JsonValue::String(self.slug.clone()));
        obj.set("title", JsonValue::String(self.title.clone()));
        obj.set("specs", JsonValue::string_array(&self.specs));
        obj.set("adrs", JsonValue::string_array(&self.adrs));
        obj.set("components", JsonValue::string_array(&self.components));
        obj.set("scope", JsonValue::String(self.scope.clone()));
        obj.set("axes", JsonValue::string_array(&self.axes));
        obj
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweptWindow {
    pub from: String,
    pub to: String,
    pub run: String,
    pub battery: String,
    pub domains: Vec<String>,
    pub hits_evaluated: u64,
    pub admitted: u64,
    pub rejected: u64,
    pub notes: String,
}

impl SweptWindow {
    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        Ok(Self {
            from: req_str(val, "from", "swept")?,
            to: req_str(val, "to", "swept")?,
            run: req_str(val, "run", "swept")?,
            battery: req_str(val, "battery", "swept")?,
            domains: val.get_string_vec("domains"),
            hits_evaluated: val.get_u64("hits_evaluated").unwrap_or(0),
            admitted: val.get_u64("admitted").unwrap_or(0),
            rejected: val.get_u64("rejected").unwrap_or(0),
            notes: val.get_str("notes").unwrap_or("").to_owned(),
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("from", JsonValue::String(self.from.clone()));
        obj.set("to", JsonValue::String(self.to.clone()));
        obj.set("run", JsonValue::String(self.run.clone()));
        obj.set("battery", JsonValue::String(self.battery.clone()));
        obj.set("domains", JsonValue::string_array(&self.domains));
        obj.set("hits_evaluated", JsonValue::Int(self.hits_evaluated as i64));
        obj.set("admitted", JsonValue::Int(self.admitted as i64));
        obj.set("rejected", JsonValue::Int(self.rejected as i64));
        obj.set("notes", JsonValue::String(self.notes.clone()));
        obj
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCard {
    pub id: String,
    pub claim: String,
    pub evidence: String,
    pub sharbh_implication: String,
    pub target_artifact: String,
}

impl ClaimCard {
    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        Ok(Self {
            id: req_str(val, "id", "claim")?,
            claim: req_str(val, "claim", "claim")?,
            evidence: req_str(val, "evidence", "claim")?,
            sharbh_implication: req_str(val, "sharbh_implication", "claim")?,
            target_artifact: req_str(val, "target_artifact", "claim")?,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("id", JsonValue::String(self.id.clone()));
        obj.set("claim", JsonValue::String(self.claim.clone()));
        obj.set("evidence", JsonValue::String(self.evidence.clone()));
        obj.set(
            "sharbh_implication",
            JsonValue::String(self.sharbh_implication.clone()),
        );
        obj.set(
            "target_artifact",
            JsonValue::String(self.target_artifact.clone()),
        );
        obj
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperRecord {
    pub canonical_id: String,
    pub pinned_id: String,
    pub channel: SourceChannel,
    pub title: String,
    pub authors: Vec<String>,
    pub published: String,
    pub venue: String,
    pub peer_reviewed: bool,
    pub primary_category: String,
    pub abs_url: String,
    pub pdf_url: Option<String>,
    pub doi: Option<String>,
    pub code_url: Option<String>,
    pub domain: String,
    pub subdomain: String,
    pub sharbh_components: Vec<String>,
    pub target_artifacts: Vec<String>,
    pub relation: SharbhRelation,
    pub trust_tier: TrustTier,
    pub adjudication: Adjudication,
    pub liveness: Liveness,
    pub grade_confidence: GradeConfidence,
    pub confidence_domains: Vec<String>,
    pub summary: String,
    pub claims: Vec<ClaimCard>,
    pub limitations: String,
    pub cache_pdf_sha256: Option<String>,
    pub cache_text_sha256: Option<String>,
    pub admitted_on: String,
}

impl PaperRecord {
    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let canonical_id = req_str(val, "canonical_id", "paper")?;
        let ctx = format!("paper({canonical_id})");
        let claims_raw = val.get_array("claims").unwrap_or(&[]);
        let mut claims = Vec::with_capacity(claims_raw.len());
        for c in claims_raw {
            claims.push(ClaimCard::from_json(c)?);
        }

        Ok(Self {
            canonical_id,
            pinned_id: req_str(val, "pinned_id", &ctx)?,
            channel: SourceChannel::parse(&req_str(val, "channel", &ctx)?)?,
            title: req_str(val, "title", &ctx)?,
            authors: val.get_string_vec("authors"),
            published: req_str(val, "published", &ctx)?,
            venue: req_str(val, "venue", &ctx)?,
            peer_reviewed: val.get_bool("peer_reviewed").unwrap_or(false),
            primary_category: val.get_str("primary_category").unwrap_or("").to_owned(),
            abs_url: req_str(val, "abs_url", &ctx)?,
            pdf_url: val.get_opt_str("pdf_url"),
            doi: val.get_opt_str("doi"),
            code_url: val.get_opt_str("code_url"),
            domain: req_str(val, "domain", &ctx)?,
            subdomain: val.get_str("subdomain").unwrap_or("general").to_owned(),
            sharbh_components: val.get_string_vec("sharbh_components"),
            target_artifacts: val.get_string_vec("target_artifacts"),
            relation: SharbhRelation::parse(&req_str(val, "relation", &ctx)?)?,
            trust_tier: TrustTier::parse(&req_str(val, "trust_tier", &ctx)?)?,
            adjudication: Adjudication::parse(&req_str(val, "adjudication", &ctx)?)?,
            liveness: Liveness::parse(&req_str(val, "liveness", &ctx)?)?,
            grade_confidence: GradeConfidence::parse(&req_str(val, "grade_confidence", &ctx)?)?,
            confidence_domains: val.get_string_vec("confidence_domains"),
            summary: req_str(val, "summary", &ctx)?,
            claims,
            limitations: val.get_str("limitations").unwrap_or("").to_owned(),
            cache_pdf_sha256: val.get_opt_str("cache_pdf_sha256"),
            cache_text_sha256: val.get_opt_str("cache_text_sha256"),
            admitted_on: req_str(val, "admitted_on", &ctx)?,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("canonical_id", JsonValue::String(self.canonical_id.clone()));
        obj.set("pinned_id", JsonValue::String(self.pinned_id.clone()));
        obj.set(
            "channel",
            JsonValue::String(self.channel.as_str().to_owned()),
        );
        obj.set("title", JsonValue::String(self.title.clone()));
        obj.set("authors", JsonValue::string_array(&self.authors));
        obj.set("published", JsonValue::String(self.published.clone()));
        obj.set("venue", JsonValue::String(self.venue.clone()));
        obj.set("peer_reviewed", JsonValue::Bool(self.peer_reviewed));
        obj.set(
            "primary_category",
            JsonValue::String(self.primary_category.clone()),
        );
        obj.set("abs_url", JsonValue::String(self.abs_url.clone()));
        obj.set("pdf_url", JsonValue::opt_string(self.pdf_url.as_deref()));
        obj.set("doi", JsonValue::opt_string(self.doi.as_deref()));
        obj.set("code_url", JsonValue::opt_string(self.code_url.as_deref()));
        obj.set("domain", JsonValue::String(self.domain.clone()));
        obj.set("subdomain", JsonValue::String(self.subdomain.clone()));
        obj.set(
            "sharbh_components",
            JsonValue::string_array(&self.sharbh_components),
        );
        obj.set(
            "target_artifacts",
            JsonValue::string_array(&self.target_artifacts),
        );
        obj.set(
            "relation",
            JsonValue::String(self.relation.as_str().to_owned()),
        );
        obj.set(
            "trust_tier",
            JsonValue::String(self.trust_tier.as_str().to_owned()),
        );
        obj.set(
            "adjudication",
            JsonValue::String(self.adjudication.as_str().to_owned()),
        );
        obj.set(
            "liveness",
            JsonValue::String(self.liveness.as_str().to_owned()),
        );
        obj.set(
            "grade_confidence",
            JsonValue::String(self.grade_confidence.as_str().to_owned()),
        );
        obj.set(
            "confidence_domains",
            JsonValue::string_array(&self.confidence_domains),
        );
        obj.set("summary", JsonValue::String(self.summary.clone()));
        obj.set(
            "claims",
            JsonValue::Array(self.claims.iter().map(ClaimCard::to_json).collect()),
        );
        obj.set("limitations", JsonValue::String(self.limitations.clone()));
        obj.set(
            "cache_pdf_sha256",
            JsonValue::opt_string(self.cache_pdf_sha256.as_deref()),
        );
        obj.set(
            "cache_text_sha256",
            JsonValue::opt_string(self.cache_text_sha256.as_deref()),
        );
        obj.set("admitted_on", JsonValue::String(self.admitted_on.clone()));
        obj
    }

    pub fn bibtex_key(&self) -> String {
        let mut raw = String::new();
        for ch in self.canonical_id.chars() {
            if ch.is_ascii_alphanumeric() {
                raw.push(ch.to_ascii_lowercase());
            } else {
                raw.push('_');
            }
        }
        format!("srx_{}", raw.trim_matches('_'))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedRecord {
    pub canonical_id: String,
    pub title: String,
    pub url: String,
    pub source_domain: String,
    pub reason_code: String,
    pub reason: String,
    pub evaluated_on: String,
}

impl RejectedRecord {
    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        Ok(Self {
            canonical_id: req_str(val, "canonical_id", "rejected")?,
            title: req_str(val, "title", "rejected")?,
            url: req_str(val, "url", "rejected")?,
            source_domain: req_str(val, "source_domain", "rejected")?,
            reason_code: req_str(val, "reason_code", "rejected")?,
            reason: req_str(val, "reason", "rejected")?,
            evaluated_on: req_str(val, "evaluated_on", "rejected")?,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("canonical_id", JsonValue::String(self.canonical_id.clone()));
        obj.set("title", JsonValue::String(self.title.clone()));
        obj.set("url", JsonValue::String(self.url.clone()));
        obj.set(
            "source_domain",
            JsonValue::String(self.source_domain.clone()),
        );
        obj.set("reason_code", JsonValue::String(self.reason_code.clone()));
        obj.set("reason", JsonValue::String(self.reason.clone()));
        obj.set("evaluated_on", JsonValue::String(self.evaluated_on.clone()));
        obj
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    pub schema: String,
    pub updated: String,
    pub domains: Vec<DomainSpec>,
    pub swept: Vec<SweptWindow>,
    pub papers: Vec<PaperRecord>,
    pub rejected: Vec<RejectedRecord>,
}

impl Catalog {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text =
            crate::fetch::read_bounded_utf8_nofollow(path, crate::fetch::MAX_RESEARCH_DOC_BYTES)?;
        let val = crate::yaml::parse_yaml(&text)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
        Self::from_json(&val)
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let schema = req_str(val, "schema", "catalog")?;
        let updated = req_str(val, "updated", "catalog")?;

        let mut domains = Vec::new();
        for item in val.get_array("domains").unwrap_or(&[]) {
            domains.push(DomainSpec::from_json(item)?);
        }

        let mut swept = Vec::new();
        for item in val.get_array("swept").unwrap_or(&[]) {
            swept.push(SweptWindow::from_json(item)?);
        }

        let mut papers = Vec::new();
        for item in val.get_array("papers").unwrap_or(&[]) {
            papers.push(PaperRecord::from_json(item)?);
        }

        let mut rejected = Vec::new();
        for item in val.get_array("rejected").unwrap_or(&[]) {
            rejected.push(RejectedRecord::from_json(item)?);
        }

        Ok(Self {
            schema,
            updated,
            domains,
            swept,
            papers,
            rejected,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("schema", JsonValue::String(self.schema.clone()));
        obj.set("updated", JsonValue::String(self.updated.clone()));
        obj.set(
            "domains",
            JsonValue::Array(self.domains.iter().map(DomainSpec::to_json).collect()),
        );
        obj.set(
            "swept",
            JsonValue::Array(self.swept.iter().map(SweptWindow::to_json).collect()),
        );
        obj.set(
            "papers",
            JsonValue::Array(self.papers.iter().map(PaperRecord::to_json).collect()),
        );
        obj.set(
            "rejected",
            JsonValue::Array(self.rejected.iter().map(RejectedRecord::to_json).collect()),
        );
        obj
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let content = crate::yaml::to_yaml_pretty(&self.to_json());
        crate::fetch::write_file_atomic(path, content.as_bytes())
    }

    pub fn admit_paper(&mut self, root: &Path, paper: PaperRecord) -> Result<(), String> {
        if self
            .papers
            .iter()
            .any(|p| p.canonical_id == paper.canonical_id)
        {
            return Err(format!(
                "paper `{}` is already admitted",
                paper.canonical_id
            ));
        }
        let norm_title = normalize_title_key(&paper.title);
        if !norm_title.is_empty()
            && let Some(existing) = self
                .papers
                .iter()
                .find(|p| normalize_title_key(&p.title) == norm_title)
        {
            return Err(format!(
                "paper `{}` duplicates normalized title of `{}`",
                paper.canonical_id, existing.canonical_id
            ));
        }
        if self
            .rejected
            .iter()
            .any(|r| r.canonical_id == paper.canonical_id)
        {
            return Err(format!(
                "paper `{}` is already present in rejected ledger",
                paper.canonical_id
            ));
        }
        if !self.domains.iter().any(|d| d.slug == paper.domain) {
            return Err(format!(
                "paper `{}` uses unregistered domain `{}`",
                paper.canonical_id, paper.domain
            ));
        }
        if matches!(
            paper.trust_tier,
            TrustTier::T0 | TrustTier::T6 | TrustTier::T7
        ) {
            return Err(format!(
                "paper `{}` cannot use sole anchor tier `{}`",
                paper.canonical_id,
                paper.trust_tier.as_str()
            ));
        }
        validate_grade(
            paper.trust_tier,
            paper.grade_confidence,
            &paper.confidence_domains,
        )
        .map_err(|msg| format!("paper `{}`: {msg}", paper.canonical_id))?;
        if paper.claims.is_empty() {
            return Err(format!("paper `{}` has zero claims", paper.canonical_id));
        }
        if let Some(issue) = find_shallow_prose_issue(&paper.summary) {
            return Err(format!("paper `{}` summary: {issue}", paper.canonical_id));
        }
        if let Some(term) = find_ste_violation(&paper.summary) {
            return Err(format!(
                "paper `{}` summary contains forbidden STE term `{term}`",
                paper.canonical_id
            ));
        }
        if !paper.limitations.is_empty()
            && let Some(term) = find_ste_violation(&paper.limitations)
        {
            return Err(format!(
                "paper `{}` limitations contains forbidden STE term `{term}`",
                paper.canonical_id
            ));
        }
        for artifact in &paper.target_artifacts {
            validate_target_artifact_rel_path(artifact)
                .map_err(|msg| format!("paper `{}`: {msg}", paper.canonical_id))?;
            if !root.join(artifact).exists() {
                return Err(format!(
                    "paper `{}` references missing artifact `{artifact}`",
                    paper.canonical_id
                ));
            }
        }
        for c in &paper.claims {
            if c.claim.trim().is_empty()
                || c.evidence.trim().is_empty()
                || c.sharbh_implication.trim().is_empty()
            {
                return Err(format!(
                    "paper `{}` claim `{}` has empty required field",
                    paper.canonical_id, c.id
                ));
            }
            for (field, val) in [
                ("claim", &c.claim),
                ("evidence", &c.evidence),
                ("sharbh_implication", &c.sharbh_implication),
            ] {
                if let Some(issue) = find_shallow_prose_issue(val) {
                    return Err(format!(
                        "paper `{}` claim `{}` {field}: {issue}",
                        paper.canonical_id, c.id
                    ));
                }
                if let Some(term) = find_ste_violation(val) {
                    return Err(format!(
                        "paper `{}` claim `{}` {field} contains forbidden STE term `{term}`",
                        paper.canonical_id, c.id
                    ));
                }
            }
            validate_target_artifact_rel_path(&c.target_artifact)
                .map_err(|msg| format!("paper `{}` claim `{}`: {msg}", paper.canonical_id, c.id))?;
            if !root.join(&c.target_artifact).exists() {
                return Err(format!(
                    "paper `{}` claim `{}` references missing artifact `{}`",
                    paper.canonical_id, c.id, c.target_artifact
                ));
            }
        }
        self.papers.push(paper);
        self.updated = today_utc();
        Ok(())
    }

    pub fn reject_paper(&mut self, rec: RejectedRecord) -> Result<(), String> {
        if self
            .papers
            .iter()
            .any(|p| p.canonical_id == rec.canonical_id)
        {
            return Err(format!(
                "id `{}` is already admitted in papers",
                rec.canonical_id
            ));
        }
        if self
            .rejected
            .iter()
            .any(|r| r.canonical_id == rec.canonical_id)
        {
            return Err(format!(
                "id `{}` is already present in rejected ledger",
                rec.canonical_id
            ));
        }
        self.rejected.push(rec);
        self.updated = today_utc();
        Ok(())
    }

    pub fn record_sweep(&mut self, mut window: SweptWindow) -> Result<(), String> {
        if !matches!(window.battery.as_str(), "full" | "targeted" | "seed") {
            return Err(format!(
                "invalid sweep battery `{}`; expected full, targeted, or seed",
                window.battery
            ));
        }
        let known: HashSet<&str> = self.domains.iter().map(|d| d.slug.as_str()).collect();
        if window.domains.len() == 1 && window.domains[0] == "all" {
            window.domains = self.domains.iter().map(|d| d.slug.clone()).collect();
        } else {
            if window.domains.is_empty() {
                return Err("sweep must specify at least one domain or `all`".to_owned());
            }
            for d in &window.domains {
                if !known.contains(d.as_str()) {
                    return Err(format!("sweep references unregistered domain `{d}`"));
                }
            }
        }
        if !window.notes.is_empty()
            && let Some(term) = find_ste_violation(&window.notes)
        {
            return Err(format!("sweep notes contains forbidden STE term `{term}`"));
        }
        self.swept.push(window);
        self.updated = today_utc();
        Ok(())
    }
}

fn req_str(val: &JsonValue, key: &str, ctx: &str) -> Result<String, String> {
    val.get_str(key)
        .map(str::to_owned)
        .ok_or_else(|| format!("{ctx}: missing string field `{key}`"))
}

pub fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format current UTC timestamp as `YYYY-MM-DDTHH:MM:SSZ` without external crates.
pub fn now_utc_iso() -> String {
    let secs = current_epoch_secs();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Format current UTC date as `YYYY-MM-DD`.
pub fn today_utc() -> String {
    let secs = current_epoch_secs();
    let (year, month, day) = civil_from_days((secs / 86_400) as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian calendar).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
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
    (year, m as u32, d as u32)
}

fn validate_target_artifact_rel_path(artifact: &str) -> Result<(), String> {
    if artifact.trim().is_empty()
        || artifact.len() > 512
        || artifact.starts_with('/')
        || artifact.starts_with('\\')
        || artifact.contains(':')
        || artifact
            .chars()
            .any(|c| c.is_control() || crate::fetch::is_invisible_format(c))
    {
        return Err(format!("invalid target artifact path `{artifact}`"));
    }
    let path = Path::new(artifact);
    if path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(format!(
            "target artifact path must be repo-relative without traversal: `{artifact}`"
        ));
    }
    Ok(())
}

/// Convert a paper ID into a filesystem-safe lowercase stem.
pub fn safe_slug(input: &str) -> String {
    const MAX_SLUG_BYTES: usize = 128;
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in input.chars() {
        if out.len() >= MAX_SLUG_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch == '.' && !out.is_empty() && !out.ends_with('.') && !prev_dash {
            out.push('.');
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "item".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Normalize a paper title for cross-channel duplicate detection.
pub fn normalize_title_key(title: &str) -> String {
    title
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod model_hardening_tests {
    use super::*;

    #[test]
    fn safe_slug_prevents_dot_and_parent_traversal_stems() {
        assert_eq!(safe_slug("arXiv:2401.12345v1"), "arxiv-2401.12345v1");
        assert_eq!(safe_slug(".."), "item");
        assert_eq!(safe_slug("."), "item");
        assert_eq!(safe_slug("..."), "item");
        assert!(!safe_slug("../../etc/passwd").contains(".."));
        assert!(!safe_slug(".hidden").starts_with('.'));
    }

    #[test]
    fn validate_target_artifact_rel_path_blocks_absolute_traversal_and_tags() {
        assert!(validate_target_artifact_rel_path("specs/verify.md").is_ok());
        assert!(validate_target_artifact_rel_path("/etc/passwd").is_err());
        assert!(validate_target_artifact_rel_path("../outside.md").is_err());
        assert!(validate_target_artifact_rel_path("specs/v\u{E0061}.md").is_err());
    }
}
