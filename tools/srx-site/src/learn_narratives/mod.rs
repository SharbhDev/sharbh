//! Declarative engineering narratives and verified references for all 55 flagship and 6 arcade Sharbh games.

use crate::error::SiteError;
use crate::markdown::html_escape;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameKind {
    Flagship,
    Arcade,
}

#[derive(Debug, Clone, Copy)]
pub struct GameNarrativeRecord {
    pub slug: &'static str,
    pub kind: GameKind,
    pub domain_title: &'static str,
    pub subsystem: &'static str,
    pub summary: &'static str,
    pub principle_id: &'static str,
    pub principle_ref: &'static str,
    pub spec_ref: &'static str,
    pub adr_ref: &'static str,
    pub crate_anchor: &'static str,
    pub research_domain: &'static str,
    pub paper_doi: &'static str,
    pub paper_label: &'static str,
    pub mechanic_map: [(&'static str, &'static str); 3],
    pub studio_cta_href: &'static str,
    pub studio_cta_label: &'static str,
    pub cli_proof_cmd: &'static str,
}

macro_rules! rec {
    (
        $slug:literal, $kind:ident, $title:literal, $sub:literal, $sum:literal,
        $pid:literal, $pref:literal, $sref:literal, $aref:literal, $canchor:literal,
        $rdom:literal, $doi:literal, $plbl:literal,
        [($m1:literal, $i1:literal), ($m2:literal, $i2:literal), ($m3:literal, $i3:literal)],
        $chref:literal, $clbl:literal, $cmd:literal $(,)?
    ) => {
        GameNarrativeRecord {
            slug: $slug,
            kind: GameKind::$kind,
            domain_title: $title,
            subsystem: $sub,
            summary: $sum,
            principle_id: $pid,
            principle_ref: $pref,
            spec_ref: $sref,
            adr_ref: $aref,
            crate_anchor: $canchor,
            research_domain: $rdom,
            paper_doi: $doi,
            paper_label: $plbl,
            mechanic_map: [($m1, $i1), ($m2, $i2), ($m3, $i3)],
            studio_cta_href: $chref,
            studio_cta_label: $clbl,
            cli_proof_cmd: $cmd,
        }
    };
}

mod early;
mod mid;
mod recent;

pub const EXPECTED_FLAGSHIP_COUNT: usize = 55;
pub const EXPECTED_ARCADE_COUNT: usize = 6;

/// 6 Arcade scenario drills (live pure-CSS + scoped WebGL2).
pub const ARCADE_NARRATIVES: &[GameNarrativeRecord] = &[
    rec!(
        "cedar",
        Arcade,
        "Cedar Policy Firewall",
        "Containment and Policy",
        "Models deny-over-advice-over-permit evaluation on untrusted agent actions.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0007-sandbox.md",
        "crates/srx-policy/src/lib.rs",
        "security",
        "10.1145/3649835",
        "Cedar (2024)",
        [
            ("Forbid gate", "forbid always overrides permit"),
            ("Approval gate", "@advice forces human consent"),
            ("Permit lane", "Scoped action passes clean")
        ],
        "/learn/studio/",
        "Test live policy in Proof Studio",
        "srx verify drill"
    ),
    rec!(
        "undo",
        Arcade,
        "CAS Snapshot Rewind",
        "Worktree and Provenance",
        "Demonstrates content-addressed rollback across file edits, git trees, and receipts.",
        "P-05",
        "principles/provenance.md",
        "specs/kernel.md",
        "adr/0016-blobs.md",
        "crates/srx-store/src/lib.rs",
        "crdt",
        "10.1145/3382734.3405749",
        "Undoable CRDTs (2020)",
        [
            ("Checkpoint marker", "Immutable BLAKE3 blob hash"),
            ("Rewind action", "Atomic tree restore"),
            ("Audit chain", "Signed revert receipt")
        ],
        "/learn/studio/",
        "Inspect proofs in Proof Studio",
        "srx undo --dry-run"
    ),
    rec!(
        "tokens",
        Arcade,
        "Six-Stage Token Compressor",
        "Agent Runtime and Budgets",
        "Visualizes prefix caching, PTY filtering, AST compaction, and lossless CAS pointers.",
        "P-10",
        "principles/tokens.md",
        "specs/agent.md",
        "adr/0029-ptc.md",
        "crates/srx-agent/src/lib.rs",
        "agents",
        "10.48550/arxiv.2310.06770",
        "SWE-bench (2024)",
        [
            ("Stage crush", "Drop duplicate log lines"),
            ("CAS pointer", "Fetch full span on demand"),
            ("Budget bar", "Stay inside turn limit")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx stats"
    ),
    rec!(
        "lattice",
        Arcade,
        "Trishula Control Lattice",
        "Containment and Policy",
        "Balances autonomy, egress scope, and review rigor across the three control axes.",
        "P-03",
        "principles/consent.md",
        "specs/kernel.md",
        "adr/0017-airgap.md",
        "crates/srx-policy/src/lib.rs",
        "security",
        "10.1109/proc.1975.9939",
        "Saltzer and Schroeder (1975)",
        [
            ("Tighten switch", "Monotonic OrgMdm clamp"),
            ("Airgap lock", "Zero outbound sockets"),
            ("Approval pause", "Human gate before write")
        ],
        "/learn/studio/",
        "Test OrgMdm lock in Proof Studio",
        "srx policy check"
    ),
    rec!(
        "swarm",
        Arcade,
        "Swarm Refinery Gate",
        "Orchestration and Review",
        "Models parallel isolated worktrees merging only after verification and cold review.",
        "P-09",
        "principles/orchestration.md",
        "specs/surfaces.md",
        "adr/0044-multica.md",
        "crates/srx-vcs/src/lib.rs",
        "orchestration",
        "10.48550/arxiv.2412.21139",
        "SWE-Gym (2024)",
        [
            ("Lane split", "One worktree per worker"),
            ("Verify gate", "Reject failing diffs"),
            ("Refinery merge", "Single signed batch")
        ],
        "/learn/studio/",
        "Explore Proof Studio",
        "srx verify"
    ),
    rec!(
        "voice",
        Arcade,
        "Voice Consent Guard",
        "Voice and Accessibility",
        "Models full-duplex speech commands gated behind explicit destructive-action dwell.",
        "P-14",
        "principles/ergonomics.md",
        "specs/surfaces.md",
        "adr/0025-identity.md",
        "crates/srx-voice/src/lib.rs",
        "voice",
        "10.1109/asru65441.2025.11433838",
        "Full-Duplex-Bench (2025)",
        [
            ("Noise filter", "VAD rejects background speech"),
            ("Dwell guard", "Confirm destructive verbs"),
            ("Transcript seal", "Log approved intent")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx voice status"
    ),
];

/// Iterates over all flagship and arcade narrative records.
pub fn all_narratives() -> impl Iterator<Item = &'static GameNarrativeRecord> {
    early::FLAGSHIP_EARLY
        .iter()
        .chain(mid::FLAGSHIP_MID.iter())
        .chain(recent::FLAGSHIP_RECENT.iter())
        .chain(ARCADE_NARRATIVES.iter())
}

pub fn find_game_narrative(slug: &str) -> Option<&'static GameNarrativeRecord> {
    all_narratives().find(|r| r.slug == slug)
}

fn strip_md_stem(path: &str) -> &str {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .trim_end_matches(".md")
}

pub fn render_game_brief(
    rec: &GameNarrativeRecord,
    href: &dyn Fn(&str) -> String,
    doc_prefix: &str,
    include_studio_cta: bool,
) -> String {
    let spec_slug = strip_md_stem(rec.spec_ref);
    let adr_slug = strip_md_stem(rec.adr_ref);
    let prin_slug = strip_md_stem(rec.principle_ref);
    let mut rows = String::new();
    for (mech, inv) in rec.mechanic_map {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>",
            html_escape(mech),
            html_escape(inv)
        ));
    }
    let cta_html = if include_studio_cta {
        format!(
            "<a class=\"btn\" href=\"{}\">{}</a> ",
            html_escape(&href(rec.studio_cta_href)),
            html_escape(rec.studio_cta_label)
        )
    } else {
        String::new()
    };
    format!(
        "<aside class=\"card game-brief\" aria-label=\"Engineering Brief\">\n\
<div class=\"eyebrow\">ENGINEERING BRIEF &middot; {} &middot; {} <span class=\"status-pill status-pill--info\">Interactive Concept Trainer &middot; Not a Runtime Benchmark</span></div>\n\
<h2>{}</h2>\n\
<p class=\"muted\">{}</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Game Mechanic</th><th>Sharbh Invariant</th></tr></thead><tbody>{rows}</tbody></table></div>\n\
<p class=\"muted\"><strong>References:</strong> \
<a href=\"{}\">Spec ({spec_slug})</a> &middot; \
<a href=\"{}\">ADR ({adr_slug})</a> &middot; \
<a href=\"{}\">Principle {}</a> &middot; \
<a href=\"{}\">Research ({})</a> &middot; \
<a href=\"https://doi.org/{}\" rel=\"noopener noreferrer\" target=\"_blank\">{} (DOI)</a> &middot; \
<code>{}</code></p>\n\
<p class=\"btn-row\">{cta_html}<code>{}</code></p>\n\
</aside>\n",
        html_escape(rec.subsystem),
        html_escape(rec.principle_id),
        html_escape(rec.domain_title),
        html_escape(rec.summary),
        html_escape(&href(&format!("{doc_prefix}/specs/{spec_slug}/"))),
        html_escape(&href(&format!("{doc_prefix}/adr/{adr_slug}/"))),
        html_escape(&href(&format!("{doc_prefix}/principles/{prin_slug}/"))),
        html_escape(rec.principle_id),
        html_escape(&href(&format!(
            "{doc_prefix}/research/{}/",
            rec.research_domain
        ))),
        html_escape(rec.research_domain),
        html_escape(rec.paper_doi),
        html_escape(rec.paper_label),
        html_escape(rec.crate_anchor),
        html_escape(rec.cli_proof_cmd),
    )
}

pub fn validate_flagship_narratives(repo_root: &Path) -> Result<(), SiteError> {
    let catalog_path = repo_root.join("research/catalog.yaml");
    let catalog_lower =
        crate::read_regular_utf8_capped(&catalog_path, crate::MAX_SITE_TEXT_FILE_BYTES)?
            .to_ascii_lowercase();
    let mut seen = BTreeSet::new();
    let mut flagship_count = 0usize;
    let mut arcade_count = 0usize;
    for rec in all_narratives() {
        if !seen.insert(rec.slug) {
            return Err(SiteError::InvalidManifest(format!(
                "duplicate game narrative slug '{}'",
                rec.slug
            )));
        }
        match rec.kind {
            GameKind::Flagship => flagship_count += 1,
            GameKind::Arcade => arcade_count += 1,
        }
        for rel in [
            rec.principle_ref,
            rec.spec_ref,
            rec.adr_ref,
            rec.crate_anchor,
        ] {
            if !repo_root.join(rel).is_file() {
                return Err(SiteError::InvalidManifest(format!(
                    "game narrative '{}' references missing file '{rel}'",
                    rec.slug
                )));
            }
        }
        let research_rel = format!("research/{}.md", rec.research_domain);
        if !repo_root.join(&research_rel).is_file() {
            return Err(SiteError::InvalidManifest(format!(
                "game narrative '{}' references missing research doc '{research_rel}'",
                rec.slug
            )));
        }
        if !catalog_lower.contains(&rec.paper_doi.trim().to_ascii_lowercase()) {
            return Err(SiteError::InvalidManifest(format!(
                "game narrative '{}' DOI '{}' not found in research/catalog.yaml",
                rec.slug, rec.paper_doi
            )));
        }
        if rec.domain_title.trim().is_empty()
            || rec.subsystem.trim().is_empty()
            || rec.summary.trim().is_empty()
            || rec.cli_proof_cmd.trim().is_empty()
            || rec
                .mechanic_map
                .iter()
                .any(|(m, i)| m.trim().is_empty() || i.trim().is_empty())
        {
            return Err(SiteError::InvalidManifest(format!(
                "game narrative '{}' contains empty required field",
                rec.slug
            )));
        }
    }
    if flagship_count != EXPECTED_FLAGSHIP_COUNT || arcade_count != EXPECTED_ARCADE_COUNT {
        return Err(SiteError::InvalidManifest(format!(
            "expected {EXPECTED_FLAGSHIP_COUNT} flagship and {EXPECTED_ARCADE_COUNT} arcade narratives, found {flagship_count} and {arcade_count}"
        )));
    }
    Ok(())
}

const TRACK_ORDER: &[&str] = &[
    "Containment and Policy",
    "Agent Runtime and Budgets",
    "Worktree and Provenance",
    "Verification and Fuzzing",
    "Transport and Air-Gap",
    "Editor and Terminal",
    "Orchestration and Review",
    "CRDT and Collaboration",
];

/// Renders the zero-JS 3D Containment Labs hub grouped by engineering track.
pub fn render_flagship_track_hub(
    href: &dyn Fn(&str) -> String,
    eyebrow: &str,
    intro: &str,
    zap_icon: &str,
    arrow_icon: &str,
) -> String {
    let flagships: Vec<&'static GameNarrativeRecord> = all_narratives()
        .filter(|r| r.kind == GameKind::Flagship)
        .collect();
    let mut tracks: Vec<&'static str> = TRACK_ORDER.to_vec();
    let mut extras = BTreeSet::new();
    for rec in &flagships {
        if !TRACK_ORDER.contains(&rec.subsystem) {
            extras.insert(rec.subsystem);
        }
    }
    tracks.extend(extras);

    let mut sections = String::new();
    for track in tracks {
        let mut buttons = String::new();
        for rec in flagships.iter().filter(|r| r.subsystem == track) {
            if !buttons.is_empty() {
                buttons.push(' ');
            }
            let path = format!("/learn/play/{}/", rec.slug);
            buttons.push_str(&format!(
                "<a class=\"btn btn-primary\" href=\"{}\">{} {arrow_icon}</a>",
                html_escape(&href(&path)),
                html_escape(rec.domain_title),
            ));
        }
        if !buttons.is_empty() {
            sections.push_str(&format!(
                "<h3>{}</h3>\n<p class=\"btn-row\">{buttons}</p>\n",
                html_escape(track),
            ));
        }
    }

    format!(
        "<section class=\"card\" aria-label=\"3D Containment Labs\">\n\
<div class=\"eyebrow\">{zap_icon} {}</div>\n\
<h2>3D Containment Labs by Engineering Track ({} Concept Trainers)</h2>\n\
<p class=\"muted\">{}</p>\n\
{sections}\
</section>\n",
        html_escape(eyebrow),
        flagships.len(),
        html_escape(intro),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| panic!("resolve repo root"))
    }

    #[test]
    fn all_46_game_narratives_validate_against_live_repo() {
        let res = validate_flagship_narratives(&repo_root());
        assert!(res.is_ok(), "validation failed: {:?}", res.err());
        assert_eq!(
            all_narratives().count(),
            EXPECTED_FLAGSHIP_COUNT + EXPECTED_ARCADE_COUNT
        );
    }

    #[test]
    fn render_game_brief_emits_verified_links_without_scripts() {
        let rec = find_game_narrative("metro").unwrap_or_else(|| panic!("missing metro"));
        let html = render_game_brief(rec, &|p| p.to_owned(), "/docs", true);
        assert!(html.contains("<aside class=\"card game-brief\""));
        assert!(html.contains("Interactive Concept Trainer"));
        assert!(html.contains("https://doi.org/"));
        assert!(html.contains("/docs/specs/sandbox/"));
        assert!(html.contains("/docs/adr/0007-sandbox/"));
        assert!(html.contains("/docs/principles/confinement/"));
        assert!(!html.contains("<script"));
    }

    #[test]
    fn render_flagship_track_hub_groups_all_flagships_by_subsystem() {
        let html = render_flagship_track_hub(
            &|p| p.to_owned(),
            "TIER-2 WEBGL2 PBR",
            "Track-grouped concept trainers.",
            "",
            "",
        );
        assert!(html.contains("<h3>Containment and Policy</h3>"));
        assert!(html.contains("<h3>Transport and Air-Gap</h3>"));
        assert!(html.contains(&format!("({EXPECTED_FLAGSHIP_COUNT} Concept Trainers)")));
        for rec in all_narratives().filter(|r| r.kind == GameKind::Flagship) {
            assert!(
                html.contains(&format!("/learn/play/{}/", rec.slug)),
                "missing flagship slug '{}'",
                rec.slug
            );
        }
        assert!(!html.contains("<script"));
    }

    #[cfg(unix)]
    #[test]
    fn hardening_validate_flagship_narratives_rejects_symlink_catalog() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-site-narratives-hardening-{}-{nanos}",
            std::process::id()
        ));
        let research = base.join("research");
        let _ = std::fs::remove_dir_all(&base);
        assert!(std::fs::create_dir_all(&research).is_ok());

        let target = base.join("real.yaml");
        assert!(std::fs::write(&target, "papers: []\n").is_ok());
        assert!(std::os::unix::fs::symlink(&target, research.join("catalog.yaml")).is_ok());
        assert!(matches!(
            validate_flagship_narratives(&base),
            Err(SiteError::SecurityViolation(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
    }
}
