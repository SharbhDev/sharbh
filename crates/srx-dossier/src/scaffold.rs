use crate::model::{RESEARCH_END, RESEARCH_START, ResearchFacts, today_iso_date};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ScaffoldOptions {
    pub slug: String,
    pub verdict: String,
    pub track: String,
    pub repo: Option<String>,
    pub title: Option<String>,
    pub offline: bool,
}

fn is_windows_reserved_name(slug: &str) -> bool {
    matches!(
        slug,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn validate_scaffold_text(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > 160
        || value.chars().any(|c| {
            c.is_control()
                || crate::refresh::is_bidi_or_invisible(c)
                || matches!(
                    c,
                    '\r' | '\n'
                        | '\u{0085}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '<'
                        | '>'
                        | '"'
                        | '|'
                        | '['
                        | ']'
                        | '`'
                        | '\\'
                )
        })
    {
        return Err(format!(
            "invalid {label}: must be 1..=160 trimmed bytes without control, BiDi, or markup characters"
        ));
    }
    Ok(())
}

pub fn scaffold_dossier(root: &Path, opts: &ScaffoldOptions) -> Result<PathBuf, String> {
    let slug_bytes = opts.slug.as_bytes();
    if slug_bytes.is_empty()
        || slug_bytes.len() > 64
        || (!slug_bytes[0].is_ascii_lowercase() && !slug_bytes[0].is_ascii_digit())
        || (!slug_bytes[slug_bytes.len() - 1].is_ascii_lowercase()
            && !slug_bytes[slug_bytes.len() - 1].is_ascii_digit())
        || opts.slug.contains("--")
        || is_windows_reserved_name(&opts.slug)
        || !opts
            .slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!(
            "invalid slug `{}`: use 1..=64 non-reserved lowercase ASCII letters, digits, and single internal hyphens",
            opts.slug
        ));
    }
    if let Some(repo) = opts.repo.as_deref() {
        crate::refresh::validate_github_repo_slug(repo)?;
    }
    validate_scaffold_text("track", &opts.track)?;
    if let Some(title) = opts.title.as_deref() {
        validate_scaffold_text("title", title)?;
    }
    if !matches!(
        opts.verdict.as_str(),
        "Supersede" | "Foundation" | "Interop" | "Disqualified"
    ) {
        return Err(format!(
            "invalid verdict `{}`: use Supersede, Foundation, Interop, or Disqualified",
            opts.verdict
        ));
    }

    let dossiers_dir = root.join("dossiers");
    if let Ok(m) = fs::symlink_metadata(&dossiers_dir)
        && (m.file_type().is_symlink() || !m.file_type().is_dir())
    {
        return Err(format!(
            "refusing symlink or non-directory {}",
            dossiers_dir.display()
        ));
    }
    let dir = dossiers_dir.join(&opts.slug);
    if let Ok(m) = fs::symlink_metadata(&dir)
        && (m.file_type().is_symlink() || !m.file_type().is_dir())
    {
        return Err(format!(
            "refusing symlink or non-directory {}",
            dir.display()
        ));
    }
    let path = dir.join("README.md");
    if fs::symlink_metadata(&path).is_ok() {
        return Err(format!("dossier already exists: {}", path.display()));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;

    let today = today_iso_date();
    let title = opts
        .title
        .clone()
        .unwrap_or_else(|| title_case_slug(&opts.slug));

    let source_line = if let Some(repo) = &opts.repo {
        format!("[{repo}](https://github.com/{repo})")
    } else {
        "TODO: add verified primary URL".to_owned()
    };

    let facts = ResearchFacts {
        slug: opts.slug.clone(),
        upstream_url: opts
            .repo
            .as_deref()
            .map(|r| format!("https://github.com/{r}"))
            .unwrap_or_default(),
        upstream_repo: opts.repo.clone(),
        spdx_license: None,
        latest_release: None,
        default_branch: None,
        latest_commit: None,
        stars: None,
        open_issues: None,
        archived: false,
        pushed_at: None,
        description: None,
        homepage: None,
        last_verified: today,
        method: if opts.offline {
            "manual".to_owned()
        } else {
            "pending-refresh".to_owned()
        },
        etag: None,
        release_etag: None,
    };

    let research_block = if opts.repo.is_some() {
        facts.render_block()
    } else {
        format!(
            "{RESEARCH_START}\n* **Verified Snapshot:** status `pending` | verified `{}` (`manual`)\n{RESEARCH_END}",
            facts.last_verified
        )
    };

    let body = format!(
        r#"# {title}

* **Category:** {track}
* **Source / Distribution:** {source_line}
* **Access & License:** TODO (verify SPDX license or commercial terms)
* **Language / Stack:** TODO (verify primary runtime, UI, and IPC stack)
* **Sharbh Verdict:** **{verdict}**
{research_block}

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | TODO | Document flags, headless mode, and exit behavior. |
| **TUI** | TODO | Document terminal interface or note `None`. |
| **Desktop GUI** | TODO | Document OS support and UI framework. |
| **IDE** | TODO | Document extensions or built-in editor scope. |
| **Web** | TODO | Document browser client or `wasm32` build. |
| **Mobile** | TODO | Document iOS and Android support. |
| **Tablet** | TODO | Document iPadOS and Android tablet layout. |
| **TV** | TODO | Document 10-foot wallboard support or note `None`. |

### Hidden Flags, Environment Variables, and Wrappers

* Document undocumented flags, environment variables, config layers, and community wrappers.

---

## Core Concepts and Technical Mechanisms

* Document verified modules, crates, wire protocols, storage schemas, and key CLI subcommands.

```mermaid
flowchart LR
    User["User Input"] --> Core["{title} Core"]
    Core --> State["Local State"]
```

---

## Release Notes and Feature Evolution

* Track verified release versions, dates, breaking changes, and major shipped capabilities.

---

## Application Settings, Keybindings, and Configuration Schema

* Document config file paths, precedence order, key settings, defaults, trust scope, and notable shortcuts.

---

## Developer Workflow Analysis

* Trace end-to-end developer journeys (onboarding, micro-edit loop, plan/review, multi-worktree execution, recovery).

---

## Empirical Metrics and Benchmarks

* `Unmeasured`: record verified RSS, cold start, frame time, throughput, or binary size with source URLs.

---

## Security Posture, CVEs, and User Pain Points

* **Sandbox boundary:** Document default confinement, credential storage, and network egress rules.
* **CVEs and advisories:** Record disclosed CVEs/GHSAs or state none found as of verification date.
* **User pain points:** Summarize recurring GitHub issues, release regressions, or community friction.

---

## Architectural Trade-offs and Limitations

* List concrete structural trade-offs backed by primary sources.

---

## SWOT Analysis

| Quadrant | Evidence-Backed Assessment |
| :--- | :--- |
| **Strengths** | Record verified architecture, speed, adoption, and ecosystem strengths. |
| **Weaknesses** | Record runtime footprint, security gaps, platform omissions, and debt. |
| **Opportunities** | Record unserved workflows, open-standard adoption, or enterprise wedges. |
| **Threats** | Record rival consolidation, license shifts, CVEs, or model-vendor lock-in. |

### Strategic Takeaways

* **SO / WO / ST / WT:** Summarize concrete actions Sharbh derives from the four quadrants.

---

## Competitive Positioning and TCO

| Dimension | {title} | Direct Category Rivals | Sharbh Target |
| :--- | :--- | :--- | :--- |
| **Pricing / TCO** | Undisclosed or verified tier | Compare peer seat or BYOK cost | Open `Apache-2.0` core + BYOK or local |
| **Idle Footprint** | `Unmeasured` or verified RSS | Compare peer baseline memory | `<50 MB` idle `srxd` |
| **Offline / Air-Gap** | Document local-only posture | Compare cloud dependencies | `AirgapLocal` default |
| **Extensibility** | Document plugin or SDK model | Compare rival extension APIs | `SKILL.md`, `MCP`, `ACP`, `WASI 0.3` |
| **Governance / License** | Verified SPDX or commercial | Compare license and auditability | `Apache-2.0` core + `Cedar` + `srx-audit.db` |

---

## Jobs-to-be-Done, Personas, and Switching Costs

| Persona | Primary Job (JTBD) | Current Friction | Switching Cost / Lock-In | Sharbh Wedge |
| :--- | :--- | :--- | :--- | :--- |
| **Solo Engineer** | Record core daily job. | Record top pain point. | Record config or habit lock-in. | Record migration path. |
| **Enterprise Team** | Record governance job. | Record compliance friction. | Record SaaS or policy lock-in. | Record air-gap or `Cedar` wedge. |

---

## STRIDE Threat Model

| Category | Attack Vector | Existing Control | Residual Risk |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Document identity or peer spoofing risk. | Document auth or signing check. | Document remaining gap. |
| **Tampering** | Document config, repo, or binary tampering. | Document integrity or sandbox check. | Document remaining gap. |
| **Repudiation** | Document untraceable agent or user actions. | Document audit log coverage. | Document remaining gap. |
| **Information Disclosure** | Document secret, prompt, or telemetry leak. | Document scrubbing or egress guard. | Document remaining gap. |
| **Denial of Service** | Document memory, PTY, or API exhaustion. | Document quotas or backpressure. | Document remaining gap. |
| **Elevation of Privilege** | Document sandbox escape or hook bypass. | Document OS confinement or approvals. | Document remaining gap. |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Core process crash** | High | Low | Active session | Health probe or exit code | Restart or handover path |
| **Config or state corruption** | Medium | Low | Workspace settings | Schema check on load | Restore backup or defaults |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Record primary developer persona, team size, economic buyer, and compliance profile. |
| **Positioning & Messaging** | Record category claim, value anchor, and differentiation narrative. |
| **Distribution & Acquisition Channels** | Record verified repo, package managers, marketplaces, community, and sales channels. |
| **Pricing, Packaging & Monetization** | Record verified pricing tiers or mark `Undisclosed`; note expansion triggers. |
| **Sales Motion & Adoption Loop** | Record PLG self-serve loop, time-to-value, viral hooks, and enterprise gates. |
| **Ecosystem, Partnerships & Moats** | Record model providers, forges, CI/CD, plugin ecosystems, and lock-in barriers. |
| **Retention, Expansion & Risks** | Record stickiness drivers, churn triggers, and license or security GTM risks. |

### Sharbh Counter-GTM Playbook

* **Wedge & target trigger:** Record verdict-aligned displacement, attribution, or bridge wedge.
* **Migration & proof-of-value:** Map concrete transition or trait-wrapper path to `srx-*` crates and `Apache-2.0` core.
* **Counter-messaging:** Record clear boundary message grounded in verified differentiators.

---

## How Sharbh Surpasses or Uses This

### What Makes {title} Effective Today

* Record the proven mechanics that justify studying or using this tool.

### How Sharbh Outperforms or Uses It

* Map Sharbh's replacement or integration to concrete crates (`srxd`, `srx-*`), ADRs (`ADR-0001`..`ADR-0008`), and `FF-*` IDs. Core Sharbh license stays `Apache-2.0`.

### Structural Weaknesses Sharbh Refuses to Inherit

* Record license, footprint, security, or lock-in weaknesses Sharbh rejects.

---

## Primary Sources

* [{title} Upstream]({url})

---

## Cross-References

* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Dossier Catalog Index](../README.md)
"#,
        title = title,
        track = opts.track,
        source_line = source_line,
        verdict = opts.verdict,
        research_block = research_block,
        url = if facts.upstream_url.is_empty() {
            "https://example.com"
        } else {
            &facts.upstream_url
        },
    );

    crate::refresh::write_regular_atomic(&path, &body, false)?;
    Ok(path)
}

fn title_case_slug(slug: &str) -> String {
    slug.split('-')
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_windows_reserved_slugs_and_markdown_table_or_mermaid_delimiters() {
        let tmp =
            std::env::temp_dir().join(format!("srx-dossier-scaf-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        for slug in ["con", "nul", "com1", "lpt9", "bad--slug"] {
            let opts = ScaffoldOptions {
                slug: slug.to_owned(),
                verdict: "Supersede".to_owned(),
                track: "Track 1".to_owned(),
                repo: None,
                title: None,
                offline: true,
            };
            assert!(scaffold_dossier(&tmp, &opts).is_err(), "slug={slug}");
        }
        for bad_title in [
            "Bad|Pipe",
            "Bad[Link]",
            "Bad`Fence",
            "Bad\\Slash",
            "Bad\u{2028}Sep",
            " Padded ",
        ] {
            let opts = ScaffoldOptions {
                slug: "valid-tool".to_owned(),
                verdict: "Supersede".to_owned(),
                track: "Track 1".to_owned(),
                repo: None,
                title: Some(bad_title.to_owned()),
                offline: true,
            };
            assert!(scaffold_dossier(&tmp, &opts).is_err(), "title={bad_title}");
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_dangling_symlink_readme_target() {
        let tmp =
            std::env::temp_dir().join(format!("srx-dossier-scaf-dangling-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let dir = tmp.join("dossiers").join("valid-tool");
        assert!(fs::create_dir_all(&dir).is_ok());
        assert!(
            std::os::unix::fs::symlink(tmp.join("nonexistent.md"), dir.join("README.md")).is_ok()
        );
        let opts = ScaffoldOptions {
            slug: "valid-tool".to_owned(),
            verdict: "Supersede".to_owned(),
            track: "Track 1".to_owned(),
            repo: None,
            title: None,
            offline: true,
        };
        assert!(scaffold_dossier(&tmp, &opts).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }
}
