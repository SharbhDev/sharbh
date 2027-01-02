//! CLI subcommands for `EXT_CAP_EDGE_INGRESS_V1` (`srx grant`, `srx edge`, `srx cli-catalog`; `ADR-0046`).

#[cfg(unix)]
use crate::client::rpc_call_structured_with_ext_caps;
#[cfg(unix)]
use crate::default_state_dir;
#[cfg(unix)]
use crate::print_or_json;
use clap::Subcommand;
use srx_proto::EdgeAuthScheme;
#[cfg(unix)]
use srx_proto::{
    CliCatalogEntryDto, CliCatalogStatusReq, EXT_CAP_EDGE_INGRESS_V1, EdgeEndpointDeleteReq,
    EdgeEndpointDto, EdgeEndpointListReq, EdgeEndpointUpsertReq, EmptyOk, GrantExplainDto,
    GrantExplainReq, GrantListReq, GrantRevokeReq, ScheduledGrantDto, SocketPlane, rpc_kind,
};
use std::path::PathBuf;

/// Subcommands under `srx grant` (`0x0149..=0x014B`, `0x0150..=0x0151`).
#[derive(Debug, Subcommand)]
pub enum GrantAction {
    /// List persisted scheduled grants.
    List {
        #[arg(long)]
        automation_id: Option<String>,
        #[arg(long)]
        include_revoked: bool,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a scheduled grant permanently (`NonRewindable`).
    Revoke {
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke all active scheduled grants for a workspace and advance the revocation epoch.
    #[command(name = "revoke-all")]
    RevokeAll {
        #[arg(long)]
        workspace_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Explain whether a scheduled grant is active and within budget.
    Explain {
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx edge` (`0x014C..=0x014E`).
#[derive(Debug, Subcommand)]
pub enum EdgeAction {
    /// Create or update an edge webhook endpoint in `srx-bots.db` v3.
    Upsert {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        auth_scheme: String,
        #[arg(long)]
        key_ref: String,
        #[arg(long)]
        rule_id: String,
        #[arg(long, default_value_t = true)]
        enabled: bool,
        #[arg(long, default_value_t = 65_536)]
        max_body_bytes: u32,
        #[arg(long, default_value_t = 300)]
        replay_window_s: i64,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List configured edge webhook endpoints.
    List {
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        only_enabled: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete an edge webhook endpoint by ID.
    Delete {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx cli-catalog` (`0x014F`).
#[derive(Debug, Subcommand)]
pub enum CliCatalogAction {
    /// Show opt-in status and pin metadata for the `31` `FF-037` managed CLI targets.
    Status {
        #[arg(long)]
        tool: Option<String>,
        #[arg(long, default_value_t = true)]
        include_disabled: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify pin metadata and policy state for one managed CLI target.
    Verify {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Validate a local managed CLI bundle directory before pinning (no network fetch).
    Install {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        bypass_age_gate: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        from_dir: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Parses a 32-character hexadecimal 16-byte ID.
pub fn parse_hex_id16(raw: &str) -> Result<[u8; 16], String> {
    if raw.len() != 32 {
        return Err("expected 32 hexadecimal characters for 16-byte ID".to_owned());
    }
    let mut out = [0u8; 16];
    let bytes = raw.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit '{}'", b as char)),
    }
}

/// Parses a webhook auth scheme (`hmac_sha256` or `ed25519`).
pub fn parse_auth_scheme(raw: &str) -> Result<EdgeAuthScheme, String> {
    EdgeAuthScheme::parse_str(raw)
        .ok_or_else(|| format!("unsupported auth_scheme '{raw}' (expected hmac_sha256 or ed25519)"))
}

#[cfg(unix)]
fn emit_output<T: serde::Serialize>(json: bool, val: &T, human: &str) -> Result<(), String> {
    let value = serde_json::to_value(val).map_err(|e| format!("encode JSON output: {e}"))?;
    print_or_json(&value, json, human)
}

#[cfg(unix)]
fn fmt_id16(id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in id {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(unix)]
pub fn cmd_grant(action: GrantAction) -> Result<(), String> {
    match action {
        GrantAction::List {
            automation_id,
            include_revoked,
            limit,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let auto_id = automation_id.as_deref().map(parse_hex_id16).transpose()?;
            let req = GrantListReq {
                automation_id: auto_id,
                include_revoked,
                limit,
            };
            let items: Vec<ScheduledGrantDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_GRANT_LIST,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = if items.is_empty() {
                "No scheduled grants found.".to_owned()
            } else {
                items
                    .iter()
                    .map(|g| {
                        let status = if g.revoked_ns.is_some() {
                            "revoked"
                        } else {
                            "active"
                        };
                        format!(
                            "{} {} runs={}/{} spent={}us",
                            fmt_id16(&g.grant_id),
                            status,
                            g.runs_used,
                            g.max_runs,
                            g.spent_micro_usd
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &items, &human)
        }
        GrantAction::Revoke {
            grant_id,
            reason,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = GrantRevokeReq {
                grant_id: parse_hex_id16(&grant_id)?,
                reason,
                revoke_all_for_workspace: None,
            };
            let resp: EmptyOk = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_GRANT_REVOKE,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            emit_output(json, &resp, &format!("Revoked grant {grant_id}."))
        }
        GrantAction::RevokeAll {
            workspace_id,
            reason,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let ws_id = parse_hex_id16(&workspace_id)?;
            let req = GrantRevokeReq {
                grant_id: [0u8; 16],
                reason,
                revoke_all_for_workspace: Some(ws_id),
            };
            let resp: EmptyOk = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Admin,
                rpc_kind::CMD_GRANT_REVOKE,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            emit_output(
                json,
                &resp,
                &format!("Revoked all active grants for workspace {workspace_id}."),
            )
        }
        GrantAction::Explain {
            grant_id,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = GrantExplainReq {
                grant_id: parse_hex_id16(&grant_id)?,
            };
            let resp: GrantExplainDto = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_GRANT_EXPLAIN,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = format!(
                "grant={} active={} remaining_runs={} remaining_micro_usd={} reasons={}",
                fmt_id16(&resp.grant.grant_id),
                resp.active,
                resp.remaining_runs,
                resp.remaining_total_micro_usd,
                if resp.deny_reasons.is_empty() {
                    "none".to_owned()
                } else {
                    resp.deny_reasons.join(",")
                }
            );
            emit_output(json, &resp, &human)
        }
    }
}

#[cfg(not(unix))]
pub fn cmd_grant(_action: GrantAction) -> Result<(), String> {
    Err("srx grant requires a local Unix daemon socket".to_owned())
}

#[cfg(unix)]
pub fn cmd_edge(action: EdgeAction) -> Result<(), String> {
    match action {
        EdgeAction::Upsert {
            endpoint_id,
            provider,
            auth_scheme,
            key_ref,
            rule_id,
            enabled,
            max_body_bytes,
            replay_window_s,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = EdgeEndpointUpsertReq {
                endpoint_id: parse_hex_id16(&endpoint_id)?,
                provider,
                auth_scheme: parse_auth_scheme(&auth_scheme)?,
                key_ref,
                rule_id,
                enabled,
                max_body_bytes,
                replay_window_s,
            };
            let dto: EdgeEndpointDto = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_EDGE_ENDPOINT_UPSERT,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = format!(
                "Upserted edge endpoint {} ({} / {}).",
                fmt_id16(&dto.endpoint_id),
                dto.provider,
                dto.auth_scheme.as_str()
            );
            emit_output(json, &dto, &human)
        }
        EdgeAction::List {
            provider,
            only_enabled,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = EdgeEndpointListReq {
                provider,
                only_enabled,
            };
            let items: Vec<EdgeEndpointDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_EDGE_ENDPOINT_LIST,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = if items.is_empty() {
                "No edge endpoints configured.".to_owned()
            } else {
                items
                    .iter()
                    .map(|e| {
                        format!(
                            "{} {} {} enabled={}",
                            fmt_id16(&e.endpoint_id),
                            e.provider,
                            e.auth_scheme.as_str(),
                            e.enabled
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &items, &human)
        }
        EdgeAction::Delete {
            endpoint_id,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = EdgeEndpointDeleteReq {
                endpoint_id: parse_hex_id16(&endpoint_id)?,
            };
            let resp: EmptyOk = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_EDGE_ENDPOINT_DELETE,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            emit_output(
                json,
                &resp,
                &format!("Deleted edge endpoint {endpoint_id}."),
            )
        }
    }
}

#[cfg(not(unix))]
pub fn cmd_edge(_action: EdgeAction) -> Result<(), String> {
    Err("srx edge requires a local Unix daemon socket".to_owned())
}

#[cfg(unix)]
pub fn cmd_cli_catalog(action: CliCatalogAction) -> Result<(), String> {
    match action {
        CliCatalogAction::Status {
            tool,
            include_disabled,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = CliCatalogStatusReq {
                tool_slug: tool,
                include_disabled,
            };
            let items: Vec<CliCatalogEntryDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_CLI_CATALOG_STATUS,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = if items.is_empty() {
                "No managed CLI entries matched.".to_owned()
            } else {
                items
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}) opt_in={} airgap_blocked={} pinned={}",
                            c.slug,
                            c.interop_kind,
                            c.enabled_by_opt_in,
                            c.airgap_blocked,
                            c.pinned_sha256_hex.as_deref().unwrap_or("none")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &items, &human)
        }
        CliCatalogAction::Verify {
            tool,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = CliCatalogStatusReq {
                tool_slug: Some(tool.clone()),
                include_disabled: true,
            };
            let items: Vec<CliCatalogEntryDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_CLI_CATALOG_STATUS,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let entry = items
                .first()
                .ok_or_else(|| format!("unknown managed CLI tool '{tool}'"))?;
            let human = format!(
                "{}: pinned={} witness_age_ok={} crl={} airgap_blocked={}",
                entry.slug,
                entry.pinned_sha256_hex.as_deref().unwrap_or("none"),
                entry.witness_age_ok,
                entry.crl_state,
                entry.airgap_blocked
            );
            emit_output(json, entry, &human)
        }
        CliCatalogAction::Install {
            tool,
            bypass_age_gate,
            reason,
            from_dir,
            state_dir,
            json,
        } => {
            if bypass_age_gate && reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
                return Err("--bypass-age-gate requires a non-empty --reason".to_owned());
            }
            let bundle_dir = from_dir.ok_or_else(|| {
                "AIRGAP_BLOCKED: remote fetch disabled; supply --from-dir <path>".to_owned()
            })?;
            if !bundle_dir.is_dir() {
                return Err(format!(
                    "bundle directory does not exist: {}",
                    bundle_dir.display()
                ));
            }
            let (bundle_merkle_blake3, bundle_file_count) =
                compute_bundle_dir_merkle_nofollow(&bundle_dir)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = CliCatalogStatusReq {
                tool_slug: Some(tool.clone()),
                include_disabled: true,
            };
            let items: Vec<CliCatalogEntryDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_CLI_CATALOG_STATUS,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let entry = items
                .first()
                .ok_or_else(|| format!("unknown managed CLI tool '{tool}'"))?;
            let summary = serde_json::json!({
                "tool": entry.slug,
                "from_dir": bundle_dir.display().to_string(),
                "bundle_merkle_blake3": bundle_merkle_blake3,
                "bundle_file_count": bundle_file_count,
                "bypass_age_gate": bypass_age_gate,
                "reason": reason,
                "pinned_sha256_hex": entry.pinned_sha256_hex,
                "airgap_blocked": entry.airgap_blocked,
                "witness_age_ok": entry.witness_age_ok,
            });
            let human = format!(
                "Verified local bundle {} for {} (merkle={} files={} witness_age_ok={}, airgap_blocked={}).",
                bundle_dir.display(),
                entry.slug,
                bundle_merkle_blake3,
                bundle_file_count,
                entry.witness_age_ok,
                entry.airgap_blocked
            );
            print_or_json(&summary, json, &human)
        }
    }
}

#[cfg(not(unix))]
pub fn cmd_cli_catalog(_action: CliCatalogAction) -> Result<(), String> {
    Err("srx cli-catalog requires a local Unix daemon socket".to_owned())
}

#[cfg(any(unix, test))]
const MAX_CLI_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(any(unix, test))]
fn compute_bundle_dir_merkle_nofollow(root: &std::path::Path) -> Result<(String, usize), String> {
    const MAX_CLI_BUNDLE_FILES: usize = 16_384;

    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|e| format!("cannot stat bundle directory '{}': {e}", root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(format!(
            "bundle path '{}' must be a real directory (not a symlink)",
            root.display()
        ));
    }

    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    let mut leaves: Vec<(String, [u8; 32])> = Vec::new();
    let mut total_bytes: u64 = 0;

    while let Some((dir_path, prefix)) = stack.pop() {
        let entries = std::fs::read_dir(&dir_path)
            .map_err(|e| format!("cannot read bundle directory '{}': {e}", dir_path.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot read bundle directory entry: {e}"))?;
            let file_name = entry.file_name();
            let name = file_name
                .to_str()
                .ok_or_else(|| "bundle entry name must be valid UTF-8".to_owned())?;
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.contains('/')
                || name.contains('\\')
                || name.chars().any(srx_proto::is_invisible_or_control)
            {
                return Err(format!("unsafe bundle entry name: {name:?}"));
            }
            let rel_path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let full_path = entry.path();
            let meta = std::fs::symlink_metadata(&full_path)
                .map_err(|e| format!("cannot stat bundle entry '{rel_path}': {e}"))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(format!("bundle entry '{rel_path}' must not be a symlink"));
            }
            if ft.is_dir() {
                stack.push((full_path, rel_path));
                continue;
            }
            if !ft.is_file() {
                return Err(format!(
                    "bundle entry '{rel_path}' must be a regular file or directory"
                ));
            }
            if leaves.len() >= MAX_CLI_BUNDLE_FILES {
                return Err(format!(
                    "bundle exceeds MAX_CLI_BUNDLE_FILES ({MAX_CLI_BUNDLE_FILES})"
                ));
            }
            let remaining = MAX_CLI_BUNDLE_BYTES.saturating_sub(total_bytes);
            if meta.len() > remaining {
                return Err(format!(
                    "bundle exceeds MAX_CLI_BUNDLE_BYTES ({MAX_CLI_BUNDLE_BYTES})"
                ));
            }
            let bytes = srx_sys::read_regular_file_capped(&full_path, remaining, &rel_path)
                .map_err(|e| format!("cannot read bundle file '{rel_path}': {e}"))?;
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if total_bytes > MAX_CLI_BUNDLE_BYTES {
                return Err(format!(
                    "bundle exceeds MAX_CLI_BUNDLE_BYTES ({MAX_CLI_BUNDLE_BYTES})"
                ));
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(srx_kernel::plugin::manifest::MERKLE_FILE_DOMAIN);
            hasher.update(rel_path.as_bytes());
            hasher.update(&[0u8]);
            hasher.update(&bytes);
            leaves.push((rel_path, *hasher.finalize().as_bytes()));
        }
    }

    if leaves.is_empty() {
        return Err(format!("bundle directory '{}' is empty", root.display()));
    }
    leaves.sort_by(|a, b| a.0.cmp(&b.0));
    let mut root_hasher = blake3::Hasher::new();
    root_hasher.update(srx_kernel::plugin::manifest::MERKLE_ROOT_DOMAIN);
    for (rel_path, digest) in &leaves {
        root_hasher.update(rel_path.as_bytes());
        root_hasher.update(digest);
    }
    let root_hex = root_hasher.finalize().to_hex().to_string();
    Ok((root_hex, leaves.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_id16_and_auth_scheme_validate_strictly() {
        assert_eq!(parse_hex_id16(&"11".repeat(16)), Ok([0x11; 16]));
        assert!(parse_hex_id16("1234").is_err());
        assert!(parse_hex_id16(&"zz".repeat(16)).is_err());
        assert_eq!(parse_auth_scheme("ed25519"), Ok(EdgeAuthScheme::Ed25519));
        assert_eq!(
            parse_auth_scheme("hmac_sha256"),
            Ok(EdgeAuthScheme::HmacSha256)
        );
        assert!(parse_auth_scheme("none").is_err());
    }

    #[test]
    fn compute_bundle_dir_merkle_nofollow_hashes_nested_and_rejects_empty_and_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-cli-bundle-merkle-{}-{stamp}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));

        // Empty directory must fail closed.
        assert!(compute_bundle_dir_merkle_nofollow(&base).is_err());

        // Multi-file nested directory matches independent domain-prefixed BLAKE3 Merkle root.
        let sub = base.join("bin");
        std::fs::create_dir_all(&sub).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
        std::fs::write(base.join("manifest.toml"), b"name = \"demo\"\n")
            .unwrap_or_else(|e| panic!("write manifest: {e}"));
        std::fs::write(sub.join("tool"), b"#!/bin/sh\necho ok\n")
            .unwrap_or_else(|e| panic!("write tool: {e}"));

        let (got, count) = compute_bundle_dir_merkle_nofollow(&base)
            .unwrap_or_else(|e| panic!("merkle failed: {e}"));
        assert_eq!(count, 2);

        let leaf = |rel: &str, data: &[u8]| {
            let mut h = blake3::Hasher::new();
            h.update(srx_kernel::plugin::manifest::MERKLE_FILE_DOMAIN);
            h.update(rel.as_bytes());
            h.update(&[0u8]);
            h.update(data);
            *h.finalize().as_bytes()
        };
        let mut expected_root = blake3::Hasher::new();
        expected_root.update(srx_kernel::plugin::manifest::MERKLE_ROOT_DOMAIN);
        expected_root.update(b"bin/tool");
        expected_root.update(&leaf("bin/tool", b"#!/bin/sh\necho ok\n"));
        expected_root.update(b"manifest.toml");
        expected_root.update(&leaf("manifest.toml", b"name = \"demo\"\n"));
        assert_eq!(got, expected_root.finalize().to_hex().to_string());

        // Symlink inside bundle dir must fail closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("manifest.toml"), base.join("evil-link"))
                .unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(compute_bundle_dir_merkle_nofollow(&base).is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hardening_bundle_merkle_rejects_oversized_file() -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!(
            "srx-ingress-merkle-oversize-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir_all(&base)?;
        let oversized = base.join("huge.bin");
        let file = std::fs::File::create(&oversized)?;
        file.set_len(super::MAX_CLI_BUNDLE_BYTES + 1)?;
        let res = compute_bundle_dir_merkle_nofollow(&base);
        let _ = std::fs::remove_dir_all(&base);
        let err = match res {
            Ok(_) => return Err("expected oversized bundle file rejection".into()),
            Err(e) => e,
        };
        assert!(
            err.contains("MAX_CLI_BUNDLE_BYTES"),
            "unexpected error: {err}"
        );
        Ok(())
    }
}
