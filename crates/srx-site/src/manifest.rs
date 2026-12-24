use crate::error::SiteError;
use srx_track::json::JsonValue;
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct BuildManifest {
    pub target: String,
    pub git_sha: String,
    pub version: String,
    pub mode: String,
    pub origin: String,
    pub base_path: String,
    pub route_count: usize,
    pub dossier_count: usize,
    pub ledger_source_count: usize,
    pub paper_count: usize,
    pub subtrack_count: usize,
    pub scenario_round_count: usize,
    pub js_file_count: usize,
    pub wasm_file_count: usize,
    pub non_arcade_js_file_count: usize,
    pub non_arcade_wasm_file_count: usize,
    pub arcade_js_file_count: usize,
    pub arcade_wasm_file_count: usize,
    pub arcade_wasm_gzip_bytes: usize,
    pub arcade_boot_js_gzip_bytes: usize,
    pub tools_page_gzip_bytes: usize,
    pub total_bytes: u64,
    pub release_manifest_sha256: Option<String>,
    pub bench_receipt_sha256: Option<String>,
    pub attack_proof_sha256: Option<String>,
    pub broken_link_count: usize,
}

impl BuildManifest {
    pub fn to_json_string(&self) -> String {
        let mut obj = JsonValue::empty_object();
        obj.set("schema_version", JsonValue::Int(1));
        obj.set("target", JsonValue::String(self.target.clone()));
        obj.set("git_sha", JsonValue::String(self.git_sha.clone()));
        obj.set("version", JsonValue::String(self.version.clone()));
        obj.set("mode", JsonValue::String(self.mode.clone()));
        obj.set("origin", JsonValue::String(self.origin.clone()));
        obj.set("base_path", JsonValue::String(self.base_path.clone()));
        obj.set("route_count", JsonValue::Int(self.route_count as i64));
        obj.set("dossier_count", JsonValue::Int(self.dossier_count as i64));
        obj.set(
            "ledger_source_count",
            JsonValue::Int(self.ledger_source_count as i64),
        );
        obj.set("paper_count", JsonValue::Int(self.paper_count as i64));
        obj.set("subtrack_count", JsonValue::Int(self.subtrack_count as i64));
        obj.set(
            "scenario_round_count",
            JsonValue::Int(self.scenario_round_count as i64),
        );
        obj.set("js_file_count", JsonValue::Int(self.js_file_count as i64));
        obj.set(
            "wasm_file_count",
            JsonValue::Int(self.wasm_file_count as i64),
        );
        obj.set(
            "non_arcade_js_file_count",
            JsonValue::Int(self.non_arcade_js_file_count as i64),
        );
        obj.set(
            "non_arcade_wasm_file_count",
            JsonValue::Int(self.non_arcade_wasm_file_count as i64),
        );
        obj.set(
            "arcade_js_file_count",
            JsonValue::Int(self.arcade_js_file_count as i64),
        );
        obj.set(
            "arcade_wasm_file_count",
            JsonValue::Int(self.arcade_wasm_file_count as i64),
        );
        obj.set(
            "arcade_wasm_gzip_bytes",
            JsonValue::Int(self.arcade_wasm_gzip_bytes as i64),
        );
        obj.set(
            "arcade_boot_js_gzip_bytes",
            JsonValue::Int(self.arcade_boot_js_gzip_bytes as i64),
        );
        obj.set(
            "tools_page_gzip_bytes",
            JsonValue::Int(self.tools_page_gzip_bytes as i64),
        );
        obj.set("total_bytes", JsonValue::Int(self.total_bytes as i64));
        obj.set(
            "release_manifest_sha256",
            JsonValue::opt_string(self.release_manifest_sha256.as_deref()),
        );
        obj.set(
            "bench_receipt_sha256",
            JsonValue::opt_string(self.bench_receipt_sha256.as_deref()),
        );
        obj.set(
            "attack_proof_sha256",
            JsonValue::opt_string(self.attack_proof_sha256.as_deref()),
        );
        obj.set(
            "broken_link_count",
            JsonValue::Int(self.broken_link_count as i64),
        );
        let mut s = obj.to_pretty_string();
        s.push('\n');
        s
    }

    pub fn write_to(&self, out_dir: &Path) -> Result<(), SiteError> {
        fs::write(out_dir.join("build-manifest.json"), self.to_json_string())?;
        Ok(())
    }
}

pub fn is_valid_git_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn resolve_git_sha(repo_root: &Path) -> String {
    if let Ok(sha) = env::var("SRX_GIT_SHA") {
        let trimmed = sha.trim();
        if is_valid_git_sha(trimmed) {
            return trimmed.to_owned();
        }
    }
    if let Ok(sha) = env::var("GITHUB_SHA") {
        let trimmed = sha.trim();
        if is_valid_git_sha(trimmed) {
            return trimmed.to_owned();
        }
    }
    let mut cmd = crate::hardened_git_cmd(repo_root);
    cmd.args(["rev-parse", "HEAD"]);
    if let Ok(output) = crate::run_command_bounded(
        &mut cmd,
        None,
        crate::GIT_CMD_TIMEOUT,
        4_096,
        crate::MAX_CMD_STDERR_BYTES,
    ) && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
    {
        let trimmed = text.trim();
        if is_valid_git_sha(trimmed) {
            return trimmed.to_owned();
        }
    }
    "unknown".to_owned()
}
