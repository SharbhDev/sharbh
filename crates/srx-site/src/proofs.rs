//! Zero-JS build-verified Act-1 capability proof table for `/benchmarks/`.

use crate::error::SiteError;
use crate::markdown::html_escape;
use std::path::Path;

struct Act1ProofAnchor {
    title: &'static str,
    commit_ref: &'static str,
    anchor_rel: &'static str,
    boundary: &'static str,
    local_cmd: &'static str,
}

const ACT1_PROOF_ANCHORS: &[Act1ProofAnchor] = &[
    Act1ProofAnchor {
        title: "Orca Parity & CoW Worktrees",
        commit_ref: "1e424f28",
        anchor_rel: "crates/srx/src/orca_cli.rs",
        boundary: "CoW Git worktrees, srx worker --on/--inject, srx inbox ask, srx skills get, and srx import orca.",
        local_cmd: "cargo run -p srx -- import orca --help",
    },
    Act1ProofAnchor {
        title: "Opt-In pqc_strict_tls",
        commit_ref: "c41c6971",
        anchor_rel: "crates/srx-sandbox/src/proxy_server.rs",
        boundary: "ML-KEM-768 key, ciphertext, and shared-secret bounds plus all-zero peer share rejection in srx-proxy and ScopedReverseProxy.",
        local_cmd: "cargo test -p srx-sandbox --test pqc_tls",
    },
    Act1ProofAnchor {
        title: "Sovereign IdentityDetailView",
        commit_ref: "d2de2d8c",
        anchor_rel: "crates/srx-tui/src/render.rs",
        boundary: "Read-only identity detail panels with PQC, TV kiosk, and AirgapLocal filtering across UI, TUI, and Web.",
        local_cmd: "cargo test -p srx-kit",
    },
    Act1ProofAnchor {
        title: "Live Code Mode & BYO MCP",
        commit_ref: "ee2de710",
        anchor_rel: "crates/srx-agent/src/codemode.rs",
        boundary: "Live srx-agent resume, stdio BYO MCP forwarding, and bounded UI trace panels.",
        local_cmd: "cargo test -p srx-agent",
    },
    Act1ProofAnchor {
        title: "Thread Capsule Keys & TUI /collab",
        commit_ref: "3f92f8bb",
        anchor_rel: "crates/srx-tui/src/app.rs",
        boundary: "Phase 8 thread capsule keys, TUI /collab rooms, and mobile SSRF parity checks.",
        local_cmd: "cargo test -p srx-tui --lib",
    },
    Act1ProofAnchor {
        title: "Metal Fused Inference",
        commit_ref: "2323233e",
        anchor_rel: "crates/srx-llm/src/gqa.rs",
        boundary: "Fused QKV/GateUp projections, F16 QK RoPE on Metal, and batched command buffers in srx-llm.",
        local_cmd: "cargo test -p srx-llm --test gqa_parity",
    },
    Act1ProofAnchor {
        title: "Live X-Wing v2 Identity E2E",
        commit_ref: "8c611657",
        anchor_rel: "crates/srx-collab/tests/identity_v040_federation.rs",
        boundary: "Live X-Wing v2 hybrid PQC identity federation suites and identity-pqc CI checks.",
        local_cmd: "cargo xtask pqc linked-e2e",
    },
    Act1ProofAnchor {
        title: "Operator Web Identity Controls",
        commit_ref: "1c6eb000",
        anchor_rel: "crates/srx-web/src/server.rs",
        boundary: "Operator-only identity device, TV link, and federation APIs with zero-JS controls and kiosk/airgap guards.",
        local_cmd: "cargo test -p srx-web",
    },
    Act1ProofAnchor {
        title: "Batched Quantized KV & O(1) Decoder",
        commit_ref: "d2512c7d",
        anchor_rel: "crates/srx-llm/src/kv.rs",
        boundary: "Batched K+V quantized KV cache ops, O(1) incremental decoder, and 3 AM rotation telemetry.",
        local_cmd: "cargo test -p srx-llm",
    },
    Act1ProofAnchor {
        title: "Split Media/Browser WebView IPC",
        commit_ref: "3972d88c",
        anchor_rel: "crates/srx-webview/src/ipc.rs",
        boundary: "Split --mode media/browser webview roles with 0x01/0x02 tagged binary IPC framing.",
        local_cmd: "cargo test -p srx-webview",
    },
];

/// Renders the `0 B JS` build-verified Act-1 capability proofs section.
///
/// Fails closed if any referenced source anchor path is missing from `repo_root`.
pub fn render_act1_proofs_section(repo_root: &Path) -> Result<String, SiteError> {
    let mut rows = String::new();
    for entry in ACT1_PROOF_ANCHORS {
        let abs = repo_root.join(entry.anchor_rel);
        if !abs.is_file() {
            return Err(SiteError::ParityMismatch(format!(
                "Act-1 proof anchor '{}' ({}) is missing from repository.",
                entry.anchor_rel, entry.commit_ref
            )));
        }
        rows.push_str(&format!(
            "<tr><td><strong>{}</strong> (<code>{}</code>)</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
            html_escape(entry.title),
            html_escape(entry.commit_ref),
            html_escape(entry.anchor_rel),
            html_escape(entry.boundary),
            html_escape(entry.local_cmd),
        ));
    }
    Ok(format!(
        "<section aria-label=\"Act-1 Source-Verified Proofs\">\n\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--info\">Source-Verified &middot; Runs Locally via Cargo / CLI</span> &middot; 0 B JS &middot; 0 B WASM</div>\n\
<h2>Act-1 Capability Proofs (<code>sharbh</code> Core)</h2>\n\
<p class=\"muted\">Every row checks its repository source file at site build time. Run the listed Cargo or CLI command locally to execute tests.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Capability</th><th>Source Anchor</th><th>Enforcement / Scope</th><th>Local Command</th></tr></thead><tbody>{rows}</tbody></table></div>\n\
</section>\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn act1_proof_anchors_resolve_and_render_zero_js() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let html = render_act1_proofs_section(&root)
            .unwrap_or_else(|e| panic!("render_act1_proofs_section failed: {e}"));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.contains("style=\""));
        for needle in [
            "import orca",
            "pqc_strict_tls",
            "IdentityDetailView",
            "Code Mode",
            "/collab",
            "RoPE",
            "X-Wing v2",
            "srx-web",
            "O(1) incremental decoder",
            "srx-webview",
        ] {
            assert!(html.contains(needle), "missing '{needle}' in proofs HTML");
        }
        assert!(render_act1_proofs_section(Path::new("/nonexistent/repo")).is_err());
    }
}
