//! Parity between the private invisible-character guards and the canonical table (`ADR-0034`).
//!
//! Each test walks every Unicode scalar (`0..=0x10FFFF`, surrogates skipped) through one
//! public validator. The validator must reject every scalar that
//! [`srx_proto::is_invisible_or_control`] rejects. The tests do not require the reverse:
//! a validator may reject more scalars than the canonical table.

#![forbid(unsafe_code)]

use srx_proto::*;

/// Every Unicode scalar value in order, with the surrogate gap skipped.
fn all_scalars() -> impl Iterator<Item = char> {
    (0u32..=0x10FFFF).filter_map(char::from_u32)
}

/// Asserts that `guard_rejects` covers the canonical rejection set and reports the first gap.
///
/// The walk visits every scalar. The `&&` short circuit calls the validator only for scalars
/// that the canonical table rejects, so each test completes in well under one second.
fn assert_covers_canonical(name: &str, mut guard_rejects: impl FnMut(char) -> bool) {
    assert!(
        !guard_rejects('a'),
        "{name}: the fixture must accept plain ASCII"
    );
    let mut missed: Vec<u32> = Vec::new();
    for ch in all_scalars() {
        if is_invisible_or_control(ch) && !guard_rejects(ch) {
            missed.push(ch as u32);
        }
    }
    let first = missed.first().copied().unwrap_or(0);
    assert!(
        missed.is_empty(),
        "{name}: canonical table rejects {} scalar(s) the guard accepts; first U+{first:04X}",
        missed.len()
    );
}

fn report_fixture(title: String) -> ReportDraft {
    ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::WrongResult),
        title,
        rendered_body: String::from("## Steps\n1. Run command\n2. Observe output"),
        crate_scope: Some(String::from("srx-proto")),
        labels: vec![String::from("bug")],
    }
}

fn push_card_fixture(license_spdx: String) -> PluginPushApprovalCard {
    PluginPushApprovalCard {
        request_id: [1u8; 16],
        plugin_id: String::from("acme/lint"),
        bundle_cas_digest: format!("blake3:{}", "ab".repeat(32)),
        license_spdx,
        trust_rank: TrustRank::VerifiedArtifact,
        crl_state: PluginCrlState::Fresh,
        bucket_summary: vec![String::from("Files: read-only")],
        expires_ns: 1_900_000_000_000_000_000,
    }
}

#[test]
fn scalar_walk_covers_every_non_surrogate_code_point() {
    assert_eq!(all_scalars().count(), 0x11_0000 - 0x800);
}

#[test]
fn report_title_guard_covers_canonical_table() {
    assert_covers_canonical("ReportDraft::validate_bounds title", |ch| {
        report_fixture(format!("Fix{ch}bug"))
            .validate_bounds()
            .is_err()
    });
}

#[test]
fn plugin_push_license_guard_covers_canonical_table() {
    assert_covers_canonical("encode_plugin_push_payload license_spdx", |ch| {
        encode_plugin_push_payload(&push_card_fixture(format!("MIT{ch}"))).is_err()
    });
}

#[test]
fn mcp_search_query_guard_covers_canonical_table() {
    assert_covers_canonical("McpSearchReq::validate query", |ch| {
        McpSearchReq {
            session_id: SessionId([1u8; 16]),
            query: format!("x{ch}y"),
            max_results: 10,
        }
        .validate()
        .is_err()
    });
}

#[test]
fn scrub_handle_label_guard_covers_canonical_table() {
    let id = canonical_account_id("openai", "work");
    assert_covers_canonical("scrub_handle_label filter", |ch| {
        scrub_handle_label(&format!("ab{ch}cd"), id) == "abcd"
    });
}

#[test]
fn tofu_peer_id_guard_covers_canonical_table() {
    assert_covers_canonical("PqcEnvelopeTofuPin::from_persisted peer_id", |ch| {
        PqcEnvelopeTofuPin::from_persisted(format!("peer{ch}id"), 1).is_err()
    });
}

/// `LocalRpcClient::connect` validates the socket path before any file system access.
/// A plain ASCII path reaches the `symlink_metadata` call and fails with `ProtoError::Io`.
#[cfg(unix)]
#[test]
fn ipc_socket_path_guard_covers_canonical_table() {
    assert_covers_canonical("LocalRpcClient::connect socket path", |ch| {
        let path = format!("srx{ch}.sock");
        matches!(
            LocalRpcClient::connect(std::path::Path::new(&path), SocketPlane::Client),
            Err(ProtoError::PeerAuthFailed { reason }) if reason.contains("invisible")
        )
    });
}
