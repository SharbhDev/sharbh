//! Gateway response header parsing, amber backpressure throttling, `pack` bulk guard, and canaries.

use crate::{BillingClass, LlmError, ModelIntent};
use sha2::{Digest, Sha256};
use srx_proto::SignedRouteAttestation;
use srx_proto::{
    CanaryProbeRecord, CanaryProbeVerdict, GATEWAY_PACK_MAX_CONCURRENT_STREAMS,
    GatewayResponseMeta, HDR_SRX_COST_MICROS, HDR_SRX_LIMIT_KIND, HDR_SRX_QUOTA_REMAINING_MICROS,
    HDR_SRX_QUOTA_RESET_AT, HDR_SRX_QUOTA_STATE, HDR_SRX_ROUTE_ATTESTATION, HDR_SRX_STICKY_HIT,
    HDR_SRX_UPSTREAM_PROVIDER, HDR_SRX_ZDR_ASSURANCE, QuotaBackpressureState, QuotaWindowKind,
    ZdrAssurance,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

const MAX_SCALAR_HEADER_BYTES: usize = 128;
const MAX_ATTESTATION_HEADER_BYTES: usize = 8 * 1024;
const MAX_BACKPRESSURE_PROVIDERS: usize = 256;
const MAX_CANARY_OUTPUT_BYTES: usize = 256 * 1024;

fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_unsafe_header_value(raw: &str, max_bytes: usize) -> bool {
    raw.trim().is_empty()
        || raw.len() > max_bytes
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
}

fn parse_zdr_assurance(raw: &str) -> Option<ZdrAssurance> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "contractual_dpa_pinned" => Some(ZdrAssurance::ContractualDpaPinned),
        "self_reported_aggregator" => Some(ZdrAssurance::SelfReportedAggregator),
        "unverified" => Some(ZdrAssurance::Unverified),
        _ => None,
    }
}

fn parse_quota_state(raw: &str) -> Option<QuotaBackpressureState> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "green" => Some(QuotaBackpressureState::Green),
        "amber" => Some(QuotaBackpressureState::Amber),
        "red" => Some(QuotaBackpressureState::Red),
        _ => None,
    }
}

fn parse_limit_kind_gateway(raw: &str) -> Option<QuotaWindowKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "burst" => Some(QuotaWindowKind::Burst),
        "rolling_5h" => Some(QuotaWindowKind::Rolling5h),
        "rolling_7d" => Some(QuotaWindowKind::Rolling7d),
        "rolling_30d" => Some(QuotaWindowKind::Rolling30d),
        _ => None,
    }
}

/// Case-insensitively parses the 9 canonical `X-Srx-*` Gateway response headers.
pub fn parse_gateway_response_headers(headers: &[(String, String)]) -> GatewayResponseMeta {
    let mut meta = GatewayResponseMeta::default();
    for (name, val) in headers {
        let key = name.trim().to_ascii_lowercase();
        let max_len = if key == HDR_SRX_ROUTE_ATTESTATION {
            MAX_ATTESTATION_HEADER_BYTES
        } else {
            MAX_SCALAR_HEADER_BYTES
        };
        if is_unsafe_header_value(val, max_len) {
            continue;
        }
        let trimmed = val.trim();
        match key.as_str() {
            HDR_SRX_UPSTREAM_PROVIDER => meta.upstream_provider = Some(trimmed.to_owned()),
            HDR_SRX_STICKY_HIT => {
                meta.sticky_hit = match trimmed.to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                };
            }
            HDR_SRX_ZDR_ASSURANCE => meta.zdr_assurance = parse_zdr_assurance(trimmed),
            HDR_SRX_COST_MICROS => meta.cost_micros = trimmed.parse().ok(),
            HDR_SRX_QUOTA_REMAINING_MICROS => meta.quota_remaining_micros = trimmed.parse().ok(),
            HDR_SRX_QUOTA_RESET_AT => meta.quota_reset_at_secs = trimmed.parse().ok(),
            HDR_SRX_QUOTA_STATE => meta.quota_state = parse_quota_state(trimmed),
            HDR_SRX_LIMIT_KIND => meta.limit_kind = parse_limit_kind_gateway(trimmed),
            HDR_SRX_ROUTE_ATTESTATION => meta.route_attestation_raw = Some(trimmed.to_owned()),
            _ => {}
        }
    }
    meta
}

/// Tracks per-provider `X-Srx-Quota-State` backpressure (`green`, `amber`, `red`).
#[derive(Debug, Default)]
pub struct AmberBackpressureController {
    states: Mutex<BTreeMap<String, QuotaBackpressureState>>,
}

impl AmberBackpressureController {
    /// Creates a new controller defaulting every provider to [`QuotaBackpressureState::Green`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the latest observed backpressure state for `provider`.
    pub fn record_state(&self, provider: &str, state: QuotaBackpressureState) {
        if is_unsafe_header_value(provider, MAX_SCALAR_HEADER_BYTES) {
            return;
        }
        let key = provider.trim().to_ascii_lowercase();
        if let Ok(mut guard) = self.states.lock() {
            if !guard.contains_key(&key) && guard.len() >= MAX_BACKPRESSURE_PROVIDERS {
                return;
            }
            guard.insert(key, state);
        }
    }

    /// Records `quota_state` from parsed Gateway response headers when present.
    pub fn record_from_meta(&self, provider: &str, meta: &GatewayResponseMeta) {
        if let Some(state) = meta.quota_state {
            self.record_state(provider, state);
        }
    }

    /// Returns the active backpressure state for `provider`.
    pub fn state_of(&self, provider: &str) -> QuotaBackpressureState {
        let key = provider.trim().to_ascii_lowercase();
        self.states
            .lock()
            .ok()
            .and_then(|g| g.get(&key).copied())
            .unwrap_or(QuotaBackpressureState::Green)
    }

    /// Caps concurrent fan-out slots to `<= 2` in `amber` and `0` in `red`.
    pub fn effective_fanout_slots(&self, provider: &str, requested_slots: u32) -> u32 {
        match self.state_of(provider) {
            QuotaBackpressureState::Green => requested_slots,
            QuotaBackpressureState::Amber => {
                requested_slots.min(GATEWAY_PACK_MAX_CONCURRENT_STREAMS)
            }
            QuotaBackpressureState::Red => 0,
        }
    }

    /// Routes `Quick` and `EditPredict` turns to local models during `amber` or `red`.
    pub fn should_route_intent_locally(&self, provider: &str, intent: ModelIntent) -> bool {
        matches!(
            self.state_of(provider),
            QuotaBackpressureState::Amber | QuotaBackpressureState::Red
        ) && matches!(intent, ModelIntent::Quick | ModelIntent::EditPredict)
    }
}

/// Blocks bulk `DarkFactory` or `Refinery` fan-out jobs on `BillingClass::QuotaPack`.
pub fn check_pack_bulk_admission(
    billing_class: BillingClass,
    is_bulk_wave: bool,
) -> Result<(), LlmError> {
    if billing_class == BillingClass::QuotaPack && is_bulk_wave {
        return Err(LlmError::PermissionDenied { status: 403 });
    }
    Ok(())
}

/// Verifies `X-Srx-Route-Attestation` Ed25519 signatures against pinned `UserGlobal` keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayAttestationVerifier {
    pub trusted_keys: BTreeMap<String, String>,
    pub revoked_keys: BTreeSet<String>,
    pub require_attestation: bool,
}

impl GatewayAttestationVerifier {
    /// Creates an empty verifier with attestation optional by default.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a pinned lowercase 64-character hex Ed25519 public key for `key_id`.
    pub fn with_trusted_key(
        mut self,
        key_id: impl Into<String>,
        pubkey_hex: impl Into<String>,
    ) -> Self {
        self.trusted_keys.insert(key_id.into(), pubkey_hex.into());
        self
    }

    /// Marks `key_id` as revoked so attestations signed by it fail closed.
    pub fn with_revoked_key(mut self, key_id: impl Into<String>) -> Self {
        self.revoked_keys.insert(key_id.into());
        self
    }

    /// Requires every successful response to carry a valid `X-Srx-Route-Attestation` header.
    pub fn with_required(mut self, require: bool) -> Self {
        self.require_attestation = require;
        self
    }

    /// Verifies an optional raw Base64 `x-srx-route-attestation` header value.
    pub fn verify_header(
        &self,
        raw_header: Option<&str>,
        expected_request_id: Option<&str>,
    ) -> Result<Option<SignedRouteAttestation>, LlmError> {
        let Some(raw) = raw_header else {
            if self.require_attestation {
                return Err(LlmError::RouteAttestationInvalid {
                    detail: "missing x-srx-route-attestation header".to_owned(),
                });
            }
            return Ok(None);
        };
        let verified = srx_policy::verify_route_attestation_header(
            raw,
            &self.trusted_keys,
            &self.revoked_keys,
            expected_request_id,
        )
        .map_err(|err| LlmError::RouteAttestationInvalid {
            detail: err.to_string(),
        })?;
        Ok(Some(verified))
    }
}

/// Specification for a deterministic temperature-0 JSON canary probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryProbeSpec {
    pub probe_id: String,
    pub upstream_provider: String,
    pub model_id: String,
    pub required_json_keys: Vec<String>,
    pub expected_canonical_sha256: String,
}

/// Evaluates raw canary probe output for JSON integrity and silent quantization drift.
pub fn evaluate_canary_response(
    spec: &CanaryProbeSpec,
    raw_output: &str,
    checked_utc_secs: i64,
) -> CanaryProbeRecord {
    let trimmed = raw_output.trim();
    if trimmed.len() > MAX_CANARY_OUTPUT_BYTES {
        return CanaryProbeRecord {
            upstream_provider: spec.upstream_provider.clone(),
            model_id: spec.model_id.clone(),
            probe_id: spec.probe_id.clone(),
            verdict: CanaryProbeVerdict::FormatCorrupted,
            expected_sha256: spec.expected_canonical_sha256.clone(),
            actual_sha256: String::new(),
            checked_utc_secs,
        };
    }
    let actual_sha256: String = Sha256::digest(trimmed.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let verdict = match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Object(obj)) => {
            if spec
                .required_json_keys
                .iter()
                .any(|k| !obj.contains_key(k.as_str()))
                || actual_sha256 != spec.expected_canonical_sha256
            {
                CanaryProbeVerdict::QuantizationDegraded
            } else {
                CanaryProbeVerdict::Healthy
            }
        }
        _ => CanaryProbeVerdict::FormatCorrupted,
    };
    CanaryProbeRecord {
        upstream_provider: spec.upstream_provider.clone(),
        model_id: spec.model_id.clone(),
        probe_id: spec.probe_id.clone(),
        verdict,
        expected_sha256: spec.expected_canonical_sha256.clone(),
        actual_sha256,
        checked_utc_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_whitespace_only_and_invisible_gateway_headers() {
        let headers = vec![
            (HDR_SRX_UPSTREAM_PROVIDER.to_owned(), "   ".to_owned()),
            (
                HDR_SRX_ROUTE_ATTESTATION.to_owned(),
                "abc\u{200B}\u{E0041}".to_owned(),
            ),
            (HDR_SRX_QUOTA_STATE.to_owned(), "amber\u{FEFF}".to_owned()),
        ];
        let meta = parse_gateway_response_headers(&headers);
        assert_eq!(meta.upstream_provider, None);
        assert_eq!(meta.route_attestation_raw, None);
        assert_eq!(meta.quota_state, None);
    }

    #[test]
    fn amber_controller_caps_providers_and_canary_rejects_oversized_output() {
        let ctrl = AmberBackpressureController::new();
        ctrl.record_state("   ", QuotaBackpressureState::Red);
        ctrl.record_state("bad\u{200B}id", QuotaBackpressureState::Red);
        for i in 0..MAX_BACKPRESSURE_PROVIDERS {
            ctrl.record_state(&format!("p-{i}"), QuotaBackpressureState::Amber);
        }
        ctrl.record_state("overflow-provider", QuotaBackpressureState::Red);
        assert_eq!(
            ctrl.state_of("overflow-provider"),
            QuotaBackpressureState::Green
        );

        let spec = CanaryProbeSpec {
            probe_id: "p1".to_owned(),
            upstream_provider: "anthropic".to_owned(),
            model_id: "m1".to_owned(),
            required_json_keys: vec!["ok".to_owned()],
            expected_canonical_sha256: "a".repeat(64),
        };
        let huge = format!("{{\"ok\":\"{}\"}}", "x".repeat(MAX_CANARY_OUTPUT_BYTES));
        let rec = evaluate_canary_response(&spec, &huge, 1_700_000_000);
        assert_eq!(rec.verdict, CanaryProbeVerdict::FormatCorrupted);
    }
}
