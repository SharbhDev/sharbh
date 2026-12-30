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
const MAX_ROUTE_ATTESTATION_HEADER_BYTES: usize = 8 * 1024;
const MAX_GATEWAY_HEADERS: usize = 256;
const MAX_CANARY_OUTPUT_BYTES: usize = 256 * 1024;

fn is_unsafe_header_value(raw: &str, max_bytes: usize) -> bool {
    raw.trim().is_empty()
        || raw.len() > max_bytes
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || srx_proto::is_invisible_format(c))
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

/// Maximum distinct non-`green` providers retained in [`AmberBackpressureController`].
pub const MAX_TRACKED_BACKPRESSURE_PROVIDERS: usize = 128;
const MAX_BACKPRESSURE_PROVIDER_BYTES: usize = 128;

fn normalize_backpressure_provider(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_BACKPRESSURE_PROVIDER_BYTES
        || trimmed.chars().any(|c| {
            c == '\0' || c.is_control() || c.is_whitespace() || srx_proto::is_invisible_format(c)
        })
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Case-insensitively parses the 9 canonical `X-Srx-*` Gateway response headers.
pub fn parse_gateway_response_headers(headers: &[(String, String)]) -> GatewayResponseMeta {
    let mut meta = GatewayResponseMeta::default();
    let mut attestation_seen = false;
    let mut attestation_duplicate = false;
    let mut zdr_seen = false;
    let mut zdr_duplicate = false;
    for (name, val) in headers.iter().take(MAX_GATEWAY_HEADERS) {
        let key = name.trim().to_ascii_lowercase();
        if key == HDR_SRX_ROUTE_ATTESTATION {
            if attestation_seen {
                attestation_duplicate = true;
                meta.route_attestation_raw = None;
                continue;
            }
            attestation_seen = true;
        }
        if key == HDR_SRX_ZDR_ASSURANCE {
            if zdr_seen {
                zdr_duplicate = true;
                meta.zdr_assurance = None;
                continue;
            }
            zdr_seen = true;
        }
        let max_len = if key == HDR_SRX_ROUTE_ATTESTATION {
            MAX_ROUTE_ATTESTATION_HEADER_BYTES
        } else {
            MAX_SCALAR_HEADER_BYTES
        };
        if is_unsafe_header_value(val, max_len) {
            continue;
        }
        let trimmed = val.trim();
        match key.as_str() {
            HDR_SRX_UPSTREAM_PROVIDER => {
                if !trimmed.chars().any(char::is_whitespace) {
                    meta.upstream_provider = Some(trimmed.to_owned());
                }
            }
            HDR_SRX_STICKY_HIT => {
                meta.sticky_hit = match trimmed.to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                };
            }
            HDR_SRX_ZDR_ASSURANCE if !zdr_duplicate => {
                meta.zdr_assurance = parse_zdr_assurance(trimmed);
            }
            HDR_SRX_COST_MICROS => meta.cost_micros = trimmed.parse().ok(),
            HDR_SRX_QUOTA_REMAINING_MICROS => meta.quota_remaining_micros = trimmed.parse().ok(),
            HDR_SRX_QUOTA_RESET_AT => meta.quota_reset_at_secs = trimmed.parse().ok(),
            HDR_SRX_QUOTA_STATE => meta.quota_state = parse_quota_state(trimmed),
            HDR_SRX_LIMIT_KIND => meta.limit_kind = parse_limit_kind_gateway(trimmed),
            HDR_SRX_ROUTE_ATTESTATION if !attestation_duplicate => {
                meta.route_attestation_raw = Some(trimmed.to_owned());
            }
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

    /// Returns the number of non-`green` providers currently tracked.
    pub fn tracked_provider_count(&self) -> usize {
        self.states.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Records the latest observed backpressure state for `provider`.
    pub fn record_state(&self, provider: &str, state: QuotaBackpressureState) {
        let Some(key) = normalize_backpressure_provider(provider) else {
            return;
        };
        if let Ok(mut guard) = self.states.lock() {
            if state == QuotaBackpressureState::Green {
                guard.remove(&key);
                return;
            }
            if !guard.contains_key(&key) && guard.len() >= MAX_TRACKED_BACKPRESSURE_PROVIDERS {
                let evict_key = guard
                    .iter()
                    .find_map(|(k, v)| (*v == QuotaBackpressureState::Amber).then(|| k.clone()))
                    .or_else(|| {
                        (state == QuotaBackpressureState::Red)
                            .then(|| guard.keys().next().cloned())
                            .flatten()
                    });
                let Some(evict) = evict_key else {
                    return;
                };
                guard.remove(&evict);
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
        let Some(key) = normalize_backpressure_provider(provider) else {
            return QuotaBackpressureState::Green;
        };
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

    /// Constructs a verifier directly from pinned and revoked key maps.
    pub fn from_maps(
        trusted_keys: BTreeMap<String, String>,
        revoked_keys: BTreeSet<String>,
        require_attestation: bool,
    ) -> Self {
        Self {
            trusted_keys,
            revoked_keys,
            require_attestation,
        }
    }

    /// Counts pinned keys that are not revoked.
    pub fn active_key_count(&self) -> usize {
        self.trusted_keys
            .keys()
            .filter(|k| !self.revoked_keys.contains(*k))
            .count()
    }

    /// Returns `true` when at least one non-revoked trusted key is configured.
    pub fn has_active_keys(&self) -> bool {
        self.active_key_count() > 0
    }

    /// Rejects outbound calls before network I/O when attestation is required with no active keys.
    pub fn ensure_preflight_ready(&self) -> Result<(), LlmError> {
        if self.require_attestation && !self.has_active_keys() {
            return Err(LlmError::RouteAttestationInvalid {
                detail:
                    "no active trusted gateway keys available (all pinned keys missing or revoked)"
                        .to_owned(),
            });
        }
        Ok(())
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
        if raw.is_empty()
            || raw.len() > MAX_ROUTE_ATTESTATION_HEADER_BYTES
            || raw
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || srx_proto::is_invisible_format(c))
        {
            return Err(LlmError::RouteAttestationInvalid {
                detail: "invalid or oversized x-srx-route-attestation header".to_owned(),
            });
        }
        if self.trusted_keys.is_empty() {
            return Err(LlmError::RouteAttestationInvalid {
                detail: "no trusted gateway attestation keys configured".to_owned(),
            });
        }
        let verified = srx_proto::verify_route_attestation_header(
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
    if raw_output.len() > MAX_CANARY_OUTPUT_BYTES {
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
    let trimmed = raw_output.trim();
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
    fn gateway_attestation_verifier_rejects_malformed_and_unpinned_headers() {
        let empty_verifier = GatewayAttestationVerifier::new();
        assert!(matches!(
            empty_verifier.verify_header(Some("abc"), None),
            Err(LlmError::RouteAttestationInvalid { .. })
        ));

        let verifier = GatewayAttestationVerifier::new().with_trusted_key("k1", "aa".repeat(32));
        assert!(matches!(
            verifier.verify_header(Some(""), None),
            Err(LlmError::RouteAttestationInvalid { .. })
        ));
        let oversized = "a".repeat(MAX_ROUTE_ATTESTATION_HEADER_BYTES + 1);
        assert!(matches!(
            verifier.verify_header(Some(&oversized), None),
            Err(LlmError::RouteAttestationInvalid { .. })
        ));
        for bad in ["a b", "a\nb", "a\u{202e}b", "a\u{0007}b"] {
            assert!(
                matches!(
                    verifier.verify_header(Some(bad), None),
                    Err(LlmError::RouteAttestationInvalid { .. })
                ),
                "expected rejection for header {bad:?}"
            );
        }
    }

    #[test]
    fn parse_gateway_response_headers_drops_duplicate_attestation_headers() {
        let single = parse_gateway_response_headers(&[(
            "X-Srx-Route-Attestation".to_owned(),
            "valid-att-1".to_owned(),
        )]);
        assert_eq!(single.route_attestation_raw.as_deref(), Some("valid-att-1"));

        let dup_valid = parse_gateway_response_headers(&[
            ("X-Srx-Route-Attestation".to_owned(), "att-1".to_owned()),
            ("x-srx-route-attestation".to_owned(), "att-2".to_owned()),
        ]);
        assert!(dup_valid.route_attestation_raw.is_none());

        let dup_invalid_first = parse_gateway_response_headers(&[
            ("X-Srx-Route-Attestation".to_owned(), String::new()),
            ("x-srx-route-attestation".to_owned(), "att-2".to_owned()),
        ]);
        assert!(dup_invalid_first.route_attestation_raw.is_none());
    }

    #[test]
    fn amber_backpressure_controller_bounds_entries_clears_green_and_ignores_unsafe_keys() {
        let ctrl = AmberBackpressureController::new();
        ctrl.record_state("anthropic", QuotaBackpressureState::Amber);
        assert_eq!(ctrl.tracked_provider_count(), 1);
        ctrl.record_state("ANTHROPIC", QuotaBackpressureState::Green);
        assert_eq!(ctrl.tracked_provider_count(), 0);
        assert_eq!(ctrl.state_of("anthropic"), QuotaBackpressureState::Green);

        let too_long = "p".repeat(MAX_BACKPRESSURE_PROVIDER_BYTES + 1);
        for bad in ["", "bad space", "bad\u{202e}bidi", too_long.as_str()] {
            ctrl.record_state(bad, QuotaBackpressureState::Red);
        }
        assert_eq!(ctrl.tracked_provider_count(), 0);

        for i in 0..(MAX_TRACKED_BACKPRESSURE_PROVIDERS + 20) {
            ctrl.record_state(&format!("prov-{i}"), QuotaBackpressureState::Amber);
        }
        assert_eq!(
            ctrl.tracked_provider_count(),
            MAX_TRACKED_BACKPRESSURE_PROVIDERS
        );

        ctrl.record_state("critical-red", QuotaBackpressureState::Red);
        assert_eq!(
            ctrl.tracked_provider_count(),
            MAX_TRACKED_BACKPRESSURE_PROVIDERS
        );
        assert_eq!(ctrl.state_of("critical-red"), QuotaBackpressureState::Red);

        let full_red = AmberBackpressureController::new();
        for i in 0..MAX_TRACKED_BACKPRESSURE_PROVIDERS {
            full_red.record_state(&format!("red-{i}"), QuotaBackpressureState::Red);
        }
        full_red.record_state("amber-extra", QuotaBackpressureState::Amber);
        assert_eq!(
            full_red.tracked_provider_count(),
            MAX_TRACKED_BACKPRESSURE_PROVIDERS
        );
        assert_eq!(
            full_red.state_of("amber-extra"),
            QuotaBackpressureState::Green
        );
        assert_eq!(full_red.state_of("red-0"), QuotaBackpressureState::Red);
    }

    #[test]
    fn rejects_whitespace_only_header_and_oversized_canary_payload() {
        assert!(is_unsafe_header_value("   ", MAX_SCALAR_HEADER_BYTES));

        let spec = CanaryProbeSpec {
            upstream_provider: "openai".to_owned(),
            model_id: "gpt-5".to_owned(),
            probe_id: "probe-1".to_owned(),
            required_json_keys: vec!["ok".to_owned()],
            expected_canonical_sha256: "0".repeat(64),
        };
        let huge = format!("{{\"ok\":\"{}\"}}", "x".repeat(MAX_CANARY_OUTPUT_BYTES));
        let rec = evaluate_canary_response(&spec, &huge, 1_700_000_000);
        assert_eq!(rec.verdict, CanaryProbeVerdict::FormatCorrupted);
        assert!(rec.actual_sha256.is_empty());
    }
}
