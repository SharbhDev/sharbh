//! Opt-in OTLP exporter mapped to `semconv-genai-dev` (`v1.42.0`, zero phone-home default).

use crate::error::TelemetryError;
use crate::scrub::scrub_span_event;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use srx_proto::{AdeSpanEvent, SpanBucket};

/// Explicit opt-in configuration for OTLP export.
/// Ignores ambient `OTEL_EXPORTER_OTLP_*` environment variables unless `enabled == true`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpExportConfig {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub include_prompt_text: bool,
}

fn bucket_name(bucket: SpanBucket) -> &'static str {
    match bucket {
        SpanBucket::Llm => "llm",
        SpanBucket::RemoteCompute => "remote_compute",
        SpanBucket::Queue => "queue",
        SpanBucket::HumanWait => "human_wait",
        SpanBucket::LocalTool => "local_tool",
        SpanBucket::OfflineTransferIo => "offline_transfer_io",
        SpanBucket::ProximityRadio => "proximity_radio",
        SpanBucket::MeshOffload => "mesh_offload",
        SpanBucket::IdentitySync => "identity_sync",
    }
}

fn map_semconv_key(key: &str) -> &str {
    match key {
        "operation" => "gen_ai.operation.name",
        "provider_name" => "gen_ai.provider.name",
        "request_model" => "gen_ai.request.model",
        "response_model" => "gen_ai.response.model",
        "input_tokens" => "gen_ai.usage.input_tokens",
        "cached_input_tokens" => "gen_ai.usage.cache_read.input_tokens",
        "cache_creation_input_tokens" => "gen_ai.usage.cache_creation.input_tokens",
        "output_tokens" => "gen_ai.usage.output_tokens",
        "target_id" => "srx.compute.target_id",
        "platform" => "srx.compute.platform",
        "error_type" => "error.type",
        other => other,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Maps one scrubbed [`AdeSpanEvent`] into a `semconv-genai-dev` OTLP JSON span object.
pub fn map_span_to_otlp_json(
    event: &AdeSpanEvent,
    include_prompt_text: bool,
    stamp_policy_applied: bool,
) -> Value {
    let (clean, _hits) = scrub_span_event(event, include_prompt_text, stamp_policy_applied);
    let mut attributes = vec![
        json!({ "key": "gen_ai.operation.name", "value": { "stringValue": clean.operation } }),
        json!({ "key": "srx.span.bucket", "value": { "stringValue": bucket_name(clean.bucket) } }),
    ];
    for (k, v) in clean.attrs {
        let mapped = map_semconv_key(&k);
        attributes.push(json!({ "key": mapped, "value": { "stringValue": v } }));
    }
    json!({
        "traceId": hex_encode(&clean.trace_id),
        "spanId": hex_encode(&clean.span_id),
        "parentSpanId": clean.parent_span_id.map(|p| hex_encode(&p)),
        "name": clean.operation,
        "startTimeUnixNano": clean.start_unix_ns.to_string(),
        "endTimeUnixNano": clean.end_unix_ns.to_string(),
        "status": { "code": if clean.status_ok { 1 } else { 2 } },
        "attributes": attributes,
    })
}

/// Maximum permitted byte length for an OTLP exporter endpoint URL.
pub const MAX_OTLP_ENDPOINT_BYTES: usize = 512;
/// Maximum spans permitted in a single OTLP export batch.
pub const MAX_OTLP_BATCH_SPANS: usize = 4_096;

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    let looks_numeric = labels.iter().all(|l| {
        !l.is_empty()
            && (l.bytes().all(|b| b.is_ascii_digit())
                || ((l.starts_with("0x") || l.starts_with("0X"))
                    && l.len() > 2
                    && l[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if !looks_numeric {
        return false;
    }
    if labels.len() != 4 {
        return true;
    }
    labels.iter().any(|l| {
        l.starts_with("0x")
            || l.starts_with("0X")
            || (l.len() > 1 && l.starts_with('0'))
            || l.parse::<u8>().is_err()
    })
}

fn parse_otlp_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() {
        return None;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open.split_once(']')?;
        if v6.contains('%') || v6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if tail.is_empty() {
            (v6, None)
        } else {
            let p = tail.strip_prefix(':')?;
            (v6, Some(p))
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.contains(':') {
            return None;
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty()
        || host.len() > 253
        || host == "."
        || host == ".."
        || is_non_canonical_numeric_ipv4(host)
    {
        return None;
    }
    let port = match port_opt {
        None => None,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let parsed = p.parse::<u16>().ok()?;
            if parsed == 0 {
                return None;
            }
            Some(parsed)
        }
    };
    Some((host, port))
}

/// Validates an opt-in OTLP endpoint (HTTPS remote or loopback HTTP only, no embedded credentials).
pub fn validate_otlp_endpoint(endpoint: &str) -> Result<(), TelemetryError> {
    if endpoint.is_empty()
        || endpoint.len() > MAX_OTLP_ENDPOINT_BYTES
        || !endpoint.is_ascii()
        || endpoint.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'\\' | b'?' | b'#')
        })
    {
        return Err(TelemetryError::InvalidConfig(
            "invalid OTLP endpoint URL".to_owned(),
        ));
    }
    if let Some(rest) = endpoint.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if parse_otlp_host_port(authority).is_none() {
            return Err(TelemetryError::InvalidConfig(
                "OTLP https endpoint has invalid host or port".to_owned(),
            ));
        }
        return Ok(());
    }
    if let Some(rest) = endpoint.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let Some((host, _port)) = parse_otlp_host_port(authority) else {
            return Err(TelemetryError::InvalidConfig(
                "OTLP http endpoint has invalid host or port".to_owned(),
            ));
        };
        if matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Ok(());
        }
        return Err(TelemetryError::InvalidConfig(
            "OTLP plaintext http:// endpoint allowed only on loopback".to_owned(),
        ));
    }
    Err(TelemetryError::InvalidConfig(
        "OTLP endpoint must use https:// or loopback http://".to_owned(),
    ))
}

/// Builds a scrubbed OTLP JSON batch only when `config.enabled == true`.
/// Always ignores ambient `OTEL_EXPORTER_OTLP_*` variables when disabled.
pub fn export_otlp_batch(
    config: &OtlpExportConfig,
    events: &[AdeSpanEvent],
) -> Result<Value, TelemetryError> {
    if !config.enabled {
        return Err(TelemetryError::OptInRequired);
    }
    if let Some(ep) = config.endpoint.as_deref() {
        validate_otlp_endpoint(ep)?;
    }
    if events.len() > MAX_OTLP_BATCH_SPANS {
        return Err(TelemetryError::InvalidConfig(format!(
            "OTLP batch span count {} exceeds {MAX_OTLP_BATCH_SPANS}",
            events.len()
        )));
    }
    let spans: Vec<Value> = events
        .iter()
        .map(|ev| map_span_to_otlp_json(ev, config.include_prompt_text, true))
        .collect();
    Ok(json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [{
                    "key": "service.name",
                    "value": { "stringValue": "srx" }
                }]
            },
            "scopeSpans": [{
                "scope": { "name": "srx-telemetry", "version": env!("CARGO_PKG_VERSION") },
                "spans": spans
            }]
        }]
    }))
}

#[cfg(test)]
mod tests {
    use super::{SpanBucket, bucket_name, map_semconv_key};

    #[test]
    fn maps_cache_usage_keys_to_genai_semconv() {
        assert_eq!(
            map_semconv_key("cached_input_tokens"),
            "gen_ai.usage.cache_read.input_tokens"
        );
        assert_eq!(
            map_semconv_key("cache_creation_input_tokens"),
            "gen_ai.usage.cache_creation.input_tokens"
        );
    }

    #[test]
    fn bucket_name_handles_identity_sync() {
        assert_eq!(bucket_name(SpanBucket::IdentitySync), "identity_sync");
    }
}
