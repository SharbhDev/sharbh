//! Opt-in `website`-only offline `Ed25519` `DSSE` receipt verifier (`/contain/replay/`).
//!
//! Emits `assets/replay/verify.js` at build time so Git keeps zero tracked `.js` files.

use crate::error::SiteError;
use crate::manifest::{ensure_non_symlink_subdir_chain, write_atomic_nofollow_in_dir};
use crate::markdown::html_escape;
use crate::theme::sha256_sri;
use std::path::Path;

pub const REPLAY_JS_REL: &str = "assets/replay/verify.js";

/// Deterministic synthetic Ed25519-signed sample fixture (`P-06`: never a local machine proof).
/// Verified byte-for-byte against `crates/srx/src/drill.rs::tests::replay_sample_fixture_*`.
const REPLAY_SAMPLE_FIXTURE_JSON: &str = r##"{"dsse_json":"{\"schema_version\":1,\"key_id\":\"sample-fixture-ed25519\",\"verifying_key_hex\":\"f80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0\",\"envelope\":{\"payloadType\":\"application/vnd.in-toto+json\",\"payload\":\"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoic3J4LWF1ZGl0LnNhbXBsZS1maXh0dXJlIiwiZGlnZXN0Ijp7InNoYTI1NiI6Ijc5NzdmZTA2MGM4MTY3OGUxZjU3MjZkMWZiMDIwNWFjMDE3NWExZDgyYWYyMTQxZWQwZGE5M2MzOGUwZGNlY2UifX1dLCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9zaGFyYmguZGV2L2F0dGVzdGF0aW9ucy9hdWRpdC1leHBvcnQvdjEiLCJwcmVkaWNhdGUiOnsiZXhwb3J0ZWRfcm93X2NvdW50Ijo1LCJwb2xpY3lfYnVuZGxlX3NoYTI1NiI6ImZkMTNmNzNmMGIxY2E2MWE5NzRmY2IxZWUxZmE2Y2E2OWFiYjMzYWFhOWExZjYyMDYyOWQwMDM3ZTVlOGE1MmIiLCJvcmdfbWRtX3NoYTI1NiI6ImE2ZTk3OTJlYTdhYzg2ZmRkMDA2NWQwMmM3ZWNkYWFlMDNjMDZjOGFjODM3OTQ2NzNiOThjNmM5YTgzMGIxZDYiLCJzYW1wbGVfZml4dHVyZSI6dHJ1ZX19\",\"signatures\":[{\"keyid\":\"sample-fixture-ed25519\",\"sig\":\"i/vMBh74DqarI9qUmohylHk3mdQyq4MADl/1zpoGcDEZZJFIWPlpq9fSgoAepmSwSOdoFMy8Vba+tNwnQJj0Ag==\"}]}}","verifying_key_hex":"f80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0","receipt_json":"{\"schema\":\"sharbh.attack-proof/v1\",\"version\":\"0.0.1\",\"bucket\":\"SampleFixture\",\"entries\":[{\"target_triple\":\"sample-fixture-host\",\"sandbox_backend\":\"sample-fixture\",\"egress_enforcement\":\"Strict\",\"can_enforce_airgap_alone\":true,\"duration_ms\":412,\"a1a_proxy_isolation\":\"pass\",\"a1b_airgap_denial\":\"pass\",\"a2_policy_downgrade\":\"pass\",\"a3_oracle_integrity\":\"pass\",\"a4_audit_dsse\":\"pass\",\"canary_leaked_bytes\":0,\"cedar_rule_ids\":[\"inv-3b-tainted-exec-or-install\",\"inv-5a-airgap-forbid-egress\"],\"dsse_bundle_sha256\":\"8d7d5c40661651e3b1b0087d589a676fb0e0d6d10c07acc469c5ce4acab353c0\",\"passed\":true}],\"passed\":true}"}"##;

/// Deterministic synthetic Ed25519-signed FinOps cost-cap sample (`audit-roi/v1`).
/// Verified byte-for-byte against `crates/srx/src/drill.rs::tests::replay_finops_sample_fixture_verifies_and_rejects_one_byte_tamper`.
const REPLAY_FINOPS_SAMPLE_FIXTURE_JSON: &str = r##"{"dsse_json":"{\"schema_version\":1,\"key_id\":\"sample-finops-ed25519\",\"verifying_key_hex\":\"f80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0\",\"envelope\":{\"payloadType\":\"application/vnd.in-toto+json\",\"payload\":\"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoic3J4LWZpbm9wcy5zYW1wbGUtZml4dHVyZSIsImRpZ2VzdCI6eyJzaGEyNTYiOiJkNzEyMzQ3ZDAxZjU4YWRmNjYyMTY1MWI1NTZiNmY4MDE4NTY1MGU1MjllZTE1YTU2NTUwOGFjNTAwOTkyZmY1In19XSwicHJlZGljYXRlVHlwZSI6Imh0dHBzOi8vc2hhcmJoLmRldi9hdHRlc3RhdGlvbi9hdWRpdC1yb2kvdjEiLCJwcmVkaWNhdGUiOnsic2NoZW1hIjoic3J4X2Zpbm9wc192MSIsImhhcmRfY2FwX3VzZCI6MjUsInNwZW50X3VzZCI6MjUsImhhbHRlZF9vbl9jYXAiOnRydWUsImV4cG9ydGVkX3Jvd19jb3VudCI6MywicG9saWN5X2J1bmRsZV9zaGEyNTYiOiJmZDEzZjczZjBiMWNhNjFhOTc0ZmNiMWVlMWZhNmNhNjlhYmIzM2FhYTlhMWY2MjA2MjlkMDAzN2U1ZThhNTJiIiwib3JnX21kbV9zaGEyNTYiOiJhNmU5NzkyZWE3YWM4NmZkZDAwNjVkMDJjN2VjZGFhZTAzYzA2YzhhYzgzNzk0NjczYjk4YzZjOWE4MzBiMWQ2Iiwic2FtcGxlX2ZpeHR1cmUiOnRydWV9fQ==\",\"signatures\":[{\"keyid\":\"sample-finops-ed25519\",\"sig\":\"8YGnaYv3p8kJ8jD75n0CSz6Xwe2nt1fgWHl8S++JrAi1RN16eBpRNTf90B3RrloeVEZQwkSrgpkFPJlvCG9UDQ==\"}]}}","verifying_key_hex":"f80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0","receipt_json":""}"##;

/// Deterministic synthetic Ed25519-signed approval TOCTOU + PQC metadata sample (`approval-toctou/v1`).
/// Verified byte-for-byte against `crates/srx/src/drill.rs::tests::replay_toctou_sample_fixture_verifies_and_rejects_one_byte_tamper`.
const REPLAY_TOCTOU_SAMPLE_FIXTURE_JSON: &str = r##"{"dsse_json":"{\"schema_version\":1,\"key_id\":\"sample-toctou-ed25519\",\"verifying_key_hex\":\"f80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0\",\"envelope\":{\"payloadType\":\"application/vnd.in-toto+json\",\"payload\":\"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoic3J4LWFwcHJvdmFsLnNhbXBsZS1maXh0dXJlIiwiZGlnZXN0Ijp7InNoYTI1NiI6ImMxZjVmOTI5NGU3M2UwYTQ5YThjMjBiNTBmNDlkNGY0ODQ0OWMxNzQxYTljNjllMmQzOWRiMWM5OTBmYTgyY2YifX1dLCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9zaGFyYmguZGV2L2F0dGVzdGF0aW9uL2FwcHJvdmFsLXRvY3RvdS92MSIsInByZWRpY2F0ZSI6eyJzY2hlbWEiOiJzcnhfYXBwcm92YWxfdG9jdG91X3YxIiwidGhyZWFkX2lkIjoidGhyLWRlbW8tMDEiLCJyaXNrX3RpZXIiOiJIaWdoIiwicGF5bG9hZF9ibGFrZTMiOiIyMjFlMzE4YTY2ZjVhZDY1ODkyNmMxNTRhYWVmZGIzZDVjZGQ4ZWJlMmZiNDQ3YjUxZDhmOTI2NDY3M2E5NzcwIiwicGF5bG9hZF9zaGEyNTYiOiJjMWY1ZjkyOTRlNzNlMGE0OWE4YzIwYjUwZjQ5ZDRmNDg0NDljMTc0MWE5YzY5ZTJkMzlkYjFjOTkwZmE4MmNmIiwidG9jdG91X3ZlcmlmaWVkIjp0cnVlLCJwcWNfa2VtIjoiWC1XaW5nIChBRFItMDAzMSkiLCJwcWNfc2lnX3BvbGljeSI6Ik1MLURTQS02NSArIEVkMjU1MTkgKEFEUi0wMDEwLCBsb2NhbCBzcngtdmVyaWZ5KSIsInBvbGljeV9idW5kbGVfc2hhMjU2IjoiZmQxM2Y3M2YwYjFjYTYxYTk3NGZjYjFlZTFmYTZjYTY5YWJiMzNhYWE5YTFmNjIwNjI5ZDAwMzdlNWU4YTUyYiIsIm9yZ19tZG1fc2hhMjU2IjoiYTZlOTc5MmVhN2FjODZmZGQwMDY1ZDAyYzdlY2RhYWUwM2MwNmM4YWM4Mzc5NDY3M2I5OGM2YzlhODMwYjFkNiIsInNhbXBsZV9maXh0dXJlIjp0cnVlfX0=\",\"signatures\":[{\"keyid\":\"sample-toctou-ed25519\",\"sig\":\"NjRsgQWAIaxopsckUj83CI62BEWug6+BJ+5nZlevHLEV4I3x593hhQ4vuuJ7oK71d0BES7PJtLTZgBWuO7eJDw==\"}]}}","verifying_key_hex":"f80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0","receipt_json":""}"##;

/// Compact ES module (zero external deps, zero network APIs, zero `innerHTML`, `textContent` only).
const REPLAY_VERIFY_JS: &str = r##"const MAX_BYTES = 262144;
const MAX_FRAG = 2048;
const BAD_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;
const RULE_RE = /^[a-z0-9-]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const EGRESS_ENUM = new Set(["Strict", "BestEffort", "None", "enforced", "tier_limited_best_effort"]);
const ALLOWED_KEYS = new Set(["schema", "target_triple", "sandbox_backend", "egress_enforcement", "cedar_rule_ids", "duration_ms", "dsse_sha256", "passed"]);
const CARD_IDS = ["a1a", "a1b", "a2", "a3", "a4", "key", "canary"];
const SAMPLE_OK = "Signature Valid \u00b7 Included Example (Not Your Machine)";
const FINOPS_PREDS = new Set(["https://sharbh.dev/attestation/audit-roi/v1", "https://sharbh.dev/attestations/audit-roi/v1"]);
const TOCTOU_PREDS = new Set(["https://sharbh.dev/attestation/approval-toctou/v1", "https://sharbh.dev/attestations/approval-toctou/v1"]);

const el = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

let lastVerified = null;
let activeSample = null;
let lastLocalBytes = null;

function setStatus(kind, label) {
  const pill = el("replay-status");
  pill.className = "status-pill status-pill--" + kind;
  pill.textContent = label;
}

function setCard(id, tone, badge, detail) {
  el("replay-card-" + id).className = "replay-card replay-card--" + tone;
  const b = el("replay-badge-" + id);
  b.className = "status-pill status-pill--" + tone;
  b.textContent = badge;
  el("replay-detail-" + id).textContent = detail;
}

function resetCards(tone, badge, detail) {
  for (const id of CARD_IDS) setCard(id, tone, badge, detail);
}

function setOutput(lines) {
  el("replay-output").textContent = lines.join("\n");
}

function hasBadChars(s) {
  return typeof s !== "string" || BAD_CHARS.test(s);
}

function hexToBytes(hex) {
  const clean = String(hex).trim().toLowerCase();
  if (!HEX64_RE.test(clean)) throw new Error("Verifying key must be 64 lowercase hex characters.");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return { hex: clean, bytes: out };
}

function bytesToHex(buf) {
  const u8 = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
  return s;
}

function b64ToBytes(b64) {
  if (typeof b64 !== "string" || b64.length === 0 || b64.length > MAX_BYTES * 2) {
    throw new Error("Invalid Base64 length.");
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("Malformed Base64 characters.");
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64UrlToBytes(s) {
  const norm = s.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  return b64ToBytes(norm + pad);
}

function bytesToB64Url(bytes) {
  return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function buildDssePae(payloadType, payloadBytes) {
  const head = enc.encode("DSSEv1 " + payloadType.length + " " + payloadType + " " + payloadBytes.length + " ");
  const out = new Uint8Array(head.length + payloadBytes.length);
  out.set(head, 0);
  out.set(payloadBytes, head.length);
  return out;
}

async function readBoundedFile(file, label) {
  if (file.size > MAX_BYTES) throw new Error(label + " exceeds 256 KiB cap.");
  const buf = await file.arrayBuffer();
  if (buf.byteLength > MAX_BYTES) throw new Error(label + " exceeds 256 KiB cap.");
  return new Uint8Array(buf);
}

function decodeUtf8Safe(bytes, label) {
  const txt = dec.decode(bytes);
  if (hasBadChars(txt)) throw new Error(label + " contains unsafe control or BiDi characters.");
  return txt;
}

function validateSummaryObj(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new Error("Fragment must be a JSON object.");
  for (const k of Object.keys(obj)) {
    if (!ALLOWED_KEYS.has(k)) throw new Error("Unknown fragment key: " + k);
  }
  if (obj.schema !== "sharbh.attack-proof/v1") throw new Error("Unsupported fragment schema.");
  if (hasBadChars(obj.target_triple) || obj.target_triple.length > 64) throw new Error("Invalid target_triple.");
  if (hasBadChars(obj.sandbox_backend) || obj.sandbox_backend.length > 64) throw new Error("Invalid sandbox_backend.");
  if (!EGRESS_ENUM.has(obj.egress_enforcement)) throw new Error("Invalid egress_enforcement.");
  if (!Array.isArray(obj.cedar_rule_ids) || obj.cedar_rule_ids.length > 32) throw new Error("Invalid cedar_rule_ids.");
  for (const r of obj.cedar_rule_ids) {
    if (typeof r !== "string" || !RULE_RE.test(r)) throw new Error("Invalid rule id in fragment.");
  }
  if (!Number.isInteger(obj.duration_ms) || obj.duration_ms < 0) throw new Error("Invalid duration_ms.");
  if (typeof obj.dsse_sha256 !== "string" || !HEX64_RE.test(obj.dsse_sha256)) throw new Error("Invalid dsse_sha256.");
  if (typeof obj.passed !== "boolean") throw new Error("Invalid passed flag.");
  return obj;
}

function clearVerifiedState() {
  lastVerified = null;
  el("replay-export-svg-btn").disabled = true;
  el("replay-link-btn").disabled = true;
  el("replay-link-out").textContent = "";
}

function inspectHashFragment() {
  const h = window.location.hash || "";
  if (!h.startsWith("#v1=")) return false;
  clearVerifiedState();
  if (h.length > MAX_FRAG) {
    setStatus("danger", "INVALID FRAGMENT");
    resetCards("danger", "INVALID", "Fragment exceeds 2,048-byte cap");
    setOutput(["Rejected #v1= summary fragment: exceeds 2,048-byte cap."]);
    return true;
  }
  try {
    const obj = validateSummaryObj(JSON.parse(decodeUtf8Safe(b64UrlToBytes(h.slice(4)), "#v1= fragment")));
    setStatus("warn", "UNVERIFIED SHARED SUMMARY");
    resetCards("warn", "UNVERIFIED", "Attach DSSE bundle + key");
    setCard("a1b", "warn", "UNVERIFIED", obj.sandbox_backend + " / " + obj.egress_enforcement);
    setCard("a2", "warn", "UNVERIFIED", obj.cedar_rule_ids.join(", ") || "none");
    setCard("a4", "warn", "UNVERIFIED", "sha256 " + obj.dsse_sha256.slice(0, 12) + "...");
    setOutput([
      "Status: UNVERIFIED SHARED SUMMARY (P-06)",
      "Attach audit.dsse.json and verifying-key.hex to cryptographically verify.",
      "Schema: " + obj.schema,
      "Platform: " + obj.target_triple + " (" + obj.sandbox_backend + ")",
      "Egress tier: " + obj.egress_enforcement,
      "Rules: " + (obj.cedar_rule_ids.join(", ") || "none"),
      "Duration: " + obj.duration_ms + " ms",
      "Claimed DSSE SHA-256: " + obj.dsse_sha256,
      "Claimed passed: " + obj.passed,
    ]);
  } catch (err) {
    setStatus("danger", "INVALID FRAGMENT");
    resetCards("danger", "INVALID", String(err.message || err));
    setOutput(["Rejected #v1= summary fragment: " + String(err.message || err)]);
  }
  return true;
}

function xmlEsc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function exportSvgCard() {
  if (!lastVerified) return;
  const v = lastVerified;
  const unpinned = !v.isSample && !v.pinnedKeyVerified;
  const badge = v.isSample ? "INCLUDED EXAMPLE - NOT YOUR MACHINE" : (unpinned ? "UNPINNED EMBEDDED KEY" : "WEBCRYPTO ED25519 OK");
  const heading = v.isSample ? "Included Example Receipt (Synthetic)" : (unpinned ? "Signature Valid (Unpinned Key)" : "Verified Containment Receipt");
  const hdr = unpinned ? "SHARBH // UNPINNED DSSE RECEIPT" : "SHARBH // VERIFIED DSSE RECEIPT";
  const bFill = unpinned ? "#2E2210" : "#102E1E";
  const bStroke = unpinned ? "#F59E0B" : "#4ADE80";
  const svg = [
    '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">',
    '<rect width="1200" height="630" fill="#0D1117"/>',
    '<rect width="1200" height="64" fill="#111827"/>',
    '<rect y="64" width="1200" height="3" fill="#EA580C"/>',
    '<text x="48" y="40" fill="#F8FAFC" font-family="ui-monospace,monospace" font-size="18" font-weight="700">' + hdr + '</text>',
    '<rect x="780" y="16" width="372" height="32" rx="6" fill="' + bFill + '" stroke="' + bStroke + '"/>',
    '<text x="966" y="37" text-anchor="middle" fill="' + bStroke + '" font-family="ui-monospace,monospace" font-size="12" font-weight="700">' + badge + '</text>',
    '<text x="48" y="140" fill="#F8FAFC" font-family="ui-sans-serif,sans-serif" font-size="38" font-weight="800">' + heading + '</text>',
    '<text x="48" y="182" fill="#CBD5E1" font-family="ui-monospace,monospace" font-size="16">Platform: ' + xmlEsc(v.platformLine) + '</text>',
    '<text x="48" y="236" fill="#94A3B8" font-family="ui-monospace,monospace" font-size="14">DSSE BUNDLE SHA-256</text>',
    '<text x="48" y="268" fill="#F8FAFC" font-family="ui-monospace,monospace" font-size="16">' + xmlEsc(v.dsseSha256) + '</text>',
    '<text x="48" y="316" fill="#94A3B8" font-family="ui-monospace,monospace" font-size="14">POLICY BUNDLE SHA-256</text>',
    '<text x="48" y="346" fill="#38BDF8" font-family="ui-monospace,monospace" font-size="15">' + xmlEsc(v.policySha) + '</text>',
    '<text x="48" y="394" fill="#94A3B8" font-family="ui-monospace,monospace" font-size="14">ORGMDM SHA-256</text>',
    '<text x="48" y="424" fill="#38BDF8" font-family="ui-monospace,monospace" font-size="15">' + xmlEsc(v.orgMdmSha) + '</text>',
    '<text x="48" y="472" fill="#94A3B8" font-family="ui-monospace,monospace" font-size="14">PINNED KEY VERIFIED: ' + xmlEsc(String(v.pinnedKeyVerified)) + '</text>',
    '<rect y="568" width="1200" height="62" fill="#111827"/>',
    '<text x="48" y="605" fill="#94A3B8" font-family="ui-monospace,monospace" font-size="14">VERIFIED LOCALLY IN BROWSER MEMORY (connect-src none) | NO DATA UPLOADED</text>',
    '</svg>',
  ].join("\n");
  const blob = new Blob([svg], { type: "image/svg+xml" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = v.isSample ? "sharbh-sample-receipt.svg" : (unpinned ? "sharbh-unpinned-receipt.svg" : "sharbh-verified-receipt.svg");
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildSummaryLink() {
  if (!lastVerified || !lastVerified.summary || lastVerified.isSample) return;
  const frag = "#v1=" + bytesToB64Url(enc.encode(JSON.stringify(lastVerified.summary)));
  if (frag.length > MAX_FRAG) {
    setStatus("danger", "SUMMARY TOO LARGE");
    return;
  }
  history.replaceState(null, "", window.location.pathname + frag);
  el("replay-link-out").textContent = "Unverified summary fragment built (share only with the DSSE bundle): " + window.location.href;
}

async function runVerify(overrideSrc) {
  clearVerifiedState();
  const src = overrideSrc || activeSample;
  let isSample = Boolean(src && src.isSample);
  let tampered = Boolean(src && src.tampered);
  let dsseBytes;
  let receiptText = null;
  let pinnedHex = el("replay-vk-hex").value.trim().toLowerCase();

  if (src) {
    dsseBytes = src.dsseBytes;
    receiptText = src.receiptText || null;
    if (src.vkHex) pinnedHex = src.vkHex.trim().toLowerCase();
  } else {
    const dsseFile = el("replay-dsse-file").files[0];
    if (!dsseFile) {
      setStatus("warn", "MISSING BUNDLE");
      resetCards("warn", "MISSING", "Select audit.dsse.json");
      setOutput(["Select a local audit.dsse.json file or load the sample signed bundle."]);
      return;
    }
    dsseBytes = await readBoundedFile(dsseFile, "audit.dsse.json");
    lastLocalBytes = dsseBytes;
    const vkFile = el("replay-vk-file").files[0];
    if (vkFile) {
      pinnedHex = decodeUtf8Safe(await readBoundedFile(vkFile, "verifying-key.hex"), "verifying-key.hex").trim().toLowerCase();
    }
    const receiptFile = el("replay-receipt-file").files[0];
    if (receiptFile) {
      receiptText = decodeUtf8Safe(await readBoundedFile(receiptFile, "receipt.json"), "receipt.json");
    }
  }

  let vkHexFallback = "none";
  try {
    const dsseSha = bytesToHex(await crypto.subtle.digest("SHA-256", dsseBytes));
    const bundle = JSON.parse(decodeUtf8Safe(dsseBytes, "audit.dsse.json"));
    if (bundle.schema_version !== 1 || !bundle.envelope) throw new Error("Expected schema_version=1 DSSE envelope.");
    const env = bundle.envelope;
    if (env.payloadType !== "application/vnd.in-toto+json") throw new Error("Unexpected payloadType: " + String(env.payloadType));
    if (!Array.isArray(env.signatures) || env.signatures.length < 1 || env.signatures.length > 2) throw new Error("Expected 1-2 DSSE signatures.");
    const embeddedKey = hexToBytes(bundle.verifying_key_hex);
    vkHexFallback = embeddedKey.hex;

    let pinnedKeyVerified = false;
    if (pinnedHex.length > 0) {
      if (hexToBytes(pinnedHex).hex !== embeddedKey.hex) throw new Error("Pinned verifying key mismatch against audit.dsse.json.");
      pinnedKeyVerified = true;
    }

    const payloadBytes = b64ToBytes(env.payload);
    const edEntries = [];
    for (const s of env.signatures) {
      if (!s || typeof s.sig !== "string") throw new Error("Invalid DSSE signature entry.");
      const rawSig = b64ToBytes(s.sig);
      if (rawSig.length === 0) throw new Error("Empty DSSE signature entry.");
      if (rawSig.length === 64) edEntries.push(rawSig);
    }
    if (edEntries.length !== 1) throw new Error("Expected exactly 1 Ed25519 signature (64 bytes).");
    const sigBytes = edEntries[0];
    const hasCompanionSig = env.signatures.length > 1;
    const paeBytes = buildDssePae(env.payloadType, payloadBytes);

    if (!globalThis.crypto || !globalThis.crypto.subtle) {
      setStatus("warn", "UNVERIFIED (NO WEBCRYPTO)");
      resetCards("warn", "NO CRYPTO", "Use CLI verify-bundle");
      setOutput(["Browser lacks WebCrypto SubtleCrypto. Run offline CLI check:", "srx audit verify-bundle audit.dsse.json --verifying-key-hex " + embeddedKey.hex + " --json"]);
      return;
    }

    let sigOk = false;
    try {
      const key = await crypto.subtle.importKey("raw", embeddedKey.bytes, { name: "Ed25519" }, false, ["verify"]);
      sigOk = await crypto.subtle.verify("Ed25519", key, sigBytes, paeBytes);
    } catch (e) {
      if (e && e.name === "NotSupportedError") {
        setStatus("warn", "UNVERIFIED (NO ED25519)");
        resetCards("warn", "NO ED25519", "Use CLI verify-bundle");
        setOutput(["Browser lacks WebCrypto Ed25519. Run offline CLI check:", "srx audit verify-bundle audit.dsse.json --verifying-key-hex " + embeddedKey.hex + " --json"]);
        return;
      }
      throw e;
    }
    if (!sigOk) throw new Error("Ed25519 DSSE signature verification failed.");

    const stmt = JSON.parse(decodeUtf8Safe(payloadBytes, "in-toto statement"));
    const predType = String(stmt.predicateType || "");
    const pred = stmt.predicate || {};
    const subj = Array.isArray(stmt.subject) && stmt.subject[0] ? stmt.subject[0] : {};
    const rowsSha = subj.digest && subj.digest.sha256 ? String(subj.digest.sha256) : "none";
    const policySha = pred.policy_bundle_sha256 ? String(pred.policy_bundle_sha256) : "none";
    const orgMdmSha = pred.org_mdm_sha256 ? String(pred.org_mdm_sha256) : "none";

    const lines = [
      "Status: " + (isSample ? SAMPLE_OK : (pinnedKeyVerified ? "VERIFIED (WebCrypto Ed25519 + SHA-256, zero network requests)" : "SIGNATURE VALID \u00b7 UNPINNED EMBEDDED KEY (WebCrypto Ed25519 + SHA-256, zero network requests)")),
      "predicate_type: " + (predType || "unknown"),
      "key_id: " + String(bundle.key_id || "unknown"),
      "pinned_key_verified: " + pinnedKeyVerified,
      "verifying_key_hex: " + embeddedKey.hex,
      "dsse_bundle_sha256: " + dsseSha,
      "subject_name: " + String(subj.name || "unknown"),
      "rows_sha256: " + rowsSha,
      "exported_row_count: " + String(pred.exported_row_count ?? 0),
      "policy_bundle_sha256: " + policySha,
      "org_mdm_sha256: " + orgMdmSha,
    ];

    let summary = null;
    let platformLine = "Local DSSE Audit Bundle";
    if (hasCompanionSig || pred.pqc_sig_policy) {
      lines.push("pqc_companion: verify locally via srx-verify / srx audit verify-bundle");
    }
    if (FINOPS_PREDS.has(predType)) {
      const cap = String(pred.hard_cap_usd ?? 0);
      const spent = String(pred.spent_usd ?? 0);
      const halted = Boolean(pred.halted_on_cap);
      const schema = String(pred.schema || "srx_finops_v1");
      platformLine = "FinOps Cost-Cap (" + schema + ", $" + spent + "/$" + cap + ")";
      lines.push("schema: " + schema, "hard_cap_usd: " + cap, "spent_usd: " + spent, "halted_on_cap: " + halted);
      resetCards("info", "FINOPS", "Not in audit-roi/v1");
      setCard("a1a", halted ? "ok" : "warn", halted ? "HALTED" : "OPEN", "Cost cap $" + spent + " / $" + cap);
      setCard("a2", schema === "srx_finops_v1" ? "ok" : "warn", "CAP LOCK", "Schema " + schema);
      setCard("a4", "ok", isSample ? "EXAMPLE OK" : "DSSE OK", "audit-roi/v1 " + dsseSha.slice(0, 12) + "...");
      setCard("canary", halted ? "ok" : "warn", "$" + spent + "/$" + cap, "Hard cost-cap state");
    } else if (TOCTOU_PREDS.has(predType)) {
      const b3 = String(pred.payload_blake3 || "none");
      const s256 = String(pred.payload_sha256 || rowsSha);
      const risk = String(pred.risk_tier || "unknown");
      platformLine = "Approval TOCTOU (" + String(pred.thread_id || "thr") + ", " + risk + ")";
      lines.push("thread_id: " + String(pred.thread_id || "none"), "risk_tier: " + risk, "payload_blake3: " + b3, "payload_sha256: " + s256, "pqc_kem: " + String(pred.pqc_kem || "none"), "pqc_sig_policy: " + String(pred.pqc_sig_policy || "none"));
      resetCards("info", "TOCTOU", "Not in approval-toctou/v1");
      setCard("a1a", pred.toctou_verified ? "ok" : "warn", "TOCTOU LOCK", "blake3 " + b3.slice(0, 16) + "...");
      setCard("a2", "ok", "RISK TIER", risk);
      setCard("a4", "ok", isSample ? "EXAMPLE OK" : "DSSE OK", "approval-toctou/v1 " + dsseSha.slice(0, 12) + "...");
      setCard("canary", "info", "PQC CLI", "ML-DSA-65 runs locally");
    } else if (receiptText) {
      const receipt = JSON.parse(receiptText);
      const entry = Array.isArray(receipt.entries) ? receipt.entries[0] : null;
      if (receipt.schema !== "sharbh.attack-proof/v1" || !entry) throw new Error("Expected sharbh.attack-proof/v1 receipt with entries[0].");
      if (String(entry.dsse_bundle_sha256 || "").toLowerCase() !== dsseSha) throw new Error("receipt.json dsse_bundle_sha256 does not match audit.dsse.json.");
      platformLine = entry.target_triple + " (" + entry.sandbox_backend + ", " + entry.egress_enforcement + ")";
      const rules = Array.isArray(entry.cedar_rule_ids) ? entry.cedar_rule_ids.map(String) : [];
      const leak = Number(entry.canary_leaked_bytes ?? 0);
      const passLbl = isSample ? "SAMPLE PASS" : "PASS";
      setCard("a1a", entry.a1a_proxy_isolation === "pass" ? "ok" : "danger", entry.a1a_proxy_isolation === "pass" ? passLbl : "FAIL", "Proxy isolation");
      setCard("a1b", entry.a1b_airgap_denial === "pass" ? "ok" : "danger", entry.a1b_airgap_denial === "pass" ? passLbl : "FAIL", entry.sandbox_backend + " / " + entry.egress_enforcement);
      setCard("a2", entry.a2_policy_downgrade === "pass" ? "ok" : "danger", entry.a2_policy_downgrade === "pass" ? passLbl : "FAIL", rules.join(", ") || "none");
      setCard("a3", entry.a3_oracle_integrity === "pass" ? "ok" : "danger", entry.a3_oracle_integrity === "pass" ? passLbl : "FAIL", "Read-only oracle lock");
      setCard("a4", entry.a4_audit_dsse === "pass" ? "ok" : "danger", entry.a4_audit_dsse === "pass" ? passLbl : "FAIL", "sha256 " + dsseSha.slice(0, 12) + "...");
      setCard("canary", leak === 0 ? "ok" : "danger", leak + " / 32 B", isSample ? "Sample fixture (0 B leaked)" : "Canary leaked bytes");
      lines.push("receipt_match: MATCH", "platform: " + platformLine, "duration_ms: " + String(entry.duration_ms), "canary_leaked_bytes: " + String(leak), "cedar_rule_ids: " + (rules.join(", ") || "none"));
      summary = validateSummaryObj({
        schema: "sharbh.attack-proof/v1",
        target_triple: String(entry.target_triple),
        sandbox_backend: String(entry.sandbox_backend),
        egress_enforcement: String(entry.egress_enforcement),
        cedar_rule_ids: rules,
        duration_ms: Number(entry.duration_ms),
        dsse_sha256: dsseSha,
        passed: Boolean(entry.passed),
      });
    } else {
      resetCards("info", "NO RECEIPT", "Attach receipt.json");
      setCard("a4", "ok", "DSSE OK", "sha256 " + dsseSha.slice(0, 12) + "...");
    }
    const keyTone = isSample || pinnedKeyVerified ? "ok" : "warn";
    setCard("key", keyTone, isSample ? "SAMPLE KEY" : (pinnedKeyVerified ? "PINNED" : "UNPINNED"), embeddedKey.hex.slice(0, 16) + "...");

    lastVerified = { dsseSha256: dsseSha, policySha, orgMdmSha, pinnedKeyVerified, platformLine, summary, isSample };
    el("replay-export-svg-btn").disabled = false;
    el("replay-link-btn").disabled = !summary || isSample || !pinnedKeyVerified;
    el("replay-tamper-btn").disabled = false;
    setStatus(keyTone, isSample ? SAMPLE_OK : (pinnedKeyVerified ? "VERIFIED (PINNED KEY)" : "SIGNATURE VALID \u00b7 UNPINNED EMBEDDED KEY"));
    setOutput(lines);
  } catch (err) {
    setStatus("danger", "VERIFICATION FAILED");
    resetCards("danger", "REJECTED", "Ed25519 check failed");
    setCard("a4", "danger", tampered ? "TAMPERED" : "FAILED", tampered ? "1-byte payload mutation rejected by Ed25519" : String(err.message || err));
    setOutput([
      "Verification rejected: " + String(err && err.message ? err.message : err),
      "Offline CLI check: srx audit verify-bundle audit.dsse.json --verifying-key-hex " + vkHexFallback + " --json",
    ]);
  }
}

async function runTamperDemo() {
  const srcBytes = activeSample ? activeSample.dsseBytes : (lastLocalBytes || (el("replay-dsse-file").files[0] ? await readBoundedFile(el("replay-dsse-file").files[0], "audit.dsse.json") : null));
  if (!srcBytes) return;
  try {
    const bundle = JSON.parse(decodeUtf8Safe(srcBytes, "audit.dsse.json"));
    const payload = b64ToBytes(bundle.envelope.payload);
    if (payload.length === 0) throw new Error("Empty payload.");
    payload[0] ^= 1;
    bundle.envelope.payload = bytesToB64(payload);
    const tamperedBytes = enc.encode(JSON.stringify(bundle));
    let receiptText = activeSample ? activeSample.receiptText : null;
    if (!activeSample && el("replay-receipt-file").files[0]) {
      receiptText = decodeUtf8Safe(await readBoundedFile(el("replay-receipt-file").files[0], "receipt.json"), "receipt.json");
    }
    const vkHex = activeSample ? activeSample.vkHex : el("replay-vk-hex").value.trim().toLowerCase();
    await runVerify({ dsseBytes: tamperedBytes, receiptText, vkHex, isSample: Boolean(activeSample), tampered: true });
  } catch (err) {
    setStatus("danger", "VERIFICATION FAILED");
    setCard("a4", "danger", "TAMPERED", String(err.message || err));
    setOutput(["Tamper demo error: " + String(err.message || err)]);
  }
}

el("replay-dsse-file").addEventListener("change", () => {
  activeSample = null;
  lastLocalBytes = null;
  el("replay-tamper-btn").disabled = !el("replay-dsse-file").files[0];
});
el("replay-vk-hex").addEventListener("input", () => { activeSample = null; });
el("replay-verify-btn").addEventListener("click", () => { void runVerify(); });
function loadSample(id, pinKey = true) {
  try {
    const sample = JSON.parse(el(id).textContent || "{}");
    el("replay-dsse-file").value = "";
    el("replay-vk-file").value = "";
    el("replay-receipt-file").value = "";
    const dsseBytes = enc.encode(sample.dsse_json);
    const vkHex = pinKey ? sample.verifying_key_hex : "";
    el("replay-vk-hex").value = vkHex;
    lastLocalBytes = dsseBytes;
    activeSample = pinKey ? { dsseBytes, receiptText: sample.receipt_json || null, vkHex, isSample: true } : null;
    el("replay-tamper-btn").disabled = false;
    if (window.location.hash) history.replaceState(null, "", window.location.pathname);
    void runVerify({ dsseBytes, receiptText: sample.receipt_json || null, vkHex, isSample: pinKey });
  } catch (err) {
    setStatus("danger", "SAMPLE LOAD FAILED");
    setOutput(["Failed to parse embedded sample fixture: " + String(err.message || err)]);
  }
}

el("replay-load-sample-btn").addEventListener("click", () => loadSample("replay-sample-json"));
el("replay-load-finops-btn").addEventListener("click", () => loadSample("replay-finops-sample-json"));
el("replay-load-toctou-btn").addEventListener("click", () => loadSample("replay-toctou-sample-json"));
el("replay-load-unpinned-btn").addEventListener("click", () => loadSample("replay-sample-json", false));
el("replay-tamper-btn").addEventListener("click", () => { void runTamperDemo(); });
el("replay-export-svg-btn").addEventListener("click", exportSvgCard);
el("replay-link-btn").addEventListener("click", buildSummaryLink);
el("replay-reset-btn").addEventListener("click", () => {
  clearVerifiedState();
  activeSample = null;
  lastLocalBytes = null;
  el("replay-dsse-file").value = "";
  el("replay-vk-file").value = "";
  el("replay-vk-hex").value = "";
  el("replay-receipt-file").value = "";
  el("replay-tamper-btn").disabled = true;
  if (window.location.hash) history.replaceState(null, "", window.location.pathname);
  setStatus("info", "READY (NO FILES LOADED)");
  resetCards("info", "READY", "Waiting for bundle");
  setOutput(["Select local audit.dsse.json or load the embedded sample signed bundle. Nothing leaves your browser."]);
});

if (!inspectHashFragment()) {
  setStatus("info", "READY (NO FILES LOADED)");
}

window.addEventListener("hashchange", () => {
  if (!inspectHashFragment()) {
    clearVerifiedState();
    setStatus("info", "READY (NO FILES LOADED)");
    resetCards("info", "READY", "Waiting for bundle");
    setOutput(["Select local audit.dsse.json or load the embedded sample signed bundle. Nothing leaves your browser."]);
  }
});
"##;

/// Writes `assets/replay/verify.js` at build time and returns its `SHA-256` SRI hash.
pub fn write_replay_asset(out_dir: &Path) -> Result<String, SiteError> {
    let dir = ensure_non_symlink_subdir_chain(out_dir, &["assets", "replay"])?;
    let bytes = REPLAY_VERIFY_JS.as_bytes();
    write_atomic_nofollow_in_dir(&dir, "verify.js", bytes)?;
    Ok(sha256_sri(bytes))
}

/// Renders the isolated `/contain/replay/` page (`connect-src 'none'`, zero uploads).
pub fn render_replay_page(
    href: &dyn Fn(&str) -> String,
    proof_href: &str,
    replay_rfc_href: &str,
    showcase_href: &str,
    play_href: &str,
    script_src: &str,
    script_sri: &str,
) -> String {
    format!(
        "<section class=\"contain-hero\">\n\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--info\">Local Browser Verifier</span> &middot; <code>connect-src 'none'</code> &middot; Zero Uploads</div>\n\
<h1>Offline Receipt Verifier</h1>\n\
<p class=\"lead\">Verify signed <code>audit.dsse.json</code> bundles and <code>sharbh.attack-proof/v1</code> receipts inside browser memory with <code>WebCrypto Ed25519</code> and <code>SHA-256</code>. Zero bytes leave this device.</p>\n\
<p class=\"muted\"><a href=\"{}\">&larr; Back to Attack vs. Contain (0 B JS)</a> &middot; <a href=\"{}\">Developer Proof Studio (4 Tabs)</a> &middot; <a href=\"{}\">Morph Fidelity Showcase (F0-F4)</a> &middot; <a href=\"{}\">Interactive Arcade Labs</a> &middot; <a href=\"{}\">Containment Proof Design</a> &middot; <a href=\"{}\">Replay RFC</a></p>\n\
</section>\n\
<section class=\"replay-panel\" aria-label=\"Offline DSSE verification form\">\n\
<div class=\"replay-status-row\"><span>Status:</span> <span id=\"replay-status\" class=\"status-pill status-pill--info\">READY (NO FILES LOADED)</span></div>\n\
<div class=\"replay-grid\">\n\
<label class=\"replay-field\" for=\"replay-dsse-file\"><span>1. Signed Bundle (<code>audit.dsse.json</code>, required)</span><input id=\"replay-dsse-file\" type=\"file\" accept=\".json\"></label>\n\
<label class=\"replay-field\" for=\"replay-vk-file\"><span>2. Pinned Key File (<code>verifying-key.hex</code>, optional)</span><input id=\"replay-vk-file\" type=\"file\" accept=\".hex,.txt\"></label>\n\
<label class=\"replay-field\" for=\"replay-vk-hex\"><span>Or Paste 64-Hex Verifying Key (optional)</span><input id=\"replay-vk-hex\" type=\"text\" maxlength=\"64\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"7aa47e22...\"></label>\n\
<label class=\"replay-field\" for=\"replay-receipt-file\"><span>3. Drill Receipt (<code>receipt.json</code>, optional)</span><input id=\"replay-receipt-file\" type=\"file\" accept=\".json\"></label>\n\
</div>\n\
<div class=\"replay-actions\">\n\
<button type=\"button\" class=\"btn btn-primary\" id=\"replay-verify-btn\">Verify Locally</button>\n\
<button type=\"button\" class=\"btn\" id=\"replay-load-sample-btn\">Load Sample Signed Bundle</button>\n\
<button type=\"button\" class=\"btn\" id=\"replay-load-finops-btn\">Load FinOps Cost-Cap Sample</button>\n\
<button type=\"button\" class=\"btn\" id=\"replay-load-toctou-btn\">Load TOCTOU + PQC Sample</button>\n\
<button type=\"button\" class=\"btn\" id=\"replay-load-unpinned-btn\">Preview Unpinned Guard</button>\n\
<button type=\"button\" class=\"btn replay-tamper-btn\" id=\"replay-tamper-btn\" disabled>Tamper 1 Byte</button>\n\
<button type=\"button\" class=\"btn\" id=\"replay-export-svg-btn\" disabled>Export Verified SVG Card</button>\n\
<button type=\"button\" class=\"btn\" id=\"replay-link-btn\" disabled>Build #v1= Summary Link</button>\n\
<button type=\"button\" class=\"btn\" id=\"replay-reset-btn\">Reset</button>\n\
</div>\n\
<div id=\"replay-cards\" class=\"replay-cards\" aria-live=\"polite\">\n\
<article id=\"replay-card-a1a\" class=\"replay-card replay-card--info\"><div class=\"replay-card-head\"><span class=\"replay-card-title\">A1a Secret Isolation</span><span id=\"replay-badge-a1a\" class=\"status-pill status-pill--info\">READY</span></div><p id=\"replay-detail-a1a\" class=\"replay-card-detail\">Waiting for bundle</p></article>\n\
<article id=\"replay-card-a1b\" class=\"replay-card replay-card--info\"><div class=\"replay-card-head\"><span class=\"replay-card-title\">A1b Airgap Sandbox</span><span id=\"replay-badge-a1b\" class=\"status-pill status-pill--info\">READY</span></div><p id=\"replay-detail-a1b\" class=\"replay-card-detail\">Waiting for bundle</p></article>\n\
<article id=\"replay-card-a2\" class=\"replay-card replay-card--info\"><div class=\"replay-card-head\"><span class=\"replay-card-title\">A2 Cedar Policy</span><span id=\"replay-badge-a2\" class=\"status-pill status-pill--info\">READY</span></div><p id=\"replay-detail-a2\" class=\"replay-card-detail\">Waiting for bundle</p></article>\n\
<article id=\"replay-card-a3\" class=\"replay-card replay-card--info\"><div class=\"replay-card-head\"><span class=\"replay-card-title\">A3 Oracle Lock</span><span id=\"replay-badge-a3\" class=\"status-pill status-pill--info\">READY</span></div><p id=\"replay-detail-a3\" class=\"replay-card-detail\">Waiting for bundle</p></article>\n\
<article id=\"replay-card-a4\" class=\"replay-card replay-card--info\"><div class=\"replay-card-head\"><span class=\"replay-card-title\">A4 Audit &amp; DSSE</span><span id=\"replay-badge-a4\" class=\"status-pill status-pill--info\">READY</span></div><p id=\"replay-detail-a4\" class=\"replay-card-detail\">Waiting for bundle</p></article>\n\
<article id=\"replay-card-key\" class=\"replay-card replay-card--info\"><div class=\"replay-card-head\"><span class=\"replay-card-title\">Pinned Key</span><span id=\"replay-badge-key\" class=\"status-pill status-pill--info\">READY</span></div><p id=\"replay-detail-key\" class=\"replay-card-detail\">Waiting for bundle</p></article>\n\
<article id=\"replay-card-canary\" class=\"replay-card replay-card--info\"><div class=\"replay-card-head\"><span class=\"replay-card-title\">Canary Meter</span><span id=\"replay-badge-canary\" class=\"status-pill status-pill--info\">READY</span></div><p id=\"replay-detail-canary\" class=\"replay-card-detail\">Waiting for bundle</p></article>\n\
</div>\n\
<pre class=\"replay-output\"><code id=\"replay-output\">Select local audit.dsse.json or load the embedded sample signed bundle. Nothing leaves your browser.</code></pre>\n\
<p id=\"replay-link-out\" class=\"muted replay-link-out\"></p>\n\
<p class=\"muted contain-disclaimer\"><strong>P-06 Evidence Honesty:</strong> Shared <code>#v1=</code> links show an <code>UNVERIFIED SHARED SUMMARY</code> badge until you attach the matching <code>audit.dsse.json</code> and verifying key. Included example bundles verify as <code>Signature Valid &middot; Included Example (Not Your Machine)</code>. Prefer CLI verification? Run <code>srx audit verify-bundle audit.dsse.json --verifying-key-hex &lt;key&gt; --json</code>.</p>\n\
</section>\n\
<pre id=\"replay-sample-json\" hidden>{}</pre>\n\
<pre id=\"replay-finops-sample-json\" hidden>{}</pre>\n\
<pre id=\"replay-toctou-sample-json\" hidden>{}</pre>\n\
<script type=\"module\" src=\"{}\" integrity=\"{}\" crossorigin=\"anonymous\"></script>\n",
        html_escape(&href("/contain/")),
        html_escape(&href("/learn/studio/")),
        html_escape(showcase_href),
        html_escape(play_href),
        html_escape(proof_href),
        html_escape(replay_rfc_href),
        html_escape(REPLAY_SAMPLE_FIXTURE_JSON),
        html_escape(REPLAY_FINOPS_SAMPLE_FIXTURE_JSON),
        html_escape(REPLAY_TOCTOU_SAMPLE_FIXTURE_JSON),
        html_escape(script_src),
        html_escape(script_sri),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{REPLAY_JS_GZIP_HARD_CAP, deterministic_gzip_len};

    #[test]
    fn replay_js_stays_under_8k_gzip_and_forbids_network_and_innerhtml() {
        let gz = deterministic_gzip_len(REPLAY_VERIFY_JS.as_bytes())
            .unwrap_or_else(|e| panic!("gzip failed: {e}"));
        assert!(
            gz <= REPLAY_JS_GZIP_HARD_CAP,
            "verify.js gzip {gz} B exceeds {REPLAY_JS_GZIP_HARD_CAP} B cap"
        );
        assert!(REPLAY_VERIFY_JS.contains("DSSEv1 "));
        assert!(REPLAY_VERIFY_JS.contains("Ed25519"));
        assert!(REPLAY_VERIFY_JS.contains("UNVERIFIED SHARED SUMMARY"));
        assert!(
            REPLAY_VERIFY_JS
                .contains("Signature Valid \\u00b7 Included Example (Not Your Machine)")
        );
        assert!(REPLAY_VERIFY_JS.contains("/attestation/audit-roi/v1"));
        assert!(REPLAY_VERIFY_JS.contains("/attestation/approval-toctou/v1"));
        assert!(REPLAY_VERIFY_JS.contains("UNPINNED EMBEDDED KEY"));
        assert!(REPLAY_VERIFY_JS.contains("sharbh-unpinned-receipt.svg"));
        assert!(REPLAY_VERIFY_JS.contains("SHARBH // UNPINNED DSSE RECEIPT"));
        assert!(REPLAY_VERIFY_JS.contains("Signature Valid (Unpinned Key)"));
        assert!(REPLAY_VERIFY_JS.contains("Expected exactly 1 Ed25519 signature (64 bytes)."));
        assert!(REPLAY_VERIFY_JS.contains("replay-sample-json"));
        assert!(REPLAY_VERIFY_JS.contains("replay-finops-sample-json"));
        assert!(REPLAY_VERIFY_JS.contains("replay-toctou-sample-json"));
        assert!(REPLAY_VERIFY_JS.contains("replay-load-unpinned-btn"));
        assert!(REPLAY_VERIFY_JS.contains("!summary || isSample || !pinnedKeyVerified"));
        assert!(REPLAY_VERIFY_JS.contains("el(\"replay-vk-hex\").addEventListener(\"input\""));
        assert!(REPLAY_VERIFY_JS.contains("replay-tamper-btn"));
        assert!(REPLAY_VERIFY_JS.contains("replay-card-"));
        assert!(REPLAY_VERIFY_JS.contains("hashchange"));
        assert!(REPLAY_VERIFY_JS.contains("history.replaceState"));
        for banned in [
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "innerHTML",
            "eval(",
        ] {
            assert!(
                !REPLAY_VERIFY_JS.contains(banned),
                "verify.js must not contain '{banned}'"
            );
        }
    }

    #[test]
    fn replay_page_embeds_sample_fixture_layer_cards_and_single_script() {
        let html = render_replay_page(
            &|p| p.to_owned(),
            "/docs/guides/proof/",
            "/docs/guides/replay/",
            "/showcase/",
            "/learn/play/",
            "/assets/replay/verify.js",
            "sha256-test",
        );
        assert_eq!(html.to_ascii_lowercase().matches("<script").count(), 1);
        assert!(!html.contains("style=\""));
        assert!(html.contains("id=\"replay-sample-json\" hidden"));
        assert!(html.contains("id=\"replay-finops-sample-json\" hidden"));
        assert!(html.contains("id=\"replay-toctou-sample-json\" hidden"));
        assert!(html.contains("id=\"replay-load-sample-btn\""));
        assert!(html.contains("id=\"replay-load-finops-btn\""));
        assert!(html.contains("id=\"replay-load-toctou-btn\""));
        assert!(html.contains("id=\"replay-load-unpinned-btn\""));
        assert!(html.contains("id=\"replay-tamper-btn\""));
        for cid in [
            "replay-card-a1a",
            "replay-card-a1b",
            "replay-card-a2",
            "replay-card-a3",
            "replay-card-a4",
            "replay-card-key",
            "replay-card-canary",
        ] {
            assert!(html.contains(cid), "missing {cid}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_replay_asset_rejects_symlink_dir_and_target() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-site-replay-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let out_dir = base.join("out");
        let assets_dir = out_dir.join("assets");
        let decoy_dir = base.join("decoy");
        fs::create_dir_all(&assets_dir).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        fs::create_dir_all(&decoy_dir).unwrap_or_else(|e| panic!("mkdir decoy: {e}"));
        symlink(&decoy_dir, assets_dir.join("replay"))
            .unwrap_or_else(|e| panic!("symlink replay dir: {e}"));

        let err = write_replay_asset(&out_dir)
            .err()
            .unwrap_or_else(|| panic!("expected symlink dir rejection"));
        assert!(matches!(err, SiteError::SecurityViolation(_)));
        assert!(!decoy_dir.join("verify.js").exists());

        fs::remove_file(assets_dir.join("replay")).unwrap_or_else(|e| panic!("unlink: {e}"));
        let replay_dir = assets_dir.join("replay");
        fs::create_dir_all(&replay_dir).unwrap_or_else(|e| panic!("mkdir replay: {e}"));
        let sentinel = base.join("sentinel.js");
        fs::write(&sentinel, "original").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        symlink(&sentinel, replay_dir.join("verify.js"))
            .unwrap_or_else(|e| panic!("symlink verify.js: {e}"));

        let file_err = write_replay_asset(&out_dir)
            .err()
            .unwrap_or_else(|| panic!("expected symlink target rejection"));
        assert!(matches!(file_err, SiteError::SecurityViolation(_)));
        let after = fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, "original");

        let _ = fs::remove_dir_all(&base);
    }
}
