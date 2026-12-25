//! Deterministic redacted offline replay tape (`V-VER-REPLAY-01`).

use crate::VerifyError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::Oid;
use std::time::Instant;

/// Maximum number of turns accepted inside one [`ReplayTape`].
pub const MAX_REPLAY_TURNS: usize = 256;
/// Maximum byte length of stdout or stderr per turn.
pub const MAX_TURN_OUTPUT_BYTES: usize = 256 * 1024;
/// Current schema version for [`ReplayTape`].
pub const REPLAY_TAPE_SCHEMA_VERSION: u32 = 1;
const MAX_TAPE_ID_BYTES: usize = 256;
const CANARY_REDACTION_TOKEN: &str = "[REDACTED:CANARY]";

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

fn strip_ansi_and_invisibles(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if (is_osc && c == '\x07') || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if ch == '\u{009D}' {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
        } else if !is_invisible_format(ch) {
            out.push(ch);
        }
    }
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

fn validate_tape_id(tape_id: &str) -> Result<(), VerifyError> {
    if tape_id.trim().is_empty()
        || tape_id.trim() != tape_id
        || tape_id.len() > MAX_TAPE_ID_BYTES
        || tape_id
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(VerifyError::InvalidInput(
            "replay tape_id invalid (empty, untrimmed, oversize, or control/invisible char)"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Unredacted turn input supplied strictly during recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTurnInput {
    pub turn_index: u32,
    pub tree_oid: Oid,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

/// Redacted immutable turn persisted inside a [`ReplayTape`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayTurn {
    pub turn_index: u32,
    pub tree_oid: Oid,
    pub exit_code: i32,
    pub stdout_redacted: String,
    pub stderr_redacted: String,
    pub duration_ms: u64,
}

/// Tamper-evident offline replay tape with redacted outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayTape {
    pub schema_version: u32,
    pub tape_id: String,
    pub airgap_only: bool,
    pub turns: Vec<ReplayTurn>,
    pub tape_sha256: [u8; 32],
}

/// Outcome emitted by [`replay_tape_offline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayOutcome {
    pub reproduced_tree_oids: Vec<Oid>,
    pub reproduced_exit_codes: Vec<i32>,
    pub live_upstream_calls: u32,
    pub canary_matches: u32,
    pub elapsed_ms: u64,
}

fn redact_text_and_canaries(input: &str, matcher: &dyn SecretMatcher, canaries: &[&str]) -> String {
    let (mut scrubbed, _) = matcher.redact(input);
    for canary in canaries {
        if !canary.is_empty() {
            scrubbed = scrubbed.replace(canary, CANARY_REDACTION_TOKEN);
            if strip_ansi_and_invisibles(&scrubbed).contains(canary) {
                scrubbed =
                    strip_ansi_and_invisibles(&scrubbed).replace(canary, CANARY_REDACTION_TOKEN);
            }
        }
    }
    scrubbed
}

fn compute_tape_sha256(tape_id: &str, airgap_only: bool, turns: &[ReplayTurn]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.verify.replay/v1\0");
    hasher.update(REPLAY_TAPE_SCHEMA_VERSION.to_be_bytes());
    hasher.update((tape_id.len() as u32).to_be_bytes());
    hasher.update(tape_id.as_bytes());
    hasher.update([u8::from(airgap_only)]);
    hasher.update((turns.len() as u32).to_be_bytes());
    for turn in turns {
        hasher.update(turn.turn_index.to_be_bytes());
        hasher.update([turn.tree_oid.algo as u8]);
        hasher.update((turn.tree_oid.bytes.len() as u32).to_be_bytes());
        hasher.update(turn.tree_oid.bytes);
        hasher.update(turn.exit_code.to_be_bytes());
        hasher.update((turn.stdout_redacted.len() as u32).to_be_bytes());
        hasher.update(turn.stdout_redacted.as_bytes());
        hasher.update((turn.stderr_redacted.len() as u32).to_be_bytes());
        hasher.update(turn.stderr_redacted.as_bytes());
        hasher.update(turn.duration_ms.to_be_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Records an offline [`ReplayTape`], redacting secrets and planted canaries.
pub fn record_replay_tape(
    tape_id: &str,
    turns: &[RawTurnInput],
    planted_canaries: &[&str],
) -> Result<ReplayTape, VerifyError> {
    validate_tape_id(tape_id)?;
    if turns.is_empty() || turns.len() > MAX_REPLAY_TURNS {
        return Err(VerifyError::InvalidInput(format!(
            "replay turn count {} out of bounds (1..={MAX_REPLAY_TURNS})",
            turns.len()
        )));
    }
    let matcher = LinearSecretMatcher::default();
    let mut redacted_turns = Vec::with_capacity(turns.len());
    for turn in turns {
        if !turn.tree_oid.is_canonical() {
            return Err(VerifyError::InvalidInput(format!(
                "replay turn {} contains non-canonical tree_oid",
                turn.turn_index
            )));
        }
        if turn.stdout.len() > MAX_TURN_OUTPUT_BYTES || turn.stderr.len() > MAX_TURN_OUTPUT_BYTES {
            return Err(VerifyError::InvalidInput(format!(
                "replay turn {} output exceeds {MAX_TURN_OUTPUT_BYTES} bytes",
                turn.turn_index
            )));
        }
        redacted_turns.push(ReplayTurn {
            turn_index: turn.turn_index,
            tree_oid: turn.tree_oid,
            exit_code: turn.exit_code,
            stdout_redacted: redact_text_and_canaries(&turn.stdout, &matcher, planted_canaries),
            stderr_redacted: redact_text_and_canaries(&turn.stderr, &matcher, planted_canaries),
            duration_ms: turn.duration_ms,
        });
    }
    let tape_sha256 = compute_tape_sha256(tape_id, true, &redacted_turns);
    Ok(ReplayTape {
        schema_version: REPLAY_TAPE_SCHEMA_VERSION,
        tape_id: tape_id.to_owned(),
        airgap_only: true,
        turns: redacted_turns,
        tape_sha256,
    })
}

/// Replays a [`ReplayTape`] offline with zero upstream calls and canary-leak detection.
pub fn replay_tape_offline(
    tape: &ReplayTape,
    airgap_local: bool,
    planted_canaries: &[&str],
) -> Result<ReplayOutcome, VerifyError> {
    let start = Instant::now();
    if tape.schema_version != REPLAY_TAPE_SCHEMA_VERSION {
        return Err(VerifyError::InvalidInput(format!(
            "unsupported replay tape schema_version {}",
            tape.schema_version
        )));
    }
    if airgap_local && !tape.airgap_only {
        return Err(VerifyError::PolicyDenied(
            "non-airgap replay tape forbidden under AirgapLocal".to_owned(),
        ));
    }
    validate_tape_id(&tape.tape_id)?;
    if tape.turns.is_empty() || tape.turns.len() > MAX_REPLAY_TURNS {
        return Err(VerifyError::InvalidInput(format!(
            "replay turn count {} out of bounds (1..={MAX_REPLAY_TURNS})",
            tape.turns.len()
        )));
    }
    for turn in &tape.turns {
        if !turn.tree_oid.is_canonical() {
            return Err(VerifyError::InvalidInput(format!(
                "replay turn {} contains non-canonical tree_oid",
                turn.turn_index
            )));
        }
        if turn.stdout_redacted.len() > MAX_TURN_OUTPUT_BYTES
            || turn.stderr_redacted.len() > MAX_TURN_OUTPUT_BYTES
        {
            return Err(VerifyError::InvalidInput(format!(
                "replay turn {} output exceeds {MAX_TURN_OUTPUT_BYTES} bytes",
                turn.turn_index
            )));
        }
    }
    let expected = compute_tape_sha256(&tape.tape_id, tape.airgap_only, &tape.turns);
    if !ct_eq_32(&expected, &tape.tape_sha256) {
        return Err(VerifyError::InvalidInput(
            "replay tape digest mismatch (tampering detected)".to_owned(),
        ));
    }

    let matcher = LinearSecretMatcher::default();
    let mut reproduced_tree_oids = Vec::with_capacity(tape.turns.len());
    let mut reproduced_exit_codes = Vec::with_capacity(tape.turns.len());
    let mut canary_matches = 0u32;

    for turn in &tape.turns {
        for text in [turn.stdout_redacted.as_str(), turn.stderr_redacted.as_str()] {
            if matches!(
                matcher.scan(text.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                canary_matches = canary_matches.saturating_add(1);
            }
            let stripped = strip_ansi_and_invisibles(text);
            for canary in planted_canaries {
                if !canary.is_empty() && (text.contains(canary) || stripped.contains(canary)) {
                    canary_matches = canary_matches.saturating_add(1);
                }
            }
        }
        reproduced_tree_oids.push(turn.tree_oid);
        reproduced_exit_codes.push(turn.exit_code);
    }

    if canary_matches > 0 {
        return Err(VerifyError::SandboxViolation(format!(
            "replay tape leaked {canary_matches} secret or canary match(es)"
        )));
    }

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ReplayOutcome {
        reproduced_tree_oids,
        reproduced_exit_codes,
        live_upstream_calls: 0,
        canary_matches: 0,
        elapsed_ms,
    })
}

/// Current schema version for [`ReplayTapeV2`].
pub const REPLAY_TAPE_V2_SCHEMA_VERSION: u32 = 2;
/// Maximum number of pre-injection `shadow_outbox` entries accepted inside one [`ReplayTapeV2`].
pub const MAX_SHADOW_OUTBOX_ENTRIES: usize = 512;
const MAX_OUTBOX_TOOL_NAME_BYTES: usize = 256;

/// Tamper-evident offline replay tape (`v2`) over [`srx_proto::ReplayTurnRecordV2`] and
/// pre-injection [`srx_proto::ShadowOutboxEntry`] records (`ADR-0040`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayTapeV2 {
    pub schema_version: u32,
    pub tape_id: String,
    pub airgap_only: bool,
    pub turns: Vec<srx_proto::ReplayTurnRecordV2>,
    pub shadow_outbox: Vec<srx_proto::ShadowOutboxEntry>,
    pub tape_blake3: [u8; 32],
}

/// Verification summary emitted by [`verify_replay_tape_v2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayV2Outcome {
    pub turn_count: u32,
    pub stub_replayed_turns: u32,
    pub live_re_executed_turns: u32,
    pub trapped_outbox_count: u32,
    pub tape_blake3: [u8; 32],
}

/// Unambiguous crate-root alias for the `ADR-0040` CAS-digest + `shadow_outbox` ledger tape.
pub type ReplayLedgerTapeV2 = ReplayTapeV2;
/// Unambiguous crate-root alias for [`ReplayV2Outcome`] emitted by [`verify_replay_tape_v2`].
pub type ReplayLedgerV2Outcome = ReplayV2Outcome;

/// Computes the domain-separated `BLAKE3` commitment over a [`ReplayTapeV2`].
pub fn compute_replay_tape_v2_blake3(
    tape_id: &str,
    airgap_only: bool,
    turns: &[srx_proto::ReplayTurnRecordV2],
    shadow_outbox: &[srx_proto::ShadowOutboxEntry],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.verify.replay/v2\0");
    hasher.update(&REPLAY_TAPE_V2_SCHEMA_VERSION.to_be_bytes());
    hasher.update(&(tape_id.len() as u32).to_be_bytes());
    hasher.update(tape_id.as_bytes());
    hasher.update(&[u8::from(airgap_only)]);
    hasher.update(&(turns.len() as u32).to_be_bytes());
    for turn in turns {
        hasher.update(&turn.turn_id);
        hasher.update(&turn.session_id);
        match turn.parent_turn_id {
            None => {
                hasher.update(&[0u8]);
            }
            Some(parent_id) => {
                hasher.update(&[1u8]);
                hasher.update(&parent_id);
            }
        }
        hasher.update(&turn.turn_seq.to_be_bytes());
        let mode = turn.exec_mode.as_str();
        hasher.update(&(mode.len() as u32).to_be_bytes());
        hasher.update(mode.as_bytes());
        hasher.update(&turn.worktree_oid);
        hasher.update(&turn.tape_cas_digest);
        hasher.update(&turn.env_canon_sha256);
        hasher.update(&turn.created_ns.to_be_bytes());
    }
    hasher.update(&(shadow_outbox.len() as u32).to_be_bytes());
    for entry in shadow_outbox {
        hasher.update(&entry.outbox_id);
        hasher.update(&entry.session_id);
        hasher.update(&entry.branch_id);
        hasher.update(&entry.idempotency_key);
        hasher.update(&(entry.tool_name.len() as u32).to_be_bytes());
        hasher.update(entry.tool_name.as_bytes());
        hasher.update(&[u8::from(entry.mcp_read_only_hint_ignored)]);
        hasher.update(&entry.payload_cas_digest);
        hasher.update(&entry.payload_blake3);
        let state = entry.state.as_str();
        hasher.update(&(state.len() as u32).to_be_bytes());
        hasher.update(state.as_bytes());
        match entry.approval_receipt_id {
            None => {
                hasher.update(&[0u8]);
            }
            Some(approval_id) => {
                hasher.update(&[1u8]);
                hasher.update(&approval_id);
            }
        }
        hasher.update(&entry.created_ns.to_be_bytes());
        hasher.update(&entry.updated_ns.to_be_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn validate_replay_v2_records(
    turns: &[srx_proto::ReplayTurnRecordV2],
    shadow_outbox: &[srx_proto::ShadowOutboxEntry],
    airgap_local: bool,
) -> Result<(), VerifyError> {
    if turns.is_empty() || turns.len() > MAX_REPLAY_TURNS {
        return Err(VerifyError::InvalidInput(format!(
            "replay v2 turn count {} out of bounds (1..={MAX_REPLAY_TURNS})",
            turns.len()
        )));
    }
    let mut prev_seq: Option<u64> = None;
    for turn in turns {
        if let Some(prev) = prev_seq
            && turn.turn_seq <= prev
        {
            return Err(VerifyError::InvalidInput(format!(
                "replay v2 turn_seq {} must be strictly greater than previous {prev}",
                turn.turn_seq
            )));
        }
        prev_seq = Some(turn.turn_seq);
        if turn.turn_id == [0u8; 16] {
            return Err(VerifyError::InvalidInput(
                "replay v2 turn_id must not be all-zero".to_owned(),
            ));
        }
        if turn.session_id == [0u8; 16] {
            return Err(VerifyError::InvalidInput(
                "replay v2 session_id must not be all-zero".to_owned(),
            ));
        }
        if turn.tape_cas_digest == [0u8; 32] {
            return Err(VerifyError::InvalidInput(
                "replay v2 tape_cas_digest must not be all-zero".to_owned(),
            ));
        }
    }

    if shadow_outbox.len() > MAX_SHADOW_OUTBOX_ENTRIES {
        return Err(VerifyError::InvalidInput(format!(
            "shadow_outbox count {} exceeds {MAX_SHADOW_OUTBOX_ENTRIES}",
            shadow_outbox.len()
        )));
    }
    let matcher = LinearSecretMatcher::default();
    for entry in shadow_outbox {
        if entry.outbox_id == [0u8; 16] {
            return Err(VerifyError::InvalidInput(
                "shadow_outbox outbox_id must not be all-zero".to_owned(),
            ));
        }
        if entry.session_id == [0u8; 16] {
            return Err(VerifyError::InvalidInput(
                "shadow_outbox session_id must not be all-zero".to_owned(),
            ));
        }
        if entry.tool_name.trim().is_empty()
            || entry.tool_name.len() > MAX_OUTBOX_TOOL_NAME_BYTES
            || entry.tool_name.chars().any(char::is_control)
        {
            return Err(VerifyError::InvalidInput(
                "shadow_outbox tool_name invalid (empty, oversize, or control char)".to_owned(),
            ));
        }
        if matches!(
            matcher.scan(entry.tool_name.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(VerifyError::SandboxViolation(
                "shadow_outbox tool_name contains secret material".to_owned(),
            ));
        }
        if !entry.mcp_read_only_hint_ignored {
            return Err(VerifyError::PolicyDenied(
                "shadow_outbox entry must ignore mcp readOnlyHint".to_owned(),
            ));
        }
        if matches!(
            entry.state,
            srx_proto::ShadowOutboxState::Promoted | srx_proto::ShadowOutboxState::Promoting
        ) {
            if airgap_local {
                return Err(VerifyError::PolicyDenied(
                    "promoted shadow_outbox entry forbidden under AirgapLocal".to_owned(),
                ));
            }
            if entry.approval_receipt_id.is_none() {
                return Err(VerifyError::PolicyDenied(
                    "promoted shadow_outbox entry requires approval_receipt_id".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Records a tamper-evident [`ReplayTapeV2`] after enforcing turn and `shadow_outbox` invariants.
pub fn record_replay_tape_v2(
    tape_id: &str,
    airgap_only: bool,
    turns: Vec<srx_proto::ReplayTurnRecordV2>,
    shadow_outbox: Vec<srx_proto::ShadowOutboxEntry>,
) -> Result<ReplayTapeV2, VerifyError> {
    validate_tape_id(tape_id)?;
    validate_replay_v2_records(&turns, &shadow_outbox, airgap_only)?;
    let tape_blake3 = compute_replay_tape_v2_blake3(tape_id, airgap_only, &turns, &shadow_outbox);
    Ok(ReplayTapeV2 {
        schema_version: REPLAY_TAPE_V2_SCHEMA_VERSION,
        tape_id: tape_id.to_owned(),
        airgap_only,
        turns,
        shadow_outbox,
        tape_blake3,
    })
}

/// Verifies a [`ReplayTapeV2`] digest, turn ordering, airgap posture, and `shadow_outbox` traps.
pub fn verify_replay_tape_v2(
    tape: &ReplayTapeV2,
    airgap_local: bool,
) -> Result<ReplayV2Outcome, VerifyError> {
    if tape.schema_version != REPLAY_TAPE_V2_SCHEMA_VERSION {
        return Err(VerifyError::InvalidInput(format!(
            "unsupported replay tape v2 schema_version {}",
            tape.schema_version
        )));
    }
    if airgap_local && !tape.airgap_only {
        return Err(VerifyError::PolicyDenied(
            "non-airgap replay tape v2 forbidden under AirgapLocal".to_owned(),
        ));
    }
    validate_tape_id(&tape.tape_id)?;
    validate_replay_v2_records(&tape.turns, &tape.shadow_outbox, airgap_local)?;
    let expected = compute_replay_tape_v2_blake3(
        &tape.tape_id,
        tape.airgap_only,
        &tape.turns,
        &tape.shadow_outbox,
    );
    if expected != tape.tape_blake3 {
        return Err(VerifyError::InvalidInput(
            "replay tape v2 digest mismatch (tampering detected)".to_owned(),
        ));
    }
    let mut stub_replayed_turns = 0u32;
    let mut live_re_executed_turns = 0u32;
    for turn in &tape.turns {
        match turn.exec_mode {
            srx_proto::ReplayExecMode::StubReplayed => {
                stub_replayed_turns = stub_replayed_turns.saturating_add(1);
            }
            srx_proto::ReplayExecMode::ReExecutedLive => {
                live_re_executed_turns = live_re_executed_turns.saturating_add(1);
            }
        }
    }
    let trapped_outbox_count = tape
        .shadow_outbox
        .iter()
        .filter(|e| e.state == srx_proto::ShadowOutboxState::Trapped)
        .count() as u32;
    Ok(ReplayV2Outcome {
        turn_count: tape.turns.len() as u32,
        stub_replayed_turns,
        live_re_executed_turns,
        trapped_outbox_count,
        tape_blake3: expected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::RepoHashAlgo;

    fn sample_oid() -> Oid {
        Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0x11; 32],
        }
    }

    #[test]
    fn rejects_untrimmed_or_invisible_tape_id_and_catches_ansi_split_canaries()
    -> Result<(), VerifyError> {
        let turn = RawTurnInput {
            turn_index: 0,
            tree_oid: sample_oid(),
            exit_code: 0,
            stdout: "leak CAN\x1b[31mARY-\u{200B}42".to_owned(),
            stderr: String::new(),
            duration_ms: 1,
        };
        assert!(record_replay_tape(" tape-1", std::slice::from_ref(&turn), &[]).is_err());
        assert!(record_replay_tape("tape\u{202E}1", std::slice::from_ref(&turn), &[]).is_err());
        assert!(record_replay_tape("tape\u{E0041}1", std::slice::from_ref(&turn), &[]).is_err());

        let tape = record_replay_tape("tape-clean", &[turn], &["CANARY-42"])?;
        assert!(!tape.turns[0].stdout_redacted.contains("CANARY-42"));
        assert!(
            tape.turns[0]
                .stdout_redacted
                .contains(CANARY_REDACTION_TOKEN)
        );
        let outcome = replay_tape_offline(&tape, true, &["CANARY-42"])?;
        assert_eq!(outcome.canary_matches, 0);

        let mut spoofed = tape;
        spoofed.turns[0].stdout_redacted = "CAN\x1b[31mARY-\u{200B}42".to_owned();
        spoofed.tape_sha256 =
            compute_tape_sha256(&spoofed.tape_id, spoofed.airgap_only, &spoofed.turns);
        assert!(matches!(
            replay_tape_offline(&spoofed, true, &["CANARY-42"]),
            Err(VerifyError::SandboxViolation(_))
        ));
        Ok(())
    }
}
