//! Bounded `postcard` VM checkpoint serialization for `v0.2.0` PTC suspend/resume.

use crate::ptc::check::is_valid_tool_name;
use crate::ptc::lex::Span;
use crate::ptc::limits::{MAX_AST_DEPTH, MAX_CALL_DEPTH, MAX_TRY_CATCHES, PtcScriptLimits};
use crate::ptc::stdlib::{FuelMeter, HeapMeter, TaggedVal};
use crate::ptc::vm::{CallFrame, IterState, LoopFrame, ScopeVar, TryFrame};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::TrustRank;
use srx_proto::ptc::{
    PTC_MAX_CHECKPOINT_BYTES, PTC_MAX_LOG_BYTES, PtcCallSummary, PtcOrigin, PtcWorkerBatchReq,
};
use std::collections::BTreeMap;

/// Frozen wire schema version for [`PtcVmCheckpoint`] (`ADR-0038` §3).
pub const PTC_VM_CHECKPOINT_SCHEMA_VERSION: u32 = 2;
const MAX_CHECKPOINT_STACK_DEPTH: usize = 1_024;
const MAX_CHECKPOINT_SCOPE_DEPTH: usize = MAX_CALL_DEPTH + 64;

/// Result of unwinding nested resources in strict LIFO order during rollback (`ADR-0038` §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PtcRollbackOutcome {
    Reverted {
        unwound_steps: usize,
    },
    Degraded {
        failed_step: usize,
        step_name: String,
        error: String,
        completed_unwinds: usize,
    },
}

/// Named closure executed during LIFO rollback unwinding (`ADR-0038` §3).
pub type LifoUnwindStep = (String, Box<dyn FnOnce() -> Result<(), String>>);

/// Unwinds nested resources in strict LIFO order (last pushed, first unwound).
///
/// Halts immediately on the first unwind failure and returns [`PtcRollbackOutcome::Degraded`]
/// so the caller transitions `CheckpointPhase::RollingBack -> CheckpointPhase::Degraded`
/// and gates writes behind explicit human recovery (`ADR-0038` §3).
pub fn unwind_lifo_resources(mut steps: Vec<LifoUnwindStep>) -> PtcRollbackOutcome {
    let mut completed_unwinds = 0usize;
    let mut step_index = steps.len();
    while let Some((step_name, unwind)) = steps.pop() {
        step_index = step_index.saturating_sub(1);
        if let Err(error) = unwind() {
            return PtcRollbackOutcome::Degraded {
                failed_step: step_index,
                step_name,
                error,
                completed_unwinds,
            };
        }
        completed_unwinds = completed_unwinds.saturating_add(1);
    }
    PtcRollbackOutcome::Reverted {
        unwound_steps: completed_unwinds,
    }
}

/// Continuation describing where a suspended batch reply lands upon VM resume.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PendingContinuation {
    /// Single `await tools.call(...)` result pushed onto the VM operand stack.
    PushSingle { span: Span, tool_names: Vec<String> },
    /// `await Promise.all(...)` array result pushed onto the VM operand stack.
    PushArray { span: Span, tool_names: Vec<String> },
}

impl PendingContinuation {
    /// Returns the source span associated with the suspended yield instruction.
    pub const fn span(&self) -> Span {
        match self {
            Self::PushSingle { span, .. } | Self::PushArray { span, .. } => *span,
        }
    }

    /// Consumes the continuation into `(is_array, span, tool_names)`.
    pub fn into_parts(self) -> (bool, Span, Vec<String>) {
        match self {
            Self::PushSingle { span, tool_names } => (false, span, tool_names),
            Self::PushArray { span, tool_names } => (true, span, tool_names),
        }
    }
}

/// Complete deterministic snapshot of a suspended `srx-ptc` VM instance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PtcVmCheckpoint {
    pub schema_version: u32,
    pub script_sha256: [u8; 32],
    pub pending_call_hash: [u8; 32],
    pub ip: usize,
    pub stack: Vec<TaggedVal>,
    pub(crate) scopes: Vec<BTreeMap<u32, ScopeVar>>,
    pub plan_slots: BTreeMap<u32, TaggedVal>,
    pub(crate) frames: Vec<CallFrame>,
    pub(crate) loops: Vec<LoopFrame>,
    pub(crate) iters: Vec<IterState>,
    pub(crate) tries: Vec<TryFrame>,
    pub pc_taint: Vec<(PtcOrigin, TrustRank)>,
    pub control_latch: (PtcOrigin, TrustRank),
    pub heap: HeapMeter,
    pub fuel: FuelMeter,
    pub active_bindings: usize,
    pub host_calls_used: u32,
    pub batch_id: u32,
    pub try_catches_used: u32,
    pub global_min_trust: TrustRank,
    pub completed_calls: Vec<PtcCallSummary>,
    pub log_buf: Vec<u8>,
    pub redacted_hits: u32,
    pub virtual_now_ns: i64,
    pub rng_state: [u64; 4],
    pub pending: PendingContinuation,
}

/// Computes canonical SHA-256 digest of UTF-8 script bytes.
pub fn compute_script_sha256(script: &[u8]) -> [u8; 32] {
    let out = Sha256::digest(script);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Computes canonical SHA-256 digest of one serialized [`PtcWorkerBatchReq`].
pub fn compute_pending_call_hash(req: &PtcWorkerBatchReq) -> Result<[u8; 32], String> {
    let bytes = postcard::to_allocvec(req).map_err(|e| format!("encode pending batch: {e}"))?;
    let out = Sha256::digest(&bytes);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

/// Encodes a [`PtcVmCheckpoint`] with `postcard`, enforcing `<= PTC_MAX_CHECKPOINT_BYTES`.
pub fn encode_checkpoint(ckpt: &PtcVmCheckpoint) -> Result<Vec<u8>, String> {
    let bytes = postcard::to_allocvec(ckpt).map_err(|e| format!("encode checkpoint: {e}"))?;
    if bytes.len() > PTC_MAX_CHECKPOINT_BYTES {
        return Err(format!(
            "checkpoint size {} exceeds PTC_MAX_CHECKPOINT_BYTES ({PTC_MAX_CHECKPOINT_BYTES})",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Decodes and strictly validates a [`PtcVmCheckpoint`] against script hash, IR bounds, and limits.
pub fn decode_and_validate_checkpoint(
    bytes: &[u8],
    expected_script_sha256: [u8; 32],
    limits: &PtcScriptLimits,
    ops_len: usize,
) -> Result<PtcVmCheckpoint, String> {
    if bytes.is_empty() || bytes.len() > PTC_MAX_CHECKPOINT_BYTES {
        return Err(format!(
            "checkpoint byte length {} out of bounds (1..={PTC_MAX_CHECKPOINT_BYTES})",
            bytes.len()
        ));
    }
    let (ckpt, rest): (PtcVmCheckpoint, &[u8]) = postcard::take_from_bytes(bytes)
        .map_err(|e| format!("malformed VM checkpoint postcard: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing bytes in VM checkpoint payload".to_owned());
    }
    if ckpt.schema_version != PTC_VM_CHECKPOINT_SCHEMA_VERSION {
        return Err(format!(
            "unsupported VM checkpoint schema_version {}",
            ckpt.schema_version
        ));
    }
    if ckpt.script_sha256 != expected_script_sha256 {
        return Err("VM checkpoint script_sha256 mismatch".to_owned());
    }
    if ckpt.ip > ops_len {
        return Err(format!(
            "VM checkpoint ip {} exceeds program length {ops_len}",
            ckpt.ip
        ));
    }
    if ckpt.frames.len() > MAX_CALL_DEPTH {
        return Err("VM checkpoint call depth exceeds MAX_CALL_DEPTH".to_owned());
    }
    if ckpt.scopes.is_empty() || ckpt.scopes.len() > MAX_CHECKPOINT_SCOPE_DEPTH {
        return Err("VM checkpoint scope depth out of bounds".to_owned());
    }
    if ckpt.stack.len() > MAX_CHECKPOINT_STACK_DEPTH {
        return Err("VM checkpoint stack depth exceeds MAX_CHECKPOINT_STACK_DEPTH".to_owned());
    }
    if ckpt.loops.len() > MAX_AST_DEPTH {
        return Err("VM checkpoint loop depth exceeds MAX_AST_DEPTH".to_owned());
    }
    if ckpt.iters.len() > MAX_AST_DEPTH {
        return Err("VM checkpoint iter depth exceeds MAX_AST_DEPTH".to_owned());
    }
    if ckpt.tries.len() > MAX_TRY_CATCHES as usize {
        return Err("VM checkpoint try depth exceeds MAX_TRY_CATCHES".to_owned());
    }
    if ckpt.pc_taint.len() > MAX_AST_DEPTH + MAX_CALL_DEPTH {
        return Err("VM checkpoint pc_taint depth out of bounds".to_owned());
    }
    if ckpt.log_buf.len() > PTC_MAX_LOG_BYTES {
        return Err("VM checkpoint log_buf exceeds PTC_MAX_LOG_BYTES".to_owned());
    }
    if ckpt.completed_calls.len() > limits.max_host_calls as usize {
        return Err("VM checkpoint completed_calls exceeds limits.max_host_calls".to_owned());
    }
    if ckpt.try_catches_used > MAX_TRY_CATCHES {
        return Err("VM checkpoint try_catches_used exceeds MAX_TRY_CATCHES".to_owned());
    }
    if ckpt.active_bindings > limits.max_bindings as usize {
        return Err("VM checkpoint active_bindings exceeds limits.max_bindings".to_owned());
    }
    if ckpt.heap.used > ckpt.heap.peak
        || ckpt.heap.used > limits.max_heap_bytes
        || ckpt.heap.peak > limits.max_heap_bytes
    {
        return Err("VM checkpoint heap exceeds limits.max_heap_bytes".to_owned());
    }
    if ckpt.fuel.used > limits.max_vm_ops {
        return Err("VM checkpoint fuel exceeds limits.max_vm_ops".to_owned());
    }
    if ckpt.host_calls_used > limits.max_host_calls {
        return Err("VM checkpoint host_calls_used exceeds limits.max_host_calls".to_owned());
    }
    if ckpt.virtual_now_ns < 0 {
        return Err("VM checkpoint virtual_now_ns must be non-negative".to_owned());
    }
    let materialized_bindings = ckpt
        .scopes
        .iter()
        .map(BTreeMap::len)
        .fold(ckpt.plan_slots.len(), usize::saturating_add);
    if materialized_bindings > limits.max_bindings as usize {
        return Err("VM checkpoint materialized bindings exceed limits.max_bindings".to_owned());
    }
    let pending_names = match &ckpt.pending {
        PendingContinuation::PushSingle { tool_names, .. } => {
            if tool_names.len() != 1 {
                return Err(format!(
                    "VM checkpoint PushSingle continuation must have exactly 1 tool_name, got {}",
                    tool_names.len()
                ));
            }
            tool_names.as_slice()
        }
        PendingContinuation::PushArray { tool_names, .. } => {
            let max_pending =
                (limits.max_parallel_fanout as usize).min(limits.max_host_calls as usize);
            if tool_names.is_empty() || tool_names.len() > max_pending {
                return Err(format!(
                    "VM checkpoint PushArray tool_names len {} out of bounds (1..={max_pending})",
                    tool_names.len()
                ));
            }
            tool_names.as_slice()
        }
    };
    for name in pending_names {
        if !is_valid_tool_name(name) {
            return Err(
                "VM checkpoint pending tool_name is empty, padded, oversized, or unsafe".to_owned(),
            );
        }
    }
    for call in &ckpt.completed_calls {
        if !is_valid_tool_name(&call.tool_name) {
            return Err(
                "VM checkpoint completed_calls tool_name is empty, padded, oversized, or unsafe"
                    .to_owned(),
            );
        }
    }
    for f in &ckpt.frames {
        if f.return_ip > ops_len
            || f.base_scope_len > ckpt.scopes.len()
            || f.base_taint_len > ckpt.pc_taint.len()
            || f.base_loop_len > ckpt.loops.len()
            || f.base_iter_len > ckpt.iters.len()
            || f.base_stack_len > ckpt.stack.len()
        {
            return Err("VM checkpoint call frame watermark out of bounds".to_owned());
        }
    }
    for l in &ckpt.loops {
        if l.break_target > ops_len
            || l.continue_target > ops_len
            || l.taint_len > ckpt.pc_taint.len()
            || l.scope_len > ckpt.scopes.len()
            || l.iter_len > ckpt.iters.len()
        {
            return Err("VM checkpoint loop frame watermark out of bounds".to_owned());
        }
    }
    for t in &ckpt.tries {
        if t.catch_target > ops_len
            || t.frame_len > ckpt.frames.len()
            || t.scope_len > ckpt.scopes.len()
            || t.taint_len > ckpt.pc_taint.len()
            || t.loop_len > ckpt.loops.len()
            || t.iter_len > ckpt.iters.len()
            || t.stack_len > ckpt.stack.len()
        {
            return Err("VM checkpoint try frame watermark out of bounds".to_owned());
        }
    }
    for it in &ckpt.iters {
        if it.idx > it.items.len() {
            return Err("VM checkpoint iterator index out of bounds".to_owned());
        }
    }
    validate_checkpoint_values(&ckpt, limits.max_heap_bytes)?;
    Ok(ckpt)
}

fn validate_checkpoint_values(ckpt: &PtcVmCheckpoint, max_heap_bytes: u64) -> Result<(), String> {
    let mut total = 0u64;
    let mut account = |val: &TaggedVal| -> Result<(), String> {
        let remaining = max_heap_bytes.saturating_sub(total);
        let used = val
            .metered_tree_bytes(remaining, MAX_AST_DEPTH)
            .map_err(|reason| format!("VM checkpoint value validation failed: {reason}"))?;
        total = total.saturating_add(used);
        if total > max_heap_bytes {
            return Err(
                "VM checkpoint materialized values exceed limits.max_heap_bytes".to_owned(),
            );
        }
        Ok(())
    };
    for v in &ckpt.stack {
        account(v)?;
    }
    for scope in &ckpt.scopes {
        for var in scope.values() {
            account(&var.val)?;
        }
    }
    for v in ckpt.plan_slots.values() {
        account(v)?;
    }
    for it in &ckpt.iters {
        for v in &it.items {
            account(v)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptc::ast::parse_program;
    use crate::ptc::check::check_program;
    use crate::ptc::ir::{PtcEffectHost, PtcHostError, compile_checked};
    use crate::ptc::vm::{execute_program_with_checkpoint, resume_program_from_checkpoint};
    use srx_proto::ptc::{PtcScriptOutcome, PtcWorkerBatchRep, PtcWorkerCallReply};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    struct SuspendOnceHost {
        suspend_at_batch: u32,
        suspended_req: Option<PtcWorkerBatchReq>,
    }

    impl PtcEffectHost for SuspendOnceHost {
        fn dispatch_batch(
            &mut self,
            req: PtcWorkerBatchReq,
        ) -> Result<PtcWorkerBatchRep, PtcHostError> {
            if req.batch_id == self.suspend_at_batch {
                self.suspended_req = Some(req);
                return Err(PtcHostError::SuspendRequested);
            }
            let replies = req
                .calls
                .iter()
                .enumerate()
                .map(|(i, c)| PtcWorkerCallReply::Inline {
                    json_utf8: format!(r#"{{"tool":"{}","idx":{i}}}"#, c.tool_name).into_bytes(),
                    slot_id: req.batch_id * 10 + (i as u32) + 1,
                    trust_rank: TrustRank::OperatorSigned,
                })
                .collect();
            Ok(PtcWorkerBatchRep {
                exec_id: req.exec_id,
                batch_id: req.batch_id,
                replies,
                redacted_hits: 0,
                policy_abort: None,
            })
        }
    }

    #[test]
    fn checkpoint_roundtrip_validation_and_chained_resume_equivalence() {
        let script = r#"
const a = await tools.call("read_file", { path: "a.txt" });
const b = await tools.call("write_file", { path: "b.txt", content: a.tool });
const c = await tools.call("write_file", { path: "c.txt", content: b.tool });
return { first: a.tool, second: b.tool, third: c.tool };
"#;
        let limits = PtcScriptLimits::default();
        let script_sha = compute_script_sha256(script.as_bytes());
        let checked = parse_program(script)
            .and_then(|p| check_program(p, None, limits.max_parallel_fanout))
            .unwrap_or_else(|e| panic!("check: {e:?}"));
        let program = compile_checked(&checked).unwrap_or_else(|e| panic!("compile: {e:?}"));

        // First suspend at batch 2 (first write_file).
        let mut h1 = SuspendOnceHost {
            suspend_at_batch: 2,
            suspended_req: None,
        };
        let out1 = execute_program_with_checkpoint(
            99,
            &program,
            script_sha,
            &limits,
            &mut h1,
            Arc::new(AtomicBool::new(false)),
            None,
        );
        let (ckpt1, hash1) = out1
            .checkpoint
            .unwrap_or_else(|| panic!("expected first checkpoint"));
        let req1 = h1
            .suspended_req
            .unwrap_or_else(|| panic!("expected suspended req 1"));
        assert_eq!(
            hash1,
            compute_pending_call_hash(&req1).unwrap_or_else(|e| panic!("hash1: {e}"))
        );

        // Reject wrong script SHA-256 and trailing bytes.
        assert!(
            decode_and_validate_checkpoint(&ckpt1, [0xAA; 32], &limits, program.code.len())
                .is_err()
        );
        let mut trailing = ckpt1.clone();
        trailing.push(0);
        assert!(
            decode_and_validate_checkpoint(&trailing, script_sha, &limits, program.code.len())
                .is_err()
        );

        // Reject tightened limits violating checkpoint meters.
        let tiny_limits = PtcScriptLimits {
            max_vm_ops: 1,
            ..limits
        };
        assert!(
            decode_and_validate_checkpoint(&ckpt1, script_sha, &tiny_limits, program.code.len())
                .is_err()
        );

        // Resume batch 2, then suspend again at batch 3 (chained re-suspend).
        let rep1 = PtcWorkerBatchRep {
            exec_id: 99,
            batch_id: req1.batch_id,
            replies: vec![PtcWorkerCallReply::Inline {
                json_utf8: br#"{"tool":"write_file","idx":0}"#.to_vec(),
                slot_id: 21,
                trust_rank: TrustRank::OperatorSigned,
            }],
            redacted_hits: 0,
            policy_abort: None,
        };
        let mut h2 = SuspendOnceHost {
            suspend_at_batch: 3,
            suspended_req: None,
        };
        let out2 = resume_program_from_checkpoint(
            99,
            &program,
            script_sha,
            &limits,
            &ckpt1,
            rep1,
            &mut h2,
            Arc::new(AtomicBool::new(false)),
            None,
        );
        let (ckpt2, _hash2) = out2
            .checkpoint
            .unwrap_or_else(|| panic!("expected second checkpoint"));
        let req2 = h2
            .suspended_req
            .unwrap_or_else(|| panic!("expected suspended req 2"));

        // Final resume completes identically to straight-line execution.
        let rep2 = PtcWorkerBatchRep {
            exec_id: 99,
            batch_id: req2.batch_id,
            replies: vec![PtcWorkerCallReply::Inline {
                json_utf8: br#"{"tool":"write_file","idx":0}"#.to_vec(),
                slot_id: 31,
                trust_rank: TrustRank::OperatorSigned,
            }],
            redacted_hits: 0,
            policy_abort: None,
        };
        let mut h3 = SuspendOnceHost {
            suspend_at_batch: 999,
            suspended_req: None,
        };
        let out3 = resume_program_from_checkpoint(
            99,
            &program,
            script_sha,
            &limits,
            &ckpt2,
            rep2,
            &mut h3,
            Arc::new(AtomicBool::new(false)),
            None,
        );
        assert!(out3.checkpoint.is_none());
        match out3.result.outcome {
            PtcScriptOutcome::Completed { output_json } => {
                let v: serde_json::Value = serde_json::from_slice(&output_json)
                    .unwrap_or_else(|e| panic!("parse output: {e}"));
                assert_eq!(v["first"], "read_file");
                assert_eq!(v["second"], "write_file");
                assert_eq!(v["third"], "write_file");
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn decode_checkpoint_rejects_structural_bounds_and_spoofed_values() {
        use crate::ptc::stdlib::VmVal;

        let limits = PtcScriptLimits {
            max_heap_bytes: 1_024,
            ..PtcScriptLimits::default()
        };
        let sha = [0x11; 32];
        let base_ckpt = PtcVmCheckpoint {
            schema_version: PTC_VM_CHECKPOINT_SCHEMA_VERSION,
            script_sha256: sha,
            pending_call_hash: [0x22; 32],
            ip: 0,
            stack: Vec::new(),
            scopes: vec![BTreeMap::new()],
            plan_slots: BTreeMap::new(),
            frames: Vec::new(),
            loops: Vec::new(),
            iters: Vec::new(),
            tries: Vec::new(),
            pc_taint: Vec::new(),
            control_latch: (PtcOrigin::Clean, TrustRank::OperatorSigned),
            heap: HeapMeter::new(1_024),
            fuel: FuelMeter::new(limits.max_vm_ops),
            active_bindings: 0,
            host_calls_used: 0,
            batch_id: 1,
            try_catches_used: 0,
            global_min_trust: TrustRank::OperatorSigned,
            completed_calls: Vec::new(),
            log_buf: Vec::new(),
            redacted_hits: 0,
            virtual_now_ns: 0,
            rng_state: [0u64; 4],
            pending: PendingContinuation::PushSingle {
                span: Span::ZERO,
                tool_names: vec!["write_file".to_owned()],
            },
        };
        let check = |c: &PtcVmCheckpoint| -> Result<PtcVmCheckpoint, String> {
            let bytes = encode_checkpoint(c)?;
            decode_and_validate_checkpoint(&bytes, sha, &limits, 4)
        };
        assert!(check(&base_ckpt).is_ok());

        // Empty scopes.
        let mut bad_scopes = base_ckpt.clone();
        bad_scopes.scopes.clear();
        assert!(check(&bad_scopes).is_err());

        // Out-of-bounds CallFrame return_ip.
        let mut bad_call = base_ckpt.clone();
        bad_call.frames.push(CallFrame {
            return_ip: 99,
            base_scope_len: 0,
            base_taint_len: 0,
            base_loop_len: 0,
            base_iter_len: 0,
            base_stack_len: 0,
        });
        assert!(check(&bad_call).is_err());

        // Out-of-bounds TryFrame catch_target.
        let mut bad_try = base_ckpt.clone();
        bad_try.tries.push(TryFrame {
            catch_target: 99,
            catch_name_id: None,
            frame_len: 0,
            scope_len: 0,
            taint_len: 0,
            loop_len: 0,
            iter_len: 0,
            stack_len: 0,
        });
        assert!(check(&bad_try).is_err());

        // Oversized log_buf.
        let mut bad_log = base_ckpt.clone();
        bad_log.log_buf = vec![b'x'; PTC_MAX_LOG_BYTES + 1];
        assert!(check(&bad_log).is_err());

        // Spoofed heap.used > heap.peak.
        let mut bad_heap = base_ckpt.clone();
        bad_heap.heap.used = 100;
        bad_heap.heap.peak = 50;
        assert!(check(&bad_heap).is_err());

        // Deeply nested TaggedVal exceeding MAX_AST_DEPTH with spoofed heap.used = 0.
        let mut nested = TaggedVal::clean(VmVal::Null);
        for _ in 0..=(MAX_AST_DEPTH + 1) {
            nested = TaggedVal::clean(VmVal::Array(vec![nested]));
        }
        let mut bad_nest = base_ckpt.clone();
        bad_nest.stack.push(nested);
        assert!(check(&bad_nest).is_err());

        // Oversized string payload with spoofed heap.used = 0.
        let mut bad_str = base_ckpt;
        bad_str
            .stack
            .push(TaggedVal::clean(VmVal::Str("z".repeat(4_096))));
        assert!(check(&bad_str).is_err());
    }

    #[test]
    fn checkpoint_rejects_negative_clock_invalid_pending_continuations_and_binding_overflow() {
        let script = r#"
const a = await tools.call("read_file", { path: "a.txt" });
return a;
"#;
        let limits = PtcScriptLimits {
            max_bindings: 4,
            ..PtcScriptLimits::default()
        };
        let script_sha = compute_script_sha256(script.as_bytes());
        let checked = parse_program(script)
            .and_then(|p| check_program(p, None, limits.max_parallel_fanout))
            .unwrap_or_else(|e| panic!("check: {e:?}"));
        let program = compile_checked(&checked).unwrap_or_else(|e| panic!("compile: {e:?}"));

        let mut host = SuspendOnceHost {
            suspend_at_batch: 1,
            suspended_req: None,
        };
        let out = execute_program_with_checkpoint(
            101,
            &program,
            script_sha,
            &limits,
            &mut host,
            Arc::new(AtomicBool::new(false)),
            None,
        );
        let (ckpt_bytes, _) = out
            .checkpoint
            .unwrap_or_else(|| panic!("expected checkpoint"));
        let base_ckpt =
            decode_and_validate_checkpoint(&ckpt_bytes, script_sha, &limits, program.code.len())
                .unwrap_or_else(|e| panic!("decode valid checkpoint: {e}"));

        let check = |c: &PtcVmCheckpoint| -> Result<PtcVmCheckpoint, String> {
            let bytes = encode_checkpoint(c)?;
            decode_and_validate_checkpoint(&bytes, script_sha, &limits, program.code.len())
        };
        assert!(check(&base_ckpt).is_ok());

        let mut neg_clock = base_ckpt.clone();
        neg_clock.virtual_now_ns = -1;
        assert!(check(&neg_clock).is_err());

        for bad_pending in [
            PendingContinuation::PushSingle {
                span: Span::ZERO,
                tool_names: vec![],
            },
            PendingContinuation::PushSingle {
                span: Span::ZERO,
                tool_names: vec!["read_file".to_owned(), "write_file".to_owned()],
            },
            PendingContinuation::PushArray {
                span: Span::ZERO,
                tool_names: vec![],
            },
            PendingContinuation::PushArray {
                span: Span::ZERO,
                tool_names: vec!["read_file".to_owned(); limits.max_parallel_fanout as usize + 1],
            },
            PendingContinuation::PushSingle {
                span: Span::ZERO,
                tool_names: vec![" read_file".to_owned()],
            },
            PendingContinuation::PushSingle {
                span: Span::ZERO,
                tool_names: vec!["read\u{200B}file".to_owned()],
            },
        ] {
            let mut mutated = base_ckpt.clone();
            mutated.pending = bad_pending;
            assert!(check(&mutated).is_err());
        }

        let mut bad_completed = base_ckpt.clone();
        bad_completed.completed_calls.push(PtcCallSummary {
            index: 0,
            tool_name: " write_file".to_owned(),
            ok: true,
            byte_len: 1,
            trust_rank: TrustRank::OperatorSigned,
        });
        assert!(check(&bad_completed).is_err());

        let mut bad_bindings = base_ckpt;
        bad_bindings.active_bindings = 0;
        for slot in 0..=limits.max_bindings {
            bad_bindings
                .plan_slots
                .insert(slot, TaggedVal::clean(crate::ptc::stdlib::VmVal::Null));
        }
        assert!(check(&bad_bindings).is_err());
    }
}
