//! Deterministic `#![forbid(unsafe_code)]` stackless bytecode VM with `Origin` taint and budgets.

use crate::ptc::checkpoint::{
    PTC_VM_CHECKPOINT_SCHEMA_VERSION, PendingContinuation, PtcVmCheckpoint,
    compute_pending_call_hash, decode_and_validate_checkpoint, encode_checkpoint,
};
use crate::ptc::ir::{CompiledProgram, ConstVal, Op, PlanJsonNode, PtcEffectHost, PtcHostError};
use crate::ptc::lex::Span;
use crate::ptc::limits::{
    CANCEL_POLL_INTERVAL, MAX_AST_DEPTH, MAX_CALL_DEPTH, MAX_TRY_CATCHES,
    PTC_BATCH_INLINE_CAP_BYTES, PtcScriptLimits, scrubbed_diagnostic,
};
use crate::ptc::stdlib::{
    BuiltinNs, FuelMeter, HeapMeter, JsonParseErr, TaggedVal, VmVal, append_log_scrubbed,
    merge_sort_by, parse_json_metered, split_tool_name, tagged_to_json_value, utf16_index_of,
    utf16_len, utf16_slice,
};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, redact_json_leaves_in_place};
use srx_proto::TrustRank;
use srx_proto::ptc::{
    PtcCallSummary, PtcDiagCode, PtcDiagnostic, PtcOrigin, PtcScriptOutcome, PtcWorkerBatchRep,
    PtcWorkerBatchReq, PtcWorkerCallItem, PtcWorkerCallReply,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Aggregate execution result returned by [`execute_program`].
#[derive(Clone, Debug)]
pub struct VmRunResult {
    pub outcome: PtcScriptOutcome,
    pub log_utf8: Vec<u8>,
    pub vm_ops_used: u64,
    pub host_calls_used: u32,
    pub peak_heap_bytes: u64,
    pub taint_rank_out: TrustRank,
    pub completed_calls: Vec<PtcCallSummary>,
    pub redacted_hits: u32,
}

/// Extended execution output carrying an optional serialized checkpoint on suspend.
#[derive(Clone, Debug)]
pub struct VmExecOutput {
    pub result: VmRunResult,
    pub checkpoint: Option<(Vec<u8>, [u8; 32])>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ScopeVar {
    pub(crate) val: TaggedVal,
    pub(crate) is_const: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CallFrame {
    pub(crate) return_ip: usize,
    pub(crate) base_scope_len: usize,
    pub(crate) base_taint_len: usize,
    pub(crate) base_loop_len: usize,
    pub(crate) base_iter_len: usize,
    pub(crate) base_stack_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct LoopFrame {
    pub(crate) break_target: usize,
    pub(crate) continue_target: usize,
    pub(crate) taint_len: usize,
    pub(crate) scope_len: usize,
    pub(crate) iter_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct TryFrame {
    pub(crate) catch_target: usize,
    pub(crate) catch_name_id: Option<u32>,
    pub(crate) frame_len: usize,
    pub(crate) scope_len: usize,
    pub(crate) taint_len: usize,
    pub(crate) loop_len: usize,
    pub(crate) iter_len: usize,
    pub(crate) stack_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct IterState {
    pub(crate) items: Vec<TaggedVal>,
    pub(crate) idx: usize,
    pub(crate) origin: PtcOrigin,
    pub(crate) trust: TrustRank,
}

enum VmAbort {
    Budget(&'static str),
    Cancelled(String),
    Diagnostic(PtcDiagnostic),
    PolicyBlocked(PtcDiagnostic),
    RetryableToolErr(String),
    Suspended {
        pending: PendingContinuation,
        pending_call_hash: [u8; 32],
    },
}

struct Vm<'a> {
    exec_id: u64,
    program: &'a CompiledProgram,
    limits: &'a PtcScriptLimits,
    host: &'a mut dyn PtcEffectHost,
    cancel: Arc<AtomicBool>,
    cancel_reason: Option<Arc<Mutex<Option<String>>>>,

    ip: usize,
    stack: Vec<TaggedVal>,
    scopes: Vec<BTreeMap<u32, ScopeVar>>,
    plan_slots: BTreeMap<u32, TaggedVal>,
    frames: Vec<CallFrame>,
    loops: Vec<LoopFrame>,
    iters: Vec<IterState>,
    tries: Vec<TryFrame>,
    /// Active PC-taint stack pushed on branches/short-circuits (`Clean` or `Multi`).
    pc_taint: Vec<(PtcOrigin, TrustRank)>,
    /// Conservative latch set when a tainted `break`/`continue` alters control flow.
    control_latch: (PtcOrigin, TrustRank),

    heap: HeapMeter,
    fuel: FuelMeter,
    active_bindings: usize,
    host_calls_used: u32,
    batch_id: u32,
    try_catches_used: u32,
    global_min_trust: TrustRank,
    completed_calls: Vec<PtcCallSummary>,
    log_buf: Vec<u8>,
    redacted_hits: u32,
    virtual_now_ns: i64,
    rng_state: [u64; 4],

    wall_start: Instant,
    cpu_elapsed: Duration,
    cpu_slice_start: Instant,
    cpu_limit: Duration,
    wall_limit: Duration,
}

impl<'a> Vm<'a> {
    fn new(
        exec_id: u64,
        program: &'a CompiledProgram,
        limits: &'a PtcScriptLimits,
        host: &'a mut dyn PtcEffectHost,
        cancel: Arc<AtomicBool>,
        cancel_reason: Option<Arc<Mutex<Option<String>>>>,
    ) -> Self {
        let now = Instant::now();
        Self {
            exec_id,
            program,
            limits,
            host,
            cancel,
            cancel_reason,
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
            heap: HeapMeter::new(limits.max_heap_bytes),
            fuel: FuelMeter::new(limits.max_vm_ops),
            active_bindings: 0,
            host_calls_used: 0,
            batch_id: 0,
            try_catches_used: 0,
            global_min_trust: TrustRank::OperatorSigned,
            completed_calls: Vec::new(),
            log_buf: Vec::new(),
            redacted_hits: 0,
            virtual_now_ns: 0,
            rng_state: [0u64; 4],
            wall_start: now,
            cpu_elapsed: Duration::ZERO,
            cpu_slice_start: now,
            cpu_limit: Duration::from_millis(limits.vm_cpu_timeout_ms),
            wall_limit: Duration::from_millis(limits.total_wall_timeout_ms),
        }
    }

    fn current_taint(&self) -> (PtcOrigin, TrustRank) {
        let (mut orig, mut trust) = self.control_latch;
        for &(o, t) in &self.pc_taint {
            orig = orig.join(o);
            trust = TaggedVal::join_trust(trust, t);
        }
        (orig, trust)
    }

    fn apply_pc_taint(&self, mut val: TaggedVal) -> TaggedVal {
        let (po, pt) = self.current_taint();
        val.origin = val.origin.join(po);
        val.trust = TaggedVal::join_trust(val.trust, pt);
        val
    }

    fn span_at(&self, ip: usize) -> Span {
        self.program.spans.get(ip).copied().unwrap_or(Span::ZERO)
    }

    fn interned_str(&self, id: u32) -> &str {
        self.program
            .strings
            .get(id as usize)
            .map_or("", String::as_str)
    }

    fn cancel_msg(&self) -> String {
        if let Some(ref arc) = self.cancel_reason
            && let Ok(guard) = arc.lock()
            && let Some(ref r) = *guard
        {
            return r.clone();
        }
        "cancelled".to_owned()
    }

    fn check_cancel_and_timers(&self) -> Result<(), VmAbort> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(VmAbort::Cancelled(self.cancel_msg()));
        }
        let cpu = self
            .cpu_elapsed
            .saturating_add(self.cpu_slice_start.elapsed());
        if cpu > self.cpu_limit {
            return Err(VmAbort::Budget("vm_cpu_timeout"));
        }
        if self.wall_start.elapsed() > self.wall_limit {
            return Err(VmAbort::Budget("total_wall_timeout"));
        }
        Ok(())
    }

    fn diag_at(
        &self,
        code: PtcDiagCode,
        span: Span,
        msg: impl Into<String>,
        hint: impl Into<String>,
    ) -> PtcDiagnostic {
        let mut d =
            scrubbed_diagnostic(code, span.line, span.col, span.len.max(1), msg, hint, false);
        d.completed_calls = self.completed_calls.clone();
        d
    }

    fn charge_alloc(&mut self, bytes: u64) -> Result<(), VmAbort> {
        self.heap.alloc(bytes).map_err(VmAbort::Budget)?;
        self.fuel.charge_bytes(bytes).map_err(VmAbort::Budget)
    }

    fn charge_container_insert(
        &mut self,
        val: &TaggedVal,
        extra_bytes: u64,
    ) -> Result<(), VmAbort> {
        self.charge_alloc(extra_bytes)?;
        if matches!(val.val, VmVal::Array(_) | VmVal::Object(_)) {
            let rem = self.heap.limit.saturating_sub(self.heap.used);
            let tree = val
                .metered_tree_bytes(rem, MAX_AST_DEPTH.saturating_sub(1))
                .map_err(VmAbort::Budget)?;
            self.charge_alloc(tree)
        } else {
            self.charge_alloc(val.shallow_bytes())
        }
    }

    fn val_to_js_string(&mut self, val: &TaggedVal) -> Result<String, VmAbort> {
        let max_bytes =
            usize::try_from(self.heap.limit.saturating_sub(self.heap.used)).unwrap_or(usize::MAX);
        val.to_js_string_bounded(max_bytes, MAX_AST_DEPTH, Some(&mut self.fuel))
            .map_err(VmAbort::Budget)
    }

    fn push_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    fn pop_scope(&mut self) {
        if self.scopes.len() > 1
            && let Some(removed) = self.scopes.pop()
        {
            self.active_bindings = self.active_bindings.saturating_sub(removed.len());
            for v in removed.values() {
                self.heap.free(v.val.shallow_bytes());
            }
        }
    }

    fn define_var(&mut self, name_id: u32, val: TaggedVal, is_const: bool) -> Result<(), VmAbort> {
        let val = self.apply_pc_taint(val);
        let bytes = val.shallow_bytes();
        self.charge_alloc(bytes)?;
        let Some(cur) = self.scopes.last_mut() else {
            return Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E007UndefinedBinding,
                Span::ZERO,
                "no active scope",
                "Report internal VM scope error.",
            )));
        };
        if let Some(prev) = cur.insert(name_id, ScopeVar { val, is_const }) {
            self.heap.free(prev.val.shallow_bytes());
        } else {
            self.active_bindings = self.active_bindings.saturating_add(1);
            if self.active_bindings > self.limits.max_bindings as usize {
                return Err(VmAbort::Budget("bindings"));
            }
        }
        Ok(())
    }

    fn store_var(&mut self, name_id: u32, val: TaggedVal, span: Span) -> Result<(), VmAbort> {
        let val = self.apply_pc_taint(val);
        let new_bytes = val.shallow_bytes();
        self.charge_alloc(new_bytes)?;
        for scope in self.scopes.iter_mut().rev() {
            if let Some(entry) = scope.get_mut(&name_id) {
                if entry.is_const {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        format!("cannot reassign const '{}'", self.interned_str(name_id)),
                        "Declare the variable with 'let'.",
                    )));
                }
                self.heap.free(entry.val.shallow_bytes());
                entry.val = val;
                return Ok(());
            }
        }
        Err(VmAbort::Diagnostic(self.diag_at(
            PtcDiagCode::E007UndefinedBinding,
            span,
            format!("undefined binding '{}'", self.interned_str(name_id)),
            "Declare the variable before assigning to it.",
        )))
    }

    fn find_container_scope(&self, var_id: u32, span: Span) -> Result<usize, VmAbort> {
        let min_scope = self.frames.last().map_or(0, |f| f.base_scope_len);
        for (idx, scope) in self.scopes.iter().enumerate().rev() {
            if scope.contains_key(&var_id) {
                if idx < min_scope {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        format!(
                            "cannot mutate outer binding '{}' inside arrow function",
                            self.interned_str(var_id)
                        ),
                        "Arrow functions capture outer bindings read-only; return a new value or use reduce().",
                    )));
                }
                return Ok(idx);
            }
        }
        Err(VmAbort::Diagnostic(self.diag_at(
            PtcDiagCode::E007UndefinedBinding,
            span,
            format!("undefined binding '{}'", self.interned_str(var_id)),
            "Declare the variable before mutating it.",
        )))
    }

    fn load_var(&self, name_id: u32, span: Span) -> Result<TaggedVal, VmAbort> {
        for scope in self.scopes.iter().rev() {
            if let Some(entry) = scope.get(&name_id) {
                return Ok(self.apply_pc_taint(entry.val.clone()));
            }
        }
        // Check built-in namespaces.
        let ns = match self.interned_str(name_id) {
            "Object" => Some(BuiltinNs::Object),
            "JSON" => Some(BuiltinNs::Json),
            "Math" => Some(BuiltinNs::Math),
            "console" => Some(BuiltinNs::Console),
            _ => None,
        };
        if let Some(n) = ns {
            return Ok(self.apply_pc_taint(TaggedVal::clean(VmVal::Namespace(n))));
        }
        Err(VmAbort::Diagnostic(self.diag_at(
            PtcDiagCode::E007UndefinedBinding,
            span,
            format!("undefined binding '{}'", self.interned_str(name_id)),
            "Declare the variable before reading it.",
        )))
    }

    fn bind_pat_value(
        &mut self,
        pat: &crate::ptc::ir::PatIr,
        val: TaggedVal,
        is_const: bool,
        span: Span,
    ) -> Result<(), VmAbort> {
        let mut work = vec![(pat, val, 0usize)];
        while let Some((node, cur_val, d)) = work.pop() {
            if d > MAX_AST_DEPTH {
                return Err(VmAbort::Budget("heap_bytes"));
            }
            match node {
                crate::ptc::ir::PatIr::Ident(name_id) => {
                    self.define_var(*name_id, cur_val, is_const)?;
                }
                crate::ptc::ir::PatIr::Array(pats) => {
                    let VmVal::Array(items) = &cur_val.val else {
                        return Err(VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E007UndefinedBinding,
                            span,
                            "cannot array-destructure non-array value",
                            "Ensure the expression evaluates to an array.",
                        )));
                    };
                    for (i, p) in pats.iter().enumerate() {
                        let elem = items.get(i).cloned().unwrap_or_else(|| {
                            TaggedVal::tagged(VmVal::Undefined, cur_val.origin, cur_val.trust)
                        });
                        work.push((p, elem, d + 1));
                    }
                }
                crate::ptc::ir::PatIr::Object(entries) => {
                    let VmVal::Object(map) = &cur_val.val else {
                        return Err(VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E007UndefinedBinding,
                            span,
                            "cannot object-destructure non-object value",
                            "Ensure the expression evaluates to an object.",
                        )));
                    };
                    for (key_id, p) in entries {
                        let key = self.interned_str(*key_id);
                        let elem = map.get(key).cloned().unwrap_or_else(|| {
                            TaggedVal::tagged(VmVal::Undefined, cur_val.origin, cur_val.trust)
                        });
                        work.push((p, elem, d + 1));
                    }
                }
            }
        }
        Ok(())
    }

    fn eval_plan_json(&self, root_id: u32, span: Span) -> Result<TaggedVal, VmAbort> {
        let mut cache: BTreeMap<u32, TaggedVal> = BTreeMap::new();
        let mut stack = vec![(root_id, false, 0usize)];
        while let Some((id, ready, depth)) = stack.pop() {
            if depth > MAX_AST_DEPTH {
                return Err(VmAbort::Budget("heap_bytes"));
            }
            let Some(node) = self.program.plan_nodes.get(id as usize) else {
                return Err(VmAbort::Diagnostic(self.diag_at(
                    PtcDiagCode::E007UndefinedBinding,
                    span,
                    "invalid lowered CodemodePlan node id",
                    "Rebuild the CodemodePlan.",
                )));
            };
            match node {
                PlanJsonNode::Literal(c) => {
                    cache.insert(id, const_to_val(c));
                }
                PlanJsonNode::PrevRef => {
                    let v = self
                        .plan_slots
                        .get(&0)
                        .cloned()
                        .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                    cache.insert(id, v);
                }
                PlanJsonNode::StepRef(slot) => {
                    let v = self.plan_slots.get(slot).cloned().ok_or_else(|| {
                        VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E007UndefinedBinding,
                            span,
                            "referenced CodemodePlan step binding is undefined",
                            "Reference only previously executed steps.",
                        ))
                    })?;
                    cache.insert(id, v);
                }
                PlanJsonNode::Array(children) => {
                    if !ready {
                        stack.push((id, true, depth));
                        for &c in children.iter().rev() {
                            stack.push((c, false, depth + 1));
                        }
                    } else {
                        let mut out = Vec::with_capacity(children.len());
                        let mut orig = PtcOrigin::Clean;
                        let mut trust = TrustRank::OperatorSigned;
                        for &c in children {
                            let v = cache
                                .get(&c)
                                .cloned()
                                .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                            orig = orig.join(v.origin);
                            trust = TaggedVal::join_trust(trust, v.trust);
                            out.push(v);
                        }
                        cache.insert(id, TaggedVal::tagged(VmVal::Array(out), orig, trust));
                    }
                }
                PlanJsonNode::Object(entries) => {
                    if !ready {
                        stack.push((id, true, depth));
                        for &(_, val_id) in entries.iter().rev() {
                            stack.push((val_id, false, depth + 1));
                        }
                    } else {
                        let mut out = BTreeMap::new();
                        let mut orig = PtcOrigin::Clean;
                        let mut trust = TrustRank::OperatorSigned;
                        for &(key_id, val_id) in entries {
                            let k = self.interned_str(key_id).to_owned();
                            let v = cache
                                .get(&val_id)
                                .cloned()
                                .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                            orig = orig.join(v.origin);
                            trust = TaggedVal::join_trust(trust, v.trust);
                            out.insert(k, v);
                        }
                        cache.insert(id, TaggedVal::tagged(VmVal::Object(out), orig, trust));
                    }
                }
            }
        }
        cache.remove(&root_id).ok_or(VmAbort::Budget("heap_bytes"))
    }

    fn call_closure(
        &mut self,
        fn_id: u32,
        args: Vec<TaggedVal>,
        span: Span,
    ) -> Result<TaggedVal, VmAbort> {
        if self.frames.len() >= MAX_CALL_DEPTH {
            return Err(VmAbort::Budget("call_depth"));
        }
        let Some(compiled_fn) = self.program.functions.get(fn_id as usize) else {
            return Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E001UnsupportedSyntax,
                span,
                "invalid closure reference",
                "Check arrow function definition.",
            )));
        };
        let target_frame_len = self.frames.len();
        self.frames.push(CallFrame {
            return_ip: self.ip,
            base_scope_len: self.scopes.len(),
            base_taint_len: self.pc_taint.len(),
            base_loop_len: self.loops.len(),
            base_iter_len: self.iters.len(),
            base_stack_len: self.stack.len(),
        });
        self.push_scope();
        let params = compiled_fn.params.clone();
        for (i, p) in params.iter().enumerate() {
            let arg = args
                .get(i)
                .cloned()
                .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
            self.bind_pat_value(p, arg, true, span)?;
        }
        self.ip = compiled_fn.entry_ip as usize;
        self.run_loop(target_frame_len)
    }

    fn dispatch_calls(
        &mut self,
        raw_calls: Vec<(String, TaggedVal)>,
        span: Span,
        is_array: bool,
    ) -> Result<Vec<TaggedVal>, VmAbort> {
        if raw_calls.is_empty() {
            return Ok(Vec::new());
        }
        if raw_calls.len() > self.limits.max_parallel_fanout as usize {
            return Err(VmAbort::PolicyBlocked(self.diag_at(
                PtcDiagCode::E005MixedPromiseAll,
                span,
                format!(
                    "batch fanout {} exceeds max_parallel_fanout {}",
                    raw_calls.len(),
                    self.limits.max_parallel_fanout
                ),
                "Split the batch into waves of at most max_parallel_fanout calls.",
            )));
        }
        let next_calls = self
            .host_calls_used
            .saturating_add(u32::try_from(raw_calls.len()).unwrap_or(u32::MAX));
        if next_calls > self.limits.max_host_calls {
            return Err(VmAbort::Budget("host_calls"));
        }

        let (pc_orig, pc_trust) = self.current_taint();
        let mut items = Vec::with_capacity(raw_calls.len());
        let mut tool_names_for_summary = Vec::with_capacity(raw_calls.len());
        for (raw_name, args_val) in raw_calls {
            // Defense-in-depth runtime capability check against static allowlist.
            if !self
                .program
                .declared_capabilities
                .iter()
                .any(|c| c == &raw_name)
            {
                return Err(VmAbort::PolicyBlocked(self.diag_at(
                    PtcDiagCode::E006UndeclaredCapability,
                    span,
                    format!("undeclared runtime tool call '{raw_name}'"),
                    "Ensure every tool call uses a static literal name.",
                )));
            }
            let (json_val, arg_orig, arg_trust) =
                tagged_to_json_value(&args_val, 4_096).map_err(VmAbort::Budget)?;
            let args_json = serde_json::to_vec(&json_val).map_err(|e| {
                VmAbort::Diagnostic(self.diag_at(
                    PtcDiagCode::E001UnsupportedSyntax,
                    span,
                    format!("cannot serialize tool arguments: {e}"),
                    "Pass JSON-compatible arguments to tools.call.",
                ))
            })?;
            if args_json.len() > PTC_BATCH_INLINE_CAP_BYTES
                || (args_json.len() as u64) > self.limits.max_heap_bytes
            {
                return Err(VmAbort::Budget("heap_bytes"));
            }
            self.fuel
                .charge_bytes(args_json.len() as u64)
                .map_err(VmAbort::Budget)?;
            let (server_id, tool_name) = split_tool_name(&raw_name);
            tool_names_for_summary.push(raw_name);
            items.push(PtcWorkerCallItem {
                tool_name,
                server_id,
                args_json,
                origin: arg_orig.join(pc_orig),
                min_trust_rank: TaggedVal::join_trust(arg_trust, pc_trust),
            });
        }

        self.check_cancel_and_timers()?;
        self.batch_id = self.batch_id.saturating_add(1);
        let req = PtcWorkerBatchReq {
            exec_id: self.exec_id,
            batch_id: self.batch_id,
            calls: items,
        };

        // Pause VM CPU timer while awaiting host tool I/O.
        self.cpu_elapsed = self
            .cpu_elapsed
            .saturating_add(self.cpu_slice_start.elapsed());
        let rep = self.host.dispatch_batch(req.clone());
        self.cpu_slice_start = Instant::now();
        self.check_cancel_and_timers()?;

        let rep = match rep {
            Ok(r) => r,
            Err(PtcHostError::SuspendRequested) => {
                let pending_call_hash = compute_pending_call_hash(&req).map_err(|msg| {
                    VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E009PolicyBlocked,
                        span,
                        msg,
                        "Failed to hash suspended batch request.",
                    ))
                })?;
                let pending = if is_array {
                    PendingContinuation::PushArray {
                        span,
                        tool_names: tool_names_for_summary,
                    }
                } else {
                    PendingContinuation::PushSingle {
                        span,
                        tool_names: tool_names_for_summary,
                    }
                };
                return Err(VmAbort::Suspended {
                    pending,
                    pending_call_hash,
                });
            }
            Err(PtcHostError::Cancelled(reason)) => return Err(VmAbort::Cancelled(reason)),
            Err(PtcHostError::Transport(msg)) | Err(PtcHostError::Protocol(msg)) => {
                return Err(VmAbort::Diagnostic(self.diag_at(
                    PtcDiagCode::E009PolicyBlocked,
                    span,
                    msg,
                    "Verify srxd supervisor connection and retry.",
                )));
            }
        };

        self.apply_batch_reply(rep, tool_names_for_summary, span)
    }

    fn apply_batch_reply(
        &mut self,
        rep: PtcWorkerBatchRep,
        tool_names_for_summary: Vec<String>,
        span: Span,
    ) -> Result<Vec<TaggedVal>, VmAbort> {
        self.redacted_hits = self.redacted_hits.saturating_add(rep.redacted_hits);
        if let Some(mut diag) = rep.policy_abort {
            if diag.completed_calls.is_empty() {
                diag.completed_calls = self.completed_calls.clone();
            }
            return Err(VmAbort::PolicyBlocked(diag));
        }

        if rep.replies.len() != tool_names_for_summary.len() {
            return Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E009PolicyBlocked,
                span,
                "host batch reply count mismatch",
                "Report protocol reply mismatch.",
            )));
        }

        let mut results = Vec::with_capacity(rep.replies.len());
        let mut first_retryable_err: Option<String> = None;
        let mut first_fatal_err: Option<String> = None;

        for (reply, raw_name) in rep.replies.into_iter().zip(tool_names_for_summary) {
            let call_index = self.host_calls_used;
            self.host_calls_used = self.host_calls_used.saturating_add(1);
            match reply {
                PtcWorkerCallReply::Inline {
                    json_utf8,
                    slot_id,
                    trust_rank,
                } => {
                    self.global_min_trust =
                        TaggedVal::join_trust(self.global_min_trust, trust_rank);
                    let byte_len = json_utf8.len() as u64;
                    let parsed = parse_json_metered(
                        &json_utf8,
                        PtcOrigin::Single(slot_id),
                        trust_rank,
                        &mut self.heap,
                        &mut self.fuel,
                    )
                    .map_err(|e| match e {
                        JsonParseErr::Budget(k) => VmAbort::Budget(k),
                        JsonParseErr::Syntax(m) => VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E001UnsupportedSyntax,
                            span,
                            format!("invalid tool JSON reply: {m}"),
                            "Ensure tool returned valid JSON.",
                        )),
                    })?;
                    self.completed_calls.push(PtcCallSummary {
                        index: call_index,
                        tool_name: raw_name,
                        ok: true,
                        byte_len,
                        trust_rank,
                    });
                    results.push(parsed);
                }
                PtcWorkerCallReply::Spilled { handle, trust_rank } => {
                    self.global_min_trust =
                        TaggedVal::join_trust(self.global_min_trust, trust_rank);
                    let mut map = BTreeMap::new();
                    map.insert(
                        "__ptc_cas_handle".to_owned(),
                        TaggedVal::tagged(
                            VmVal::Bool(true),
                            PtcOrigin::Single(handle.slot_id),
                            trust_rank,
                        ),
                    );
                    map.insert(
                        "slot_id".to_owned(),
                        TaggedVal::tagged(
                            VmVal::Number(handle.slot_id as f64),
                            PtcOrigin::Single(handle.slot_id),
                            trust_rank,
                        ),
                    );
                    map.insert(
                        "byte_len".to_owned(),
                        TaggedVal::tagged(
                            VmVal::Number(handle.byte_len as f64),
                            PtcOrigin::Single(handle.slot_id),
                            trust_rank,
                        ),
                    );
                    self.charge_alloc(128)?;
                    self.completed_calls.push(PtcCallSummary {
                        index: call_index,
                        tool_name: raw_name,
                        ok: true,
                        byte_len: handle.byte_len,
                        trust_rank,
                    });
                    results.push(TaggedVal::tagged(
                        VmVal::Object(map),
                        PtcOrigin::Single(handle.slot_id),
                        trust_rank,
                    ));
                }
                PtcWorkerCallReply::ToolError { message, retryable } => {
                    self.completed_calls.push(PtcCallSummary {
                        index: call_index,
                        tool_name: raw_name,
                        ok: false,
                        byte_len: message.len() as u64,
                        trust_rank: TrustRank::ToolOutput,
                    });
                    if retryable {
                        if first_retryable_err.is_none() {
                            first_retryable_err = Some(message);
                        }
                    } else if first_fatal_err.is_none() {
                        first_fatal_err = Some(message);
                    }
                    results.push(TaggedVal::clean(VmVal::Null));
                }
            }
        }

        if let Some(msg) = first_fatal_err {
            return Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E009PolicyBlocked,
                span,
                msg,
                "Non-retryable tool error cannot be caught in try/catch.",
            )));
        }
        if let Some(msg) = first_retryable_err {
            return Err(VmAbort::RetryableToolErr(msg));
        }

        Ok(results)
    }

    fn exec_method(
        &mut self,
        receiver: TaggedVal,
        method: &str,
        args: Vec<TaggedVal>,
        optional: bool,
        span: Span,
    ) -> Result<TaggedVal, VmAbort> {
        if optional && receiver.is_nullish() {
            return Ok(self.apply_pc_taint(TaggedVal::tagged(
                VmVal::Undefined,
                receiver.origin,
                receiver.trust,
            )));
        }
        let orig = receiver.origin;
        let trust = receiver.trust;

        match &receiver.val {
            VmVal::Namespace(BuiltinNs::Object) => self.exec_object_ns(method, args, span),
            VmVal::Namespace(BuiltinNs::Json) => self.exec_json_ns(method, args, span),
            VmVal::Namespace(BuiltinNs::Math) => self.exec_math_ns(method, args, span),
            VmVal::Namespace(BuiltinNs::Console) => {
                if method == "log" {
                    let hits = append_log_scrubbed(&mut self.log_buf, &args);
                    self.redacted_hits = self.redacted_hits.saturating_add(hits);
                    Ok(TaggedVal::clean(VmVal::Undefined))
                } else {
                    Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        format!("console.{method} is not allowed"),
                        "Use log(...) or console.log(...).",
                    )))
                }
            }
            VmVal::Array(items) => {
                self.exec_array_method(items.clone(), orig, trust, method, args, span)
            }
            VmVal::Str(s) => self.exec_string_method(s.clone(), orig, trust, method, args, span),
            _ => Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E001UnsupportedSyntax,
                span,
                format!("unsupported method '.{method}' on {}", receiver.js_typeof()),
                "Call only documented Array, String, Object, JSON, or Math helpers.",
            ))),
        }
    }

    fn exec_object_ns(
        &mut self,
        method: &str,
        args: Vec<TaggedVal>,
        span: Span,
    ) -> Result<TaggedVal, VmAbort> {
        let Some(target) = args.first() else {
            return Ok(TaggedVal::clean(VmVal::Array(Vec::new())));
        };
        let orig = target.origin;
        let trust = target.trust;
        match method {
            "keys" => {
                let VmVal::Object(map) = &target.val else {
                    return Ok(TaggedVal::tagged(VmVal::Array(Vec::new()), orig, trust));
                };
                let mut out = Vec::with_capacity(map.len());
                for k in map.keys() {
                    self.charge_alloc(24u64.saturating_add(k.len() as u64))?;
                    out.push(TaggedVal::tagged(VmVal::Str(k.clone()), orig, trust));
                }
                Ok(TaggedVal::tagged(VmVal::Array(out), orig, trust))
            }
            "values" => {
                let VmVal::Object(map) = &target.val else {
                    return Ok(TaggedVal::tagged(VmVal::Array(Vec::new()), orig, trust));
                };
                let out: Vec<TaggedVal> = map
                    .values()
                    .map(|v| {
                        let mut c = v.clone();
                        c.origin = c.origin.join(orig);
                        c.trust = TaggedVal::join_trust(c.trust, trust);
                        c
                    })
                    .collect();
                self.charge_alloc((out.len() as u64).saturating_mul(16))?;
                Ok(TaggedVal::tagged(VmVal::Array(out), orig, trust))
            }
            "entries" => {
                let VmVal::Object(map) = &target.val else {
                    return Ok(TaggedVal::tagged(VmVal::Array(Vec::new()), orig, trust));
                };
                let mut out = Vec::with_capacity(map.len());
                for (k, v) in map {
                    self.charge_alloc(48u64.saturating_add(k.len() as u64))?;
                    let eo = orig.join(v.origin);
                    let et = TaggedVal::join_trust(trust, v.trust);
                    out.push(TaggedVal::tagged(
                        VmVal::Array(vec![
                            TaggedVal::tagged(VmVal::Str(k.clone()), orig, trust),
                            v.clone(),
                        ]),
                        eo,
                        et,
                    ));
                }
                Ok(TaggedVal::tagged(VmVal::Array(out), orig, trust))
            }
            "fromEntries" => {
                let VmVal::Array(pairs) = &target.val else {
                    return Ok(TaggedVal::tagged(
                        VmVal::Object(BTreeMap::new()),
                        orig,
                        trust,
                    ));
                };
                let mut map = BTreeMap::new();
                let mut o = orig;
                let mut t = trust;
                for p in pairs {
                    o = o.join(p.origin);
                    t = TaggedVal::join_trust(t, p.trust);
                    if let VmVal::Array(kv) = &p.val
                        && let Some(k) = kv.first()
                    {
                        let key = k.to_js_string();
                        let val = kv
                            .get(1)
                            .cloned()
                            .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                        o = o.join(val.origin);
                        t = TaggedVal::join_trust(t, val.trust);
                        self.charge_alloc(24u64.saturating_add(key.len() as u64))?;
                        map.insert(key, val);
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Object(map), o, t))
            }
            "hasOwn" => {
                let key = args
                    .get(1)
                    .map_or_else(String::new, TaggedVal::to_js_string);
                let has = matches!(&target.val, VmVal::Object(map) if map.contains_key(&key));
                Ok(TaggedVal::tagged(VmVal::Bool(has), orig, trust))
            }
            _ => Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E001UnsupportedSyntax,
                span,
                format!("unsupported Object.{method}"),
                "Use Object.keys, values, entries, fromEntries, or hasOwn.",
            ))),
        }
    }

    fn exec_json_ns(
        &mut self,
        method: &str,
        args: Vec<TaggedVal>,
        span: Span,
    ) -> Result<TaggedVal, VmAbort> {
        let Some(first) = args.first() else {
            return Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E001UnsupportedSyntax,
                span,
                format!("JSON.{method} requires an argument"),
                "Pass a value to JSON.parse or JSON.stringify.",
            )));
        };
        match method {
            "parse" => {
                let raw = first.to_js_string();
                parse_json_metered(
                    raw.as_bytes(),
                    first.origin,
                    first.trust,
                    &mut self.heap,
                    &mut self.fuel,
                )
                .map_err(|e| match e {
                    JsonParseErr::Budget(k) => VmAbort::Budget(k),
                    JsonParseErr::Syntax(m) => VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        format!("JSON.parse failed: {m}"),
                        "Pass valid JSON text to JSON.parse.",
                    )),
                })
            }
            "stringify" => {
                let (json_val, orig, trust) =
                    tagged_to_json_value(first, 8_192).map_err(VmAbort::Budget)?;
                let encoded = serde_json::to_string(&json_val).map_err(|e| {
                    VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        format!("JSON.stringify failed: {e}"),
                        "Ensure value is JSON-serializable.",
                    ))
                })?;
                self.charge_alloc(24u64.saturating_add(encoded.len() as u64))?;
                Ok(TaggedVal::tagged(VmVal::Str(encoded), orig, trust))
            }
            _ => Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E001UnsupportedSyntax,
                span,
                format!("unsupported JSON.{method}"),
                "Use JSON.parse or JSON.stringify.",
            ))),
        }
    }

    fn exec_math_ns(
        &self,
        method: &str,
        args: Vec<TaggedVal>,
        span: Span,
    ) -> Result<TaggedVal, VmAbort> {
        let mut orig = PtcOrigin::Clean;
        let mut trust = TrustRank::OperatorSigned;
        for a in &args {
            orig = orig.join(a.origin);
            trust = TaggedVal::join_trust(trust, a.trust);
        }
        let n0 = args.first().map_or(f64::NAN, TaggedVal::as_f64);
        let out = match method {
            "min" => args
                .iter()
                .fold(f64::INFINITY, |acc, a| acc.min(a.as_f64())),
            "max" => args
                .iter()
                .fold(f64::NEG_INFINITY, |acc, a| acc.max(a.as_f64())),
            "floor" => n0.floor(),
            "ceil" => n0.ceil(),
            "round" => n0.round(),
            "abs" => n0.abs(),
            "trunc" => n0.trunc(),
            _ => {
                return Err(VmAbort::Diagnostic(self.diag_at(
                    PtcDiagCode::E001UnsupportedSyntax,
                    span,
                    format!("Math.{method} is forbidden or unsupported"),
                    "Use Math.min, max, floor, ceil, round, abs, or trunc.",
                )));
            }
        };
        Ok(TaggedVal::tagged(VmVal::Number(out), orig, trust))
    }

    fn exec_string_method(
        &mut self,
        s: String,
        orig: PtcOrigin,
        trust: TrustRank,
        method: &str,
        args: Vec<TaggedVal>,
        span: Span,
    ) -> Result<TaggedVal, VmAbort> {
        let mut ro = orig;
        let mut rt = trust;
        for a in &args {
            ro = ro.join(a.origin);
            rt = TaggedVal::join_trust(rt, a.trust);
        }
        match method {
            "includes" => {
                let needle = match args.first() {
                    Some(v) => self.val_to_js_string(v)?,
                    None => String::new(),
                };
                self.fuel
                    .charge_bytes(s.len() as u64)
                    .map_err(VmAbort::Budget)?;
                Ok(TaggedVal::tagged(VmVal::Bool(s.contains(&needle)), ro, rt))
            }
            "startsWith" => {
                let needle = match args.first() {
                    Some(v) => self.val_to_js_string(v)?,
                    None => String::new(),
                };
                self.fuel
                    .charge_bytes(needle.len() as u64)
                    .map_err(VmAbort::Budget)?;
                Ok(TaggedVal::tagged(
                    VmVal::Bool(s.starts_with(&needle)),
                    ro,
                    rt,
                ))
            }
            "endsWith" => {
                let needle = match args.first() {
                    Some(v) => self.val_to_js_string(v)?,
                    None => String::new(),
                };
                self.fuel
                    .charge_bytes(needle.len() as u64)
                    .map_err(VmAbort::Budget)?;
                Ok(TaggedVal::tagged(VmVal::Bool(s.ends_with(&needle)), ro, rt))
            }
            "indexOf" => {
                let needle = match args.first() {
                    Some(v) => self.val_to_js_string(v)?,
                    None => String::new(),
                };
                let from = args
                    .get(1)
                    .map_or(0usize, |v| v.as_f64().max(0.0) as usize);
                self.fuel
                    .charge_bytes(s.len() as u64)
                    .map_err(VmAbort::Budget)?;
                Ok(TaggedVal::tagged(
                    VmVal::Number(utf16_index_of(&s, &needle, from) as f64),
                    ro,
                    rt,
                ))
            }
            "slice" => {
                let start = args.first().map_or(0i64, |v| v.as_f64() as i64);
                let end = args.get(1).and_then(|v| {
                    if matches!(v.val, VmVal::Undefined) {
                        None
                    } else {
                        Some(v.as_f64() as i64)
                    }
                });
                let sliced = utf16_slice(&s, start, end);
                self.charge_alloc(24u64.saturating_add(sliced.len() as u64))?;
                Ok(TaggedVal::tagged(VmVal::Str(sliced), ro, rt))
            }
            "split" => {
                let sep = match args.first() {
                    Some(v) => self.val_to_js_string(v)?,
                    None => String::new(),
                };
                self.fuel
                    .charge_bytes(s.len() as u64)
                    .map_err(VmAbort::Budget)?;
                let mut out = Vec::new();
                if sep.is_empty() {
                    for c in s.chars() {
                        self.charge_alloc(24u64.saturating_add(c.len_utf8() as u64))?;
                        out.push(TaggedVal::tagged(VmVal::Str(c.to_string()), ro, rt));
                    }
                } else {
                    for part in s.split(&sep) {
                        self.charge_alloc(24u64.saturating_add(part.len() as u64))?;
                        out.push(TaggedVal::tagged(VmVal::Str(part.to_owned()), ro, rt));
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Array(out), ro, rt))
            }
            "trim" => {
                let trimmed = s.trim().to_owned();
                self.charge_alloc(24u64.saturating_add(trimmed.len() as u64))?;
                Ok(TaggedVal::tagged(VmVal::Str(trimmed), ro, rt))
            }
            "replaceAllLiteral" | "replaceAll" => {
                let from = match args.first() {
                    Some(v) => self.val_to_js_string(v)?,
                    None => String::new(),
                };
                let to = match args.get(1) {
                    Some(v) => self.val_to_js_string(v)?,
                    None => String::new(),
                };
                if from.is_empty() {
                    return Ok(TaggedVal::tagged(VmVal::Str(s), ro, rt));
                }
                self.fuel
                    .charge_bytes(s.len() as u64)
                    .map_err(VmAbort::Budget)?;
                let matches = s.matches(&from).count() as u64;
                let removed = matches.saturating_mul(from.len() as u64);
                let added = matches
                    .checked_mul(to.len() as u64)
                    .ok_or(VmAbort::Budget("heap_bytes"))?;
                let out_len = (s.len() as u64)
                    .saturating_sub(removed)
                    .checked_add(added)
                    .ok_or(VmAbort::Budget("heap_bytes"))?;
                self.charge_alloc(24u64.saturating_add(out_len))?;
                let replaced = s.replace(&from, &to);
                Ok(TaggedVal::tagged(VmVal::Str(replaced), ro, rt))
            }
            "toLowerCase" => {
                if (s.len() as u64) > self.heap.limit.saturating_sub(self.heap.used) {
                    return Err(VmAbort::Budget("heap_bytes"));
                }
                let out = s.to_lowercase();
                self.charge_alloc(24u64.saturating_add(out.len() as u64))?;
                Ok(TaggedVal::tagged(VmVal::Str(out), ro, rt))
            }
            "toUpperCase" => {
                if (s.len() as u64) > self.heap.limit.saturating_sub(self.heap.used) {
                    return Err(VmAbort::Budget("heap_bytes"));
                }
                let out = s.to_uppercase();
                self.charge_alloc(24u64.saturating_add(out.len() as u64))?;
                Ok(TaggedVal::tagged(VmVal::Str(out), ro, rt))
            }
            _ => Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E001UnsupportedSyntax,
                span,
                format!("unsupported String.{method}"),
                "Use includes, startsWith, endsWith, indexOf, slice, split, trim, replaceAllLiteral, toLowerCase, or toUpperCase.",
            ))),
        }
    }

    fn exec_array_method(
        &mut self,
        mut items: Vec<TaggedVal>,
        orig: PtcOrigin,
        trust: TrustRank,
        method: &str,
        args: Vec<TaggedVal>,
        span: Span,
    ) -> Result<TaggedVal, VmAbort> {
        match method {
            "map" => {
                let Some(TaggedVal {
                    val: VmVal::Closure(fn_id),
                    ..
                }) = args.first()
                else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        "Array.map requires an arrow function",
                        "Pass an arrow function like items.map(x => x + 1).",
                    )));
                };
                let fid = *fn_id;
                let mut out = Vec::with_capacity(items.len());
                let mut ro = orig;
                let mut rt = trust;
                for (i, item) in items.into_iter().enumerate() {
                    let res = self.call_closure(
                        fid,
                        vec![item, TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                    ro = ro.join(res.origin);
                    rt = TaggedVal::join_trust(rt, res.trust);
                    self.charge_alloc(16)?;
                    out.push(res);
                }
                Ok(TaggedVal::tagged(VmVal::Array(out), ro, rt))
            }
            "filter" => {
                let Some(TaggedVal {
                    val: VmVal::Closure(fn_id),
                    ..
                }) = args.first()
                else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        "Array.filter requires an arrow function",
                        "Pass an arrow function predicate.",
                    )));
                };
                let fid = *fn_id;
                let mut out = Vec::new();
                let mut ro = orig;
                let mut rt = trust;
                for (i, item) in items.into_iter().enumerate() {
                    let res = self.call_closure(
                        fid,
                        vec![item.clone(), TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                    ro = ro.join(res.origin);
                    rt = TaggedVal::join_trust(rt, res.trust);
                    if res.is_truthy() {
                        out.push(item);
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Array(out), ro, rt))
            }
            "flatMap" => {
                let Some(TaggedVal {
                    val: VmVal::Closure(fn_id),
                    ..
                }) = args.first()
                else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        "Array.flatMap requires an arrow function",
                        "Pass an arrow function.",
                    )));
                };
                let fid = *fn_id;
                let mut out = Vec::new();
                let mut ro = orig;
                let mut rt = trust;
                for (i, item) in items.into_iter().enumerate() {
                    let res = self.call_closure(
                        fid,
                        vec![item, TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                    ro = ro.join(res.origin);
                    rt = TaggedVal::join_trust(rt, res.trust);
                    match res.val {
                        VmVal::Array(sub) => {
                            self.charge_alloc((sub.len() as u64).saturating_mul(16))?;
                            out.extend(sub);
                        }
                        _ => out.push(res),
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Array(out), ro, rt))
            }
            "reduce" => {
                let Some(TaggedVal {
                    val: VmVal::Closure(fn_id),
                    ..
                }) = args.first()
                else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        "Array.reduce requires an arrow function",
                        "Pass (acc, x) => ... to reduce().",
                    )));
                };
                let fid = *fn_id;
                let mut iter = items.into_iter();
                let mut acc = if let Some(init) = args.get(1) {
                    init.clone()
                } else {
                    iter.next()
                        .unwrap_or_else(|| TaggedVal::tagged(VmVal::Undefined, orig, trust))
                };
                acc.origin = acc.origin.join(orig);
                acc.trust = TaggedVal::join_trust(acc.trust, trust);
                for (i, item) in iter.enumerate() {
                    acc = self.call_closure(
                        fid,
                        vec![acc, item, TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                }
                Ok(acc)
            }
            "find" => {
                let Some(TaggedVal {
                    val: VmVal::Closure(fn_id),
                    ..
                }) = args.first()
                else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        "Array.find requires an arrow function",
                        "Pass a predicate arrow function.",
                    )));
                };
                let fid = *fn_id;
                let mut ro = orig;
                let mut rt = trust;
                for (i, item) in items.into_iter().enumerate() {
                    let res = self.call_closure(
                        fid,
                        vec![item.clone(), TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                    ro = ro.join(res.origin);
                    rt = TaggedVal::join_trust(rt, res.trust);
                    if res.is_truthy() {
                        let mut found = item;
                        found.origin = found.origin.join(ro);
                        found.trust = TaggedVal::join_trust(found.trust, rt);
                        return Ok(found);
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Undefined, ro, rt))
            }
            "some" => {
                let Some(TaggedVal {
                    val: VmVal::Closure(fn_id),
                    ..
                }) = args.first()
                else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        "Array.some requires an arrow function",
                        "Pass a predicate arrow function.",
                    )));
                };
                let fid = *fn_id;
                let mut ro = orig;
                let mut rt = trust;
                for (i, item) in items.into_iter().enumerate() {
                    let res = self.call_closure(
                        fid,
                        vec![item, TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                    ro = ro.join(res.origin);
                    rt = TaggedVal::join_trust(rt, res.trust);
                    if res.is_truthy() {
                        return Ok(TaggedVal::tagged(VmVal::Bool(true), ro, rt));
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Bool(false), ro, rt))
            }
            "every" => {
                let Some(TaggedVal {
                    val: VmVal::Closure(fn_id),
                    ..
                }) = args.first()
                else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E001UnsupportedSyntax,
                        span,
                        "Array.every requires an arrow function",
                        "Pass a predicate arrow function.",
                    )));
                };
                let fid = *fn_id;
                let mut ro = orig;
                let mut rt = trust;
                for (i, item) in items.into_iter().enumerate() {
                    let res = self.call_closure(
                        fid,
                        vec![item, TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                    ro = ro.join(res.origin);
                    rt = TaggedVal::join_trust(rt, res.trust);
                    if !res.is_truthy() {
                        return Ok(TaggedVal::tagged(VmVal::Bool(false), ro, rt));
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Bool(true), ro, rt))
            }
            "slice" => {
                let total = items.len() as i64;
                let resolve = |idx: i64| -> usize {
                    let r = if idx < 0 {
                        (total + idx).max(0)
                    } else {
                        idx.min(total)
                    };
                    usize::try_from(r).unwrap_or(0)
                };
                let start = args.first().map_or(0usize, |v| resolve(v.as_f64() as i64));
                let end = args
                    .get(1)
                    .map_or(items.len(), |v| resolve(v.as_f64() as i64));
                let out = if start < end {
                    items[start..end].to_vec()
                } else {
                    Vec::new()
                };
                self.charge_alloc((out.len() as u64).saturating_mul(16))?;
                Ok(TaggedVal::tagged(VmVal::Array(out), orig, trust))
            }
            "concat" => {
                let mut ro = orig;
                let mut rt = trust;
                for a in args {
                    ro = ro.join(a.origin);
                    rt = TaggedVal::join_trust(rt, a.trust);
                    match a.val {
                        VmVal::Array(sub) => {
                            for it in &sub {
                                self.charge_container_insert(it, 16)?;
                            }
                            items.extend(sub);
                        }
                        _ => {
                            self.charge_container_insert(&a, 16)?;
                            items.push(a);
                        }
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Array(items), ro, rt))
            }
            "join" => {
                let sep = match args.first() {
                    Some(v) => self.val_to_js_string(v)?,
                    None => ",".to_owned(),
                };
                let mut ro = orig;
                let mut rt = trust;
                self.charge_alloc(24)?;
                let mut out = String::new();
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        self.charge_alloc(sep.len() as u64)?;
                        out.push_str(&sep);
                    }
                    ro = ro.join(item.origin);
                    rt = TaggedVal::join_trust(rt, item.trust);
                    if !item.is_nullish() {
                        let piece = self.val_to_js_string(item)?;
                        self.charge_alloc(piece.len() as u64)?;
                        out.push_str(&piece);
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Str(out), ro, rt))
            }
            "includes" => {
                let needle = args
                    .first()
                    .cloned()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let mut ro = orig.join(needle.origin);
                let mut rt = TaggedVal::join_trust(trust, needle.trust);
                let mut found = false;
                for item in &items {
                    self.fuel.charge_op(1).map_err(VmAbort::Budget)?;
                    ro = ro.join(item.origin);
                    rt = TaggedVal::join_trust(rt, item.trust);
                    if item.strict_eq(&needle) {
                        found = true;
                        break;
                    }
                }
                Ok(TaggedVal::tagged(VmVal::Bool(found), ro, rt))
            }
            "sort" => {
                let cmp_fn = args.first().and_then(|v| match v.val {
                    VmVal::Closure(id) => Some(id),
                    _ => None,
                });
                let mut abort_err: Option<VmAbort> = None;
                let sort_res = merge_sort_by(&mut items, &mut |a, b| {
                    if let Some(fid) = cmp_fn {
                        match self.call_closure(fid, vec![a.clone(), b.clone()], span) {
                            Ok(v) => {
                                let n = v.as_f64();
                                if n < 0.0 {
                                    Ok(std::cmp::Ordering::Less)
                                } else if n > 0.0 {
                                    Ok(std::cmp::Ordering::Greater)
                                } else {
                                    Ok(std::cmp::Ordering::Equal)
                                }
                            }
                            Err(e) => {
                                abort_err = Some(e);
                                Err("sort_abort")
                            }
                        }
                    } else {
                        if let Err(e) = self.fuel.charge_op(1) {
                            abort_err = Some(VmAbort::Budget(e));
                            return Err("sort_abort");
                        }
                        let rem = usize::try_from(self.heap.limit.saturating_sub(self.heap.used))
                            .unwrap_or(usize::MAX);
                        let sa = match a.to_js_string_bounded(
                            rem,
                            MAX_AST_DEPTH,
                            Some(&mut self.fuel),
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                abort_err = Some(VmAbort::Budget(e));
                                return Err("sort_abort");
                            }
                        };
                        let sb = match b.to_js_string_bounded(
                            rem,
                            MAX_AST_DEPTH,
                            Some(&mut self.fuel),
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                abort_err = Some(VmAbort::Budget(e));
                                return Err("sort_abort");
                            }
                        };
                        Ok(sa.cmp(&sb))
                    }
                });
                if let Some(e) = abort_err {
                    return Err(e);
                }
                if sort_res.is_err() {
                    return Err(VmAbort::Budget("vm_ops"));
                }
                Ok(TaggedVal::tagged(VmVal::Array(items), orig, trust))
            }
            _ => Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E001UnsupportedSyntax,
                span,
                format!("unsupported Array.{method}"),
                "Use map, filter, reduce, flatMap, find, some, every, slice, concat, join, includes, sort, or push.",
            ))),
        }
    }

    fn run_loop(&mut self, stop_frame_len: usize) -> Result<TaggedVal, VmAbort> {
        let mut op_counter = 0u64;
        while self.ip < self.program.code.len() {
            op_counter = op_counter.saturating_add(1);
            if op_counter.is_multiple_of(CANCEL_POLL_INTERVAL) {
                self.check_cancel_and_timers()?;
            }
            self.fuel.charge_op(1).map_err(VmAbort::Budget)?;
            let ip = self.ip;
            self.ip += 1;
            let span = self.span_at(ip);
            let op = self.program.code[ip].clone();

            let step_res: Result<Option<TaggedVal>, VmAbort> = self.step_op(op, span);
            match step_res {
                Ok(None) => {}
                Ok(Some(ret_val)) => {
                    if self.frames.len() == stop_frame_len {
                        return Ok(ret_val);
                    }
                    if let Some(frame) = self.frames.pop() {
                        while self.scopes.len() > frame.base_scope_len {
                            self.pop_scope();
                        }
                        self.pc_taint.truncate(frame.base_taint_len);
                        self.loops.truncate(frame.base_loop_len);
                        self.iters.truncate(frame.base_iter_len);
                        self.stack.truncate(frame.base_stack_len);
                        self.ip = frame.return_ip;
                        return Ok(ret_val);
                    }
                    return Ok(ret_val);
                }
                Err(VmAbort::RetryableToolErr(msg)) => {
                    self.handle_retryable_err(msg, span)?;
                }
                Err(other) => return Err(other),
            }
        }
        Ok(self.apply_pc_taint(TaggedVal::clean(VmVal::Undefined)))
    }

    fn handle_retryable_err(&mut self, msg: String, span: Span) -> Result<(), VmAbort> {
        if self.try_catches_used >= MAX_TRY_CATCHES {
            return Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E009PolicyBlocked,
                span,
                format!("retryable tool error exceeded catch limit ({MAX_TRY_CATCHES}): {msg}"),
                "Stop retrying or handle errors without looping try/catch.",
            )));
        }
        if let Some(tf) = self.tries.pop() {
            self.try_catches_used = self.try_catches_used.saturating_add(1);
            while self.frames.len() > tf.frame_len {
                let _ = self.frames.pop();
            }
            while self.scopes.len() > tf.scope_len {
                self.pop_scope();
            }
            self.pc_taint.truncate(tf.taint_len);
            self.loops.truncate(tf.loop_len);
            self.iters.truncate(tf.iter_len);
            self.stack.truncate(tf.stack_len);
            if let Some(name_id) = tf.catch_name_id {
                let mut err_obj = BTreeMap::new();
                err_obj.insert("message".to_owned(), TaggedVal::clean(VmVal::Str(msg)));
                let _ = self.define_var(name_id, TaggedVal::clean(VmVal::Object(err_obj)), true);
            }
            self.ip = tf.catch_target;
            Ok(())
        } else {
            Err(VmAbort::Diagnostic(self.diag_at(
                PtcDiagCode::E009PolicyBlocked,
                span,
                msg,
                "Wrap transient tool calls in try/catch if recovery is desired.",
            )))
        }
    }

    fn snapshot_checkpoint(
        &self,
        script_sha256: [u8; 32],
        pending_call_hash: [u8; 32],
        pending: PendingContinuation,
    ) -> Result<Vec<u8>, String> {
        let ckpt = PtcVmCheckpoint {
            schema_version: PTC_VM_CHECKPOINT_SCHEMA_VERSION,
            script_sha256,
            pending_call_hash,
            ip: self.ip,
            stack: self.stack.clone(),
            scopes: self.scopes.clone(),
            plan_slots: self.plan_slots.clone(),
            frames: self.frames.clone(),
            loops: self.loops.clone(),
            iters: self.iters.clone(),
            tries: self.tries.clone(),
            pc_taint: self.pc_taint.clone(),
            control_latch: self.control_latch,
            heap: self.heap.clone(),
            fuel: self.fuel.clone(),
            active_bindings: self.active_bindings,
            host_calls_used: self.host_calls_used,
            batch_id: self.batch_id,
            try_catches_used: self.try_catches_used,
            global_min_trust: self.global_min_trust,
            completed_calls: self.completed_calls.clone(),
            log_buf: self.log_buf.clone(),
            redacted_hits: self.redacted_hits,
            virtual_now_ns: self.virtual_now_ns,
            rng_state: self.rng_state,
            pending,
        };
        encode_checkpoint(&ckpt)
    }

    fn restore_from_checkpoint(&mut self, ckpt: PtcVmCheckpoint) -> PendingContinuation {
        self.ip = ckpt.ip;
        self.stack = ckpt.stack;
        self.scopes = ckpt.scopes;
        self.plan_slots = ckpt.plan_slots;
        self.frames = ckpt.frames;
        self.loops = ckpt.loops;
        self.iters = ckpt.iters;
        self.tries = ckpt.tries;
        self.pc_taint = ckpt.pc_taint;
        self.control_latch = ckpt.control_latch;
        self.heap = ckpt.heap;
        self.heap.limit = self.limits.max_heap_bytes;
        self.fuel = ckpt.fuel;
        self.fuel.limit = self.limits.max_vm_ops;
        self.active_bindings = ckpt.active_bindings;
        self.host_calls_used = ckpt.host_calls_used;
        self.batch_id = ckpt.batch_id;
        self.try_catches_used = ckpt.try_catches_used;
        self.global_min_trust = ckpt.global_min_trust;
        self.completed_calls = ckpt.completed_calls;
        self.log_buf = ckpt.log_buf;
        self.redacted_hits = ckpt.redacted_hits;
        self.virtual_now_ns = ckpt.virtual_now_ns;
        self.rng_state = ckpt.rng_state;
        ckpt.pending
    }

    fn step_op(&mut self, op: Op, span: Span) -> Result<Option<TaggedVal>, VmAbort> {
        match op {
            Op::LoadConst(id) => {
                let c = self
                    .program
                    .const_pool
                    .get(id as usize)
                    .unwrap_or(&ConstVal::Undefined);
                self.stack.push(self.apply_pc_taint(const_to_val(c)));
            }
            Op::LoadNull => self
                .stack
                .push(self.apply_pc_taint(TaggedVal::clean(VmVal::Null))),
            Op::LoadUndefined => self
                .stack
                .push(self.apply_pc_taint(TaggedVal::clean(VmVal::Undefined))),
            Op::Pop => {
                let _ = self.stack.pop();
            }
            Op::Dup => {
                if let Some(top) = self.stack.last().cloned() {
                    self.stack.push(top);
                }
            }
            Op::LoadVar(name_id) => {
                let v = self.load_var(name_id, span)?;
                self.stack.push(v);
            }
            Op::StoreVar(name_id) => {
                let v = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                self.store_var(name_id, v, span)?;
            }
            Op::DeclVar { name_id, is_const } => {
                let v = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                self.define_var(name_id, v, is_const)?;
            }
            Op::BindPat { pat_id, is_const } => {
                let v = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                if let Some(pat) = self.program.patterns.get(pat_id as usize).cloned() {
                    self.bind_pat_value(&pat, v, is_const, span)?;
                }
            }
            Op::PushScope => self.push_scope(),
            Op::PopScope => self.pop_scope(),
            Op::Unary(uop) => {
                let a = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let out = match uop {
                    crate::ptc::ast::UnaryOp::Neg => VmVal::Number(-a.as_f64()),
                    crate::ptc::ast::UnaryOp::Pos => VmVal::Number(a.as_f64()),
                    crate::ptc::ast::UnaryOp::Not => VmVal::Bool(!a.is_truthy()),
                    crate::ptc::ast::UnaryOp::Typeof => VmVal::Str(a.js_typeof().to_owned()),
                };
                self.stack
                    .push(self.apply_pc_taint(TaggedVal::tagged(out, a.origin, a.trust)));
            }
            Op::Binary(bop) => {
                let b = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let a = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let orig = a.origin.join(b.origin);
                let trust = TaggedVal::join_trust(a.trust, b.trust);
                let out = match bop {
                    crate::ptc::ast::BinaryOp::Add => {
                        if matches!(a.val, VmVal::Str(_)) || matches!(b.val, VmVal::Str(_)) {
                            let sa = self.val_to_js_string(&a)?;
                            let sb = self.val_to_js_string(&b)?;
                            self.charge_alloc(
                                24u64
                                    .saturating_add(sa.len() as u64)
                                    .saturating_add(sb.len() as u64),
                            )?;
                            VmVal::Str(format!("{sa}{sb}"))
                        } else {
                            VmVal::Number(a.as_f64() + b.as_f64())
                        }
                    }
                    crate::ptc::ast::BinaryOp::Sub => VmVal::Number(a.as_f64() - b.as_f64()),
                    crate::ptc::ast::BinaryOp::Mul => VmVal::Number(a.as_f64() * b.as_f64()),
                    crate::ptc::ast::BinaryOp::Div => VmVal::Number(a.as_f64() / b.as_f64()),
                    crate::ptc::ast::BinaryOp::Rem => VmVal::Number(a.as_f64() % b.as_f64()),
                    crate::ptc::ast::BinaryOp::Lt => match (&a.val, &b.val) {
                        (VmVal::Str(sa), VmVal::Str(sb)) => VmVal::Bool(sa < sb),
                        _ => VmVal::Bool(a.as_f64() < b.as_f64()),
                    },
                    crate::ptc::ast::BinaryOp::Le => match (&a.val, &b.val) {
                        (VmVal::Str(sa), VmVal::Str(sb)) => VmVal::Bool(sa <= sb),
                        _ => VmVal::Bool(a.as_f64() <= b.as_f64()),
                    },
                    crate::ptc::ast::BinaryOp::Gt => match (&a.val, &b.val) {
                        (VmVal::Str(sa), VmVal::Str(sb)) => VmVal::Bool(sa > sb),
                        _ => VmVal::Bool(a.as_f64() > b.as_f64()),
                    },
                    crate::ptc::ast::BinaryOp::Ge => match (&a.val, &b.val) {
                        (VmVal::Str(sa), VmVal::Str(sb)) => VmVal::Bool(sa >= sb),
                        _ => VmVal::Bool(a.as_f64() >= b.as_f64()),
                    },
                    crate::ptc::ast::BinaryOp::StrictEq => VmVal::Bool(a.strict_eq(&b)),
                    crate::ptc::ast::BinaryOp::StrictNe => VmVal::Bool(!a.strict_eq(&b)),
                    crate::ptc::ast::BinaryOp::And
                    | crate::ptc::ast::BinaryOp::Or
                    | crate::ptc::ast::BinaryOp::Nullish => b.val,
                };
                self.stack
                    .push(self.apply_pc_taint(TaggedVal::tagged(out, orig, trust)));
            }
            Op::ArrayNew => {
                self.charge_alloc(32)?;
                self.stack
                    .push(self.apply_pc_taint(TaggedVal::clean(VmVal::Array(Vec::new()))));
            }
            Op::ArrayPush => {
                let elem = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                self.charge_container_insert(&elem, 16)?;
                if let Some(arr) = self.stack.last_mut() {
                    arr.origin = arr.origin.join(elem.origin);
                    arr.trust = TaggedVal::join_trust(arr.trust, elem.trust);
                    if let VmVal::Array(items) = &mut arr.val {
                        items.push(elem);
                    }
                }
            }
            Op::ArraySpread => {
                let src = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Array(Vec::new())));
                if let VmVal::Array(items) = src.val {
                    for it in &items {
                        self.charge_container_insert(it, 16)?;
                    }
                    if let Some(arr) = self.stack.last_mut() {
                        arr.origin = arr.origin.join(src.origin);
                        arr.trust = TaggedVal::join_trust(arr.trust, src.trust);
                        if let VmVal::Array(dst) = &mut arr.val {
                            dst.extend(items);
                        }
                    }
                }
            }
            Op::ObjNew => {
                self.charge_alloc(48)?;
                self.stack
                    .push(self.apply_pc_taint(TaggedVal::clean(VmVal::Object(BTreeMap::new()))));
            }
            Op::ObjSet(key_id) => {
                let val = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let key = self.interned_str(key_id).to_owned();
                self.charge_container_insert(&val, 24u64.saturating_add(key.len() as u64))?;
                if let Some(obj) = self.stack.last_mut() {
                    obj.origin = obj.origin.join(val.origin);
                    obj.trust = TaggedVal::join_trust(obj.trust, val.trust);
                    if let VmVal::Object(map) = &mut obj.val {
                        map.insert(key, val);
                    }
                }
            }
            Op::ObjSpread => {
                let src = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Object(BTreeMap::new())));
                if let VmVal::Object(src_map) = src.val {
                    for (k, v) in &src_map {
                        self.charge_container_insert(v, 24u64.saturating_add(k.len() as u64))?;
                    }
                    if let Some(obj) = self.stack.last_mut() {
                        obj.origin = obj.origin.join(src.origin);
                        obj.trust = TaggedVal::join_trust(obj.trust, src.trust);
                        if let VmVal::Object(dst) = &mut obj.val {
                            for (k, v) in src_map {
                                dst.insert(k, v);
                            }
                        }
                    }
                }
            }
            Op::Concat(count) => {
                let mut parts = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    parts.push(
                        self.stack
                            .pop()
                            .unwrap_or_else(|| TaggedVal::clean(VmVal::Str(String::new()))),
                    );
                }
                parts.reverse();
                self.charge_alloc(24)?;
                let mut out = String::new();
                let mut orig = PtcOrigin::Clean;
                let mut trust = TrustRank::OperatorSigned;
                for p in parts {
                    orig = orig.join(p.origin);
                    trust = TaggedVal::join_trust(trust, p.trust);
                    let piece = self.val_to_js_string(&p)?;
                    self.charge_alloc(piece.len() as u64)?;
                    out.push_str(&piece);
                }
                self.stack.push(self.apply_pc_taint(TaggedVal::tagged(
                    VmVal::Str(out),
                    orig,
                    trust,
                )));
            }
            Op::GetProp { name_id, optional } => {
                let obj = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let prop = self.interned_str(name_id);
                if optional && obj.is_nullish() {
                    self.stack.push(self.apply_pc_taint(TaggedVal::tagged(
                        VmVal::Undefined,
                        obj.origin,
                        obj.trust,
                    )));
                    return Ok(None);
                }
                let res = match &obj.val {
                    VmVal::Object(map) => match map.get(prop) {
                        Some(v) => {
                            let mut c = v.clone();
                            c.origin = c.origin.join(obj.origin);
                            c.trust = TaggedVal::join_trust(c.trust, obj.trust);
                            c
                        }
                        None => {
                            if optional {
                                TaggedVal::tagged(VmVal::Undefined, obj.origin, obj.trust)
                            } else {
                                return Err(VmAbort::Diagnostic(self.diag_at(
                                    PtcDiagCode::E007UndefinedBinding,
                                    span,
                                    format!("property '{prop}' is absent on object"),
                                    "Use optional chaining '?.' for nullable properties.",
                                )));
                            }
                        }
                    },
                    VmVal::Array(items) if prop == "length" => {
                        TaggedVal::tagged(VmVal::Number(items.len() as f64), obj.origin, obj.trust)
                    }
                    VmVal::Str(s) if prop == "length" => {
                        TaggedVal::tagged(VmVal::Number(utf16_len(s) as f64), obj.origin, obj.trust)
                    }
                    _ => {
                        if optional {
                            TaggedVal::tagged(VmVal::Undefined, obj.origin, obj.trust)
                        } else {
                            return Err(VmAbort::Diagnostic(self.diag_at(
                                PtcDiagCode::E007UndefinedBinding,
                                span,
                                format!("cannot read property '{prop}' of {}", obj.js_typeof()),
                                "Check the value before reading properties or use '?.'.",
                            )));
                        }
                    }
                };
                self.stack.push(self.apply_pc_taint(res));
            }
            Op::GetIndex { optional } => {
                let idx = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let obj = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let orig = obj.origin.join(idx.origin);
                let trust = TaggedVal::join_trust(obj.trust, idx.trust);
                if optional && obj.is_nullish() {
                    self.stack.push(self.apply_pc_taint(TaggedVal::tagged(
                        VmVal::Undefined,
                        orig,
                        trust,
                    )));
                    return Ok(None);
                }
                let res = match &obj.val {
                    VmVal::Array(items) => {
                        let i = idx.as_f64();
                        if i.is_finite() && i >= 0.0 && (i as usize) < items.len() {
                            let mut c = items[i as usize].clone();
                            c.origin = c.origin.join(orig);
                            c.trust = TaggedVal::join_trust(c.trust, trust);
                            c
                        } else {
                            TaggedVal::tagged(VmVal::Undefined, orig, trust)
                        }
                    }
                    VmVal::Object(map) => {
                        let key = self.val_to_js_string(&idx)?;
                        match map.get(&key) {
                            Some(v) => {
                                let mut c = v.clone();
                                c.origin = c.origin.join(orig);
                                c.trust = TaggedVal::join_trust(c.trust, trust);
                                c
                            }
                            None => TaggedVal::tagged(VmVal::Undefined, orig, trust),
                        }
                    }
                    VmVal::Str(s) => {
                        let i = idx.as_f64();
                        if i.is_finite() && i >= 0.0 {
                            let ch = utf16_slice(s, i as i64, Some(i as i64 + 1));
                            TaggedVal::tagged(VmVal::Str(ch), orig, trust)
                        } else {
                            TaggedVal::tagged(VmVal::Undefined, orig, trust)
                        }
                    }
                    _ => TaggedVal::tagged(VmVal::Undefined, orig, trust),
                };
                self.stack.push(self.apply_pc_taint(res));
            }
            Op::SetVarProp { var_id, prop_id } => {
                let raw_val = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let val = self.apply_pc_taint(raw_val);
                let prop = self.interned_str(prop_id).to_owned();
                let scope_idx = self.find_container_scope(var_id, span)?;
                self.charge_container_insert(&val, 24u64.saturating_add(prop.len() as u64))?;
                let (po, pt) = self.current_taint();
                let Some(entry) = self
                    .scopes
                    .get_mut(scope_idx)
                    .and_then(|s| s.get_mut(&var_id))
                else {
                    return Ok(None);
                };
                match &mut entry.val.val {
                    VmVal::Object(map) => {
                        entry.val.origin = entry.val.origin.join(val.origin).join(po);
                        entry.val.trust = TaggedVal::join_trust(
                            TaggedVal::join_trust(entry.val.trust, val.trust),
                            pt,
                        );
                        map.insert(prop, val);
                    }
                    _ => {
                        let ty = entry.val.js_typeof();
                        return Err(VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E001UnsupportedSyntax,
                            span,
                            format!("cannot set property '{prop}' on {ty}"),
                            "Assign properties only on object variables.",
                        )));
                    }
                }
            }
            Op::SetVarIndex { var_id } => {
                let raw_val = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let val = self.apply_pc_taint(raw_val);
                let raw_idx = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let idx = self.apply_pc_taint(raw_idx);
                let scope_idx = self.find_container_scope(var_id, span)?;
                let is_object = matches!(
                    self.scopes
                        .get(scope_idx)
                        .and_then(|s| s.get(&var_id))
                        .map(|e| &e.val.val),
                    Some(VmVal::Object(_))
                );
                let obj_key = if is_object {
                    Some(self.val_to_js_string(&idx)?)
                } else {
                    None
                };
                let key_cost = obj_key.as_ref().map_or(16u64, |k| k.len() as u64);
                self.charge_container_insert(&val, 24u64.saturating_add(key_cost))?;
                let (po, pt) = self.current_taint();
                let Some(entry) = self
                    .scopes
                    .get_mut(scope_idx)
                    .and_then(|s| s.get_mut(&var_id))
                else {
                    return Ok(None);
                };
                let joined_orig = idx.origin.join(val.origin).join(po);
                let joined_trust =
                    TaggedVal::join_trust(TaggedVal::join_trust(idx.trust, val.trust), pt);
                match &mut entry.val.val {
                    VmVal::Object(map) => {
                        entry.val.origin = entry.val.origin.join(joined_orig);
                        entry.val.trust = TaggedVal::join_trust(entry.val.trust, joined_trust);
                        if let Some(key) = obj_key {
                            map.insert(key, val);
                        }
                    }
                    VmVal::Array(items) => {
                        let i = idx.as_f64();
                        if !i.is_finite()
                            || i < 0.0
                            || i.fract() != 0.0
                            || (i as usize) >= items.len()
                        {
                            return Err(VmAbort::Diagnostic(self.diag_at(
                                PtcDiagCode::E007UndefinedBinding,
                                span,
                                "array index assignment out of bounds",
                                "Use arr.push(val) to append elements.",
                            )));
                        }
                        entry.val.origin = entry.val.origin.join(joined_orig);
                        entry.val.trust = TaggedVal::join_trust(entry.val.trust, joined_trust);
                        items[i as usize] = val;
                    }
                    _ => {
                        let ty = entry.val.js_typeof();
                        return Err(VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E001UnsupportedSyntax,
                            span,
                            format!("cannot index-assign on {ty}"),
                            "Assign indices only on object or array variables.",
                        )));
                    }
                }
            }
            Op::PushVarArray { var_id, argc } => {
                let mut args = Vec::with_capacity(argc as usize);
                for _ in 0..argc {
                    args.push(
                        self.stack
                            .pop()
                            .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined)),
                    );
                }
                args.reverse();
                let scope_idx = self.find_container_scope(var_id, span)?;
                for a in &args {
                    self.charge_container_insert(a, 16)?;
                }
                let (po, pt) = self.current_taint();
                let Some(entry) = self
                    .scopes
                    .get_mut(scope_idx)
                    .and_then(|s| s.get_mut(&var_id))
                else {
                    return Ok(None);
                };
                let (new_len, updated_orig, updated_trust) = match &mut entry.val.val {
                    VmVal::Array(items) => {
                        let mut o = entry.val.origin.join(po);
                        let mut t = TaggedVal::join_trust(entry.val.trust, pt);
                        for mut a in args {
                            a.origin = a.origin.join(po);
                            a.trust = TaggedVal::join_trust(a.trust, pt);
                            o = o.join(a.origin);
                            t = TaggedVal::join_trust(t, a.trust);
                            items.push(a);
                        }
                        entry.val.origin = o;
                        entry.val.trust = t;
                        (items.len(), o, t)
                    }
                    _ => {
                        let ty = entry.val.js_typeof();
                        return Err(VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E001UnsupportedSyntax,
                            span,
                            format!("cannot call .push() on {ty}"),
                            "Call .push() only on array variables.",
                        )));
                    }
                };
                self.stack.push(TaggedVal::tagged(
                    VmVal::Number(new_len as f64),
                    updated_orig,
                    updated_trust,
                ));
            }
            Op::StoreSortedVar(var_id) => {
                let Some(sorted) = self.stack.last().cloned() else {
                    return Ok(None);
                };
                // `x?.sort()` on a nullish `x` gives no array, so there is nothing to store.
                if matches!(sorted.val, VmVal::Array(_)) {
                    let scope_idx = self.find_container_scope(var_id, span)?;
                    if let Some(entry) = self
                        .scopes
                        .get_mut(scope_idx)
                        .and_then(|s| s.get_mut(&var_id))
                    {
                        entry.val = sorted;
                    }
                }
            }
            Op::Jump(target) => {
                self.ip = target as usize;
            }
            Op::JumpIfFalsePushTaint(target) => {
                let cond = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Bool(false)));
                let taint = if cond.origin != PtcOrigin::Clean {
                    (PtcOrigin::Multi, cond.trust)
                } else {
                    (PtcOrigin::Clean, TrustRank::OperatorSigned)
                };
                self.pc_taint.push(taint);
                if !cond.is_truthy() {
                    self.ip = target as usize;
                }
            }
            Op::JumpIfTruePushTaint(target) => {
                let cond = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Bool(false)));
                let taint = if cond.origin != PtcOrigin::Clean {
                    (PtcOrigin::Multi, cond.trust)
                } else {
                    (PtcOrigin::Clean, TrustRank::OperatorSigned)
                };
                self.pc_taint.push(taint);
                if cond.is_truthy() {
                    self.ip = target as usize;
                }
            }
            Op::JumpIfNullishPushTaint(target) => {
                let cond = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                let taint = if cond.origin != PtcOrigin::Clean {
                    (PtcOrigin::Multi, cond.trust)
                } else {
                    (PtcOrigin::Clean, TrustRank::OperatorSigned)
                };
                self.pc_taint.push(taint);
                if cond.is_nullish() {
                    self.ip = target as usize;
                }
            }
            Op::PopTaint => {
                let _ = self.pc_taint.pop();
            }
            Op::EnterLoop {
                break_target,
                continue_target,
            } => {
                self.loops.push(LoopFrame {
                    break_target: break_target as usize,
                    continue_target: continue_target as usize,
                    taint_len: self.pc_taint.len(),
                    scope_len: self.scopes.len(),
                    iter_len: self.iters.len(),
                });
            }
            Op::ExitLoop => {
                let _ = self.loops.pop();
            }
            Op::BreakLoop => {
                let (o, t) = self.current_taint();
                if o != PtcOrigin::Clean {
                    self.control_latch = (
                        PtcOrigin::Multi,
                        TaggedVal::join_trust(self.control_latch.1, t),
                    );
                }
                if let Some(lf) = self.loops.pop() {
                    while self.scopes.len() > lf.scope_len {
                        self.pop_scope();
                    }
                    self.pc_taint.truncate(lf.taint_len);
                    self.iters.truncate(lf.iter_len);
                    self.ip = lf.break_target;
                }
            }
            Op::ContinueLoop => {
                let (o, t) = self.current_taint();
                if o != PtcOrigin::Clean {
                    self.control_latch = (
                        PtcOrigin::Multi,
                        TaggedVal::join_trust(self.control_latch.1, t),
                    );
                }
                if let Some(lf) = self.loops.last().cloned() {
                    while self.scopes.len() > lf.scope_len {
                        self.pop_scope();
                    }
                    self.pc_taint.truncate(lf.taint_len);
                    self.ip = lf.continue_target;
                }
            }
            Op::IterInit => {
                let val = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Array(Vec::new())));
                let items = match val.val {
                    VmVal::Array(v) => v,
                    VmVal::Str(s) => s
                        .chars()
                        .map(|c| {
                            TaggedVal::tagged(VmVal::Str(c.to_string()), val.origin, val.trust)
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                self.iters.push(IterState {
                    items,
                    idx: 0,
                    origin: val.origin,
                    trust: val.trust,
                });
            }
            Op::IterNext(done_target) => {
                let next_val = if let Some(it) = self.iters.last_mut() {
                    if it.idx < it.items.len() {
                        let mut v = it.items[it.idx].clone();
                        v.origin = v.origin.join(it.origin);
                        v.trust = TaggedVal::join_trust(v.trust, it.trust);
                        it.idx += 1;
                        Some(v)
                    } else {
                        None
                    }
                } else {
                    None
                };
                match next_val {
                    Some(v) => self.stack.push(self.apply_pc_taint(v)),
                    None => self.ip = done_target as usize,
                }
            }
            Op::IterPop => {
                let _ = self.iters.pop();
            }
            Op::TryBegin {
                catch_target,
                catch_name_id,
            } => {
                self.tries.push(TryFrame {
                    catch_target: catch_target as usize,
                    catch_name_id,
                    frame_len: self.frames.len(),
                    scope_len: self.scopes.len(),
                    taint_len: self.pc_taint.len(),
                    loop_len: self.loops.len(),
                    iter_len: self.iters.len(),
                    stack_len: self.stack.len(),
                });
            }
            Op::TryEnd => {
                let _ = self.tries.pop();
            }
            Op::MakeClosure(fn_id) => {
                self.charge_alloc(16)?;
                self.stack
                    .push(self.apply_pc_taint(TaggedVal::clean(VmVal::Closure(fn_id))));
            }
            Op::CallValue(argc) => {
                let mut args = Vec::with_capacity(argc as usize);
                for _ in 0..argc {
                    args.push(
                        self.stack
                            .pop()
                            .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined)),
                    );
                }
                args.reverse();
                let callee = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                match callee.val {
                    VmVal::Closure(fn_id) => {
                        let res = self.call_closure(fn_id, args, span)?;
                        self.stack.push(res);
                    }
                    _ => {
                        return Err(VmAbort::Diagnostic(self.diag_at(
                            PtcDiagCode::E001UnsupportedSyntax,
                            span,
                            format!("value of type '{}' is not callable", callee.js_typeof()),
                            "Call only arrow functions or documented helpers.",
                        )));
                    }
                }
            }
            Op::CallMethod {
                name_id,
                argc,
                optional,
            } => {
                let method = self.interned_str(name_id).to_owned();
                let mut args = Vec::with_capacity(argc as usize);
                for _ in 0..argc {
                    args.push(
                        self.stack
                            .pop()
                            .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined)),
                    );
                }
                args.reverse();
                let receiver = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                let res = self.exec_method(receiver, &method, args, optional, span)?;
                self.stack.push(self.apply_pc_taint(res));
            }
            Op::CallLog(argc) => {
                let mut args = Vec::with_capacity(argc as usize);
                for _ in 0..argc {
                    args.push(
                        self.stack
                            .pop()
                            .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined)),
                    );
                }
                args.reverse();
                let hits = append_log_scrubbed(&mut self.log_buf, &args);
                self.redacted_hits = self.redacted_hits.saturating_add(hits);
                self.stack.push(TaggedVal::clean(VmVal::Undefined));
            }
            Op::YieldToolCall(tool_name_id) => {
                let tool_name = self.interned_str(tool_name_id).to_owned();
                let args_val = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Object(BTreeMap::new())));
                let mut replies = self.dispatch_calls(vec![(tool_name, args_val)], span, false)?;
                let reply = replies
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                self.stack.push(self.apply_pc_taint(reply));
            }
            Op::YieldBatchArray(batch_id) => {
                let Some(tool_ids) = self.program.batches.get(batch_id as usize).cloned() else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E005MixedPromiseAll,
                        span,
                        "invalid Promise.all batch descriptor",
                        "Rebuild the script.",
                    )));
                };
                let mut raw_calls = Vec::with_capacity(tool_ids.len());
                for tid in tool_ids.into_iter().rev() {
                    let arg = self
                        .stack
                        .pop()
                        .unwrap_or_else(|| TaggedVal::clean(VmVal::Object(BTreeMap::new())));
                    raw_calls.push((self.interned_str(tid).to_owned(), arg));
                }
                raw_calls.reverse();
                let replies = self.dispatch_calls(raw_calls, span, true)?;
                self.stack
                    .push(self.apply_pc_taint(TaggedVal::clean(VmVal::Array(replies))));
            }
            Op::YieldBatchMap {
                tool_name_id,
                fn_id,
            } => {
                let tool_name = self.interned_str(tool_name_id).to_owned();
                let iter_val = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Array(Vec::new())));
                let VmVal::Array(items) = iter_val.val else {
                    return Err(VmAbort::Diagnostic(self.diag_at(
                        PtcDiagCode::E005MixedPromiseAll,
                        span,
                        "Promise.all(items.map(...)) requires an array",
                        "Ensure items evaluates to an array.",
                    )));
                };
                let mut raw_calls = Vec::with_capacity(items.len());
                for (i, item) in items.into_iter().enumerate() {
                    let args_val = self.call_closure(
                        fn_id,
                        vec![item, TaggedVal::clean(VmVal::Number(i as f64))],
                        span,
                    )?;
                    raw_calls.push((tool_name.clone(), args_val));
                }
                let replies = self.dispatch_calls(raw_calls, span, true)?;
                self.stack
                    .push(self.apply_pc_taint(TaggedVal::clean(VmVal::Array(replies))));
            }
            Op::Return => {
                let v = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Undefined));
                return Ok(Some(self.apply_pc_taint(v)));
            }
            Op::ReturnUndefined => {
                return Ok(Some(
                    self.apply_pc_taint(TaggedVal::clean(VmVal::Undefined)),
                ));
            }
            Op::LoadPlanStep(slot) => {
                let v = self
                    .plan_slots
                    .get(&slot)
                    .cloned()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                self.stack.push(self.apply_pc_taint(v));
            }
            Op::StorePlanStep(slot) => {
                let v = self
                    .stack
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                self.charge_alloc(v.shallow_bytes())?;
                if let Some(prev) = self.plan_slots.insert(slot, self.apply_pc_taint(v)) {
                    self.heap.free(prev.shallow_bytes());
                } else {
                    self.active_bindings = self.active_bindings.saturating_add(1);
                    if self.active_bindings > self.limits.max_bindings as usize {
                        return Err(VmAbort::Budget("bindings"));
                    }
                }
            }
            Op::BuildJsonConst(node_id) | Op::EvalTemplateJson(node_id) => {
                let v = self.eval_plan_json(node_id, span)?;
                self.stack.push(self.apply_pc_taint(v));
            }
        }
        Ok(None)
    }
}

fn const_to_val(c: &ConstVal) -> TaggedVal {
    match c {
        ConstVal::Null => TaggedVal::clean(VmVal::Null),
        ConstVal::Undefined => TaggedVal::clean(VmVal::Undefined),
        ConstVal::Bool(b) => TaggedVal::clean(VmVal::Bool(*b)),
        ConstVal::Number(n) => TaggedVal::clean(VmVal::Number(*n)),
        ConstVal::Str(s) => TaggedVal::clean(VmVal::Str(s.clone())),
    }
}

/// Executes a compiled `srx-ptc` bytecode program against `host` under strict `0G` budgets.
pub fn execute_program(
    exec_id: u64,
    program: &CompiledProgram,
    limits: &PtcScriptLimits,
    host: &mut dyn PtcEffectHost,
    cancel: Arc<AtomicBool>,
    cancel_reason: Option<Arc<Mutex<Option<String>>>>,
) -> VmRunResult {
    execute_program_with_checkpoint(
        exec_id,
        program,
        [0u8; 32],
        limits,
        host,
        cancel,
        cancel_reason,
    )
    .result
}

/// Executes a compiled `srx-ptc` program, returning a serialized checkpoint on suspend.
#[allow(clippy::too_many_arguments)]
pub fn execute_program_with_checkpoint(
    exec_id: u64,
    program: &CompiledProgram,
    script_sha256: [u8; 32],
    limits: &PtcScriptLimits,
    host: &mut dyn PtcEffectHost,
    cancel: Arc<AtomicBool>,
    cancel_reason: Option<Arc<Mutex<Option<String>>>>,
) -> VmExecOutput {
    let mut vm = Vm::new(exec_id, program, limits, host, cancel, cancel_reason);
    let run_res = vm.run_loop(0);
    finalize_vm_run(vm, run_res, limits, script_sha256)
}

/// Restores a suspended VM snapshot, injects the resolved batch reply, and runs to completion or re-suspend.
#[allow(clippy::too_many_arguments)]
pub fn resume_program_from_checkpoint(
    exec_id: u64,
    program: &CompiledProgram,
    script_sha256: [u8; 32],
    limits: &PtcScriptLimits,
    checkpoint_bytes: &[u8],
    resolved_batch_rep: PtcWorkerBatchRep,
    host: &mut dyn PtcEffectHost,
    cancel: Arc<AtomicBool>,
    cancel_reason: Option<Arc<Mutex<Option<String>>>>,
) -> VmExecOutput {
    let mut vm = Vm::new(exec_id, program, limits, host, cancel, cancel_reason);
    let ckpt = match decode_and_validate_checkpoint(
        checkpoint_bytes,
        script_sha256,
        limits,
        program.code.len(),
    ) {
        Ok(c) => c,
        Err(msg) => {
            let err = Err(VmAbort::Diagnostic(vm.diag_at(
                PtcDiagCode::E011CheckpointDrift,
                Span::ZERO,
                msg,
                "Re-run the script because the saved checkpoint is invalid or drifted.",
            )));
            return finalize_vm_run(vm, err, limits, script_sha256);
        }
    };
    let pending = vm.restore_from_checkpoint(ckpt);
    let (is_array, span, tool_names) = pending.into_parts();
    let apply_res = vm.apply_batch_reply(resolved_batch_rep, tool_names, span);
    let run_res = match apply_res {
        Ok(mut replies) => {
            if is_array {
                vm.stack
                    .push(vm.apply_pc_taint(TaggedVal::clean(VmVal::Array(replies))));
            } else {
                let reply = replies
                    .pop()
                    .unwrap_or_else(|| TaggedVal::clean(VmVal::Null));
                vm.stack.push(vm.apply_pc_taint(reply));
            }
            vm.run_loop(0)
        }
        Err(VmAbort::RetryableToolErr(msg)) => match vm.handle_retryable_err(msg, span) {
            Ok(()) => vm.run_loop(0),
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    finalize_vm_run(vm, run_res, limits, script_sha256)
}

fn finalize_vm_run(
    mut vm: Vm<'_>,
    run_res: Result<TaggedVal, VmAbort>,
    limits: &PtcScriptLimits,
    script_sha256: [u8; 32],
) -> VmExecOutput {
    let mut checkpoint: Option<(Vec<u8>, [u8; 32])> = None;
    let (outcome, taint_rank_out) = match run_res {
        Ok(ret_val) => {
            let final_trust = TaggedVal::join_trust(vm.global_min_trust, ret_val.trust);
            match tagged_to_json_value(&ret_val, 16_384) {
                Ok((mut json_val, _, _)) => {
                    let hits =
                        redact_json_leaves_in_place(&LinearSecretMatcher::new(), &mut json_val);
                    vm.redacted_hits = vm.redacted_hits.saturating_add(hits);
                    match serde_json::to_vec(&json_val) {
                        Ok(bytes) => {
                            if bytes.len() as u64 > limits.max_heap_bytes {
                                (
                                    PtcScriptOutcome::BudgetExceeded {
                                        kind: "heap_bytes".to_owned(),
                                    },
                                    final_trust,
                                )
                            } else if bytes.len() > PTC_BATCH_INLINE_CAP_BYTES {
                                (
                                    PtcScriptOutcome::BudgetExceeded {
                                        kind: "output_bytes".to_owned(),
                                    },
                                    final_trust,
                                )
                            } else {
                                (
                                    PtcScriptOutcome::Completed { output_json: bytes },
                                    final_trust,
                                )
                            }
                        }
                        Err(e) => (
                            PtcScriptOutcome::Failed {
                                diagnostic: vm.diag_at(
                                    PtcDiagCode::E001UnsupportedSyntax,
                                    Span::ZERO,
                                    format!("failed to encode output JSON: {e}"),
                                    "Return a plain JSON-compatible value.",
                                ),
                            },
                            final_trust,
                        ),
                    }
                }
                Err(kind) => (
                    PtcScriptOutcome::BudgetExceeded {
                        kind: kind.to_owned(),
                    },
                    final_trust,
                ),
            }
        }
        Err(VmAbort::Suspended {
            pending,
            pending_call_hash,
        }) => {
            let span = pending.span();
            match vm.snapshot_checkpoint(script_sha256, pending_call_hash, pending) {
                Ok(bytes) => {
                    checkpoint = Some((bytes, pending_call_hash));
                    (
                        PtcScriptOutcome::Cancelled {
                            reason: "suspended_for_checkpoint".to_owned(),
                        },
                        vm.global_min_trust,
                    )
                }
                Err(msg) => (
                    PtcScriptOutcome::Failed {
                        diagnostic: vm.diag_at(
                            PtcDiagCode::E008BudgetExceeded,
                            span,
                            msg,
                            "Reduce in-memory VM state before triggering approval.",
                        ),
                    },
                    vm.global_min_trust,
                ),
            }
        }
        Err(VmAbort::Budget(kind)) => (
            PtcScriptOutcome::BudgetExceeded {
                kind: kind.to_owned(),
            },
            vm.global_min_trust,
        ),
        Err(VmAbort::Cancelled(reason)) => {
            (PtcScriptOutcome::Cancelled { reason }, vm.global_min_trust)
        }
        Err(VmAbort::PolicyBlocked(diagnostic)) => (
            PtcScriptOutcome::PolicyBlocked { diagnostic },
            vm.global_min_trust,
        ),
        Err(VmAbort::Diagnostic(diagnostic)) => {
            (PtcScriptOutcome::Failed { diagnostic }, vm.global_min_trust)
        }
        Err(VmAbort::RetryableToolErr(msg)) => (
            PtcScriptOutcome::Failed {
                diagnostic: vm.diag_at(
                    PtcDiagCode::E009PolicyBlocked,
                    Span::ZERO,
                    msg,
                    "Retryable tool error was uncaught.",
                ),
            },
            vm.global_min_trust,
        ),
    };

    VmExecOutput {
        result: VmRunResult {
            outcome,
            log_utf8: vm.log_buf,
            vm_ops_used: vm.fuel.used,
            host_calls_used: vm.host_calls_used,
            peak_heap_bytes: vm.heap.peak,
            taint_rank_out,
            completed_calls: vm.completed_calls,
            redacted_hits: vm.redacted_hits,
        },
        checkpoint,
    }
}
