//! Stackless value-semantic bytecode ISA, compiler, and `CodemodePlan` IR lowerer.

use crate::ptc::ast::{
    ArrayItem, ArrowBody, AssignOp, AssignTarget, BinaryOp, Expr, ExprKind, ObjItem, Pat, Stmt,
    UnaryOp,
};
use crate::ptc::check::{CheckedProgram, extract_tools_call_literal, is_valid_tool_name};
use crate::ptc::lex::Span;
use crate::ptc::limits::{
    MAX_AST_DEPTH, MAX_BYTECODE_BYTES, MAX_PTC_DECLARED_CAPABILITIES, PTC_BYTECODE_MAGIC,
    scrubbed_diagnostic,
};
use serde_json::Value;
use srx_proto::ptc::{PtcDiagCode, PtcDiagnostic, PtcWorkerBatchRep, PtcWorkerBatchReq};
use srx_wit::{CodemodePlan, WitCapability, WitError};
use std::collections::{BTreeMap, BTreeSet};

/// Error returned by a [`PtcEffectHost`] implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtcHostError {
    Transport(String),
    Cancelled(String),
    Protocol(String),
    SuspendRequested,
}

/// Host dispatch trait separating the pure `srx-ptc` VM from IPC or in-process execution.
pub trait PtcEffectHost {
    fn dispatch_batch(&mut self, req: PtcWorkerBatchReq)
    -> Result<PtcWorkerBatchRep, PtcHostError>;
}

/// Constant pool entry inside [`CompiledProgram`].
#[derive(Clone, Debug, PartialEq)]
pub enum ConstVal {
    Null,
    Undefined,
    Bool(bool),
    Number(f64),
    Str(String),
}

/// Destructuring assignment pattern lowered into bytecode.
#[derive(Clone, Debug, PartialEq)]
pub enum PatIr {
    Ident(u32),
    Array(Vec<PatIr>),
    Object(Vec<(u32, PatIr)>),
}

/// Compiled arrow function descriptor.
#[derive(Clone, Debug, PartialEq)]
pub struct CompiledFn {
    pub entry_ip: u32,
    pub params: Vec<PatIr>,
}

/// Stackless `srx-ptc` bytecode instructions.
#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    LoadConst(u32),
    LoadNull,
    LoadUndefined,
    Pop,
    Dup,
    LoadVar(u32),
    StoreVar(u32),
    DeclVar {
        name_id: u32,
        is_const: bool,
    },
    BindPat {
        pat_id: u32,
        is_const: bool,
    },
    PushScope,
    PopScope,
    Unary(UnaryOp),
    Binary(BinaryOp),
    ArrayNew,
    ArrayPush,
    ArraySpread,
    ObjNew,
    ObjSet(u32),
    ObjSpread,
    Concat(u32),
    GetProp {
        name_id: u32,
        optional: bool,
    },
    GetIndex {
        optional: bool,
    },
    SetVarProp {
        var_id: u32,
        prop_id: u32,
    },
    SetVarIndex {
        var_id: u32,
    },
    PushVarArray {
        var_id: u32,
        argc: u32,
    },
    /// Copies the sorted array on top of the stack back to the variable that `sort` read.
    StoreSortedVar(u32),
    Jump(u32),
    JumpIfFalsePushTaint(u32),
    JumpIfTruePushTaint(u32),
    JumpIfNullishPushTaint(u32),
    PopTaint,
    EnterLoop {
        break_target: u32,
        continue_target: u32,
    },
    ExitLoop,
    BreakLoop,
    ContinueLoop,
    IterInit,
    IterNext(u32),
    IterPop,
    TryBegin {
        catch_target: u32,
        catch_name_id: Option<u32>,
    },
    TryEnd,
    MakeClosure(u32),
    CallValue(u32),
    CallMethod {
        name_id: u32,
        argc: u32,
        optional: bool,
    },
    CallLog(u32),
    YieldToolCall(u32),
    YieldBatchArray(u32),
    YieldBatchMap {
        tool_name_id: u32,
        fn_id: u32,
    },
    Return,
    ReturnUndefined,
    /// Specialized `CodemodePlan` step-binding load (`$steps.<key>` or `$prev`).
    LoadPlanStep(u32),
    StorePlanStep(u32),
    /// Builds a JSON constant directly (used by `CodemodePlan` lowering).
    BuildJsonConst(u32),
    /// Replaces `"$prev"` and `"$steps.<key>"` markers inside a lowered `CodemodePlan` args object.
    EvalTemplateJson(u32),
}

/// Template node used by [`Op::EvalTemplateJson`] when lowering `CodemodePlan`.
#[derive(Clone, Debug, PartialEq)]
pub enum PlanJsonNode {
    Literal(ConstVal),
    StepRef(u32),
    PrevRef,
    Array(Vec<u32>),
    Object(Vec<(u32, u32)>),
}

/// Compiled `srx-ptc` bytecode artifact.
#[derive(Clone, Debug)]
pub struct CompiledProgram {
    pub magic: [u8; 8],
    pub const_pool: Vec<ConstVal>,
    pub strings: Vec<String>,
    pub patterns: Vec<PatIr>,
    pub batches: Vec<Vec<u32>>,
    pub plan_nodes: Vec<PlanJsonNode>,
    pub functions: Vec<CompiledFn>,
    pub code: Vec<Op>,
    pub spans: Vec<Span>,
    pub max_locals: u16,
    pub origin_tag_mode: u8,
    pub declared_capabilities: Vec<String>,
}

impl CompiledProgram {
    /// Conservative serialized bytecode size estimate enforced against `MAX_BYTECODE_BYTES`.
    pub fn estimated_size_bytes(&self) -> usize {
        let mut total = self.magic.len() + 16;
        total = total.saturating_add(self.code.len().saturating_mul(8));
        for c in &self.const_pool {
            total = total.saturating_add(match c {
                ConstVal::Str(s) => s.len().saturating_add(4),
                _ => 9,
            });
        }
        for s in &self.strings {
            total = total.saturating_add(s.len().saturating_add(4));
        }
        for p in &self.plan_nodes {
            total = total.saturating_add(match p {
                PlanJsonNode::Literal(ConstVal::Str(s)) => s.len().saturating_add(4),
                PlanJsonNode::Array(v) => v.len().saturating_mul(4).saturating_add(4),
                PlanJsonNode::Object(m) => m.len().saturating_mul(8).saturating_add(4),
                _ => 8,
            });
        }
        total
    }
}

struct Compiler {
    const_pool: Vec<ConstVal>,
    strings: Vec<String>,
    string_map: BTreeMap<String, u32>,
    patterns: Vec<PatIr>,
    batches: Vec<Vec<u32>>,
    functions: Vec<CompiledFn>,
    code: Vec<Op>,
    spans: Vec<Span>,
    local_count: u32,
}

impl Compiler {
    fn new() -> Self {
        Self {
            const_pool: Vec::new(),
            strings: Vec::new(),
            string_map: BTreeMap::new(),
            patterns: Vec::new(),
            batches: Vec::new(),
            functions: Vec::new(),
            code: Vec::new(),
            spans: Vec::new(),
            local_count: 0,
        }
    }

    fn intern_str(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.string_map.get(s) {
            return id;
        }
        let id = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
        self.strings.push(s.to_owned());
        self.string_map.insert(s.to_owned(), id);
        id
    }

    fn add_const(&mut self, val: ConstVal) -> u32 {
        let id = u32::try_from(self.const_pool.len()).unwrap_or(u32::MAX);
        self.const_pool.push(val);
        id
    }

    fn emit(&mut self, op: Op, span: Span) -> usize {
        let idx = self.code.len();
        self.code.push(op);
        self.spans.push(span);
        idx
    }

    fn patch_jump(&mut self, idx: usize, target: usize) {
        let t = u32::try_from(target).unwrap_or(u32::MAX);
        if let Some(op) = self.code.get_mut(idx) {
            match op {
                Op::Jump(dst)
                | Op::JumpIfFalsePushTaint(dst)
                | Op::JumpIfTruePushTaint(dst)
                | Op::JumpIfNullishPushTaint(dst)
                | Op::IterNext(dst) => *dst = t,
                Op::EnterLoop { break_target, .. } => *break_target = t,
                Op::TryBegin { catch_target, .. } => *catch_target = t,
                _ => {}
            }
        }
    }

    fn lower_pat(&mut self, pat: &Pat) -> PatIr {
        match pat {
            Pat::Ident(name, _) => {
                self.local_count = self.local_count.saturating_add(1);
                PatIr::Ident(self.intern_str(name))
            }
            Pat::Array(items, _) => PatIr::Array(items.iter().map(|p| self.lower_pat(p)).collect()),
            Pat::Object(entries, _) => PatIr::Object(
                entries
                    .iter()
                    .map(|(k, p)| (self.intern_str(k), self.lower_pat(p)))
                    .collect(),
            ),
        }
    }

    fn compile_stmt(&mut self, stmt: &Stmt) -> Result<(), PtcDiagnostic> {
        match stmt {
            Stmt::ConstDecl { pat, init, span } => {
                self.compile_expr(init)?;
                let pir = self.lower_pat(pat);
                let pat_id = u32::try_from(self.patterns.len()).unwrap_or(u32::MAX);
                self.patterns.push(pir);
                self.emit(
                    Op::BindPat {
                        pat_id,
                        is_const: true,
                    },
                    *span,
                );
            }
            Stmt::LetDecl { pat, init, span } => {
                self.compile_expr(init)?;
                let pir = self.lower_pat(pat);
                let pat_id = u32::try_from(self.patterns.len()).unwrap_or(u32::MAX);
                self.patterns.push(pir);
                self.emit(
                    Op::BindPat {
                        pat_id,
                        is_const: false,
                    },
                    *span,
                );
            }
            Stmt::Assign {
                target,
                op,
                value,
                span,
            } => match target {
                AssignTarget::Ident(name, _) => {
                    let name_id = self.intern_str(name);
                    if *op == AssignOp::Assign {
                        self.compile_expr(value)?;
                    } else {
                        self.emit(Op::LoadVar(name_id), *span);
                        self.compile_expr(value)?;
                        self.emit(Op::Binary(assign_to_binary(*op)), *span);
                    }
                    self.emit(Op::StoreVar(name_id), *span);
                }
                AssignTarget::Member { obj, prop, .. } => {
                    let prop_id = self.intern_str(prop);
                    if let ExprKind::Ident(var_name) = &obj.kind {
                        let var_id = self.intern_str(var_name);
                        if *op == AssignOp::Assign {
                            self.compile_expr(value)?;
                        } else {
                            self.emit(Op::LoadVar(var_id), *span);
                            self.emit(
                                Op::GetProp {
                                    name_id: prop_id,
                                    optional: false,
                                },
                                *span,
                            );
                            self.compile_expr(value)?;
                            self.emit(Op::Binary(assign_to_binary(*op)), *span);
                        }
                        self.emit(Op::SetVarProp { var_id, prop_id }, *span);
                    } else {
                        return Err(nested_change_diagnostic("assignment", *span));
                    }
                }
                AssignTarget::Index { obj, idx, .. } => {
                    if *op != AssignOp::Assign {
                        return Err(scrubbed_diagnostic(
                            PtcDiagCode::E001UnsupportedSyntax,
                            span.line,
                            span.col,
                            span.len.max(1),
                            "compound assignment on computed index is not supported",
                            "Write 'arr[i] = arr[i] + val' explicitly.",
                            false,
                        ));
                    }
                    if let ExprKind::Ident(var_name) = &obj.kind {
                        let var_id = self.intern_str(var_name);
                        self.compile_expr(idx)?;
                        self.compile_expr(value)?;
                        self.emit(Op::SetVarIndex { var_id }, *span);
                    } else {
                        return Err(nested_change_diagnostic("assignment", *span));
                    }
                }
            },
            Stmt::If {
                cond,
                then_body,
                else_body,
                span,
            } => {
                self.compile_expr(cond)?;
                let jfalse = self.emit(Op::JumpIfFalsePushTaint(0), *span);
                self.emit(Op::PushScope, *span);
                for s in then_body {
                    self.compile_stmt(s)?;
                }
                self.emit(Op::PopScope, *span);
                if else_body.is_empty() {
                    self.emit(Op::PopTaint, *span);
                    let end = self.code.len();
                    self.patch_jump(jfalse, end);
                } else {
                    let jend = self.emit(Op::Jump(0), *span);
                    let else_start = self.code.len();
                    self.patch_jump(jfalse, else_start);
                    self.emit(Op::PushScope, *span);
                    for s in else_body {
                        self.compile_stmt(s)?;
                    }
                    self.emit(Op::PopScope, *span);
                    let end = self.code.len();
                    self.patch_jump(jend, end);
                    self.emit(Op::PopTaint, *span);
                }
            }
            Stmt::ForOf {
                is_const,
                pat,
                iter,
                body,
                span,
            } => {
                self.compile_expr(iter)?;
                self.emit(Op::IterInit, *span);
                let enter_idx = self.emit(
                    Op::EnterLoop {
                        break_target: 0,
                        continue_target: 0,
                    },
                    *span,
                );
                let loop_top = self.code.len();
                let jdone = self.emit(Op::IterNext(0), *span);
                self.emit(Op::PushScope, *span);
                let pir = self.lower_pat(pat);
                let pat_id = u32::try_from(self.patterns.len()).unwrap_or(u32::MAX);
                self.patterns.push(pir);
                self.emit(
                    Op::BindPat {
                        pat_id,
                        is_const: *is_const,
                    },
                    *span,
                );
                for s in body {
                    self.compile_stmt(s)?;
                }
                self.emit(Op::PopScope, *span);
                self.emit(Op::Jump(u32::try_from(loop_top).unwrap_or(u32::MAX)), *span);
                let after = self.code.len();
                self.patch_jump(jdone, after);
                self.emit(Op::ExitLoop, *span);
                // `BreakLoop` drops the loop frame itself, so it lands after `ExitLoop`.
                let break_ip = self.code.len();
                if let Some(Op::EnterLoop {
                    break_target,
                    continue_target,
                }) = self.code.get_mut(enter_idx)
                {
                    *break_target = u32::try_from(break_ip).unwrap_or(u32::MAX);
                    *continue_target = u32::try_from(loop_top).unwrap_or(u32::MAX);
                }
                self.emit(Op::IterPop, *span);
            }
            Stmt::ForIdx {
                init,
                cond,
                update,
                body,
                span,
            } => {
                self.emit(Op::PushScope, *span);
                if let Some(i) = init {
                    self.compile_stmt(i)?;
                }
                let enter_idx = self.emit(
                    Op::EnterLoop {
                        break_target: 0,
                        continue_target: 0,
                    },
                    *span,
                );
                let loop_top = self.code.len();
                let jcond = if let Some(c) = cond {
                    self.compile_expr(c)?;
                    Some(self.emit(Op::JumpIfFalsePushTaint(0), *span))
                } else {
                    None
                };
                for s in body {
                    self.compile_stmt(s)?;
                }
                let cont_target = self.code.len();
                if let Some(u) = update {
                    self.compile_stmt(u)?;
                }
                if jcond.is_some() {
                    self.emit(Op::PopTaint, *span);
                }
                self.emit(Op::Jump(u32::try_from(loop_top).unwrap_or(u32::MAX)), *span);
                let after = self.code.len();
                if let Some(jc) = jcond {
                    self.patch_jump(jc, after);
                }
                self.emit(Op::ExitLoop, *span);
                if jcond.is_some() {
                    self.emit(Op::PopTaint, *span);
                }
                // `BreakLoop` drops the loop frame and the taint of the condition itself.
                let break_ip = self.code.len();
                if let Some(Op::EnterLoop {
                    break_target,
                    continue_target,
                }) = self.code.get_mut(enter_idx)
                {
                    *break_target = u32::try_from(break_ip).unwrap_or(u32::MAX);
                    *continue_target = u32::try_from(cont_target).unwrap_or(u32::MAX);
                }
                self.emit(Op::PopScope, *span);
            }
            Stmt::While { cond, body, span } => {
                let enter_idx = self.emit(
                    Op::EnterLoop {
                        break_target: 0,
                        continue_target: 0,
                    },
                    *span,
                );
                let loop_top = self.code.len();
                self.compile_expr(cond)?;
                let jfalse = self.emit(Op::JumpIfFalsePushTaint(0), *span);
                self.emit(Op::PushScope, *span);
                for s in body {
                    self.compile_stmt(s)?;
                }
                self.emit(Op::PopScope, *span);
                self.emit(Op::PopTaint, *span);
                self.emit(Op::Jump(u32::try_from(loop_top).unwrap_or(u32::MAX)), *span);
                let after = self.code.len();
                self.patch_jump(jfalse, after);
                self.emit(Op::ExitLoop, *span);
                self.emit(Op::PopTaint, *span);
                // `BreakLoop` drops the loop frame and the taint of the condition itself.
                let break_ip = self.code.len();
                if let Some(Op::EnterLoop {
                    break_target,
                    continue_target,
                }) = self.code.get_mut(enter_idx)
                {
                    *break_target = u32::try_from(break_ip).unwrap_or(u32::MAX);
                    *continue_target = u32::try_from(loop_top).unwrap_or(u32::MAX);
                }
            }
            Stmt::Break(span) => {
                self.emit(Op::BreakLoop, *span);
            }
            Stmt::Continue(span) => {
                self.emit(Op::ContinueLoop, *span);
            }
            Stmt::Return { value, span } => {
                if let Some(v) = value {
                    self.compile_expr(v)?;
                    self.emit(Op::Return, *span);
                } else {
                    self.emit(Op::ReturnUndefined, *span);
                }
            }
            Stmt::TryCatch {
                try_body,
                catch_ident,
                catch_body,
                span,
            } => {
                let catch_name_id = catch_ident.as_deref().map(|n| self.intern_str(n));
                let tbegin = self.emit(
                    Op::TryBegin {
                        catch_target: 0,
                        catch_name_id,
                    },
                    *span,
                );
                self.emit(Op::PushScope, *span);
                for s in try_body {
                    self.compile_stmt(s)?;
                }
                self.emit(Op::PopScope, *span);
                self.emit(Op::TryEnd, *span);
                let jend = self.emit(Op::Jump(0), *span);
                let catch_start = self.code.len();
                self.patch_jump(tbegin, catch_start);
                self.emit(Op::PushScope, *span);
                for s in catch_body {
                    self.compile_stmt(s)?;
                }
                self.emit(Op::PopScope, *span);
                let after = self.code.len();
                self.patch_jump(jend, after);
            }
            Stmt::ExprStmt { expr, span } => {
                if is_nested_sort_call(expr) {
                    return Err(nested_change_diagnostic("sort()", *span));
                }
                self.compile_expr(expr)?;
                self.emit(Op::Pop, *span);
            }
        }
        Ok(())
    }

    fn compile_fn(
        &mut self,
        params: &[Pat],
        body: &ArrowBody,
        span: Span,
    ) -> Result<u32, PtcDiagnostic> {
        let jskip = self.emit(Op::Jump(0), span);
        let entry_ip = u32::try_from(self.code.len()).unwrap_or(u32::MAX);
        let lowered_params: Vec<PatIr> = params.iter().map(|p| self.lower_pat(p)).collect();
        match body {
            ArrowBody::Expr(e) => {
                self.compile_expr(e)?;
                self.emit(Op::Return, span);
            }
            ArrowBody::Block(stmts) => {
                for s in stmts {
                    self.compile_stmt(s)?;
                }
                self.emit(Op::ReturnUndefined, span);
            }
        }
        let after = self.code.len();
        self.patch_jump(jskip, after);
        let fn_id = u32::try_from(self.functions.len()).unwrap_or(u32::MAX);
        self.functions.push(CompiledFn {
            entry_ip,
            params: lowered_params,
        });
        Ok(fn_id)
    }

    fn compile_expr(&mut self, expr: &Expr) -> Result<(), PtcDiagnostic> {
        let span = expr.span;
        match &expr.kind {
            ExprKind::Null => {
                self.emit(Op::LoadNull, span);
            }
            ExprKind::Undefined => {
                self.emit(Op::LoadUndefined, span);
            }
            ExprKind::Bool(b) => {
                let id = self.add_const(ConstVal::Bool(*b));
                self.emit(Op::LoadConst(id), span);
            }
            ExprKind::Number(n) => {
                let id = self.add_const(ConstVal::Number(*n));
                self.emit(Op::LoadConst(id), span);
            }
            ExprKind::Str(s) => {
                let id = self.add_const(ConstVal::Str(s.clone()));
                self.emit(Op::LoadConst(id), span);
            }
            ExprKind::Ident(name) => {
                let id = self.intern_str(name);
                self.emit(Op::LoadVar(id), span);
            }
            ExprKind::Template { quasis, exprs } => {
                let mut parts = 0u32;
                for (i, q) in quasis.iter().enumerate() {
                    let id = self.add_const(ConstVal::Str(q.clone()));
                    self.emit(Op::LoadConst(id), span);
                    parts += 1;
                    if let Some(e) = exprs.get(i) {
                        self.compile_expr(e)?;
                        parts += 1;
                    }
                }
                self.emit(Op::Concat(parts), span);
            }
            ExprKind::Array(items) => {
                self.emit(Op::ArrayNew, span);
                for item in items {
                    match item {
                        ArrayItem::Elem(e) => {
                            self.compile_expr(e)?;
                            self.emit(Op::ArrayPush, span);
                        }
                        ArrayItem::Spread(e) => {
                            self.compile_expr(e)?;
                            self.emit(Op::ArraySpread, span);
                        }
                    }
                }
            }
            ExprKind::Object(items) => {
                self.emit(Op::ObjNew, span);
                for item in items {
                    match item {
                        ObjItem::Prop { key, val } => {
                            let kid = self.intern_str(key);
                            self.compile_expr(val)?;
                            self.emit(Op::ObjSet(kid), span);
                        }
                        ObjItem::Spread(val) => {
                            self.compile_expr(val)?;
                            self.emit(Op::ObjSpread, span);
                        }
                    }
                }
            }
            ExprKind::Arrow { params, body } => {
                let fn_id = self.compile_fn(params, body, span)?;
                self.emit(Op::MakeClosure(fn_id), span);
            }
            ExprKind::Unary { op, operand } => {
                self.compile_expr(operand)?;
                self.emit(Op::Unary(*op), span);
            }
            ExprKind::Binary { op, left, right } => match op {
                BinaryOp::And => {
                    self.compile_expr(left)?;
                    self.emit(Op::Dup, span);
                    let jshort = self.emit(Op::JumpIfFalsePushTaint(0), span);
                    self.emit(Op::Pop, span);
                    self.compile_expr(right)?;
                    self.emit(Op::PopTaint, span);
                    let end = self.code.len();
                    self.patch_jump(jshort, end);
                }
                BinaryOp::Or => {
                    self.compile_expr(left)?;
                    self.emit(Op::Dup, span);
                    let jshort = self.emit(Op::JumpIfTruePushTaint(0), span);
                    self.emit(Op::Pop, span);
                    self.compile_expr(right)?;
                    self.emit(Op::PopTaint, span);
                    let end = self.code.len();
                    self.patch_jump(jshort, end);
                }
                BinaryOp::Nullish => {
                    self.compile_expr(left)?;
                    self.emit(Op::Dup, span);
                    let jshort = self.emit(Op::JumpIfNullishPushTaint(0), span);
                    let jend = self.emit(Op::Jump(0), span);
                    let rhs_start = self.code.len();
                    self.patch_jump(jshort, rhs_start);
                    self.emit(Op::Pop, span);
                    self.compile_expr(right)?;
                    let end = self.code.len();
                    self.patch_jump(jend, end);
                    self.emit(Op::PopTaint, span);
                }
                other => {
                    self.compile_expr(left)?;
                    self.compile_expr(right)?;
                    self.emit(Op::Binary(*other), span);
                }
            },
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.compile_expr(cond)?;
                let jfalse = self.emit(Op::JumpIfFalsePushTaint(0), span);
                self.compile_expr(then_expr)?;
                let jend = self.emit(Op::Jump(0), span);
                let else_start = self.code.len();
                self.patch_jump(jfalse, else_start);
                self.compile_expr(else_expr)?;
                let end = self.code.len();
                self.patch_jump(jend, end);
                self.emit(Op::PopTaint, span);
            }
            ExprKind::Member {
                obj,
                prop,
                optional,
            } => {
                let name_id = self.intern_str(prop);
                self.compile_expr(obj)?;
                self.emit(
                    Op::GetProp {
                        name_id,
                        optional: *optional,
                    },
                    span,
                );
            }
            ExprKind::Index { obj, idx, optional } => {
                self.compile_expr(obj)?;
                self.compile_expr(idx)?;
                self.emit(
                    Op::GetIndex {
                        optional: *optional,
                    },
                    span,
                );
            }
            ExprKind::Call { callee, args } => {
                // Fast-path `log(...)` and `console.log(...)`.
                let is_log = matches!(&callee.kind, ExprKind::Ident(n) if n == "log")
                    || matches!(
                        &callee.kind,
                        ExprKind::Member { obj, prop, optional: false }
                            if matches!(&obj.kind, ExprKind::Ident(n) if n == "console") && prop == "log"
                    );
                if is_log {
                    let mut argc = 0u32;
                    for a in args {
                        let ArrayItem::Elem(e) = a else {
                            return Err(scrubbed_diagnostic(
                                PtcDiagCode::E001UnsupportedSyntax,
                                span.line,
                                span.col,
                                span.len.max(1),
                                "spread not supported in log()",
                                "Pass explicit arguments to log(...).",
                                false,
                            ));
                        };
                        self.compile_expr(e)?;
                        argc += 1;
                    }
                    self.emit(Op::CallLog(argc), span);
                    return Ok(());
                }
                if let ExprKind::Member {
                    obj,
                    prop,
                    optional,
                } = &callee.kind
                {
                    if prop == "push" {
                        let (ExprKind::Ident(var_name), false) = (&obj.kind, *optional) else {
                            return Err(nested_change_diagnostic("push()", span));
                        };
                        let var_id = self.intern_str(var_name);
                        let mut argc = 0u32;
                        for a in args {
                            let ArrayItem::Elem(e) = a else {
                                return Err(scrubbed_diagnostic(
                                    PtcDiagCode::E001UnsupportedSyntax,
                                    span.line,
                                    span.col,
                                    span.len.max(1),
                                    "spread arguments are not supported in push()",
                                    "Pass explicit arguments to push().",
                                    false,
                                ));
                            };
                            self.compile_expr(e)?;
                            argc += 1;
                        }
                        self.emit(Op::PushVarArray { var_id, argc }, span);
                        return Ok(());
                    }
                    let name_id = self.intern_str(prop);
                    self.compile_expr(obj)?;
                    let mut argc = 0u32;
                    for a in args {
                        let ArrayItem::Elem(e) = a else {
                            return Err(scrubbed_diagnostic(
                                PtcDiagCode::E001UnsupportedSyntax,
                                span.line,
                                span.col,
                                span.len.max(1),
                                "spread arguments are not supported in method calls",
                                "Pass explicit arguments to the helper method.",
                                false,
                            ));
                        };
                        self.compile_expr(e)?;
                        argc += 1;
                    }
                    self.emit(
                        Op::CallMethod {
                            name_id,
                            argc,
                            optional: *optional,
                        },
                        span,
                    );
                    if prop == "sort"
                        && let ExprKind::Ident(var_name) = &obj.kind
                    {
                        let var_id = self.intern_str(var_name);
                        self.emit(Op::StoreSortedVar(var_id), span);
                    }
                    return Ok(());
                }
                self.compile_expr(callee)?;
                let mut argc = 0u32;
                for a in args {
                    let ArrayItem::Elem(e) = a else {
                        return Err(scrubbed_diagnostic(
                            PtcDiagCode::E001UnsupportedSyntax,
                            span.line,
                            span.col,
                            span.len.max(1),
                            "spread arguments are not supported in calls",
                            "Pass explicit arguments to the function.",
                            false,
                        ));
                    };
                    self.compile_expr(e)?;
                    argc += 1;
                }
                self.emit(Op::CallValue(argc), span);
            }
            ExprKind::AwaitToolCall {
                tool_expr,
                args_expr,
            } => {
                let ExprKind::Str(tool_name) = &tool_expr.kind else {
                    return Err(scrubbed_diagnostic(
                        PtcDiagCode::E002DynamicToolLookup,
                        tool_expr.span.line,
                        tool_expr.span.col,
                        tool_expr.span.len.max(1),
                        "tools.call requires a string literal tool name",
                        "Pass a literal tool name string.",
                        false,
                    ));
                };
                let tid = self.intern_str(tool_name);
                if let Some(a) = args_expr {
                    self.compile_expr(a)?;
                } else {
                    self.emit(Op::ObjNew, span);
                }
                self.emit(Op::YieldToolCall(tid), span);
            }
            ExprKind::AwaitPromiseAllArray { items } => {
                let mut tool_ids = Vec::with_capacity(items.len());
                for item in items {
                    let Some(name) = extract_tools_call_literal(item)? else {
                        return Err(scrubbed_diagnostic(
                            PtcDiagCode::E005MixedPromiseAll,
                            item.span.line,
                            item.span.col,
                            item.span.len.max(1),
                            "Promise.all item must be tools.call(\"literal\", args)",
                            "Use only literal tools.call(...) items inside Promise.all.",
                            false,
                        ));
                    };
                    tool_ids.push(self.intern_str(name));
                    match &item.kind {
                        ExprKind::Call { args, .. } => {
                            if let Some(ArrayItem::Elem(a)) = args.get(1) {
                                self.compile_expr(a)?;
                            } else {
                                self.emit(Op::ObjNew, item.span);
                            }
                        }
                        ExprKind::AwaitToolCall {
                            args_expr: Some(a), ..
                        } => self.compile_expr(a)?,
                        _ => {
                            self.emit(Op::ObjNew, item.span);
                        }
                    }
                }
                let batch_id = u32::try_from(self.batches.len()).unwrap_or(u32::MAX);
                self.batches.push(tool_ids);
                self.emit(Op::YieldBatchArray(batch_id), span);
            }
            ExprKind::AwaitPromiseAllMap { iter, param, body } => {
                let body_expr = match body {
                    ArrowBody::Expr(e) => e.as_ref(),
                    ArrowBody::Block(stmts) => match stmts.first() {
                        Some(Stmt::Return { value: Some(e), .. }) => e,
                        _ => {
                            return Err(scrubbed_diagnostic(
                                PtcDiagCode::E005MixedPromiseAll,
                                span.line,
                                span.col,
                                span.len.max(1),
                                "Promise.all(items.map(...)) body must return tools.call(...)",
                                "Return a single tools.call(\"literal\", args) expression.",
                                false,
                            ));
                        }
                    },
                };
                let Some(tool_name) = extract_tools_call_literal(body_expr)? else {
                    return Err(scrubbed_diagnostic(
                        PtcDiagCode::E005MixedPromiseAll,
                        body_expr.span.line,
                        body_expr.span.col,
                        body_expr.span.len.max(1),
                        "Promise.all(items.map(...)) must call a literal tool name",
                        "Use tools.call(\"literal\", args).",
                        false,
                    ));
                };
                let tool_name_id = self.intern_str(tool_name);
                let args_expr = match &body_expr.kind {
                    ExprKind::Call { args, .. } => match args.get(1) {
                        Some(ArrayItem::Elem(a)) => Some(a.clone()),
                        _ => None,
                    },
                    ExprKind::AwaitToolCall { args_expr, .. } => args_expr.as_deref().cloned(),
                    _ => None,
                };
                let args_body = match args_expr {
                    Some(e) => ArrowBody::Expr(Box::new(e)),
                    None => ArrowBody::Expr(Box::new(Expr {
                        kind: ExprKind::Object(Vec::new()),
                        span,
                    })),
                };
                let fn_id = self.compile_fn(std::slice::from_ref(param), &args_body, span)?;
                self.compile_expr(iter)?;
                self.emit(
                    Op::YieldBatchMap {
                        tool_name_id,
                        fn_id,
                    },
                    span,
                );
            }
        }
        Ok(())
    }
}

/// Reports a change to a nested value. A variable holds a copy of its value, so a change to a value
/// inside another value has no effect. The script must fail before it runs a tool call.
fn nested_change_diagnostic(what: &str, span: Span) -> PtcDiagnostic {
    scrubbed_diagnostic(
        PtcDiagCode::E001UnsupportedSyntax,
        span.line,
        span.col,
        span.len.max(1),
        format!("{what} on a nested value is not supported"),
        "Copy the nested value to a variable, change the variable, and assign it back: const v = o.items; v.push(x); o.items = v;",
        false,
    )
}

/// Returns true for `o.items.sort(...)` or `a[0].sort(...)`, where only the return value is sorted.
fn is_nested_sort_call(expr: &Expr) -> bool {
    let ExprKind::Call { callee, .. } = &expr.kind else {
        return false;
    };
    let ExprKind::Member { obj, prop, .. } = &callee.kind else {
        return false;
    };
    prop == "sort" && matches!(obj.kind, ExprKind::Member { .. } | ExprKind::Index { .. })
}

fn assign_to_binary(op: AssignOp) -> BinaryOp {
    match op {
        AssignOp::AddAssign => BinaryOp::Add,
        AssignOp::SubAssign => BinaryOp::Sub,
        AssignOp::MulAssign => BinaryOp::Mul,
        AssignOp::DivAssign => BinaryOp::Div,
        AssignOp::Assign => BinaryOp::Add,
    }
}

/// Compiles a statically checked `ptc-js/v1` program into bounded stackless bytecode.
pub fn compile_checked(checked: &CheckedProgram) -> Result<CompiledProgram, PtcDiagnostic> {
    let mut compiler = Compiler::new();
    for stmt in &checked.program.stmts {
        compiler.compile_stmt(stmt)?;
    }
    compiler.emit(Op::ReturnUndefined, Span::ZERO);
    let compiled = CompiledProgram {
        magic: PTC_BYTECODE_MAGIC,
        const_pool: compiler.const_pool,
        strings: compiler.strings,
        patterns: compiler.patterns,
        batches: compiler.batches,
        plan_nodes: Vec::new(),
        functions: compiler.functions,
        code: compiler.code,
        spans: compiler.spans,
        max_locals: u16::try_from(compiler.local_count).unwrap_or(u16::MAX),
        origin_tag_mode: 1,
        declared_capabilities: checked.declared_capabilities.clone(),
    };
    let size = compiled.estimated_size_bytes();
    if size > MAX_BYTECODE_BYTES {
        return Err(scrubbed_diagnostic(
            PtcDiagCode::E008BudgetExceeded,
            1,
            1,
            0,
            format!("compiled bytecode size {size} exceeds max {MAX_BYTECODE_BYTES}"),
            "Split or simplify the ptc-js/v1 script.",
            false,
        ));
    }
    Ok(compiled)
}

/// Lowers a validated [`CodemodePlan`] JSON into `srx-ptc` bytecode without recursion.
///
fn check_plan_tool(
    name: &str,
    line: u32,
    allowed_tool_names: Option<&[String]>,
    caps: &mut BTreeSet<String>,
) -> Result<(), PtcDiagnostic> {
    if !is_valid_tool_name(name) {
        return Err(scrubbed_diagnostic(
            PtcDiagCode::E002DynamicToolLookup,
            line,
            1,
            0,
            format!("invalid tool name '{name}'"),
            "Use a trimmed literal tool name without control characters.",
            false,
        ));
    }
    if let Some(allowed) = allowed_tool_names
        && !allowed.is_empty()
        && !allowed.iter().any(|a| a == name)
    {
        return Err(scrubbed_diagnostic(
            PtcDiagCode::E003UnknownTool,
            line,
            1,
            0,
            format!("unknown tool '{name}'"),
            "Call search_tools to inspect available tool names in this session.",
            false,
        ));
    }
    caps.insert(name.to_owned());
    if caps.len() > MAX_PTC_DECLARED_CAPABILITIES {
        return Err(scrubbed_diagnostic(
            PtcDiagCode::E006UndeclaredCapability,
            line,
            1,
            0,
            format!("plan references more than {MAX_PTC_DECLARED_CAPABILITIES} unique tools"),
            "Split the plan into smaller batches referencing at most 64 unique tools.",
            false,
        ));
    }
    Ok(())
}

/// Lowers a validated [`CodemodePlan`] into deterministic `srx-ptc` bytecode.
///
/// Rejects `step.requires_approval` with `PTC_E004_MUTATION_FORBIDDEN` and rejects
/// undefined `$steps.<key>` references with `PTC_E007_UNDEFINED_BINDING`.
pub fn lower_codemode_plan(plan: &CodemodePlan) -> Result<CompiledProgram, PtcDiagnostic> {
    lower_codemode_plan_checked(plan, None)
}

/// Lowers a validated [`CodemodePlan`] while enforcing `allowed_tool_names`,
/// `MAX_PTC_DECLARED_CAPABILITIES`, and trimmed tool identifiers.
pub fn lower_codemode_plan_checked(
    plan: &CodemodePlan,
    allowed_tool_names: Option<&[String]>,
) -> Result<CompiledProgram, PtcDiagnostic> {
    if let Err(err) = plan.validate() {
        let code = match err {
            WitError::UndeclaredCapability(_) => PtcDiagCode::E006UndeclaredCapability,
            _ => PtcDiagCode::E001UnsupportedSyntax,
        };
        return Err(scrubbed_diagnostic(
            code,
            1,
            1,
            0,
            err.to_string(),
            "Fix CodemodePlan capabilities and step definitions.",
            false,
        ));
    }

    let mut compiler = Compiler::new();
    let mut plan_nodes: Vec<PlanJsonNode> = Vec::new();
    let mut defined_keys: BTreeMap<String, u32> = BTreeMap::new();
    let mut caps = BTreeSet::new();

    for cap in &plan.declared_capabilities {
        if let WitCapability::ToolInvoke { tool_name } = cap {
            check_plan_tool(tool_name, 1, allowed_tool_names, &mut caps)?;
        }
    }

    // Reserve local slot 0 for `$prev`.
    let prev_slot = 0u32;
    let mut next_slot = 1u32;
    compiler.emit(Op::LoadNull, Span::ZERO);
    compiler.emit(Op::StorePlanStep(prev_slot), Span::ZERO);

    for (step_idx, step) in plan.steps.iter().enumerate() {
        let line = u32::try_from(step_idx.saturating_add(1)).unwrap_or(u32::MAX);
        if step.requires_approval {
            return Err(scrubbed_diagnostic(
                PtcDiagCode::E004MutationForbidden,
                line,
                1,
                0,
                format!(
                    "step '{}' requires approval (forbidden in read-only 0G PTC)",
                    step.step_id
                ),
                "Run approval-gated or mutating steps directly outside execute_code.",
                false,
            ));
        }

        check_plan_tool(&step.tool_name, line, allowed_tool_names, &mut caps)?;
        let root_node = lower_plan_json_iterative(
            &step.args_json,
            &defined_keys,
            &mut compiler,
            &mut plan_nodes,
            line,
        )?;
        let tid = compiler.intern_str(&step.tool_name);
        compiler.emit(
            Op::EvalTemplateJson(root_node),
            Span {
                line,
                col: 1,
                len: 0,
            },
        );
        compiler.emit(
            Op::YieldToolCall(tid),
            Span {
                line,
                col: 1,
                len: 0,
            },
        );

        let step_slot = next_slot;
        next_slot = next_slot.saturating_add(1);
        compiler.emit(
            Op::Dup,
            Span {
                line,
                col: 1,
                len: 0,
            },
        );
        compiler.emit(
            Op::StorePlanStep(step_slot),
            Span {
                line,
                col: 1,
                len: 0,
            },
        );
        defined_keys.insert(step.step_id.clone(), step_slot);

        if let Some(ref alias) = step.bind_output_as {
            defined_keys.insert(alias.clone(), step_slot);
        }
        compiler.emit(
            Op::StorePlanStep(prev_slot),
            Span {
                line,
                col: 1,
                len: 0,
            },
        );
    }

    compiler.emit(Op::LoadPlanStep(prev_slot), Span::ZERO);
    compiler.emit(Op::Return, Span::ZERO);

    let compiled = CompiledProgram {
        magic: PTC_BYTECODE_MAGIC,
        const_pool: compiler.const_pool,
        strings: compiler.strings,
        patterns: compiler.patterns,
        batches: compiler.batches,
        plan_nodes,
        functions: compiler.functions,
        code: compiler.code,
        spans: compiler.spans,
        max_locals: u16::try_from(next_slot).unwrap_or(u16::MAX),
        origin_tag_mode: 1,
        declared_capabilities: caps.into_iter().collect(),
    };
    if compiled.estimated_size_bytes() > MAX_BYTECODE_BYTES {
        return Err(scrubbed_diagnostic(
            PtcDiagCode::E008BudgetExceeded,
            1,
            1,
            0,
            "lowered CodemodePlan bytecode exceeds 64 KiB cap",
            "Split the CodemodePlan into fewer steps.",
            false,
        ));
    }
    Ok(compiled)
}

fn lower_plan_json_iterative(
    root: &Value,
    defined_keys: &BTreeMap<String, u32>,
    compiler: &mut Compiler,
    out: &mut Vec<PlanJsonNode>,
    line: u32,
) -> Result<u32, PtcDiagnostic> {
    const MAX_PLAN_NODES: usize = 4_096;
    const MAX_PLAN_DEPTH: usize = 32;

    enum Frame<'a> {
        Arr {
            items: &'a [Value],
            next: usize,
            ids: Vec<u32>,
        },
        Obj {
            entries: Vec<(&'a str, &'a Value)>,
            next: usize,
            ids: Vec<(u32, u32)>,
        },
    }

    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut visited = 0usize;
    let mut cur_val = root;

    loop {
        if stack.len() > MAX_PLAN_DEPTH.min(MAX_AST_DEPTH) {
            return Err(scrubbed_diagnostic(
                PtcDiagCode::E008BudgetExceeded,
                line,
                1,
                0,
                "CodemodePlan args_json nesting depth exceeds limit",
                "Flatten nested JSON arguments.",
                false,
            ));
        }
        visited += 1;
        if visited > MAX_PLAN_NODES {
            return Err(scrubbed_diagnostic(
                PtcDiagCode::E008BudgetExceeded,
                line,
                1,
                0,
                "CodemodePlan args_json node count exceeds limit",
                "Reduce the size of args_json.",
                false,
            ));
        }

        let produced_id: u32 = match cur_val {
            Value::Null => push_node(out, PlanJsonNode::Literal(ConstVal::Null)),
            Value::Bool(b) => push_node(out, PlanJsonNode::Literal(ConstVal::Bool(*b))),
            Value::Number(n) => push_node(
                out,
                PlanJsonNode::Literal(ConstVal::Number(n.as_f64().unwrap_or(0.0))),
            ),
            Value::String(s) => {
                if s == "$prev" {
                    push_node(out, PlanJsonNode::PrevRef)
                } else if let Some(key) = s.strip_prefix("$steps.") {
                    let Some(&slot) = defined_keys.get(key) else {
                        return Err(scrubbed_diagnostic(
                            PtcDiagCode::E007UndefinedBinding,
                            line,
                            1,
                            0,
                            format!("undefined step binding '$steps.{key}'"),
                            "Reference only a step_id or bind_output_as from an earlier step.",
                            false,
                        ));
                    };
                    push_node(out, PlanJsonNode::StepRef(slot))
                } else {
                    push_node(out, PlanJsonNode::Literal(ConstVal::Str(s.clone())))
                }
            }
            Value::Array(items) => {
                if items.is_empty() {
                    push_node(out, PlanJsonNode::Array(Vec::new()))
                } else {
                    cur_val = &items[0];
                    stack.push(Frame::Arr {
                        items: items.as_slice(),
                        next: 1,
                        ids: Vec::with_capacity(items.len()),
                    });
                    continue;
                }
            }
            Value::Object(map) => {
                if map.is_empty() {
                    push_node(out, PlanJsonNode::Object(Vec::new()))
                } else {
                    let entries: Vec<(&str, &Value)> =
                        map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                    cur_val = entries[0].1;
                    stack.push(Frame::Obj {
                        entries,
                        next: 1,
                        ids: Vec::with_capacity(map.len()),
                    });
                    continue;
                }
            }
        };

        let mut node_id = produced_id;
        loop {
            match stack.last_mut() {
                None => return Ok(node_id),
                Some(Frame::Arr { items, next, ids }) => {
                    ids.push(node_id);
                    if *next < items.len() {
                        cur_val = &items[*next];
                        *next += 1;
                        break;
                    }
                    let done = std::mem::take(ids);
                    let _ = stack.pop();
                    node_id = push_node(out, PlanJsonNode::Array(done));
                }
                Some(Frame::Obj { entries, next, ids }) => {
                    let key_str = entries[next.saturating_sub(1)].0;
                    let key_id = compiler.intern_str(key_str);
                    ids.push((key_id, node_id));
                    if *next < entries.len() {
                        cur_val = entries[*next].1;
                        *next += 1;
                        break;
                    }
                    let done = std::mem::take(ids);
                    let _ = stack.pop();
                    node_id = push_node(out, PlanJsonNode::Object(done));
                }
            }
        }
    }
}

fn push_node(out: &mut Vec<PlanJsonNode>, node: PlanJsonNode) -> u32 {
    let id = u32::try_from(out.len()).unwrap_or(u32::MAX);
    out.push(node);
    id
}
