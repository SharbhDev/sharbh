//! Task DAG IR, transactional idempotency types, kernel error enum, and cycle detection.

use crate::{
    BreakerKind, CampaignId, CheckpointId, Generation, IdempotencyKey, LeaseId, ResourcePriority,
    Sha256Digest, TaskId, WorkerId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum NodeKind {
    Plan,
    Edit,
    Build,
    Verify,
    OracleProbe,
    Review,
    RefineryMerge,
    Checkpoint,
    InboxTrigger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeKind {
    DependsOn,
    BlocksMerge,
    ReworkOf,
    TriggeredBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeState {
    Pending,
    Ready,
    Leased,
    Succeeded,
    Failed,
    Quarantined,
    Cancelled,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReworkPolicy {
    pub max_generations: u32,
    pub max_attempts_per_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DagNode {
    pub task_id: TaskId,
    pub campaign_id: CampaignId,
    pub change_id: crate::ChangeId,
    pub kind: NodeKind,
    pub state: NodeState,
    pub generation: Generation,
    pub attempt: u32,
    pub rework_of: Option<TaskId>,
    pub rework_policy: ReworkPolicy,
    pub priority: ResourcePriority,
    pub payload_sha256: Sha256Digest,
    pub created_ns: i64,
    pub updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DagEdge {
    pub campaign_id: CampaignId,
    pub from_task: TaskId,
    pub to_task: TaskId,
    pub kind: EdgeKind,
    pub created_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSubmission {
    pub idempotency_key: IdempotencyKey,
    pub request_sha256: Sha256Digest,
    pub ttl_ns: i64,
    pub node: DagNode,
    pub edges: Vec<DagEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdempotencyOutcome {
    Committed {
        task_id: TaskId,
        generation: Generation,
    },
    Replayed {
        task_id: TaskId,
        generation: Generation,
    },
    Conflict {
        existing_sha256: Sha256Digest,
    },
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum KernelError {
    #[error("idempotency conflict for key {0:?}")]
    IdempotencyConflict(IdempotencyKey),
    #[error("cycle detected in task dag for campaign {0:?}")]
    DagCycle(CampaignId),
    #[error("task {0:?} already holds an active lease")]
    LeaseHeld(TaskId),
    #[error("lease {0:?} expired or fenced")]
    LeaseFenced(LeaseId),
    #[error("worker {0:?} is quarantined until {1}")]
    WorkerQuarantined(WorkerId, i64),
    #[error("circuit breaker {0:?} is open")]
    BreakerOpen(BreakerKind),
    #[error("checkpoint {0:?} is not committed")]
    CheckpointNotCommitted(CheckpointId),
    #[error("policy denied action: {0}")]
    PolicyDenied(String),
    #[error("approval required: {0}")]
    ApprovalRequired(String),
    #[error("configuration cannot weaken security key: {0}")]
    ConfigWeakenDenied(String),
    #[error("plan validation error: {0}")]
    PlanInvalid(String),
    #[error("storage fault: {0}")]
    Storage(String),
}

/// Hard cap for `/loop` or `/goal` generations persisted on one `DagNode`.
pub const MAX_LOOP_GENERATIONS: u32 = 50;
/// Hard cap for inner retries per `(TaskId, Generation)` (`FF-135`).
pub const WORK_ATTEMPT_CAP: u32 = 3;
/// Default generation ceiling for unified `/loop` runs (`FF-135`).
pub const DEFAULT_LOOP_MAX_GENERATIONS: u32 = 10;

/// Computes `/work` concurrency cap `max(1, min(3, free_ram_gb / 4))` and low-RAM warning flag.
pub fn compute_work_concurrency_cap(free_ram_gb: u64) -> (u8, bool) {
    let cap = (free_ram_gb / 4).clamp(1, 3) as u8;
    (cap, free_ram_gb < 4)
}

/// Increments `node.attempt` up to `min(max_attempts_per_generation, WORK_ATTEMPT_CAP)`.
pub fn advance_inner_attempt(node: &mut DagNode, now_ns: i64) -> Result<u32, KernelError> {
    let cap = node
        .rework_policy
        .max_attempts_per_generation
        .clamp(1, WORK_ATTEMPT_CAP);
    if node.attempt >= cap {
        return Err(KernelError::PolicyDenied(format!(
            "inner attempt cap ({cap}) exceeded for generation {}",
            node.generation.0
        )));
    }
    node.attempt = node.attempt.saturating_add(1);
    node.updated_ns = now_ns;
    Ok(node.attempt)
}

/// Maximum tasks accepted in one `/work` dispatch manifest.
pub const MAX_WORK_DISPATCH_TASKS: usize = 64;
/// Maximum `owned_globs` patterns accepted per `/work` task.
pub const MAX_OWNED_GLOBS_PER_TASK: usize = 32;
/// Maximum UTF-8 length of a `/work` task `verify_cmd`.
pub const MAX_VERIFY_CMD_BYTES: usize = 4_096;
const MAX_OWNED_GLOB_BYTES: usize = 256;

fn wildcard_matches_literal(pattern: &[u8], text: &[u8]) -> bool {
    let mut dp = vec![false; text.len() + 1];
    dp[0] = true;
    for &p in pattern {
        match p {
            b'*' => {
                for j in 1..=text.len() {
                    dp[j] = dp[j] || dp[j - 1];
                }
            }
            b'?' => {
                for j in (1..=text.len()).rev() {
                    dp[j] = dp[j - 1];
                }
                dp[0] = false;
            }
            _ => {
                for j in (1..=text.len()).rev() {
                    dp[j] = dp[j - 1] && text[j - 1] == p;
                }
                dp[0] = false;
            }
        }
    }
    dp[text.len()]
}

pub(crate) fn is_plan_dir_glob(glob: &str) -> bool {
    if glob.is_empty()
        || glob != glob.trim()
        || glob.len() > MAX_OWNED_GLOB_BYTES
        || glob
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return true;
    }
    if glob.starts_with('/') || glob.starts_with('\\') {
        return true;
    }
    let bytes = glob.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let norm = glob.replace('\\', "/");
    let mut first_seg: Option<String> = None;
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return true;
        }
        if first_seg.is_none() {
            first_seg = Some(seg.to_ascii_lowercase());
        }
    }
    let Some(first) = first_seg else {
        return true;
    };
    let normalized_first = first.trim_end_matches(['.', ' ']);
    if normalized_first.is_empty()
        || normalized_first == "plan"
        || normalized_first == "**"
        || normalized_first.contains('[')
        || normalized_first.contains('{')
        || normalized_first.contains('}')
    {
        return true;
    }
    wildcard_matches_literal(normalized_first.as_bytes(), b"plan")
}

fn work_task_reaches(start: &str, goal: &str, deps: &BTreeMap<&str, Vec<&str>>) -> bool {
    let mut seen = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(cur) = stack.pop() {
        if cur == goal {
            return true;
        }
        if !seen.insert(cur) {
            continue;
        }
        if let Some(nexts) = deps.get(cur) {
            for &n in nexts {
                stack.push(n);
            }
        }
    }
    false
}

/// Deterministic validator and topological wave planner for `/work` manifests (`FF-135`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkDagPlanner;

impl WorkDagPlanner {
    /// Validates a [`srx_proto::WorkDispatchManifest`] and returns deterministic topological waves.
    pub fn validate_manifest(
        manifest: &srx_proto::WorkDispatchManifest,
    ) -> Result<Vec<Vec<String>>, KernelError> {
        if !crate::is_valid_plan_key(&manifest.epic_key) {
            return Err(KernelError::PlanInvalid(format!(
                "invalid epic_key `{}`",
                manifest.epic_key
            )));
        }
        if manifest.tasks.is_empty() {
            return Err(KernelError::PlanInvalid(
                "work dispatch manifest must declare at least one task".to_owned(),
            ));
        }
        if manifest.tasks.len() > MAX_WORK_DISPATCH_TASKS {
            return Err(KernelError::PlanInvalid(format!(
                "work dispatch manifest exceeds task cap ({MAX_WORK_DISPATCH_TASKS})"
            )));
        }

        let mut by_key: BTreeMap<&str, &srx_proto::WorkTaskSpec> = BTreeMap::new();
        for task in &manifest.tasks {
            if !crate::is_valid_plan_key(&task.key) {
                return Err(KernelError::PlanInvalid(format!(
                    "invalid task key `{}`",
                    task.key
                )));
            }
            if task.verify_cmd.is_empty()
                || task.verify_cmd != task.verify_cmd.trim()
                || task.verify_cmd.len() > MAX_VERIFY_CMD_BYTES
                || task
                    .verify_cmd
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
            {
                return Err(KernelError::PlanInvalid(format!(
                    "task `{}` requires non-empty verify_cmd (<= {MAX_VERIFY_CMD_BYTES} bytes, no control or invisible chars)",
                    task.key
                )));
            }
            if task.owned_globs.len() > MAX_OWNED_GLOBS_PER_TASK {
                return Err(KernelError::PlanInvalid(format!(
                    "task `{}` exceeds owned_globs cap ({MAX_OWNED_GLOBS_PER_TASK})",
                    task.key
                )));
            }
            for glob in &task.owned_globs {
                if is_plan_dir_glob(glob) {
                    return Err(KernelError::PlanInvalid(format!(
                        "task `{}` cannot claim read-only plan path `{glob}`",
                        task.key
                    )));
                }
            }
            if by_key.insert(task.key.as_str(), task).is_some() {
                return Err(KernelError::PlanInvalid(format!(
                    "duplicate task key `{}`",
                    task.key
                )));
            }
        }

        let mut deps: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut indegree: BTreeMap<&str, usize> = by_key.keys().map(|&k| (k, 0)).collect();
        for task in &manifest.tasks {
            if task.depends_on.len() > MAX_WORK_DISPATCH_TASKS {
                return Err(KernelError::PlanInvalid(format!(
                    "task `{}` exceeds depends_on cap ({MAX_WORK_DISPATCH_TASKS})",
                    task.key
                )));
            }
            let mut seen_deps: BTreeSet<&str> = BTreeSet::new();
            let mut task_deps = Vec::new();
            for dep in &task.depends_on {
                if !seen_deps.insert(dep.as_str()) {
                    return Err(KernelError::PlanInvalid(format!(
                        "task `{}` has duplicate dependency `{dep}`",
                        task.key
                    )));
                }
                if dep == &task.key {
                    return Err(KernelError::PlanInvalid(format!(
                        "task `{}` cannot depend on itself",
                        task.key
                    )));
                }
                if !by_key.contains_key(dep.as_str()) {
                    return Err(KernelError::PlanInvalid(format!(
                        "task `{}` references unresolved dependency `{dep}`",
                        task.key
                    )));
                }
                task_deps.push(dep.as_str());
                dependents
                    .entry(dep.as_str())
                    .or_default()
                    .push(task.key.as_str());
                if let Some(d) = indegree.get_mut(task.key.as_str()) {
                    *d += 1;
                }
            }
            deps.insert(task.key.as_str(), task_deps);
        }

        // Compute deterministic topological waves via Kahn's algorithm.
        let mut waves: Vec<Vec<String>> = Vec::new();
        let mut visited_count = 0usize;
        let mut ready: Vec<&str> = indegree
            .iter()
            .filter_map(|(&k, &deg)| (deg == 0).then_some(k))
            .collect();
        ready.sort_unstable();

        while !ready.is_empty() {
            let mut next_ready: Vec<&str> = Vec::new();
            let mut wave: Vec<String> = Vec::with_capacity(ready.len());
            for key in ready {
                visited_count += 1;
                wave.push(key.to_owned());
                if let Some(children) = dependents.get(key) {
                    for &child in children {
                        if let Some(deg) = indegree.get_mut(child) {
                            *deg -= 1;
                            if *deg == 0 {
                                next_ready.push(child);
                            }
                        }
                    }
                }
            }
            wave.sort();
            waves.push(wave);
            next_ready.sort_unstable();
            next_ready.dedup();
            ready = next_ready;
        }

        if visited_count != manifest.tasks.len() {
            return Err(KernelError::PlanInvalid(
                "cycle detected in work dispatch manifest".to_owned(),
            ));
        }

        // Reject overlapping owned_globs between any unordered (concurrent-eligible) task pair.
        for i in 0..manifest.tasks.len() {
            for j in (i + 1)..manifest.tasks.len() {
                let a = &manifest.tasks[i];
                let b = &manifest.tasks[j];
                let ordered = work_task_reaches(&a.key, &b.key, &deps)
                    || work_task_reaches(&b.key, &a.key, &deps);
                if ordered {
                    continue;
                }
                for ga in &a.owned_globs {
                    for gb in &b.owned_globs {
                        if crate::plan::globs_overlap(ga, gb) {
                            return Err(KernelError::PlanInvalid(format!(
                                "concurrent tasks `{}` and `{}` have overlapping globs `{ga}` and `{gb}`",
                                a.key, b.key
                            )));
                        }
                    }
                }
            }
        }

        Ok(waves)
    }
}

/// Constructs a synthetic `NodeKind::Plan` node used for `/hyperplan` or `/loop` runs.
pub fn new_synthetic_plan_node(
    task_id: TaskId,
    campaign_id: CampaignId,
    change_id: crate::ChangeId,
    payload_sha256: Sha256Digest,
    max_attempts_per_generation: u32,
    now_ns: i64,
) -> DagNode {
    DagNode {
        task_id,
        campaign_id,
        change_id,
        kind: NodeKind::Plan,
        state: NodeState::Ready,
        generation: Generation(1),
        attempt: 0,
        rework_of: None,
        rework_policy: ReworkPolicy {
            max_generations: MAX_LOOP_GENERATIONS,
            max_attempts_per_generation,
        },
        priority: ResourcePriority::Interactive,
        payload_sha256,
        created_ns: now_ns,
        updated_ns: now_ns,
    }
}

/// Advances a `DagNode`'s iteration generation and resets its per-generation retry counter.
pub fn advance_loop_generation(node: &mut DagNode, now_ns: i64) -> Result<Generation, KernelError> {
    let cap = node.rework_policy.max_generations.min(MAX_LOOP_GENERATIONS);
    if node.generation.0 >= cap {
        return Err(KernelError::PlanInvalid(format!(
            "generation cap {cap} reached for task {:?}",
            node.task_id
        )));
    }
    node.generation = Generation(node.generation.0.saturating_add(1));
    node.attempt = 0;
    node.updated_ns = now_ns;
    Ok(node.generation)
}

/// Returns `true` when the directed graph formed by `nodes` and `edges` contains a cycle.
pub fn has_cycle(nodes: &[TaskId], edges: &[(TaskId, TaskId)]) -> bool {
    let mut all_nodes: BTreeSet<TaskId> = nodes.iter().copied().collect();
    for &(from, to) in edges {
        if from == to {
            return true;
        }
        all_nodes.insert(from);
        all_nodes.insert(to);
    }

    let mut indegree: BTreeMap<TaskId, usize> = all_nodes.iter().map(|&n| (n, 0)).collect();
    let mut adj: BTreeMap<TaskId, Vec<TaskId>> = BTreeMap::new();
    for &(from, to) in edges {
        adj.entry(from).or_default().push(to);
        if let Some(d) = indegree.get_mut(&to) {
            *d += 1;
        }
    }

    let mut queue: VecDeque<TaskId> = indegree
        .iter()
        .filter_map(|(&node, &deg)| if deg == 0 { Some(node) } else { None })
        .collect();
    let mut visited = 0usize;
    while let Some(cur) = queue.pop_front() {
        visited += 1;
        if let Some(nexts) = adj.get(&cur) {
            for &next in nexts {
                if let Some(deg) = indegree.get_mut(&next) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(next);
                    }
                }
            }
        }
    }
    visited != all_nodes.len()
}

pub trait DagStore: Send + Sync {
    fn submit_task(
        &self,
        sub: &TaskSubmission,
        now_ns: i64,
    ) -> Result<IdempotencyOutcome, KernelError>;
    fn get_node(&self, task_id: TaskId) -> Result<Option<DagNode>, KernelError>;
    fn transition_node(
        &self,
        task_id: TaskId,
        expected: NodeState,
        next: NodeState,
        lease_id: Option<LeaseId>,
        now_ns: i64,
    ) -> Result<DagNode, KernelError>;
    fn spawn_rework(
        &self,
        original_task: TaskId,
        new_node: &DagNode,
        idempotency_key: &IdempotencyKey,
        request_sha256: Sha256Digest,
        now_ns: i64,
    ) -> Result<IdempotencyOutcome, KernelError>;
    fn list_ready(
        &self,
        campaign_id: CampaignId,
        limit: usize,
    ) -> Result<Vec<DagNode>, KernelError>;
}

pub trait WorkflowRunner: Send + Sync {
    fn enqueue_campaign(
        &self,
        campaign_id: CampaignId,
        nodes: &[DagNode],
        edges: &[DagEdge],
        now_ns: i64,
    ) -> Result<(), KernelError>;
    fn cancel_campaign(
        &self,
        campaign_id: CampaignId,
        actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError>;
}

#[cfg(test)]
mod tests {
    use super::{MAX_WORK_DISPATCH_TASKS, WorkDagPlanner, is_plan_dir_glob};
    use srx_proto::{WorkDispatchManifest, WorkTaskSpec};

    #[test]
    fn plan_glob_guard_blocks_bypasses_and_allows_valid_paths() {
        for bad in [
            "",
            "   ",
            "plan",
            "plan/**",
            "././plan/tasks/t-1.md",
            "PLAN/x.md",
            r"plan\x.md",
            "src/../plan/x.md",
            "/etc/passwd",
            r"C:\plan\x.md",
            "**",
            "*",
            "pla?/**",
            "[pq]lan/a.md",
            "plan\nfoo",
            "{plan,src}/**",
            "plan./**",
            "plan /**",
            " crates/a/**",
            "crates/a/** ",
        ] {
            assert!(is_plan_dir_glob(bad), "expected forbidden glob: {bad:?}");
        }
        for ok in [
            "planning/**",
            "crates/a/**",
            "src/plan.rs",
            "docs/readme.md",
        ] {
            assert!(!is_plan_dir_glob(ok), "expected allowed glob: {ok:?}");
        }
    }

    #[test]
    fn validate_manifest_enforces_task_cap_and_control_char_checks() {
        let tasks: Vec<WorkTaskSpec> = (0..=MAX_WORK_DISPATCH_TASKS)
            .map(|i| WorkTaskSpec {
                key: format!("t-{i}"),
                depends_on: Vec::new(),
                owned_globs: vec![format!("crates/c{i}/**")],
                verify_cmd: "true".to_owned(),
            })
            .collect();
        let over_cap = WorkDispatchManifest {
            epic_key: "e-cap".to_owned(),
            tasks,
            max_concurrency: 1,
            budget_micro_usd: 100_000,
        };
        assert!(WorkDagPlanner::validate_manifest(&over_cap).is_err());

        let ctrl_cmd = WorkDispatchManifest {
            epic_key: "e-ctrl".to_owned(),
            tasks: vec![WorkTaskSpec {
                key: "t-1".to_owned(),
                depends_on: Vec::new(),
                owned_globs: vec!["crates/a/**".to_owned()],
                verify_cmd: "true\x1b".to_owned(),
            }],
            max_concurrency: 1,
            budget_micro_usd: 100_000,
        };
        assert!(WorkDagPlanner::validate_manifest(&ctrl_cmd).is_err());
    }
}
