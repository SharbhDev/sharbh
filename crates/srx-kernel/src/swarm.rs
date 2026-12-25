//! Opt-in pure-Rust Operations Research swarm intelligence primitives (`design/swarm.md` `F1`).
//!
//! All primitives are disabled by default (`SwarmOrConfig::default().enabled == false`),
//! use deterministic `BTreeMap` ordering and integer/finite arithmetic, and carry zero
//! external dependencies beyond `srx-kernel`.

use crate::dag::is_plan_dir_glob;
use crate::plan::globs_overlap;
use crate::{EgressTier, KernelError};
use serde::{Deserialize, Serialize};
use srx_proto::PlanPriority;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Default bounded capacity for [`MmasStigmergy`] trail tables (`H = 50`).
pub const MMAS_MAX_ENTRIES: usize = 50;
/// Hard lower bound for MMAS pheromone values in milli-units (`0.05`).
pub const MMAS_MIN_MILLI: u32 = 50;
/// Hard upper bound for MMAS pheromone values in milli-units (`1.00`).
pub const MMAS_MAX_MILLI: u32 = 1_000;
/// Default MMAS evaporation rate in basis points (`rho = 0.2` = `2_000 / 10_000`).
pub const MMAS_DEFAULT_EVAPORATION_BPS: u32 = 2_000;
/// Mandatory minimum budget share reserved for Stage 2 Cold Audit (`30%`).
pub const ABC_COLD_AUDIT_RESERVE_PCT: u64 = 30;
/// Maximum allowed Cold Audit reserve percentage (`90%`).
pub const ABC_MAX_COLD_AUDIT_RESERVE_PCT: u64 = 90;
/// Maximum allowed bounded capacity for [`MmasStigmergy`] and [`TabuMemory`].
pub const MAX_SWARM_BOUNDED_ENTRIES: usize = 256;
const MAX_SWARM_KEY_BYTES: usize = 128;
const MAX_QUORUM_SIGNALS: usize = 1_024;

fn is_valid_swarm_key(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= MAX_SWARM_KEY_BYTES
        && !s
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
}

/// Opt-in configuration governing Operations Research swarm primitives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmOrConfig {
    #[serde(default)]
    pub enabled: bool,
    pub mmas_max_entries: usize,
    pub mmas_evaporation_bps: u32,
    pub tabu_max_tenure: usize,
    pub quorum_threshold_bps: u32,
    pub quorum_min_voters: usize,
    pub ucb1_exploration_milli: u32,
    pub abc_abandonment_limit: u32,
    pub abc_cold_audit_reserve_pct: u64,
}

impl Default for SwarmOrConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mmas_max_entries: MMAS_MAX_ENTRIES,
            mmas_evaporation_bps: MMAS_DEFAULT_EVAPORATION_BPS,
            tabu_max_tenure: 32,
            quorum_threshold_bps: 6_700,
            quorum_min_voters: 2,
            ucb1_exploration_milli: 1_414,
            abc_abandonment_limit: 3,
            abc_cold_audit_reserve_pct: ABC_COLD_AUDIT_RESERVE_PCT,
        }
    }
}

impl SwarmOrConfig {
    /// Validates every numeric bound and fails closed on unsafe reserves or rates.
    pub fn validate(&self) -> Result<(), KernelError> {
        if !(1..=MAX_SWARM_BOUNDED_ENTRIES).contains(&self.mmas_max_entries) {
            return Err(KernelError::PlanInvalid(format!(
                "mmas_max_entries must be in 1..={MAX_SWARM_BOUNDED_ENTRIES}"
            )));
        }
        if !(1..=9_999).contains(&self.mmas_evaporation_bps) {
            return Err(KernelError::PlanInvalid(
                "mmas_evaporation_bps must be in 1..=9999".to_owned(),
            ));
        }
        if !(1..=MAX_SWARM_BOUNDED_ENTRIES).contains(&self.tabu_max_tenure) {
            return Err(KernelError::PlanInvalid(format!(
                "tabu_max_tenure must be in 1..={MAX_SWARM_BOUNDED_ENTRIES}"
            )));
        }
        if !(5_000..=10_000).contains(&self.quorum_threshold_bps) {
            return Err(KernelError::PlanInvalid(
                "quorum_threshold_bps must be in 5000..=10000".to_owned(),
            ));
        }
        if self.quorum_min_voters == 0 || self.quorum_min_voters > MAX_QUORUM_SIGNALS {
            return Err(KernelError::PlanInvalid(format!(
                "quorum_min_voters must be in 1..={MAX_QUORUM_SIGNALS}"
            )));
        }
        if !(1..=10_000).contains(&self.ucb1_exploration_milli) {
            return Err(KernelError::PlanInvalid(
                "ucb1_exploration_milli must be in 1..=10000".to_owned(),
            ));
        }
        if self.abc_abandonment_limit == 0 {
            return Err(KernelError::PlanInvalid(
                "abc_abandonment_limit must be at least 1".to_owned(),
            ));
        }
        if !(ABC_COLD_AUDIT_RESERVE_PCT..=ABC_MAX_COLD_AUDIT_RESERVE_PCT)
            .contains(&self.abc_cold_audit_reserve_pct)
        {
            return Err(KernelError::PolicyDenied(format!(
                "abc_cold_audit_reserve_pct must be in {ABC_COLD_AUDIT_RESERVE_PCT}..={ABC_MAX_COLD_AUDIT_RESERVE_PCT}"
            )));
        }
        Ok(())
    }
}

/// One bounded trail entry inside [`MmasStigmergy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MmasTrail {
    pub pheromone_milli: u32,
    pub last_touch_seq: u64,
    pub deposits: u32,
}

/// Bounded MAX-MIN Ant System stigmergy table (`[50, 1_000]` milli-units).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MmasStigmergy {
    max_entries: usize,
    evaporation_bps: u32,
    seq: u64,
    trails: BTreeMap<String, MmasTrail>,
}

impl MmasStigmergy {
    /// Creates an empty bounded stigmergy table.
    pub fn new(max_entries: usize, evaporation_bps: u32) -> Result<Self, KernelError> {
        if !(1..=MAX_SWARM_BOUNDED_ENTRIES).contains(&max_entries) {
            return Err(KernelError::PlanInvalid(format!(
                "max_entries must be in 1..={MAX_SWARM_BOUNDED_ENTRIES}"
            )));
        }
        if !(1..=9_999).contains(&evaporation_bps) {
            return Err(KernelError::PlanInvalid(
                "evaporation_bps must be in 1..=9999".to_owned(),
            ));
        }
        Ok(Self {
            max_entries,
            evaporation_bps,
            seq: 0,
            trails: BTreeMap::new(),
        })
    }

    /// Returns the number of tracked keys.
    pub fn len(&self) -> usize {
        self.trails.len()
    }

    /// Returns `true` when no trail entries are stored.
    pub fn is_empty(&self) -> bool {
        self.trails.is_empty()
    }

    /// Applies evaporation `(1 - rho)` to every trail and clamps to `[MMAS_MIN_MILLI, MMAS_MAX_MILLI]`.
    pub fn evaporate_all(&mut self) {
        let keep_bps = u64::from(10_000u32.saturating_sub(self.evaporation_bps));
        for trail in self.trails.values_mut() {
            let scaled = u64::from(trail.pheromone_milli).saturating_mul(keep_bps) / 10_000;
            let clamped = u32::try_from(scaled)
                .unwrap_or(MMAS_MAX_MILLI)
                .clamp(MMAS_MIN_MILLI, MMAS_MAX_MILLI);
            trail.pheromone_milli = clamped;
        }
    }

    /// Reinforces `key`, evicting the weakest (then oldest, then lexicographic) trail when full.
    pub fn reinforce(&mut self, key: impl Into<String>, delta_milli: u32) {
        let key = key.into();
        if !is_valid_swarm_key(&key) {
            return;
        }
        self.seq = self.seq.saturating_add(1);
        let touch = self.seq;

        if let Some(entry) = self.trails.get_mut(&key) {
            entry.pheromone_milli = entry
                .pheromone_milli
                .saturating_add(delta_milli)
                .clamp(MMAS_MIN_MILLI, MMAS_MAX_MILLI);
            entry.last_touch_seq = touch;
            entry.deposits = entry.deposits.saturating_add(1);
            return;
        }

        if self.trails.len() >= self.max_entries
            && let Some(evict_key) = self
                .trails
                .iter()
                .min_by_key(|(k, t)| (t.pheromone_milli, t.last_touch_seq, k.as_str()))
                .map(|(k, _)| k.clone())
        {
            self.trails.remove(&evict_key);
        }

        let initial = MMAS_MIN_MILLI
            .saturating_add(delta_milli)
            .clamp(MMAS_MIN_MILLI, MMAS_MAX_MILLI);
        self.trails.insert(
            key,
            MmasTrail {
                pheromone_milli: initial,
                last_touch_seq: touch,
                deposits: 1,
            },
        );
    }

    /// Reduces pheromone on `key`, clamped to `>= MMAS_MIN_MILLI`.
    pub fn penalize(&mut self, key: &str, penalty_milli: u32) {
        if let Some(entry) = self.trails.get_mut(key) {
            self.seq = self.seq.saturating_add(1);
            entry.pheromone_milli = entry
                .pheromone_milli
                .saturating_sub(penalty_milli)
                .clamp(MMAS_MIN_MILLI, MMAS_MAX_MILLI);
            entry.last_touch_seq = self.seq;
        }
    }

    /// Returns the clamped pheromone value for `key` (`MMAS_MIN_MILLI` when absent).
    pub fn pheromone_milli(&self, key: &str) -> u32 {
        self.trails
            .get(key)
            .map_or(MMAS_MIN_MILLI, |t| t.pheromone_milli)
    }

    /// Returns all keys ordered descending by pheromone and ascending by key on ties.
    pub fn ranked_keys(&self) -> Vec<(String, u32)> {
        let mut items: Vec<(String, u32)> = self
            .trails
            .iter()
            .map(|(k, t)| (k.clone(), t.pheromone_milli))
            .collect();
        items.sort_by(|(ka, pa), (kb, pb)| pb.cmp(pa).then_with(|| ka.cmp(kb)));
        items
    }
}

/// Task descriptor accepted by [`RcpspScheduler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RcpspTask {
    pub key: String,
    pub priority: PlanPriority,
    pub duration_ticks: u32,
    pub resource_units: u32,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub owned_globs: Vec<String>,
}

/// One scheduled task slot emitted by [`RcpspScheduler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RcpspScheduledTask {
    pub key: String,
    pub start_tick: u32,
    pub finish_tick: u32,
    pub resource_units: u32,
}

/// Deterministic schedule output emitted by [`RcpspScheduler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RcpspSchedule {
    pub makespan_ticks: u32,
    pub tasks: Vec<RcpspScheduledTask>,
    pub waves: Vec<Vec<String>>,
}

/// Deterministic priority + critical-path + glob-exclusion RCPSP list scheduler.
#[derive(Debug, Default, Clone, Copy)]
pub struct RcpspScheduler;

impl RcpspScheduler {
    /// Schedules `tasks` subject to dependencies, `capacity_units`, `max_concurrency`, and glob exclusion.
    pub fn schedule(
        tasks: &[RcpspTask],
        capacity_units: u32,
        max_concurrency: u8,
    ) -> Result<RcpspSchedule, KernelError> {
        if tasks.is_empty() {
            return Err(KernelError::PlanInvalid(
                "RCPSP task list must not be empty".to_owned(),
            ));
        }
        if tasks.len() > MAX_SWARM_BOUNDED_ENTRIES {
            return Err(KernelError::PlanInvalid(format!(
                "RCPSP task count {} exceeds {MAX_SWARM_BOUNDED_ENTRIES}",
                tasks.len()
            )));
        }
        if capacity_units == 0 {
            return Err(KernelError::PlanInvalid(
                "RCPSP capacity_units must be at least 1".to_owned(),
            ));
        }
        if max_concurrency == 0 {
            return Err(KernelError::PlanInvalid(
                "RCPSP max_concurrency must be at least 1".to_owned(),
            ));
        }

        let mut by_key: BTreeMap<&str, &RcpspTask> = BTreeMap::new();
        for task in tasks {
            let key = task.key.trim();
            if !is_valid_swarm_key(key) {
                return Err(KernelError::PlanInvalid(
                    "RCPSP task key must be valid, bounded, and free of control or invisible chars"
                        .to_owned(),
                ));
            }
            if task.owned_globs.len() > crate::MAX_OWNED_GLOBS_PER_TASK {
                return Err(KernelError::PlanInvalid(format!(
                    "task `{key}` exceeds owned_globs cap ({})",
                    crate::MAX_OWNED_GLOBS_PER_TASK
                )));
            }
            if task.duration_ticks == 0 {
                return Err(KernelError::PlanInvalid(format!(
                    "task `{key}` duration_ticks must be at least 1"
                )));
            }
            if task.resource_units == 0 || task.resource_units > capacity_units {
                return Err(KernelError::PlanInvalid(format!(
                    "task `{key}` resource_units {} out of range 1..={capacity_units}",
                    task.resource_units
                )));
            }
            if task.owned_globs.iter().any(|g| is_plan_dir_glob(g)) {
                return Err(KernelError::PolicyDenied(format!(
                    "task `{key}` owned_globs cannot target plan/**"
                )));
            }
            if by_key.insert(key, task).is_some() {
                return Err(KernelError::PlanInvalid(format!(
                    "duplicate RCPSP task key `{key}`"
                )));
            }
        }

        let mut indegree: BTreeMap<&str, usize> = by_key.keys().map(|&k| (k, 0)).collect();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (&key, &task) in &by_key {
            let mut seen_deps = BTreeSet::new();
            for dep in &task.depends_on {
                let dep_key = dep.trim();
                if dep_key == key {
                    return Err(KernelError::PlanInvalid(format!(
                        "task `{key}` cannot depend on itself"
                    )));
                }
                if !by_key.contains_key(dep_key) {
                    return Err(KernelError::PlanInvalid(format!(
                        "task `{key}` depends on missing task `{dep_key}`"
                    )));
                }
                if seen_deps.insert(dep_key) {
                    dependents.entry(dep_key).or_default().push(key);
                    if let Some(d) = indegree.get_mut(key) {
                        *d = d.saturating_add(1);
                    }
                }
            }
        }

        // Kahn topological sort detects cycles and provides reverse order for critical-path tails.
        let mut kahn_in = indegree.clone();
        let mut q: VecDeque<&str> = kahn_in
            .iter()
            .filter_map(|(&k, &deg)| (deg == 0).then_some(k))
            .collect();
        let mut topo = Vec::with_capacity(by_key.len());
        while let Some(cur) = q.pop_front() {
            topo.push(cur);
            if let Some(nexts) = dependents.get(cur) {
                for &nxt in nexts {
                    if let Some(deg) = kahn_in.get_mut(nxt) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            q.push_back(nxt);
                        }
                    }
                }
            }
        }
        if topo.len() != by_key.len() {
            return Err(KernelError::PlanInvalid(
                "cycle detected in RCPSP dependency graph".to_owned(),
            ));
        }

        let mut tail_ticks: BTreeMap<&str, u32> = BTreeMap::new();
        for &key in topo.iter().rev() {
            let dur = by_key[key].duration_ticks;
            let max_child = dependents
                .get(key)
                .map(|kids| {
                    kids.iter()
                        .filter_map(|k| tail_ticks.get(k).copied())
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            tail_ticks.insert(key, dur.saturating_add(max_child));
        }

        let mut remaining_in = indegree;
        let mut completed: BTreeSet<&str> = BTreeSet::new();
        let mut active: Vec<(&str, u32)> = Vec::new();
        let mut scheduled: Vec<RcpspScheduledTask> = Vec::with_capacity(by_key.len());
        let mut wave_map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        let mut tick = 0u32;
        let max_slots = usize::from(max_concurrency);

        while completed.len() < by_key.len() {
            let mut finished_now = Vec::new();
            active.retain(|&(k, fin)| {
                if fin <= tick {
                    finished_now.push(k);
                    false
                } else {
                    true
                }
            });
            finished_now.sort_unstable();
            for k in finished_now {
                completed.insert(k);
                if let Some(nexts) = dependents.get(k) {
                    for &nxt in nexts {
                        if let Some(deg) = remaining_in.get_mut(nxt) {
                            *deg = deg.saturating_sub(1);
                        }
                    }
                }
            }

            if completed.len() == by_key.len() {
                break;
            }

            let mut ready: Vec<&str> = remaining_in
                .iter()
                .filter_map(|(&k, &deg)| {
                    if deg == 0 && !completed.contains(k) && !active.iter().any(|&(ak, _)| ak == k)
                    {
                        Some(k)
                    } else {
                        None
                    }
                })
                .collect();
            ready.sort_by_key(|&k| {
                let t = by_key[k];
                let tail = tail_ticks.get(k).copied().unwrap_or(0);
                (t.priority, Reverse(tail), k)
            });

            let mut used_units: u32 = active
                .iter()
                .map(|&(ak, _)| by_key[ak].resource_units)
                .fold(0u32, u32::saturating_add);

            for key in ready {
                if active.len() >= max_slots {
                    break;
                }
                let task = by_key[key];
                if used_units.saturating_add(task.resource_units) > capacity_units {
                    continue;
                }
                let conflicts_glob = active.iter().any(|&(ak, _)| {
                    let other = by_key[ak];
                    task.owned_globs.iter().any(|g1| {
                        other
                            .owned_globs
                            .iter()
                            .any(|g2| globs_overlap(g1.as_str(), g2.as_str()))
                    })
                });
                if conflicts_glob {
                    continue;
                }
                let Some(finish_tick) = tick.checked_add(task.duration_ticks) else {
                    return Err(KernelError::PlanInvalid(format!(
                        "RCPSP schedule tick overflow for task `{key}`"
                    )));
                };
                active.push((key, finish_tick));
                used_units = used_units.saturating_add(task.resource_units);
                scheduled.push(RcpspScheduledTask {
                    key: key.to_owned(),
                    start_tick: tick,
                    finish_tick,
                    resource_units: task.resource_units,
                });
                wave_map.entry(tick).or_default().push(key.to_owned());
            }

            if let Some(next_tick) = active.iter().map(|&(_, fin)| fin).min() {
                tick = next_tick.max(tick.saturating_add(1));
            } else {
                return Err(KernelError::PlanInvalid(
                    "RCPSP scheduler stalled with no active tasks".to_owned(),
                ));
            }
        }

        let makespan_ticks = scheduled.iter().map(|t| t.finish_tick).max().unwrap_or(0);
        let waves = wave_map.into_values().collect();
        Ok(RcpspSchedule {
            makespan_ticks,
            tasks: scheduled,
            waves,
        })
    }
}

/// Speaker-anonymous quorum signal for opt-in consensus evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumSignal {
    pub voter_hash: [u8; 32],
    pub proposal_digest: [u8; 32],
    pub weight_bps: u32,
    pub verified_evidence: bool,
}

/// Verdict returned by [`QuorumSensor::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumVerdict {
    Reached {
        winning_digest: [u8; 32],
        support_bps: u32,
        voter_count: usize,
    },
    Pending {
        top_support_bps: u32,
        voter_count: usize,
        reason: String,
    },
}

/// Deterministic weighted quorum-sensing evaluator with duplicate-voter rejection.
#[derive(Debug, Default, Clone, Copy)]
pub struct QuorumSensor;

impl QuorumSensor {
    /// Evaluates anonymous weighted signals against `threshold_bps` and `min_voters`.
    pub fn evaluate(
        signals: &[QuorumSignal],
        threshold_bps: u32,
        min_voters: usize,
        require_verified: bool,
    ) -> Result<QuorumVerdict, KernelError> {
        if !(5_000..=10_000).contains(&threshold_bps) {
            return Err(KernelError::PlanInvalid(
                "quorum threshold_bps must be in 5000..=10000".to_owned(),
            ));
        }
        if min_voters == 0 || min_voters > MAX_QUORUM_SIGNALS {
            return Err(KernelError::PlanInvalid(format!(
                "quorum min_voters must be in 1..={MAX_QUORUM_SIGNALS}"
            )));
        }
        if signals.len() > MAX_QUORUM_SIGNALS {
            return Err(KernelError::PlanInvalid(format!(
                "quorum signal count {} exceeds {MAX_QUORUM_SIGNALS}",
                signals.len()
            )));
        }

        let mut seen_voters: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut weights_by_digest: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut total_weight = 0u64;
        let mut eligible_voters = 0usize;

        for sig in signals {
            if !seen_voters.insert(sig.voter_hash) {
                return Err(KernelError::PlanInvalid(
                    "duplicate voter_hash rejected in quorum evaluation".to_owned(),
                ));
            }
            if sig.weight_bps == 0 || (require_verified && !sig.verified_evidence) {
                continue;
            }
            eligible_voters = eligible_voters.saturating_add(1);
            let w = u64::from(sig.weight_bps);
            total_weight = total_weight.saturating_add(w);
            let entry = weights_by_digest.entry(sig.proposal_digest).or_insert(0);
            *entry = entry.saturating_add(w);
        }

        if eligible_voters < min_voters || total_weight == 0 {
            return Ok(QuorumVerdict::Pending {
                top_support_bps: 0,
                voter_count: eligible_voters,
                reason: format!("insufficient eligible voters ({eligible_voters} < {min_voters})"),
            });
        }

        let mut top_weight = 0u64;
        let mut top_digests = Vec::new();
        for (&digest, &w) in &weights_by_digest {
            if w > top_weight {
                top_weight = w;
                top_digests.clear();
                top_digests.push(digest);
            } else if w == top_weight {
                top_digests.push(digest);
            }
        }

        let support_bps = u32::try_from(u128::from(top_weight) * 10_000 / u128::from(total_weight))
            .unwrap_or(10_000);
        if top_digests.len() > 1 {
            return Ok(QuorumVerdict::Pending {
                top_support_bps: support_bps,
                voter_count: eligible_voters,
                reason: "exact tie between top proposals".to_owned(),
            });
        }
        if support_bps >= threshold_bps {
            return Ok(QuorumVerdict::Reached {
                winning_digest: top_digests[0],
                support_bps,
                voter_count: eligible_voters,
            });
        }
        Ok(QuorumVerdict::Pending {
            top_support_bps: support_bps,
            voter_count: eligible_voters,
            reason: format!("support {support_bps} bps below threshold {threshold_bps} bps"),
        })
    }
}

/// Canonical identifier for a previously tried worktree and patch state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabuStateKey {
    pub worktree_tree_oid: String,
    pub diff_hunk_fingerprint: [u8; 32],
}

/// Evaluation result returned by [`TabuMemory::evaluate_candidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TabuDecision {
    Allowed,
    AspirationOverride {
        previous_best_bps: Option<u32>,
        candidate_bps: u32,
    },
    Forbidden {
        remaining_tenure: usize,
    },
}

/// Bounded FIFO Tabu forbidden-state memory with verified-score aspiration override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabuMemory {
    max_tenure: usize,
    queue: VecDeque<TabuStateKey>,
    best_verified_score_bps: Option<u32>,
}

impl TabuMemory {
    /// Creates an empty Tabu memory bounded to `max_tenure` states.
    pub fn new(max_tenure: usize) -> Result<Self, KernelError> {
        if !(1..=MAX_SWARM_BOUNDED_ENTRIES).contains(&max_tenure) {
            return Err(KernelError::PlanInvalid(format!(
                "max_tenure must be in 1..={MAX_SWARM_BOUNDED_ENTRIES}"
            )));
        }
        Ok(Self {
            max_tenure,
            queue: VecDeque::new(),
            best_verified_score_bps: None,
        })
    }

    /// Returns the best verified score recorded so far.
    pub fn best_verified_score_bps(&self) -> Option<u32> {
        self.best_verified_score_bps
    }

    /// Records a tried state and refreshes the tenure queue and best verified score.
    pub fn record_attempt(&mut self, state: TabuStateKey, verified_score_bps: Option<u32>) {
        if let Some(pos) = self.queue.iter().position(|k| k == &state) {
            self.queue.remove(pos);
        }
        while self.queue.len() >= self.max_tenure {
            self.queue.pop_front();
        }
        self.queue.push_back(state);
        if let Some(score) = verified_score_bps
            && self.best_verified_score_bps.is_none_or(|best| score > best)
        {
            self.best_verified_score_bps = Some(score);
        }
    }

    /// Evaluates whether `state` is allowed, forbidden, or admitted via aspiration override.
    pub fn evaluate_candidate(
        &self,
        state: &TabuStateKey,
        candidate_verified_score_bps: Option<u32>,
    ) -> TabuDecision {
        let Some(pos) = self.queue.iter().position(|k| k == state) else {
            return TabuDecision::Allowed;
        };
        let remaining_tenure = pos.saturating_add(1);
        if let Some(candidate) = candidate_verified_score_bps
            && self
                .best_verified_score_bps
                .is_none_or(|best| candidate > best)
        {
            return TabuDecision::AspirationOverride {
                previous_best_bps: self.best_verified_score_bps,
                candidate_bps: candidate,
            };
        }
        TabuDecision::Forbidden { remaining_tenure }
    }
}

/// Statistics for one arm tracked by [`Ucb1Router`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BanditArmStats {
    pub arm_id: String,
    pub pulls: u64,
    pub reward_sum_milli: u64,
    pub local_airgap_ok: bool,
}

/// Cold-boundary `[0, 1]`-normalized `UCB1` router enforcing `AirgapLocal` filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ucb1Router {
    exploration_milli: u32,
    total_pulls: u64,
    arms: BTreeMap<String, BanditArmStats>,
}

impl Ucb1Router {
    /// Creates an empty router with exploration constant `exploration_milli / 1000.0`.
    pub fn new(exploration_milli: u32) -> Result<Self, KernelError> {
        if exploration_milli == 0 || exploration_milli > 10_000 {
            return Err(KernelError::PlanInvalid(
                "exploration_milli must be in 1..=10000".to_owned(),
            ));
        }
        Ok(Self {
            exploration_milli,
            total_pulls: 0,
            arms: BTreeMap::new(),
        })
    }

    /// Registers a routing arm and records whether it is allowed under `AirgapLocal`.
    pub fn register_arm(
        &mut self,
        arm_id: impl Into<String>,
        local_airgap_ok: bool,
    ) -> Result<(), KernelError> {
        let arm_id = arm_id.into();
        if !is_valid_swarm_key(&arm_id) {
            return Err(KernelError::PlanInvalid(
                "bandit arm_id must be valid, bounded, and free of control or invisible chars"
                    .to_owned(),
            ));
        }
        if !self.arms.contains_key(&arm_id) && self.arms.len() >= MAX_SWARM_BOUNDED_ENTRIES {
            return Err(KernelError::PlanInvalid(format!(
                "bandit arm count exceeds {MAX_SWARM_BOUNDED_ENTRIES}"
            )));
        }
        self.arms
            .entry(arm_id.clone())
            .and_modify(|existing| {
                existing.local_airgap_ok &= local_airgap_ok;
            })
            .or_insert(BanditArmStats {
                arm_id,
                pulls: 0,
                reward_sum_milli: 0,
                local_airgap_ok,
            });
        Ok(())
    }

    /// Records one normalized `[0, 1_000]` milli-unit reward observation for `arm_id`.
    pub fn record_reward(&mut self, arm_id: &str, reward_milli: u32) -> Result<(), KernelError> {
        if reward_milli > 1_000 {
            return Err(KernelError::PlanInvalid(format!(
                "reward_milli {reward_milli} exceeds normalized cap 1000"
            )));
        }
        let Some(arm) = self.arms.get_mut(arm_id) else {
            return Err(KernelError::PlanInvalid(format!(
                "unknown bandit arm `{arm_id}`"
            )));
        };
        arm.pulls = arm.pulls.saturating_add(1);
        arm.reward_sum_milli = arm.reward_sum_milli.saturating_add(u64::from(reward_milli));
        self.total_pulls = self.total_pulls.saturating_add(1);
        Ok(())
    }

    /// Selects the highest-scoring eligible arm with fail-closed `AirgapLocal` filtering.
    pub fn select_arm(
        &self,
        egress_tier: EgressTier,
        allowlist: Option<&[String]>,
    ) -> Result<String, KernelError> {
        let eligible: Vec<&BanditArmStats> = self
            .arms
            .values()
            .filter(|arm| {
                if egress_tier == EgressTier::AirgapLocal && !arm.local_airgap_ok {
                    return false;
                }
                if let Some(allowed) = allowlist
                    && !allowed.iter().any(|a| a == &arm.arm_id)
                {
                    return false;
                }
                true
            })
            .collect();
        if eligible.is_empty() {
            return Err(KernelError::PolicyDenied(
                "no eligible bandit arms remain under current egress tier".to_owned(),
            ));
        }
        if let Some(cold) = eligible.iter().find(|arm| arm.pulls == 0) {
            return Ok(cold.arm_id.clone());
        }

        let ln_total = (self.total_pulls.max(1) as f64).ln().max(0.0);
        let c = f64::from(self.exploration_milli) / 1_000.0;
        let mut best_id = eligible[0].arm_id.as_str();
        let mut best_score = f64::NEG_INFINITY;

        for arm in eligible {
            let pulls_f = arm.pulls as f64;
            let mean = (arm.reward_sum_milli as f64) / (1_000.0 * pulls_f);
            let bonus = c * (ln_total / pulls_f).sqrt();
            let score = mean + bonus;
            let finite_score = if score.is_finite() { score } else { 0.0 };
            if finite_score > best_score
                || ((finite_score - best_score).abs() <= f64::EPSILON
                    && arm.arm_id.as_str() < best_id)
            {
                best_score = finite_score;
                best_id = arm.arm_id.as_str();
            }
        }
        Ok(best_id.to_owned())
    }
}

/// One branch/task budget candidate evaluated by [`AbcBudgetAllocator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbcFoodSource {
    pub key: String,
    pub fitness_milli: u32,
    pub trials_without_gain: u32,
    pub min_micro_usd: u64,
}

/// Exact-conservation allocation emitted by [`AbcBudgetAllocator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbcAllocationPlan {
    pub cold_audit_reserve_micro_usd: u64,
    pub active_allocations: BTreeMap<String, u64>,
    pub abandoned_keys: Vec<String>,
    pub unallocated_micro_usd: u64,
}

/// Artificial Bee Colony discrete budget allocator enforcing `>= 30%` Cold Audit reserve.
#[derive(Debug, Default, Clone, Copy)]
pub struct AbcBudgetAllocator;

impl AbcBudgetAllocator {
    /// Reserves Cold Audit budget, drops stagnant sources, and allocates the remainder cleanly.
    pub fn allocate(
        sources: &[AbcFoodSource],
        total_budget_micro_usd: u64,
        cold_audit_reserve_pct: u64,
        abandonment_limit: u32,
    ) -> Result<AbcAllocationPlan, KernelError> {
        if !(ABC_COLD_AUDIT_RESERVE_PCT..=ABC_MAX_COLD_AUDIT_RESERVE_PCT)
            .contains(&cold_audit_reserve_pct)
        {
            return Err(KernelError::PolicyDenied(format!(
                "cold_audit_reserve_pct must be in {ABC_COLD_AUDIT_RESERVE_PCT}..={ABC_MAX_COLD_AUDIT_RESERVE_PCT}"
            )));
        }
        if abandonment_limit == 0 {
            return Err(KernelError::PlanInvalid(
                "abandonment_limit must be at least 1".to_owned(),
            ));
        }
        if sources.len() > MAX_SWARM_BOUNDED_ENTRIES {
            return Err(KernelError::PlanInvalid(format!(
                "ABC source count {} exceeds {MAX_SWARM_BOUNDED_ENTRIES}",
                sources.len()
            )));
        }

        let mut seen = BTreeSet::new();
        for src in sources {
            if !is_valid_swarm_key(&src.key) {
                return Err(KernelError::PlanInvalid(
                    "ABC source key must be valid, bounded, and free of control or invisible chars"
                        .to_owned(),
                ));
            }
            if !seen.insert(src.key.as_str()) {
                return Err(KernelError::PlanInvalid(format!(
                    "duplicate ABC source key `{}`",
                    src.key
                )));
            }
        }

        let cold_audit_reserve_micro_usd = u64::try_from(
            (u128::from(total_budget_micro_usd) * u128::from(cold_audit_reserve_pct)).div_ceil(100),
        )
        .unwrap_or(total_budget_micro_usd);
        let work_pool = total_budget_micro_usd.saturating_sub(cold_audit_reserve_micro_usd);

        let mut active: Vec<&AbcFoodSource> = Vec::new();
        let mut abandoned_keys = Vec::new();
        for src in sources {
            if src.trials_without_gain >= abandonment_limit {
                abandoned_keys.push(src.key.clone());
            } else {
                active.push(src);
            }
        }
        abandoned_keys.sort();

        if active.is_empty() {
            return Ok(AbcAllocationPlan {
                cold_audit_reserve_micro_usd,
                active_allocations: BTreeMap::new(),
                abandoned_keys,
                unallocated_micro_usd: work_pool,
            });
        }

        let min_sum = active
            .iter()
            .try_fold(0u64, |acc, s| acc.checked_add(s.min_micro_usd))
            .ok_or_else(|| {
                KernelError::PolicyDenied("ABC min_micro_usd sum overflowed u64".to_owned())
            })?;
        if min_sum > work_pool {
            return Err(KernelError::PolicyDenied(format!(
                "ABC active min_micro_usd ({min_sum}) exceeds work pool ({work_pool})"
            )));
        }

        let surplus = work_pool.saturating_sub(min_sum);
        let weight_sum: u128 = active
            .iter()
            .map(|s| u128::from(s.fitness_milli.max(1)))
            .sum();

        let mut active_allocations = BTreeMap::new();
        let mut allocated_total = 0u64;
        for src in active {
            let numer = u128::from(surplus) * u128::from(src.fitness_milli.max(1));
            let share = numer
                .checked_div(weight_sum)
                .and_then(|raw| u64::try_from(raw).ok())
                .unwrap_or(0);
            let amount = src.min_micro_usd.saturating_add(share);
            allocated_total = allocated_total.saturating_add(amount);
            active_allocations.insert(src.key.clone(), amount);
        }

        let unallocated_micro_usd = work_pool.saturating_sub(allocated_total);
        Ok(AbcAllocationPlan {
            cold_audit_reserve_micro_usd,
            active_allocations,
            abandoned_keys,
            unallocated_micro_usd,
        })
    }
}

#[cfg(test)]
mod swarm_hardening_tests {
    use super::*;

    #[test]
    fn swarm_config_validates_ucb1_and_quorum_voter_cap() {
        let mut cfg = SwarmOrConfig {
            ucb1_exploration_milli: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.ucb1_exploration_milli = 10_001;
        assert!(cfg.validate().is_err());

        let cfg2 = SwarmOrConfig {
            quorum_min_voters: MAX_QUORUM_SIGNALS + 1,
            ..Default::default()
        };
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn rcpsp_rejects_u32_tick_overflow_and_ucb1_tightens_airgap_on_reregister() {
        let tasks = vec![
            RcpspTask {
                key: "t1".to_owned(),
                priority: PlanPriority::P0,
                duration_ticks: u32::MAX,
                resource_units: 1,
                depends_on: Vec::new(),
                owned_globs: Vec::new(),
            },
            RcpspTask {
                key: "t2".to_owned(),
                priority: PlanPriority::P0,
                duration_ticks: 1,
                resource_units: 1,
                depends_on: vec!["t1".to_owned()],
                owned_globs: Vec::new(),
            },
        ];
        assert!(RcpspScheduler::schedule(&tasks, 2, 2).is_err());

        let mut router = Ucb1Router::new(1_000).unwrap_or_else(|e| panic!("router: {e}"));
        assert!(router.register_arm("remote-arm", true).is_ok());
        assert!(router.select_arm(EgressTier::AirgapLocal, None).is_ok());
        // Tightening policy via re-registration must disable AirgapLocal access.
        assert!(router.register_arm("remote-arm", false).is_ok());
        assert!(router.select_arm(EgressTier::AirgapLocal, None).is_err());
    }
}
