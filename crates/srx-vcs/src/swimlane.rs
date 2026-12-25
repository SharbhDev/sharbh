//! SCM swimlane history graph and interactive 3-way merge view (`FF-046`).
//!
//! Strictly read-only/in-memory layout with `hooks_disabled = true`. Never runs
//! untrusted repository Git hooks.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// One commit row supplied to [`SwimlaneGraph::build`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwimlaneCommit {
    pub oid: String,
    pub parents: Vec<String>,
    pub branch_labels: Vec<String>,
    pub summary: String,
    pub author: String,
    pub timestamp_secs: i64,
}

/// Visual edge relationship between consecutive rows in a swimlane graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwimlaneEdgeKind {
    Straight,
    BranchOut,
    MergeIn,
}

/// One directed lane connector segment emitted on a [`SwimlaneRow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwimlaneEdge {
    pub from_lane: usize,
    pub to_lane: usize,
    pub kind: SwimlaneEdgeKind,
}

/// One laid-out row in a [`SwimlaneGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwimlaneRow {
    pub oid: String,
    pub lane: usize,
    pub active_lanes: usize,
    pub edges: Vec<SwimlaneEdge>,
    pub branch_labels: Vec<String>,
    pub summary: String,
}

/// Deterministic swimlane commit graph with hooks permanently disabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwimlaneGraph {
    pub rows: Vec<SwimlaneRow>,
    pub max_lanes: usize,
    pub hooks_disabled: bool,
}

impl SwimlaneGraph {
    /// Builds a deterministic swimlane graph reusing freed lanes cleanly.
    pub fn build(commits: &[SwimlaneCommit]) -> Self {
        let mut active: Vec<Option<String>> = Vec::new();
        let mut rows = Vec::with_capacity(commits.len());
        let mut max_lanes = 0usize;

        for commit in commits {
            let lane = if let Some(idx) = active
                .iter()
                .position(|slot| slot.as_deref() == Some(commit.oid.as_str()))
            {
                idx
            } else if let Some(free) = active.iter().position(Option::is_none) {
                active[free] = Some(commit.oid.clone());
                free
            } else {
                active.push(Some(commit.oid.clone()));
                active.len() - 1
            };

            let mut edges = Vec::new();
            // Close any duplicate slots that were waiting on this same OID first so merged
            // lanes do not also emit a continuing Straight edge on the same row.
            for (idx, slot) in active.iter_mut().enumerate() {
                if idx != lane && slot.as_deref() == Some(commit.oid.as_str()) {
                    edges.push(SwimlaneEdge {
                        from_lane: idx,
                        to_lane: lane,
                        kind: SwimlaneEdgeKind::MergeIn,
                    });
                    *slot = None;
                }
            }

            // Other continuing lanes remain straight.
            for (idx, slot) in active.iter().enumerate() {
                if idx != lane && slot.is_some() {
                    edges.push(SwimlaneEdge {
                        from_lane: idx,
                        to_lane: idx,
                        kind: SwimlaneEdgeKind::Straight,
                    });
                }
            }

            // Deduplicate parents and drop self-parents so corrupt graphs cannot loop or duplicate edges.
            let mut unique_parents: Vec<&str> = Vec::with_capacity(commit.parents.len());
            for parent in &commit.parents {
                if parent != &commit.oid && !unique_parents.contains(&parent.as_str()) {
                    unique_parents.push(parent.as_str());
                }
            }

            // Route first parent straight down the current lane; secondary parents branch out.
            if let Some(&first_parent) = unique_parents.first() {
                active[lane] = Some(first_parent.to_owned());
                edges.push(SwimlaneEdge {
                    from_lane: lane,
                    to_lane: lane,
                    kind: SwimlaneEdgeKind::Straight,
                });
                for &extra_parent in unique_parents.iter().skip(1) {
                    let extra_parent = extra_parent.to_owned();
                    let target = if let Some(existing) = active
                        .iter()
                        .position(|slot| slot.as_deref() == Some(extra_parent.as_str()))
                    {
                        existing
                    } else if let Some(free) = active.iter().position(Option::is_none) {
                        active[free] = Some(extra_parent);
                        free
                    } else {
                        active.push(Some(extra_parent));
                        active.len() - 1
                    };
                    edges.push(SwimlaneEdge {
                        from_lane: lane,
                        to_lane: target,
                        kind: SwimlaneEdgeKind::BranchOut,
                    });
                }
            } else {
                active[lane] = None;
            }

            while active.last().is_some_and(Option::is_none) {
                let _ = active.pop();
            }
            let active_lanes = active.len().max(lane + 1);
            max_lanes = max_lanes.max(active_lanes);

            rows.push(SwimlaneRow {
                oid: commit.oid.clone(),
                lane,
                active_lanes,
                edges,
                branch_labels: commit.branch_labels.clone(),
                summary: commit.summary.clone(),
            });
        }

        Self {
            rows,
            max_lanes,
            hooks_disabled: true,
        }
    }
}

/// One region inside a [`ThreeWayMergeView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeRegion {
    Clean(Vec<String>),
    OursOnly(Vec<String>),
    TheirsOnly(Vec<String>),
    BothIdentical(Vec<String>),
    Conflict {
        id: usize,
        base: Vec<String>,
        ours: Vec<String>,
        theirs: Vec<String>,
    },
}

/// Resolution choice applied to a conflict hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictChoice {
    Ours,
    Theirs,
    Both,
    Custom(Vec<String>),
}

/// Errors returned by [`ThreeWayMergeView`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MergeViewError {
    #[error("merge conflict id not found: {id}")]
    ConflictNotFound { id: usize },
    #[error("cannot finalize merge: {remaining} unresolved conflict(s)")]
    UnresolvedConflicts { remaining: usize },
}

/// Interactive line-level 3-way merge model (`FF-046`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeWayMergeView {
    pub regions: Vec<MergeRegion>,
}

impl ThreeWayMergeView {
    /// Computes a deterministic line-based 3-way merge view.
    pub fn compute(base: &str, ours: &str, theirs: &str) -> Self {
        let base_lines: Vec<&str> = base.lines().collect();
        let ours_lines: Vec<&str> = ours.lines().collect();
        let theirs_lines: Vec<&str> = theirs.lines().collect();

        let max_len = base_lines
            .len()
            .max(ours_lines.len())
            .max(theirs_lines.len());
        let mut regions = Vec::new();
        let mut next_conflict_id = 0usize;

        let mut i = 0usize;
        while i < max_len {
            let b = base_lines.get(i).copied();
            let o = ours_lines.get(i).copied();
            let t = theirs_lines.get(i).copied();

            if o == t && o == b {
                if let Some(line) = o {
                    push_region(&mut regions, MergeRegion::Clean(vec![line.to_owned()]));
                }
                i += 1;
            } else if o == t {
                if let Some(line) = o {
                    push_region(
                        &mut regions,
                        MergeRegion::BothIdentical(vec![line.to_owned()]),
                    );
                }
                i += 1;
            } else if o == b {
                if let Some(line) = t {
                    push_region(&mut regions, MergeRegion::TheirsOnly(vec![line.to_owned()]));
                }
                i += 1;
            } else if t == b {
                if let Some(line) = o {
                    push_region(&mut regions, MergeRegion::OursOnly(vec![line.to_owned()]));
                }
                i += 1;
            } else {
                let mut cb = Vec::new();
                let mut co = Vec::new();
                let mut ct = Vec::new();
                while i < max_len {
                    let b2 = base_lines.get(i).copied();
                    let o2 = ours_lines.get(i).copied();
                    let t2 = theirs_lines.get(i).copied();
                    if o2 == t2 && o2 == b2 {
                        break;
                    }
                    if o2 == t2 || o2 == b2 || t2 == b2 {
                        break;
                    }
                    if let Some(l) = b2 {
                        cb.push(l.to_owned());
                    }
                    if let Some(l) = o2 {
                        co.push(l.to_owned());
                    }
                    if let Some(l) = t2 {
                        ct.push(l.to_owned());
                    }
                    i += 1;
                }
                regions.push(MergeRegion::Conflict {
                    id: next_conflict_id,
                    base: cb,
                    ours: co,
                    theirs: ct,
                });
                next_conflict_id += 1;
            }
        }

        Self { regions }
    }

    /// Returns the number of unresolved conflict hunks.
    pub fn unresolved_conflicts(&self) -> usize {
        self.regions
            .iter()
            .filter(|r| matches!(r, MergeRegion::Conflict { .. }))
            .count()
    }

    /// Resolves one conflict hunk by ID.
    pub fn resolve(
        &mut self,
        conflict_id: usize,
        choice: ConflictChoice,
    ) -> Result<(), MergeViewError> {
        let Some(slot) = self
            .regions
            .iter_mut()
            .find(|r| matches!(r, MergeRegion::Conflict { id, .. } if *id == conflict_id))
        else {
            return Err(MergeViewError::ConflictNotFound { id: conflict_id });
        };

        let resolved_lines = match slot {
            MergeRegion::Conflict { ours, theirs, .. } => match choice {
                ConflictChoice::Ours => ours.clone(),
                ConflictChoice::Theirs => theirs.clone(),
                ConflictChoice::Both => {
                    let mut combined = ours.clone();
                    combined.extend(theirs.clone());
                    combined
                }
                ConflictChoice::Custom(lines) => lines,
            },
            _ => unreachable!(),
        };
        *slot = MergeRegion::Clean(resolved_lines);
        Ok(())
    }

    /// Produces the final merged text, failing closed while any conflict remains unresolved.
    pub fn finalize(&self) -> Result<String, MergeViewError> {
        let remaining = self.unresolved_conflicts();
        if remaining > 0 {
            return Err(MergeViewError::UnresolvedConflicts { remaining });
        }
        let mut lines = Vec::new();
        for region in &self.regions {
            match region {
                MergeRegion::Clean(l)
                | MergeRegion::OursOnly(l)
                | MergeRegion::TheirsOnly(l)
                | MergeRegion::BothIdentical(l) => lines.extend(l.iter().cloned()),
                MergeRegion::Conflict { .. } => {
                    return Err(MergeViewError::UnresolvedConflicts { remaining: 1 });
                }
            }
        }
        Ok(lines.join("\n"))
    }
}

fn push_region(regions: &mut Vec<MergeRegion>, next: MergeRegion) {
    match (regions.last_mut(), next) {
        (Some(MergeRegion::Clean(prev)), MergeRegion::Clean(mut add)) => prev.append(&mut add),
        (Some(MergeRegion::OursOnly(prev)), MergeRegion::OursOnly(mut add)) => {
            prev.append(&mut add)
        }
        (Some(MergeRegion::TheirsOnly(prev)), MergeRegion::TheirsOnly(mut add)) => {
            prev.append(&mut add)
        }
        (Some(MergeRegion::BothIdentical(prev)), MergeRegion::BothIdentical(mut add)) => {
            prev.append(&mut add)
        }
        (_, other) => regions.push(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commit(oid: &str, parents: &[&str]) -> SwimlaneCommit {
        SwimlaneCommit {
            oid: oid.to_owned(),
            parents: parents.iter().map(|p| (*p).to_owned()).collect(),
            branch_labels: Vec::new(),
            summary: oid.to_owned(),
            author: "dev".to_owned(),
            timestamp_secs: 1,
        }
    }

    #[test]
    fn merged_lane_emits_merge_in_without_duplicate_straight_edge() {
        let graph = SwimlaneGraph::build(&[
            commit("c4", &["c3", "c2"]),
            commit("c3", &["c1"]),
            commit("c2", &["c1"]),
            commit("c1", &[]),
        ]);
        let root_edges = &graph.rows[3].edges;
        assert!(root_edges.contains(&SwimlaneEdge {
            from_lane: 1,
            to_lane: 0,
            kind: SwimlaneEdgeKind::MergeIn,
        }));
        assert!(!root_edges.contains(&SwimlaneEdge {
            from_lane: 1,
            to_lane: 1,
            kind: SwimlaneEdgeKind::Straight,
        }));
    }

    #[test]
    fn build_drops_self_parents_and_deduplicates_branch_out_parents() {
        let graph = SwimlaneGraph::build(&[commit("c2", &["c2", "c1", "p2", "p2"])]);
        let branch_outs: Vec<_> = graph.rows[0]
            .edges
            .iter()
            .filter(|e| e.kind == SwimlaneEdgeKind::BranchOut)
            .collect();
        assert_eq!(branch_outs.len(), 1);
    }
}
