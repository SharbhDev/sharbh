section: Fixed
* `PlanShardIndex::quarantine_cycles` in `srx-collab` now runs an iterative Tarjan search, so a `20,000`-edge dependency chain no longer overflows a `2 MiB` thread stack. `upsert_node` and `add_edge` now return `Err` at `MAX_PLAN_NODES` (`32,768`) and `MAX_PLAN_EDGES` (`131,072`).
