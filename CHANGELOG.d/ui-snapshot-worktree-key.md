section: Fixed
* Key daemon worktrees by the scrubbed id in `ZedDeltaWorkbench::apply_daemon_snapshot`. A worktree id with padding or invisible characters now resolves as the active worktree. The workbench no longer falls back to the first map key.
