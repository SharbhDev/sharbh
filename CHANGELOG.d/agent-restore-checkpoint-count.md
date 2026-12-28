section: Fixed
* Restore `checkpoint_count` in `srx-agent` when `restore_snapshot` loads a session snapshot. The counter now equals the size of the restored ledger, so `AgentRunOutcome.checkpoint_count` after a resume includes the restored pre-image checkpoints.
