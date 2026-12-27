section: Fixed
* Fail closed in `srx-flow cleanup --archive-ghost` when Git cannot read the worktree status or stage the uncommitted changes. The command now exits non-zero and keeps the worktree instead of a force removal behind a success message.
