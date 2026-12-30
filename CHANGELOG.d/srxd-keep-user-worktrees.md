section: Fixed
* A restart of `srxd` no longer deletes the worktrees that you create, for example with `srx worktree create`. Before, the restart removed the folder and all uncommitted changes in it.
* On start, `srxd` now removes only the temporary worktrees of its own chat turns. This rule also protects the worktrees that you made with an earlier version.
