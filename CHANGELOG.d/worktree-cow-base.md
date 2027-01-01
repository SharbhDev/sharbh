section: Fixed
* `srx worktree create --cow --base <ref>` now gives the worktree the files of `<ref>`. Before, it copied the files of the branch that the workspace had checked out, and the new worktree showed them as uncommitted changes.
