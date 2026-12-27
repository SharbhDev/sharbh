section: Fixed
* Fall back to a standard or sparse worktree in `srx-vcs` when the native CoW clone fails for any reason except `ENOSPC`. Before, a symlink or the file cap in an ignored `target/` tree made `HardenedGitWriter::create_worktree` fail with `CowFallbackExhausted`.
