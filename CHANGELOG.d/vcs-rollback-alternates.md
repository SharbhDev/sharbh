section: Fixed
* Allow `rollback_to_ghost` in `srx-vcs` to restore a clean-worktree ghost checkpoint whose tree object lives only in the main object store. The pre-check now passes the main object store as `GIT_ALTERNATE_OBJECT_DIRECTORIES`, so the rollback no longer fails with `missing from ghost-odb`.
