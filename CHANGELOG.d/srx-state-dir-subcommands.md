section: Fixed
* `srx --state-dir DIR` before the command now also works for `worktree`, `run`, `task`, `worker`, `inbox`, `gate`, `session`, `approval`, and `pair`. Before, these commands used and changed the default state folder (Refs #2166).
