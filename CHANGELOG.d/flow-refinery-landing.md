section: Fixed
* Land every commit of a queued worktree in the `srx-flow` Refinery `step`, not only its tip. `eval_subset` now cherry-picks the range from the merge base to the worktree head, so earlier commits no longer vanish or trigger a false `CodeDefect`.
